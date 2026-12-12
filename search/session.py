"""Durable, single-outstanding-attempt adaptive search on a local SQLite database."""

import hashlib
import json
import math
import re
import sqlite3
import uuid
from contextlib import closing, contextmanager
from copy import deepcopy
from dataclasses import asdict
from importlib.metadata import version
from pathlib import Path
from statistics import median

import benchmark
import build_contract
from search import mutations, policy, settings
from benchmark import BenchmarkRunner, FailedTrial, TargetUnavailable, TrialRequest, TrialResult
from build_contract import BuildFailure, BuildRequest, BuildResult, DeploymentBuilder, IdentifiedBuildResult
from search.policy import CandidatePool, Observation, JOURNAL_POLICIES, MIN_MODEL_OBSERVATIONS, propose, target_observation
from search.settings import SearchSettings


_EQUIVALENT = object()


class UnresolvedAttempt(RuntimeError):
    """The runner might have launched this request. Reconcile before continuing."""

    def __init__(self, request):
        super().__init__(f"reconcile outstanding attempt {request.attempt_id} before launching another")
        self.request = request


class SessionBusy(RuntimeError):
    """A live issuer or reconciler owns the session."""


class UnresolvedBuild(RuntimeError):
    """Recover the selected build's durable receipt before another operation."""

    def __init__(self, request):
        super().__init__(f"reconcile outstanding build {request.build_id} before building or launching another")
        self.request = request


class BuildFailed(RuntimeError):
    """A known host build failed and remains in the journal."""

    def __init__(self, outcome):
        super().__init__(f"build {outcome.request.build_id} failed: {outcome.reason}")
        self.request, self.outcome = outcome.request, outcome


def _json(value):
    return json.dumps(value, sort_keys=True, allow_nan=False, separators=(",", ":"))


def _implementation():
    return {"selector_sha256": hashlib.sha256(Path(policy.__file__).read_bytes()).hexdigest(),
            "mutation_sha256": hashlib.sha256(Path(mutations.__file__).read_bytes()).hexdigest(),
            "settings_sha256": hashlib.sha256(Path(settings.__file__).read_bytes()).hexdigest(),
            "contract_sha256": hashlib.sha256(Path(benchmark.__file__).read_bytes()).hexdigest(),
            "session_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "numpy": version("numpy"), "sklearn": version("scikit-learn")}


def _build_contract_sha256():
    return hashlib.sha256(Path(build_contract.__file__).read_bytes()).hexdigest()


def _text(value):
    return isinstance(value, str) and bool(value.strip())


def _catalog_digest(catalog):
    return hashlib.sha256(_json(catalog).encode()).hexdigest()


def _finalist(attempts):
    """Rank eligible per-launch medians. An exact tie keeps the first eligible candidate."""
    values = {}
    for attempt in attempts:
        if attempt["utility"] is not None:
            values.setdefault(attempt["request"]["candidate_id"], []).append(attempt["utility"])
    return max(values, key=lambda key: median(values[key]), default=None)


def _account(attempts, budget):
    launched = [a for a in attempts if a["state"] in ("result", "failed")]
    reserved = sum(a["state"] == "issued" for a in attempts)
    return {"budget": budget, "charged": len(launched), "reserved": reserved,
            "available": budget - len(launched) - reserved,
            "physical_runs": sum(a["outcome"]["target_runs"] for a in launched),
            "target_seconds": sum(a["outcome"]["target_seconds"] for a in launched)}


def _prior_evidence(config):
    opening = config.get("opening", {}).get("journal", {})
    return {row["outcome"]["evidence_uri"] for row in opening.get("attempts", ())
            if row["state"] in ("result", "failed")}


def _decode_build_outcome(state, payload):
    payload = {**payload, "request": BuildRequest(**payload["request"])}
    if state == "failed":
        return BuildFailure(**payload)
    result_type = IdentifiedBuildResult if "effective_deployment_id" in payload else BuildResult
    return result_type(**payload)


def _recorded_builds(config, rows, *, allow_pending=False):
    builds = {}
    seen = set()
    for row in rows:
        request = BuildRequest(**row["request"])
        specification = config["build_specs"].get(request.candidate_id)
        if (specification != {"sha256": request.specification_sha256, "uri": request.specification_uri}
                or request.workload_id != config["workload_id"] or request.protocol_id != config["protocol_id"]
                or row["state"] not in ("result", "failed", "issued")
                or request.build_id in seen):
            raise ValueError("recorded build differs from its frozen specification")
        seen.add(request.build_id)
        if allow_pending and row["state"] == "issued" and row["outcome"] is None:
            continue
        if row["state"] == "issued" or row["outcome"]["request"] != row["request"]:
            raise ValueError("build outcome does not settle its recorded request")
        outcome = _decode_build_outcome(row["state"], row["outcome"])
        if isinstance(outcome, BuildResult):
            if config["schema_version"] == 7 and not isinstance(outcome, IdentifiedBuildResult):
                raise ValueError("deduplicated search requires an identified deployment")
            builds[request.build_id] = outcome
    return builds


def _opening_builds(config):
    """Resolve only the exact deployments that produced eligible opening labels."""
    if config.get("opening_build_reuse") != "exact-v1":
        return {}
    journal = config["opening"]["journal"]
    if journal["config"]["build_contract_sha256"] != config["build_contract_sha256"]:
        raise ValueError("opening and confirmation use different build contracts")
    builds = _recorded_builds(config, journal["builds"])
    results = {}
    for row in journal["attempts"]:
        if row["state"] != "result" or row["utility"] is None:
            continue
        request = TrialRequest(**row["request"])
        built = builds.get(row["build_id"])
        if (built is None or built.request.candidate_id != request.candidate_id
                or (built.artifact_sha256, built.artifact_uri) != (request.artifact_sha256, request.artifact_uri)):
            raise ValueError("opening observation lacks its exact resolved build")
        results[request.candidate_id] = built
    return results


def _claim_deployments(rows, builds):
    return {builds[row["build_id"]].effective_deployment_id: row["request"]["attempt_id"]
            for row in rows if row.get("phase", "search") == "search" and row["state"] in ("result", "failed")}


def _opening_claims(config):
    if config["schema_version"] != 7 or "opening" not in config:
        return {}
    journal = config["opening"]["journal"]
    return _claim_deployments(journal["attempts"], _recorded_builds(config, journal["builds"]))


def _validate_manifest_identities(config, builds):
    opening = config.get("opening", {}).get("journal", {})
    identities = {built.artifact_sha256: built.effective_deployment_id
                  for built in _recorded_builds(config, opening.get("builds", ())).values()}
    for built in builds:
        identity = identities.setdefault(built.artifact_sha256, built.effective_deployment_id)
        if identity != built.effective_deployment_id:
            raise ValueError("one immutable manifest declares conflicting effective deployment identities")


def _recorded_observations(journal, *, allow_pending=False):
    """Reject stored requests or cached eligibility that contradict their evidence."""
    c = journal["config"]
    local = journal.get("builds", ())
    builds = _recorded_builds(c, local, allow_pending=allow_pending)
    deduplicate = c["schema_version"] == 7
    if deduplicate:
        _validate_manifest_identities(c, builds.values())
    if deduplicate and sum(row["state"] == "issued" for row in (*local, *journal["attempts"])) > 1:
        raise ValueError("a journal can retain only one unresolved request")
    opening_builds = _opening_builds(c)
    opening_journal = c.get("opening", {}).get("journal", {})
    shared_build_ids = {row["request"]["build_id"] for row in opening_journal.get("builds", ())}
    if shared_build_ids & {row["request"]["build_id"] for row in local}:
        raise ValueError("local build reuses an opening build identity")

    observations, seen_evidence = [], set()
    seen_attempts = {row["request"]["attempt_id"] for row in opening_journal.get("attempts", ())}
    candidates = {row["id"] for row in c["candidates"]}
    source_evidence = _prior_evidence(c)
    claimed = _opening_claims(c)
    eligible_builds = {candidate: result.request.build_id for candidate, result in opening_builds.items()}
    paid_search, confirming, confirmations = [], False, 0
    for offset, row in enumerate(journal["attempts"], start=1):
        request = TrialRequest(**row["request"])
        if (request.attempt_id in seen_attempts or request.candidate_id not in candidates
                or request.workload_id != c["workload_id"] or request.protocol_id != c["protocol_id"]
                or row.get("phase", "search") not in ("search", "confirmation")):
            raise ValueError("recorded attempt differs from its frozen identity or scope")
        seen_attempts.add(request.attempt_id)
        if "build_specs" in c:
            shared = opening_builds.get(request.candidate_id) if row.get("phase") == "confirmation" else None
            built = shared or builds.get(row["build_id"])
            if (built is None or built.request.candidate_id != request.candidate_id
                    or built.request.build_id != row["build_id"]):
                raise ValueError("recorded attempt lacks its successful selected build")
            deployment = {"sha256": built.artifact_sha256, "uri": built.artifact_uri}
        else:
            deployment = c["deployments"][request.candidate_id]
        if deployment != {"sha256": request.artifact_sha256, "uri": request.artifact_uri}:
            raise ValueError("recorded attempt differs from its frozen deployment")
        if deduplicate and row["phase"] == "search":
            if confirming or len(paid_search) >= c["budget"]:
                raise ValueError("search attempts exceed or follow the frozen search phase")
            identity = built.effective_deployment_id
            prior = claimed.get(identity)
            if row["state"] == "equivalent":
                if (prior is None or row["outcome"] != {"equivalent_to": prior}
                        or row["utility"] is not None or row.get("exclusion_reason") is not None):
                    raise ValueError("equivalent deployment must refer to the first paid search attempt")
                continue
            if prior is not None:
                raise ValueError("a paid or issued search deployment duplicates an earlier claim")
            if row["state"] in ("result", "failed"):
                claimed[identity] = request.attempt_id
                paid_search.append(row)
        elif deduplicate:
            confirming = True
            if (len(paid_search) != c["budget"] or confirmations >= c["confirmation_budget"]
                    or request.candidate_id != _finalist(list(opening_journal.get("attempts", ())) + paid_search)
                    or row["proposal"] != "frozen-finalist" or row["build_id"] != eligible_builds.get(request.candidate_id)):
                raise ValueError("confirmation must use the exact eligible build of the frozen finalist")
            confirmations += row["state"] in ("result", "failed")
        if allow_pending and row["state"] == "issued" and row["outcome"] is None and row["utility"] is None:
            if deduplicate and offset != len(journal["attempts"]):
                raise ValueError("an unresolved target request must close the attempt sequence")
            continue
        if row["state"] == "unlaunched":
            if row["utility"] is not None or not _text(row["outcome"].get("evidence")):
                raise ValueError("recorded non-launch contains a label or lacks reconciliation evidence")
            continue
        if row["state"] not in ("result", "failed") or row["outcome"]["request"] != row["request"]:
            raise ValueError("recorded outcome does not settle its exact request")
        payload = {**row["outcome"], "request": request}
        if row["state"] == "result":
            # these spellings are how the existing journal preserves nonfinite
            # metrics. They remain ineligible, not missing or invented labels
            for key in ("throughput_pps", "loss_fraction", "p99_latency_us"):
                if isinstance(payload[key], str) and payload[key] in ("nan", "inf", "-inf"):
                    payload[key] = float(payload[key])
        outcome = (TrialResult if row["state"] == "result" else FailedTrial)(**payload)
        duplicate = outcome.evidence_uri in seen_evidence
        seen_evidence.add(outcome.evidence_uri)
        exclusion = ("environment_mismatch" if outcome.environment_id != c["environment_id"] else
                     "reused_source_evidence" if outcome.evidence_uri in source_evidence else
                     "reused_evidence" if duplicate else None)
        original = (Observation(request.candidate_id, None) if exclusion else
                    target_observation(outcome, expected_request=request,
                                       environment_id=c["environment_id"], max_loss=c["max_loss"]))
        if row["utility"] != original.utility or row.get("exclusion_reason") != exclusion:
            raise ValueError("recorded utility or exclusion contradicts its recorded measurement")
        if deduplicate and row["phase"] == "search" and original.utility is not None:
            eligible_builds[request.candidate_id] = row["build_id"]
        observations.append((row, original, duplicate, exclusion))
    return observations


def _opening_anchor_choice(config, history):
    anchor = config.get("opening_anchor")
    if anchor is not None and not history:
        return anchor["candidate_id"], "compiler-anchor"
    return None


def _opening_rows(opening, target):
    journal = opening["journal"]
    source = journal["config"]
    shared = ("candidates", "feature_names", "reference_id", "workload_id", "protocol_id",
              "environment_id", "max_loss", "seed", "deployments", "build_specs")
    if (source["schema_version"] not in (2, 3, 7) or source["policy"] != "coverage"
            or (source["schema_version"] == 7) != (target["schema_version"] == 7) or "opening" in source
            or source.get("confirmation_budget", 0) or source["budget"] < MIN_MODEL_OBSERVATIONS
            or source["implementation"] != target["implementation"]
            or any(source.get(key) != target.get(key) for key in shared)):
        raise ValueError("shared opening must use the same program, scope and automatic coverage policy")
    rows = [row for row in journal["attempts"] if row["state"] in ("result", "failed")]
    if (len(rows) != source["budget"] or any(row["state"] == "issued" for row in journal["attempts"])
            or any(row.get("phase", "search") != "search" for row in journal["attempts"])
            or any(b["state"] == "issued" for b in journal.get("builds", ()))):
        raise ValueError("complete the shared opening before starting either method")
    if any(duplicate for _, _, duplicate, _ in _recorded_observations(journal)):
        raise ValueError("shared opening must contain distinct target evidence")
    pool = CandidatePool(source["candidates"], source["feature_names"], source["reference_id"])
    _replay_opening(source, journal["attempts"], pool)
    return rows


def _replay_opening(config, attempts, pool):
    history, excluded = [], set()
    for row in attempts:
        if len(history) == config["budget"]:
            raise ValueError("opening contains proposals after its paid budget")
        candidate, reason = (_opening_anchor_choice(config, history)
                             or propose(pool, history, "coverage", config["seed"], excluded=excluded))
        if (row["request"]["candidate_id"], row["proposal"]) != (candidate, reason):
            raise ValueError("shared opening differs from its declared coverage sequence")
        if row["state"] == "equivalent":
            excluded.add(candidate)
        elif row["state"] in ("result", "failed"):
            history.append(Observation(candidate, row["utility"]))


def _paid_search(search):
    return [row for row in search if row["state"] in ("result", "failed")]


def _excluded_search(search):
    return {row["request"]["candidate_id"] for row in search if row["state"] == "equivalent"}


def _order_position(search):
    return sum(row["state"] in ("result", "failed", "equivalent") for row in search)


class TrialSession:
    """Open a previously created session. Every proposed trial has its own durable ID."""

    @classmethod
    def create(cls, path, catalog, deployments=None, *, workload_id, protocol_id, environment_id,
               max_loss, policy, seed, budget, order=None, confirmation_budget=0,
               build_specs=None, opening_session=None,
               deduplicate_deployments=False, opening_anchor=None, search_settings=SearchSettings()):
        """Freeze the catalog, deployment manifest references and search conditions.

        deployments maps each candidate ID to {sha256, uri} of its deployment manifest.
        The manifest must identify the linked program and the effective runtime configuration.
        """
        rows = [{"id": r["id"], "features": r["features"]} for r in catalog["candidates"]]
        pool = CandidatePool(rows, catalog["feature_names"], catalog["reference_id"])
        if not all(_text(x) for x in (workload_id, protocol_id, environment_id)):
            raise ValueError("workload, protocol and environment must be identified")
        if policy not in (*JOURNAL_POLICIES, "fixed-order") or type(seed) is not int or seed < 0:
            raise ValueError("expected a supported policy and a nonnegative integer seed")
        if type(max_loss) not in (float, int) or not 0 <= max_loss <= 1:
            raise ValueError("max_loss must be a fraction in [0, 1]")
        if type(budget) is not int or budget < 1:
            raise ValueError("expected a positive attempt budget")
        if type(confirmation_budget) is not int or confirmation_budget < 0:
            raise ValueError("expected a nonnegative integer confirmation budget")
        if type(deduplicate_deployments) is not bool:
            raise ValueError("deduplicate_deployments must be a boolean")
        if deduplicate_deployments and build_specs is None:
            raise ValueError("deployment deduplication requires a lazy cold search")
        if policy == "fixed-order":
            if (not isinstance(order, (list, tuple)) or len(order) < budget
                    or (not deduplicate_deployments and len(order) != budget) or any(k not in pool.index for k in order)):
                raise ValueError("fixed-order needs one known candidate per budgeted attempt")
        elif order is not None or budget > len(pool.ids):
            raise ValueError("adaptive search selects distinct candidates up to the pool size")
        if (deployments is None) == (build_specs is None):
            raise ValueError("supply either completed deployments or immutable build_specs")
        references = deployments if build_specs is None else build_specs
        if not isinstance(references, dict) or set(references) != set(pool.ids) or not all(_text(key) for key in pool.ids):
            raise ValueError("each schedule requires its own explicit deployment manifest")
        for manifest in references.values():
            if (not _text(manifest["sha256"]) or not re.fullmatch(r"[0-9a-f]{64}", manifest["sha256"])
                    or not _text(manifest["uri"])):
                raise ValueError("deployment manifests need a SHA-256 digest and a locator")
        if len({d["sha256"] for d in references.values()}) != len(rows):
            raise ValueError("deduplicate identical deployments before starting a search")

        config = dict(schema_version=2, confirmation_budget=confirmation_budget, catalog_json_sha256=_catalog_digest(catalog), candidates=rows,
                      feature_names=catalog["feature_names"], reference_id=pool.reference_id,
                      deployments=deployments, workload_id=workload_id, protocol_id=protocol_id,
                      environment_id=environment_id, max_loss=max_loss, policy=policy, seed=seed,
                      budget=budget, order=order, implementation=_implementation())
        if opening_anchor is not None:
            if (policy != "coverage" or opening_session is not None or confirmation_budget
                    or budget < MIN_MODEL_OBSERVATIONS or not isinstance(opening_anchor, dict)
                    or set(opening_anchor) != {"candidate_id", "source_uri", "source_sha256"}
                    or not all(_text(field) for field in opening_anchor.values())
                    or opening_anchor["candidate_id"] not in pool.index
                    or not re.fullmatch(r"[0-9a-f]{64}", opening_anchor["source_sha256"])):
                raise ValueError("a standalone coverage opening needs an admitted compiler anchor and receipt")
            config["opening_anchor"] = opening_anchor
        if policy in mutations.POLICIES:
            config["mutation_space"] = mutations.describe(catalog)
            config["search_settings"] = asdict(search_settings)
            mutations.MutationSpace(config["mutation_space"], pool.ids)
        if build_specs is not None:
            config.pop("deployments")
            config.update(schema_version=3, confirmation_budget=confirmation_budget, build_specs=build_specs,
                          build_contract_sha256=_build_contract_sha256())
        if deduplicate_deployments:
            config["schema_version"] = 7
        if opening_session is not None:
            if policy not in JOURNAL_POLICIES:
                raise ValueError("shared opening requires a cold scorer or non-learning control")
            opening = TrialSession(opening_session)
            source = {"uri": opening.path.as_uri(), "journal": opening.status()}
            if budget + len(_opening_rows(source, config)) > len(pool.ids):
                raise ValueError("shared opening and later attempts exceed the candidate pool")
            config.update(schema_version=7 if deduplicate_deployments else 6, confirmation_budget=confirmation_budget,
                          opening=source, opening_sha256=_catalog_digest(source))
            if build_specs is not None:
                config["opening_build_reuse"] = "exact-v1"
                _opening_builds(config)
        # SQLite transactional DDL makes a racing second create fail without resetting the session
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE session (config TEXT NOT NULL)")
            db.execute("INSERT INTO session VALUES (?)", (_json(config),))
            db.execute("""CREATE TABLE attempts (
                id TEXT PRIMARY KEY, request TEXT NOT NULL, proposal TEXT NOT NULL,
                state TEXT NOT NULL, outcome TEXT, utility REAL,
                phase TEXT NOT NULL DEFAULT 'search', exclusion_reason TEXT)""")
            if "build_specs" in config:
                db.execute("ALTER TABLE attempts ADD COLUMN build_id TEXT NOT NULL")
                db.execute("""CREATE TABLE builds (
                    id TEXT PRIMARY KEY, candidate_id TEXT NOT NULL, request TEXT NOT NULL,
                    proposal TEXT NOT NULL, state TEXT NOT NULL, outcome TEXT)""")
        return cls(path)

    def __init__(self, path):
        self.path = Path(path).resolve()
        with self._transaction(write=False) as db:
            self._config = json.loads(db.execute("SELECT config FROM session").fetchone()[0])
        c = self._config
        if c["schema_version"] not in (2, 3, 6, 7):
            raise ValueError("unknown trial session format")
        if c["schema_version"] == 7 and "build_specs" not in c:
            raise ValueError("deployment deduplication requires a lazy cold search")
        if "opening_build_reuse" in c and (c["schema_version"] not in (6, 7) or "opening" not in c or "build_specs" not in c
                                          or c["opening_build_reuse"] != "exact-v1"):
            raise ValueError("unknown shared opening build contract")
        if c["schema_version"] == 7 and "opening" in c and "opening_build_reuse" not in c:
            raise ValueError("a deduplicated opening requires exact build reuse")
        self._opening_rows = []
        if c["schema_version"] == 6 or "opening" in c:
            if c["opening_sha256"] != _catalog_digest(c["opening"]):
                raise ValueError("frozen shared opening changed")
            self._opening_rows = _opening_rows(c["opening"], c)
        self._opening_excluded = _excluded_search(c.get("opening", {}).get("journal", {}).get("attempts", ()))
        self._opening_builds = _opening_builds(c)
        self._pool = CandidatePool(c["candidates"], c["feature_names"], c["reference_id"])
        self._mutation = (mutations.MutationSpace(c["mutation_space"], self._pool.ids)
                          if c["policy"] in mutations.POLICIES else None)
        self._settings = SearchSettings(**c.get("search_settings", {}))

    @contextmanager
    def _transaction(self, *, write=True):
        mode = "rw" if write else "ro"
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=" + mode, uri=True)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield db

    @contextmanager
    def _dispatch_lock(self):
        import fcntl  # dispatch is supported on local POSIX filesystems
        # a SQLite reservation survives a crash. This separate process-lifetime
        # lock fences reconciliation while a live owner can still send the request
        with self.path.with_name(self.path.name + ".dispatch-lock").open("a+b") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise SessionBusy("another client is dispatching or reconciling this session") from exc
            yield

    def _implementation_matches(self):
        current = _implementation()
        return self._config["implementation"] == current and (
            "build_specs" not in self._config or self._config["build_contract_sha256"] ==
            _build_contract_sha256())

    @staticmethod
    def _pending_attempt(db):
        pending = db.execute("SELECT request FROM attempts WHERE state='issued'").fetchone()
        if pending:
            raise UnresolvedAttempt(TrialRequest(**json.loads(pending["request"])))

    @staticmethod
    def _pending_build(db):
        pending = db.execute("SELECT request FROM builds WHERE state='issued'").fetchone()
        if pending:
            raise UnresolvedBuild(BuildRequest(**json.loads(pending["request"])))

    def _proposal(self, db, phase):
        c = self._config
        self._pending_attempt(db)
        if "build_specs" in c:
            self._pending_build(db)
        attempts = self._attempts(db)
        _recorded_observations({"config": c, "attempts": attempts, "builds": self._builds(db) or []})
        search = [a for a in attempts if a.get("phase", "search") == "search"]
        if "opening_anchor" in c:
            _replay_opening(c, search, self._pool)
        paid = _paid_search(search)
        if phase == "confirmation":
            if not c.get("confirmation_budget"):
                raise ValueError("no confirmation budget was declared when this session was created")
            if self._search_exhausted(search):
                return None
            if len(paid) != c["budget"]:
                raise ValueError("finish the search before confirming its finalist")
            confirmations = [a for a in attempts if a["phase"] == "confirmation"]
            acquired = self._opening_rows + paid
            if (_account(confirmations, c["confirmation_budget"])["available"] == 0
                    or not any(a["utility"] is not None for a in acquired)):
                return None
        elif len(paid) >= c["budget"] or self._search_exhausted(search):
            return None
        if not self._implementation_matches():
            raise ValueError("restore the recorded implementation before issuing another trial")
        if phase == "confirmation":
            # the first durable request freezes the choice, including if it never launches
            return (confirmations[0]["request"]["candidate_id"] if confirmations else _finalist(acquired)), "frozen-finalist"
        return self._search_choice(search)

    def _search_exhausted(self, search):
        c = self._config
        if c["schema_version"] != 7 or len(_paid_search(search)) >= c["budget"]:
            return False
        if c["policy"] == "fixed-order":
            return _order_position(search) >= len(c["order"])
        used = {row["request"]["candidate_id"] for row in self._opening_rows + _paid_search(search)}
        return len(used | self._opening_excluded | _excluded_search(search)) == len(self._pool.ids)

    def _search_choice(self, search):
        c = self._config
        if c["policy"] == "fixed-order":
            return c["order"][_order_position(search)], "planned"
        acquired = self._opening_rows + _paid_search(search)
        history = [Observation(a["request"]["candidate_id"], a["utility"]) for a in acquired]
        anchor = _opening_anchor_choice(c, history)
        if anchor is not None:
            return anchor
        return self._scored_choice(history, excluded=self._opening_excluded | _excluded_search(search))

    def _scored_choice(self, history, *, excluded=frozenset()):
        config = self._config
        policy = config["policy"]
        if self._opening_rows and sum(row["utility"] is not None for row in self._opening_rows) < MIN_MODEL_OBSERVATIONS:
            policy = "coverage"
        return propose(self._pool, history, policy, config["seed"],
                       frozen_count=len(self._opening_rows) or MIN_MODEL_OBSERVATIONS, mutation_space=self._mutation,
                       excluded=excluded, settings=self._settings)

    def _new_build(self, db, key, reason):
        c, specification = self._config, self._config["build_specs"][key]
        request = BuildRequest(uuid.uuid4().hex, key, specification["sha256"], specification["uri"],
                               c["workload_id"], c["protocol_id"])
        db.execute("INSERT INTO builds (id,candidate_id,request,proposal,state) VALUES (?,?,?,?,'issued')",
                   (request.build_id, key, _json(asdict(request)), reason))
        return request

    @staticmethod
    def _build_outcome(row):
        return _decode_build_outcome(row["state"], json.loads(row["outcome"]))

    def _insert_attempt(self, db, key, reason, phase, deployment, build_id=None):
        c = self._config
        request = TrialRequest(uuid.uuid4().hex, key, deployment["sha256"], deployment["uri"],
                               c["workload_id"], c["protocol_id"])
        if "build_specs" in c:
            db.execute("INSERT INTO attempts (id,request,proposal,state,phase,build_id) VALUES (?,?,?,'issued',?,?)",
                       (request.attempt_id, _json(asdict(request)), reason, phase, build_id))
        else:
            db.execute("INSERT INTO attempts (id,request,proposal,state) VALUES (?,?,?,'issued')",
                       (request.attempt_id, _json(asdict(request)), reason))
            if phase == "confirmation":
                db.execute("UPDATE attempts SET phase=? WHERE id=?", (phase, request.attempt_id))
        return request

    def _issue(self, phase, builder=None):
        c = self._config
        build_request = None
        with self._transaction() as db:
            proposal = self._proposal(db, phase)
            if proposal is None:
                return None
            key, reason = proposal
            if "build_specs" not in c:
                return self._insert_attempt(db, key, reason, phase, c["deployments"][key])
            if builder is None:
                raise ValueError("a lazy session requires its deployment builder before target issuance")
            shared = self._opening_builds.get(key) if phase == "confirmation" else None
            built = db.execute("SELECT * FROM builds WHERE candidate_id=? ORDER BY rowid DESC LIMIT 1", (key,)).fetchone()
            if c["schema_version"] == 7 and phase == "confirmation" and shared is None:
                selected = next(row["build_id"] for row in self._attempts(db) if row["phase"] == "search"
                                and row["utility"] is not None and row["request"]["candidate_id"] == key)
                built = db.execute("SELECT * FROM builds WHERE id=?", (selected,)).fetchone()
            if shared is not None:
                outcome = shared
            elif built is None:
                build_request = self._new_build(db, key, reason)
            elif built["state"] == "failed":
                raise BuildFailed(self._build_outcome(built))
            else:
                outcome = self._build_outcome(built)
        # the outer dispatch lock spans this committed build reservation, its
        # external invocation, manifest validation and later physical settlement
        if build_request is not None:
            outcome = builder.build(build_request)
            self._check_build_reply(outcome, build_request)
            if isinstance(outcome, BuildResult):
                self._validate_build(builder, outcome)
            self._record_build(outcome, expected=build_request)
            if isinstance(outcome, BuildFailure):
                raise BuildFailed(outcome)
        else:
            self._validate_build(builder, outcome)
        with self._transaction() as db:
            self._pending_attempt(db)
            self._pending_build(db)
            if not self._implementation_matches():
                raise ValueError("restore the recorded implementation before issuing another trial")
            request = self._insert_attempt(db, key, reason, phase,
                                        {"sha256": outcome.artifact_sha256, "uri": outcome.artifact_uri},
                                        outcome.request.build_id)
            if c["schema_version"] == 7 and phase == "search":
                claims = _opening_claims(c)
                claims.update(_claim_deployments(self._attempts(db), _recorded_builds(c, self._builds(db))))
                original = claims.get(outcome.effective_deployment_id)
                if original is not None:
                    db.execute("UPDATE attempts SET state='equivalent',outcome=? WHERE id=?",
                               (_json({"equivalent_to": original}), request.attempt_id))
                    return _EQUIVALENT
            return request

    def run_next(self, runner: BenchmarkRunner, *, builder: DeploymentBuilder | None = None):
        """Spend one target attempt or return None when the budget or search space is exhausted."""
        return self._run(runner, "search", builder)

    def run_confirmation(self, runner: BenchmarkRunner, *, builder: DeploymentBuilder | None = None):
        """Repeat the frozen finalist within the separate allowance declared at creation."""
        return self._run(runner, "confirmation", builder)

    def _run(self, runner, phase, builder):
        with self._dispatch_lock():
            request = self._issue(phase, builder)
            while request is _EQUIVALENT:
                request = self._issue(phase, builder)
            if request is None:
                return None
            try:
                result = runner.measure(request)
            except TargetUnavailable as exc:
                self._unlaunched(request, str(exc) or "runner unavailable before launch")
                raise
            if not isinstance(result, (TrialResult, FailedTrial)):
                raise ValueError("runner did not return a measurement or a recorded failure")
            if result.request != request:
                raise ValueError("runner returned a result for a different issued trial request")
            _, exclusion = self._record(result)
            expected = self._config["environment_id"]
            if exclusion == "environment_mismatch":
                raise ValueError(f"attempt {request.attempt_id} charged without a training label because it "
                                 f"ran in {result.environment_id!r}, expected {expected!r}")
            if exclusion in ("reused_evidence", "reused_source_evidence"):
                raise ValueError(f"attempt {request.attempt_id} charged without a label because it reused an evidence URI")
            return result

    def _require_lazy(self):
        if "build_specs" not in self._config:
            raise ValueError("this journal has completed deployments, not lazy build specifications")

    @staticmethod
    def _check_build_reply(outcome, expected):
        if not isinstance(outcome, (BuildResult, BuildFailure)):
            raise ValueError("builder did not return a deployment or a recorded build failure")
        if outcome.request != expected:
            raise ValueError("builder returned an outcome for a different issued build request")

    @staticmethod
    def _validate_build(builder, outcome):
        if builder.validate(outcome) is not None:
            raise ValueError("builder validation must return None on success or raise before target issuance")

    def _record_build(self, outcome, *, expected=None):
        self._require_lazy()
        if not isinstance(outcome, (BuildResult, BuildFailure)):
            raise ValueError("builder did not return a deployment or a recorded build failure")
        if expected is not None and outcome.request != expected:
            raise ValueError("builder returned an outcome for a different issued build request")
        with self._transaction() as db:
            row = db.execute("SELECT * FROM builds WHERE id=?", (outcome.request.build_id,)).fetchone()
            if row is None or json.loads(row["request"]) != asdict(outcome.request):
                raise ValueError("build outcome does not match an issued build request")
            state = "result" if isinstance(outcome, BuildResult) else "failed"
            payload = asdict(outcome)
            if self._config["schema_version"] != 7 and self._config["build_contract_sha256"] != _build_contract_sha256():
                payload.pop("effective_deployment_id", None)
            if outcome.host_seconds is not None:
                payload["host_seconds"] = float(outcome.host_seconds)
            if row["state"] != "issued":
                self._check_duplicate(row, state, payload)
                return outcome
            if self._config["schema_version"] == 7:
                if isinstance(outcome, BuildResult) and not isinstance(outcome, IdentifiedBuildResult):
                    raise ValueError("deduplicated search requires an identified deployment")
                if isinstance(outcome, IdentifiedBuildResult):
                    builds = _recorded_builds(self._config, self._builds(db), allow_pending=True)
                    _validate_manifest_identities(self._config, [*builds.values(), outcome])
            elif isinstance(outcome, BuildResult) and any(
                json.loads(other["outcome"])["artifact_sha256"] == outcome.artifact_sha256
                for other in db.execute("SELECT outcome FROM builds WHERE state='result' AND candidate_id!=?",
                                        (outcome.request.candidate_id,))
            ):
                raise ValueError("different candidates resolved to the same deployment. Deduplicate the catalog")
            db.execute("UPDATE builds SET state=?,outcome=? WHERE id=?", (state, _json(payload), row["id"]))
        return outcome

    def recover_build(self, builder: DeploymentBuilder):
        """Explicitly inspect an interrupted build's receipt without rebuilding."""
        self._require_lazy()
        with self._dispatch_lock():
            with self._transaction(write=False) as db:
                self._pending_attempt(db)
                row = db.execute("SELECT request FROM builds WHERE state='issued'").fetchone()
                if row is None:
                    return None
                request = BuildRequest(**json.loads(row["request"]))
            outcome = builder.recover(request)
            if outcome is None:
                raise UnresolvedBuild(request)
            self._check_build_reply(outcome, request)
            if isinstance(outcome, BuildResult):
                self._validate_build(builder, outcome)
            return self._record_build(outcome, expected=request)

    def record(self, result: TrialResult | FailedTrial):
        """Settle a known launched attempt, including a late result after restart."""
        with self._dispatch_lock():
            observation, _ = self._record(result)
            return observation

    def _record(self, result):
        if not isinstance(result, (TrialResult, FailedTrial)):
            raise ValueError("expected a measurement or a recorded failure")
        with self._transaction() as db:
            row = self._lookup(db, result.request)
            state = "failed" if isinstance(result, FailedTrial) else "result"
            payload = asdict(result)
            payload["target_runs"] = int(result.target_runs)
            payload["target_seconds"] = float(result.target_seconds)
            if isinstance(result, TrialResult):
                # missing and nonfinite metrics remain distinguishable in standards-compliant JSON
                for key in ("throughput_pps", "loss_fraction", "p99_latency_us"):
                    if payload[key] is not None:
                        value = float(payload[key])
                        payload[key] = value if math.isfinite(value) else str(value)
            if row["state"] != "issued":
                self._check_duplicate(row, state, payload)
                return Observation(result.request.candidate_id, row["utility"]), None
            exclusion = None
            if result.environment_id != self._config["environment_id"]:
                exclusion = "environment_mismatch"
            elif result.evidence_uri in _prior_evidence(self._config):
                exclusion = "reused_source_evidence"
            elif any(
                json.loads(r[0])["evidence_uri"] == result.evidence_uri
                for r in db.execute("SELECT outcome FROM attempts WHERE state IN ('result','failed')")
            ):
                exclusion = "reused_evidence"
            if exclusion is None:
                if not self._implementation_matches():
                    raise ValueError("restore the recorded implementation before deriving a target label")
                obs = target_observation(result, expected_request=TrialRequest(**json.loads(row["request"])),
                                         environment_id=self._config["environment_id"], max_loss=self._config["max_loss"])
            else:
                # the full request matches the journal. Its launch still consumed target resources
                obs = Observation(result.request.candidate_id, None)
            if exclusion:
                db.execute("UPDATE attempts SET exclusion_reason=? WHERE id=?", (exclusion, row["id"]))
            self._settle(db, row, state, payload, float(obs.utility) if obs.utility is not None else None)
        return obs, exclusion

    def confirm_unlaunched(self, request, evidence):
        """Release only with evidence that this request did not and cannot still launch."""
        with self._dispatch_lock():
            self._unlaunched(request, evidence)

    def _unlaunched(self, request, evidence):
        if not _text(evidence):
            raise ValueError("record the evidence that the request did not launch")
        with self._transaction() as db:
            row = self._lookup(db, request)
            outcome = {"evidence": evidence}
            if row["state"] != "issued":
                self._check_duplicate(row, "unlaunched", outcome)
                return
            self._settle(db, row, "unlaunched", outcome, None)

    @staticmethod
    def _lookup(db, request):
        row = db.execute("SELECT * FROM attempts WHERE id=?", (request.attempt_id,)).fetchone()
        if not row or json.loads(row["request"]) != asdict(request):
            raise ValueError("result does not match an issued trial request")
        return row

    @staticmethod
    def _check_duplicate(row, state, outcome):
        if row["state"] != state or json.loads(row["outcome"]) != outcome:
            raise ValueError("conflicting settlement for an already resolved attempt")

    @staticmethod
    def _settle(db, row, state, outcome, utility):
        db.execute("UPDATE attempts SET state=?,outcome=?,utility=? WHERE id=?",
                   (state, _json(outcome), utility, row["id"]))

    def _attempts(self, db):
        attempts = []
        for row in db.execute("SELECT * FROM attempts ORDER BY rowid"):
            outcome = json.loads(row["outcome"]) if row["outcome"] else None
            attempt = dict(request=json.loads(row["request"]), proposal=row["proposal"], state=row["state"],
                           outcome=outcome, utility=row["utility"])
            if row["id"] != attempt["request"]["attempt_id"]:
                raise ValueError("stored attempt SQL identity differs from its request")
            attempt["phase"] = row["phase"]
            exclusion = row["exclusion_reason"]
            if exclusion:
                attempt["exclusion_reason"] = exclusion
            if "build_specs" in self._config:
                attempt["build_id"] = row["build_id"]
            attempts.append(attempt)
        return attempts

    def _builds(self, db):
        if "build_specs" not in self._config:
            return None
        builds = []
        for row in db.execute("SELECT * FROM builds ORDER BY rowid"):
            request = json.loads(row["request"])
            if row["id"] != request["build_id"] or row["candidate_id"] != request["candidate_id"]:
                raise ValueError("stored build SQL identity/candidate differs from its request")
            builds.append(dict(request=request, proposal=row["proposal"], state=row["state"],
                outcome=json.loads(row["outcome"]) if row["outcome"] else None))
        return builds

    def status(self):
        """Report search accounting at top level and confirmation accounting separately."""
        c = self._config
        with self._transaction(write=False) as db:
            attempts = self._attempts(db)
            builds = self._builds(db)
        search = [a for a in attempts if a.get("phase", "search") == "search"]
        status = {"config": deepcopy(c), "attempts": attempts, **_account(search, c["budget"])}
        exhausted = self._search_exhausted(search)
        if c["schema_version"] == 7:
            status.update(search_exhausted=exhausted, equivalent_proposals=sum(r["state"] == "equivalent" for r in search))
        if self._opening_rows:
            status["opening_cost"] = _account(self._opening_rows, len(self._opening_rows))
        if builds is not None:
            settled = [row for row in builds if row["state"] != "issued"]
            status["builds"] = builds
            status["build_cost"] = {
                "requests": len(builds), "completed": sum(row["state"] == "result" for row in builds),
                "failed": sum(row["state"] == "failed" for row in builds),
                "unresolved": len(builds) - len(settled),
                "cache_hits": sum(row["state"] == "result" and row["outcome"]["cache_hit"] for row in settled),
                "known_host_seconds": sum(row["outcome"]["host_seconds"] for row in settled
                                          if row["outcome"]["host_seconds"] is not None),
                "unknown_cost_builds": sum(row["outcome"] is None or row["outcome"]["host_seconds"] is None
                                           for row in builds),
            }
        if c.get("confirmation_budget", 0) > 0:
            repeats = [a for a in attempts if a["phase"] == "confirmation"]
            eligible = sum(a["utility"] is not None for a in repeats)
            account = _account(repeats, c["confirmation_budget"])
            finalist = repeats[0]["request"]["candidate_id"] if repeats else None
            if exhausted:
                state = "search_exhausted"
            elif status["charged"] < c["budget"]:
                state = "awaiting_search"
            elif not repeats:
                state = "ready" if _finalist(self._opening_rows + search) is not None else "no_eligible_finalist"
            elif account["charged"] < account["budget"]:
                state = "in_progress"
            else:
                state = "confirmed" if eligible == account["budget"] else "rejected"
            status["confirmation"] = dict(account, state=state, eligible=eligible, finalist_id=finalist)
        return status

    def confirmed_winner(self, *, catalog, deployments=None, workload_id, protocol_id, environment_id, max_loss,
                         build_specs=None):
        """Retrieve a deployment only for an exact scope and a fully eligible confirmation."""
        scope = dict(workload_id=workload_id, protocol_id=protocol_id, environment_id=environment_id, max_loss=max_loss)
        references_match = (deployments is None and build_specs == self._config["build_specs"]
                            if "build_specs" in self._config else
                            build_specs is None and deployments == self._config["deployments"])
        if (type(max_loss) not in (float, int) or any(self._config[k] != v for k, v in scope.items())
                or _catalog_digest(catalog) != self._config["catalog_json_sha256"]
                or not references_match):
            raise ValueError("requested scope differs from the recorded confirmation")
        status = self.status()
        confirmation = status.get("confirmation")
        if not confirmation or confirmation["state"] != "confirmed":
            return None
        if self._config["implementation"]["contract_sha256"] != _implementation()["contract_sha256"]:
            raise ValueError("the measurement contract changed. Use the recorded implementation")
        _recorded_observations(status)
        if status["charged"] != self._config["budget"] or confirmation["charged"] != confirmation["budget"]:
            raise ValueError("recorded search or confirmation differs from its declared budget")
        candidate = confirmation["finalist_id"]
        search = self._opening_rows + [a for a in status["attempts"] if a["phase"] == "search"]
        if (candidate != _finalist(search) or any(
            a["request"]["candidate_id"] != candidate
            for a in status["attempts"] if a["phase"] == "confirmation"
        )):
            raise ValueError("recorded confirmation differs from its frozen finalist")
        evidence = [a for a in status["attempts"] if a["phase"] == "confirmation" and a["state"] == "result"]
        if "build_specs" in self._config:
            # confirmation always reuses the immutable successful resolution
            request = evidence[0]["request"]
            deployment = {"sha256": request["artifact_sha256"], "uri": request["artifact_uri"]}
            if any(row["build_id"] != evidence[0]["build_id"] or
                   (row["request"]["artifact_sha256"], row["request"]["artifact_uri"]) !=
                   (deployment["sha256"], deployment["uri"]) for row in evidence):
                raise ValueError("confirmation changed its resolved deployment")
        else:
            deployment = self._config["deployments"][candidate]
        search_rates = [a["utility"] for a in search if a["request"]["candidate_id"] == candidate
                        and a["utility"] is not None]
        result = dict(scope, candidate_id=candidate, artifact_sha256=deployment["sha256"], artifact_uri=deployment["uri"],
                    catalog_json_sha256=self._config["catalog_json_sha256"],
                    search_median_throughput_pps=median(search_rates),
                    confirmed_throughput_pps=median(a["utility"] for a in evidence), evidence=evidence,
                    search_cost={k: status[k] for k in ("charged", "physical_runs", "target_seconds")},
                    confirmation_cost={k: confirmation[k] for k in ("charged", "physical_runs", "target_seconds")})
        if "build_specs" in self._config:
            result.update(build_id=evidence[0]["build_id"], build_cost=status["build_cost"])
        if "opening_cost" in status:
            result["opening_cost"] = status["opening_cost"]
        return result
