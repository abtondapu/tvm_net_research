"""Bind model, coverage and compiler comparisons to trial journals."""

from dataclasses import asdict
import json
import re
from pathlib import Path

from search import mutations
from search.session import TrialSession, _catalog_digest, _finalist, _recorded_observations


KINDS = {"model": set(mutations.POLICIES), "non-model": {"coverage"},
         "compiler-choice": {"fixed-order"}, "compiler-shortlist": {"fixed-order"}}
SCOPE_FIELDS = ("workload_id", "protocol_id", "environment_id", "max_loss")
ACCOUNT_FIELDS = ("budget", "charged", "reserved", "available", "physical_runs", "target_seconds")
SHARED_OPENING_POLICIES = {"coverage", *mutations.POLICIES}
COMPILER_ORDERS = {"compiler-choice", "compiler-shortlist"}


def _method_budget(method, budget, opening=None):
    if method["kind"] == "compiler-choice":
        return 1
    if method["kind"] == "compiler-shortlist":
        return method["trials"]
    return budget - (opening["budget"] if opening else 0)


def _compiler_opening_anchor(methods, source_config, catalog):
    anchor = source_config.get("opening_anchor")
    if anchor is not None:
        if source_config["catalog_json_sha256"] != _catalog_digest(catalog) or not any(
                method["kind"] == "compiler-choice" and method["order"] == [anchor["candidate_id"]]
                and all(method["provenance"][key] == anchor[key] for key in ("source_uri", "source_sha256"))
                for method in methods.values()):
            raise ValueError("the opening anchor must match the base catalog and a declared compiler-choice receipt")
    return anchor


def _methods(methods, catalog, budget, deduplicate_deployments=False):
    if not isinstance(methods, dict) or len(methods) < 2:
        raise ValueError("a comparison requires at least two named methods")
    candidate_ids = {row["id"] for row in catalog["candidates"]}
    for name, method in methods.items():
        if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", name):
            raise ValueError("method names must be short lowercase file-safe labels")
        if not isinstance(method, dict) or set(method) not in (
                {"kind", "policy", "seed", "provenance"},
                {"kind", "policy", "seed", "provenance", "order"},
                {"kind", "policy", "seed", "provenance", "order", "trials"}):
            raise ValueError("each method needs kind, policy, seed and provenance, plus its declared fixed order when applicable")
        if method["kind"] not in KINDS or method["policy"] not in KINDS[method["kind"]]:
            raise ValueError("unsupported comparison method kind or policy")
        if ("trials" in method) != (method["kind"] == "compiler-shortlist"):
            raise ValueError("a compiler shortlist must declare its paid trial count")
        if type(method["seed"]) is not int or method["seed"] < 0:
            raise ValueError("method seeds must be nonnegative integers")
        provenance = method["provenance"]
        if (not isinstance(provenance, dict) or not isinstance(provenance.get("description"), str)
                or not provenance["description"].strip() or provenance.get("target_outcomes_used") is not False):
            raise ValueError("declare method provenance and target_outcomes_used=false before collection")
        if method["kind"] in COMPILER_ORDERS:
            source_uri, digest = provenance.get("source_uri"), provenance.get("source_sha256")
            if (not isinstance(source_uri, str) or not source_uri.strip() or not isinstance(digest, str)
                    or not re.fullmatch(r"[0-9a-f]{64}", digest)):
                raise ValueError("a compiler choice needs the source_uri and SHA-256 of its selection output")
            order = method.get("order")
            if method["kind"] == "compiler-choice":
                if not isinstance(order, list) or len(order) != 1 or not isinstance(order[0], str) or order[0] not in candidate_ids:
                    raise ValueError("a compiler choice must nominate one admitted catalog candidate")
            else:
                trials = method["trials"]
                if (type(trials) is not int or not 2 <= trials <= budget
                        or not isinstance(order, list) or len(order) < trials
                        or (not deduplicate_deployments and len(order) != trials)
                        or any(not isinstance(key, str) or key not in candidate_ids for key in order)
                        or len(set(order)) != len(order)):
                    raise ValueError("a compiler shortlist needs a paid budget and a distinct ranked catalog order")
        elif "order" in method:
            raise ValueError("only fixed-order methods accept an external order")
    if len({method["seed"] for method in methods.values()}) != 1:
        raise ValueError("paired comparison methods must use the same recorded seed")
    if any(method["policy"] in mutations.POLICIES for method in methods.values()):
        from compiler.nfchain import pipeline_moves
        if (catalog.get("policy") in pipeline_moves.POLICIES
                and catalog.get("legal_moves") != pipeline_moves.search_catalog(catalog)["legal_moves"]):
            raise ValueError("NFChain comparison requires the compiler-derived legal moves for its catalog")


def _journal_inputs(catalog, method):
    design = catalog["comparison_design"]
    deployments, build_specs = design["deployments"], design["build_specs"]
    if design.get("compiler_order_subset") and method["kind"] in COMPILER_ORDERS:
        keys = set(method["order"])
        catalog = {**catalog, "reference_id": method["order"][0],
                   "candidates": [row for row in catalog["candidates"] if row["id"] in keys]}
        if deployments is not None:
            deployments = {key: deployments[key] for key in method["order"]}
        if build_specs is not None:
            build_specs = {key: build_specs[key] for key in method["order"]}
    return catalog, deployments, build_specs


def create(directory, catalog, deployments=None, *, workload_id, protocol_id, environment_id,
           max_loss, budget, confirmation_budget, methods, opening_session, search_settings, build_specs=None,
           deduplicate_deployments=False):
    """Create new journals after freezing their shared design without running measurements."""
    if type(confirmation_budget) is not int or confirmation_budget < 1:
        raise ValueError("a comparison requires a positive separate confirmation allowance")
    if type(budget) is not int or budget < 1:
        raise ValueError("a comparison requires a positive search allowance")
    if "comparison_design" in catalog:
        raise ValueError("comparison_design is reserved for this binding")
    _methods(methods, catalog, budget, deduplicate_deployments)
    if type(deduplicate_deployments) is not bool or (deduplicate_deployments and build_specs is None):
        raise ValueError("deployment deduplication requires lazy cold comparison arms")
    scope = dict(workload_id=workload_id, protocol_id=protocol_id,
                 environment_id=environment_id, max_loss=max_loss)
    design = dict(scope=scope, budget=budget, confirmation_budget=confirmation_budget, search_settings=asdict(search_settings),
                  methods=methods, deployments=deployments, build_specs=build_specs)
    if any(method["kind"] in COMPILER_ORDERS for method in methods.values()):
        design["compiler_order_subset"] = True
    policies = [m["policy"] for m in methods.values() if m["kind"] not in COMPILER_ORDERS]
    if len(policies) < 2 or any(policy not in SHARED_OPENING_POLICIES for policy in policies):
        raise ValueError("shared opening requires a common feature catalog and cold comparison methods")
    source = TrialSession(opening_session)
    snapshot = source.status()
    if budget <= snapshot["budget"]:
        raise ValueError("comparison needs a positive post-opening allowance")
    opening = {"path": str(source.path),
               "sha256": _catalog_digest({"uri": source.path.as_uri(), "journal": snapshot}),
               **{field: snapshot[field] for field in ACCOUNT_FIELDS}}
    anchor = _compiler_opening_anchor(methods, snapshot["config"], catalog)
    if anchor is not None:
        opening["compiler_anchor"] = anchor
    design["opening"] = opening
    if deduplicate_deployments:
        design["deduplicate_deployments"] = True
    # bind the complete comparison through the journal's existing catalog digest
    # changing a method declaration after collection changes every catalog hash
    bound_catalog = {**catalog, "comparison_design": design}
    binding = json.loads(json.dumps({"schema_version": 8,
                                    "kind": "alkali-comparison-binding",
                                    "catalog": bound_catalog}, allow_nan=False))
    design = binding["catalog"]["comparison_design"]
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=False)
    config_pins = {}
    for name, method in design["methods"].items():
        journal_catalog, method_deployments, method_specs = _journal_inputs(binding["catalog"], method)
        session = TrialSession.create(directory / (name + ".sqlite"), journal_catalog, method_deployments,
                                      **design["scope"], budget=_method_budget(method, budget, opening),
                                      confirmation_budget=confirmation_budget,
                                      policy=method["policy"], seed=method["seed"], order=method.get("order"),
                                      build_specs=method_specs,
                                      opening_session=(None if method["kind"] in COMPILER_ORDERS else opening["path"]),
                                      search_settings=search_settings,
                                      deduplicate_deployments=deduplicate_deployments)
        config_pins[name] = _catalog_digest(session.status()["config"])
    binding["session_config_sha256"] = config_pins
    pending = directory / "binding.tmp"
    pending.write_text(json.dumps(binding, separators=(",", ":"), allow_nan=False) + "\n")
    pending.replace(directory / "binding.json")
    return ComparisonSession(directory)


class ComparisonSession:
    """Reopen bound journals without replacing their issuance or recovery semantics."""

    def __init__(self, directory):
        self.directory = Path(directory)
        self._binding = json.loads((self.directory / "binding.json").read_text())
        if (self._binding.get("schema_version") != 8
                or self._binding.get("kind") != "alkali-comparison-binding"):
            raise ValueError("unsupported comparison binding")
        self.catalog = self._binding["catalog"]
        self.design = self.catalog["comparison_design"]
        deduplicate = self.design.get("deduplicate_deployments", False)
        if type(deduplicate) is not bool:
            raise ValueError("invalid comparison deployment deduplication mode")
        _methods(self.design["methods"], self.catalog, self.design["budget"], deduplicate)
        if set(self.design["scope"]) != set(SCOPE_FIELDS):
            raise ValueError("comparison scope changed")
        if set(self._binding["session_config_sha256"]) != set(self.design["methods"]):
            raise ValueError("comparison method set changed")
        self._journal_inputs = {name: _journal_inputs(self.catalog, method)
                                for name, method in self.design["methods"].items()}

    def _check(self, name, config):
        design, method = self.design, self.design["methods"][name]
        catalog, deployments, build_specs = self._journal_inputs[name]
        opening = design["opening"]
        expected_opening = None if method["kind"] in COMPILER_ORDERS else opening["sha256"]
        expected_space = mutations.describe(catalog) if method["policy"] in mutations.POLICIES else None
        expected_settings = design["search_settings"] if expected_space is not None else None
        if (_catalog_digest(config) != self._binding["session_config_sha256"][name]
                or config["catalog_json_sha256"] != _catalog_digest(catalog)
                or _catalog_digest(config["candidates"]) != _catalog_digest(
                    [{"id": row["id"], "features": row["features"]} for row in catalog["candidates"]])
                or config["feature_names"] != catalog["feature_names"]
                or config["reference_id"] != catalog["reference_id"]
                or any(config.get(key) != value for key, value in design["scope"].items())
                or config["budget"] != _method_budget(method, design["budget"], opening)
                or config.get("opening_sha256") != expected_opening
                or config.get("mutation_space") != expected_space
                or config.get("search_settings") != expected_settings
                or config["confirmation_budget"] != design["confirmation_budget"]
                or config["policy"] != method["policy"] or config["seed"] != method["seed"]
                or config["order"] != method.get("order")
                or (config["schema_version"] == 7) != design.get("deduplicate_deployments", False)
                or config.get("deployments") != deployments
                or config.get("build_specs") != build_specs):
            raise ValueError(f"comparison {name} differs from the frozen journal configuration")
        if (expected_opening is not None and _compiler_opening_anchor(
                design["methods"], config["opening"]["journal"]["config"],
                {key: value for key, value in self.catalog.items() if key != "comparison_design"})
                != opening.get("compiler_anchor")):
            raise ValueError("comparison opening differs from its frozen compiler anchor")

    def session(self, name):
        if name not in self.design["methods"]:
            raise ValueError("unknown comparison method")
        session = TrialSession(self.directory / (name + ".sqlite"))
        self._check(name, session.status()["config"])
        return session

    def opening_journal(self):
        opening = self.design["opening"]
        source = TrialSession(opening["path"])
        journal = source.status()
        if _catalog_digest({"uri": source.path.as_uri(), "journal": journal}) != opening["sha256"]:
            raise ValueError("the shared opening changed after binding")
        return journal

    def status(self):
        """Validate all settled records before exposing completed comparison results."""
        return self.validated_snapshot()["report"]

    def validated_snapshot(self):
        """Return the exact validated rows with the existing comparison readback.

        Consumers must score these snapshots rather than rereading mutable journals
        after validation. Each journal is read in its existing SQLite transaction.
        """
        journals = {}
        methods, results, seen_attempts, seen_evidence = {}, {}, set(), {}
        opening_journal = self.opening_journal()
        shared_opening = {**self.design["opening"], "build_cost": opening_journal.get("build_cost")}
        for row in opening_journal["attempts"]:
            seen_attempts.add(row["request"]["attempt_id"])
            if row["state"] in ("result", "failed"):
                seen_evidence[row["outcome"]["evidence_uri"]] = None
        for name, method in self.design["methods"].items():
            session = TrialSession(self.directory / (name + ".sqlite"))
            journal = session.status()
            self._check(name, journal["config"])
            budget = journal["config"]["budget"]
            compiler_order = method["kind"] in COMPILER_ORDERS
            opening = session._opening_rows
            if not session._implementation_matches():
                raise ValueError("restore the recorded implementation before validating comparison acquisition histories")
            _recorded_observations(journal, allow_pending=True)
            search, paid_search, confirming = [], [], False
            for row in journal["attempts"]:
                attempt_id = row["request"]["attempt_id"]
                if attempt_id in seen_attempts:
                    raise ValueError("comparison reuses an attempt ID")
                seen_attempts.add(attempt_id)
                if row["state"] in ("result", "failed"):
                    uri = row["outcome"]["evidence_uri"]
                    if uri in seen_evidence and seen_evidence[uri] != name:
                        raise ValueError("comparison reuses evidence across methods")
                    seen_evidence[uri] = name
                if row["phase"] == "search":
                    if confirming or len(paid_search) >= budget or session._search_exhausted(search):
                        raise ValueError("search attempts exceed or follow the frozen search phase")
                    if (not compiler_order and not paid_search and not opening
                            and row["request"]["candidate_id"] != self.catalog["reference_id"]):
                        raise ValueError("comparison search does not start with its paid reference")
                    expected = session._search_choice(search)
                    if (row["request"]["candidate_id"], row["proposal"]) != expected:
                        raise ValueError("recorded search differs from its declared acquisition policy or fixed order")
                    if row["state"] in ("result", "failed"):
                        paid_search.append(row)
                    search.append(row)
                else:
                    confirming = True
                    if (len(paid_search) != budget
                            or row["request"]["candidate_id"] != _finalist(opening + paid_search)
                            or row["proposal"] != "frozen-finalist"):
                        raise ValueError("confirmation differs from the completed search finalist")
            if journal["config"]["schema_version"] == 7:
                for row in journal["builds"]:
                    if row["state"] != "issued":
                        continue
                    if (confirming or len(paid_search) >= budget or session._search_exhausted(search)
                            or (row["request"]["candidate_id"], row["proposal"]) != session._search_choice(search)):
                        raise ValueError("pending build differs from the next admissible search proposal")
            confirmation = journal["confirmation"]
            if (journal["charged"] > budget
                    or confirmation["charged"] > self.design["confirmation_budget"]):
                raise ValueError("comparison exceeds a frozen allowance")
            pending = any(r["state"] == "issued" for r in journal["attempts"])
            pending |= bool(journal.get("build_cost", {}).get("unresolved", 0))
            state = confirmation["state"]
            terminal = not pending and state in ("confirmed", "rejected", "no_eligible_finalist", "search_exhausted")
            catalog, deployments, build_specs = self._journal_inputs[name]
            lookup = dict(catalog=catalog, **self.design["scope"], deployments=deployments, build_specs=build_specs)
            winner = session.confirmed_winner(**lookup) if terminal and state == "confirmed" else None
            methods[name] = {"kind": method["kind"], "policy": method["policy"],
                             "seed": method["seed"], "provenance": method["provenance"],
                             "state": state, "terminal": terminal, "pending": pending,
                             "search_cost": {k: journal[k] for k in ACCOUNT_FIELDS},
                             "confirmation_cost": {k: confirmation[k] for k in ACCOUNT_FIELDS},
                             "build_cost": journal.get("build_cost"),
                             "build_cost_status": "recorded" if "build_cost" in journal else "not_recorded",
                             "source_history": ("none supplied to automated policy" if method["policy"] != "fixed-order"
                                                else "external order; prior collection cost not recorded, see declared provenance"),
                             "acquisitions": [{"attempt_id": row["request"]["attempt_id"],
                                               "candidate_id": row["request"]["candidate_id"],
                                               "phase": row["phase"], "reason": row["proposal"],
                                               "state": row["state"], "eligible": row["utility"] is not None,
                                               **(row["outcome"] if row["state"] == "equivalent" else {})}
                                              for row in journal["attempts"]]}
            if method["kind"] == "compiler-choice":
                methods[name]["source_history"] = "declared compiler nomination; source provenance is not authenticated"
            elif compiler_order:
                methods[name]["source_history"] = "declared compiler ranking without the shared opening"
            if opening:
                methods[name]["source_history"] = "same measured opening as the other participating arms"
                methods[name]["logical_search"] = {"budget": self.design["budget"],
                                                   "charged": journal["charged"] + len(opening)}
            results[name] = winner
            journals[name] = journal
        complete = all(method["terminal"] for method in methods.values())
        report = {"schema_version": 8, "kind": "alkali-comparison-readback",
                "status": "complete" if complete else "incomplete",
                "catalog_json_sha256": _catalog_digest(self.catalog), "scope": self.design["scope"],
                "methods": methods, "results": results if complete else None, "shared_opening": shared_opening,
                "search_settings": self.design["search_settings"],
                "evaluation": "confirmed finalists only; no independent reference best or validated first-hit estimate"}
        return {"report": report, "journals": journals, "opening": opening_journal}
