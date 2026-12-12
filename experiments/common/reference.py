"""Evaluate recorded search prefixes against a separately paid, frozen reference set.

This consumer launches no measurements. Collection uses the existing fixed-order
TrialSession with declared external provenance. Consistency checks validate the
records without establishing physical independence. Unmeasured candidates remain unknown, never inferred losses.
"""

from collections import Counter
from contextlib import ExitStack
import json
import math
from pathlib import Path
import shutil
from statistics import median
import tempfile

from experiments.common.comparison import ACCOUNT_FIELDS, ComparisonSession
from search.session import TrialSession, _account, _catalog_digest, _finalist, _recorded_observations


DESIGN_FIELD = "independent_prefix_evaluation"
PLAN_COMMITMENT = "prefix_reference_plan_sha256"
PAID = ("result", "failed")
SINGLE_DISPATCH = "single-dispatch-triplet"


def _check_bookends(bookends, ids):
    if (not isinstance(bookends, dict) or set(bookends) != {"candidate_id", "max_drift_fraction"}
            or bookends["candidate_id"] not in ids
            or type(bookends["max_drift_fraction"]) not in (int, float)
            or not 0 < bookends["max_drift_fraction"] < 1):
        raise ValueError("declare one catalog anchor and a bookend drift fraction in (0, 1)")
    return bookends["candidate_id"]


def _plan(plan, ids):
    fields = {"schema_version", "kind", "candidate_ids", "repeats", "order",
              "threshold_fraction", "provenance", "bookends"}
    version = plan.get("schema_version") if isinstance(plan, dict) else None
    if (type(version) is not int or version != 2 or set(plan) != fields
            or plan["kind"] != "alkali-prefix-reference-plan"):
        raise ValueError("expected a bracketed prefix reference plan")
    keys, repeats, order = plan["candidate_ids"], plan["repeats"], plan["order"]
    if (not isinstance(keys, list) or not keys or any(not isinstance(key, str) for key in keys)
            or len(set(keys)) != len(keys) or not set(keys) <= set(ids)
            or type(repeats) is not int or repeats < 1 or not isinstance(order, list)
            or any(not isinstance(key, str) for key in order)):
        raise ValueError("expected a unique catalog reference set with a positive repeat count and explicit order")
    expected = Counter({key: repeats for key in keys})
    anchor = _check_bookends(plan["bookends"], ids)
    if (len(order) != 3 * sum(expected.values()) or Counter(order[1::3]) != expected
            or any(key != anchor for key in order[::3] + order[2::3])):
        raise ValueError("bookends must bracket each declared repeat in the frozen reference order")
    threshold = plan["threshold_fraction"]
    if type(threshold) not in (int, float) or not math.isfinite(threshold) or not 0 < threshold <= 1:
        raise ValueError("threshold_fraction must be finite and in (0, 1]")
    provenance = plan["provenance"]
    if (not isinstance(provenance, dict)
            or any(not isinstance(provenance.get(key), str) or not provenance[key].strip()
                   for key in ("description", "source_uri", "selection_basis"))
            or provenance.get("target_outcomes_used") is not False
            or provenance.get("labels_available_to_search") is not False
            or provenance.get("measurement_kind") != "physical-target"
            or provenance.get("timing_contract") != SINGLE_DISPATCH):
        raise ValueError("declare external selection/collection provenance and withheld labels before collection")
    # JSON round-trip rejects non-serializable or nonfinite extra provenance
    return json.loads(json.dumps(plan, allow_nan=False))


def _bracketed_reference(plan, attempts, complete, *, dispatched_triplets):
    """Qualify each paid candidate repeat against its two adjacent reference attempts."""
    paid = [(index, row) for index, row in enumerate(attempts) if row["state"] in PAID]
    brackets, scales = [], []
    for (first, before), (_, candidate), (last, after) in zip(paid[::3], paid[1::3], paid[2::3]):
        before_rate, rate, after_rate = (row["utility"] for row in (before, candidate, after))
        attempt_ids = tuple(row["request"]["attempt_id"] for row in (before, candidate, after))
        # a proven nonlaunch is free but still interrupts the measurement sequence
        anchors = (before_rate, after_rate)
        drift = (max(anchors) - min(anchors)) / min(anchors) if None not in anchors else None
        interrupted = last - first != 2 or attempt_ids not in dispatched_triplets
        verdict = ("interrupted" if interrupted else "anchor_failed" if drift is None else
                   "drift_excluded" if drift > plan["bookends"]["max_drift_fraction"] else
                   "candidate_failed" if rate is None else "eligible")
        ratio = None
        if verdict == "eligible":
            scale = median(anchors)
            scales.append(scale)
            ratio = rate / scale
        brackets.append(dict(candidate_id=candidate["request"]["candidate_id"], verdict=verdict,
                             attempt_ids=list(attempt_ids),
                             rates_pps=[before_rate, rate, after_rate], drift_fraction=drift,
                             normalized_ratio=ratio))

    scale = median(scales) if scales else None
    charged = Counter(row["request"]["candidate_id"] for _, row in paid[1::3])
    labels = {}
    for key in plan["candidate_ids"]:
        rows = [row for row in brackets if row["candidate_id"] == key]
        ratios = [row["normalized_ratio"] for row in rows if row["verdict"] == "eligible"]
        repeats = plan["repeats"]
        verdict = ("incomplete" if len(rows) < repeats else "eligible" if len(ratios) == repeats else
                   "timing_excluded" if any(row["verdict"] not in ("eligible", "candidate_failed")
                                            for row in rows) else "failed")
        labels[key] = dict(verdict=verdict, planned_repetitions=repeats, charged_repetitions=charged[key],
                           eligible_repetitions=len(ratios), throughput_pps=median(ratios) * scale
                           if complete and verdict == "eligible" else None)
    return labels, {**plan["bookends"], "estimator": "median-adjacent-bookend-ratio", "scale_pps": scale,
                    "brackets": brackets}


def commit_plan(catalog, plan):
    """Bind reference membership before creating the shared opening journal."""
    if {DESIGN_FIELD, PLAN_COMMITMENT, "comparison_design"} & catalog.keys():
        raise ValueError("expected a base catalog without an existing reference or comparison binding")
    validated = _plan(plan, [row["id"] for row in catalog["candidates"]])
    return {**catalog, PLAN_COMMITMENT: _catalog_digest(validated)}


def _checked_deployment_ids(journals):
    effective, seen_builds, receipts = {}, set(), set()
    for journal in journals:
        for row in journal.get("builds", ()):
            build_id = row["request"]["build_id"]
            if build_id in seen_builds:
                raise ValueError("collection reuses a build ID across journals")
            seen_builds.add(build_id)
            outcome = row["outcome"]
            if outcome is None:
                continue
            receipt = outcome["evidence_uri"]
            if receipt in receipts:
                raise ValueError("collection reuses build evidence across requests")
            receipts.add(receipt)
            if "effective_deployment_id" in outcome:
                effective[build_id] = outcome["effective_deployment_id"]
    return effective


def _deployment_identity(attempt, effective):
    if identity := effective.get(attempt.get("build_id")):
        return "effective", identity
    request = attempt["request"]
    return "manifest", request["artifact_sha256"], request["artifact_uri"]


def _reference_catalog(comparison, plan):
    catalog = comparison.catalog
    if DESIGN_FIELD in catalog:
        raise ValueError("independent_prefix_evaluation is reserved for the reference binding")
    if catalog.get(PLAN_COMMITMENT) != _catalog_digest(plan):
        raise ValueError("reference plan differs from the catalog commitment")
    opening = comparison.opening_journal()
    base = {key: value for key, value in catalog.items() if key != "comparison_design"}
    if opening["config"]["catalog_json_sha256"] != _catalog_digest(base):
        raise ValueError("commit reference membership to the catalog before the shared opening")
    return {**catalog, DESIGN_FIELD: {"plan": plan,
            "comparison_binding_sha256": _catalog_digest(comparison._binding)}}


def freeze(directory, comparison_directory, plan):
    """Freeze the plan and create the reference journal before issuing comparison trials."""
    comparison = ComparisonSession(comparison_directory)
    plan = _plan(plan, [row["id"] for row in comparison.catalog["candidates"]])
    catalog = _reference_catalog(comparison, plan)
    directory = Path(directory).resolve()
    with ExitStack() as locks:
        # existing dispatch locks prevent a legitimate issuer from racing the
        # prospective empty-journal check and publication of the reference plan
        for name in sorted(comparison.design["methods"]):
            locks.enter_context(comparison.session(name)._dispatch_lock())
        snapshot = comparison.validated_snapshot()
        if any(journal["attempts"] or journal.get("builds")
               for journal in snapshot["journals"].values()):
            raise ValueError("freeze reference selection before any comparison attempt or build")
        if directory.exists():
            raise FileExistsError(f"reference directory {directory} already exists")
        directory.parent.mkdir(parents=True, exist_ok=True)
        pending = Path(tempfile.mkdtemp(prefix=".prefix-reference-", dir=directory.parent))
        try:
            design = comparison.design
            session = TrialSession.create(pending / "reference.sqlite", catalog, design["deployments"],
                **design["scope"], build_specs=design["build_specs"], policy="fixed-order", seed=0,
                budget=len(plan["order"]), order=plan["order"])
            binding = {"schema_version": 2, "kind": "alkali-prefix-evaluation-binding",
                       "comparison_directory": str(comparison.directory.resolve()),
                       "comparison_sha256": _catalog_digest(comparison._binding), "plan": plan,
                       "reference_config_sha256": _catalog_digest(session.status()["config"])}
            (pending / "binding.json").write_text(json.dumps(binding, indent=2, allow_nan=False) + "\n")
            pending.rename(directory)
        except BaseException:
            shutil.rmtree(pending)
            raise
    return PrefixEvaluation(directory)


def _event(flags, evaluable):
    """Keep missing coverage separate from ordinary right censoring."""
    known = next((i for i, flag in enumerate(flags, 1) if flag is True), None)
    unknown = [i for i, flag in enumerate(flags, 1) if flag is None]
    earlier_unknown = [i for i in unknown if known is None or i < known]
    state = ("not_evaluable" if not evaluable else "no_acquisitions" if not flags else
             "interval" if known is not None and earlier_unknown else "observed" if known is not None else
             "unresolved_coverage" if unknown else "right_censored")
    return {"state": state, "observed_charged_attempts": len(flags),
            "first_qualifying_attempt": known if state == "observed" else None,
            "first_established_qualifying_attempt": known if evaluable else None,
            "earliest_possible_qualifying_attempt": (min(earlier_unknown + ([known] if known else []))
                if evaluable and (earlier_unknown or known) else None),
            "right_censored_at": len(flags) if state == "right_censored" else None,
            "unknown_prefixes": len(unknown)}


def checked_active_seconds(path, target_seconds):
    """Read the host clock for a settled attempt and check its nested target interval."""
    if not path.exists():
        return None
    ns = json.loads(path.read_bytes())["ns"]
    if type(ns) is not int or ns <= 0 or ns / 1e9 < target_seconds:
        raise ValueError("active host clock does not enclose verified target time")
    return ns / 1e9


def incumbent_active_time(report, clocks):
    """Attach acquisition clocks to the independently evaluated incumbent bounds."""
    bounds = {}
    for name, method in report["methods"].items():
        checkpoints, total, missing = {}, 0.0, 0
        for point in method["prefixes"]:
            clock = clocks.get(point["attempt_id"])
            duration = None if clock is None else clock["active_host_seconds"]
            if clock is not None and clock["phase"] != "search":
                raise ValueError("incumbent timing requires search acquisition clocks")
            if duration is None:
                missing += 1
            elif type(duration) not in (int, float) or not math.isfinite(duration) or duration <= 0:
                raise ValueError("expected a positive active acquisition clock")
            else:
                total += duration
            attempt = point["attempt"]
            checkpoints[attempt] = dict(attempt=attempt, known_active_host_seconds=total,
                                        missing_acquisition_clocks=missing,
                                        active_host_seconds=None if missing else total)
        event = method["incumbent_first_hit"]
        bounds[name] = {field: checkpoints.get(event[key]) for field, key in (
            ("earliest_possible", "earliest_possible_qualifying_attempt"),
            ("first_established", "first_established_qualifying_attempt"),
            ("right_censored_at", "right_censored_at"))}
    return bounds


class PrefixEvaluation:
    """A prospective reference binding and a read-only evaluator of paid prefixes."""

    def __init__(self, directory):
        self.directory = Path(directory).resolve()
        self.binding = json.loads((self.directory / "binding.json").read_text())
        binding = self.binding
        if (type(binding.get("schema_version")) is not int or binding["schema_version"] != 2
                or binding.get("kind") != "alkali-prefix-evaluation-binding"):
            raise ValueError("unsupported prefix evaluation binding")
        self.comparison = ComparisonSession(binding["comparison_directory"])
        if _catalog_digest(self.comparison._binding) != binding["comparison_sha256"]:
            raise ValueError("comparison binding changed after reference selection was frozen")
        self.plan = _plan(binding["plan"], [row["id"] for row in self.comparison.catalog["candidates"]])
        self.catalog = _reference_catalog(self.comparison, self.plan)

    def reference_session(self):
        """Use its existing run_next/record/reconciliation API for collection."""
        session = TrialSession(self.directory / "reference.sqlite")
        self._check_reference(session, session.status()["config"])
        return session

    def _check_reference(self, session, config):
        design = self.comparison.design
        expected = {"catalog_json_sha256": _catalog_digest(self.catalog),
                    "candidates": [{"id": row["id"], "features": row["features"]}
                                   for row in self.catalog["candidates"]],
                    "feature_names": self.catalog["feature_names"], "reference_id": self.catalog["reference_id"],
                    **design["scope"], "policy": "fixed-order", "seed": 0,
                    "budget": len(self.plan["order"]), "order": self.plan["order"], "confirmation_budget": 0}
        if (_catalog_digest(config) != self.binding["reference_config_sha256"]
                or config.get("schema_version") != (3 if design["build_specs"] is not None else 2)
                or any(config.get(key) != value for key, value in expected.items())
                or config.get("deployments") != design["deployments"]
                or config.get("build_specs") != design["build_specs"]):
            raise ValueError("reference journal differs from its frozen plan, scope or deployment")
        if not session._implementation_matches():
            raise ValueError("restore the recorded implementation before evaluating reference observations")

    def status(self, *, comparison=None, dispatched_triplets):
        return self.validated_snapshot(comparison=comparison, dispatched_triplets=dispatched_triplets)["report"]

    def validated_snapshot(self, *, comparison=None, dispatched_triplets):
        """Expose the exact validated rows for cross-cohort evidence checks."""
        comparison = self.comparison if comparison is None else comparison
        binding = comparison._binding
        if comparison is not self.comparison:
            base = {key: value for key, value in comparison.catalog.items() if key != "comparison_design"}
            original = {key: value for key, value in self.comparison.catalog.items() if key != "comparison_design"}
            if (base.get(PLAN_COMMITMENT) != _catalog_digest(self.plan) or _catalog_digest(base) != _catalog_digest(original)
                    or any(comparison.design[key] != self.comparison.design[key]
                           for key in ("scope", "deployments", "build_specs"))):
                raise ValueError("comparison must share the committed reference, catalog and deployment scope")
            _reference_catalog(comparison, self.plan)
        snapshot = comparison.validated_snapshot()
        session = TrialSession(self.directory / "reference.sqlite")
        reference = session.status()
        self._check_reference(session, reference["config"])
        _recorded_observations({**reference,
            "attempts": [row for row in reference["attempts"] if row["state"] != "issued"],
            "builds": [row for row in reference.get("builds", []) if row["state"] != "issued"]})
        charged, pending = 0, False
        for row in reference["attempts"]:
            if (pending or charged >= len(self.plan["order"]) or row["phase"] != "search"
                    or row["request"]["candidate_id"] != self.plan["order"][charged]
                    or row["proposal"] != "planned"):
                raise ValueError("reference attempt differs from its fixed planned collection slot")
            charged += row["state"] in PAID
            pending = row["state"] == "issued"
        if charged != reference["charged"]:
            raise ValueError("reference paid accounting contradicts its planned slots")
        pending |= bool(reference.get("build_cost", {}).get("unresolved", 0))
        complete = charged == len(self.plan["order"]) and not pending

        # validate freshness against every search/confirmation attempt, including
        # failed or excluded outcomes. URI uniqueness is not capture authentication
        opening = snapshot["opening"]
        opening_rows = opening["attempts"]
        target_rows = opening_rows + [row for journal in snapshot["journals"].values() for row in journal["attempts"]]
        attempts = {row["request"]["attempt_id"] for row in target_rows}
        evidence = {row["outcome"]["evidence_uri"] for row in target_rows if row["state"] in PAID}
        journals = [*snapshot["journals"].values(), reference, opening]
        effective = _checked_deployment_ids(journals)
        deployments = {}
        for row in target_rows + reference["attempts"]:
            if row["state"] in PAID:
                identity = _deployment_identity(row, effective)
                if deployments.setdefault(row["request"]["candidate_id"], identity) != identity:
                    raise ValueError("candidate resolved to different deployments across collection journals")
        for row in reference["attempts"]:
            identity = row["request"]["attempt_id"]
            if identity in attempts:
                raise ValueError("reference collection reuses an attempt ID")
            attempts.add(identity)
            if row["state"] in PAID:
                uri = row["outcome"]["evidence_uri"]
                if uri in evidence:
                    raise ValueError("reference collection reuses search, confirmation or reference evidence")
                evidence.add(uri)

        labels, reference_timing = _bracketed_reference(
            self.plan, reference["attempts"], complete, dispatched_triplets=dispatched_triplets)
        best = max((row["throughput_pps"] for row in labels.values()
                    if row["throughput_pps"] is not None), default=None)
        evaluation_state = ("reference_incomplete" if not complete else
                            "no_eligible_reference" if best is None else "ready")

        def score(key):
            if best is None:
                return evaluation_state, None, None, None
            if key is None:
                return "no_eligible_incumbent", None, None, False
            if key not in labels:
                return "unmeasured", None, None, None
            label = labels[key]
            value = label["throughput_pps"]
            return (label["verdict"], value, value / best if value is not None else None,
                    value >= self.plan["threshold_fraction"] * best if value is not None else None)

        methods = {}
        for name, journal in snapshot["journals"].items():
            paid, prefixes, discovery, selected = [], [], [], []
            uses_opening = "opening" in journal["config"]
            applicable_opening = opening_rows if uses_opening else []
            budget = journal["config"]["budget"] + (opening["config"]["budget"] if uses_opening else 0)
            for row in applicable_opening + journal["attempts"]:
                if row.get("phase", "search") != "search" or row["state"] not in PAID:
                    continue
                paid.append(row)
                candidate = row["request"]["candidate_id"]
                incumbent = _finalist(paid)
                verdict, value, fraction, qualifies = score(incumbent)
                acquired_qualifies = (score(candidate)[3] if row["utility"] is not None
                                     else False if best is not None else None)
                discovery.append(acquired_qualifies)
                selected.append(qualifies)
                rates = [entry["utility"] for entry in paid if entry["request"]["candidate_id"] == incumbent
                         and entry["utility"] is not None]
                cost = _account(paid, budget)
                prefixes.append({"attempt": len(paid), "attempt_id": row["request"]["attempt_id"],
                    "candidate_id": candidate, "state": row["state"], "eligible": row["utility"] is not None,
                    "eligible_acquired_candidate_qualifies": acquired_qualifies,
                    "search_selected_candidate": incumbent,
                    "search_selected_median_throughput_pps": median(rates) if rates else None,
                    "reference_incumbent_verdict": verdict, "reference_incumbent_throughput_pps": value,
                    "reference_incumbent_fraction": fraction, "reference_incumbent_qualifies": qualifies,
                    "search_cost": {key: cost[key] for key in ("charged", "physical_runs", "target_seconds")}})
            old = snapshot["report"]["methods"][name]
            methods[name] = {key: old[key] for key in ("kind", "policy", "seed", "state", "terminal", "pending",
                "search_cost", "confirmation_cost", "build_cost", "build_cost_status", "source_history")}
            methods[name].update(prefixes=prefixes,
                unlaunched_attempts=[{"attempt_id": row["request"]["attempt_id"],
                                     "candidate_id": row["request"]["candidate_id"], "phase": row["phase"]}
                                    for row in journal["attempts"] if row["state"] == "unlaunched"],
                optimistic_discovery=_event(discovery, best is not None),
                incumbent_first_hit=_event(selected, best is not None),
                incumbent_ever_qualified=(True if True in selected else None if None in selected or best is None else False),
                incumbent_currently_qualified=selected[-1] if selected else None)
        report = {"schema_version": 3,
            "kind": "alkali-comparison-prefix-evaluation",
            "status": "complete" if complete and snapshot["report"]["status"] == "complete" else "incomplete",
            "evaluation_state": evaluation_state, "scope": comparison.design["scope"],
            "binding_sha256": _catalog_digest(self.binding),
            "comparison_snapshot_sha256": _catalog_digest(snapshot["journals"]),
            "reference_snapshot_sha256": _catalog_digest(reference),
            "provenance": self.plan["provenance"], "threshold_fraction": self.plan["threshold_fraction"],
            "reference_best_normalized_throughput_pps": best, "reference_candidates": labels,
            "reference_timing": reference_timing,
            "reference_plan_covers_catalog": set(labels) == {row["id"] for row in self.catalog["candidates"]},
            "reference_eligible_covers_catalog": {key for key, row in labels.items() if row["throughput_pps"] is not None}
                                                == {row["id"] for row in self.catalog["candidates"]},
            "reference_cost": {key: reference[key] for key in ACCOUNT_FIELDS},
            "reference_unlaunched_attempts": [row["request"]["attempt_id"] for row in reference["attempts"]
                                              if row["state"] == "unlaunched"],
            "reference_build_cost": reference.get("build_cost"),
            "reference_build_cost_status": "recorded" if "build_cost" in reference else "not_recorded",
            "methods": methods, "shared_opening": snapshot["report"]["shared_opening"],
            "limits": "Retrospective prefix scoring against the frozen measured set, not a global optimum or stopping rule. "
                      "Reference collection is shared across methods and charged separately. Target seconds are not elapsed "
                      "tuning time; setup and unrecorded build costs remain unknown. Provenance is declared, not authenticated. "
                      "Bookends qualify reference rates using consecutive journaled attempts. Reference throughput fields are "
                      "normalized. Collect each triplet without an intervening run or pause."}
        if comparison is not self.comparison:
            report["comparison_binding_sha256"] = _catalog_digest(binding)
        return {"report": report, "comparison": snapshot, "reference": reference}
