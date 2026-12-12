"""Run a declared, shared-opening RPC comparison with resumable journal steps."""

import argparse
from collections import Counter
from contextlib import contextmanager
from dataclasses import asdict
import fcntl
import json
from random import Random
from pathlib import Path
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic_ns

from benchmark import TargetUnavailable, TrialRequest
from compiler.alkali_arm.replay import verify_rpc_deployment
from compiler.command_evidence import replace_json, write_json
from experiments.common.reference import (PAID, SINGLE_DISPATCH, PrefixEvaluation, checked_active_seconds,
                                             commit_plan, freeze, incumbent_active_time)
from experiments.common.comparison import (ACCOUNT_FIELDS, COMPILER_ORDERS, SHARED_OPENING_POLICIES,
                                            ComparisonSession, _method_budget, _methods, create)
from experiments.rpc.analytical import nominate, nominate_burst
from experiments.rpc.replay import CompiledRpcReplayRunner
from experiments.common.replay import digest, file_path
from search.session import SessionBusy, TrialSession, UnresolvedAttempt, _catalog_digest
from search.policy import MIN_MODEL_OBSERVATIONS
from search.settings import SearchSettings


PLAN_FIELDS = {"schema_version", "opening_budget", "budget", "methods", "search_order",
               "confirmation_order", "reference", "calibration_scope", "search_settings"}
SCOPE_FIELDS = ("input_sha256", "worker_sha256", "cpu_allowance", "feature_schema")


def read(path):
    return json.loads(path.read_bytes())


def _plan(plan, catalog):
    if not isinstance(plan, dict) or plan.get("schema_version") != 3 or set(plan) != PLAN_FIELDS:
        raise ValueError("expected a scope-bound version-3 RPC study plan")
    SearchSettings(**plan["search_settings"])
    scope = {key: catalog.get(key) for key in SCOPE_FIELDS}
    if None in scope.values() or _catalog_digest(plan["calibration_scope"]) != _catalog_digest(scope):
        raise ValueError("RPC study differs from the frozen input, worker, ordered CPUs or feature schema")
    opening, budget = plan["opening_budget"], plan["budget"]
    if (type(opening) is not int or type(budget) is not int
            or not MIN_MODEL_OBSERVATIONS <= opening < budget <= len(catalog["candidates"])):
        raise ValueError("declare a valid shared opening and positive private search allowance")
    methods = plan["methods"]
    _methods(methods, catalog, budget)
    search = [name for name, method in methods.items() if method["kind"] not in COMPILER_ORDERS]
    if (len(search) < 2 or not isinstance(plan["search_order"], list) or set(plan["search_order"]) != set(search)
            or len(plan["search_order"]) != len(search)
            or any(methods[name]["policy"] not in SHARED_OPENING_POLICIES for name in search)):
        raise ValueError("search order must name each shared-opening arm once")
    orders = plan["confirmation_order"]
    if (not isinstance(orders, list) or not orders or any(not isinstance(order, list)
            or Counter(order) != Counter(methods.keys()) for order in orders)):
        raise ValueError("each confirmation block must contain every method once")
    return next(iter(methods.values()))["seed"]


def _verify_nominations(plan, catalog):
    expected_kinds = {"alkali": "alkali-arm-rpc-binding-v1", "analytical": "rpc-compiled-analytical-choice-v2",
                      "burst": "rpc-compiled-burst-choice-v1", "top-two": "rpc-compiled-analytical-choice-v2"}
    receipts = {}
    for name, method in plan["methods"].items():
        if method["kind"] not in COMPILER_ORDERS:
            continue
        source = method["provenance"]
        raw = file_path(source["source_uri"]).read_bytes()
        if digest(raw) != source["source_sha256"]:
            raise ValueError("compiler nomination differs from its declared receipt")
        receipt = json.loads(raw)
        if method["kind"] == "compiler-shortlist":
            order = [row["candidate_id"] for row in receipt["candidates"][:method["trials"]]]
        else:
            order = [receipt["candidate_id"]]
        if order != method["order"]:
            raise ValueError("compiler nomination differs from its declared order")
        kind = receipt.get("kind")
        if name in expected_kinds and kind != expected_kinds[name]:
            raise ValueError(f"scope-bound RPC {name} requires its original nomination receipt")
        if kind == expected_kinds["analytical"] and receipt.get("catalog_sha256") != _catalog_digest(catalog):
            raise ValueError("RPC analytical nomination differs from the exact selector catalog")
        if kind == expected_kinds["burst"] and receipt.get("workload_sha256") != catalog["input_sha256"]:
            raise ValueError("RPC burst nomination differs from the exact workload")
        receipts[name] = receipt
    if "analytical" in receipts and "burst" in receipts:
        analytical, burst = receipts["analytical"], receipts["burst"]
        if (not analytical.get("calibration_sha256")
                or analytical["calibration_sha256"] != burst.get("calibration_sha256")
                or analytical["candidate_id"] != burst.get("analytical_candidate_id")):
            raise ValueError("RPC analytical and burst nominations differ on calibration or analytical choice")
    return receipts


def _catalog(runner, plan, config):
    root = Path(__file__).resolve().parents[1]
    implementation = {name: digest((root / name).read_bytes())
                      for name in ("rpc/study.py", "rpc/replay.py", "common/replay.py")}
    return commit_plan(dict(runner.catalog, rpc_study_plan_sha256=_catalog_digest(plan),
                            rpc_study_site_sha256=_catalog_digest(config),
                            rpc_study_implementation=implementation,
                            rpc_study_builds={key: row["build_sha256"] for key, row in runner.bindings.items()}),
                       plan["reference"])


def _scope(runner):
    return dict(workload_id=runner.workload_id, protocol_id=runner.protocol_id,
                environment_id=runner.environment_id, max_loss=0)


def build_set_sha256(runner):
    return _catalog_digest({key: row["build_sha256"] for key, row in runner.bindings.items()})


def prepare_plan(directory, config, calibration, alkali, *, seed, budget, search_settings):
    """Freeze the paper comparison from development calibration and compiled inputs."""
    directory = Path(directory).resolve()
    if directory.exists():
        raise FileExistsError("choose a fresh RPC plan directory")
    directory.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".rpc-plan-", dir=directory.parent) as temporary:
        scratch = Path(temporary)
        runner = CompiledRpcReplayRunner.from_config(config, scratch)
        if calibration.get("build_set_sha256") != build_set_sha256(runner):
            raise ValueError("fit the RPC calibration on the target builds used for the holdout")
        verify_rpc_deployment(alkali, runner.manifest(alkali["candidate_id"]))
        rank = nominate(runner.catalog, calibration)
        burst = nominate_burst(runner.input, runner.catalog, calibration)
        receipts = {"alkali": alkali, "analytical": rank, "burst": burst}
        pending = scratch / "plan"
        pending.mkdir()
        methods = {name: dict(kind="model", policy=policy, seed=seed,
                              provenance=dict(description="Common paid opening and legal moves",
                                              target_outcomes_used=False))
                   for name, policy in (("adaptive", "mutation-ridge"), ("frozen", "mutation-frozen-ridge"))}
        for name, receipt in receipts.items():
            write_json(pending / f"{name}.json", receipt)
        for name in (*receipts, "top-two"):
            shortlist = name == "top-two"
            source = "analytical" if shortlist else name
            receipt = receipts[source]
            order = [row["candidate_id"] for row in rank["candidates"][:2]] if shortlist else [receipt["candidate_id"]]
            methods[name] = dict(kind="compiler-shortlist" if shortlist else "compiler-choice",
                                 policy="fixed-order", seed=seed, order=order,
                                 provenance=dict(description=receipt["kind"], target_outcomes_used=False,
                                                 source_uri=(directory / f"{source}.json").as_uri(),
                                                 source_sha256=digest((pending / f"{source}.json").read_bytes())))
            if shortlist:
                methods[name]["trials"] = 2

        families = {}
        for row in rank["candidates"]:
            owners, depth, publish, _ = row["layout"]
            families.setdefault((owners, row["owner_major"]), row["candidate_id"])
            if owners == 4 and depth in (1024, 2048):
                families.setdefault(("depth", depth, row["owner_major"]), row["candidate_id"])
            if owners == 4 and depth == 2048 and publish in (32, 64):
                families.setdefault(("publish", publish, row["owner_major"]), row["candidate_id"])
        keys = list(dict.fromkeys([*(key for method in methods.values() for key in method.get("order", ())),
                                   *families.values()]))
        Random(seed).shuffle(keys)
        anchor = burst["candidate_id"]
        reference = dict(schema_version=2, kind="alkali-prefix-reference-plan",
                         candidate_ids=keys, repeats=2, threshold_fraction=.95,
                         order=[item for key in keys + keys[::-1] for item in (anchor, key, anchor)],
                         bookends=dict(candidate_id=anchor, max_drift_fraction=.03),
                         provenance=dict(description="Independent mirrored target timing",
                             source_uri=(directory / "plan.json").as_uri(),
                             selection_basis="Dry nominees, ownership families, and queue and publication endpoints",
                             measurement_kind="physical-target", target_outcomes_used=False,
                             labels_available_to_search=False, timing_contract=SINGLE_DISPATCH))
        confirmation = list(methods)
        Random(seed + 1).shuffle(confirmation)
        rotated = confirmation[3:] + confirmation[:3]
        plan = dict(schema_version=3, opening_budget=5, budget=budget, methods=methods,
                    search_settings=asdict(search_settings),
                    calibration_scope={key: runner.catalog[key] for key in SCOPE_FIELDS},
                    search_order=["adaptive", "frozen"],
                    confirmation_order=[confirmation, confirmation[::-1], rotated, rotated[::-1]],
                    reference=reference)
        _plan(plan, runner.catalog)
        commit_plan(runner.catalog, reference)
        write_json(pending / "plan.json", plan)
        pending.rename(directory)
    return directory / "plan.json"


def prepare(directory, config, plan):
    """Freeze the plan and executable manifests without contacting the target."""
    directory = Path(directory).resolve()
    if directory.exists():
        raise FileExistsError("choose a fresh RPC study directory")
    directory.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".rpc-study-", dir=directory.parent) as temporary:
        pending = Path(temporary) / "study"
        (pending / "attempts").mkdir(parents=True, mode=0o700)
        runner = CompiledRpcReplayRunner.from_config(config, pending / "attempts")
        seed = _plan(plan, runner.catalog)
        nominations = _verify_nominations(plan, runner.catalog)
        if "alkali" in nominations:
            alkali = nominations["alkali"]
            verify_rpc_deployment(alkali, runner.manifest(alkali["candidate_id"]))
        catalog = _catalog(runner, plan, config)
        (pending / "deployments").mkdir()
        deployments = {}
        for key in runner.rows:
            relative = Path("deployments") / f"{key}.json"
            raw = (json.dumps(runner.manifest(key), sort_keys=True, allow_nan=False) + "\n").encode()
            (pending / relative).write_bytes(raw)
            deployments[key] = dict(uri=(directory / relative).as_uri(), sha256=digest(raw))
        TrialSession.create(pending / "opening.sqlite", catalog, deployments, **_scope(runner),
                            policy="coverage", seed=seed, budget=plan["opening_budget"])
        write_json(pending / "plan.json", plan)
        pending.rename(directory)


def _settle_pending(runner, session, request):
    if not runner.launch_attempted(request):
        session.confirm_unlaunched(request, "RPC launch did not reach SSH")
        return dict(attempt_id=request.attempt_id, status="unlaunched", recovered=True)
    try:
        runner.ensure_response(request)
        result = runner.readback(request)
    except TargetUnavailable as error:
        session.confirm_unlaunched(request, str(error))
        runner.acknowledge(request)
        return dict(attempt_id=request.attempt_id, status="unlaunched", recovered=True)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        raise UnresolvedAttempt(request) from error
    session.record(result)
    runner.acknowledge(request)
    return dict(attempt_id=request.attempt_id, status="settled", recovered=True)

def _finish_cleanup(runner, row):
    request = TrialRequest(**row["request"])
    directory = runner.evidence / request.attempt_id
    if (directory / "target-cleanup").is_file():
        return
    if row["state"] == "unlaunched":
        if runner.launch_attempted(request):
            try:
                runner.readback(request)
            except TargetUnavailable:
                runner.acknowledge(request)
            else:
                raise ValueError("the target receipt contradicts the unlaunched journal entry")
        return
    if asdict(runner.readback(request)) != row["outcome"]:
        raise ValueError("target readback differs from the settled journal entry")
    runner.acknowledge(request)


class RpcStudy:
    def __init__(self, directory, config):
        self.directory = Path(directory).resolve(strict=True)
        self.plan = read(self.directory / "plan.json")
        self.runner = CompiledRpcReplayRunner.from_config(config, self.directory / "attempts")
        self.catalog = _catalog(self.runner, self.plan, config)
        self.opening = TrialSession(self.directory / "opening.sqlite")
        opening = self.opening.status()["config"]
        if opening["catalog_json_sha256"] != _catalog_digest(self.catalog):
            raise ValueError("RPC study differs from its frozen plan, site, workload or builds")
        self.deployments = opening["deployments"]

    @contextmanager
    def _lock(self):
        with (self.directory / "dispatch.lock").open("ab") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise SessionBusy("another process is advancing this RPC study") from error
            yield

    def _comparison(self):
        destination = self.directory / "comparison"
        if not destination.exists():
            with TemporaryDirectory(prefix=".rpc-comparison-", dir=self.directory) as temporary:
                pending = Path(temporary) / "comparison"
                create(pending, self.catalog, self.deployments, **_scope(self.runner),
                       methods=self.plan["methods"], budget=self.plan["budget"],
                       search_settings=SearchSettings(**self.plan["search_settings"]),
                       confirmation_budget=len(self.plan["confirmation_order"]), opening_session=self.opening.path)
                pending.rename(destination)
        comparison = ComparisonSession(destination)
        if comparison.design["search_settings"] != self.plan["search_settings"]:
            raise ValueError("comparison search settings differ from the RPC plan")
        prefix = self.directory / "prefix"
        if not prefix.exists():
            freeze(prefix, destination, self.plan["reference"])
        return comparison, PrefixEvaluation(prefix)

    def _slots(self):
        for _ in range(self.plan["opening_budget"]):
            yield self.opening, "search"
        comparison, evaluation = self._comparison()
        sessions = {name: comparison.session(name) for name in self.plan["methods"]}
        for name, method in sorted(self.plan["methods"].items()):
            if method["kind"] in COMPILER_ORDERS:
                for _ in range(_method_budget(method, self.plan["budget"])):
                    yield sessions[name], "search"
        search = self.plan["search_order"]
        for index in range(self.plan["budget"] - self.plan["opening_budget"]):
            offset = index % len(search)
            for name in search[offset:] + search[:offset]:
                yield sessions[name], "search"
        for order in self.plan["confirmation_order"]:
            for name in order:
                yield sessions[name], "confirmation"
        session = evaluation.reference_session()
        for _ in self.plan["reference"]["order"]:
            yield session, "search"

    def _next(self, available_groups):
        paid, offsets = Counter(), Counter()
        sessions = [self.opening]
        if (self.directory / "comparison").exists():
            comparison, prefix = self._comparison()
            sessions.extend(comparison.session(name) for name in self.plan["methods"])
            sessions.append(prefix.reference_session())
        for session in sessions:
            attempts = session.status()["attempts"]
            for row in attempts:
                if row["state"] == "issued":
                    return _settle_pending(self.runner, session, TrialRequest(**row["request"]))
                _finish_cleanup(self.runner, row)
                paid[session.path, row["phase"]] += row["state"] in PAID
        for session, phase in self._slots():
            key = session.path, phase
            offsets[key] += 1
            measured = paid[key]
            if measured >= offsets[key]:
                continue
            reference = session.path == self.directory / "prefix" / "reference.sqlite"
            if reference and measured % 3 == 0 and available_groups < 3:
                return None
            started = monotonic_ns()
            try:
                result = (session.run_next(self.runner) if phase == "search"
                          else session.run_confirmation(self.runner))
            except TargetUnavailable:
                _finish_cleanup(self.runner, session.status()["attempts"][-1])
                raise
            if result is None:
                raise ValueError("RPC comparison slot has no eligible candidate")
            self.runner.acknowledge(result.request)
            elapsed = monotonic_ns() - started
            destination = self.runner.evidence / result.request.attempt_id
            replace_json(destination / "active-time.json", {"ns": elapsed})
            event = dict(attempt_id=result.request.attempt_id, candidate=result.request.candidate_id,
                         phase=phase, status="settled", active_host_seconds=elapsed / 1e9)
            if (destination / "recovered.stderr").exists():
                event["recovered"] = True
            if reference:
                event["reference_slot"] = measured
            return event
        return None

    def step(self, groups):
        if type(groups) is not int or groups < 3:
            raise ValueError("a bracketed reference needs an allowance of at least three groups")
        with self._lock():
            while groups:
                first = self._next(groups)
                if first is None:
                    break
                events = [first]
                slot = first.pop("reference_slot", None)
                if slot is not None and slot % 3 == 0:
                    for offset in (1, 2):
                        event = self._next(groups - offset)
                        if event is None or event.pop("reference_slot", None) != slot + offset:
                            raise ValueError("RPC reference dispatch stopped before its planned bracket ended")
                        events.append(event)
                    ids = [event["attempt_id"] for event in events]
                    if not any(event.get("recovered") for event in events):
                        replace_json(self.runner.evidence / ids[-1] / "reference-triplet.json", ids)
                groups -= len(events)
                yield from events

    def _reference_dispatches(self, evaluation):
        attempts = evaluation.reference_session().status()["attempts"]
        ids = [row["request"]["attempt_id"] for row in attempts if row["state"] in PAID]
        dispatches = set()
        for triplet in zip(ids[::3], ids[1::3], ids[2::3]):
            directories = [self.runner.evidence / attempt_id for attempt_id in triplet]
            receipt = directories[-1] / "reference-triplet.json"
            if not receipt.exists():
                continue
            if (read(receipt) != list(triplet) or any(not (directory / "active-time.json").is_file()
                    or (directory / "recovered.stderr").exists() for directory in directories)):
                raise ValueError("RPC reference dispatch differs from its three fresh paid slots")
            dispatches.add(triplet)
        return dispatches

    def report(self):
        prefix = self.directory / "prefix"
        if not prefix.exists():
            opening = self.opening.status()
            return {"status": "opening", "opening": {key: opening[key] for key in ACCOUNT_FIELDS}}
        with self._lock():
            evaluation = PrefixEvaluation(prefix)
            state = evaluation.validated_snapshot(dispatched_triplets=self._reference_dispatches(evaluation))
            journals = dict(state["comparison"]["journals"], reference=state["reference"], opening=self.opening.status())
            clocks = {}
            for name, journal in journals.items():
                for row in journal["attempts"]:
                    if row["state"] not in ("result", "failed"):
                        continue
                    request = TrialRequest(**row["request"])
                    directory = self.runner.evidence / request.attempt_id
                    self.runner.read_settled(request, row["outcome"])
                    timing = directory / "active-time.json"
                    clocks[request.attempt_id] = dict(method=name, phase=row["phase"],
                        active_host_seconds=checked_active_seconds(timing, row["outcome"]["target_seconds"]))
            prefix = state["report"]
            timing = dict(reference=SINGLE_DISPATCH, finalists="unbracketed")
            return dict(prefix=prefix, comparison=state["comparison"]["report"], active_host_time=clocks,
                        incumbent_active_time=incumbent_active_time(prefix, clocks), timing_evidence=timing)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--config", type=Path, required=True, help="private site and verified build configuration")
    operations = parser.add_subparsers(dest="operation", required=True)
    plan = operations.add_parser("plan")
    plan.add_argument("--calibration", type=Path, required=True)
    plan.add_argument("--alkali-binding", type=Path, required=True)
    plan.add_argument("--seed", type=int, default=32971)
    plan.add_argument("--budget", type=int, default=24)
    plan.add_argument("--search-settings", type=Path)
    declare = operations.add_parser("prepare")
    declare.add_argument("--plan", type=Path, required=True)
    step = operations.add_parser("step")
    step.add_argument("--groups", type=int, default=3)
    operations.add_parser("report")
    args = parser.parse_args()
    try:
        config = read(args.config)
        if args.operation == "plan":
            print(prepare_plan(args.directory, config, read(args.calibration), read(args.alkali_binding),
                               seed=args.seed, budget=args.budget, search_settings=SearchSettings.load(args.search_settings)))
        elif args.operation == "prepare":
            prepare(args.directory, config, read(args.plan))
        elif args.operation == "step":
            for event in RpcStudy(args.directory, config).step(args.groups):
                print(json.dumps(event), flush=True)
        else:
            print(json.dumps(RpcStudy(args.directory, config).report(), indent=2, allow_nan=False))
    except subprocess.SubprocessError:
        parser.exit(1, "RPC study transport failed. Reconcile the recorded request before continuing.\n")
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, sqlite3.Error, TargetUnavailable) as error:
        parser.exit(1, f"RPC study failed with {error}\n")


if __name__ == "__main__":
    main()
