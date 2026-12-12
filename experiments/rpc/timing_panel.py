"""Measure a frozen RPC shortlist in adjacent, synchronous bookend triplets."""

import argparse
from collections import Counter
from contextlib import contextmanager
import fcntl
import json
from pathlib import Path
import sqlite3
from statistics import median
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic_ns

from benchmark import TargetUnavailable, TrialRequest
from compiler.command_evidence import digest, write_json
from experiments.common.reference import PAID, _bracketed_reference, _check_bookends
from experiments.common.comparison import ACCOUNT_FIELDS
from experiments.rpc.analytical import calibrate
from experiments.rpc.replay import CompiledRpcReplayRunner
from experiments.rpc.study import _finish_cleanup, _scope, _settle_pending, build_set_sha256, read
from search.session import SessionBusy, TrialSession, _catalog_digest, _recorded_observations


CALIBRATION_CANDIDATES = ("rpc-inline-static", "rpc-o4-logical-q512-p1-r1", "rpc-o4-logical-q512-p64-r1",
                          "rpc-o4-logical-q512-p64-r64", "rpc-o2-logical-q512-p64-r64")
CALIBRATION_BOOKENDS = dict(candidate_id=CALIBRATION_CANDIDATES[0], max_drift_fraction=.03)


def _design(runner, config, plan):
    if (not isinstance(plan, dict) or set(plan) != {"schema_version", "input_sha256", "orders", "bookends"}
            or type(plan["schema_version"]) is not int or plan["schema_version"] != 1
            or runner.workload_id != "rpc/" + str(plan["input_sha256"])):
        raise ValueError("expected a version-1 RPC timing panel and the exact frozen input")
    orders = plan["orders"]
    if (not isinstance(orders, list) or not orders or
            any(not isinstance(block, list) or not block or any(not isinstance(key, str) for key in block)
                for block in orders)):
        raise ValueError("declare a nonempty order for every timing block")
    ids = sorted(set(orders[0]))
    if not set(ids) <= runner.rows.keys() or any(Counter(block) != Counter(ids) for block in orders):
        raise ValueError("each block must time every shortlisted catalog candidate once")
    bookends = plan["bookends"]
    anchor = _check_bookends(bookends, list(runner.rows))
    order = [key for block in orders for candidate in block for key in (anchor, candidate, anchor)]
    timing = dict(candidate_ids=ids, repeats=len(orders), order=order, bookends=bookends)
    root = Path(__file__).resolve().parents[1]
    sources = ("rpc/timing_panel.py", "common/reference.py", "rpc/study.py", "rpc/replay.py", "common/replay.py")
    catalog = dict(reference_id=anchor, candidates=[runner.rows[key] for key in sorted({anchor, *ids})],
                   feature_names=runner.catalog["feature_names"],
                   panel_sha256=_catalog_digest(plan), site_sha256=_catalog_digest(config),
                   implementation={name: digest(root / name) for name in sources})
    return catalog, timing


def prepare(directory, config, plan):
    directory = Path(directory).resolve()
    if directory.exists():
        raise FileExistsError("choose a fresh RPC timing panel directory")
    directory.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".rpc-panel-", dir=directory.parent) as temporary:
        pending = Path(temporary) / "panel"
        (pending / "attempts").mkdir(parents=True, mode=0o700)
        runner = CompiledRpcReplayRunner.from_config(config, pending / "attempts")
        catalog, timing = _design(runner, config, plan)
        deployments = {}
        for row in catalog["candidates"]:
            key = row["id"]
            path = pending / f"{key}.json"
            write_json(path, runner.manifest(key))
            deployments[key] = dict(uri=(directory / path.name).as_uri(), sha256=digest(path))
        TrialSession.create(pending / "timing.sqlite", catalog, deployments, **_scope(runner), policy="fixed-order",
                            seed=0, budget=len(timing["order"]), order=timing["order"])
        write_json(pending / "plan.json", plan)
        pending.rename(directory)


class RpcTimingPanel:
    def __init__(self, directory, config):
        self.directory = Path(directory).resolve(strict=True)
        self.runner = CompiledRpcReplayRunner.from_config(config, self.directory / "attempts")
        self.plan = read(self.directory / "plan.json")
        catalog, self.timing = _design(self.runner, config, self.plan)
        self.journal = TrialSession(self.directory / "timing.sqlite")
        journal = self.journal.status()["config"]
        if (journal["catalog_json_sha256"] != _catalog_digest(catalog) or journal["order"] != self.timing["order"]
                or journal["budget"] != len(self.timing["order"]) or journal["policy"] != "fixed-order"
                or any(journal[key] != value for key, value in _scope(self.runner).items())
                or set(journal["deployments"]) != {row["id"] for row in catalog["candidates"]}
                or not self.journal._implementation_matches()):
            raise ValueError("RPC timing journal differs from the frozen study")
        for key, manifest in journal["deployments"].items():
            path = self.directory / f"{key}.json"
            if (manifest != dict(uri=path.as_uri(), sha256=digest(path))
                    or read(path) != self.runner.manifest(key)):
                raise ValueError("RPC timing deployment differs from the admitted manifest")

    @contextmanager
    def _lock(self):
        with (self.directory / "dispatch.lock").open("ab") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise SessionBusy("another process is advancing this RPC timing panel") from error
            yield

    def _step_triplet(self):
        status = self.journal.status()
        for row in status["attempts"]:
            if row["state"] == "issued":
                return _settle_pending(self.runner, self.journal, TrialRequest(**row["request"]))
            _finish_cleanup(self.runner, row)
        if status["charged"] == status["budget"]:
            return None
        missing = 3 - status["charged"] % 3
        ids, spans = [], []
        for _ in range(missing):
            start = monotonic_ns()
            try:
                result = self.journal.run_next(self.runner)
            except TargetUnavailable:
                _finish_cleanup(self.runner, self.journal.status()["attempts"][-1])
                raise
            if result is None:
                raise ValueError("a frozen RPC timing slot is missing its deployment")
            self.runner.acknowledge(result.request)
            spans.append([start, monotonic_ns()])
            ids.append(result.request.attempt_id)
        eligible = missing == 3 and not any(
            (self.runner.evidence / attempt / "recovered.stderr").exists() for attempt in ids)
        if eligible:
            directory = self.runner.evidence / ids[-1]
            with TemporaryDirectory(prefix=".rpc-triplet-", dir=directory) as temporary:
                pending = Path(temporary) / "triplet.json"
                write_json(pending, dict(attempt_ids=ids, intervals_ns=spans))
                pending.rename(directory / pending.name)
        return dict(attempt_ids=ids, timing_receipt=eligible)

    def step(self, triplets):
        if type(triplets) is not int or triplets < 1:
            raise ValueError("declare a positive bounded triplet allowance")
        with self._lock():
            for _ in range(triplets):
                result = self._step_triplet()
                if result is None:
                    break
                yield result

    def report(self):
        with self._lock():
            status = self.journal.status()
            _recorded_observations(status, allow_pending=True)
            paid = []
            for row in status["attempts"]:
                order = self.timing["order"]
                if (len(paid) >= len(order) or row["request"]["candidate_id"] != order[len(paid)]
                        or row["phase"] != "search" or row["proposal"] != "planned"):
                    raise ValueError("RPC timing slot differs from the frozen order")
                if row["state"] in PAID:
                    paid.append(row)
            for row in paid:
                request = TrialRequest(**row["request"])
                self.runner.read_settled(request, row["outcome"])
            receipts = {}
            ids = [row["request"]["attempt_id"] for row in paid]
            for index in range(0, len(ids)-2, 3):
                group = tuple(ids[index:index+3])
                path = self.runner.evidence / group[-1] / "triplet.json"
                if not path.exists():
                    continue
                receipt = read(path)
                if any((self.runner.evidence / attempt / "recovered.stderr").exists() for attempt in group):
                    raise ValueError("RPC timing dispatch receipt includes a reconciled attempt")
                spans = receipt["intervals_ns"]
                if (receipt["attempt_ids"] != list(group) or len(spans) != 3
                        or any(len(interval) != 2 for interval in spans)):
                    raise ValueError("RPC timing dispatch receipt differs from the settled triplet")
                timestamps = [ns for interval in spans for ns in interval]
                if (any(type(ns) is not int or ns < 0 for ns in timestamps)
                        or timestamps != sorted(timestamps) or any(a == b for a, b in spans)):
                    raise ValueError("RPC timing dispatch receipt has invalid intervals")
                receipts[group] = (timestamps[-1] - timestamps[0]) / 1e9
            complete = status["charged"] == status["budget"] and not status["reserved"]
            labels, timing = _bracketed_reference(self.timing, status["attempts"], complete,
                                                  dispatched_triplets=receipts)
            for bracket in timing["brackets"]:
                bracket["active_host_seconds"] = receipts.get(tuple(bracket["attempt_ids"]))
            return dict(kind="rpc-bracketed-timing-panel-v1", complete=complete, plan=self.plan,
                        scope={**_scope(self.runner), "epochs": self.runner.epochs},
                        deployment_sha256={key: value["sha256"] for key, value in status["config"]["deployments"].items()},
                        candidates=labels, timing=timing, cost={key: status[key] for key in ACCOUNT_FIELDS})


def calibration_plan(config, *, reverse=False):
    forward, backward = list(CALIBRATION_CANDIDATES), list(reversed(CALIBRATION_CANDIDATES))
    return dict(schema_version=1, input_sha256=digest(Path(config["workload"])),
                orders=[backward, forward] if reverse else [forward, backward],
                bookends=CALIBRATION_BOOKENDS.copy())


def _mirrored_report(panel):
    report = panel.report()
    plan = report["plan"]
    orders = plan["orders"]
    if (not report["complete"] or len(orders) != 2 or orders[0] != orders[1][::-1]
            or tuple(orders[0]) not in (CALIBRATION_CANDIDATES, CALIBRATION_CANDIDATES[::-1])
            or plan["bookends"] != CALIBRATION_BOOKENDS):
        raise ValueError("RPC calibration requires both predeclared mirrored blocks")
    return report


def _eligible(report):
    return [bracket for bracket in report["timing"]["brackets"] if bracket["verdict"] == "eligible"]


def _supplement_plan(report):
    measured = {row["candidate_id"] for row in _eligible(report)}
    missing = [key for key in CALIBRATION_CANDIDATES if key not in measured]
    if not missing:
        raise ValueError("all RPC calibration layouts already have a drift-qualified bracket")
    return {**report["plan"], "orders": [missing, missing[::-1], missing]}


def fit_calibration(first, second, *, first_supplement=None, second_supplement=None):
    inputs = ((first, first_supplement), (second, second_supplement))
    panels = [panel for pair in inputs for panel in pair if panel is not None]
    pins = {build_set_sha256(panel.runner) for panel in panels}
    sites = {(panel.runner.hostname, panel.runner.cpu_order, panel.runner.epochs) for panel in panels}
    if len(pins) != 1 or len(sites) != 1:
        raise ValueError("RPC calibration panels must share the target CPUs, epoch count and executable builds")
    scopes = []
    for panel, supplement in inputs:
        report = _mirrored_report(panel)
        eligible = _eligible(report)
        if supplement is not None:
            extra = supplement.report()
            if (not extra["complete"] or extra["plan"] != _supplement_plan(report)
                    or supplement.runner.catalog != panel.runner.catalog):
                raise ValueError("finish the prescribed RPC calibration supplement for the same input")
            eligible.extend(_eligible(extra))
        ratios = {key: [] for key in CALIBRATION_CANDIDATES}
        for bracket in eligible:
            ratios[bracket["candidate_id"]].append(bracket["normalized_ratio"])
        missing = [key for key, values in ratios.items() if not values]
        if missing:
            raise ValueError(f"RPC calibration has no drift-qualified bracket for {', '.join(missing)}")
        scale = median(median(row["rates_pps"][::2]) for row in eligible)
        rates = {key: median(values) * scale for key, values in ratios.items()}
        scopes.append(dict(catalog=panel.runner.catalog, rates=rates))
    return {**calibrate(scopes), "build_set_sha256": next(iter(pins))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--config", type=Path, required=True)
    operations = parser.add_subparsers(dest="operation", required=True)
    declare = operations.add_parser("prepare")
    plan_source = declare.add_mutually_exclusive_group(required=True)
    plan_source.add_argument("--calibration", action="store_true")
    plan_source.add_argument("--supplement-for", type=Path)
    declare.add_argument("--reverse", action="store_true", help="reverse the fixed calibration order")
    step = operations.add_parser("step")
    step.add_argument("--triplets", type=int, default=1)
    operations.add_parser("report")
    fit = operations.add_parser("fit")
    fit.add_argument("--other-panel", type=Path, required=True)
    fit.add_argument("--other-config", type=Path, required=True)
    fit.add_argument("--first-supplement", type=Path)
    fit.add_argument("--other-supplement", type=Path)
    fit.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        config = read(args.config)
        if args.operation == "prepare":
            if args.reverse and not args.calibration:
                raise ValueError("--reverse requires --calibration")
            if args.supplement_for:
                plan = _supplement_plan(_mirrored_report(RpcTimingPanel(args.supplement_for, config)))
            else:
                plan = calibration_plan(config, reverse=args.reverse)
            prepare(args.directory, config, plan)
        elif args.operation == "fit":
            first = RpcTimingPanel(args.directory, config)
            other = read(args.other_config)
            second = RpcTimingPanel(args.other_panel, other)
            first_extra = RpcTimingPanel(args.first_supplement, config) if args.first_supplement else None
            other_extra = RpcTimingPanel(args.other_supplement, other) if args.other_supplement else None
            write_json(args.output, fit_calibration(first, second, first_supplement=first_extra,
                                                   second_supplement=other_extra))
        elif args.operation == "step":
            for event in RpcTimingPanel(args.directory, config).step(args.triplets):
                print(json.dumps(event), flush=True)
        else:
            print(json.dumps(RpcTimingPanel(args.directory, config).report(), indent=2, allow_nan=False))
    except subprocess.SubprocessError:
        parser.exit(1, "RPC timing transport failed. Reconcile the recorded request before continuing.\n")
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, sqlite3.Error, TargetUnavailable) as error:
        parser.exit(1, f"RPC timing failed with {error}\n")


if __name__ == "__main__":
    main()
