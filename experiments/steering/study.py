"""Run a bounded shared-opening BF3 steering comparison."""

import argparse
from collections import Counter
from contextlib import contextmanager
from dataclasses import asdict
import fcntl
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic_ns

from benchmark import TargetUnavailable, TrialRequest
from compiler.command_evidence import digest, write_json
from compiler.alkali_arm.steering import replay_deployment
from compiler.steering.placement import analytical
from experiments.common.reference import PAID
from experiments.common.comparison import ComparisonSession, create
from experiments.common.replay import _save_receipt
from experiments.steering.replay import SteeringReplay
from search.session import SessionBusy, TrialSession, UnresolvedAttempt, _catalog_digest, _recorded_observations
from search.settings import SearchSettings


OPENING = 5
POLICIES = {"adaptive": "mutation-ridge", "frozen": "mutation-frozen-ridge", "coverage": "coverage"}
CONTROLS = {"alkali": 1, "analytical": 1, "top-two": 2}
METHODS = (*POLICIES, *CONTROLS)
DRIFT_LIMIT = 0.03


def read(path):
    return json.loads(path.read_bytes())


def scope(runner):
    return dict(workload_id=runner.workload_id, protocol_id=runner.protocol_id,
                environment_id=runner.environment_id, max_loss=0)


def inputs(runner):
    root = Path(__file__).resolve().parents[1]
    return dict(scope=scope(runner), hostname=runner.hostname, directory=runner.directory,
                transport_sha256=_catalog_digest(runner.ssh),
                catalog_sha256=_catalog_digest(runner.catalog), arm_sha256=digest(runner.arm / "build.json"),
                implementation_sha256={name: digest(root / name) for name in
                    ("steering/study.py", "steering/replay.py", "common/replay.py")})


def nominate(directory, published, runner, seed, alkali):
    replay_deployment(alkali, runner)
    start = monotonic_ns()
    rank = analytical(runner.catalog)
    analytical_ns = monotonic_ns() - start
    methods = {name: dict(kind="non-model" if name == "coverage" else "model", policy=policy, seed=seed,
                         provenance=dict(description="Common paid opening and legal moves", target_outcomes_used=False))
               for name, policy in POLICIES.items()}
    for name, receipt in (("alkali", alkali), ("analytical", rank)):
        write_json(directory / f"{name}.json", receipt)
    for name, count in CONTROLS.items():
        source = directory / ("alkali.json" if name == "alkali" else "analytical.json")
        order = [alkali["candidate_id"]] if name == "alkali" else rank["order"][:count]
        methods[name] = dict(kind="compiler-choice" if count == 1 else "compiler-shortlist",
                             policy="fixed-order", seed=seed, order=order,
                             provenance=dict(description=read(source)["kind"], source_uri=(published / source.name).as_uri(),
                                             source_sha256=digest(source), target_outcomes_used=False))
        if count > 1:
            methods[name]["trials"] = count
    alkali_ns = sum(alkali[name] for name in ("domain_proof_ns", "selection_ns", "lowering_and_binding_ns"))
    return methods, dict(alkali=alkali_ns, analytical=analytical_ns, **{"top-two": analytical_ns})


class SteeringStudy:
    def __init__(self, directory, site):
        self.directory = Path(directory).resolve()
        self.site = site

    def prepare(self, *, seed, budget, epochs, alkali_binding, search_settings, reference=None):
        start = monotonic_ns()
        if self.directory.exists():
            raise FileExistsError("choose a fresh steering study directory")
        with TemporaryDirectory(prefix=".steering-study-", dir=self.directory.parent) as temporary:
            pending = Path(temporary)
            study = pending / "study"
            study.mkdir(mode=0o700)
            (study / "attempts").mkdir(mode=0o700)
            runner = SteeringReplay.from_config(self.site, study / "attempts", epochs=epochs)
            if (type(budget) is not int or not OPENING < budget <= len(runner.rows)
                    or type(seed) is not int or seed < 0):
                raise ValueError("declare a nonnegative seed and a budget above the five-trial opening")
            if reference is not None and reference not in runner.rows:
                raise ValueError("the independently nominated reference is outside the steering catalog")
            methods, clocks = nominate(study, self.directory, runner, seed, read(alkali_binding))
            deployments = {name: runner.deployment(name) for name in runner.rows}
            plan = dict(schema_version=2, seed=seed, budget=budget, opening=OPENING, epochs=epochs,
                        search_settings=asdict(search_settings),
                        inputs=inputs(runner), methods=methods, reference=reference,
                        anchor=methods["analytical"]["order"][0], max_drift_fraction=DRIFT_LIMIT,
                        preparation_ns=monotonic_ns() - start, dry_nomination_ns=clocks)
            write_json(study / "plan.json", plan)
            TrialSession.create(study / "opening.sqlite", self._bound(runner, plan), deployments, **scope(runner),
                                policy="coverage", seed=seed, budget=OPENING)
            study.rename(self.directory)
        return plan

    @staticmethod
    def _bound(runner, plan):
        return {**runner.catalog, "steering_study_plan_sha256": _catalog_digest(plan)}

    @contextmanager
    def _locked(self):
        with (self.directory / "dispatch.lock").open("ab") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise SessionBusy("another process is advancing this steering study") from error
            yield

    def _load(self):
        self.plan = read(self.directory / "plan.json")
        if self.plan.get("schema_version") != 2:
            raise ValueError("expected a version-2 steering study plan")
        self.search_settings = SearchSettings(**self.plan["search_settings"])
        self.runner = SteeringReplay.from_config(self.site, self.directory / "attempts", epochs=self.plan["epochs"])
        self.catalog = self._bound(self.runner, self.plan)
        self.opening = TrialSession(self.directory / "opening.sqlite")
        opening = self.opening.status()["config"]
        expected = dict(scope(self.runner), catalog_json_sha256=_catalog_digest(self.catalog),
                        policy="coverage", seed=self.plan["seed"], budget=OPENING,
                        order=None, confirmation_budget=0)
        if (self.plan["inputs"] != inputs(self.runner) or "opening_anchor" in opening
                or any(opening.get(key) != value for key, value in expected.items())):
            raise ValueError("steering study requires its frozen plan, source, builds and site")
        self.deployments = opening["deployments"]

    def _sessions(self, *, create_missing=False):
        sessions = {"opening": self.opening}
        destination = self.directory / "comparison"
        if create_missing and not destination.exists():
            with TemporaryDirectory(prefix=".steering-comparison-", dir=self.directory) as temporary:
                pending = Path(temporary) / "comparison"
                create(pending, self.catalog, self.deployments, **scope(self.runner), methods=self.plan["methods"],
                       budget=self.plan["budget"], opening_session=self.opening.path, confirmation_budget=2,
                       search_settings=self.search_settings)
                pending.rename(destination)
        if destination.exists():
            comparison = ComparisonSession(destination)
            design = comparison.design
            expected = dict(scope=scope(self.runner), methods=self.plan["methods"],
                            deployments=self.deployments, budget=self.plan["budget"], confirmation_budget=2,
                            search_settings=self.plan["search_settings"])
            opening_sha = _catalog_digest(dict(uri=self.opening.path.as_uri(), journal=self.opening.status()))
            if ({key: value for key, value in comparison.catalog.items() if key != "comparison_design"} != self.catalog
                    or any(design.get(key) != value for key, value in expected.items())
                    or design.get("opening", {}).get("sha256") != opening_sha):
                raise ValueError("comparison journals differ from the frozen steering study")
            sessions.update({name: comparison.session(name) for name in METHODS})
        order = [self.plan["anchor"]] * (2 * len(METHODS))
        reference = self.plan["reference"]
        if reference is not None:
            order += [self.plan["anchor"], reference, self.plan["anchor"]]
        order *= 2
        anchor_path = self.directory / "anchors.sqlite"
        keys = dict.fromkeys(order)
        subset = dict(reference_id=self.plan["anchor"], feature_names=self.catalog["feature_names"],
                      candidates=[self.runner.rows[key] for key in keys])
        deployments = {key: self.deployments[key] for key in keys}
        config = dict(scope(self.runner), policy="fixed-order", order=order, budget=len(order), seed=self.plan["seed"])
        if create_missing and not anchor_path.exists():
            with TemporaryDirectory(prefix=".steering-anchors-", dir=self.directory) as temporary:
                pending = Path(temporary) / anchor_path.name
                TrialSession.create(pending, subset, deployments, **config)
                pending.rename(anchor_path)
        if anchor_path.exists():
            anchors = TrialSession(anchor_path)
            expected = dict(config, catalog_json_sha256=_catalog_digest(subset), deployments=deployments)
            bound = anchors.status()["config"]
            if any(bound.get(key) != value for key, value in expected.items()):
                raise ValueError("anchor journal differs from the frozen steering study")
            sessions["anchors"] = anchors
        return sessions

    def _groups(self):
        for _ in range(OPENING):
            yield "opening", [("opening", "search")]
        for name, budget in CONTROLS.items():
            for _ in range(budget):
                yield name, [(name, "search")]
        names = list(POLICIES)
        for index in range(self.plan["budget"] - OPENING):
            offset = index % len(names)
            for name in names[offset:] + names[:offset]:
                yield name, [(name, "search")]
        anchor = ("anchors", "search")
        for order in (METHODS, reversed(METHODS)):
            for name in order:
                yield name, [anchor, (name, "confirmation"), anchor]
            if self.plan["reference"] is not None:
                yield "independent-reference", [anchor, anchor, anchor]

    def _settle(self, session, row):
        request = TrialRequest(**row["request"])
        attempted = self.runner.launch_attempted(request)
        if row["state"] in (*PAID, "issued") or attempted:
            try:
                result = self.runner.recover(request)
            except TargetUnavailable as error:
                if row["state"] in PAID:
                    raise ValueError("steering receipt contradicts the paid journal entry") from error
                if row["state"] == "issued":
                    session.confirm_unlaunched(request, str(error))
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                raise UnresolvedAttempt(request) from error
            else:
                if row["state"] == "issued":
                    session.record(result)
                elif asdict(result) != row["outcome"]:
                    raise ValueError("steering readback differs from the settled journal entry")
        if attempted:
            self.runner.acknowledge(request)

    def _measure(self, session, phase):
        start = monotonic_ns()
        try:
            result = session.run_next(self.runner) if phase == "search" else session.run_confirmation(self.runner)
        except TargetUnavailable:
            self._settle(session, session.status()["attempts"][-1])
            raise
        if result is None:
            raise ValueError("steering comparison slot has no eligible candidate")
        self.runner.acknowledge(result.request)
        location = self.runner._location(result.request)
        _save_receipt(location / "active-ns.json", json.dumps(monotonic_ns() - start).encode())
        return session.status()["attempts"][-1]

    @staticmethod
    def _paid(sessions):
        return {(name, phase): [row for row in attempts if row["state"] in PAID and row["phase"] == phase]
                for name, attempts in ((name, session.status()["attempts"]) for name, session in sessions.items())
                for phase in ("search", "confirmation")}

    def _schedule(self, paid):
        offsets = Counter()
        for name, group in self._groups():
            entries = []
            for slot in group:
                index = offsets[slot]
                available = paid.get(slot, ())
                entries.append((slot, available[index] if index < len(available) else None))
                offsets[slot] += 1
            yield name, entries

    def step(self, limit):
        if type(limit) is not int or not 1 <= limit <= 128:
            raise ValueError("allow between 1 and 128 target processes per steering dispatch")
        with self._locked():
            self._load()
            sessions = self._sessions()
            for session in sessions.values():
                for row in session.status()["attempts"]:
                    if row["state"] == "issued" or not (self.runner._location(
                            TrialRequest(**row["request"])) / "target-cleanup").is_file():
                        self._settle(session, row)
            for name, entries in self._schedule(self._paid(sessions)):
                missing = sum(row is None for _, row in entries)
                if not missing:
                    continue
                if missing > limit:
                    break
                if name != "opening" and "anchors" not in sessions:
                    sessions = self._sessions(create_missing=True)
                rows = [self._measure(sessions[method], phase) if row is None else row
                        for (method, phase), row in entries]
                ids = [row["request"]["attempt_id"] for row in rows]
                if missing == len(entries) == 3 and all(
                        not (self.runner.evidence / key / "recovered.stderr").exists() for key in ids):
                    _save_receipt(self.runner.evidence / ids[-1] / "bracket.json", json.dumps(ids).encode())
                limit -= missing
                yield dict(method=name, attempts=ids, rates_pps=[row["utility"] for row in rows])

    def _observation(self, row):
        request = TrialRequest(**row["request"])
        location = self.runner._location(request)
        outcome = self.runner.read_settled(request, row["outcome"])
        clock = location / "active-ns.json"
        active_ns = None
        if clock.exists():
            active_ns = read(clock)
            if type(active_ns) is not int or active_ns <= 0 or active_ns / 1e9 < outcome.target_seconds:
                raise ValueError("steering active host clock does not enclose verified target time")
        return dict(attempt_id=request.attempt_id, candidate=request.candidate_id, rate=row["utility"],
                    target_seconds=outcome.target_seconds, active_ns=active_ns)

    def report(self):
        with self._locked():
            self._load()
            sessions = self._sessions()
            for name in ("opening", "anchors"):
                if name in sessions:
                    _recorded_observations(sessions[name].status(), allow_pending=True)
            paid = self._paid(sessions)
            observations = {row["request"]["attempt_id"]: self._observation(row)
                            for rows in paid.values() for row in rows}
            brackets, complete = [], True
            for method, entries in self._schedule(paid):
                if any(row is None for _, row in entries):
                    complete = False
                elif len(entries) == 3:
                    ids = [row["request"]["attempt_id"] for _, row in entries]
                    first, middle, last = (observations[key]["candidate"] for key in ids)
                    if (first != self.plan["anchor"] or last != first
                            or (method == "independent-reference" and middle != self.plan["reference"])):
                        raise ValueError("steering bracket candidates differ from the frozen study")
                    marker = self.runner.evidence / ids[-1] / "bracket.json"
                    before, candidate, after = (observations[key]["rate"] for key in ids)
                    drift = abs(before - after) / min(before, after) if before and after else None
                    if marker.exists() and read(marker) != ids:
                        raise ValueError("steering bracket receipt differs from the journal")
                    fresh = marker.exists() and all(observations[key]["active_ns"] is not None and
                        not (self.runner.evidence / key / "recovered.stderr").exists() for key in ids)
                    verdict = ("interrupted" if not fresh else "anchor_failed" if drift is None else
                               "drift_excluded" if drift > DRIFT_LIMIT else
                               "candidate_failed" if candidate is None else "eligible")
                    brackets.append(dict(method=method, attempts=ids, verdict=verdict, drift_fraction=drift,
                                         ratio=candidate / ((before + after) / 2) if verdict == "eligible" else None))
            comparison = self.directory / "comparison"
            report = ComparisonSession(comparison).validated_snapshot()["report"] if comparison.exists() else None
            acquisition = {name: [observations[row["request"]["attempt_id"]] for row in paid.get((name, "search"), ())]
                           for name in ("opening", *METHODS)}
            interruptions = {name: [row for row in session.status()["attempts"]
                                    if row["state"] in ("issued", "unlaunched")]
                             for name, session in sessions.items()}
            return dict(complete=complete, all_brackets_eligible=complete and all(
                            row["verdict"] == "eligible" for row in brackets),
                        comparison=report, observations=observations, acquisition=acquisition,
                        brackets=brackets, interruptions=interruptions, dry_nomination_ns=self.plan["dry_nomination_ns"],
                        preparation_ns=self.plan["preparation_ns"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--config", type=Path, required=True)
    commands = parser.add_subparsers(dest="command", required=True)
    prepare = commands.add_parser("prepare")
    prepare.add_argument("--seed", type=int, default=589)
    prepare.add_argument("--budget", type=int, default=12)
    prepare.add_argument("--search-settings", type=Path)
    prepare.add_argument("--epochs", type=int, default=12)
    prepare.add_argument("--alkali-binding", type=Path, required=True, help="verified Alkali Arm binding.json")
    prepare.add_argument("--reference")
    step = commands.add_parser("step")
    step.add_argument("--processes", type=int, default=12)
    commands.add_parser("report")
    args = parser.parse_args()
    try:
        study = SteeringStudy(args.directory, read(args.config))
        if args.command == "prepare":
            print(json.dumps(study.prepare(seed=args.seed, budget=args.budget, epochs=args.epochs,
                                           alkali_binding=args.alkali_binding, reference=args.reference,
                                           search_settings=SearchSettings.load(args.search_settings)), allow_nan=False))
        elif args.command == "step":
            for event in study.step(args.processes):
                print(json.dumps(event, allow_nan=False), flush=True)
        else:
            print(json.dumps(study.report(), allow_nan=False))
    except (OSError, ValueError, RuntimeError, KeyError, TargetUnavailable, subprocess.SubprocessError) as error:
        parser.exit(1, f"Steering study failed with {error}\n")


if __name__ == "__main__":
    main()
