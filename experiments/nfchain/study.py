"""Run a frozen NFChain classifier comparison in bounded, resumable steps."""

import argparse
from collections import Counter
from contextlib import contextmanager
from dataclasses import asdict
import fcntl
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import shlex
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic_ns

from benchmark import TargetUnavailable, TrialRequest
from compiler.alkali_arm.replay import verify_nfchain_binding
from compiler.command_evidence import digest, replace_json, same_json
from compiler.nfchain.pipeline_moves import search_catalog
from experiments.nfchain import design as classifier_design
from experiments.nfchain.ordered_analytical import ADMISSION_IN_PLACE
from experiments.common.reference import (PLAN_COMMITMENT, PrefixEvaluation,
                                             checked_active_seconds, commit_plan, freeze, incumbent_active_time)
from experiments.common.comparison import ACCOUNT_FIELDS, COMPILER_ORDERS, ComparisonSession, _method_budget, _methods, create
from experiments.nfchain.deployment import PipelineReplayDeploymentBuilder
from experiments.nfchain.replay_trial import ReplayWorkload, StagedCardReplayRunner
from experiments.nfchain.workspace import ReplayWorkspace
from experiments.nfchain.staged_replay import StagedReplay
from experiments.common.replay import file_path
from search.session import SessionBusy, TrialSession, _catalog_digest
from search.policy import MIN_MODEL_OBSERVATIONS
from search.settings import SearchSettings


GROUPS = ("cold", "seeded")
PAID = {"result", "failed"}
CONFIG_FIELDS = {"workload", "prepared", "platform_report", "target_parent", "ssh", "tools", "codegen", "cross_sdk"}
ROOT = Path(__file__).resolve().parents[2]


def _read(path):
    return json.loads(path.read_bytes())


def _schedule(design, catalog):
    methods = design["methods"]
    opening, budget = design["opening_budget"], design["budget"]
    base = {key: value for key, value in catalog.items() if key != PLAN_COMMITMENT}
    if (set(methods) != set(GROUPS) or type(opening) is not int or type(budget) is not int
            or not MIN_MODEL_OBSERVATIONS <= opening < budget <= len(catalog["candidates"])
            or commit_plan(base, design["plan"]) != catalog):
        raise ValueError("expected a frozen two-opening classifier comparison")
    for group in GROUPS:
        _methods(methods[group], catalog, budget, deduplicate_deployments=True)
        if len({method["seed"] for method in methods[group].values()}) != 1:
            raise ValueError("each opening requires a common search seed")
    arms = {group + "-" + name: method for group in GROUPS for name, method in methods[group].items()}
    controls = {key: _method_budget(method, budget) for key, method in arms.items()
                if method["kind"] in COMPILER_ORDERS}
    search = arms.keys() - controls.keys()
    if (len(design["opening_order"]) != opening
            or any(Counter(order) != Counter(GROUPS) for order in design["opening_order"])
            or Counter(design["compiler_order"]) != Counter(controls)
            or len(design["search_order"]) != budget - opening
            or any(Counter(order) != Counter(search) for order in design["search_order"])
            or not design["confirmation"]
            or any(Counter(order) != Counter(arms.keys()) for order in design["confirmation"])):
        raise ValueError("frozen schedule omits or duplicates a declared arm")
    return ([(group + "-opening", "search") for order in design["opening_order"] for group in order]
            + [(arm, "search") for arm in design["compiler_order"]]
            + [(arm, "search") for order in design["search_order"] for arm in order]
            + [(arm, "confirmation") for order in design["confirmation"] for arm in order]
            + [("reference", "search")] * len(design["plan"]["order"]))


class Campaign:
    """Advance the recorded order while leaving trial, build and evidence ownership in their adapters."""

    def __init__(self, directory, design, catalog, scope, build_specs, runner, workspace):
        self.directory = Path(directory).resolve(strict=True)
        self.design, self.scope = design, scope
        self.catalog = dict(catalog, nfchain_study_design_sha256=_catalog_digest(design))
        self.build_specs, self.runner, self.workspace = build_specs, runner, workspace
        self.schedule = _schedule(design, catalog)
        self.search_settings = SearchSettings(**design["search_settings"])

    @contextmanager
    def _lock(self):
        with (self.directory / "campaign.lock").open("ab") as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise SessionBusy("another process is advancing this NFChain comparison") from error
            yield

    def _opening(self, group):
        return self.directory / (group + "-opening.sqlite")

    def _opening_config(self, group):
        return dict(policy="coverage", seed=next(iter(self.design["methods"][group].values()))["seed"],
                    budget=self.design["opening_budget"], **self.scope)

    def prepare(self):
        (self.directory / "slots").mkdir()
        for group in GROUPS:
            anchor = {"opening_anchor": self.design["opening_anchor"]} if group == "seeded" else {}
            TrialSession.create(self._opening(group), self.catalog, build_specs=self.build_specs, **self._opening_config(group),
                                deduplicate_deployments=True, **anchor)

    def _open(self, *, advance=False):
        sessions = {group + "-opening": TrialSession(self._opening(group)) for group in GROUPS}
        openings = {}
        for group in GROUPS:
            state = openings[group] = sessions[group + "-opening"].status()
            config = state["config"]
            anchor = self.design["opening_anchor"] if group == "seeded" else None
            if (config["catalog_json_sha256"] != _catalog_digest(self.catalog) or config.get("opening_anchor") != anchor
                    or config["build_specs"] != self.build_specs
                    or any(config[key] != value for key, value in self._opening_config(group).items())):
                raise ValueError("opening journal differs from the bound study")
        openings_complete = all(state["charged"] == self.design["opening_budget"] for state in openings.values())
        comparisons = {}
        for group in GROUPS:
            path = self.directory / (group + "-comparison")
            if path.exists():
                if not openings_complete:
                    raise ValueError("comparison journals appeared before both openings completed")
                comparison = ComparisonSession(path)
            elif advance and openings_complete:
                with TemporaryDirectory(prefix=".comparison-", dir=self.directory) as temporary:
                    pending = Path(temporary) / path.name
                    create(pending, self.catalog, build_specs=self.build_specs, **self.scope,
                           budget=self.design["budget"], confirmation_budget=len(self.design["confirmation"]),
                           methods=self.design["methods"][group], opening_session=self._opening(group),
                           search_settings=self.search_settings,
                           deduplicate_deployments=True)
                    pending.rename(path)
                comparison = ComparisonSession(path)
            else:
                continue
            opening = comparison.design["opening"]
            expected_opening = _catalog_digest(dict(uri=self._opening(group).as_uri(), journal=openings[group]))
            if ({key: value for key, value in comparison.catalog.items() if key != "comparison_design"} != self.catalog
                    or comparison.design["scope"] != self.scope or comparison.design["methods"] != self.design["methods"][group]
                    or comparison.design["build_specs"] != self.build_specs
                    or comparison.design["budget"] != self.design["budget"]
                    or comparison.design["search_settings"] != self.design["search_settings"]
                    or comparison.design["confirmation_budget"] != len(self.design["confirmation"])
                    or comparison.design.get("deduplicate_deployments") is not True
                    or opening["path"] != str(self._opening(group)) or opening["sha256"] != expected_opening):
                raise ValueError("comparison journals differ from the bound study")
            comparisons[group] = comparison
            sessions.update({group + "-" + name: comparison.session(name) for name in self.design["methods"][group]})
        path = self.directory / "prefix"
        if advance and len(comparisons) == len(GROUPS) and not path.exists():
            freeze(path, comparisons["cold"].directory, self.design["plan"])
        prefix = PrefixEvaluation(path) if path.exists() else None
        if prefix is not None:
            if prefix.plan != self.design["plan"] or prefix.comparison.directory != comparisons["cold"].directory:
                raise ValueError("independent reference differs from the bound cold comparison")
            sessions["reference"] = prefix.reference_session()
        return sessions, comparisons, prefix

    def _ack(self, session, row):
        request = TrialRequest(**row["request"])
        evidence = self.runner.evidence / request.attempt_id
        if (row["state"] == "unlaunched" and not (evidence / "settlement.json").exists()) or row["state"] == "equivalent":
            return
        marker = evidence / "target-cleanup"
        if marker.exists():
            if marker.read_bytes() != (evidence / "terminal.json").read_bytes():
                raise ValueError("cleanup differs from the retained terminal receipt")
        else:
            self.runner.acknowledge(session, request)

    def _next(self, sessions, builder, available_groups):
        paid = Counter()
        for name, session in sessions.items():
            state = session.status()
            for row in state["attempts"]:
                request = TrialRequest(**row["request"])
                if row["state"] == "issued":
                    result = self.runner.recover(session, request)
                    self._ack(session, session.status()["attempts"][-1])
                    return dict(method=name, phase=row["phase"], attempt_id=request.attempt_id,
                                status="unlaunched" if result is None else "settled", recovered=True)
                self._ack(session, row)
                paid[name, row["phase"]] += row["state"] in PAID
            if state["build_cost"]["unresolved"]:
                result = session.recover_build(builder)
                return dict(method=name, build_id=result.request.build_id, status="recovered-build")

        offsets = Counter()
        for index, (name, phase) in enumerate(self.schedule):
            offsets[name, phase] += 1
            if paid[name, phase] >= offsets[name, phase]:
                continue
            starts_bracket = name == "reference" and (offsets[name, phase] - 1) % 3 == 0
            if starts_bracket and available_groups < 3:
                return None
            session = sessions[name]
            slot = self.directory / "slots" / f"{index:06d}.json"
            intent = dict(method=name, phase=phase)
            if slot.exists():
                if _read(slot) != intent:
                    raise ValueError("retained dispatch intent differs from the frozen slot")
            else:
                replace_json(slot, intent)
            started = monotonic_ns()
            try:
                result = (session.run_next(self.runner, builder=builder) if phase == "search"
                          else session.run_confirmation(self.runner, builder=builder))
            except TargetUnavailable:
                self._ack(session, session.status()["attempts"][-1])
                raise
            if result is None:
                raise ValueError("frozen NFChain slot has no eligible deployment")
            self.runner.acknowledge(session, result.request)
            elapsed = monotonic_ns() - started
            attempt = result.request.attempt_id
            replace_json(self.runner.evidence / attempt / "active-time.json", {"ns": elapsed})
            return dict(method=name, phase=phase, attempt_id=attempt, candidate=result.request.candidate_id,
                        status="settled", active_host_seconds=elapsed / 1e9, starts_bracket=starts_bracket)
        return None

    def step(self, groups, builder):
        if type(groups) is not int or groups < 3:
            raise ValueError("a bracketed reference needs an allowance of at least three groups")
        with self._lock():
            sessions, _, _ = self._open()
            self._ordered_attempts({name: session.status() for name, session in sessions.items()})
            self.workspace.stage()
            while groups:
                if ("reference" not in sessions and all(sessions[group + "-opening"].status()["charged"]
                                                        == self.design["opening_budget"] for group in GROUPS)):
                    sessions, _, _ = self._open(advance=True)
                event = self._next(sessions, builder, groups)
                if event is None:
                    break
                events = [event]
                if event.pop("starts_bracket", False):
                    # complete one timing bracket before returning control to the caller
                    events.extend(self._next(sessions, builder, remaining) for remaining in (groups - 1, groups - 2))
                    ids = [row["attempt_id"] for row in events
                           if row is not None and row["method"] == "reference" and not row.get("recovered")]
                    if len(ids) == 3:
                        directory = self.directory / "reference-timing"
                        directory.mkdir(exist_ok=True)
                        replace_json(directory / f"{ids[0]}.json", ids)
                groups -= len(events)
                for row in events:
                    if row is None:
                        raise ValueError("reference dispatch stopped before its planned bracket ended")
                    row.pop("starts_bracket", None)
                    yield row

    def _reference_dispatches(self, ordered):
        ids = [entry["attempt_id"] for entry in ordered if entry["method"] == "reference"]
        expected = {f"{triple[0]}.json": triple for triple in zip(ids[::3], ids[1::3], ids[2::3])}
        verified = set()
        for receipt in (self.directory / "reference-timing").glob("*.json"):
            triplet = expected.get(receipt.name)
            if triplet is None or _read(receipt) != list(triplet):
                raise ValueError("retained reference dispatch differs from its three paid slots")
            verified.add(triplet)
        return verified

    def _checked(self, sessions):
        """Verify local evidence and collect the inventory that can be released."""
        clocks, binaries, attempts, pending = {}, {}, {}, []
        failed_uploads = {}
        states = {name: session.status() for name, session in sessions.items()}
        for name, state in states.items():
            if state["build_cost"]["unresolved"]:
                pending.append(name + ":build")
            for row in state["attempts"]:
                request = TrialRequest(**row["request"])
                path = self.runner.evidence / request.attempt_id
                if row["state"] == "issued":
                    pending.append(request.attempt_id)
                    continue
                if row["state"] == "equivalent":
                    continue
                if row["state"] in PAID:
                    if not same_json(asdict(self.runner.readback(request)), row["outcome"]):
                        raise ValueError("replay witness differs from the settled journal entry")
                    timing = path / "active-time.json"
                    clocks[request.attempt_id] = dict(method=name, phase=row["phase"],
                        active_host_seconds=checked_active_seconds(timing, row["outcome"]["target_seconds"]))
                staged = path / "staging.json"
                if staged.exists():
                    record = _read(staged)
                    deployment = _read(path / "deployment.json")
                    asset = record["asset"]
                    if digest(path / "deployment.json") != request.artifact_sha256 or asset != deployment["assets"]["binary"]:
                        raise ValueError("staged ELF differs from the issued deployment")
                    elf = PurePosixPath(asset["path"])
                    if elf.parent != PurePosixPath(self.workspace.owned):
                        raise ValueError("staged ELF is outside its scope")
                    if record["error"] is not None:
                        failed_uploads[request.attempt_id] = (elf.name, asset["sha256"])
                    elif binaries.setdefault(elf.name, asset["sha256"]) != asset["sha256"]:
                        raise ValueError("staged ELF has conflicting hashes")
                terminal = path / "terminal.json"
                marker = path / "target-cleanup"
                if terminal.exists():
                    raw = terminal.read_bytes()
                    if not marker.exists() or marker.read_bytes() != raw:
                        pending.append(request.attempt_id + ":ack")
                        continue
                    sealed = json.loads(raw)
                    issued = {key: sealed[key] for key in ("attempt_id", "job_sha256", "guard")}
                    if issued["attempt_id"] != request.attempt_id or issued["job_sha256"] != digest(path / "job.json"):
                        raise ValueError("terminal receipt differs from the issued replay job")
                    attempts[request.attempt_id] = {
                        "issued": sha256(json.dumps(issued, sort_keys=True).encode() + b"\n").hexdigest(),
                        "terminal": sha256(raw).hexdigest(),
                    }
                elif row["state"] in PAID:
                    raise ValueError("settled replay is missing its terminal receipt")
        # a successful replay of an identical upload settles its destination
        pending.extend(attempt + ":elf-upload" for attempt, (name, pin) in failed_uploads.items()
                       if binaries.get(name) != pin)
        return states, clocks, binaries, attempts, pending

    def _ordered_attempts(self, states):
        paid = {}
        for name, state in states.items():
            for row in state["attempts"]:
                if row["state"] in PAID:
                    paid.setdefault((name, row["phase"]), []).append(row["request"]["attempt_id"])
        records = sorted((self.directory / "slots").glob("*.json"))
        count = sum(map(len, paid.values()))
        if not count <= len(records) <= min(count + 1, len(self.schedule)):
            raise ValueError("paid journals disagree with the frozen dispatch prefix")
        ordered, offsets = [], Counter()
        for index, (path, (name, phase)) in enumerate(zip(records, self.schedule)):
            if path.name != f"{index:06d}.json" or _read(path) != dict(method=name, phase=phase):
                raise ValueError("retained dispatch order differs from the frozen schedule")
            if index < count:
                keys = paid.get((name, phase), ())
                offset = offsets[name, phase]
                if offset >= len(keys):
                    raise ValueError("frozen slot has no matching paid journal entry")
                ordered.append(dict(method=name, phase=phase, attempt_id=keys[offset]))
                offsets[name, phase] += 1
        return ordered

    def report(self):
        with self._lock():
            sessions, comparisons, prefix = self._open()
            states, clocks, _, _, pending = self._checked(sessions)
            ordered = self._ordered_attempts(states)
            preparation = {"dry_wall_ns": self.design["dry_wall_ns"]} if "dry_wall_ns" in self.design else {}
            results = {group: comparison.status() for group, comparison in comparisons.items()}
            dispatches = self._reference_dispatches(ordered)
            reference = prefix.status(dispatched_triplets=dispatches) if prefix else None
            seeded_reference = prefix.status(comparison=comparisons["seeded"],
                                             dispatched_triplets=dispatches) if prefix else None
            complete = (len(ordered) == len(self.schedule) and not pending and set(results) == set(GROUPS)
                        and all(report["status"] == "complete" for report in results.values())
                        and reference is not None and reference["status"] == seeded_reference["status"] == "complete")
            return dict(status="complete" if complete else "incomplete", pending=pending,
                        openings={group: {key: states[group + "-opening"][key] for key in ACCOUNT_FIELDS}
                                  for group in GROUPS},
                        comparisons=results, prefix=reference, seeded_prefix=seeded_reference, active_host_time=clocks,
                        incumbent_active_time=incumbent_active_time(reference, clocks) if reference else None,
                        seeded_incumbent_active_time=incumbent_active_time(seeded_reference, clocks) if seeded_reference else None,
                        ordered_attempts=ordered, workspace_closed=(self.directory / "workspace-closed.json").is_file(),
                        build_cost={name: state["build_cost"] for name, state in states.items()}, **preparation)

    def close(self):
        with self._lock():
            sessions, _, _ = self._open()
            states, _, binaries, attempts, pending = self._checked(sessions)
            self._ordered_attempts(states)
            if pending:
                raise ValueError("reconcile pending builds, uploads and replays before closing the workspace")
            return self.workspace.close(binaries=binaries, attempts=attempts)


def _transport(config):
    ssh = config["ssh"]
    if (not isinstance(ssh, list) or not ssh or any(not isinstance(arg, str) or not arg for arg in ssh)):
        raise ValueError("declare the approved SSH argument array")
    def send(argv, **options):
        try:
            return subprocess.run([*ssh, shlex.join(argv)], check=True, **options)
        except subprocess.CalledProcessError as error:
            raise subprocess.CalledProcessError(error.returncode, "NFChain target transport") from None
        except subprocess.TimeoutExpired as error:
            raise subprocess.TimeoutExpired("NFChain target transport", error.timeout) from None

    return send


def _workload(design, config):
    platform = _read(Path(config["platform_report"]))
    identity = {key: platform[key] for key in ("hostname", "machine", "libc", "allowed_cpus")}
    if (identity["machine"] != "aarch64" or _catalog_digest(identity) != design["platform_sha256"]
            or identity["allowed_cpus"] != design["assignments"]):
        raise ValueError("site report differs from the calibrated BF3 platform")
    source = Path(config["workload"]).resolve(strict=True)
    work = ReplayWorkload(source, design["timed_frames"], design["capture_frames"],
                          timed_repeats=design["timed_repeats"], pipeline_lcore=design["sdklcore"])
    if ((work.id, work.protocol_id) != (design["workload_id"], design["protocol_id"])
            or digest(source / "manifest.json") != design["workload_manifest_sha256"]):
        raise ValueError("workload differs from the frozen input")
    return work, identity["hostname"]


def _builder(directory, design, config, work, scope, workspace):
    return PipelineReplayDeploymentBuilder(
        directory / "builds", config["prepared"], work, design["assignments"], scope["environment_id"], workspace.owned,
        image=design["sdk_image"], tools=config["tools"], codegen=config["codegen"], sdk_unused_lcore=design["sdklcore"],
        in_place=design["in_place"],
        cross_sdk_config=config["cross_sdk"], graph_plan=design.get("graph_plan_directory"),
        graph_plan_sha256=design.get("graph_plan_sha256"), graph_buffer_checker=config.get("graph_buffer_checker"))


def _runner(directory, config, design, work, scope, workspace, host):
    replay = StagedReplay(_transport(config), workspace.owned, design["assignments"], hostname=host)
    return StagedCardReplayRunner(work, scope["environment_id"], directory / "attempts", replay)


def prepare(directory, frozen, config):
    """Bind a fresh run locally using a current, calibrated design and the approved site report."""
    directory, frozen = directory.resolve(), frozen.resolve(strict=True)
    if directory.exists():
        raise FileExistsError("choose a fresh NFChain run directory")
    design, catalog = _read(frozen / "design.json"), _read(frozen / "catalog.json")
    _schedule(design, catalog)
    if design["freezer_sha256"] != digest(classifier_design.__file__):
        raise ValueError("freeze the comparison with the current classifier command")
    for methods in design["methods"].values():
        for name, method in methods.items():
            if method["kind"] in COMPILER_ORDERS:
                provenance = method["provenance"]
                path = file_path(provenance["source_uri"])
                if name == "alkali":
                    if path != frozen / "alkali/binding/binding.json" or digest(path) != provenance["source_sha256"]:
                        raise ValueError("Alkali binding differs from the frozen compiler choice")
                    binding = verify_nfchain_binding(frozen / "alkali", Path(config["prepared"]))
                    if (method["order"] != [binding["candidate_id"]]
                            or binding.get("graph_plan_sha256") != design.get("graph_plan_sha256")):
                        raise ValueError("Alkali compiler choice does not match its verified layout")
                    continue
                receipt = _read(path)
                calibration = receipt["calibration"]
                order = ([row["candidate_id"] for row in receipt["ranking"]]
                         if method["kind"] == "compiler-shortlist" else [receipt["selected_id"]])
                if (digest(path) != provenance["source_sha256"] or order != method["order"]
                        or receipt["target_layout_labels_used"] is not False
                        or receipt["catalog_sha256"] != design["prepared_catalog_sha256"]
                        or receipt.get("graph_plan_sha256") != design.get("graph_plan_sha256")
                        or not design["in_place"] or calibration.get("admission_mode") != ADMISSION_IN_PLACE
                        or calibration["sdk_id"] != design["sdk_image"]
                        or calibration["platform_sha256"] != design["platform_sha256"]
                        or calibration["input"]["manifest_sha256"] != design["workload_manifest_sha256"]):
                    raise ValueError("compiler nominee differs from the frozen calibrated choice")
                if "graph_plan_sha256" in design:
                    pins = receipt["runtime_sources_sha256"] | receipt["analysis_sources_sha256"]
                    if (receipt["scorer_sha256"] != digest(ROOT / "experiments/nfchain/analytical.py")
                            or any(digest(ROOT / name) != pin for name, pin in pins.items())):
                        raise ValueError("restore the runtime and analytical sources used to freeze the graph study")
    if "graph_plan_sha256" in design:
        graph_path = frozen / "alkali/graph"
        if ("graph_buffer_checker" not in config
                or Path(design["graph_plan_directory"]) != graph_path
                or digest(graph_path / "nominations.json") != design["graph_plan_sha256"]):
            raise ValueError("restore the frozen graph plan, buffer checker and standalone SDK before staging")
    transport = _transport(config)
    work, host = _workload(design, config)
    scope = dict(workload_id=work.id, protocol_id=work.protocol_id, max_loss=design["max_loss"],
                 environment_id="bf3-nfchain-classifier/" + design["platform_sha256"])
    directory.mkdir(mode=0o700)
    (directory / "attempts").mkdir(mode=0o700)
    workspace = ReplayWorkspace.prepare(directory, transport, parent=config["target_parent"], hostname=host,
                                        workload=config["workload"], input_sha256=work.inputs)
    builder = _builder(directory, design, config, work, scope, workspace)
    generated = (builder.search_catalog if "graph_plan_sha256" in design else search_catalog(builder.catalog))
    if (builder.plan_files["catalog.json"] != design["prepared_catalog_sha256"]
            or commit_plan(generated, design["plan"]) != catalog):
        raise ValueError("site compiler catalog differs from the frozen comparison")
    refs = builder.specifications()
    runner = _runner(directory, config, design, work, scope, workspace, host)
    Campaign(directory, design, catalog, scope, refs, runner, workspace).prepare()
    replace_json(directory / "study.json", dict(config_sha256=_catalog_digest(config), design=design, catalog=catalog,
        scope=scope, build_specs=refs, builder_scope=builder.scope,
        workspace_sha256=digest(directory / "workspace.json"),
        endpoint_sha256=sha256(runner.site.bundle).hexdigest(), implementation_sha256=digest(Path(__file__))))


def _resume(directory, config, *, build):
    directory = directory.resolve(strict=True)
    binding = _read(directory / "study.json")
    if (binding["config_sha256"] != _catalog_digest(config) or binding["implementation_sha256"] != digest(Path(__file__))):
        raise ValueError("restore the recorded site configuration and study implementation")
    if digest(directory / "workspace.json") != binding["workspace_sha256"]:
        raise ValueError("restore the recorded private workspace binding")
    design, scope = binding["design"], binding["scope"]
    work, host = _workload(design, config)
    workspace = ReplayWorkspace(directory, _transport(config))
    runner = _runner(directory, config, design, work, scope, workspace, host)
    if sha256(runner.site.bundle).hexdigest() != binding["endpoint_sha256"]:
        raise ValueError("restore the recorded NFChain replay endpoint")
    builder = None
    if build:
        builder = _builder(directory, design, config, work, scope, workspace)
        if builder.scope != binding["builder_scope"]:
            raise ValueError("restore the recorded compiler, SDK and target binding")
    return Campaign(directory, design, binding["catalog"], scope, binding["build_specs"], runner, workspace), builder


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--config", required=True, type=Path)
    operations = parser.add_subparsers(dest="operation", required=True)
    preparation = operations.add_parser("prepare")
    preparation.add_argument("--frozen", type=Path, required=True)
    operations.add_parser("step").add_argument("--groups", type=int, required=True)
    operations.add_parser("report")
    operations.add_parser("close")
    args = parser.parse_args()
    try:
        config = _read(args.config)
        if config.keys() - {"graph_buffer_checker"} != CONFIG_FIELDS:
            raise ValueError("expected the declared classifier site configuration fields")
        if args.operation == "prepare":
            prepare(args.directory, args.frozen, config)
            print(json.dumps({"status": "prepared"}))
        else:
            study, builder = _resume(args.directory, config, build=args.operation == "step")
            if args.operation == "step":
                for event in study.step(args.groups, builder):
                    print(json.dumps(event), flush=True)
            else:
                result = study.report() if args.operation == "report" else study.close()
                print(json.dumps(result, indent=2))
    except subprocess.SubprocessError:
        parser.exit(2, "A compiler or transport command failed during the NFChain study. See the retained receipts.\n")
    except (OSError, ValueError, KeyError, RuntimeError, TargetUnavailable) as error:
        parser.exit(2, f"NFChain study failed with {error}\n")


if __name__ == "__main__":
    main()
