"""Freeze the NFChain classifier comparison before collecting layout labels."""

import argparse
from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic_ns

from compiler.alkali_arm import replay as alkali
from compiler.command_evidence import digest, write_json
from compiler.nfchain.graph import catalog as graph_catalog
from compiler.nfchain.pipeline import KEYED_POLICY, PAYLOAD_CALLEE
from compiler.nfchain.pipeline_moves import search_catalog
from compiler.nfchain.payload_contract import PAYLOAD_SIGNATURE_CONTRACT
from experiments.common.reference import SINGLE_DISPATCH, commit_plan
from experiments.common.comparison import COMPILER_ORDERS, _method_budget
from experiments.nfchain.ordered_analytical import ADMISSION_IN_PLACE, offered_cycle
from experiments.nfchain.analytical import select
from experiments.nfchain.replay_trial import ReplayWorkload
from search.session import _catalog_digest
from search.policy import CandidatePool, Observation, propose
from search.settings import SearchSettings


DEFAULT_SEED = 44091
ROOT = Path(__file__).resolve().parents[2]
TIMED_FRAMES = 32768
TIMED_REPEATS = 3
OPENING_BUDGET = 5
DEFAULT_BUDGET = 24


def nominal_opening(pool, budget, seed, anchor=None):
    """Project the coverage opening from the catalog and seed alone."""
    history = [] if anchor is None else [Observation(anchor, None)]
    while len(history) < budget:
        candidate, _ = propose(pool, history, "coverage", seed)
        history.append(Observation(candidate, None))
    return [observation.candidate_id for observation in history]


def _reference(catalog, choices, operations, output, rng, graph_shapes, shortlist, seed):
    calls = [op for op in operations if op["name"] == "ep2.call"]
    if len(calls) != 1 or calls[0]["attributes"]["callee"] != PAYLOAD_CALLEE:
        raise ValueError("the classifier requires one payload signature scan")
    scan = calls[0]["id"]
    families, ownership = {}, {}
    for row in catalog["candidates"]:
        if "graph" in row:
            stages, _ = graph_shapes[row["graph"]]
            stage, = [index for index, ops in enumerate(stages) if any(
                op.get("attributes", {}).get("callee") == PAYLOAD_CALLEE for op in ops)]
        else:
            stage = sum(cut <= scan for cut in row["cuts"])
        family = (len(row["replicas"]), stage, row["replicas"][stage])
        partition = row.get("graph", "")
        key = (partition, *family) if graph_shapes else family
        families.setdefault(key, []).append(row["id"])
        for stage, domain in enumerate(row.get("stage_keys") or ()):
            if domain is not None:
                ownership.setdefault((stage, domain), set()).add(row["id"])
    strata = [rng.choice(sorted(ids)) for _, ids in sorted(families.items())]
    pool = CandidatePool(catalog["candidates"], catalog["feature_names"], catalog["reference_id"])
    opening = [key for anchor in (None, choices["alkali"])
               for key in nominal_opening(pool, OPENING_BUDGET, seed, anchor)]
    sample = list(dict.fromkeys([catalog["reference_id"], *choices.values(), *shortlist, *opening, *strata]))
    sampled = set(sample)
    for _, candidates in sorted(ownership.items()):
        if sampled.isdisjoint(candidates):
            first = min(candidates)
            sample.append(first)
            sampled.add(first)
    anchor = choices["analytical_all"]
    return dict(schema_version=2, kind="alkali-prefix-reference-plan", candidate_ids=sample, repeats=2,
                bookends=dict(candidate_id=anchor, max_drift_fraction=0.03),
                order=[key for candidate in sample + sample[::-1] for key in (anchor, candidate, anchor)],
                threshold_fraction=0.95,
                provenance=dict(description="Independent repeats across compiled classifier placements",
                                source_uri=(output / "design.json").as_uri(),
                                selection_basis="unsplit, dry nominees, seeded placement samples and missing stage "
                                                "ownership, plus both nominal automatic openings",
                                target_outcomes_used=False, labels_available_to_search=False,
                                measurement_kind="physical-target", timing_contract=SINGLE_DISPATCH))


def comparison_schedule(catalog, methods, choices, operations, output, *, graph_shapes, shortlist, seed, budget):
    """Schedule the comparison without using measured layout outcomes."""
    rng = Random(seed)
    plan = _reference(catalog, choices, operations, output, rng, graph_shapes, shortlist, seed)
    seeded = {name: methods[name] for name in ("adaptive", "frozen", "alkali")}
    anchor = methods["alkali"]["provenance"]
    groups = dict(cold=methods, seeded=seeded)
    ordered = {f"{group}-{name}": arm for group, group_methods in groups.items()
               for name, arm in sorted(group_methods.items())}
    compiler_choices = [name for name, method in ordered.items() if method["kind"] in COMPILER_ORDERS
                        for _ in range(_method_budget(method, budget))]
    search_arms = [name for name, method in ordered.items() if method["kind"] not in COMPILER_ORDERS]
    openings = [["cold", "seeded"] if index % 2 == 0 else ["seeded", "cold"]
                for index in range(OPENING_BUDGET)]
    search = []
    for round_number in range(budget - OPENING_BUDGET):
        offset = round_number % len(search_arms)
        search.append(search_arms[offset:] + search_arms[:offset])
    arms = list(ordered)
    rng.shuffle(arms)
    shifted = arms[3:] + arms[:3]
    return dict(plan=plan, methods=groups,
                opening_anchor=dict(candidate_id=choices["alkali"], source_uri=anchor["source_uri"],
                                    source_sha256=anchor["source_sha256"]),
                opening_budget=OPENING_BUDGET, budget=budget,
                opening_order=openings, compiler_order=compiler_choices, search_order=search,
                confirmation=[arms, arms[::-1], shifted, shifted[::-1]])


def freeze(output, prepared, workload, calibration, platform_report, *, mapper, target_profile, tools,
           buffer_checker, sdk_unused_lcore, seed, budget, search_settings):
    output = Path(output).resolve()
    if output.exists():
        raise FileExistsError(f"choose a fresh directory for the classifier study at {output}")
    capture_frames = len(offered_cycle(workload))
    work = ReplayWorkload(workload, TIMED_FRAMES, capture_frames, timed_repeats=TIMED_REPEATS,
                          pipeline_lcore=sdk_unused_lcore)
    if work.program_contract != PAYLOAD_SIGNATURE_CONTRACT:
        raise ValueError("the matched classifier protocol requires a payload-signature replay cohort")
    target = json.loads(platform_report.read_bytes())
    platform = {name: target[name] for name in ("hostname", "machine", "libc", "allowed_cpus")}
    platform_sha256 = _catalog_digest(platform)
    catalog_bytes = (prepared / "catalog.json").read_bytes()
    catalog_sha256 = sha256(catalog_bytes).hexdigest()
    catalog = search_catalog(json.loads(catalog_bytes))
    if catalog["policy"] != KEYED_POLICY:
        raise ValueError("the matched classifier protocol requires the keyed compiler plan")
    resource = catalog["resource_profile"]
    if len(platform["allowed_cpus"]) != resource["workers"] + resource["controllers"]:
        raise ValueError("declare the compiler profile's controller and worker allocation")
    descriptor = (prepared / "describe.stdout").read_bytes()
    descriptor_sha256 = sha256(descriptor).hexdigest()
    operations = json.loads(descriptor)["ordered_stages"][0]["operations"]
    workload_pins = dict(manifest_sha256=digest(workload / "manifest.json"),
                         pcap_sha256=work.inputs["pcap"], tables_sha256=work.inputs["tables"])

    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".nfchain-study-", dir=output.parent) as directory:
        stage = Path(directory) / "study"
        stage.mkdir()
        binding, alkali_ns = alkali.compile_nfchain(stage / "alkali", prepared, target_profile, mapper, tools,
                                                  buffer_checker)
        graph_options, graph_shapes = {}, None
        graph_pin = binding.get("graph_plan_sha256")
        if graph_pin is not None:
            graph = stage / "alkali/graph"
            catalog, _, graph_shapes = graph_catalog.combine(catalog, graph, graph_pin, descriptor_sha256)
            graph_options = dict(graph_plan=graph, graph_plan_sha256=graph_pin)
        if (type(seed) is not int or seed < 0 or type(budget) is not int
                or not OPENING_BUDGET < budget <= len(catalog["candidates"])):
            raise ValueError("declare a nonnegative seed and a budget above the five-trial opening")
        methods = {
            name: dict(kind=kind, policy=policy, seed=seed,
                       provenance=dict(description="Packed compiler-derived NFChain decisions",
                                       target_outcomes_used=False))
            for name, kind, policy in (("adaptive", "model", "mutation-ridge"),
                                       ("frozen", "model", "mutation-frozen-ridge"),
                                       ("coverage", "non-model", "coverage"))
        }
        elapsed = {"alkali": alkali_ns}
        started = monotonic_ns()
        nominee = select(prepared, workload, calibration, work.timed_frames,
                         descriptor_tool=tools["descriptor_tool"], splitter=tools["splitter"], **graph_options)
        elapsed["analytical_all"] = monotonic_ns() - started
        calibrated = nominee["calibration"]
        if (calibrated.get("admission_mode") != ADMISSION_IN_PLACE
                or calibrated.get("platform_sha256") != platform_sha256
                or nominee["catalog_sha256"] != catalog_sha256
                or nominee.get("graph_plan_sha256") != graph_options.get("graph_plan_sha256")
                or nominee["descriptor_sha256"] != descriptor_sha256
                or nominee["reference_id"] != catalog["reference_id"]
                or any(calibrated["input"][name] != pin for name, pin in workload_pins.items())):
            raise ValueError("dry nomination differs from the declared target, workload or prepared catalog")

        choices = {"alkali": binding["candidate_id"], "analytical_all": nominee["selected_id"]}
        receipt = stage / "analytical_all.json"
        write_json(receipt, nominee)
        for name, source, description in (
                ("alkali", Path("alkali/binding/binding.json"), "Alkali Arm mapping and verified NFChain worker"),
                ("analytical_all", Path(receipt.name), "NFChain analytical choice before target layout measurements")):
            methods[name] = dict(kind="compiler-choice", policy="fixed-order", seed=seed, order=[choices[name]],
                                 provenance=dict(description=description, source_uri=(output / source).as_uri(),
                                                 source_sha256=digest(stage / source), target_outcomes_used=False))
        ranked = [row["candidate_id"] for row in nominee["ranking"]]
        if len(ranked) < 2 or ranked[0] != choices["analytical_all"]:
            raise ValueError("the analytical ranking cannot supply the top two")
        method = methods["analytical_all"]
        methods["analytical_shortlist"] = dict(method, kind="compiler-shortlist", order=ranked,
            trials=2, provenance=dict(method["provenance"],
                description="NFChain dry ranking before target layout measurements"))

        comparison = comparison_schedule(catalog, methods, choices, operations, output,
                                         graph_shapes=graph_shapes, shortlist=ranked[:2], seed=seed, budget=budget)
        design = dict(
            revision=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
            search_settings=asdict(search_settings),
            freezer_sha256=digest(Path(__file__)),
            prepared_catalog_sha256=catalog_sha256, workload_id=work.id, protocol_id=work.protocol_id,
            workload_manifest_sha256=workload_pins["manifest_sha256"], platform_sha256=platform_sha256,
            input_evidence="Compiler-visible NFChain classifier replay cohort",
            dry_wall_ns=elapsed, candidate_count=len(catalog["candidates"]), assignments=platform["allowed_cpus"],
            timed_frames=TIMED_FRAMES, capture_frames=capture_frames, timed_repeats=TIMED_REPEATS,
            in_place=True, deduplicate_deployments=True, max_loss=0.0,
            sdk_image=calibrated["sdk_id"], sdklcore=sdk_unused_lcore, **comparison,
        )
        if graph_pin is not None:
            design["graph_plan_sha256"] = graph_pin
            design["graph_plan_directory"] = str(output / "alkali/graph")
        write_json(stage / "catalog.json", commit_plan(catalog, comparison["plan"]))
        write_json(stage / "design.json", design)
        if output.exists():
            raise FileExistsError(f"classifier study directory {output} appeared during preparation")
        stage.rename(output)
    return design


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--workload", type=Path, required=True)
    parser.add_argument("--calibration", type=Path, required=True)
    parser.add_argument("--platform-report", type=Path, required=True)
    parser.add_argument("--descriptor", required=True)
    parser.add_argument("--splitter", required=True)
    parser.add_argument("--mapper", required=True)
    parser.add_argument("--target", type=Path, required=True)
    parser.add_argument("--compiler", required=True)
    parser.add_argument("--translator", required=True)
    parser.add_argument("--buffer-checker", required=True)
    parser.add_argument("--sdk-unused-lcore", type=int, required=True)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--budget", type=int, default=DEFAULT_BUDGET)
    parser.add_argument("--search-settings", type=Path)
    args = parser.parse_args()
    try:
        tools = dict(descriptor_tool=args.descriptor, splitter=args.splitter,
                     compiler=args.compiler, translator=args.translator)
        design = freeze(args.output, args.plan, args.workload, args.calibration, args.platform_report,
                        mapper=args.mapper, target_profile=args.target, tools=tools,
                        buffer_checker=args.buffer_checker, sdk_unused_lcore=args.sdk_unused_lcore,
                        seed=args.seed, budget=args.budget, search_settings=SearchSettings.load(args.search_settings))
    except (OSError, KeyError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(2, f"NFChain classifier study failed with {error}\n")
    print(f"Froze {design['candidate_count']} layouts and {len(design['plan']['candidate_ids'])} reference settings.")


if __name__ == "__main__":
    main()
