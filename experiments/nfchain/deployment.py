"""Resolve one journal-issued generated NFChain deployment."""

from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import re
from subprocess import CalledProcessError
import time

from build_contract import BuildFailure, BuildRequest, IdentifiedBuildResult
from compiler.command_evidence import digest, executable
from compiler.nfchain import app_contract, cross_sdk, ordered, pipeline, pipeline_binding, pipeline_runtime
from compiler.nfchain.graph import catalog as graph_catalog, materialize as graph_worker
from compiler.resource_profile import DEFAULT, record
from experiments.common.replay import publish_json
from experiments.nfchain.replay_trial import MANIFEST, PIPELINE_PROTOCOL


SPECIFICATION = "nfchain-pipeline-replay-build-v1"
ROOT = Path(__file__).resolve().parents[2]
PLAN_FILES = ("baseline.mlir", "describe.stdout", "catalog.json", "preparation.json")
SOURCES = (*pipeline_runtime.BUILD_SOURCES,
           "compiler/nfchain/contract.py", "compiler/nfchain/ordered.py", "compiler/nfchain/payload_contract.py",
           "compiler/nfchain/pipeline.py",
           "compiler/nfchain/pipeline_binding.py", "compiler/nfchain/pipeline_keys.py",
           "experiments/nfchain/deployment.py", "experiments/common/replay.py")
COMPILER_TOOLS = {"descriptor_tool": "descriptor", "splitter": "splitter", "compiler": "compiler",
                  "translator": "translator"}


def read(path):
    return json.loads(path.read_bytes())


def effective_deployment_id(deployment):
    """Identify equal executable inputs and measured runtime settings across requests."""
    fields = ("binary_sha256", "mode", "replicas", "cpus", "table_profile", "resource_profile",
              "sdk_unused_lcore", "pcap_preload", "frames", "input_sha256", "protocol_id", "environment_id")
    fields += tuple(key for key in ("stage_keys", "in_place", "program_contract")
                    if key in deployment)
    return "nfchain-effective-v1/" + sha256(ordered.encoded({key: deployment[key] for key in fields})).hexdigest()


class PipelineReplayDeploymentBuilder:
    def __init__(self, directory, plan, workload, cpus, environment, owned, *, image, tools, codegen, sdk_unused_lcore,
                 cross_sdk_config, in_place=False, graph_plan=None,
                 graph_plan_sha256=None, graph_buffer_checker=None):
        if workload.protocol_id != PIPELINE_PROTOCOL:
            raise ValueError("the generated deployment builder requires pipeline replay")
        if type(in_place) is not bool or (in_place and not workload.pcap_preload):
            raise ValueError("in-place forwarding requires a preloaded replay cycle")
        self.plan = Path(plan).resolve(strict=True)
        self.plan_files = {name: digest(self.plan / name) for name in PLAN_FILES}
        self.catalog = read(self.plan / "catalog.json")
        self.table_profile, program = pipeline_binding.source_contract(self.plan_files["baseline.mlir"])
        if program != workload.program_contract:
            raise ValueError("prepared pipeline and workload program contracts differ")
        profile = record(DEFAULT)
        self.preparation = read(self.plan / "preparation.json")
        descriptor = read(self.plan / "describe.stdout")
        if (self.preparation["catalog_sha256"] != self.plan_files["catalog.json"]
                or self.preparation["descriptor_sha256"] != self.plan_files["describe.stdout"]
                or ordered.encoded(self.catalog) != ordered.encoded(
                    pipeline.catalog(descriptor, self.plan_files["baseline.mlir"]))):
            raise ValueError("v7 requires the verified fixed4 compiler catalog and source")
        self.cpus = tuple(cpus)
        if (len(self.cpus) != profile["workers"] + profile["controllers"]
                or any(type(cpu) is not int or cpu < 0 for cpu in self.cpus)
                or len(set(self.cpus)) != len(self.cpus)):
            raise ValueError("declare distinct controller and worker CPUs for fixed4")
        self.owned = PurePosixPath(owned)
        if not self.owned.is_absolute() or ".." in self.owned.parts or len(self.owned.parts) < 3:
            raise ValueError("declare an owned absolute target run directory")
        sdk = cross_sdk.bind(cross_sdk_config, image)
        self.image = dict(Id=image, Os="linux", Architecture="arm64")
        if tools.keys() != COMPILER_TOOLS.keys():
            raise ValueError("declare the prepared descriptor, splitter, compiler and translator")
        self.tools = {name: executable(path) for name, path in tools.items()}
        self.codegen = executable(codegen)
        self.tools_sha256 = {name: digest(path) for name, path in {**self.tools, "codegen": self.codegen}.items()}
        if (self.tools_sha256["descriptor_tool"] != self.preparation["tool_sha256"]
                or self.tools_sha256["splitter"] != self.preparation["splitter_sha256"]):
            raise ValueError("compiler tools differ from the prepared analysis")
        self.runtime_sources = (*app_contract.SOURCE_NAMES, *app_contract.payload_signature_sources(program))
        self.sources = {name: digest(ROOT / name) for name in (*SOURCES, *self.runtime_sources)}
        self.rows = {row["id"]: row for row in self.catalog["candidates"]}
        self.scope = dict(kind=SPECIFICATION, workload_id=workload.id, protocol_id=workload.protocol_id,
                          environment_id=environment, input_sha256=dict(workload.inputs), frames=dict(workload.frames),
                          pcap_preload=workload.pcap_preload, table_profile=self.table_profile, resource_profile=DEFAULT,
                          sdk_unused_lcore=sdk_unused_lcore, cpu_allowance=list(self.cpus), owned=str(self.owned),
                          plan_files=self.plan_files, image=self.image, cross_sdk=sdk, sources=self.sources,
                          tools=self.tools_sha256)
        self.graph_plan = None
        if graph_plan is not None or graph_plan_sha256 is not None:
            if any(value is None for value in (graph_plan, graph_plan_sha256, graph_buffer_checker)):
                raise ValueError("graph builds require a pinned nomination and buffer checker")
            self.graph_plan = Path(graph_plan).resolve(strict=True)
            self.graph_buffer_checker = executable(graph_buffer_checker)
            self.search_catalog, graph_rows, _ = graph_catalog.combine(
                self.catalog, self.graph_plan, graph_plan_sha256, self.plan_files["describe.stdout"])
            self.tools_sha256["graph_buffer_checker"] = digest(self.graph_buffer_checker)
            nominated_tools = read(self.graph_plan / "nominations.json")["tools_sha256"]
            if nominated_tools != {label: self.tools_sha256[key] for label, key in
                                   (("compiler", "compiler"), ("buffers", "graph_buffer_checker"),
                                    ("descriptor", "descriptor_tool"))}:
                raise ValueError("configured compiler or checker differs from the graph nomination")
            self.rows.update((row["id"], row) for row in graph_rows)
            self.scope["graph_plan_sha256"] = graph_plan_sha256
            for name in ("compiler/nfchain/graph/catalog.py", "compiler/nfchain/graph/materialize.py",
                         "compiler/nfchain/graph/prepare.py", "compiler/nfchain/pipeline_moves.py",
                         "compiler/schedules/moves.py"):
                self.sources[name] = digest(ROOT / name)
        if in_place:
            self.scope["in_place"] = True
        if program is not None:
            self.scope["program_contract"] = program
        workload.validate_preload(dict(self.scope, mode="pipeline"))
        self.root = Path(directory).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        (self.root / "specs").mkdir(exist_ok=True)

    def specifications(self):
        return {key: publish_json(self.root / "specs" / (key + ".json"),
                                  dict(self.scope, candidate=row), deferred=True) for key, row in self.rows.items()}

    def _request(self, request):
        row = self.rows.get(request.candidate_id)
        if row is None or not re.fullmatch("[a-f0-9]{32}", request.build_id):
            raise ValueError("expected an issued generated pipeline build request")
        spec = self.root / "specs" / (row["id"] + ".json")
        data = dict(self.scope, candidate=row)
        expected = publish_json(spec, data, deferred=True)
        if (request.specification_uri != expected["uri"] or request.specification_sha256 != expected["sha256"]
                or (request.workload_id, request.protocol_id) != (self.scope["workload_id"], self.scope["protocol_id"])):
            raise ValueError("issued build differs from its frozen v7 specification")
        publish_json(spec, data)
        return row, self.root / request.build_id

    def _inputs_current(self):
        pins = {**{self.plan / name: sha for name, sha in self.plan_files.items()},
                **{Path(path): self.tools_sha256[name] for name, path in {**self.tools, "codegen": self.codegen}.items()},
                **{ROOT / name: sha for name, sha in self.sources.items()}}
        if self.graph_plan is not None:
            pins[self.graph_plan / "nominations.json"] = self.scope["graph_plan_sha256"]
            pins[Path(self.graph_buffer_checker)] = self.tools_sha256["graph_buffer_checker"]
        if any(digest(path) != sha for path, sha in pins.items()):
            raise ValueError("prepared source, compiler tool or runtime code changed")

    def _deployment(self, request, row, directory, receipt):
        compiler_path = directory / "compiler/verification.json"
        runtime_dir = directory / "runtime"
        if digest(compiler_path) != receipt["compiler_sha256"]:
            raise ValueError("retained compiler receipt changed")
        selected = read(compiler_path)
        runtime = pipeline_runtime.verify_link(runtime_dir, receipt["runtime_sha256"])
        binding = runtime["binding"]
        expected_binding = dict(candidate=row, selected_sha256=receipt["compiler_sha256"],
                                catalog_sha256=self.plan_files["catalog.json"], source_sha256=self.plan_files["baseline.mlir"],
                                resource_profile=DEFAULT, table_profile=self.table_profile)
        expected_tools = {label: self.tools_sha256[name] for name, label in COMPILER_TOOLS.items()}
        if "graph" in row:
            del expected_binding["catalog_sha256"]
            expected_binding["plan_sha256"] = self.scope["graph_plan_sha256"]
            expected_tools = {key: expected_tools[key] for key in ("compiler", "descriptor", "translator")}
            expected_tools["buffers"] = self.tools_sha256["graph_buffer_checker"]
        identity_field = "plan_sha256" if "graph" in row else "catalog_sha256"
        linked_files = runtime["files_sha256"]
        if (selected["candidate"] != row or selected[identity_field] != expected_binding[identity_field]
                or selected["tools_sha256"] != expected_tools
                or any(binding.get(key) != value for key, value in expected_binding.items())
                or binding.get("program_contract") != self.scope.get("program_contract")
                or runtime["image"] != self.image or runtime["codegen_sha256"] != self.tools_sha256["codegen"]
                or runtime["cross_sdk"] != self.scope["cross_sdk"]
                or runtime["sdk_unused_lcore"] != self.scope["sdk_unused_lcore"]
                or binding["files_sha256"]["generated.ll"] != selected["files_sha256"]["generated.ll"]
                or ("graph" in row and any(binding["files_sha256"][name] != selected["files_sha256"][name]
                                           for name in pipeline_binding.HEADERS))
                or any(linked_files.get("inputs/" + name) != self.sources[name] for name in self.runtime_sources)):
            raise ValueError("linked runtime or SDK differs from the issued generated pipeline")
        binary = runtime_dir / "outputs/forward.elf"
        hashes = self.scope["input_sha256"]
        binary_sha = runtime["binary_sha256"]
        assets = {name: dict(path=str(self.owned / filename), sha256=hashes[name])
                  for name, filename in (("pcap", "offered.pcap"), ("tables", "tables.bin"))}
        assets["binary"] = dict(path=str(self.owned / (request.build_id + ".elf")), sha256=binary_sha)
        job = {key: self.scope[key] for key in ("workload_id", "protocol_id", "environment_id", "table_profile",
                "resource_profile", "sdk_unused_lcore", "pcap_preload", "input_sha256", "frames")}
        job.update(kind=MANIFEST, mode="pipeline", candidate_id=row["id"], cpus=list(self.cpus[:1 + sum(row["replicas"])]),
                   replicas=row["replicas"], binary_sha256=binary_sha, local_binary=str(binary), assets=assets,
                   build_sha256=digest(directory / "build.json"), compiler_sha256=receipt["compiler_sha256"],
                   runtime_sha256=receipt["runtime_sha256"])
        if any(row.get("stage_keys", ())):
            job["stage_keys"] = row["stage_keys"]
        if self.scope.get("in_place"):
            job["in_place"] = True
        if "program_contract" in self.scope:
            job["program_contract"] = self.scope["program_contract"]
        return dict(job, effective_deployment_id=effective_deployment_id(job))

    def _completed(self, request, row, directory, *, publish):
        evidence = directory / "build.json"
        receipt = read(evidence)
        if receipt["request"] != asdict(request):
            raise ValueError("retained build belongs to a different request")
        deployment = self._deployment(request, row, directory, receipt)
        path = directory / "deployment.json"
        if publish:
            publish_json(path, deployment)
        elif read(path) != deployment:
            raise ValueError("retained deployment differs from the issued generated pipeline")
        return IdentifiedBuildResult(request, evidence.as_uri(), receipt["host_seconds"], digest(path), path.as_uri(),
                                     False, deployment["effective_deployment_id"])

    def build(self, request):
        row, directory = self._request(request)
        recovered = self.recover(request)
        if recovered is not None:
            return recovered
        directory.mkdir()
        started = time.monotonic_ns()
        try:
            self._inputs_current()
            selected, compiler_sha, runtime = self._compile(row, directory)
            self._inputs_current()
            if runtime["sdk_unused_lcore"] != self.scope["sdk_unused_lcore"]:
                raise ValueError("linked SDK idle lcore differs from the frozen v7 workload")
        except (OSError, ValueError, CalledProcessError) as error:
            for path in directory.rglob("*.command.json"):
                command = read(path)
                if "returncode" in command and command["returncode"] is None and command.get("launched") is not False:
                    raise RuntimeError("generated pipeline build command remains unresolved") from error
            path = directory / "failure.json"
            failure = BuildFailure(request, path.as_uri(), (time.monotonic_ns() - started) / 1e9, str(error))
            publish_json(path, asdict(failure))
            return failure
        publish_json(directory / "build.json", dict(request=asdict(request), compiler_sha256=compiler_sha,
            runtime_sha256=digest(directory / "runtime/verification.json"), host_seconds=(time.monotonic_ns() - started) / 1e9,
            phases_ns=dict(compiler=selected["phases_ns"], runtime=runtime["phases_ns"])))
        return self._completed(request, row, directory, publish=True)

    def _compile(self, row, directory):
        selected_dir = directory / "compiler"
        arguments = dict(cc=self.codegen,
                         cross_sdk=self.scope["cross_sdk"])
        if "graph" in row:
            plan_sha256 = self.scope["graph_plan_sha256"]
            selected = graph_worker.materialize(
                self.graph_plan, plan_sha256, row["id"], selected_dir, buffer_checker=self.graph_buffer_checker,
                **{key: self.tools[key] for key in ("compiler", "descriptor_tool", "translator")})
            compiler_sha = digest(selected_dir / "verification.json")
            runtime = pipeline_runtime.link_graph(self.graph_plan, plan_sha256, selected_dir, compiler_sha,
                                                  directory / "runtime", **arguments)
        else:
            selected = pipeline.check(self.plan, row["id"], selected_dir, **self.tools)
            compiler_sha = digest(selected_dir / "verification.json")
            runtime = pipeline_runtime.link(self.plan, selected_dir, compiler_sha, directory / "runtime", **arguments)
        return selected, compiler_sha, runtime

    def recover(self, request):
        row, directory = self._request(request)
        evidence, failed = directory / "build.json", directory / "failure.json"
        if evidence.is_file():
            if failed.is_file():
                raise ValueError("generated build has conflicting outcomes")
            return self._completed(request, row, directory, publish=True)
        if not failed.is_file():
            return None
        data = read(failed)
        data["request"] = BuildRequest(**data["request"])
        outcome = BuildFailure(**data)
        if outcome.request != request or outcome.evidence_uri != failed.as_uri():
            raise ValueError("retained build failure differs from the issued request")
        return outcome

    def validate(self, result):
        row, directory = self._request(result.request)
        expected = asdict(self._completed(result.request, row, directory, publish=False))
        if not isinstance(result, IdentifiedBuildResult):
            expected.pop("effective_deployment_id")
        if expected != asdict(result):
            raise ValueError("build result differs from the authoritative v7 deployment")
