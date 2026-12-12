# Learning-guided SmartNIC layout search

This research prototype tests whether search inspired by Apache TVM can use
hardware measurements to find faster SmartNIC layouts. It compares Alkali's
iterative optimizer, analytical ranking, and learned search with and without
updates during tuning. The workloads are a [network-function chain](compiler/nfchain/nfchain.ep2),
[pulsed RPC reassembly](compiler/reassembly/admit.ep2), and
[request steering](compiler/steering/scoped.ep2).

The guide starts with the compiler build and Arm64 link SDK, which you reuse
across all five workloads. It then shows how to configure the replay target
and run the workloads on hardware, starting with uniform NFChain traffic.
Once the runs finish, the throughput table section explains how to combine
their reports.

[Compiler code](compiler/) builds candidates, [experiment drivers](experiments/)
run and verify them, and [search](search/) implements the shared Ridge model
and mutation policy. The build pins upstream Alkali and LLVM. The network-function
chain is adapted from [Alkali](LICENSE-Alkali).

## Reproduce from a clean clone

The experiment drivers stage inputs and binaries over SSH, check the outputs,
and save measurements in a local study directory.

### Build the compiler tools once

From the repo root in Bash, install the pinned Python packages with
`requirements-ml.txt`. The compiler build also needs Git, CMake 3.20+, Ninja,
Clang, Boost, Z3, and patch. Build on Linux or use Homebrew for the host
libraries and tools on Apple Silicon macOS.

~~~bash
# use Python 3.12 through 3.14
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --only-binary=:all: --require-hashes -r requirements-ml.txt
mkdir -p runs
work=$(mktemp -d "$PWD/runs/reproduce.XXXXXXXX")
sdk="$PWD/runs/sdk"
./scripts/build.sh "$sdk"   # skip this step if reusing a completed build at this path
bin="$sdk/build/bin"
tools="$sdk/tools"
~~~

### Prepare the Arm64 link SDK once

If you have a compatible SDK, set `arm_clang`, `sysroot`, and `cross_sdk` to
its existing paths and continue to target setup. For a fresh SDK, export on
native Linux Arm64 with Docker. When exporting elsewhere, copy `sysroot.tar`
and `sysroot.json` to `$sdk_export` and skip the export command on the build host.
Unpack on a case-sensitive filesystem.

The build host needs `pkg-config`. The reference used Clang 21.1.7, LLD 21.1.8,
and the Arm64 libgcc archive from Debian's `libgcc-12-dev-arm64-cross` package.

~~~bash
sdk_export="$work/arm-sdk-export"
sysroot="$work/arm-sysroot"
cross_sdk="$work/cross-sdk.json"

# run the export on Linux Arm64
python -m references.dpdk.build "$sdk_export"
mkdir "$sysroot"
tar --no-same-owner -xf "$sdk_export/sysroot.tar" -C "$sysroot"

arm_clang=/path/to/clang
arm_lld=/path/to/ld.lld
arm_libgcc=/path/to/arm64/libgcc.a
arm_pkg_config=$(command -v pkg-config)
arm_readelf=/path/to/llvm-readelf

python - "$sdk_export/sysroot.json" "$sysroot" "$arm_lld" "$arm_libgcc" \
    "$arm_pkg_config" "$arm_readelf" > "$cross_sdk" <<'PY'
from hashlib import file_digest
import json
from pathlib import Path
import sys
from compiler.nfchain.cross_sdk import tree_digest

receipt, sysroot, linker, libgcc, pkg_config, readelf = sys.argv[1:]
receipt = Path(receipt)
metadata = json.loads(receipt.read_text())
with receipt.with_name("sysroot.tar").open("rb") as archive:
    if file_digest(archive, "sha256").hexdigest() != metadata["output_sha256"]["sysroot.tar"]:
        raise SystemExit("SDK archive differs from its build receipt.")
print(json.dumps(dict(image=metadata["image"], sysroot=sysroot, sysroot_sha256=tree_digest(sysroot),
                      linker=linker, libgcc=libgcc, pkg_config=pkg_config, readelf=readelf)))
PY
~~~

### Configure the replay target

The replay target runs the compiled workloads. On the tested BlueField-3
Arm setup, it needs SSH, Python 3.9+, GNU `timeout`, `taskset`, the Arm64
loader, glibc 2.34+, and libgcc_s. NFChain also needs libpcap and libnuma.
Reuse the same SSH destination, private `0700` directory, and five assigned
CPUs across the workloads. List the controller first with an ID smaller than
the last worker's.

~~~bash
target=user@arm-host
target_dir=/home/user/replay
cpus=(2 3 4 5 6)
platform_report="$work/platform.json"
target_profile="$work/target.json"

ssh -T "$target" python3 - "${cpus[@]}" > "$platform_report" <<'PY'
import json, os, platform, sys

host = os.uname()
cpus = list(map(int, sys.argv[1:]))
if host.machine != "aarch64" or len(set(cpus)) != 5 or not set(cpus) <= os.sched_getaffinity(0):
    raise SystemExit("Use five assigned CPUs on the Arm64 target.")
print(json.dumps(dict(hostname=host.nodename, machine=host.machine,
                      libc=" ".join(platform.libc_ver()).strip(), allowed_cpus=cpus)))
PY

cat > "$target_profile" <<'JSON'
{
  "schema": "alkali-arm-target-v1",
  "workers": ["cu1", "cu2", "cu3", "cu4"],
  "max_stages": 3, "service_target_ns": 1, "default_op_ns": 1, "handoff_ns": 807,
  "operation_ns": {"ep2.lookup": 0, "ep2.update": 0, "ep2.global_import": 0,
                   "ep2.constant": 0, "ep2.terminate": 0},
  "external_call_ns": {"nfchain_payload_signature": 3417},
  "table_access_ns": {"*": 69},
  "read_only_calls": ["nfchain_payload_signature"]
}
JSON
~~~

This profile supplies costs to Alkali. Update them for a different target.

### NFChain uniform traffic

Prepare the input and candidate catalog. This catalog can be reused with
other NFChain inputs.

~~~bash
nf="$work/nfchain"
mkdir "$nf"
workload="$nf/uniform"
python -m experiments.nfchain.inputs "$workload" --uniform
"$bin/ep2c" compiler/nfchain/nfchain.ep2 --emit=mlir -o "$nf/parsed.mlir"
"$bin/ep2c-opt" "$nf/parsed.mlir" --ep2-context-infer --ep2-context-to-argument \
    -canonicalize -cse -canonicalize -o "$nf/baseline.mlir"
python -m compiler.nfchain.pipeline "$nf/baseline.mlir" "$nf/catalog" \
    --descriptor "$tools/nfchain-describe" --splitter "$tools/alkali-ordered-split"
~~~

Record where the runner should build and replay, then collect the calibration
and prepare the study. `step` builds missing layouts on the host and stages
them in a temporary workspace on the target.

~~~bash
site="$nf/site.json"
calibration="$nf/calibration"
design="$nf/design"
study="$nf/study"
sdk_unused_lcore=$(awk '$2 == "RTE_MAX_LCORE" {print $3}' \
    "$sysroot/usr/local/include/rte_build_config.h")

cat > "$site" <<JSON
{
  "workload": "$workload", "prepared": "$nf/catalog",
  "platform_report": "$platform_report", "codegen": "$arm_clang",
  "target_parent": "$target_dir", "ssh": ["ssh", "-T", "$target"],
  "cross_sdk": $(cat "$cross_sdk"),
  "graph_buffer_checker": "$tools/nfchain-check-graph-buffers",
  "tools": {
    "descriptor_tool": "$tools/nfchain-describe", "splitter": "$tools/alkali-ordered-split",
    "compiler": "$bin/ep2c-opt", "translator": "$bin/mlir-translate"
  }
}
JSON

python -m experiments.nfchain.calibration "$workload" "$calibration" build \
    --cross-sdk "$cross_sdk" --clang "$arm_clang"
python -m experiments.nfchain.calibration "$workload" "$calibration" collect --config "$site"
python -m experiments.nfchain.design "$design" \
    --plan "$nf/catalog" --workload "$workload" --calibration "$calibration" \
    --platform-report "$platform_report" --descriptor "$tools/nfchain-describe" \
    --splitter "$tools/alkali-ordered-split" --mapper "$tools/alkali-map-arm" \
    --target "$target_profile" --compiler "$bin/ep2c-opt" --translator "$bin/mlir-translate" \
    --buffer-checker "$tools/nfchain-check-graph-buffers" --sdk-unused-lcore "$sdk_unused_lcore"
python -m experiments.nfchain.study "$study" --config "$site" prepare --frozen "$design"
python -m experiments.nfchain.study "$study" --config "$site" step --groups 12
python -m experiments.nfchain.study "$study" --config "$site" report > "$study/report.json"
~~~

Repeat `step` and `report` until `status` is `complete`. If SSH drops,
retry the same step. Finish with
`python -m experiments.nfchain.study "$study" --config "$site" close` to
remove the target workspace.

In `report.json`, each entry under `comparisons.cold.results` gives the
layout's `candidate_id` and `confirmed_throughput_pps` in packets per second.
For active selection time, sum `active_host_time[id].active_host_seconds`
for the attempt IDs in that method's `prefix.methods.<method>.prefixes`.
This includes any shared opening and work inside each recorded acquisition.
The report also records host build cost and finalist confirmation.

For bursty traffic, generate a new input with
`python -m experiments.nfchain.inputs "$nf/bursty"`.
With `curl` installed, run `python -m experiments.nfchain.mawi "$nf/mawi"`
and use `"$nf/mawi/200702071400/input"`. It preserves packet order, lengths,
and flow keys from a public trace prefix in synthetic frames. For either
input, update `workload` in a separate site file and use new calibration,
design, and study directories.

### RPC reassembly

Build the RPC layouts once. Two development inputs calibrate the analytical
ranking before the separate pulsed input is used for the comparison.

~~~bash
rpc="$work/rpc"
mkdir "$rpc"
python -m compiler.reassembly.cohort prepare-burst-pair "$rpc/inputs" \
    --seed 690881 --phase-rounds 12 --sparse-keys
python -m compiler.reassembly.cohort prepare "$rpc/development" --seed 79198
python -m compiler.reassembly.build "$rpc/native" --sdk-bin "$bin" --verifier "$tools/alkali-verify-rpc"
python -m compiler.reassembly.placement "$rpc/placements" --native "$rpc/native" \
    --verifier "$tools/alkali-verify-rpc" --owner-cpus 4
python -m compiler.reassembly.target "$rpc/builds" --native "$rpc/native" \
    --cross-sdk "$cross_sdk" --clang "$arm_clang" --placements "$rpc/placements"
python -m compiler.alkali_arm.replay select "$rpc/selection" --ir "$rpc/native/input.mlir" \
    --target "$target_profile" --mapper "$tools/alkali-map-arm"
python -m compiler.alkali_arm.replay bind-rpc "$rpc/binding" --selected "$rpc/selection" \
    --native "$rpc/native" --placements "$rpc/placements" --compiler "$bin/ep2c-opt" \
    --translator "$bin/mlir-translate" --depth 512 --publish 64 --retire 64

python - "$rpc" "$platform_report" "$target" "$target_dir" <<'PY'
import json
from pathlib import Path
import sys

rpc, report = map(Path, sys.argv[1:3])
target, directory = sys.argv[3:]
platform = json.loads(report.read_text())
site = dict(native=str(rpc / "native"), placements=str(rpc / "placements"),
            builds={p.name: str(p) for p in (rpc / "builds").iterdir() if p.is_dir()},
            ssh=["ssh", "-T", target], hostname=platform["hostname"],
            directory=directory, cpus=platform["allowed_cpus"], environment_id=target)
inputs = {"site": "inputs/pulsed.bin", "site64": "development/bytes-64-burst-1.bin",
          "site512": "development/bytes-512-burst-1.bin"}
for name, source in inputs.items():
    (rpc / f"{name}.json").write_text(json.dumps(dict(site, workload=str(rpc / source))))
PY
~~~

Calibrate on both development inputs, then run the pulsed holdout.

~~~bash
python -m experiments.rpc.timing_panel "$rpc/panel64" --config "$rpc/site64.json" prepare --calibration
python -m experiments.rpc.timing_panel "$rpc/panel512" --config "$rpc/site512.json" prepare --calibration --reverse
python -m experiments.rpc.timing_panel "$rpc/panel64" --config "$rpc/site64.json" step --triplets 10
python -m experiments.rpc.timing_panel "$rpc/panel512" --config "$rpc/site512.json" step --triplets 10
python -m experiments.rpc.timing_panel "$rpc/panel64" --config "$rpc/site64.json" fit \
    --other-panel "$rpc/panel512" --other-config "$rpc/site512.json" --output "$rpc/calibration.json"
~~~

If the fit reports a missing layout, prepare a new panel with
`--supplement-for` and the original panel directory. Run three triplets
per missing layout and pass the new panel to `fit` with
`--first-supplement` or `--other-supplement`.

~~~bash
site="$rpc/site.json"
study="$rpc/study"
python -m experiments.rpc.study "$rpc/plan" --config "$site" plan \
    --calibration "$rpc/calibration.json" --alkali-binding "$rpc/binding/binding.json"
python -m experiments.rpc.study "$study" --config "$site" prepare --plan "$rpc/plan/plan.json"
python -m experiments.rpc.study "$study" --config "$site" step --groups 12
python -m experiments.rpc.study "$study" --config "$site" report > "$study/report.json"
~~~

Repeat until `prefix.status` and `comparison.status` are `complete`.
`comparison.results` gives the selected layout and confirmed throughput in
fragments per second. The selection clocks use the same fields as NFChain.

### Request steering

Build the steering layouts with the target's cache-line size, then replay
the generated requests with the same CPU allocation. The measured profile
uses 64-byte cache lines.

~~~bash
steering="$work/steering"
mkdir "$steering"
cache_line_bytes=64
site="$steering/site.json"
study="$steering/study"
python -m compiler.steering.cohort "$steering/input.bin" \
    --seed 1035999229 --requests 124000 --burstiness 35 \
    --dispersed-service 1 --dispersed-service 5 --dispersed-service 9 --dispersed-service 13
python -m compiler.steering.build "$steering/native" --sdk-bin "$bin" \
    --verifier "$tools/alkali-verify-steering" --cache-line-bytes "$cache_line_bytes"
python -m compiler.steering.arm "$steering/arm" --native "$steering/native" \
    --cross-sdk "$cross_sdk" --clang "$arm_clang"
python -m compiler.alkali_arm.steering "$steering/binding" --native "$steering/native" \
    --workload "$steering/input.bin" --target "$target_profile" --mapper "$tools/alkali-map-arm" \
    --compiler "$bin/ep2c-opt" --translator "$bin/mlir-translate" --cache-line-bytes "$cache_line_bytes" \
    --cpu "${cpus[0]}" --cpu "${cpus[1]}" --cpu "${cpus[2]}" --cpu "${cpus[3]}" --cpu "${cpus[4]}"

cat > "$site" <<JSON
{
  "workload": "$steering/input.bin", "native": "$steering/native", "arm": "$steering/arm",
  "cache_line_bytes": $cache_line_bytes, "environment_id": "$target",
  "hostname": "$(ssh -T "$target" uname -n)", "directory": "$target_dir",
  "cpus": [${cpus[0]}, ${cpus[1]}, ${cpus[2]}, ${cpus[3]}, ${cpus[4]}], "ssh": ["ssh", "-T", "$target"]
}
JSON

python -m experiments.steering.study "$study" --config "$site" prepare \
    --alkali-binding "$steering/binding/binding.json" --reference steering-0000111122223333-d64-p8
python -m experiments.steering.study "$study" --config "$site" step --processes 12
python -m experiments.steering.study "$study" --config "$site" report > "$study/report.json"
~~~

Repeat until `complete` is true. Use eligible `brackets` for rates in events
per second. `acquisition` records active selection time in `active_ns`.

### Throughput table

Make one row each for NFChain uniform, NFChain bursty, MAWI-derived NFChain,
request steering, and pulsed RPC. Read `confirmed_throughput_pps` from
`comparisons.cold.results` for NFChain and `comparison.results` for RPC and
steering. The units are packets, fragments, and events per second,
respectively.

| Column | NFChain key | RPC and steering key |
| --- | --- | --- |
| Alkali | `alkali` | `alkali` |
| Top One | `analytical_all` | `analytical` |
| Top Two | `analytical_shortlist` | `top-two` |
| Frozen | `frozen` | `frozen` |
| Adaptive | `adaptive` | `adaptive` |

For a fresh five-method comparison, divide each rate by the highest rate
in its row and multiply by 100. To follow the paper's reference convention,
divide by the measured rate of Top Two for NFChain, the fastest confirmed
candidate for steering, or the deep, owner-grouped layout for RPC. Compute
each measurement block separately if reporting a range.

Alkali and Top One select a layout before measuring it. Top Two measures
its two nominees to choose a layout. Frozen and adaptive each use 24
selection trials for NFChain and RPC or 12 for steering, including the five
shared opening trials. Independent finalist confirmation is counted separately.

## Search settings and other targets

NFChain design, RPC plan and steering prepare accept `--budget` and
`--search-settings settings.json`. The budget includes the five shared
opening trials. Both learned searches use the same settings. Omitted keys
use the defaults in [search/settings.py](search/settings.py).

For another compatible Arm64 target, supply its profile, CPU allocation
and measurements. Adding an architecture requires adapting the
[build and lowering contract](build_contract.py) and the
[replay runner](benchmark.py) for its executable format, deployment and
output verification.
