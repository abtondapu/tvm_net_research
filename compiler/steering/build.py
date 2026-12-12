"""Lower and verify the steering worker before Arm code generation."""

import argparse
import json
from pathlib import Path
import shutil
from time import monotonic_ns

from compiler.command_evidence import command, digest, write_json
from compiler.steering.placement import PROOF, strides


ROOT = Path(__file__).resolve().parent
SOURCES = ("scoped.ep2", "verify.cpp", "runtime.h", "runtime.c", "replay.c")
LOWERING = ("--ep2-context-infer", "--ep2-context-to-argument", "-canonicalize", "-cse",
            "--ep2-lower-llvm=generate=raw", "--convert-cf-to-llvm", "--convert-arith-to-llvm")


def build(output, sdk_bin, verifier, cache_line_bytes):
    strides(cache_line_bytes)
    sdk_bin = Path(sdk_bin).resolve(strict=True)
    tools = {name: str((sdk_bin / name).resolve(strict=True))
             for name in ("ep2c", "ep2c-opt", "mlir-translate")}
    tools["verifier"] = str(Path(verifier).resolve(strict=True))
    hashes = {name: digest(path) for name, path in tools.items()}
    output = Path(output).resolve()
    output.mkdir(parents=True)
    for name in SOURCES:
        shutil.copyfile(ROOT / name, output / name)

    phases = {}

    def run(name, argv):
        start = monotonic_ns()
        result = command(output, name, list(map(str, argv)))
        phases[name] = monotonic_ns() - start
        return result

    verifier = output / "verify-steering"
    shutil.copy2(tools["verifier"], verifier)
    frontend, lowered, worker = (output / name for name in ("input.mlir", "lowered.mlir", "worker.ll"))
    run("frontend", [tools["ep2c"], output/"scoped.ep2", "-o", frontend])
    run("lower", [tools["ep2c-opt"], frontend, *LOWERING, "-o", lowered])
    run("translate", [tools["mlir-translate"], "--mlir-to-llvmir", lowered, "-o", worker])
    verified = run("ownership", [verifier, worker])
    proof = json.loads(verified.stdout)
    if proof != PROOF:
        raise ValueError("lowered steering proof differs from the application ABI")
    write_json(output/"ownership.json", dict(proof=proof, worker_sha256=digest(worker),
        source_sha256=digest(output/"scoped.ep2"), verifier_sha256=digest(verifier)))

    if hashes != {name: digest(path) for name, path in tools.items()}:
        raise ValueError("a steering tool changed during build")
    write_json(output/"build.json", dict(cache_line_bytes=cache_line_bytes,
        sources={name: digest(output/name) for name in SOURCES}, tools=hashes,
        worker_sha256=digest(worker), ownership_sha256=digest(output/"ownership.json"), phases_ns=phases))
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--sdk-bin", type=Path, required=True)
    parser.add_argument("--verifier", type=Path, required=True)
    parser.add_argument("--cache-line-bytes", type=int, required=True)
    args = parser.parse_args()
    try:
        result = build(args.output, args.sdk_bin, args.verifier, args.cache_line_bytes)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Cannot build service-scoped steering due to {exc}\n")
    print(result / "build.json")


if __name__ == "__main__":
    main()
