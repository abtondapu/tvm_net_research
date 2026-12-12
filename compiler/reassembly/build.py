"""Lower and verify the RPC fragment worker before Arm code generation."""

import argparse
from pathlib import Path
import shutil

from compiler.command_evidence import command, digest, write_json

ROOT = Path(__file__).resolve().parent
INPUTS = ("admit.ep2", "runtime.c", "runtime.h", "dispatch.c", "dispatch.h", "replay.c")
LOWERING = ("--ep2-context-infer", "--ep2-context-to-argument", "-canonicalize", "-cse",
            "--ep2-lower-llvm=generate=raw", "--convert-cf-to-llvm", "--convert-arith-to-llvm")


def build(output, sdk_bin, verifier, *, source=ROOT / "admit.ep2"):
    output = Path(output).resolve()
    sdk_bin = Path(sdk_bin).resolve(strict=True)
    tools = {name: str((sdk_bin / name).resolve(strict=True))
             for name in ("ep2c", "ep2c-opt", "mlir-translate")}
    tools["verifier"] = str(Path(verifier).resolve(strict=True))
    hashes = {name: digest(path) for name, path in tools.items()}
    output.mkdir(parents=True)
    for name in INPUTS:
        shutil.copyfile(source if name == "admit.ep2" else ROOT / name, output / name)
    frontend = str(output / "input.mlir")
    lowered = str(output / "lowered.mlir")
    worker = str(output / "admit.ll")
    command(output, "frontend", [tools["ep2c"], str(output / "admit.ep2"), "-o", frontend])
    command(output, "source-check", [tools["verifier"], frontend])
    command(output, "lower", [tools["ep2c-opt"], frontend, *LOWERING, "-o", lowered])
    command(output, "translate", [tools["mlir-translate"], "--mlir-to-llvmir", lowered, "-o", worker])
    command(output, "verify", [tools["verifier"], frontend, worker])
    if hashes != {name: digest(path) for name, path in tools.items()}:
        raise ValueError("RPC tool changed while building")
    files = {file.name: digest(file) for file in sorted(output.iterdir())}
    write_json(output / "verification.json", {
        "kind": "rpc-native-admission-v4", "files": files,
        "tools": {name: {"path": path, "sha256": hashes[name]} for name, path in tools.items()},
    })
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--sdk-bin", type=Path, required=True)
    parser.add_argument("--verifier", type=Path, required=True)
    parser.add_argument("--source", type=Path, default=ROOT / "admit.ep2")
    args = parser.parse_args()
    try:
        output = build(args.output, args.sdk_bin, args.verifier, source=args.source)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Cannot verify RPC worker due to {error}\n")
    print(output / "verification.json")


if __name__ == "__main__":
    main()
