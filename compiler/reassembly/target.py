"""Link a shared RPC worker into each admitted AArch64 layout."""

import argparse
import json
from pathlib import Path
import shutil
import time

from compiler.command_evidence import command, digest, write_json
from compiler.dpdk.contract import executable_target
from compiler.nfchain import cross_sdk
from compiler.reassembly import placement


FILES = ("admit.ll", "runtime.c", "runtime.h", "dispatch.c", "dispatch.h", "replay.c")
PLACED_KIND = "alkali-rpc-placed-arm-build-v1"
FLAGS = ("-O2", "-std=c11", "-Wall", "-Wextra", "-Werror", "-DNDEBUG", "-pthread")


def build(output, native, sdk_config, compiler="clang", *, placements):
    output = Path(output).resolve()
    native = Path(native).resolve(strict=True)
    compiler = shutil.which(compiler)
    if compiler is None:
        raise ValueError("RPC target build requires an available Clang")
    receipt = native / "verification.json"
    source_sha256 = digest(receipt)
    tool_sha256 = digest(compiler)
    source = json.loads(receipt.read_bytes())
    inputs = {name: digest(native / name) for name in FILES}
    if (source.get("kind") != "rpc-native-admission-v4"
            or any(source.get("files", {}).get(name) != hash_ for name, hash_ in inputs.items())):
        raise ValueError("RPC target source differs from the verified native build")
    placements = Path(placements).resolve(strict=True)
    catalog_sha256 = digest(placements / "placements.json")
    catalog = placement.read(placements, native)
    sdk = cross_sdk.bind(sdk_config, sdk_config["image"])
    driver, libraries = cross_sdk.arm_link_parts(compiler, sdk["sysroot"], sdk["linker"], sdk["libgcc"])
    output.mkdir(parents=True)
    worker = output / "worker.o"
    start = time.monotonic_ns()
    command(output, "worker", [
        compiler, "--target=aarch64-linux-gnu", "-O2", "-Wno-override-module",
        "-c", str(native / "admit.ll"), "-o", str(worker),
    ])
    worker_codegen = time.monotonic_ns() - start
    worker_sha256 = digest(worker)
    sources = [str(native / name) for name in ("runtime.c", "dispatch.c", "replay.c")]
    receipts = {}
    for layout in catalog["layouts"]:
        build_directory = output / layout["id"]
        build_directory.mkdir()
        executable = build_directory / "forward.elf"
        flags = (*FLAGS, f"-DRPC_COMPILED_OWNERS={layout['owners']}",
                 f"-DRPC_OWNER_MAJOR={int(layout['owner_major'])}")
        start = time.monotonic_ns()
        command(build_directory, "link", [*driver, *flags, str(worker), *sources,
                                          *libraries, "-o", str(executable)])
        link_ns = time.monotonic_ns() - start
        executable_target(executable)
        receipts[build_directory] = dict(kind=PLACED_KIND, layout=layout,
            placement_catalog_sha256=catalog_sha256, source_build_sha256=source_sha256, inputs=inputs,
            worker_object_sha256=worker_sha256, binary_sha256=digest(executable),
            compiler=dict(path=compiler, sha256=tool_sha256),
            image=dict(Id=sdk["image"], Architecture="arm64"), sysroot_sha256=sdk["sysroot_sha256"],
            phases_ns=dict(target_link=link_ns))
    if (inputs != {name: digest(native / name) for name in FILES} or digest(receipt) != source_sha256
            or digest(compiler) != tool_sha256 or digest(worker) != worker_sha256
            or cross_sdk.bind(sdk_config, sdk_config["image"]) != sdk):
        raise ValueError("RPC source or tool changed during target build")
    if digest(placements / "placements.json") != catalog_sha256 or placement.read(placements, native) != catalog:
        raise ValueError("RPC ownership catalog changed during target build")
    write_json(output / "worker-build.json", dict(worker_object_sha256=worker_sha256, codegen_ns=worker_codegen))
    for build_directory, evidence in receipts.items():
        write_json(build_directory / "arm-build.json", evidence)
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--cross-sdk", type=Path, required=True)
    parser.add_argument("--clang", default="clang")
    parser.add_argument("--placements", type=Path, required=True)
    args = parser.parse_args()
    try:
        sdk = json.loads(args.cross_sdk.read_bytes())
        print(build(args.output, args.native, sdk, args.clang, placements=args.placements))
    except (OSError, KeyError, ValueError) as error:
        parser.exit(1, f"RPC Arm build failed with {error}\n")


if __name__ == "__main__":
    main()
