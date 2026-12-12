"""Build the verified steering worker for Linux/AArch64 without packet I/O libraries."""

import argparse
import json
from pathlib import Path
import shutil
from time import monotonic_ns

from compiler.command_evidence import command, digest, write_json
from compiler.dpdk.contract import executable_target
from compiler.nfchain import cross_sdk
from compiler.steering.placement import admitted_worker, strides


SOURCE_DIRECTORY = Path(__file__).resolve().parent


def replay_sources(directory=SOURCE_DIRECTORY):
    return {name: digest(directory / name) for name in ("runtime.c", "replay.c", "runtime.h")}


def build(output, native, sdk_config, compiler="clang"):
    native = native.resolve(strict=True)
    sdk = cross_sdk.bind(sdk_config, sdk_config["image"])
    sysroot = sdk["sysroot"]
    driver = shutil.which(compiler)
    if driver is None:
        raise ValueError("require an AArch64-capable Clang")
    compiler_sha256 = digest(driver)
    receipt = json.loads((native / "build.json").read_bytes())
    worker = admitted_worker(native)["worker_sha256"]
    cache_line = receipt["cache_line_bytes"]
    sources = replay_sources()
    if (worker != receipt["worker_sha256"] or replay_sources(native) != sources
            or any(receipt["sources"].get(key) != value for key, value in sources.items())):
        raise ValueError("rebuild the steering worker with this checkout before linking for Arm")

    output.mkdir()
    phases = {}

    def run(name, *argv):
        start = monotonic_ns()
        command(output, name, [driver, *map(str, argv)])
        phases[name] = monotonic_ns() - start

    flags = ["-O2", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-override-module",
             "--target=aarch64-linux-gnu", f"--sysroot={sysroot}"]
    obj = output / "worker.o"
    run("worker", *flags, "-c", native / "worker.ll", "-o", obj)
    binaries = {}
    link_prefix, libraries = cross_sdk.arm_link_parts(driver, sysroot, sdk["linker"], sdk["libgcc"])
    for stride in strides(cache_line):
        defines = [f"-DSTEERING_CACHE_LINE_BYTES={cache_line}",
                   f"-DSTEERING_DEPTH_STRIDE_BYTES={stride}"]
        objects = []
        for source in ("runtime", "replay"):
            target = output / f"{source}-{stride}.o"
            run(f"{source}-{stride}", *flags, *defines, "-pthread", "-c", native / f"{source}.c", "-o", target)
            objects.append(target)
        binary = output / f"steering-{stride}.elf"
        run(f"link-{stride}", *link_prefix[1:], obj, *objects, *libraries, "-o", binary)
        executable_target(binary)
        binaries[str(stride)] = digest(binary)
    if digest(driver) != compiler_sha256 or cross_sdk.bind(sdk_config, sdk_config["image"]) != sdk:
        raise ValueError("steering compiler or cross SDK changed during the build")
    path = output / "build.json"
    write_json(path, dict(worker_sha256=worker, cache_line_bytes=cache_line, compiled_worker_sha256=digest(obj),
                          binary_sha256=binaries, sources=sources, compiler_sha256=compiler_sha256,
                          sysroot_sha256=sdk["sysroot_sha256"], phases_ns=phases))
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--cross-sdk", type=Path, required=True)
    parser.add_argument("--clang", default="clang")
    args = parser.parse_args()
    try:
        sdk = json.loads(args.cross_sdk.read_bytes())
        print(build(args.output, args.native, sdk, args.clang))
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"Steering Arm build failed with {error}\n")


if __name__ == "__main__":
    main()
