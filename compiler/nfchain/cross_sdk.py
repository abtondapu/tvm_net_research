"""Bind and link with a prepared Linux AArch64 DPDK sysroot on the host."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shlex
from time import monotonic_ns

from compiler.command_evidence import command, digest, write_json
from compiler.dpdk.contract import VERSION, executable_target
from compiler.nfchain import app_contract


TOOLS = ("linker", "libgcc", "pkg_config", "readelf")
PROBES = {"version": ("--modversion",), "cflags": ("--cflags",), "libraries": ("--static", "--libs")}
LIBDIR = "usr/lib/aarch64-linux-gnu"
LINK_VERSION = 3


def tree_digest(root):
    """Fingerprint file contents and symlinks without following guest symlinks."""
    root = Path(root).resolve(strict=True)
    result = sha256()
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            entry = ("link", os.readlink(path))
        elif path.is_file():
            entry = ("file", digest(path))
        elif path.is_dir():
            continue
        else:
            raise ValueError("unexpected entry in the Arm sysroot")
        result.update(json.dumps([path.relative_to(root).as_posix(), *entry]).encode() + b"\n")
    return result.hexdigest()


def bind(config, image):
    if (set(config) != {"image", "sysroot", "sysroot_sha256", *TOOLS} or config["image"] != image
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", image)):
        raise ValueError("supply a cross SDK bound to the calibration image and sysroot digest")
    root = Path(config["sysroot"]).resolve(strict=True)
    if tree_digest(root) != config["sysroot_sha256"]:
        raise ValueError("Arm sysroot differs from its pinned contents")
    paths = {name: Path(config[name]) for name in TOOLS}
    if any(not path.is_absolute() or not path.is_file() or
           (name != "libgcc" and not os.access(path, os.X_OK)) for name, path in paths.items()):
        raise ValueError("cross SDK requires absolute paths to its tools and compiler support archive")
    return dict(config, sysroot=str(root), tools_sha256={name: digest(path) for name, path in paths.items()})


def _check_sdk(sdk):
    if (any(digest(sdk[name]) != sdk["tools_sha256"][name] for name in TOOLS)
            or tree_digest(sdk["sysroot"]) != sdk["sysroot_sha256"]):
        raise ValueError("Arm SDK or cross link tools changed")


def _probe_commands(sdk):
    root = Path(sdk["sysroot"])
    paths = (root / "usr/local/lib/aarch64-linux-gnu/pkgconfig", root / LIBDIR / "pkgconfig",
             root / "usr/share/pkgconfig")
    pkg = ["/usr/bin/env", "-i", "PKG_CONFIG_SYSROOT_DIR=/sdk", "PKG_CONFIG_PATH=",
           "PKG_CONFIG_LIBDIR=" + os.pathsep.join(map(str, paths)), sdk["pkg_config"]]
    return {name: [*pkg, *args, "libdpdk"] for name, args in PROBES.items()}


def _recorded(directory, name, argv):
    recorded = json.loads((directory / f"{name}.command.json").read_bytes())
    if recorded != dict(argv=argv, returncode=0, stdin_sha256=None):
        raise ValueError(f"retained {name} differs from its completed cross SDK command")
    return (directory / f"{name}.stdout").read_text().strip()


def arm_link_parts(codegen, root, linker, libgcc, *, cflags=()):
    """Return the compiler prefix and system tail for a non-PIE Arm executable."""
    ld = Path(root) / LIBDIR
    prefix = [codegen, "--target=aarch64-unknown-linux-gnu", f"--sysroot={root}", f"--ld-path={linker}",
              *cflags, "-fno-pie", "-no-pie", "-nostdlib", f"-L{ld}", f"-Wl,-rpath-link,{ld}",
              "-Wl,-dynamic-linker,/lib/ld-linux-aarch64.so.1", str(ld / "crt1.o"), str(ld / "crti.o")]
    tail = [libgcc, "-l:libc.so.6", "-l:libc_nonshared.a", "-l:libgcc_s.so.1", str(ld / "crtn.o")]
    return prefix, tail


def dpdk_flags(directory, sdk, *, run_probes=False):
    """Read or collect the pinned SDK's DPDK compiler and linker flags."""
    probes = _probe_commands(sdk)
    if run_probes:
        for name, argv in probes.items():
            command(directory, name, argv, timeout_seconds=20)
    values = {name: _recorded(directory, name, argv) for name, argv in probes.items()}
    if values["version"] != VERSION:
        raise ValueError("cross SDK DPDK version differs from the pipeline runtime contract")
    root = Path(sdk["sysroot"])

    def flags(name):
        return [item[:2] + str(root / item[7:]) if item.startswith(("-I/sdk/", "-L/sdk/")) else item
                for item in shlex.split(values[name])]

    cflags = flags("cflags")
    return cflags, ["-l:libm.so.6" if item == "-lm" else item for item in flags("libraries")]


def _commands(directory, binding, sdk, codegen, *, run_probes=False):
    output = directory / "outputs"
    root = Path(sdk["sysroot"])
    cflags, libs = dpdk_flags(output, sdk, run_probes=run_probes)
    driver, syslibs = arm_link_parts(codegen, root, sdk["linker"], sdk["libgcc"])
    driver.extend((f"-ffile-prefix-map={directory}=/nfchain-build", f"-ffile-prefix-map={root}=/sdk",
                   "-fdebug-compilation-dir=/nfchain-build"))
    libs.extend(syslibs)
    forward = app_contract.compile_arguments(
        cflags, libs, source_directory=directory / "inputs", output_directory=output,
        compiler_command=driver, resource_profile=binding["resource_profile"],
        table_profile=binding["table_profile"],
        payload_signature=bool(app_contract.payload_signature_sources(binding.get("program_contract"))))
    constants = [codegen, "--target=aarch64-unknown-linux-gnu", f"--sysroot={root}", *cflags,
                 "-dM", "-E", "-include", "rte_config.h", "-x", "c", "/dev/null"]
    elf = [sdk["readelf"], "--program-headers", "--dynamic", "--wide", str(output / "forward.elf")]
    return dict(constants=constants, link=forward, elf=elf)


def link(directory, binding, sdk, codegen):
    _check_sdk(sdk)
    commands = _commands(directory, binding, sdk, codegen, run_probes=True)
    output = directory / "outputs"
    command(output, "constants", commands["constants"], timeout_seconds=20)
    started = monotonic_ns()
    command(output, "link", commands["link"], timeout_seconds=60)
    duration = monotonic_ns() - started
    command(output, "elf", commands["elf"], timeout_seconds=20)
    write_json(directory / "cross-link.json", {"version": LINK_VERSION, "codegen": codegen, "duration_ns": duration})
    _check_sdk(sdk)


def facts(directory, binding, sdk):
    """Recheck the compiler driver, flags and foreign ELF without launching it."""
    record = json.loads((directory / "cross-link.json").read_bytes())
    if record.keys() != {"version", "codegen", "duration_ns"} or record["version"] != LINK_VERSION:
        raise ValueError("expected the current cross link command receipt")
    worker = directory / "inputs/worker.aarch64.o"
    codegen = [record["codegen"], "--target=aarch64-linux-gnu", "-O2", "-c",
               str(directory / "inputs/generated.ll"), "-o", str(worker)]
    _recorded(directory, "codegen", codegen)
    commands = _commands(directory, binding, sdk, record["codegen"])
    observed = {name: _recorded(directory / "outputs", name, argv) for name, argv in commands.items()}
    binary = directory / "outputs/forward.elf"
    matches = re.findall(r"^#define RTE_MAX_LCORE ([0-9]+)$", observed["constants"], re.MULTILINE)
    needed = re.findall(r"Shared library: \[([^]]+)\]", observed["elf"])
    if (len(matches) != 1 or int(matches[0]) < sum(binding["candidate"]["replicas"]) + 1
            or "/lib/ld-linux-aarch64.so.1" not in observed["elf"] or "libc.so.6" not in needed
            or any(not re.fullmatch(r"lib[a-zA-Z0-9_-]+\.so(?:\.[0-9]+)*", dep) or dep.startswith("librte_")
                   for dep in needed)
            or type(record["duration_ns"]) is not int or record["duration_ns"] <= 0):
        raise ValueError("cross-linked ELF differs from the standalone Linux/Arm runtime contract")
    return dict(binary=executable_target(binary), binary_sha256=digest(binary),
                sdk_unused_lcore=int(matches[0]), link_ns=record["duration_ns"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Fingerprint an unpacked Arm DPDK sysroot")
    parser.add_argument("sysroot", type=Path)
    print(tree_digest(parser.parse_args().sysroot))
