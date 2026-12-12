"""One pinned DPDK image recipe for upstream I/O and generated-worker checks."""

import argparse
import json
import shutil
import subprocess
import tarfile
import urllib.request
from pathlib import Path
from uuid import uuid4

from compiler.command_evidence import digest


SOURCE_URL = "https://fast.dpdk.org/rel/dpdk-24.11.8.tar.xz"
SOURCE_SHA256 = "f3dbfac841b2db8e53a97d68a5e14ebc943327a955f0afb97f8c14f544fbc4aa"
RECIPE = Path(__file__).resolve().parent
ARM_LIB = "usr/lib/aarch64-linux-gnu"
DPDK_LIB = "usr/local/lib/aarch64-linux-gnu"
LOADER = "ld-linux-aarch64.so.1"
PLATFORM = "linux/arm64"
SDK_PATHS = ("usr/local", "usr/include", ARM_LIB, "usr/share/pkgconfig", "lib", f"usr/lib/{LOADER}")


def build_image(directory):
    """Retain recipe/source/commands and execute only the daemon-resolved image."""
    directory.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(RECIPE / "Dockerfile", directory / "Dockerfile")
    shutil.copyfile(Path(__file__), directory / "build.py")
    archive = directory / "dpdk.tar.xz"
    urllib.request.urlretrieve(SOURCE_URL, archive)
    if digest(archive) != SOURCE_SHA256:
        raise ValueError("DPDK source archive differs from its pinned SHA-256")
    (directory / ".dockerignore").write_text("*\n!Dockerfile\n!dpdk.tar.xz\n")
    reference = f"alkali-dpdk:build-{uuid4().hex}"
    (directory / "image-reference.txt").write_text(reference + "\n")
    command = ["docker", "build", "--progress=plain", "--platform", PLATFORM, "-t", reference, str(directory)]
    (directory / "build-command.json").write_text(json.dumps(command, indent=2) + "\n")
    with (directory / "build.log").open("w") as log:
        subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, check=True)
    inspected, = json.loads(subprocess.check_output(["docker", "image", "inspect", reference], text=True))
    identity = {key: inspected[key] for key in ("Id", "Os", "Architecture")}
    (directory / "image.json").write_text(json.dumps(identity, indent=2) + "\n")
    if PLATFORM != f"{identity['Os']}/{identity['Architecture']}":
        raise ValueError(f"DPDK image target differs from requested {PLATFORM}")
    (directory / "image-id.txt").write_text(identity["Id"] + "\n")
    return identity["Id"]

def validate_arm_sysroot(archive):
    """Check the link-time files and both aliases used by glibc's linker script."""
    with tarfile.open(archive, "r:") as tree:
        entries = {entry.name: entry for entry in tree}
    for name, target in (("lib", "usr/lib"), (f"usr/lib/{LOADER}", f"aarch64-linux-gnu/{LOADER}")):
        if name not in entries or not entries[name].issym() or entries[name].linkname != target:
            raise ValueError(f"Arm SDK is missing the required loader alias {name} -> {target}")
    required = [f"{ARM_LIB}/{name}" for name in ("crt1.o", "crti.o", "crtn.o", "libc.so", LOADER)]
    required.extend(f"{DPDK_LIB}/{name}" for name in ("librte_eal.a", "librte_bus_vdev.a", "librte_net_ring.a"))
    for name in required:
        if name not in entries or not entries[name].isfile() or entries[name].size == 0:
            raise ValueError(f"Arm SDK is missing {name}")


def export_arm_sysroot(directory):
    """Build from the pinned public recipe and export a standalone Linux Arm64 SDK."""
    directory.mkdir()
    image = build_image(directory / "image")
    archive = directory / "sysroot.tar"

    def export(entrypoint, arguments, output):
        argv = ["docker", "run", "--rm", "--pull=never", "--network=none", "--entrypoint", entrypoint,
                image, *arguments]
        with (directory / output).open("xb") as stream:
            subprocess.run(argv, stdout=stream, check=True, timeout=120)

    export("/bin/tar", ["-C", "/", "-cf", "-", *SDK_PATHS], archive.name)
    validate_arm_sysroot(archive)
    export("/bin/cat", ["/opt/toolchain.txt"], "package-versions.txt")
    export("/bin/cat", ["/opt/apt-release-sha256.txt"], "apt-release-sha256.txt")
    receipt = directory / "sysroot.json"
    receipt.write_text(json.dumps({
        "architecture": "linux/arm64",
        "image": image,
        "dpdk_source_url": SOURCE_URL,
        "dpdk_source_sha256": SOURCE_SHA256,
        "dockerfile_sha256": digest(directory / "image/Dockerfile"),
        "export_paths": list(SDK_PATHS),
        "output_sha256": {name: digest(directory / name) for name in
                          (archive.name, "package-versions.txt", "apt-release-sha256.txt")},
    }, indent=2, sort_keys=True) + "\n")
    return receipt


def main():
    parser = argparse.ArgumentParser(description=export_arm_sysroot.__doc__)
    parser.add_argument("output", type=Path, help="new directory for the SDK archive and build receipt")
    args = parser.parse_args()
    print(export_arm_sysroot(args.output))


if __name__ == "__main__":
    main()
