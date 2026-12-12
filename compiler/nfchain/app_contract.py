"""Assemble the compiler arguments for the generated NFChain runtime."""

from pathlib import Path

from compiler import resource_profile as profiles

SOURCE_NAMES = ("compiler/dpdk_runtime.h", "compiler/dpdk_runtime.c",
                "compiler/nfchain/tables.h", "compiler/nfchain/tables.c",
                "compiler/nfchain/runtime.h", "compiler/nfchain/runtime.c",
                "compiler/nfchain/dpdk.h", "compiler/nfchain/dpdk.c",
                "compiler/nfchain/app.c", "compiler/runtime_profile.h")
PAYLOAD_SIGNATURE_SOURCES = ("compiler/nfchain/payload_signature.c", "compiler/nfchain/payload_signature_table.h")


def payload_signature_sources(program_contract):
    from compiler.nfchain.payload_contract import PAYLOAD_SIGNATURE_CONTRACT

    if program_contract == PAYLOAD_SIGNATURE_CONTRACT:
        return PAYLOAD_SIGNATURE_SOURCES
    return ()


DEFAULT_TABLE_PROFILE = "fixed64-v1"
WIDE_TABLE_PROFILE = "wide4096-v1"
TABLE_CAPACITIES = {DEFAULT_TABLE_PROFILE: 64, WIDE_TABLE_PROFILE: 4096}


def compile_arguments(cflags, libraries, *, source_directory, output_directory, compiler_command,
                      resource_profile, table_profile, payload_signature=False):
    profiles.get(resource_profile)
    if table_profile not in TABLE_CAPACITIES:
        raise ValueError("expected a named NFChain table profile")

    supplied = [*compiler_command[1:], *cflags, *libraries]
    for index, argument in enumerate(supplied):
        option = argument
        if option in ("-D", "-U") and index + 1 < len(supplied):
            option += supplied[index + 1]
        if option.startswith(("-DALKALI_RUNTIME_", "-UALKALI_RUNTIME_",
                              "-DNFCHAIN_TABLE_CAPACITY", "-UNFCHAIN_TABLE_CAPACITY")):
            raise ValueError("runtime resource and table macros must come from the selected profile")

    source, output = Path(source_directory), Path(output_directory)
    names = SOURCE_NAMES + (PAYLOAD_SIGNATURE_SOURCES if payload_signature else ())
    defines = ["-I" + str(source)]
    if table_profile != DEFAULT_TABLE_PROFILE:
        defines.append(f"-DNFCHAIN_TABLE_CAPACITY={TABLE_CAPACITIES[table_profile]}")
    return [*compiler_command, "-std=c11", "-D_GNU_SOURCE", "-O2", "-g", "-Wall", "-Wextra",
            "-Werror", "-pthread", *defines, *cflags,
            *[str(source / name) for name in names if name.endswith(".c")],
            str(source / "worker.aarch64.o"), "-o", str(output / "forward.elf"), *libraries]
