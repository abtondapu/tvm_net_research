"""Derive compiled RPC ownership layouts from the checked message-key proof."""

import argparse
import json
from pathlib import Path

from compiler.command_evidence import executable, command, digest, write_json
from compiler.reassembly.cohort import MAX_BATCH, MESSAGE_LIMIT


KIND = "alkali-rpc-ownership-catalog-v1"
FACTS = dict(kind="rpc-message-ownership-v1", worker="__handler_FRAGMENT_admit", table="messages",
             source_key_argument=2, lowered_key_argument=1, message_slots=MESSAGE_LIMIT)
INPUTS = ("input.mlir", "admit.ll")
REFERENCE = "rpc-inline-static"
DEPTHS = (64, 128, 256, 512, 1024, 2048)
WIDTHS = tuple(1 << bit for bit in range(MAX_BATCH.bit_length()))


def _native_inputs(native):
    receipt = native / "verification.json"
    verification = json.loads(receipt.read_bytes())
    inputs = {name: digest(native / name) for name in INPUTS}
    if (verification["kind"] != "rpc-native-admission-v4"
            or inputs != {name: verification["files"][name] for name in INPUTS}):
        raise ValueError("RPC placement requires the verified pre-layout and lowered worker")
    return dict(receipt_sha256=digest(receipt), **inputs)


def _layouts(facts, owner_cpus):
    if facts != FACTS or any(type(facts[key]) is not int for key in ("source_key_argument", "lowered_key_argument", "message_slots")):
        raise ValueError("expected the checked RPC message-key ownership proof")
    if type(owner_cpus) is not int or not 0 <= owner_cpus <= 4:
        raise ValueError("declare up to four owner CPUs in addition to the controller")
    rows = [dict(id=REFERENCE, owners=0, owner_major=False)]
    for count in range(1, owner_cpus + 1):
        rows.append(dict(id=f"rpc-o{count}-logical", owners=count, owner_major=False))
        if count > 1:
            rows.append(dict(id=f"rpc-o{count}-owner-major", owners=count, owner_major=True))
    return rows


def prepare(output, native, verifier, *, owner_cpus):
    native = Path(native).resolve(strict=True)
    output = Path(output).resolve()
    verifier = executable(verifier)
    source, verifier_sha256 = _native_inputs(native), digest(verifier)
    output.mkdir(parents=True)
    proof = command(output, "ownership", [verifier, *(str(native / name) for name in INPUTS), "--ownership"])
    facts = json.loads(proof.stdout)
    layouts = _layouts(facts, owner_cpus)
    if source != _native_inputs(native) or verifier_sha256 != digest(verifier):
        raise ValueError("RPC worker or ownership verifier changed during placement")
    result = dict(kind=KIND, native=source, proof_sha256=digest(output / "ownership.stdout"),
                  verifier_sha256=verifier_sha256, owner_cpus=owner_cpus, reference_id=REFERENCE, layouts=layouts)
    write_json(output / "placements.json", result)
    return result


def read(directory, native):
    proof = directory / "ownership.stdout"
    catalog = json.loads((directory / "placements.json").read_bytes())
    if (catalog["kind"] != KIND or catalog["native"] != _native_inputs(native)
            or catalog["reference_id"] != REFERENCE or catalog["proof_sha256"] != digest(proof)
            or json.dumps(catalog["layouts"], sort_keys=True) != json.dumps(
                _layouts(json.loads(proof.read_bytes()), catalog["owner_cpus"]), sort_keys=True)):
        raise ValueError("RPC placements differ from the verified worker and resource allowance")
    return catalog


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--verifier", required=True)
    parser.add_argument("--owner-cpus", type=int, required=True)
    args = parser.parse_args()
    try:
        result = prepare(args.output, args.native, args.verifier, owner_cpus=args.owner_cpus)
    except (OSError, TypeError, ValueError, KeyError) as error:
        parser.exit(1, f"Cannot prepare RPC placements due to {error}\n")
    print(f"Prepared {len(result['layouts'])} RPC ownership layouts in {args.output}")


if __name__ == "__main__":
    main()
