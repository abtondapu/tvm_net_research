"""Validate NFChain cut values and worker mappings."""

from collections import Counter
from hashlib import sha256
import json
import re

from compiler.command_evidence import command
from compiler.nfchain.app_contract import WIDE_TABLE_PROFILE
from compiler.nfchain.payload_contract import PAYLOAD_SIGNATURE_CONTRACT


INGRESS = "__handler_NET_RECV_process_packet"
REMATERIALIZE = {"ep2.constant", "ep2.global_import"}
WIDTHS = (8, 16, 32, 64)
BASE_SOURCE_SHA256 = "7b0cdd4c79ec392f001bdff2f3ba14d32b662c2c6dafce03928ed9fc5217666d"
WIDE_SOURCE_SHA256 = "cf6ec3d30e4bc62fca9f8f1a2bd3ee7edfbe9da01e4e4c30832edad1c8e0bdad"
SIGNATURE_SOURCE_SHA256 = "54bdbb6cd2e089f131daebd141b64fcfe85ecd2b66ac3c91718d658235d4676c"


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def record_bytes(info):
    if info["kind"] == "integer" and info["bits"] in (8, 16, 24, 32, 48, 64):
        return info["bits"] // 8
    if info["kind"] == "struct" and info["event"] is False and info["fields"]:
        sizes = [record_bytes(field) for field in info["fields"]]
        return sum(sizes) if all(sizes) else 0
    return 0


def key(reference):
    return ("arg", reference["arg"]) if "arg" in reference else (reference["op"], reference["result"])


def effect(operation):
    if access := operation.get("table_access"):
        return (access["kind"], access["table"])
    if packet := operation.get("packet_buffer"):
        return (operation["name"], packet["offset_bits"], packet["record_width_bits"])
    if read := operation.get("packet_read"):
        if "length" in read:
            return (operation["name"], read["offset_bits"], read["length"])
        return (operation["name"], read["offset_bits"])
    if operation["event_dispatch"]:
        return ("dispatch",)
    return None


def stage_effects(operations):
    return [item for operation in operations if (item := effect(operation)) is not None]


def handoff(operations, arguments, cut):
    suffix = set(range(cut, len(operations)))
    uses = Counter(key(value) for operation in operations for value in operation["operands"])
    suffix_uses = Counter(key(value) for operation in operations[cut:] for value in operation["operands"])
    for operation in operations[:cut]:
        result = (operation["id"], 0)
        if operation["name"] in REMATERIALIZE and uses[result] and uses[result] == suffix_uses[result]:
            suffix.add(operation["id"])
    live = {}
    for operation in operations:
        if operation["id"] not in suffix:
            continue
        for reference in operation["operands"]:
            origin, result = key(reference)
            if origin == "arg":
                live.setdefault((origin, result), arguments[result])
            elif origin not in suffix:
                live.setdefault((origin, result), operations[origin]["results"][result])
    if [(origin, index) for (origin, index), info in live.items() if info["kind"] == "buffer"] != [("arg", 0)]:
        return None

    if not supported_live_values(operations, live.items()):
        return None
    return [dict(value={"arg": index} if origin == "arg" else {"op": origin, "result": index}, type=info)
            for (origin, index), info in live.items()]


def supported_live_values(operations, live):
    """Check the native event representation and independent record storage."""
    # LLVM may lower successive struct updates to the same storage. Preserve
    # that relationship by declining handoffs with multiple live aliases
    roots = set()
    for (origin, index), info in live:
        if info["kind"] == "struct":
            if origin == "arg" or not 0 < record_bytes(info) <= 64:
                return False
            while operations[origin]["name"] == "ep2.struct_update":
                origin, index = key(operations[origin]["operands"][0])
                if origin == "arg":
                    return False
            if (operations[origin]["name"] not in {"ep2.extract", "ep2.lookup", "ep2.init"}
                    or (origin, index) in roots):
                return False
            roots.add((origin, index))
        elif info["kind"] != "buffer" and (info["kind"] != "integer" or info["bits"] not in WIDTHS):
            return False
    return True


def unplaced_stage(descriptor):
    stage, = descriptor["ordered_stages"]
    args, ops = stage["arguments"], stage["operations"]
    if (descriptor["kind"] != "nfchain-typed-ir-descriptor-v1" or stage["symbol"] != INGRESS
            or stage["workers"] or len(args) != 1 or args[0]["kind"] != "buffer"
            or [op["id"] for op in ops] != list(range(len(ops)))
            or stage["successors"] != ["__handler_NET_SEND_net_send"]
            or any(op["operands"][0] != {"arg": 0} for op in ops if "packet_buffer" in op)):
        raise ValueError("expected unplaced straight-line NFChain with one packet cursor")
    return stage


def validate_mapping(path, stages, replicas, *, atoms=None):
    events = ["NET_RECV", *(f"NET_RECV_{i}" for i in range(1, len(replicas)))]
    atoms = ["process_packet"] * len(events) if atoms is None else atoms
    handlers = [f"__handler_{event}_{atom}" for event, atom in zip(events, atoms, strict=True)]
    successors = [*handlers[1:], "__handler_NET_SEND_net_send"]
    expected, first = [], 1
    for count in replicas:
        expected.append([f"cu{i}" for i in range(first, first + count)])
        first += count
    if ([stage["symbol"] for stage in stages] != handlers
            or [stage["workers"] for stage in stages] != expected
            or [stage["successors"] for stage in stages] != [[name] for name in successors]):
        raise ValueError("mapped worker identities or successor routes changed")
    mapped = path.read_text()
    controllers = re.findall(
        r'^  ep2.func @__controller_(\w+)\(\) attributes \{event = "(\w+)", type = "controller"\} \{\n(.*?)^  \}',
        mapped, re.MULTILINE | re.DOTALL)
    if ([(name, event) for name, event, _ in controllers] != [(event, event) for event in events[1:]]
            or mapped.count('type = "controller"') != len(controllers)
            or mapped.count('"ep2.connect"') != len(controllers)):
        raise ValueError("mapped controller identities or queue count changed")
    for i, (_, _, body) in enumerate(controllers):
        upstream, downstream = replicas[i:i + 2]
        ports = re.findall(r'^    (%\d+) = "ep2.constant"\(\) <\{value = #ep2.port<"([^"]+)" : '
                           r'"([^"]+)", (\d+)>\}> : \(\) -> !ep2.port<(true|false), (true|false)>$',
                           body, re.MULTILINE)
        routes = [(events[i], atoms[i], str(worker), "true", "false") for worker in range(upstream)]
        routes += [(events[i + 1], atoms[i + 1], str(worker), "false", "true") for worker in range(downstream)]
        operands = ", ".join(symbol for symbol, *_ in ports)
        # match the queue emitted by the pinned Alkali canonicalizer
        queue = (f'"ep2.connect"({operands}) <{{method = "Queue", operandSegmentSizes = '
                 f'array<i32: {upstream}, {downstream}>, parameters = [32]}}> :')
        if [port[1:] for port in ports] != routes or not any(line.strip().startswith(queue) for line in body.splitlines()):
            raise ValueError("mapped controller does not connect adjacent stage replicas")


def describe(directory, label, tool, baseline):
    return json.loads(command(directory, label, [tool, str(baseline)]).stdout)


def source_contract(source_sha256):
    if source_sha256 != SIGNATURE_SOURCE_SHA256:
        raise ValueError("expected the admitted NFChain classifier")
    return WIDE_TABLE_PROFILE, PAYLOAD_SIGNATURE_CONTRACT


def widen(source):
    if sha256(source).hexdigest() != BASE_SOURCE_SHA256:
        raise ValueError("expected the unplaced NFChain program")
    widened = re.sub(rb"(!ep2\.table<i\d+, !ep2\.struct<[^>]+>, )64>", rb"\g<1>4096>", source)
    if sha256(widened).hexdigest() != WIDE_SOURCE_SHA256:
        raise ValueError("widened NFChain IR differs from the checked table-type conversion")
    return widened
