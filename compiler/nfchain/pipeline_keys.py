"""Match typed packet keys to the NFChain runtime decoder."""

from collections import defaultdict
from functools import cache

from compiler.nfchain.ordered import key


# each expression is an unsigned sum of network-order fields at bit offsets
# the result width supplies the wrapping arithmetic used by the decoder
ROUTES = {
    (32, ((208, 32), (240, 32), (304, 16), (320, 16))): "fid",
    (32, ((208, 32),)): "source",
    (16, ((304, 16),)): "port",
}
IDS = {None: 0, "fid": 1, "source": 2, "port": 3}


def expressions(operations, arguments, *, packet_fields=True):
    """Resolve a scalar SSA reference, declining unknown or state-derived values."""
    by_id = {op["id"]: op for op in operations}
    first_write = next((op["id"] for op in operations if op["name"] in ("ep2.emit", "ep2.emit_offset")),
                       len(operations))

    @cache
    def resolve(ref):
        origin, index = ref
        if origin == "arg":
            return arguments[index]
        op = by_id[origin]
        name = op["name"]
        if index != 0 or op["results"][0]["kind"] != "integer":
            return None
        bits = op["results"][0]["bits"]
        if name == "ep2.struct_access":
            record_ref, = op["operands"]
            record_id, result = key(record_ref)
            if record_id == "arg" or result != 0:
                return None
            extract = by_id[record_id]
            if (not packet_fields or extract["name"] != "ep2.extract" or record_id >= first_write
                    or resolve(key(extract["operands"][0])) != "packet"):
                return None
            fields = extract["results"][0]["fields"][:op["field_index"] + 1]
            if any(field["kind"] != "integer" for field in fields) or fields[-1]["bits"] != bits:
                return None
            offset = extract["packet_buffer"]["offset_bits"] + sum(field["bits"] for field in fields[:-1])
            return bits, ((offset, bits),)
        if name == "ep2.bitcast" and bits == 32:
            operand, = op["operands"]
            value = resolve(key(operand))
            if value and value[0] == 16:
                return bits, value[1]
        if name == "ep2.add" and bits == 32:
            left, right = (resolve(key(ref)) for ref in op["operands"])
            if left and right and left[0] == right[0] == bits:
                return bits, tuple(sorted(left[1] + right[1]))
        return None

    return resolve


def stage_key(operations, resolve, *, tables=None):
    keys = {resolve(key(access["key"])) for op in operations
            if (access := op.get("table_access")) and (tables is None or access["table"] in tables)}
    return ROUTES.get(next(iter(keys))) if len(keys) == 1 else None


def partitioned_stage_keys(stages, replicas):
    """Prove ownership from the realized stages and their actual event operands."""
    if (not stages or len(stages) != len(replicas)
            or any(type(count) is not int or count < 1 for count in replicas)
            or [arg["kind"] for arg in stages[0]["arguments"]] != ["buffer"]):
        raise ValueError("expected a typed packet ingress and one allocation per stage")

    accessed_in = defaultdict(set)
    written = set()
    for index, stage in enumerate(stages):
        for op in stage["operations"]:
            if access := op.get("table_access"):
                table = access["table"]
                accessed_in[table].add(index)
                if access["kind"] == "update":
                    written.add(table)
                elif access["kind"] != "lookup":
                    raise ValueError("unknown table access in a generated stage")
    if any(len(accessed_in[table]) != 1 for table in written):
        raise ValueError("a mutable table is accessed by multiple stages")

    routes = []
    arguments = ("packet",)
    original_bytes = True
    for index, (stage, count) in enumerate(zip(stages, replicas, strict=True)):
        operations = stage["operations"]
        # once a producer writes the buffer, trust only the keys captured
        # before that write and carried by the typed event
        resolve = expressions(operations, arguments, packet_fields=original_bytes)
        owned = {table for table in written if index in accessed_in[table]}
        route = stage_key(operations, resolve, tables=owned) if count > 1 and owned else None
        if count > 1 and owned and route is None:
            raise ValueError("replicated mutable stage needs one verified packet key")
        routes.append(route)
        if index + 1 == len(stages):
            break

        consumer = stages[index + 1]
        returns = [op for op in operations if op["event_dispatch"]]
        if len(returns) != 1 or len(returns[0]["operands"]) != 1 or stage["successors"] != [consumer["symbol"]]:
            raise ValueError("expected a direct event handoff to the following stage")
        returned = returns[0]["operands"][0]
        event = next((op for op in operations if op["id"] == returned.get("op")), None)
        if (event is None or event["name"] != "ep2.init" or returned.get("result") != 0
                or len(event["results"]) != 1 or event["results"][0].get("event") is not True
                or event["results"][0].get("name") != consumer["event"]):
            raise ValueError("handoff must return the declared typed event")
        fields = event["results"][0]["fields"]
        operands = event["operands"]
        if len(fields) != len(operands):
            raise ValueError("event operand count differs from its typed fields")
        if fields and fields[0]["kind"] == "atom":
            fields, operands = fields[1:], operands[1:]
        if fields != consumer["arguments"]:
            raise ValueError("event fields differ from the consumer arguments")
        arguments = tuple(resolve(key(operand)) for operand in operands)
        original_bytes = original_bytes and not any(
            op["name"] in ("ep2.emit", "ep2.emit_offset") for op in operations)
    return routes


def verify(candidate, original, mapped, boundaries):
    if not (keys := candidate.get("stage_keys")):
        return
    resolve = expressions(original, ("packet",))
    arguments = [("packet",), *[tuple(resolve(key(field["value"])) for field in edge) for edge in boundaries]]
    for stage, expected, args in zip(mapped, keys, arguments, strict=True):
        if expected is not None and stage_key(stage["operations"], expressions(stage["operations"], args)) != expected:
            raise ValueError("mapped pipeline table key differs from the source-derived owner")
