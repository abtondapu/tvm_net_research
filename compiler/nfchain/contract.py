"""Independent byte/state oracle for the NFChain deterministic derivative v1.

This defines a bounded metadata-transform workload, not a firewall/NAT or valid
TCP endpoint. All nine tables are explicit input state. Lookup copies the value and
update copies at its source call, so later local changes do not persist. There
are no implicit insertions or evictions. One worker processes packets serially.

Frames contain Ethernet(14), the inherited IPv4 header(24), TCP(20), and at least
76 payload bytes. Emit overwrites bytes [58,134), retaining frame length, header
bytes and trailing payload. Checksums are uninterpreted input fields and are
not repaired after metadata emission. No packet is dropped by firewall values.
Big-endian is the network serialization contract. Little-endian is an explicit
software-native witness only, with identical logical fields and no wire claim.

Arithmetic uses unsigned modulo 2**width, unlike the upstream C header's signed
int/short placeholders. Widening zero-extends and port assignments truncate. The
32-bit hash expression wraps before its result is widened into the 64-bit field.
"""

HEADER_BYTES = 58
OUTPUT_CURSOR = 134
MAX_FRAME = 1514
CAPACITY = 64
MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1
IP_BASE_SRC = 134744072
IP_BASE_DST = 134744071

# order is a serialization/driver contract. Normal generated structs are packed
TABLE_SCHEMAS = (
    ("firewall_ip_table", 32, (32, 32, 32, 32, 32)),
    ("firewall_tcpport_table", 32, (32, 32, 32, 32, 32)),
    ("priority_table", 32, (32, 32)),
    ("flow_tracker_table", 32, (32, 32)),
    ("err_tracker_table", 32, (32, 32, 32)),
    ("ip_tracker_table", 32, (32, 32, 32)),
    ("tcp_tracker_table", 32, (32, 32, 32)),
    ("lb_table", 16, (64, 64, 32, 32, 16, 16, 32, 64)),
    ("lb_fwd_table", 32, (64, 64, 32)),
)
ETH_BITS = (48, 48, 16)
IP_BITS = (16, 16, 16, 16, 16, 16, 32, 32, 32)
TCP_BITS = (16, 16, 32, 32, 8, 8, 16, 16, 16)


def _unsigned(value, width):
    if type(value) is not int or not 0 <= value < 1 << width:
        raise ValueError(f"expected an unsigned {width}-bit integer")
    return value


def _byteorder(byteorder):
    if byteorder not in ("big", "little"):
        raise ValueError("byteorder must identify network big-endian or the explicit native witness")


def encode(widths, values, byteorder):
    _byteorder(byteorder)
    if len(widths) != len(values):
        raise ValueError("field count differs from the contract")
    return b"".join(_unsigned(value, width).to_bytes(width // 8, byteorder)
                    for width, value in zip(widths, values))


def decode(widths, data, byteorder):
    _byteorder(byteorder)
    if len(data) != sum(widths) // 8:
        raise ValueError("field bytes differ from the contract")
    values, offset = [], 0
    for width in widths:
        end = offset + width // 8
        values.append(int.from_bytes(data[offset:end], byteorder))
        offset = end
    return values


def validate_tables(tables, *, capacity=CAPACITY):
    """Validate explicit keyed state without learning defaults from test outcomes."""
    if not isinstance(tables, list) or len(tables) != len(TABLE_SCHEMAS):
        raise ValueError("supply all nine tables in contract order")
    for table, (name, key_bits, widths) in zip(tables, TABLE_SCHEMAS):
        if (not isinstance(table, dict) or set(table) != {"name", "entries"} or table["name"] != name
                or not isinstance(table["entries"], list) or not 1 <= len(table["entries"]) <= capacity):
            raise ValueError("table identity, explicit entries or capacity differs from the contract")
        keys = set()
        for row in table["entries"]:
            if not isinstance(row, dict) or set(row) != {"key", "value"}:
                raise ValueError("table entries require key and complete value")
            key = _unsigned(row["key"], key_bits)
            if key in keys:
                raise ValueError("duplicate table key. Additive flow collisions must share one entry")
            keys.add(key)
            if not isinstance(row["value"], list):
                raise ValueError("table values must list every field")
            encode(widths, row["value"], "little")
            if name.startswith("firewall_") and row["value"][4] not in (0, 1):
                raise ValueError("each firewall input flag must be zero or one")


def packet_fields(frame, byteorder="big"):
    if not isinstance(frame, bytes) or not OUTPUT_CURSOR <= len(frame) <= MAX_FRAME:
        raise ValueError("frame must contain the 76-byte metadata slot and fit the admitted capacity")
    eth = decode(ETH_BITS, frame[:14], byteorder)
    ip = decode(IP_BITS, frame[14:38], byteorder)
    tcp = decode(TCP_BITS, frame[38:58], byteorder)
    if (eth[2] != 0x0800 or ip[0] != 0x4600 or ip[1] != len(frame) - 14
            or ip[3] not in (0, 0x4000) or ip[4] != 0x4006 or ip[8] != 0 or tcp[4] != 0x50):
        raise ValueError("expected fixed IPv4(24)/TCP(20) layout without fragmentation or nonzero options")
    return eth, ip, tcp


def _execute(frame, keyed, byteorder):
    _, ip, tcp = packet_fields(frame, byteorder)
    source_ip, destination_ip = ip[6:8]
    sport, dport, seq, _, _, _, _, checksum, _ = tcp
    fid = (source_ip + destination_ip + sport + dport) & MASK32
    try:
        fw_ip = list(keyed["firewall_ip_table"][fid])
        fw_port = list(keyed["firewall_tcpport_table"][fid])
        priority = list(keyed["priority_table"][fid])
        error = list(keyed["err_tracker_table"][fid])
        tracker = list(keyed["tcp_tracker_table"][source_ip])
        lb = list(keyed["lb_table"][sport])
    except KeyError as exc:
        raise ValueError("packet requires an unconfigured table key") from exc

    allow = fw_ip[4] + fw_port[4]
    firewall_metadata = [fid, allow, (2 * priority[0]) & MASK32,
                         (fw_ip[3] + fw_port[3]) & MASK32, 0, 0, 0]
    error[0] = (error[0] + 1 - allow) & MASK32
    error[2] = (error[2] + 256 + seq + checksum) & MASK32
    signature = (error[0] + error[2] + checksum) & MASK32
    tracker[0] = (tracker[0] - allow) & MASK32
    # this stored snapshot intentionally precedes the local sync increment
    stored_tracker = list(tracker)
    tracker[2] = (tracker[2] + signature) & MASK32
    connection_metadata = [tracker[0], tracker[2], 0, 0, 0, 0, 0]
    lb[0] = (lb[0] + fid) & MASK64
    lb[1] = (lb[1] + fid) & MASK64
    lb[2] = (IP_BASE_SRC + fid) & MASK32
    lb[3] = (IP_BASE_DST + fid) & MASK32
    lb[4] = (50 + fid) & 65535
    lb[5] = (60 + fid) & 65535
    lb[6] = 1
    lb[7] = (IP_BASE_SRC + IP_BASE_DST + 50 + 60 + fid) & MASK32
    new_fid = sum(lb[2:6]) & MASK32
    metadata = (encode((32,) * 7, firewall_metadata, byteorder)
                + encode((32,) * 7, connection_metadata, byteorder)
                + encode((64, 64, 32), [new_fid, 0, 0], byteorder))
    updates = [("err_tracker_table", fid, error),
               ("tcp_tracker_table", source_ip, stored_tracker), ("lb_table", sport, lb)]
    output = frame[:HEADER_BYTES] + metadata + frame[OUTPUT_CURSOR:]
    return {"output_hex": output.hex(), "output_length": len(output), "cursor": OUTPUT_CURSOR,
            "updates": [{"table": name, "key": key, "value": value} for name, key, value in updates]}


class Oracle:
    """Execute a verified table epoch with one private index and ordered updates."""

    def __init__(self, tables, byteorder="big", *, capacity=CAPACITY):
        validate_tables(tables, capacity=capacity)
        _byteorder(byteorder)
        self._values = {table["name"]: {row["key"]: tuple(row["value"]) for row in table["entries"]}
                        for table in tables}
        self._byteorder = byteorder

    def step(self, frame):
        result = _execute(frame, self._values, self._byteorder)
        for update in result["updates"]:
            self._values[update["table"]][update["key"]] = tuple(update["value"])
        return result

    def snapshot(self):
        return [dict(name=name, entries=[dict(key=key, value=list(value)) for key, value in table.items()])
                for name, table in self._values.items()]
