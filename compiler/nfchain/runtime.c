/* generated NFChain worker ABIs and packet-owned state */
#include "runtime.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

_Static_assert(sizeof(void *) == 8 && sizeof(struct nfchain_buffer) == 16 &&
                   offsetof(struct nfchain_buffer, size) == 8 &&
                   offsetof(struct nfchain_buffer, offset) == 12,
               "NFChain buffer ABI");
/* the generated module imports the addresses of these symbols. Values are not
 * global table storage, callbacks resolve the active owner's keyed tables */
void *firewall_ip_table, *firewall_tcpport_table, *priority_table;
void *flow_tracker_table, *err_tracker_table, *ip_tracker_table;
void *tcp_tracker_table, *lb_table, *lb_fwd_table;
static void *const handles[NFCHAIN_TABLES] = {
    &firewall_ip_table, &firewall_tcpport_table, &priority_table,    &flow_tracker_table,
    &err_tracker_table, &ip_tracker_table,       &tcp_tracker_table, &lb_table,
    &lb_fwd_table};
static _Thread_local struct nfchain_packet *active;
static _Thread_local struct nfchain_owner *active_owner;
static _Thread_local unsigned active_stage;

void __handler_NET_RECV_process_packet(struct nfchain_buffer *);

static void require(int valid, const char *message) {
    if (!valid) {
        fprintf(stderr, "NFChain ABI violation (%s)\n", message);
        abort();
    }
}

static const unsigned pipeline_replicas[] = NFCHAIN_PIPELINE_REPLICAS;
#ifdef NFCHAIN_PIPELINE_KEYS
enum { PIPELINE_POSITIONAL, PIPELINE_FID, PIPELINE_SOURCE, PIPELINE_PORT };
static const unsigned pipeline_keys[] = NFCHAIN_PIPELINE_KEYS;
_Static_assert(sizeof pipeline_keys / sizeof pipeline_keys[0] == ALKALI_RUNTIME_STAGES,
               "generated pipeline must describe every route slot");

static unsigned pipeline_key_rank(unsigned stage, const struct nfchain_keys *keys) {
    const uint32_t key[] = {[PIPELINE_FID] = keys->fid, [PIPELINE_SOURCE] = keys->source,
                            [PIPELINE_PORT] = keys->port};
    return key[pipeline_keys[stage]] % pipeline_replicas[stage];
}
#endif

#if NFCHAIN_PIPELINE_STAGES > 1
static struct nfchain_pipeline_events *pipeline_capture(unsigned stage, void *buffer, unsigned cursor) {
    require(active && stage == active_stage && active->phase == NFCHAIN_PREFIX + stage &&
                buffer == &active->buffer && active->buffer.data == active->output &&
                active->buffer.offset == (int32_t)cursor && !active->sends,
            "pipeline handoff packet, cursor or phase");
    ++active->phase;
    return &active->event;
}
#endif
#include "pipeline_handoff.h"

static void pipeline_effect(unsigned effect) {
    unsigned position = active->snapshot_count + active->update_count;
    require(active->phase == NFCHAIN_PREFIX + active_stage &&
                position < pipeline_effect_end[active_stage] && pipeline_effects[position] == effect,
            "table access differs from generated stage effects");
}

static int overlaps(const void *a, size_t an, const void *b, size_t bn) {
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return an > UINTPTR_MAX - x || bn > UINTPTR_MAX - y || (x < y + bn && y < x + an);
}

int nfchain_owner_reset(struct nfchain_owner *owner,
                        const struct nfchain_table tables[NFCHAIN_TABLES], unsigned replicas) {
    if (!owner || !tables || active || owner->lifecycle == 2 || owner->epoch == UINT64_MAX ||
        !replicas || replicas > NFCHAIN_MAX_PREFIX_REPLICAS)
        return -1;
    if (replicas != NFCHAIN_PIPELINE_FIRST)
        return -1;
#ifdef NFCHAIN_PIPELINE_KEYS
    for (unsigned stage = 0; stage < NFCHAIN_STAGE_COUNT; ++stage)
        if (pipeline_keys[stage] > PIPELINE_PORT ||
            (pipeline_keys[stage] != PIPELINE_POSITIONAL && pipeline_replicas[stage] < 2))
            return -1;
#endif
    /* accept configuration aliasing owner->tables without erasing its input */
    struct nfchain_table *saved = malloc(sizeof(owner->tables));
    if (!saved)
        return -1;
    if (nfchain_tables_canonicalize(saved, tables)) {
        free(saved);
        return -1;
    }
    uint64_t epoch = owner->epoch + 1;
    memset(owner, 0, sizeof(*owner));
    memcpy(owner->tables, saved, sizeof(owner->tables));
    free(saved);
    /* build once, after validation, without changing configured row order */
    nfchain_tables_index(owner->tables, owner->key_order);
    owner->epoch = epoch;
    owner->lifecycle = 1;
    return 0;
}
int nfchain_owner_begin(struct nfchain_owner *owner) {
    if (!owner || active || owner->lifecycle != 1)
        return -1;
    owner->lifecycle = 2;
    return 0;
}
int nfchain_owner_end(struct nfchain_owner *owner) {
    if (!owner || active || owner->lifecycle != 2)
        return -1;
    owner->lifecycle = 3;
    return 0;
}

/* counts, keys and their directory do not change during an epoch. Admission may
 * inspect them concurrently with suffix value writes, but never reads values */
static unsigned entry_index(const struct nfchain_owner *owner, unsigned table, uint32_t key) {
    return nfchain_entry_index(owner->tables, owner->key_order, table, key);
}

static int configured_keys(const struct nfchain_owner *owner, const uint8_t *input, size_t length,
                           struct nfchain_keys *keys) {
    if (nfchain_decode_keys(input, length, keys))
        return -1;
    const unsigned used[] = {0, 1, 2, 4, 6, 7};
    for (unsigned j = 0; j < sizeof used / sizeof used[0]; ++j) {
        unsigned t = used[j];
        uint32_t key = t == 6 ? keys->source : t == 7 ? keys->port : keys->fid;
        if (entry_index(owner, t, key) == owner->tables[t].count)
            return -1;
    }
    return 0;
}

#if defined(NFCHAIN_PIPELINE_KEYS)
int nfchain_pipeline_classify(const struct nfchain_owner *owner, const uint8_t *input,
                              uint32_t length, uint64_t sequence,
                              unsigned workers[ALKALI_RUNTIME_STAGES]) {
    struct nfchain_keys keys;
    if (!owner || owner->lifecycle != 2 || !workers || nfchain_decode_keys(input, length, &keys))
        return -1;
    unsigned base = 0, stride = 1;
    for (unsigned stage = 0; stage < NFCHAIN_STAGE_COUNT; ++stage) {
        unsigned replicas = pipeline_replicas[stage];
        unsigned rank = pipeline_keys[stage] == PIPELINE_POSITIONAL
                            ? (unsigned)((sequence / stride) % replicas)
                            : pipeline_key_rank(stage, &keys);
        workers[stage] = base + rank;
        base += replicas;
        stride *= replicas;
    }
    return 0;
}
#endif

int nfchain_packet_init(struct nfchain_owner *owner, struct nfchain_packet *packet,
                        const uint8_t *input, size_t length, uint8_t *output, size_t capacity) {
    if (!owner || !packet || !input || !output || active || owner->lifecycle != 2 ||
        (packet->phase != NFCHAIN_EMPTY && packet->phase != NFCHAIN_DONE) ||
        length < NFCHAIN_MIN_FRAME || length > NFCHAIN_MAX_FRAME || capacity < length ||
        overlaps(input, length, packet, sizeof(*packet)) ||
        overlaps(input, length, owner, sizeof(*owner)) ||
        overlaps(output, length, packet, sizeof(*packet)) ||
        overlaps(output, length, owner, sizeof(*owner)) ||
        (input != output && overlaps(input, length, output, length)) ||
        overlaps(packet, sizeof(*packet), owner, sizeof(*owner)))
        return -1;
    struct nfchain_keys keys;
    if (configured_keys(owner, input, length, &keys))
        return -1;
    memset(packet, 0, sizeof(*packet));
    packet->owner = owner;
    packet->epoch = owner->epoch;
    packet->phase = NFCHAIN_PREFIX;
    packet->output = output;
    packet->input_fid = keys.fid;
    packet->input_source = keys.source;
    packet->input_port = keys.port;
    if (output != input)
        memcpy(output, input, length);
    packet->buffer = (struct nfchain_buffer){output, (int32_t)length, 0};
    return 0;
}

static unsigned table_index(void *table) {
    require(active && active_owner, "table access outside generated call");
    for (unsigned t = 0; t < NFCHAIN_TABLES; ++t)
        if (table == handles[t])
            return t;
    require(0, "unknown table handle");
    return 0;
}
static struct nfchain_entry *keyed_entry(unsigned t, uint32_t key) {
    uint32_t wanted = t == 6   ? active->input_source
                      : t == 7 ? active->input_port
                               : active->input_fid;
    require(key == wanted, "decoded table key differs from packet");
    unsigned index = entry_index(active_owner, t, key);
    require(index < active_owner->tables[t].count, "unconfigured table key");
    return &active_owner->tables[t].entries[index];
}
void *__rt_table_lookup(void *table, int32_t key) {
    unsigned t = table_index(table);
    pipeline_effect(t);
    const struct nfchain_entry *entry = keyed_entry(t, (uint32_t)key);
    require(active->snapshot_count < NFCHAIN_LOOKUP_SLOTS, "lookup snapshot capacity");
    uint8_t *copy = active->snapshots[active->snapshot_count++];
    unsigned offset = 0;
    for (unsigned f = 0; f < nfchain_fields[t]; ++f) {
        nfchain_native_store(copy + offset, nfchain_widths[t][f], entry->value[f]);
        offset += nfchain_widths[t][f];
    }
    ++active->lookups[t];
    return copy;
}
void __rt_table_update(void *table, int32_t key, const void *value) {
    static const unsigned order[] = {4, 6, 7};
    unsigned t = table_index(table);
    pipeline_effect(NFCHAIN_TABLES + t);
    require(value && active->update_count < 3 && t == order[active->update_count] &&
                active->lookups[t] == 1 && !active->updates[t],
            "table update order or multiplicity");
    struct nfchain_entry *entry = keyed_entry(t, (uint32_t)key);
    unsigned offset = 0;
    for (unsigned f = 0; f < nfchain_fields[t]; ++f) {
        entry->value[f] = nfchain_native_load((const uint8_t *)value + offset, nfchain_widths[t][f]);
        offset += nfchain_widths[t][f];
    }
    ++active->updates[t];
    ++active->update_count;
}
void __wrapper____handler_NET_SEND_net_send(struct nfchain_buffer *buffer) {
    require(active && active_stage + 1 == NFCHAIN_STAGE_COUNT, "pipeline egress stage");
    unsigned phase = NFCHAIN_DONE - 1;
    require(active && active->phase == phase &&
                buffer == &active->buffer && buffer->data == active->output &&
                buffer->offset == 134 && active->sends == 0,
            "output descriptor or multiplicity");
    ++active->sends;
    active->phase = NFCHAIN_DONE;
}

int nfchain_packet_run(struct nfchain_owner *owner, struct nfchain_packet *packet,
                       unsigned worker) {
    if (!owner || !packet || active || owner->lifecycle != 2 || packet->owner != owner ||
        packet->epoch != owner->epoch || packet->phase < NFCHAIN_PREFIX || packet->phase >= NFCHAIN_DONE)
        return -1;
    unsigned stage = packet->phase - NFCHAIN_PREFIX;
    unsigned first = 0;
    for (unsigned i = 0; i < stage; ++i)
        first += pipeline_replicas[i];
    if (worker < first || worker >= first + pipeline_replicas[stage] || packet->visits[stage])
        return -1;
#ifdef NFCHAIN_PIPELINE_KEYS
    if (pipeline_keys[stage] != PIPELINE_POSITIONAL) {
        const struct nfchain_keys keys = {packet->input_fid, packet->input_source, packet->input_port};
        if (worker != first + pipeline_key_rank(stage, &keys))
            return -1;
    }
#endif
    active_stage = stage;
    active = packet;
    active_owner = owner;
    ++packet->visits[stage];
    int32_t length = packet->buffer.size;
    pipeline_run_stage(packet, stage);
    unsigned final = stage + 1 == NFCHAIN_STAGE_COUNT;
    unsigned phase = NFCHAIN_PREFIX + stage + 1;
    require(packet->snapshot_count + packet->update_count == pipeline_effect_end[stage] &&
                packet->sends == final, "pipeline stage completion effects");
    require(packet->phase == phase && packet->buffer.data == packet->output &&
                packet->buffer.size == length, "missing handoff or changed buffer identity/length");
    active = NULL;
    active_owner = NULL;
    return 0;
}
int nfchain_packet_completed(const struct nfchain_packet *packet, unsigned stage) {
    if (!packet || stage >= NFCHAIN_STAGE_COUNT)
        return -1;
    unsigned phase = stage + 1 == NFCHAIN_STAGE_COUNT ? NFCHAIN_DONE : NFCHAIN_PREFIX + stage + 1;
    return packet->phase == phase && packet->visits[stage] == 1 ? 0 : -1;
}
