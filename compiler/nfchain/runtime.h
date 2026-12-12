#ifndef NFCHAIN_RUNTIME_H
#define NFCHAIN_RUNTIME_H

#include "tables.h"
#include "../runtime_profile.h"

#include "pipeline_layout.h"
_Static_assert(NFCHAIN_PIPELINE_STAGES <= ALKALI_RUNTIME_STAGES &&
                   NFCHAIN_PIPELINE_WORKERS <= ALKALI_RUNTIME_WORKERS &&
                   NFCHAIN_PIPELINE_RESOURCE_SELECTOR == ALKALI_RUNTIME_PROFILE &&
                   (unsigned)NFCHAIN_PIPELINE_TABLE_CAPACITY == (unsigned)NFCHAIN_CAPACITY,
               "generated pipeline differs from the compiled resource or table profile");

enum { NFCHAIN_STAGE_COUNT = NFCHAIN_PIPELINE_STAGES, NFCHAIN_MAX_PREFIX_REPLICAS = NFCHAIN_PIPELINE_FIRST };
enum nfchain_phase {
    NFCHAIN_EMPTY, NFCHAIN_PREFIX, NFCHAIN_SUFFIX,
    NFCHAIN_DONE = NFCHAIN_PREFIX + NFCHAIN_STAGE_COUNT
};

struct nfchain_owner {
    struct nfchain_table tables[NFCHAIN_TABLES];
    /* sorted unsigned keys map back to configured rows, values stay in place */
    nfchain_index_entry key_order[NFCHAIN_TABLES][NFCHAIN_DIRECTORY_SLOTS];
    uint64_t epoch;
    unsigned lifecycle; /* 0 empty, 1 reset, 2 active, 3 stopped */
};
struct nfchain_buffer {
    uint8_t *data;
    int32_t size, offset;
};
struct nfchain_packet {
    const struct nfchain_owner *owner;
    uint64_t epoch;
    unsigned phase, visits[NFCHAIN_STAGE_COUNT];
    struct nfchain_buffer buffer;
    uint8_t *output;
    struct nfchain_pipeline_events event;
    uint32_t input_fid, input_source;
    uint16_t input_port;
    unsigned lookups[NFCHAIN_TABLES], updates[NFCHAIN_TABLES];
    unsigned update_count, sends, snapshot_count;
    _Alignas(8) uint8_t snapshots[NFCHAIN_LOOKUP_SLOTS][NFCHAIN_MAX_VALUE];
};

/* zero-initialize owners and packets before first use. Reset validates all nine
 * tables before changing the owner, unused entry/field storage is canonicalized
 * to zero. Configured row order is preserved, reset rebuilds the key directory
 * keys/counts/directory and tables 0,1,2,3,5,8 stay immutable while active
 * a generated layout assigns each mutable table to a stage and each row to one
 * worker in that stage
 * lifecycle operations require a controller,
 * end/reset happen only after all worker calls have joined. Stop has no rollback */
int nfchain_owner_reset(struct nfchain_owner *, const struct nfchain_table[NFCHAIN_TABLES],
                        unsigned prefix_replicas);
int nfchain_owner_begin(struct nfchain_owner *);
int nfchain_owner_end(struct nfchain_owner *);

#if defined(NFCHAIN_PIPELINE_KEYS)
/* resolve absolute worker IDs before packet allocation. The generated key vector
 * uses 0 for sequence routing, 1 for flow ID, 2 for source IP and 3 for source port */
int nfchain_pipeline_classify(const struct nfchain_owner *, const uint8_t *, uint32_t length,
                              uint64_t sequence, unsigned workers[ALKALI_RUNTIME_STAGES]);
#endif

/* input, output, packet and owner must not overlap, except that an exclusive
 * generated-pipeline buffer may use the exact same input and output address
 * validate packet layout and configured keys before writing. Checksums remain
 * uninterpreted. Copy the input only when output storage is separate
 * that storage must survive through TX ownership transfer, after transfer neither
 * the adapter nor the controller may dereference it via this packet context */
int nfchain_packet_init(struct nfchain_owner *, struct nfchain_packet *, const uint8_t *,
                        size_t length, uint8_t *output, size_t capacity);
/* workers are grouped by stage. The scheduler dispatches in admitted order
 * at each stage. A keyed stage accepts only its packet's designated worker
 * a successful call publishes exactly one next phase and packet-local evidence
 * generated callbacks use TLS and copied packet-local lookup/TCP snapshots */
int nfchain_packet_run(struct nfchain_owner *, struct nfchain_packet *, unsigned worker);
int nfchain_packet_completed(const struct nfchain_packet *, unsigned stage);

#endif
