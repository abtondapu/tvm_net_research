#ifndef ALKALI_RPC_DISPATCH_H
#define ALKALI_RPC_DISPATCH_H

#include <stddef.h>

#include "runtime.h"

enum { RPC_MAX_OWNERS = 4, RPC_MAX_QUEUE_CAPACITY = 65536, RPC_MAX_BATCH = 64 };

#ifndef RPC_OWNER_MAJOR
#define RPC_OWNER_MAJOR 0
#endif

_Static_assert(RPC_OWNER_MAJOR == 0 || RPC_OWNER_MAJOR == 1, "invalid RPC owner-major setting");
_Static_assert(RPC_COMPILED_OWNERS >= 0 && RPC_COMPILED_OWNERS <= RPC_MAX_OWNERS,
               "invalid compiled RPC owner count");
#if RPC_OWNER_MAJOR && (!defined(RPC_COMPILED_OWNERS) || RPC_COMPILED_OWNERS < 2)
#error "owner-major RPC descriptors require at least two compiled owners"
#endif

/* the caller checks key < RPC_MESSAGE_LIMIT before indexing the table */
static inline size_t rpc_message_ordinal(uint32_t key) {
#if RPC_OWNER_MAJOR
    unsigned owner = key % RPC_COMPILED_OWNERS;
    unsigned shard_size = RPC_MESSAGE_LIMIT / RPC_COMPILED_OWNERS;
    unsigned remainder = RPC_MESSAGE_LIMIT % RPC_COMPILED_OWNERS;
    size_t base = owner * shard_size + (owner < remainder ? owner : remainder);
    return base + key / RPC_COMPILED_OWNERS;
#else
    return key;
#endif
}

struct rpc_arrival {
    struct rpc_fragment fragment;
    const uint8_t *bytes;
};

struct rpc_message {
    struct rpc_state state;
    uint8_t *bytes;
    size_t capacity;
};

struct rpc_observation {
    struct rpc_decision decision;
    unsigned owner;
};

struct rpc_layout {
    unsigned queued_owners;
    size_t queue_capacity;
    size_t publish_batch, retire_batch;
};

struct rpc_measurement {
    const int *cpus;
    int observed[RPC_MAX_OWNERS + 1];
    uint64_t elapsed_ns;
};

/* each arrival owns an output slot. The caller supplies a zeroed message table
 * of RPC_MESSAGE_LIMIT rows indexed by rpc_message_ordinal and disjoint backing storage
 * a layout with no queued owners runs inline with owner zero */
int rpc_dispatch(struct rpc_layout layout, const struct rpc_arrival *arrivals, size_t count,
                 struct rpc_message *messages, struct rpc_observation *observations,
                 struct rpc_measurement *measurement);

#endif
