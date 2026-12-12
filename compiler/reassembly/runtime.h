#ifndef ALKALI_RPC_RUNTIME_H
#define ALKALI_RPC_RUNTIME_H

#include <stdint.h>

enum { RPC_MESSAGE_LIMIT = 32768, RPC_MAX_MESSAGE_BYTES = 65536 };

struct rpc_state {
    uint32_t total, received, next;
};

struct rpc_fragment {
    uint32_t message, sequence, length, total;
};

struct rpc_decision {
    uint32_t offset, status;
};

/* the caller owns this message's state and runs its fragments in arrival order */
struct rpc_decision rpc_admit(struct rpc_state *state, struct rpc_fragment fragment);

#endif
