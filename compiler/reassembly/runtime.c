#include "runtime.h"

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>

struct buffer {
    uint8_t *bytes;
    uint32_t capacity, cursor;
};

struct invocation {
    struct rpc_state *state;
    struct rpc_state snapshot;
    struct buffer *reply;
    uint32_t message;
    unsigned lookups, updates, sent;
};

static _Thread_local struct invocation *active;
void *messages;

_Static_assert(sizeof(struct buffer) == 16 && offsetof(struct buffer, cursor) == 12 &&
               sizeof(struct rpc_state) == 12 && sizeof(struct rpc_decision) == 8,
               "generated RPC worker ABI");

void __handler_FRAGMENT_admit(struct buffer *, uint32_t, uint32_t, uint32_t, uint32_t);

static void require(int valid) {
    if (!valid) {
        fputs("RPC generated worker violated message ownership or reply ABI\n", stderr);
        abort();
    }
}

static int current_key(void *table, int32_t key) {
    return active && table == &messages && (uint32_t)key == active->message && !active->sent;
}

void *__rt_table_lookup(void *table, int32_t key) {
    require(current_key(table, key) && !active->lookups);
    active->lookups = 1;
    active->snapshot = *active->state;
    return &active->snapshot;
}

void __rt_table_update(void *table, int32_t key, const struct rpc_state *state) {
    require(current_key(table, key) && active->lookups && !active->updates && state == &active->snapshot);
    *active->state = *state;
    active->updates = 1;
}

void __handler_NET_SEND_net_send(const struct buffer *reply) {
    require(active && reply == active->reply && reply->cursor == sizeof(struct rpc_decision) &&
            !active->sent);
    active->sent = 1;
}

struct rpc_decision rpc_admit(struct rpc_state *state, struct rpc_fragment fragment) {
    require(state && !active);
    struct rpc_decision result = {0};
    if (fragment.message >= RPC_MESSAGE_LIMIT || fragment.sequence > INT32_MAX ||
        fragment.length > RPC_MAX_MESSAGE_BYTES || fragment.total > RPC_MAX_MESSAGE_BYTES)
        return result;
    struct buffer reply = {(uint8_t *)&result, sizeof result, 0};
    struct invocation invocation = {.state = state, .reply = &reply, .message = fragment.message};
    active = &invocation;
    __handler_FRAGMENT_admit(&reply, fragment.message, fragment.sequence, fragment.length, fragment.total);
    require(invocation.sent && reply.bytes == (uint8_t *)&result && reply.capacity == sizeof result &&
            result.status <= 2 && invocation.updates == (result.status != 0));
    active = NULL;
    return result;
}
