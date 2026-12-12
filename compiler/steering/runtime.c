#include "runtime.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct steering_buffer {
    uint8_t *data;
    uint32_t size, offset;
};

struct steering_domain { uint32_t first, last; };

struct transaction {
    struct steering_owner *owner;
    struct steering_buffer response;
    struct steering_depths depth_snapshot;
    struct steering_ticket ticket_snapshot;
    struct steering_domain domain_snapshot;
    uint32_t service;
    unsigned sent;
};

struct steering_event {
    uint32_t op, service, ticket, queue;
};

_Static_assert(sizeof(void *) == 8 && sizeof(struct steering_buffer) == 16 &&
               offsetof(struct steering_buffer, offset) == 12, "buffer ABI");
_Static_assert(sizeof(struct steering_depths) == 16 &&
               sizeof(struct steering_ticket) == 12, "table ABI");

/* the generated LLVM passes the addresses of the imported table symbols */
void *queue_depths;
void *tickets;
void *ticket_domains;

_Static_assert(STEERING_CACHE_LINE_BYTES >= sizeof(struct steering_depths) &&
               (STEERING_CACHE_LINE_BYTES & (STEERING_CACHE_LINE_BYTES - 1)) == 0,
               "cache line must be a power of two covering a depth row");
_Static_assert(STEERING_DEPTH_STRIDE_BYTES == sizeof(struct steering_depths) ||
               STEERING_DEPTH_STRIDE_BYTES == STEERING_CACHE_LINE_BYTES, "depth row stride");
_Static_assert(offsetof(struct steering_owner, tickets) ==
               STEERING_SERVICES * STEERING_CACHE_LINE_BYTES, "common ticket offset");
static _Thread_local struct transaction *active;

void __handler_REQUEST_dispatch(struct steering_buffer *, uint32_t, uint32_t);
void __handler_COMPLETION_complete(struct steering_buffer *, uint32_t, uint32_t, uint32_t);

static void require(int valid, const char *operation) {
    if (!valid) {
        fprintf(stderr, "steering ABI violation (%s)\n", operation);
        abort();
    }
}

static void *depth_row(struct steering_owner *owner, uint32_t service) {
    size_t stride = STEERING_DEPTH_STRIDE_BYTES / sizeof(uint32_t);
    return &owner->depths[service * stride];
}

static int in_service_domain(uint32_t ticket, uint32_t service) {
    return ticket < STEERING_TICKETS && ticket / STEERING_TICKETS_PER_SERVICE == service;
}

static struct steering_ticket decode_ticket(uint16_t word) {
    return (struct steering_ticket){word & 3u, (word >> 2) & 7u, word >> 5};
}

static uint16_t encode_ticket(struct steering_ticket record) {
    require(record.phase <= 2 && record.queue <= STEERING_QUEUES &&
            record.service < STEERING_SERVICES, "ticket representation");
    return (uint16_t)(record.phase | (record.queue << 2) | (record.service << 5));
}

void *__rt_table_lookup(void *table, int32_t key) {
    require(active && key >= 0, "table lookup");
    if (table == &ticket_domains) {
        require((uint32_t)key == active->service && key < STEERING_SERVICES, "domain lookup");
        uint32_t first = (uint32_t)key * STEERING_TICKETS_PER_SERVICE;
        active->domain_snapshot = (struct steering_domain){first, first + STEERING_TICKETS_PER_SERVICE};
        return &active->domain_snapshot;
    }
    if (table == &queue_depths) {
        require(key < STEERING_SERVICES, "service lookup");
        require((uint32_t)key == active->service, "scoped service lookup");
        memcpy(&active->depth_snapshot, depth_row(active->owner, key), sizeof active->depth_snapshot);
        return &active->depth_snapshot;
    }
    require(table == &tickets && key < STEERING_TICKETS, "ticket lookup");
    require(in_service_domain(key, active->service), "scoped ticket lookup");
    active->ticket_snapshot = decode_ticket(active->owner->tickets[key]);
    return &active->ticket_snapshot;
}

void __rt_table_update(void *table, int32_t key, const void *value) {
    require(active && key >= 0, "table update");
    if (table == &queue_depths) {
        require(key < STEERING_SERVICES, "service update");
        require((uint32_t)key == active->service, "scoped service update");
        memcpy(depth_row(active->owner, key), value, sizeof(struct steering_depths));
    } else {
        require(table == &tickets && key < STEERING_TICKETS, "ticket update");
        require(in_service_domain(key, active->service), "scoped ticket update");
        struct steering_ticket record;
        memcpy(&record, value, sizeof record);
        active->owner->tickets[key] = encode_ticket(record);
    }
}

void __handler_NET_SEND_net_send(const struct steering_buffer *response) {
    require(active && response == &active->response && !active->sent &&
            response->offset == STEERING_OUTPUT_BYTES, "decision size or multiplicity");
    active->sent = 1;
}

static uint32_t read_word(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static int decode_event(const uint8_t *input, size_t size, struct steering_event *event) {
    if (!input || size != STEERING_INPUT_BYTES)
        return -1;
    uint32_t op = read_word(input), service = read_word(input + 4);
    uint32_t ticket = read_word(input + 8), queue = read_word(input + 12);
    /* the pinned frontend lowers DSL ordering to signed comparisons */
    if ((op != 1 && op != 2) || (op == 1 && queue != 0) ||
            service > INT32_MAX || ticket > INT32_MAX || queue > INT32_MAX)
        return -1;
    *event = (struct steering_event){op, service, ticket, queue};
    return 0;
}

int steering_conflict_keys(const uint8_t *input, size_t size, struct steering_keys *keys) {
    struct steering_event event;
    if (!keys || decode_event(input, size, &event))
        return -1;
    if (event.service >= STEERING_SERVICES || event.ticket >= STEERING_TICKETS)
        return 0;
    if (!in_service_domain(event.ticket, event.service))
        return 0;
    *keys = (struct steering_keys){event.service, event.ticket};
    return 1;
}

static void write_word(uint8_t *p, uint32_t value) {
    p[0] = (uint8_t)(value >> 24);
    p[1] = (uint8_t)(value >> 16);
    p[2] = (uint8_t)(value >> 8);
    p[3] = (uint8_t)value;
}

int steering_datagram(struct steering_owner *owner, const uint8_t *input, size_t size,
                      uint8_t *output, size_t capacity) {
    struct steering_event event;
    if (!owner || active || !output || capacity < STEERING_OUTPUT_BYTES ||
            decode_event(input, size, &event))
        return -1;

    uint32_t words[3];
    struct transaction update = {
        .owner = owner,
        .service = event.service,
        .response = {.data = (uint8_t *)words, .size = sizeof words},
    };
    active = &update;
    if (event.op == 1)
        __handler_REQUEST_dispatch(&update.response, event.service, event.ticket);
    else
        __handler_COMPLETION_complete(&update.response, event.service, event.ticket, event.queue);
    require(update.sent, "missing decision");
    active = NULL;

    for (size_t i = 0; i < sizeof words / sizeof *words; ++i)
        write_word(output + 4 * i, words[i]);
    return 0;
}
