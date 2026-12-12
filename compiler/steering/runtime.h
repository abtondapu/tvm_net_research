#ifndef ALKALI_STEERING_RUNTIME_H
#define ALKALI_STEERING_RUNTIME_H

#include <stddef.h>
#include <stdint.h>

enum {
    STEERING_SERVICES = 16, STEERING_QUEUES = 4,
    STEERING_TICKETS_PER_SERVICE = 131072,
    STEERING_TICKETS = STEERING_SERVICES * STEERING_TICKETS_PER_SERVICE,
    STEERING_INPUT_BYTES = 16, STEERING_OUTPUT_BYTES = 12
};

struct steering_depths { uint32_t depth[STEERING_QUEUES]; };
struct steering_ticket { uint32_t phase, queue, service; };
struct steering_owner {
    uint32_t depths[STEERING_SERVICES * (STEERING_CACHE_LINE_BYTES / sizeof(uint32_t))];
    uint16_t tickets[STEERING_TICKETS];
};

struct steering_keys { uint32_t service, ticket; };

/* returns 1 and publishes both possible state keys, 0 for a well-formed
 * event outside the table bounds, or -1 for a malformed datagram
 * the keys are unchanged when the result is 0 or -1 */
int steering_conflict_keys(const uint8_t *input, size_t size, struct steering_keys *keys);

/* zero-initialize the owner for each epoch. Serialize calls touching the same
 * service or ticket. Scoped builds can instead serialize by service alone and
 * align each owner to STEERING_CACHE_LINE_BYTES
 * input and output may overlap each other, and neither may overlap the owner
 * input words are operation (1 dispatch, 2 completion), service, ticket and
 * queue, in network byte order. Dispatch uses queue zero. Output words are
 * service, ticket and selected queue. Queue zero reports an event rejection
 * malformed input returns -1 without changing state or output */
int steering_datagram(struct steering_owner *, const uint8_t *input, size_t size,
                      uint8_t *output, size_t capacity);

#endif
