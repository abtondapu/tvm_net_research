#include "dispatch.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { RPC_MAX_INPUT = 8 * 1024 * 1024, RPC_MAX_FRAGMENTS = 131072, RPC_MAX_ASSEMBLY = 64 * 1024 * 1024 };

struct cohort {
    uint8_t *input, *storage;
    struct rpc_arrival *arrivals;
    struct rpc_message *messages;
    struct rpc_observation *observations;
    uint32_t count;
};

static uint32_t word(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static int load_cohort(const char *path, struct cohort *cohort) {
    FILE *file = fopen(path, "rb");
    if (!file)
        return -1;
    cohort->input = malloc(RPC_MAX_INPUT + 1u);
    if (!cohort->input) {
        fclose(file);
        return -1;
    }
    size_t length = fread(cohort->input, 1, RPC_MAX_INPUT + 1u, file);
    int read_error = ferror(file);
    if (fclose(file) || read_error || length < 8 || length > RPC_MAX_INPUT ||
        memcmp(cohort->input, "RPC1", 4))
        return -1;
    cohort->count = word(cohort->input + 4);
    if (!cohort->count || cohort->count > RPC_MAX_FRAGMENTS || cohort->count > (length - 8) / 16)
        return -1;
    cohort->arrivals = calloc(cohort->count, sizeof(*cohort->arrivals));
    cohort->messages = calloc(RPC_MESSAGE_LIMIT, sizeof(*cohort->messages));
    cohort->observations = calloc(cohort->count, sizeof(*cohort->observations));
    if (!cohort->arrivals || !cohort->messages || !cohort->observations)
        return -1;
    size_t position = 8;
    for (uint32_t i = 0; i < cohort->count; ++i) {
        if (length - position < 16)
            return -1;
        const uint8_t *record = cohort->input + position;
        struct rpc_fragment fragment = {word(record), word(record + 4), word(record + 8), word(record + 12)};
        position += 16;
        if (fragment.length > RPC_MAX_MESSAGE_BYTES || fragment.length > length - position)
            return -1;
        cohort->arrivals[i] = (struct rpc_arrival){fragment, cohort->input + position};
        cohort->observations[i].owner = UINT_MAX;
        if (fragment.message < RPC_MESSAGE_LIMIT && fragment.total <= RPC_MAX_MESSAGE_BYTES) {
            struct rpc_message *message = &cohort->messages[rpc_message_ordinal(fragment.message)];
            if (fragment.total > message->capacity)
                message->capacity = fragment.total;
        }
        position += fragment.length;
    }
    if (position != length)
        return -1;
    size_t bytes = 0;
    for (size_t i = 0; i < RPC_MESSAGE_LIMIT; ++i)
        bytes += cohort->messages[i].capacity;
    if (bytes > RPC_MAX_ASSEMBLY)
        return -1;
    cohort->storage = malloc(bytes ? bytes : 1);
    if (!cohort->storage)
        return -1;
    memset(cohort->storage, 0xa5, bytes);
    size_t offset = 0;
    /* keep payload addresses in logical key order for either descriptor layout */
    for (uint32_t key = 0; key < RPC_MESSAGE_LIMIT; ++key) {
        struct rpc_message *message = &cohort->messages[rpc_message_ordinal(key)];
        if (message->capacity)
            message->bytes = cohort->storage + offset;
        offset += message->capacity;
    }
    return 0;
}

static int put_word(FILE *file, uint32_t value) {
    uint8_t network[] = {value >> 24, value >> 16, value >> 8, value};
    return fwrite(network, 1, sizeof network, file) == sizeof network ? 0 : -1;
}

static int intact_tails(const struct cohort *cohort) {
    for (size_t i = 0; i < RPC_MESSAGE_LIMIT; ++i) {
        const struct rpc_message *message = &cohort->messages[i];
        if (message->state.received > message->capacity)
            return 0;
        for (size_t offset = message->state.received; offset < message->capacity; ++offset)
            if (message->bytes[offset] != 0xa5)
                return 0;
    }
    return 1;
}

static int save_cohort(const char *path, const struct cohort *cohort, struct rpc_layout layout,
                       const struct rpc_measurement *measurement) {
    FILE *file = fopen(path, "wbx");
    if (!file)
        return -1;
    int failed = fwrite("RPCP", 1, 4, file) != 4;
    failed |= put_word(file, cohort->count);
    failed |= put_word(file, layout.queued_owners);
    failed |= put_word(file, (uint32_t)layout.queue_capacity);
    failed |= put_word(file, (uint32_t)layout.publish_batch);
    failed |= put_word(file, (uint32_t)layout.retire_batch);
    failed |= put_word(file, RPC_OWNER_MAJOR);
    failed |= put_word(file, measurement->elapsed_ns >> 32);
    failed |= put_word(file, (uint32_t)measurement->elapsed_ns);
    for (unsigned i = 0; i <= layout.queued_owners; ++i)
        failed |= put_word(file, (uint32_t)measurement->observed[i]);
    for (uint32_t i = 0; i < cohort->count; ++i) {
        struct rpc_observation item = cohort->observations[i];
        failed |= put_word(file, item.decision.offset);
        failed |= put_word(file, item.decision.status);
        failed |= put_word(file, item.owner);
    }
    for (size_t i = 0; i < RPC_MESSAGE_LIMIT; ++i) {
        const struct rpc_message *message = &cohort->messages[i];
        failed |= put_word(file, message->state.total);
        failed |= put_word(file, message->state.received);
        failed |= put_word(file, message->state.next);
        if (message->state.received)
            failed |= message->state.received > message->capacity ||
                      fwrite(message->bytes, 1, message->state.received, file) != message->state.received;
    }
    if (fclose(file))
        failed = 1;
    return failed ? -1 : 0;
}

static long number(const char *value, long maximum) {
    char *end;
    errno = 0;
    long parsed = strtol(value, &end, 10);
    return errno || value == end || *end || parsed < 0 || parsed > maximum ? -1 : parsed;
}

int main(int argc, char **argv) {
    if (argc < 9) {
        fputs("Run rpc-replay with INPUT OUTPUT QUEUED_OWNERS QUEUE_CAPACITY --batches PUBLISH RETIRE CONTROLLER_CPU [OWNER_CPUS...]\n", stderr);
        return 2;
    }
    long owners = number(argv[3], RPC_MAX_OWNERS);
    long capacity = number(argv[4], RPC_MAX_QUEUE_CAPACITY);
    if (owners < 0 || capacity < 0)
        return 2;
    if (owners != RPC_COMPILED_OWNERS) {
        fprintf(stderr, "RPC replay was compiled for %d queued owners\n", RPC_COMPILED_OWNERS);
        return 2;
    }
    const int cpu_start = 8;
    long publish = number(argv[6], RPC_MAX_BATCH);
    long retire = number(argv[7], RPC_MAX_BATCH);
    if (strcmp(argv[5], "--batches") || publish < 0 || retire < 0 ||
            argc != cpu_start + 1 + owners)
        return 2;
    int cpus[RPC_MAX_OWNERS + 1];
    for (int i = cpu_start; i < argc; ++i) {
        long cpu = number(argv[i], INT_MAX);
        if (cpu < 0)
            return 2;
        cpus[i - cpu_start] = (int)cpu;
        for (int j = cpu_start; j < i; ++j)
            if (cpus[i - cpu_start] == cpus[j - cpu_start])
                return 2;
    }
    struct cohort cohort = {0};
    struct rpc_layout layout = {(unsigned)owners, (size_t)capacity, (size_t)publish, (size_t)retire};
    struct rpc_measurement measurement = {.cpus = cpus};
    int failed = load_cohort(argv[1], &cohort) ||
                 rpc_dispatch(layout, cohort.arrivals, cohort.count, cohort.messages,
                              cohort.observations, &measurement) ||
                 !measurement.elapsed_ns || !intact_tails(&cohort) || save_cohort(argv[2], &cohort, layout, &measurement);
    free(cohort.observations);
    free(cohort.messages);
    free(cohort.arrivals);
    free(cohort.storage);
    free(cohort.input);
    if (failed)
        fputs("invalid or incomplete RPC replay\n", stderr);
    return failed ? 1 : 0;
}
