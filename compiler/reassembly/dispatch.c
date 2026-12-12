#define _GNU_SOURCE
#include "dispatch.h"

#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

struct replay {
    const struct rpc_arrival *arrivals;
    struct rpc_message *messages;
    struct rpc_observation *observations;
    size_t count;
};

struct lane {
    struct replay *replay;
    size_t *ordinals;
    size_t capacity, retire_batch;
    atomic_size_t head, tail;
    unsigned id;
    const int *cpu;
    atomic_int phase;
    int observed, failed;
};

static uint64_t monotonic_ns(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now))
        abort();
    return (uint64_t)now.tv_sec * 1000000000u + (uint64_t)now.tv_nsec;
}

static int bind_cpu(const int *cpu, int *observed) {
    *observed = -1;
    if (!cpu)
        return 0;
    if (*cpu < 0 || *cpu >= CPU_SETSIZE)
        return -1;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(*cpu, &set);
    if (sched_setaffinity(0, sizeof set, &set))
        return -1;
    *observed = sched_getcpu();
    return *observed == *cpu ? 0 : -1;
}

static int same_cpu(const int *cpu) {
    return !cpu || sched_getcpu() == *cpu;
}

static int process(const struct replay *replay, size_t ordinal, unsigned owner) {
    const struct rpc_arrival *arrival = &replay->arrivals[ordinal];
    uint32_t key = arrival->fragment.message;
    struct rpc_message empty = {0};
    struct rpc_message *message = key < RPC_MESSAGE_LIMIT ? &replay->messages[rpc_message_ordinal(key)] : &empty;
    struct rpc_decision decision = rpc_admit(&message->state, arrival->fragment);
    replay->observations[ordinal] = (struct rpc_observation){decision, owner};
    if (!decision.status)
        return 0;
    if (!message->bytes || decision.offset > message->capacity ||
        arrival->fragment.length > message->capacity - decision.offset)
        return -1;
    memcpy(message->bytes + decision.offset, arrival->bytes, arrival->fragment.length);
    return 0;
}

static void waiting(void) {
#if defined(__aarch64__)
    __asm__ volatile("yield");
#else
    sched_yield();
#endif
}

static void push(struct lane *lane, const size_t *ordinals, size_t count) {
    size_t head = atomic_load_explicit(&lane->head, memory_order_relaxed);
    while (head - atomic_load_explicit(&lane->tail, memory_order_acquire) > lane->capacity - count)
        waiting();
    for (size_t i = 0; i < count; ++i)
        lane->ordinals[(head + i) & (lane->capacity - 1)] = ordinals[i];
    atomic_store_explicit(&lane->head, head + count, memory_order_release);
}

static inline unsigned route(uint32_t key, unsigned owners) {
    (void)owners;
#if RPC_COMPILED_OWNERS > 0
    return key % RPC_COMPILED_OWNERS;
#else
    (void)key;
    return 0;
#endif
}

static void publish(struct lane *lanes, unsigned owners, size_t batch, const struct replay *replay) {
    if (batch == 1) {
        for (size_t i = 0; i < replay->count; ++i)
            push(&lanes[route(replay->arrivals[i].fragment.message, owners)], &i, 1);
        return;
    }
    for (size_t start = 0; start < replay->count;) {
        size_t size = replay->count - start;
        if (size > batch)
            size = batch;
        size_t counts[RPC_MAX_OWNERS] = {0};
        size_t pending[RPC_MAX_OWNERS][RPC_MAX_BATCH];
        for (size_t i = start; i < start + size; ++i) {
            unsigned lane = route(replay->arrivals[i].fragment.message, owners);
            pending[lane][counts[lane]++] = i;
        }
        for (unsigned i = 0; i < owners; ++i)
            if (counts[i])
                push(&lanes[i], pending[i], counts[i]);
        start += size;
    }
}

static void *consume(void *argument) {
    struct lane *lane = argument;
    lane->failed = bind_cpu(lane->cpu, &lane->observed);
    atomic_store_explicit(&lane->phase, lane->failed ? 2 : 1, memory_order_release);
    if (lane->failed)
        return NULL;
    for (size_t tail = 0;;) {
        size_t ready;
        while (!(ready = atomic_load_explicit(&lane->head, memory_order_acquire) - tail))
            waiting();
        if (ready > lane->retire_batch)
            ready = lane->retire_batch;
        size_t ordinals[RPC_MAX_BATCH];
        for (size_t i = 0; i < ready; ++i)
            ordinals[i] = lane->ordinals[(tail + i) & (lane->capacity - 1)];
        tail += ready;
        /* once slots are released, only the local copy may be read */
        atomic_store_explicit(&lane->tail, tail, memory_order_release);
        for (size_t i = 0; i < ready; ++i) {
            size_t ordinal = ordinals[i];
            if (ordinal == lane->replay->count) {
                if (!same_cpu(lane->cpu))
                    lane->failed = -1;
                atomic_store_explicit(&lane->phase, 2, memory_order_release);
                return NULL;
            }
            if (process(lane->replay, ordinal, lane->id))
                lane->failed = -1;
        }
    }
}

int rpc_dispatch(struct rpc_layout layout, const struct rpc_arrival *arrivals, size_t count,
                 struct rpc_message *messages, struct rpc_observation *observations,
                 struct rpc_measurement *measurement) {
    if (layout.queued_owners != RPC_COMPILED_OWNERS)
        return -1;
    unsigned owners = RPC_COMPILED_OWNERS;
    size_t capacity = layout.queue_capacity;
    if (!arrivals || !messages || !observations || !count || count == SIZE_MAX ||
        owners > RPC_MAX_OWNERS || capacity > RPC_MAX_QUEUE_CAPACITY ||
        layout.publish_batch > RPC_MAX_BATCH || layout.retire_batch > RPC_MAX_BATCH ||
        layout.publish_batch > capacity || layout.retire_batch > capacity ||
        (owners ? !capacity || (capacity & (capacity - 1)) ||
                  !layout.publish_batch || !layout.retire_batch : capacity != 0))
        return -1;
    for (size_t i = 0; i < count; ++i) {
        struct rpc_fragment fragment = arrivals[i].fragment;
        if (fragment.length && !arrivals[i].bytes)
            return -1;
        if (fragment.message < RPC_MESSAGE_LIMIT && fragment.total <= RPC_MAX_MESSAGE_BYTES) {
            const struct rpc_message *message = &messages[rpc_message_ordinal(fragment.message)];
            if (fragment.total && (!message->bytes || fragment.total > message->capacity))
                return -1;
        }
    }

    const int *cpus = measurement ? measurement->cpus : NULL;
    int controller;
    if (bind_cpu(cpus, &controller))
        return -1;
    if (measurement)
        measurement->observed[0] = controller;
    struct replay replay = {arrivals, messages, observations, count};
    if (!owners) {
        uint64_t start = measurement ? monotonic_ns() : 0;
        for (size_t i = 0; i < count; ++i)
            if (process(&replay, i, 0))
                return -1;
        if (measurement)
            measurement->elapsed_ns = monotonic_ns() - start;
        return same_cpu(cpus) ? 0 : -1;
    }

    struct lane lanes[RPC_MAX_OWNERS] = {0};
    pthread_t threads[RPC_MAX_OWNERS];
    size_t *ordinals = calloc(owners * capacity, sizeof(*ordinals));
    if (!ordinals)
        return -1;
    unsigned started = 0;
    for (unsigned i = 0; i < owners; ++i) {
        struct lane *lane = &lanes[i];
        lane->replay = &replay;
        lane->id = i;
        lane->cpu = cpus ? cpus + i + 1 : NULL;
        atomic_init(&lane->phase, 0);
        lane->capacity = capacity;
        lane->retire_batch = layout.retire_batch;
        lane->ordinals = ordinals + i * capacity;
        atomic_init(&lane->head, 0);
        atomic_init(&lane->tail, 0);
        if (pthread_create(&threads[i], NULL, consume, lane))
            break;
        ++started;
    }
    int failed = started != owners;
    for (unsigned i = 0; i < started; ++i) {
        while (!atomic_load_explicit(&lanes[i].phase, memory_order_acquire))
            waiting();
        if (cpus && lanes[i].observed != cpus[i + 1])
            failed = 1;
    }
    uint64_t start = measurement ? monotonic_ns() : 0;
    if (!failed)
        publish(lanes, owners, layout.publish_batch, &replay);
    for (unsigned i = 0; i < started; ++i)
        if (atomic_load_explicit(&lanes[i].phase, memory_order_acquire) == 1)
            push(&lanes[i], &count, 1);
    for (unsigned i = 0; i < started; ++i)
        while (atomic_load_explicit(&lanes[i].phase, memory_order_acquire) != 2)
            waiting();
    if (measurement)
        measurement->elapsed_ns = monotonic_ns() - start;
    for (unsigned i = 0; i < started; ++i) {
        if (pthread_join(threads[i], NULL))
            abort();
        failed |= lanes[i].failed;
        if (measurement)
            measurement->observed[i + 1] = lanes[i].observed;
    }
    free(ordinals);
    return failed || !same_cpu(cpus) ? -1 : 0;
}
