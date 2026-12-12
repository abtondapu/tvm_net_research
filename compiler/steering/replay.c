#define _GNU_SOURCE
#include "runtime.h"

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sched.h>

enum { MAX_OWNERS = 4, MAX_EVENTS = 500000, MAX_EPOCHS = 128, MAX_LOOKAHEAD = 128 };

struct input { uint8_t bytes[STEERING_INPUT_BYTES]; };
struct reply { uint8_t bytes[STEERING_OUTPUT_BYTES]; };
struct slot { struct steering_keys keys; bool stateful; };

struct lane {
    pthread_t thread;
    struct steering_owner *owner;
    const struct input *input;
    const struct slot *slots;
    const size_t *jobs;
    struct reply *output;
    size_t count;
    unsigned cpu, epochs, lead;
    atomic_uint *current;
    atomic_uint complete;
    atomic_bool ready;
};

static void require(int condition, const char *message) {
    if (!condition) {
        fprintf(stderr, "%s\n", message);
        exit(2);
    }
}

static void pause_cpu(void) {
#if defined(__aarch64__)
    __asm__ volatile("yield");
#elif defined(__x86_64__)
    __asm__ volatile("pause");
#endif
}

static uint64_t now(void) {
    struct timespec time;
    require(clock_gettime(CLOCK_MONOTONIC, &time) == 0, "clock unavailable");
    return (uint64_t)time.tv_sec * UINT64_C(1000000000) + (uint64_t)time.tv_nsec;
}

static void pin(unsigned cpu) {
    cpu_set_t selected;
    CPU_ZERO(&selected);
    CPU_SET(cpu, &selected);
    require(pthread_setaffinity_np(pthread_self(), sizeof selected, &selected) == 0 &&
            sched_getcpu() == (int)cpu, "could not pin the steering replay");
}

static unsigned number(const char *text, unsigned limit) {
    char *end;
    require(isdigit((unsigned char)text[0]), "expected a nonnegative integer");
    errno = 0;
    unsigned long value = strtoul(text, &end, 10);
    require(!errno && !*end && value <= limit, "integer outside replay limit");
    return (unsigned)value;
}

static void replay_cpus(unsigned *cpus, unsigned count, int supplied, char **requested) {
    require((unsigned)supplied == count, "expected one CPU per replay role");
    cpu_set_t allowed;
    require(sched_getaffinity(0, sizeof allowed, &allowed) == 0, "CPU allocation unavailable");
    for (unsigned i = 0; i < count; ++i) {
        unsigned cpu = number(requested[i], CPU_SETSIZE - 1);
        require(CPU_ISSET(cpu, &allowed), "CPU is repeated or outside the replay allocation");
        cpus[i] = cpu;
        CPU_CLR(cpu, &allowed);
    }
}

static unsigned assignment(const char *text, unsigned *service_owner) {
    if (strcmp(text, "serial") == 0)
        return 0;
    require(strlen(text) == STEERING_SERVICES, "expected one lane per service");
    unsigned opened = 0;
    for (unsigned service = 0; service < STEERING_SERVICES; ++service) {
        int lane = text[service] - '0';
        require(lane >= 0 && lane < MAX_OWNERS && (unsigned)lane <= opened, "noncanonical ownership map");
        service_owner[service] = (unsigned)lane;
        opened += (unsigned)lane == opened;
    }
    require(opened >= 2, "an ownership map needs at least two lanes");
    return opened;
}

static void execute(struct steering_owner *owner, const struct input *input, struct reply *reply) {
    require(steering_datagram(owner, input->bytes, sizeof input->bytes, reply->bytes,
                             sizeof reply->bytes) == 0, "steering event failed");
}

static void replay(struct lane *lane) {
    for (size_t i = 0; i < lane->count; ++i) {
        size_t index = lane->jobs ? lane->jobs[i] : i;
        size_t ahead = i + lane->lead;
        if (lane->lead && ahead < lane->count) {
            size_t next = lane->jobs ? lane->jobs[ahead] : ahead;
            if (lane->slots[next].stateful)
                __builtin_prefetch(&lane->owner->tickets[lane->slots[next].keys.ticket], 0, 3);
        }
        execute(lane->owner, &lane->input[index], &lane->output[index]);
    }
}

static void *worker(void *argument) {
    struct lane *lane = argument;
    pin(lane->cpu);
    atomic_store_explicit(&lane->ready, true, memory_order_release);
    for (unsigned epoch = 1; epoch <= lane->epochs; ++epoch) {
        while (atomic_load_explicit(lane->current, memory_order_acquire) < epoch)
            pause_cpu();
        replay(lane);
        atomic_store_explicit(&lane->complete, epoch, memory_order_release);
    }
    return NULL;
}

static unsigned event_owner(const struct slot *slot, const unsigned *map) {
    return slot->stateful ? map[slot->keys.service] : 0;
}

static struct steering_owner *new_owner(void) {
    struct steering_owner *owner = aligned_alloc(STEERING_CACHE_LINE_BYTES, sizeof *owner);
    require(owner != NULL, "owner allocation failed");
    memset(owner, 0, sizeof *owner);
    return owner;
}

int main(int argc, char **argv) {
    require(argc >= 5, "Run steering-replay with INPUT OWNER_MAP EPOCHS LOOKAHEAD CPU ...");
    unsigned map[STEERING_SERVICES] = {0}, cpus[MAX_OWNERS+1];
    unsigned workers = assignment(argv[2], map);
    unsigned epochs = number(argv[3], MAX_EPOCHS);
    unsigned lead = number(argv[4], MAX_LOOKAHEAD);
    require(epochs > 0, "need at least one replay epoch");
    replay_cpus(cpus, workers + 1, argc - 5, argv + 5);
    pin(cpus[0]);

    struct input *inputs = malloc((MAX_EVENTS+1)*sizeof *inputs);
    FILE *file = fopen(argv[1], "rb");
    require(inputs && file, "could not open steering input");
    size_t bytes = fread(inputs, 1, (MAX_EVENTS+1)*sizeof *inputs, file);
    int valid = !ferror(file) && feof(file);
    require(fclose(file) == 0 && valid && bytes % sizeof *inputs == 0 && bytes &&
            bytes <= MAX_EVENTS*sizeof *inputs, "invalid steering input length");
    size_t events = bytes/sizeof *inputs;
    struct reply *reference = calloc(events, sizeof *reference), *output = calloc(events, sizeof *output);
    struct slot *slots = calloc(events, sizeof *slots);
    size_t *jobs = workers ? malloc(events*sizeof *jobs) : NULL;
    require(reference && output && slots && (!workers || jobs), "replay allocation failed");
    struct steering_owner *owner = new_owner(), *expected = new_owner();

    uint64_t start = now();
    size_t counts[MAX_OWNERS] = {0};
    for (size_t i = 0; i < events; ++i) {
        int state = steering_conflict_keys(inputs[i].bytes, sizeof inputs[i].bytes, &slots[i].keys);
        require(state >= 0, "malformed steering input");
        slots[i].stateful = state == 1;
        ++counts[event_owner(&slots[i], map)];
    }
    size_t offsets[MAX_OWNERS] = {0};
    for (unsigned w = 1; w < workers; ++w)
        offsets[w] = offsets[w-1] + counts[w-1];
    if (workers) {
        size_t tail[MAX_OWNERS];
        memcpy(tail, offsets, sizeof tail);
        for (size_t i = 0; i < events; ++i)
            jobs[tail[event_owner(&slots[i], map)]++] = i;
    }
    uint64_t routing = now()-start;
    for (size_t i = 0; i < events; ++i)
        execute(expected, &inputs[i], &reference[i]);

    atomic_uint current = 0;
    struct lane lanes[MAX_OWNERS] = {0};
    unsigned active = workers ? workers : 1;
    for (unsigned w = 0; w < active; ++w) {
        struct lane *lane = &lanes[w];
        lane->owner = owner;
        lane->input = inputs;
        lane->slots = slots;
        lane->jobs = workers ? jobs + offsets[w] : NULL;
        lane->output = output;
        lane->count = counts[w];
        lane->cpu = workers ? cpus[w+1] : cpus[0];
        lane->epochs = epochs;
        lane->lead = lead;
        lane->current = &current;
        if (workers)
            require(pthread_create(&lane->thread, NULL, worker, lane) == 0, "worker launch failed");
    }
    for (unsigned w = 0; w < workers; ++w)
        while (!atomic_load_explicit(&lanes[w].ready, memory_order_acquire))
            pause_cpu();

    uint64_t elapsed = 0;
    for (unsigned epoch = 1; epoch <= epochs; ++epoch) {
        memset(owner, 0, sizeof *owner);
        start = now();
        if (workers) {
            atomic_store_explicit(&current, epoch, memory_order_release);
            for (unsigned w = 0; w < workers; ++w)
                while (atomic_load_explicit(&lanes[w].complete, memory_order_acquire) < epoch)
                    pause_cpu();
        } else {
            replay(&lanes[0]);
        }
        elapsed += now()-start;
        require(memcmp(reference, output, events*sizeof *output) == 0 &&
                memcmp(owner, expected, sizeof *owner) == 0, "steering replies or state differ");
    }
    for (unsigned w = 0; w < workers; ++w)
        require(pthread_join(lanes[w].thread, NULL) == 0, "worker join failed");

    printf("{\"events\":%zu,\"epochs\":%u,\"workers\":%u,\"lookahead\":%u,"
           "\"elapsed_ns\":%" PRIu64 ",\"routing_ns\":%" PRIu64 ",\"depth_stride_bytes\":%u,\"cpu_map\":[%u",
           events, epochs, workers, lead, elapsed, routing, (unsigned)STEERING_DEPTH_STRIDE_BYTES, cpus[0]);
    for (unsigned w = 1; w <= workers; ++w)
        printf(",%u", cpus[w]);
    printf("],\"owner_events\":[%zu", counts[0]);
    for (unsigned w = 1; w < active; ++w)
        printf(",%zu", counts[w]);
    puts("],\"verified\":true}");
    free(expected);
    free(owner);
    free(jobs);
    free(slots);
    free(output);
    free(reference);
    free(inputs);
}
