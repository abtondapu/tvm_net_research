/* measure primitive costs without opening DPDK devices or timing NFChain layouts */
#include <inttypes.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <rte_pause.h>
#include <rte_ring_elem.h>

#include "dpdk_runtime.h"
#include "tables.h"
#include "runtime.h"
#include "analytical_input.h"
extern uint32_t __rt_nfchain_payload_signature(const struct nfchain_buffer *);
enum { signature_offset = 150 };

enum { samples = 5, iterations = 131072, ring_iterations = 32768, depth = 2 };

static struct nfchain_owner owner;
static struct nfchain_packet packets[ALKALI_RUNTIME_CONTEXTS];
static uint8_t inputs[PROBE_PACKETS][NFCHAIN_MAX_FRAME];
static const unsigned accessed_tables[] = {0, 1, 2, 4, 6, 7};
static uint8_t frames[16][1280], copied[1280];
static volatile uint64_t observable;

static uint64_t now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts))
        exit(1);
    return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static void record(const char *name, unsigned count, uint64_t start) {
    uint64_t elapsed = now_ns() - start;
    printf("{\"metric\":\"%s\",\"units\":%u,\"elapsed_ns\":%" PRIu64 "}\n", name, count, elapsed);
}

static void pin(int cpu) {
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    if (sched_setaffinity(0, sizeof set, &set) || sched_getcpu() != cpu)
        exit(1);
}

static void put_be(uint8_t *dst, unsigned length, uint32_t value) {
    while (length) {
        dst[--length] = (uint8_t)value;
        value >>= 8;
    }
}

static void initialize(void) {
    for (unsigned i = 0; i < PROBE_PACKETS; ++i) {
        const struct probe_packet *row = &probe_packets[i];
        uint8_t *frame = inputs[i];
        memcpy(frame, probe_header, sizeof probe_header);
        put_be(frame + 16, 2, row->size - 14);
        put_be(frame + 26, 4, row->source);
        put_be(frame + 30, 4, row->destination);
        put_be(frame + 38, 2, row->port);
        if (row->size > signature_offset)
            memcpy(frame + signature_offset, probe_payloads[i].data, row->size - signature_offset);
        struct nfchain_buffer packet = {.data = frame, .size = row->size};
        if (__rt_nfchain_payload_signature(&packet) != probe_payloads[i].mask) {
            fprintf(stderr, "NFChain payload signature differs at projected packet %u\n", i);
            exit(1);
        }
        struct nfchain_keys decoded;
        if (nfchain_decode_keys(frame, row->size, &decoded) || decoded.fid != row->fid ||
                decoded.source != row->source || decoded.port != row->port) {
            fprintf(stderr, "NFChain route decode differs at projected packet %u\n", i);
            exit(1);
        }
    }
    for (unsigned i = 0; i < sizeof frames; ++i)
        ((uint8_t *)frames)[i] = (i * 119u) ^ (i >> 4);
}

static void update_table(unsigned n, unsigned table, int write) {
    uint64_t sum = 0;
    uint8_t value[NFCHAIN_MAX_VALUE] = {0};
    for (unsigned i = 0; i < n; ++i) {
        const struct probe_packet *packet = &probe_packets[i % PROBE_PACKETS];
        uint32_t key = table == 6 ? packet->source : table == 7 ? packet->port : packet->fid;
        unsigned row = nfchain_entry_index(owner.tables, owner.key_order, table, key);
        struct nfchain_table *configured = &owner.tables[table];
        if (row == configured->count || configured->entries[row].key != key)
            exit(1);
        uint64_t *fields = configured->entries[row].value;
        unsigned offset = 0;
        for (unsigned f = 0; f < nfchain_fields[table]; ++f) {
            unsigned width = nfchain_widths[table][f];
            if (write)
                fields[f] = nfchain_native_load(value + offset, width);
            else
                nfchain_native_store(value + offset, width, fields[f]);
            offset += width;
        }
        sum += value[i & 7u];
        value[i & 7u] = (uint8_t)(i ^ sum);
    }
    observable = sum;
}

static void measure_payload_signature(unsigned count) {
    uint64_t sum = 0;
    uint64_t start = now_ns();
    for (unsigned offset = 0; offset < count; offset += PROBE_PACKETS) {
        for (unsigned i = 0; i < PROBE_PACKETS; ++i) {
            struct nfchain_buffer packet = {.data = inputs[i], .size = probe_packets[i].size};
            sum += __rt_nfchain_payload_signature(&packet);
        }
    }
    record("payload_signature", count, start);
    observable = sum;
}

static void measure_route_decode(unsigned count) {
    struct nfchain_keys keys;
    uint64_t start = now_ns();
    for (unsigned offset = 0; offset < count; offset += PROBE_PACKETS) {
        for (unsigned i = 0; i < PROBE_PACKETS; ++i) {
            if (nfchain_decode_keys(inputs[i], probe_packets[i].size, &keys))
                exit(1);
            __asm__ volatile("" : : "r"(&keys) : "memory");
        }
    }
    record("route_decode", count, start);
}

static void measure_admission(unsigned count) {
    uint64_t start = now_ns();
    for (unsigned i = 0; i < count; ++i) {
        unsigned packet = i % PROBE_PACKETS, slot = i % ALKALI_RUNTIME_CONTEXTS;
        packets[slot].phase = NFCHAIN_DONE;
        uint8_t *destination = inputs[packet];
        if (nfchain_packet_init(&owner, &packets[slot], inputs[packet], probe_packets[packet].size,
                               destination, NFCHAIN_MAX_FRAME))
            exit(1);
    }
    record("admission_in_place", count, start);
}

struct rings {
    struct rte_ring *out, *back;
    int worker_cpu;
};

static struct rte_ring *ring(const char *name) {
    unsigned bytes = rte_ring_get_memsize_elem(sizeof(struct dpdk_event), depth * 2);
    struct rte_ring *r = aligned_alloc(RTE_CACHE_LINE_SIZE, bytes);
    if (!r || rte_ring_init(r, name, depth, RING_F_SP_ENQ | RING_F_SC_DEQ | RING_F_EXACT_SZ))
        exit(1);
    return r;
}

static void *reflect(void *argument) {
    struct rings *queues = argument;
    pin(queues->worker_cpu);
    for (unsigned i = 0; i < ring_iterations; ++i) {
        struct dpdk_event event;
        while (rte_ring_dequeue_elem(queues->out, &event, sizeof event))
            rte_pause();
        while (rte_ring_enqueue_elem(queues->back, &event, sizeof event))
            rte_pause();
    }
    return NULL;
}

static void measure_rings(struct rings *queues) {
    pthread_t worker;
    if (pthread_create(&worker, NULL, reflect, queues))
        exit(1);
    uint64_t start = now_ns();
    for (unsigned i = 0; i < ring_iterations; i += depth) {
        for (unsigned j = 0; j < depth; ++j) {
            struct dpdk_event event = {.sequence = i + j};
            while (rte_ring_enqueue_elem(queues->out, &event, sizeof event))
                rte_pause();
        }
        for (unsigned j = 0; j < depth; ++j) {
            struct dpdk_event event;
            while (rte_ring_dequeue_elem(queues->back, &event, sizeof event))
                rte_pause();
            if (event.sequence != i + j)
                exit(1);
        }
    }
    record("ring_round_trip", ring_iterations, start);
    if (pthread_join(worker, NULL))
        exit(1);

    start = now_ns();
    for (unsigned i = 0; i < iterations; ++i) {
        struct dpdk_event event;
        if (!rte_ring_dequeue_elem(queues->back, &event, sizeof event))
            exit(1);
    }
    record("empty_ring_poll", iterations, start);
}

int main(void) {
    cpu_set_t allowed;
    if (sched_getaffinity(0, sizeof allowed, &allowed) || CPU_COUNT(&allowed) != 2)
        return 2;
    int first = -1, second = -1;
    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu)
        if (CPU_ISSET(cpu, &allowed)) {
            if (first < 0)
                first = cpu;
            else
                second = cpu;
        }
    pin(first);
    initialize();
    struct rings queues = {ring("calibration-out"), ring("calibration-back"), second};
    for (unsigned sample = 0; sample < samples; ++sample) {
        uint64_t x = 1, start = now_ns();
        for (unsigned i = 0; i < iterations; ++i)
            __asm__ volatile("add %0, %0, #7\n\teor %0, %0, %0, ror #11\n\t"
                             "add %0, %0, #3\n\teor %0, %0, %0, ror #7" : "+r"(x));
        record("integer_instruction", 4 * iterations, start);
        observable = x;

        unsigned count = iterations / PROBE_PACKETS * PROBE_PACKETS;
        if (!count)
            count = PROBE_PACKETS;
        if (nfchain_owner_reset(&owner, probe_tables, 1) || nfchain_owner_begin(&owner))
            exit(1);
        measure_admission(count);
        measure_payload_signature(count);
        measure_route_decode(count);
        for (unsigned t = 0; t < sizeof accessed_tables / sizeof accessed_tables[0]; ++t) {
            unsigned table = accessed_tables[t];
            char metric[32];
            snprintf(metric, sizeof metric, "lookup_t%u", table);
            start = now_ns();
            update_table(count, table, 0);
            record(metric, count, start);
            if (table >= 4) {
                snprintf(metric, sizeof metric, "update_t%u", table);
                start = now_ns();
                update_table(count, table, 1);
                record(metric, count, start);
            }
        }
        if (nfchain_owner_end(&owner))
            exit(1);

        start = now_ns();
        for (unsigned i = 0; i < iterations; ++i) {
            memcpy(copied, frames[i & 15u], sizeof copied);
            __asm__ volatile("" : : "r"(copied) : "memory");
        }
        record("copy_byte", iterations * sizeof copied, start);
        measure_rings(&queues);
    }
    free(queues.out);
    free(queues.back);
    return 0;
}
