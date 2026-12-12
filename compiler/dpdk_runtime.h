#ifndef DPDK_RUNTIME_H
#define DPDK_RUNTIME_H

#include <stdbool.h>
#include <stdatomic.h>
#include <stdint.h>

struct rte_mbuf;
struct rte_mempool;
struct rte_ring;
struct rte_eth_stats;

/* shared stdin-lines-v1 transport. Commands change only protocol phase, the
 * application decides whether STOP satisfies its workload completion contract
 * a zero-initialized control starts ready. No data is consumed before START */
enum dpdk_control_phase { DPDK_CONTROL_READY, DPDK_CONTROL_RUNNING, DPDK_CONTROL_DRAINING };
struct dpdk_control {
    enum dpdk_control_phase phase;
    char line[8];
    unsigned length;
    bool started, stop_requested, channel_open;
    int input_flags;
};
int dpdk_control_open(struct dpdk_control *);
int dpdk_control_close(struct dpdk_control *);
/* -1 failure (including EOF), 0 incomplete, 1 START, 2 STOP */
int dpdk_control_command(struct dpdk_control *);
/* close the replay device after workers have stopped, even if open fails */
struct dpdk_port_path {
    uint16_t port;
    bool selected, started;
    struct rte_mempool *input_pool, *output_pool;
};
enum { DPDK_MAX_PCAP_PRELOAD = 4096 };
int dpdk_port_path_open(struct dpdk_port_path *, uint16_t port,
                       unsigned pcap_preload, const char **reason);
int dpdk_port_path_close(struct dpdk_port_path *, struct rte_eth_stats *,
                        bool *stats_available, const char **reason);

#include "runtime_profile.h"
enum { DPDK_WINDOW = ALKALI_RUNTIME_CONTEXTS, DPDK_RING_CAPACITY = ALKALI_RUNTIME_RINGS,
       DPDK_MAX_WORKERS = ALKALI_RUNTIME_WORKERS, DPDK_MAX_STAGES = ALKALI_RUNTIME_STAGES };
enum dpdk_state { DPDK_FREE = 0, DPDK_READY, DPDK_RUNNING, DPDK_DONE };

/* a program owns its persistent state and the selected profile's independent packet contexts
 * counts and callbacks are copied at initialization. Callbacks allocate no
 * backing storage. An optional pure classifier reads only immutable input and
 * owner configuration plus the immutable next-admission sequence, and fills one
 * absolute worker ID per stage. It runs before output allocation/init and rejects
 * with any nonzero return. Rejected/pressured attempts do not advance the sequence,
 * a retry observes the same sequence until an admission commits. init
 * rejects without changing the packet or owner, run
 * returns zero after one generated stage, completed returns zero only after
 * that stage's packet-local result is published
 * output_size is pure and returns -1 on rejection
 * with allow_in_place, init may receive the same input and output address for
 * an exclusive direct buffer with the same output length. In that case init
 * must leave the input bytes unchanged on rejection
 * only the designated worker may mutate application state. The application
 * adapter admits legal stage counts before calling the shared scheduler */
struct dpdk_program {
    unsigned stage_count, replicas[DPDK_MAX_STAGES];
    uint32_t minimum_input, maximum_input;
    int32_t (*output_size)(uint32_t input_length);
    int (*classify)(const void *owner, const uint8_t *input, uint32_t length, uint64_t sequence,
                    unsigned workers[DPDK_MAX_STAGES]);
    int (*init)(void *owner, void *packet, uint8_t *input, int32_t length,
                uint8_t *output, int32_t capacity);
    int (*run)(void *owner, void *packet, unsigned worker);
    int (*completed)(const void *packet, unsigned stage);
    bool allow_in_place;
};

/* copied by value across both rings, identity never comes from a reused slot */
struct dpdk_event {
    uint64_t epoch, sequence;
    uint32_t stage, worker;
    int32_t status;
    uint32_t reserved;
};

struct dpdk_slot {
    struct rte_mbuf *input, *output; /* in-place admissions are owned only through output */
    uint64_t sequence;
    unsigned workers[DPDK_MAX_STAGES]; /* each worker frozen before its job is published */
    unsigned stage;
    enum dpdk_state state;
};

struct dpdk_runtime;
struct dpdk_worker {
    struct dpdk_runtime *owner;
    struct rte_ring *jobs, *completions;
    unsigned index, lcore, launched;
    uint64_t calls, successful_calls; /* worker writes, controller reads after join */
    unsigned observed_lcore;
    int observed_cpu; /* first actual invocation, -1 until observed or unavailable */
};

/* one controller owns admission/poll/stop and RX/TX. A worker exclusively owns
 * its current packet context until its completion is acquired. Public fields
 * support evidence collection, callers do not mutate scheduler state */
struct dpdk_runtime {
    struct dpdk_slot slots[DPDK_WINDOW];
    struct dpdk_worker workers[DPDK_MAX_WORKERS];
    struct dpdk_program program;
    void *program_owner, *packets[DPDK_WINDOW];
    unsigned worker_count;
    struct rte_mempool *output_pool;
    uint64_t epoch, next_admit, next_stage[DPDK_MAX_STAGES], next_tx;
    uint64_t inplace_admitted; /* cumulative for this epoch, including cancelled admissions */
    uint16_t port;
    unsigned initialized;
    int error;
    const char *error_message;
    atomic_bool stop_requested;
};

/* EAL/queue zero are already started. Pass a fresh or stopped runtime, one
 * distinct enabled non-controller lcore per worker, and four distinct context
 * pointers valid until stop returns. Their array and program are copied
 * port is the TX endpoint, the application owns RX on its selected ingress
 * without a classifier, routing uses the mixed-radix admitted-sequence policy
 * each route is frozen before that stage becomes ready and remains immutable
 * through TX transfer or stop/join */
int dpdk_runtime_init(struct dpdk_runtime *, const struct dpdk_program *, void *owner,
                      void *const packets[DPDK_WINDOW], uint16_t port,
                      struct rte_mempool *output_pool, const unsigned *lcores,
                      uint64_t epoch);

/* 1 transfers input ownership, 0 means pressure, -1 rejects. Neither 0 nor -1
 * transfers ownership or invokes generated code. Reserve output before commit
 * or transfer the exclusive input directly into the output slot */
int dpdk_runtime_admit(struct dpdk_runtime *, struct rte_mbuf *);
int dpdk_runtime_poll(struct dpdk_runtime *);
int dpdk_runtime_idle(const struct dpdk_runtime *);

/* joins before freeing owned mbufs/rings. Accepted TX belongs to its endpoint
 * does not clear packet contexts or reset/roll back application state. The
 * adapter may clear contexts and explicitly reset its owner after this returns */
void dpdk_runtime_stop(struct dpdk_runtime *);
/* optional application evidence on stderr, valid only after stop/join */
void dpdk_runtime_report_workers(const struct dpdk_runtime *);

#endif
