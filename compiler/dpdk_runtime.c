/* bounded, strictly ordered execution through application-owned packet adapters */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "dpdk_runtime.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include <rte_errno.h>
#include <rte_ethdev.h>
#include <rte_launch.h>
#include <rte_lcore.h>
#include <rte_mbuf.h>
#include <rte_mempool.h>
#include <rte_pause.h>
#include <rte_ring.h>
#include <rte_ring_elem.h>

_Static_assert(sizeof(struct dpdk_event) == 32,
               "DPDK element rings carry the complete invocation identity");

static atomic_uint_fast64_t ring_identity;

int dpdk_control_open(struct dpdk_control *control) {
    int flags = fcntl(STDIN_FILENO, F_GETFL);
    struct sigaction ignored = {.sa_handler = SIG_IGN};
    sigemptyset(&ignored.sa_mask);
    if (flags < 0 || fcntl(STDIN_FILENO, F_SETFL, flags | O_NONBLOCK) < 0)
        return -1;
    control->input_flags = flags;
    control->channel_open = true;
    return sigaction(SIGPIPE, &ignored, NULL);
}

int dpdk_control_close(struct dpdk_control *control) {
    if (!control->channel_open)
        return 0;
    if (fcntl(STDIN_FILENO, F_SETFL, control->input_flags) < 0)
        return -1;
    control->channel_open = false;
    return 0;
}

/* read at most one complete command per controller iteration. Partial lines
 * never block packet progress. EOF is not a planned stop or packet EOF */
int dpdk_control_command(struct dpdk_control *control) {
    for (;;) {
        char byte;
        ssize_t count = read(STDIN_FILENO, &byte, 1);
        if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
            return 0;
        if (count <= 0) {
            fprintf(stderr, "Control input %s before planned STOP%s%s\n",
                    count == 0 ? "closed" : "read failed", count < 0 ? " due to " : "",
                    count < 0 ? strerror(errno) : "");
            return -1;
        }
        if (byte == '\n') {
            control->line[control->length] = '\0';
            control->length = 0;
            if (!strcmp(control->line, "START") && control->phase == DPDK_CONTROL_READY) {
                control->phase = DPDK_CONTROL_RUNNING;
                control->started = true;
                return 1;
            }
            if (!strcmp(control->line, "STOP") && control->phase == DPDK_CONTROL_RUNNING) {
                control->phase = DPDK_CONTROL_DRAINING;
                control->stop_requested = true;
                return 2;
            }
            fprintf(stderr, "Invalid control command '%s' in phase %u\n", control->line,
                    (unsigned)control->phase);
            return -1;
        }
        if (byte < 'A' || byte > 'Z' || control->length + 1 >= sizeof(control->line)) {
            fprintf(stderr, "Control commands must be exact START or STOP lines\n");
            return -1;
        }
        control->line[control->length++] = byte;
    }
}

static int port_call(int status, uint16_t port, const char *operation) {
    if (status)
        fprintf(stderr, "%s port %u returned %d (%s)\n", operation, port, status,
                strerror(status < 0 ? -status : status));
    return status != 0;
}

static void json_string(FILE *stream, const char *text) {
    if (!text) {
        fputs("null", stream);
        return;
    }
    fputc('"', stream);
    for (const unsigned char *p = (const unsigned char *)text; *p; ++p) {
        if (*p == '"' || *p == '\\')
            fprintf(stream, "\\%c", *p);
        else if (*p < 32)
            fprintf(stream, "\\u%04x", *p);
        else
            fputc(*p, stream);
    }
    fputc('"', stream);
}

static void describe_port(uint16_t port, const struct rte_eth_dev_info *device,
                          const struct rte_eth_conf *configuration) {
    char name[RTE_ETH_NAME_MAX_LEN];
    int named = rte_eth_dev_get_name_by_port(port, name);
    fprintf(stderr, "{\"schema_version\":1,\"kind\":\"alkali-dpdk-port\",\"port\":%u,"
                    "\"rx_queues\":1,\"tx_queues\":1,\"name\":", port);
    json_string(stderr, named ? NULL : name);
    fputs(",\"driver\":", stderr);
    json_string(stderr, device->driver_name);
    fprintf(stderr, ",\"configured_rx_offloads\":%" PRIu64 ",\"configured_tx_offloads\":%" PRIu64 "}\n",
            configuration->rxmode.offloads, configuration->txmode.offloads);
}

int dpdk_port_path_open(struct dpdk_port_path *path, uint16_t port,
                        unsigned pcap_preload, const char **reason) {
    memset(path, 0, sizeof(*path));
    path->port = port;
    *reason = "invalid-port";
    if (!rte_eth_dev_is_valid_port(port))
        return -1;

    uint16_t rx_descriptors = 128, tx_descriptors = 128;
    struct rte_eth_dev_info device;
    struct rte_eth_conf configuration = {0};
    *reason = "port-configuration";
    if (port_call(rte_eth_dev_info_get(port, &device), port, "rte_eth_dev_info_get"))
        return -1;
    if (!device.driver_name || strcmp(device.driver_name, "net_pcap") ||
            pcap_preload > DPDK_MAX_PCAP_PRELOAD) {
        *reason = "invalid-pcap-port";
        return -1;
    }
    path->selected = true;
    if (port_call(rte_eth_dev_configure(port, 1, 1, &configuration), port, "rte_eth_dev_configure") ||
        port_call(rte_eth_dev_adjust_nb_rx_tx_desc(port, &rx_descriptors, &tx_descriptors),
                  port, "rte_eth_dev_adjust_nb_rx_tx_desc"))
        return -1;

    *reason = "packet-pools";
    /* infinite replay retains one mbuf per input frame until the device closes */
    path->input_pool = rte_pktmbuf_pool_create("app_path_input", rx_descriptors + DPDK_WINDOW + 2 + pcap_preload,
        0, 0, RTE_MBUF_DEFAULT_BUF_SIZE, rte_socket_id());
    path->output_pool = rte_pktmbuf_pool_create("app_path_output", tx_descriptors + DPDK_WINDOW + 2,
        0, 0, RTE_MBUF_DEFAULT_BUF_SIZE, rte_socket_id());
    if (!path->input_pool || !path->output_pool) {
        fprintf(stderr, "Path rte_pktmbuf_pool_create failed with %s\n", rte_strerror(rte_errno));
        return -1;
    }
    *reason = "port-queues";
    struct rte_eth_txconf tx_configuration = device.default_txconf;
    tx_configuration.offloads = configuration.txmode.offloads;
    if (port_call(rte_eth_rx_queue_setup(port, 0, rx_descriptors, rte_socket_id(),
                 NULL, path->input_pool), port, "rte_eth_rx_queue_setup") ||
        port_call(rte_eth_tx_queue_setup(port, 0, tx_descriptors, rte_socket_id(),
                 &tx_configuration), port, "rte_eth_tx_queue_setup") ||
        port_call(rte_eth_dev_start(port), port, "rte_eth_dev_start"))
        return -1;
    path->started = true;
    describe_port(port, &device, &configuration);
    return 0;
}

int dpdk_port_path_close(struct dpdk_port_path *path, struct rte_eth_stats *stats,
                         bool *stats_available, const char **reason) {
    uint16_t port = path->port;
    int result = 0;
    *stats_available = false;
    if (path->started) {
        *stats_available = !port_call(rte_eth_stats_get(port, stats), port, "rte_eth_stats_get");
        if (port_call(rte_eth_dev_stop(port), port, "rte_eth_dev_stop")) {
            *reason = "port-stop";
            result = -1;
        }
    }
    if (path->selected) {
        if (port_call(rte_eth_dev_close(port), port, "rte_eth_dev_close")) {
            *reason = "port-close";
            result = -1;
        } else {
            path->selected = path->started = false;
        }
    }
    if (!path->selected) {
        rte_mempool_free(path->input_pool);
        rte_mempool_free(path->output_pool);
        path->input_pool = path->output_pool = NULL;
    }
    return result;
}

static unsigned worker_stage(const struct dpdk_runtime *runtime, unsigned worker) {
    unsigned base = 0;
    for (unsigned stage = 0; stage < runtime->program.stage_count; ++stage) {
        base += runtime->program.replicas[stage];
        if (worker < base) return stage;
    }
    return runtime->program.stage_count;
}

static unsigned worker_for_sequence(const struct dpdk_runtime *runtime,
                                    unsigned stage, uint64_t sequence) {
    if (stage >= runtime->program.stage_count) return runtime->worker_count;
    unsigned base = 0, stride = 1;
    for (unsigned previous = 0; previous < stage; ++previous) {
        base += runtime->program.replicas[previous];
        stride *= runtime->program.replicas[previous];
    }
    return base + (unsigned)((sequence / stride) % runtime->program.replicas[stage]);
}

static int fail(struct dpdk_runtime *runtime, int error, const char *message) {
    if (!runtime->error) {
        runtime->error = error;
        runtime->error_message = message;
    }
    atomic_store_explicit(&runtime->stop_requested, true, memory_order_release);
    return -1;
}

static int run_stage(struct dpdk_worker *worker, uint64_t sequence) {
    struct dpdk_runtime *runtime = worker->owner;
    if (!worker->calls) {
        worker->observed_lcore = rte_lcore_id();
        worker->observed_cpu = sched_getcpu();
    }
    ++worker->calls;
    int status = runtime->program.run(runtime->program_owner,
                                      runtime->packets[sequence % DPDK_WINDOW], worker->index);
    worker->successful_calls += status == 0;
    return status;
}

static int worker_main(void *argument) {
    struct dpdk_worker *worker = argument;
    struct dpdk_runtime *runtime = worker->owner;
    while (!atomic_load_explicit(&runtime->stop_requested, memory_order_acquire)) {
        struct dpdk_event event;
        if (rte_ring_dequeue_elem(worker->jobs, &event, sizeof(event))) {
            rte_pause();
            continue;
        }
        if (atomic_load_explicit(&runtime->stop_requested, memory_order_acquire))
            break;
        struct dpdk_slot *slot = &runtime->slots[event.sequence % DPDK_WINDOW];
        int valid = event.epoch == runtime->epoch &&
                    event.sequence == slot->sequence && event.worker == worker->index &&
                    event.status == 0 && event.reserved == 0 &&
                    event.stage == worker_stage(runtime, worker->index) &&
                    event.worker == slot->workers[event.stage] &&
                    slot->stage == event.stage && slot->state == DPDK_RUNNING;
        event.status = valid ? run_stage(worker, event.sequence) : -1;
        /* stop may leave a queued job or unpublished completion, the controller
         * retains every occupied slot until after all workers have joined */
        while (rte_ring_enqueue_elem(worker->completions, &event, sizeof(event))) {
            if (atomic_load_explicit(&runtime->stop_requested, memory_order_acquire))
                return 0;
            rte_pause();
        }
    }
    return 0;
}

void dpdk_runtime_stop(struct dpdk_runtime *runtime) {
    if (!runtime)
        return;
    atomic_store_explicit(&runtime->stop_requested, true, memory_order_release);
    for (unsigned i = 0; i < runtime->worker_count; ++i) {
        if (runtime->workers[i].launched) {
            rte_eal_wait_lcore(runtime->workers[i].lcore);
            runtime->workers[i].launched = 0;
        }
    }
    for (unsigned i = 0; i < DPDK_WINDOW; ++i) {
        struct dpdk_slot *slot = &runtime->slots[i];
        rte_pktmbuf_free(slot->input);
        rte_pktmbuf_free(slot->output);
        memset(slot, 0, sizeof(*slot));
    }
    for (unsigned i = 0; i < runtime->worker_count; ++i) {
        rte_ring_free(runtime->workers[i].jobs);
        rte_ring_free(runtime->workers[i].completions);
        runtime->workers[i].jobs = runtime->workers[i].completions = NULL;
    }
    runtime->initialized = 0;
}

void dpdk_runtime_report_workers(const struct dpdk_runtime *runtime) {
    /* the caller must join first, these counters need no synchronization in
     * the packet path and never substitute configuration for observed calls */
    for (unsigned i = 0; i < runtime->worker_count; ++i) {
        const struct dpdk_worker *worker = &runtime->workers[i];
        fprintf(stderr, "{\"schema_version\":1,\"kind\":\"alkali-dpdk-worker-calls\","
                        "\"worker\":%u,\"lcore\":%u,\"calls\":%" PRIu64 ","
                        "\"successful_calls\":%" PRIu64 ",\"observed_lcore\":%u,"
                        "\"observed_cpu\":%d}\n", i, worker->lcore,
                        worker->calls, worker->successful_calls,
                        worker->calls ? worker->observed_lcore : RTE_MAX_LCORE,
                        worker->calls ? worker->observed_cpu : -1);
    }
}

int dpdk_runtime_init(struct dpdk_runtime *runtime, const struct dpdk_program *program,
                      void *owner, void *const packets[DPDK_WINDOW], uint16_t port,
                      struct rte_mempool *output_pool, const unsigned *lcores,
                      uint64_t epoch) {
    if (!runtime)
        return -1;
    memset(runtime, 0, sizeof(*runtime));
    atomic_init(&runtime->stop_requested, false);
    runtime->epoch = epoch;
    runtime->port = port;
    runtime->output_pool = output_pool;
    if (!program || !packets || !program->stage_count || program->stage_count > DPDK_MAX_STAGES ||
        !program->minimum_input || program->minimum_input > program->maximum_input ||
        program->maximum_input > INT32_MAX || !program->output_size || !program->init ||
        !program->run || !program->completed)
        return fail(runtime, EINVAL, "invalid application packet contract");
    unsigned worker_count = 0;
    for (unsigned stage = 0; stage < DPDK_MAX_STAGES; ++stage) {
        unsigned count = program->replicas[stage];
        if ((stage < program->stage_count) != (count > 0) || count > DPDK_MAX_WORKERS - worker_count)
            return fail(runtime, EINVAL, "invalid consecutive stage counts");
        worker_count += count;
    }
    for (unsigned i = 0; i < DPDK_WINDOW; ++i) {
        if (!packets[i]) return fail(runtime, EINVAL, "missing packet context");
        for (unsigned j = 0; j < i; ++j)
            if (packets[i] == packets[j]) return fail(runtime, EINVAL, "packet contexts must be distinct");
    }
    runtime->program = *program;
    runtime->program_owner = owner;
    memcpy(runtime->packets, packets, sizeof(runtime->packets));
    runtime->worker_count = worker_count;
    if (!output_pool || !rte_eth_dev_is_valid_port(port))
        return fail(runtime, EINVAL, "invalid port or output pool");
    if (!lcores)
        return fail(runtime, EINVAL, "missing worker lcores");
    for (unsigned i = 0; i < runtime->worker_count; ++i) {
        if (lcores[i] >= RTE_MAX_LCORE || lcores[i] == rte_get_main_lcore() ||
            !rte_lcore_is_enabled(lcores[i]))
            return fail(runtime, EINVAL, "workers require distinct enabled non-main lcores");
        for (unsigned previous = 0; previous < i; ++previous)
            if (lcores[previous] == lcores[i])
                return fail(runtime, EINVAL, "workers require distinct enabled non-main lcores");
    }
    uint64_t identity = atomic_fetch_add_explicit(&ring_identity, 1, memory_order_relaxed);
    for (unsigned i = 0; i < runtime->worker_count; ++i) {
        struct dpdk_worker *worker = &runtime->workers[i];
        worker->owner = runtime;
        worker->index = i;
        worker->lcore = lcores[i];
        worker->observed_lcore = RTE_MAX_LCORE;
        worker->observed_cpu = -1;
        char name[RTE_RING_NAMESIZE];
        snprintf(name, sizeof(name), "pkt-%016" PRIx64 "-%u-j", identity, i);
        worker->jobs = rte_ring_create_elem(name, sizeof(struct dpdk_event),
            DPDK_RING_CAPACITY, (int)rte_socket_id(),
            RING_F_SP_ENQ | RING_F_SC_DEQ | RING_F_EXACT_SZ);
        snprintf(name, sizeof(name), "pkt-%016" PRIx64 "-%u-c", identity, i);
        worker->completions = rte_ring_create_elem(name, sizeof(struct dpdk_event),
            DPDK_RING_CAPACITY, (int)rte_socket_id(),
            RING_F_SP_ENQ | RING_F_SC_DEQ | RING_F_EXACT_SZ);
        if (!worker->jobs || !worker->completions) {
            fail(runtime, rte_errno ? rte_errno : ENOMEM, "allocate bounded worker rings");
            dpdk_runtime_stop(runtime);
            return -1;
        }
    }
    for (unsigned i = 0; i < runtime->worker_count; ++i) {
        struct dpdk_worker *worker = &runtime->workers[i];
        int status = rte_eal_remote_launch(worker_main, worker, worker->lcore);
        if (status) {
            fail(runtime, status < 0 ? -status : status, "launch generated worker lcore");
            dpdk_runtime_stop(runtime);
            return -1;
        }
        worker->launched = 1;
    }
    runtime->initialized = 1;
    return 0;
}

int dpdk_runtime_admit(struct dpdk_runtime *runtime, struct rte_mbuf *input) {
    if (!runtime || !runtime->initialized || runtime->error || !input)
        return -1;
    uint32_t length = rte_pktmbuf_pkt_len(input);
    if (!input->buf_addr || input->nb_segs != 1 || input->next ||
        input->data_off > input->buf_len || input->data_len > input->buf_len - input->data_off ||
        input->data_len != length ||
        length < runtime->program.minimum_input || length > runtime->program.maximum_input ||
        runtime->next_admit == UINT64_MAX)
        return -1;
    /* ordered TX acceptance returns a sequence-window credit, independently of
     * the output mbuf's later release by the device/endpoint */
    if (runtime->next_admit - runtime->next_tx >= DPDK_WINDOW)
        return 0;
    struct dpdk_slot *slot = &runtime->slots[runtime->next_admit % DPDK_WINDOW];
    if (slot->state != DPDK_FREE)
        return fail(runtime, EPROTO, "admission would reuse an occupied context");
    unsigned route[DPDK_MAX_STAGES];
    for (unsigned stage = 0; stage < DPDK_MAX_STAGES; ++stage)
        route[stage] = runtime->worker_count; /* an omitted classifier result must reject */
    if (runtime->program.classify) {
        if (runtime->program.classify(runtime->program_owner,
                rte_pktmbuf_mtod(input, const uint8_t *), length, runtime->next_admit, route))
            return -1;
    } else {
        for (unsigned stage = 0; stage < runtime->program.stage_count; ++stage)
            route[stage] = worker_for_sequence(runtime, stage, runtime->next_admit);
    }
    unsigned base = 0;
    for (unsigned stage = 0; stage < runtime->program.stage_count; ++stage) {
        unsigned count = runtime->program.replicas[stage];
        if (route[stage] < base || route[stage] >= base + count)
            return -1;
        base += count;
    }
    bool allow_in_place = runtime->program.allow_in_place;
    int32_t capacity = allow_in_place ? runtime->program.output_size(length) : 0;
    /* DPDK's direct test excludes both indirect and external buffers */
    bool in_place = allow_in_place && (uint32_t)capacity == length &&
                    RTE_MBUF_DIRECT(input) && rte_mbuf_refcnt_read(input) == 1;
    struct rte_mbuf *output = in_place ? input : rte_pktmbuf_alloc(runtime->output_pool);
    if (!output)
        return 0;
    uint8_t *input_bytes = rte_pktmbuf_mtod(input, uint8_t *);
    uint8_t *output_bytes = input_bytes;
    if (!in_place) {
        if (!allow_in_place)
            capacity = runtime->program.output_size(length);
        output_bytes = capacity > 0 && capacity <= UINT16_MAX
                           ? (uint8_t *)rte_pktmbuf_append(output, (uint16_t)capacity) : NULL;
    }
    if (!output_bytes || runtime->program.init(runtime->program_owner,
            runtime->packets[runtime->next_admit % DPDK_WINDOW],
            input_bytes, (int32_t)length, output_bytes, capacity)) {
        if (!in_place)
            rte_pktmbuf_free(output);
        return -1;
    }
    if (in_place) {
        /* apply the fresh-output metadata defaults without moving the bytes */
        uint16_t offset = input->data_off;
        rte_pktmbuf_reset(input);
        input->data_off = offset;
        input->data_len = (uint16_t)length;
        input->pkt_len = length;
        ++runtime->inplace_admitted;
    }
    slot->input = in_place ? NULL : input;
    slot->output = output;
    slot->sequence = runtime->next_admit;
    memcpy(slot->workers, route, sizeof route);
    slot->stage = 0;
    slot->state = DPDK_READY;
    ++runtime->next_admit;
    return 1;
}

static int consume(struct dpdk_runtime *runtime, unsigned worker,
                   const struct dpdk_event *event) {
    if (event->epoch != runtime->epoch || event->worker != worker || event->reserved ||
        event->status || event->sequence < runtime->next_tx ||
        event->sequence >= runtime->next_admit)
        return fail(runtime, EPROTO, "invalid completion identity or worker result");
    struct dpdk_slot *slot = &runtime->slots[event->sequence % DPDK_WINDOW];
    if (slot->sequence != event->sequence)
        return fail(runtime, EPROTO, "completion refers to another slot generation");
    if (event->stage >= runtime->program.stage_count || event->stage != worker_stage(runtime, worker) ||
        worker != slot->workers[event->stage] ||
        slot->stage != event->stage || slot->state != DPDK_RUNNING)
        return fail(runtime, EPROTO, "duplicate, wrong-route or wrong-stage completion");
    const void *packet = runtime->packets[event->sequence % DPDK_WINDOW];
    if (runtime->program.completed(packet, event->stage))
        return fail(runtime, EPROTO, "completion precedes its generated call result");
    unsigned next = event->stage + 1;
    if (next == runtime->program.stage_count) {
        slot->state = DPDK_DONE;
    } else {
        slot->stage = next;
        slot->state = DPDK_READY;
    }
    return 0;
}

int dpdk_runtime_poll(struct dpdk_runtime *runtime) {
    if (!runtime || !runtime->initialized || runtime->error)
        return -1;
    int progress = 0;
    /* always service all completion queues, even if dispatch or TX is full */
    for (unsigned worker = 0; worker < runtime->worker_count; ++worker) {
        struct dpdk_event event;
        while (!rte_ring_dequeue_elem(runtime->workers[worker].completions,
                                     &event, sizeof(event))) {
            if (consume(runtime, worker, &event))
                return -1;
            ++progress;
        }
    }
    for (unsigned stage = 0; stage < runtime->program.stage_count; ++stage) {
        uint64_t limit = stage == 0 ? runtime->next_admit : runtime->next_stage[stage - 1];
        while (runtime->next_stage[stage] < limit) {
            uint64_t sequence = runtime->next_stage[stage];
            struct dpdk_slot *slot = &runtime->slots[sequence % DPDK_WINDOW];
            if (slot->sequence != sequence)
                return fail(runtime, EPROTO, "stage dispatch cursor lost its admitted context");
            if (slot->stage < stage)
                break; /* an earlier stage still owns this sequence */
            if (slot->stage != stage || slot->state != DPDK_READY)
                return fail(runtime, EPROTO, "stage dispatch cursor lost its ready context");
            unsigned worker = slot->workers[stage];
            struct dpdk_event event = {
                .epoch = runtime->epoch, .sequence = sequence,
                .stage = stage, .worker = worker,
            };
            slot->state = DPDK_RUNNING;
            if (rte_ring_enqueue_elem(runtime->workers[worker].jobs, &event, sizeof(event))) {
                slot->state = DPDK_READY;
                break;
            }
            ++runtime->next_stage[stage];
            ++progress;
        }
    }
    struct rte_mbuf *outputs[DPDK_WINDOW];
    uint16_t count = 0;
    while (count < DPDK_WINDOW && runtime->next_tx + count < runtime->next_admit) {
        struct dpdk_slot *slot = &runtime->slots[(runtime->next_tx + count) % DPDK_WINDOW];
        if (slot->sequence != runtime->next_tx + count)
            return fail(runtime, EPROTO, "TX cursor lost its admitted context");
        if (slot->state != DPDK_DONE)
            break;
        outputs[count++] = slot->output;
    }
    if (count) {
        uint16_t accepted = rte_eth_tx_burst(runtime->port, 0, outputs, count);
        for (uint16_t i = 0; i < accepted; ++i) {
            struct dpdk_slot *slot = &runtime->slots[runtime->next_tx % DPDK_WINDOW];
            /* TX may already have freed the output (pcap), or may retain it
             * indefinitely (ring/NIC). Neither case permits touching it here */
            rte_pktmbuf_free(slot->input);
            memset(slot, 0, sizeof(*slot));
            ++runtime->next_tx;
        }
        progress += accepted;
    }
    return progress;
}

int dpdk_runtime_idle(const struct dpdk_runtime *runtime) {
    return runtime && runtime->initialized && !runtime->error &&
           runtime->next_admit == runtime->next_tx;
}
