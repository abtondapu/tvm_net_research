/* run one bounded NFChain packet cohort */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dpdk.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_ethdev.h>
#include <rte_lcore.h>
#include <rte_mbuf.h>
#include <rte_mempool.h>
#include <rte_pause.h>

struct options {
    uint16_t port;
    uint64_t rx_count, timeout_ms;
    unsigned pcap_preload;
    const char *tables, *state_output;
    unsigned replicas[DPDK_MAX_STAGES];
    bool in_place;
};

struct outcome {
    const char *status, *reason;
    uint64_t received, admitted, rejected, tx_accepted;
    uint64_t pending_cancelled, admitted_cancelled, max_outstanding;
    unsigned controller_lcore, worker_lcores[DPDK_MAX_WORKERS];
    int controller_cpu, worker_cpus[DPDK_MAX_WORKERS];
    unsigned mapping_count;
    bool has_controller, cohort_ready;
    bool stats_available;
    struct rte_eth_stats stats;
};

static volatile sig_atomic_t interrupted;

static int failed_call(int status, const char *operation) {
    if (status)
        fprintf(stderr, "%s returned %d (%s)\n", operation, status,
                strerror(status < 0 ? -status : status));
    return status != 0;
}

static void interrupt_run(int signal_number) { interrupted = signal_number; }

static int unsigned_value(const char *text, uint64_t maximum, uint64_t *value) {
    if (!text || !*text)
        return -1;
    for (const char *position = text; *position; ++position)
        if (*position < '0' || *position > '9')
            return -1;
    errno = 0;
    char *end;
    unsigned long long parsed = strtoull(text, &end, 10);
    if (errno || *end || parsed > maximum)
        return -1;
    *value = (uint64_t)parsed;
    return 0;
}

static int replica_vector(const char *text, unsigned replicas[DPDK_MAX_STAGES]) {
    const unsigned compiled[DPDK_MAX_STAGES] = NFCHAIN_PIPELINE_REPLICAS;
    if (!text)
        return -1;
    for (unsigned stage = 0; stage < NFCHAIN_STAGE_COUNT; ++stage) {
        if (*text < '1' || *text > '9')
            return -1;
        unsigned value = 0;
        do {
            unsigned digit = (unsigned)(*text++ - '0');
            if (value > DPDK_MAX_WORKERS / 10 ||
                (value == DPDK_MAX_WORKERS / 10 && digit > DPDK_MAX_WORKERS % 10))
                return -1;
            value = value * 10 + digit;
        } while (*text >= '0' && *text <= '9');
        if (value != compiled[stage] || (stage + 1 == NFCHAIN_STAGE_COUNT ? *text != '\0' : *text++ != ','))
            return -1;
    }
    memcpy(replicas, compiled, sizeof compiled);
    return 0;
}

static unsigned first_stage_replicas(const struct options *options) {
    return options->replicas[0];
}

static unsigned worker_count(const struct options *options) {
    return options->replicas[0] + options->replicas[1] + options->replicas[2];
}

static int parse_options(int argc, char **argv, struct options *options) {
    unsigned seen = 0;
    for (int index = 1; index < argc;) {
        if (!strcmp(argv[index], "--in-place")) {
            if (options->in_place)
                return -1;
            options->in_place = true;
            ++index;
            continue;
        }
        if (!strcmp(argv[index], "--control-stdin")) {
            if (seen & 128)
                return -1;
            seen |= 128;
            ++index;
            continue;
        }
        if (index + 1 >= argc)
            return -1;
        if (!strcmp(argv[index], "--tables") || !strcmp(argv[index], "--state-output")) {
            unsigned flag = !strcmp(argv[index], "--tables") ? 8 : 32;
            if ((seen & flag) || !*argv[index + 1])
                return -1;
            if (flag == 8)
                options->tables = argv[index + 1];
            else
                options->state_output = argv[index + 1];
            seen |= flag;
            index += 2;
            continue;
        }
        uint64_t value;
        unsigned flag;
        if (!strcmp(argv[index],
                    "--replicas")) {
            flag = 16;
            if (replica_vector(argv[index + 1], options->replicas))
                return -1;
        } else if (!strcmp(argv[index], "--port")) {
            flag = 1;
            if (unsigned_value(argv[index + 1], UINT16_MAX, &value))
                return -1;
            options->port = (uint16_t)value;
        } else if (!strcmp(argv[index], "--rx-count")) {
            flag = 2;
            if (unsigned_value(argv[index + 1], UINT64_MAX, &value) || !value)
                return -1;
            options->rx_count = value;
        } else if (!strcmp(argv[index], "--timeout-ms")) {
            flag = 4;
            if (unsigned_value(argv[index + 1], UINT64_MAX / UINT64_C(1000000), &value) || !value)
                return -1;
            options->timeout_ms = value;
        } else if (!strcmp(argv[index], "--pcap-preload")) {
            flag = 512;
            if (unsigned_value(argv[index + 1], DPDK_MAX_PCAP_PRELOAD, &value) || !value)
                return -1;
            options->pcap_preload = (unsigned)value;
        } else {
            return -1;
        }
        if (seen & flag)
            return -1;
        seen |= flag;
        index += 2;
    }
    if (options->in_place && !options->pcap_preload)
        return -1;
    return (seen & ~512u) == (63u | 128u) ? 0 : -1;
}

static int control_event(const char *event, const struct dpdk_control *control,
                         const struct options *options, const struct outcome *outcome,
                         const struct nfchain_dpdk *runtime, bool pending) {
    const char *phases[] = {"ready", "running", "draining"};
    if (printf("{\"schema_version\":1,\"kind\":\"alkali-nfchain-control\",\"event\":\"%s\",",
               event) < 0 ||
        printf("\"phase\":\"%s\",\"requested_rx\":%" PRIu64 ",\"received\":%" PRIu64 ","
               "\"admitted\":%" PRIu64 ",\"tx_accepted\":%" PRIu64 ","
               "\"cohort_ready\":%s,\"pending_input\":%s,\"outstanding\":%" PRIu64 "}\n",
               phases[control->phase], options->rx_count, outcome->received,
               outcome->admitted, runtime->core.next_tx, outcome->cohort_ready ? "true" : "false",
               pending ? "true" : "false", runtime->core.next_admit - runtime->core.next_tx) < 0)
        return -1;
    return fflush(stdout);
}

static int monotonic_ns(uint64_t *value) {
    struct timespec current;
    if (clock_gettime(CLOCK_MONOTONIC, &current))
        return -1;
    *value = (uint64_t)current.tv_sec * UINT64_C(1000000000) + (uint64_t)current.tv_nsec;
    return 0;
}

static int mapping(struct outcome *outcome, unsigned workers) {
    if (rte_lcore_count() != workers + 1)
        return -1;
    outcome->controller_lcore = rte_get_main_lcore();
    outcome->controller_cpu = sched_getcpu();
    outcome->has_controller = true;
    if (rte_lcore_id() != outcome->controller_lcore)
        return -1;
    unsigned lcores[DPDK_MAX_WORKERS + 1];
    int cpus[DPDK_MAX_WORKERS + 1];
    lcores[0] = outcome->controller_lcore;
    unsigned lcore, count = 1;
    RTE_LCORE_FOREACH_WORKER(lcore) {
        if (count >= workers + 1)
            return -1;
        lcores[count++] = lcore;
    }
    if (count != workers + 1)
        return -1;
    for (unsigned index = 0; index < count; ++index) {
        rte_cpuset_t affinity = rte_lcore_cpuset(lcores[index]);
        if (CPU_COUNT(&affinity) != 1)
            return -1;
        /* --lcores can map logical IDs independently of their detected core
         * IDs. The affinity mask is the assigned Linux CPU set */
        cpus[index] = 0;
        while (cpus[index] < CPU_SETSIZE && !CPU_ISSET(cpus[index], &affinity))
            ++cpus[index];
        if (cpus[index] == CPU_SETSIZE)
            return -1;
        for (unsigned previous = 0; previous < index; ++previous)
            if (cpus[previous] == cpus[index])
                return -1;
        if (index) {
            outcome->worker_lcores[index - 1] = lcores[index];
            outcome->worker_cpus[index - 1] = cpus[index];
            outcome->mapping_count = index;
        }
    }
    return outcome->controller_cpu == cpus[0] ? 0 : -1;
}

static void report_stats(const struct rte_eth_stats *stats, unsigned available) {
    if (!available) {
        fputs("null", stdout);
        return;
    }
    printf("{\"ipackets\":%" PRIu64 ",\"opackets\":%" PRIu64 ","
           "\"imissed\":%" PRIu64 ",\"ierrors\":%" PRIu64 ","
           "\"oerrors\":%" PRIu64 ",\"rx_nombuf\":%" PRIu64 "}",
           stats->ipackets, stats->opackets, stats->imissed, stats->ierrors, stats->oerrors,
           stats->rx_nombuf);
}

static void report(const struct options *options, const struct outcome *outcome,
                   const struct dpdk_control *control) {
    printf("{\"schema_version\":1,\"kind\":\"alkali-nfchain-controlled-forwarder\","
           "\"status\":\"%s\",\"reason\":\"%s\",",
           outcome->status, outcome->reason);
    if (options->pcap_preload)
        printf("\"pcap_preload\":%u,", options->pcap_preload);
    printf("\"control\":\"stdin-lines-v1\",\"started\":%s,\"stop_requested\":%s,",
           control->started ? "true" : "false", control->stop_requested ? "true" : "false");
    printf("\"cohort_ready\":%s,\"port\":%u,",
           outcome->cohort_ready ? "true" : "false", options->port);
    printf("\"requested_rx\":%" PRIu64 ",", options->rx_count);
    printf("\"timeout_ms\":%" PRIu64 ","
           "\"received\":%" PRIu64 ",\"admitted\":%" PRIu64 ","
           "\"rejected\":%" PRIu64 ",\"tx_accepted\":%" PRIu64 ","
           "\"pending_cancelled\":%" PRIu64 ",\"admitted_cancelled\":%" PRIu64 ","
           "\"max_outstanding\":%" PRIu64 ",\"mode\":\"%s\",\"stage_counts\":[%u",
           options->timeout_ms, outcome->received, outcome->admitted, outcome->rejected,
           outcome->tx_accepted, outcome->pending_cancelled, outcome->admitted_cancelled,
           outcome->max_outstanding, "pipeline", first_stage_replicas(options));
    for (unsigned stage = 1; stage < NFCHAIN_STAGE_COUNT; ++stage)
        printf(",%u", options->replicas[stage]);
    fputs("],", stdout);
#if NFCHAIN_TABLE_CAPACITY != 64
    printf("\"table_capacity\":%u,", (unsigned)NFCHAIN_CAPACITY);
#endif
    fputs("\"controller\":", stdout);
    if (outcome->has_controller)
        printf("{\"lcore\":%u,\"cpu\":%d}", outcome->controller_lcore, outcome->controller_cpu);
    else
        fputs("null", stdout);
    fputs(",\"workers\":[", stdout);
    for (unsigned worker = 0; worker < outcome->mapping_count; ++worker)
        printf("%s{\"worker\":%u,\"lcore\":%u,\"cpu\":%d}", worker ? "," : "", worker,
               outcome->worker_lcores[worker], outcome->worker_cpus[worker]);
    fputs("],\"pmd_stats\":", stdout);
    report_stats(&outcome->stats, outcome->stats_available);
    fputs("}\n", stdout);
}

/* NFT1, magic, then nine tables in contract order. Each table has a BE32
 * count, then BE32 keys and field-width big-endian values. No packet oracle or
 * native struct padding is present in this input. Validate before opening ports */
static int read_value(FILE *stream, unsigned width, uint64_t *value) {
    *value = 0;
    for (unsigned i = 0; i < width; ++i) {
        int byte = fgetc(stream);
        if (byte == EOF)
            return -1;
        *value = (*value << 8) | (unsigned)byte;
    }
    return 0;
}
static int read_tables(const char *path, struct nfchain_owner *owner, const struct options *options) {
    FILE *stream = fopen(path, "rb");
    if (!stream) {
        perror("Table configuration");
        return -1;
    }
    uint8_t magic[4];
    struct nfchain_table *tables = calloc(NFCHAIN_TABLES, sizeof(*tables));
    int result = -1;
    if (!tables || fread(magic, 1, 4, stream) != 4 || memcmp(magic, "NFT1", 4))
        goto done;
    for (unsigned t = 0; t < NFCHAIN_TABLES; ++t) {
        uint64_t count, key;
        if (read_value(stream, 4, &count) || !count || count > NFCHAIN_CAPACITY)
            goto done;
        tables[t].count = (unsigned)count;
        for (unsigned i = 0; i < count; ++i) {
            struct nfchain_entry *entry = &tables[t].entries[i];
            if (read_value(stream, 4, &key))
                goto done;
            entry->key = (uint32_t)key;
            for (unsigned f = 0; f < nfchain_fields[t]; ++f)
                if (read_value(stream, nfchain_widths[t][f], &entry->value[f]))
                    goto done;
        }
    }
    if (fgetc(stream) != EOF || ferror(stream))
        goto done;
    result = nfchain_owner_reset(owner, tables, first_stage_replicas(options));
done:
    free(tables);
    if (fclose(stream))
        result = -1;
    if (result)
        fputs("Invalid NFT1 table configuration\n", stderr);
    return result;
}
static int write_states(const char *path, const struct nfchain_owner *owner) {
    FILE *stream = fopen(path, "wx");
    if (!stream) {
        perror("State output");
        return -1;
    }
    fputs("{\"schema_version\":1,\"kind\":\"alkali-nfchain-final-state\",\"tables\":[", stream);
    for (unsigned t = 0; t < NFCHAIN_TABLES; ++t) {
        fputs(t ? ",[" : "[", stream);
        for (unsigned i = 0; i < owner->tables[t].count; ++i) {
            const struct nfchain_entry *entry = &owner->tables[t].entries[i];
            fprintf(stream, "%s[%" PRIu32 ",[", i ? "," : "", entry->key);
            for (unsigned f = 0; f < nfchain_fields[t]; ++f)
                fprintf(stream, "%s%" PRIu64, f ? "," : "", entry->value[f]);
            fputs("]]", stream);
        }
        fputs("]", stream);
    }
    fputs("]}\n", stream);
    int result = ferror(stream) ? -1 : 0;
    if (fclose(stream))
        result = -1;
    return result;
}

int main(int argc, char **argv) {
    struct options options = {.replicas = NFCHAIN_PIPELINE_REPLICAS};
    struct dpdk_control control = {0};
    static struct nfchain_owner owner;
    struct outcome outcome = {.status = "failed", .reason = "eal-initialization"};
    struct nfchain_dpdk runtime = {0};
    struct dpdk_port_path ports = {0};
    struct rte_mbuf *pending = NULL;
    bool eal_ready = false, runtime_attempted = false;
    int result = 1;
    uint64_t start, current;
    if (monotonic_ns(&start)) {
        outcome.reason = "clock";
        goto cleanup;
    }

    int consumed = rte_eal_init(argc, argv);
    if (consumed < 0) {
        fprintf(stderr, "rte_eal_init returned %d (%s)\n", consumed, rte_strerror(rte_errno));
        goto cleanup;
    }
    eal_ready = true;
    if (parse_options(argc - consumed, argv + consumed, &options)) {
        fprintf(stderr,
                "Run %s with "
                "EAL-options -- --port N [--pcap-preload N] "
                "--rx-count N --control-stdin "
                "--timeout-ms N --tables PATH "
                "--replicas N[,N[,N]] --state-output PATH [--in-place with --pcap-preload]\n"
                "rx-count and timeout-ms must be positive. Zero received packets never signals EOF.\n",
                argv[0]);
        outcome.reason = "invalid-arguments";
        goto cleanup;
    }
    outcome.reason = "invalid-lcore-mapping";
    if (mapping(&outcome, worker_count(&options))) {
        fprintf(stderr,
                "Require one controller and %u workers on distinct single-CPU EAL lcores.\n",
                worker_count(&options));
        goto cleanup;
    }
    struct sigaction action = {.sa_handler = interrupt_run};
    sigemptyset(&action.sa_mask);
    outcome.reason = "signal-handler";
    if (sigaction(SIGINT, &action, NULL) || sigaction(SIGTERM, &action, NULL))
        goto cleanup;
    outcome.reason = "control-channel";
    if (dpdk_control_open(&control))
        goto cleanup;
    outcome.reason = "table-configuration";
    if (read_tables(options.tables, &owner, &options))
        goto cleanup;

    if (dpdk_port_path_open(&ports, options.port, options.pcap_preload, &outcome.reason))
        goto cleanup;
    runtime.allow_in_place = options.in_place;
    outcome.reason = "runtime-initialization";
    runtime_attempted = true;
    if (nfchain_dpdk_init(&runtime, &owner, options.port, ports.output_pool,
                          outcome.worker_lcores))
        goto cleanup;
    if (control_event("ready", &control, &options, &outcome, &runtime, false)) {
        outcome.reason = "control-output";
        goto cleanup;
    }
    for (;;) {
        if (interrupted) {
            outcome.reason = "interrupted";
            break;
        }
        if (monotonic_ns(&current)) {
            outcome.reason = "clock";
            break;
        }
        if (current - start >= options.timeout_ms * UINT64_C(1000000)) {
            outcome.reason = "deadline";
            break;
        }
        int command = dpdk_control_command(&control);
        if (command < 0) {
            outcome.reason = "control-command";
            break;
        }
        if (command == 2 && !outcome.cohort_ready) {
            outcome.reason = "incomplete-cohort-stop";
            break;
        }
        if (command && control_event(command == 1 ? "started" : "stopping",
                                     &control, &options, &outcome, &runtime, pending != NULL)) {
            outcome.reason = "control-output";
            break;
        }
        if (command == 2) {
            outcome.status = "completed";
            outcome.reason = "coordinated-cohort-stopped";
            result = 0;
            break;
        }
        if (control.phase == DPDK_CONTROL_READY || outcome.cohort_ready) {
            rte_pause();
            continue;
        }
        if (dpdk_runtime_poll(&runtime.core) < 0) {
            outcome.reason = "runtime-failure";
            break;
        }
        if (pending) {
            int admitted = dpdk_runtime_admit(&runtime.core, pending);
            if (admitted == 1) {
                ++outcome.admitted;
                uint64_t outstanding = runtime.core.next_admit - runtime.core.next_tx;
                if (outstanding > outcome.max_outstanding)
                    outcome.max_outstanding = outstanding;
                pending = NULL;
            } else if (admitted < 0) {
                if (runtime.core.error || !runtime.core.initialized) {
                    outcome.reason = "runtime-failure";
                    break;
                }
                ++outcome.rejected;
                rte_pktmbuf_free(pending);
                pending = NULL;
            }
            /* admission pressure retains pending and still polls completions
             * and ordered TX on every iteration. It is never a drop policy */
        }
        bool intake_complete = outcome.received == options.rx_count;
        bool output_drained = !pending && intake_complete && dpdk_runtime_idle(&runtime.core);
        if (output_drained) {
            if (outcome.rejected) {
                outcome.reason = "invalid-input";
                break;
            }
            outcome.cohort_ready = true;
            if (control_event("cohort-ready", &control, &options, &outcome, &runtime, false)) {
                outcome.reason = "control-output";
                goto cleanup;
            }
            continue;
        }
        if (!pending && !intake_complete) {
            struct rte_mbuf *received;
            if (rte_eth_rx_burst(options.port, 0, &received, 1) == 1) {
                pending = received;
                ++outcome.received;
            }
            /* zero RX is never EOF. The finite count or safety deadline ends intake */
        }
        rte_pause();
    }

cleanup:
    if (runtime_attempted) {
        outcome.tx_accepted = runtime.core.next_tx;
        outcome.admitted_cancelled = runtime.core.next_admit - runtime.core.next_tx;
        if (runtime.core.error_message)
            fprintf(stderr, "NFChain runtime reported %s (error %d)\n", runtime.core.error_message,
                    runtime.core.error);
        /* cooperative quiescence cannot forcibly stop a generated call that
         * never returns. The external command runner supplies a hard timeout */
        nfchain_dpdk_stop(&runtime);
        dpdk_runtime_report_workers(&runtime.core);
        if (options.in_place)
            fprintf(stderr, "{\"schema_version\":1,\"kind\":\"alkali-dpdk-in-place\",\"admitted\":%" PRIu64 "}\n",
                    runtime.core.inplace_admitted);
    }
    if (pending) {
        outcome.pending_cancelled = 1;
        rte_pktmbuf_free(pending);
    }
    if (dpdk_port_path_close(&ports, &outcome.stats, &outcome.stats_available,
                             &outcome.reason)) {
        outcome.status = "failed";
        result = 1;
    }
    bool retained = ports.selected != 0;
    if (eal_ready && retained) {
        /* EAL cleanup detaches memory and destroys heaps, a failed device
         * close has not established that its references can be released */
        fprintf(stderr, "Skipping rte_eal_cleanup after an unresolved port close and "
                        "retaining device storage until exit.\n");
    }
    if (eal_ready && !retained && failed_call(rte_eal_cleanup(), "rte_eal_cleanup")) {
        outcome.status = "failed";
        outcome.reason = "eal-cleanup";
        result = 1;
    }
    if (dpdk_control_close(&control)) {
        outcome.status = "failed";
        outcome.reason = "control-channel";
        result = 1;
    }
    if (!result && write_states(options.state_output, &owner)) {
        outcome.status = "failed";
        outcome.reason = "state-output";
        result = 1;
    }
    if (result == 1)
        fprintf(stderr, "NFChain forwarding failed with %s\n", outcome.reason);
    report(&options, &outcome, &control);
    return result;
}
