/* NFChain application callbacks for the unchanged bounded DPDK scheduler */
#include "dpdk.h"
#include <string.h>

#if defined(NFCHAIN_PIPELINE_KEYS)
static int classify(const void *owner, const uint8_t *input, uint32_t length, uint64_t sequence,
                    unsigned workers[DPDK_MAX_STAGES]) {
    return nfchain_pipeline_classify(owner, input, length, sequence, workers);
}
#endif

static int32_t output_size(uint32_t length) {
    return length >= NFCHAIN_MIN_FRAME && length <= NFCHAIN_MAX_FRAME ? (int32_t)length : -1;
}
static int packet_init(void *owner, void *packet, uint8_t *input, int32_t length, uint8_t *output,
                       int32_t capacity) {
    if (length < 0 || capacity < 0)
        return -1;
    return nfchain_packet_init(owner, packet, input, (size_t)length, output, (size_t)capacity);
}
static int packet_run(void *owner, void *packet, unsigned worker) {
    return nfchain_packet_run(owner, packet, worker);
}
static int packet_completed(const void *packet, unsigned stage) {
    return nfchain_packet_completed(packet, stage);
}
int nfchain_dpdk_init(struct nfchain_dpdk *runtime, struct nfchain_owner *owner, uint16_t port,
                      struct rte_mempool *pool, const unsigned *lcores) {
    if (!runtime || !owner || runtime->core.initialized || nfchain_owner_begin(owner))
        return -1;
    runtime->owner = owner;
    memset(runtime->packets, 0, sizeof runtime->packets);
    const struct dpdk_program program = {
        .stage_count = NFCHAIN_STAGE_COUNT,
        .replicas = NFCHAIN_PIPELINE_REPLICAS,
        .allow_in_place = runtime->allow_in_place,
        .minimum_input = NFCHAIN_MIN_FRAME,
        .maximum_input = NFCHAIN_MAX_FRAME,
        .output_size = output_size,
#if defined(NFCHAIN_PIPELINE_KEYS)
        .classify = classify,
#endif
        .init = packet_init,
        .run = packet_run,
        .completed = packet_completed,
    };
    void *packets[DPDK_WINDOW];
    for (unsigned i = 0; i < DPDK_WINDOW; ++i)
        packets[i] = &runtime->packets[i];
    int result = dpdk_runtime_init(&runtime->core, &program, owner, packets, port, pool, lcores,
                                   owner->epoch);
    if (result)
        nfchain_dpdk_stop(runtime);
    return result;
}
void nfchain_dpdk_stop(struct nfchain_dpdk *runtime) {
    if (!runtime)
        return;
    dpdk_runtime_stop(&runtime->core);
    memset(runtime->packets, 0, sizeof runtime->packets);
    if (runtime->owner && runtime->owner->lifecycle == 2)
        (void)nfchain_owner_end(runtime->owner);
    runtime->owner = NULL;
}
