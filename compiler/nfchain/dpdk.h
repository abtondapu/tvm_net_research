#ifndef NFCHAIN_DPDK_H
#define NFCHAIN_DPDK_H
#include "../dpdk_runtime.h"
#include "runtime.h"

struct nfchain_dpdk {
    struct dpdk_runtime core;
    struct nfchain_owner *owner;
    struct nfchain_packet packets[DPDK_WINDOW];
    bool allow_in_place;
};
/* reset the owner with the generated layout before init. A failed init ends the epoch */
int nfchain_dpdk_init(struct nfchain_dpdk *, struct nfchain_owner *, uint16_t port,
                      struct rte_mempool *, const unsigned *lcores);
/* join before clearing contexts/ending the epoch. Preserve all committed table
 * state, including completed generated calls whose output was not TX-accepted */
void nfchain_dpdk_stop(struct nfchain_dpdk *);
#endif
