/*
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at:
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef NETDEV_DOCA_H
#define NETDEV_DOCA_H

#include <rte_ethdev.h>
#include <rte_mempool.h>
#include <rte_pci.h>

#include <doca_flow.h>

#include "netdev-dpdk-common.h"
#include "netdev-dpdk-eth.h"
#include "netdev-provider.h"
#include "ovs-doca.h"
#include "util.h"

#include "openvswitch/list.h"

struct rte_ring;

enum netdev_doca_rss_type {
    NETDEV_DOCA_RSS_IPV4_TCP,
    NETDEV_DOCA_RSS_IPV4_UDP,
    NETDEV_DOCA_RSS_IPV4_ICMP,
    NETDEV_DOCA_RSS_IPV4_ESP,
    NETDEV_DOCA_RSS_IPV4_OTHER,
    NETDEV_DOCA_RSS_IPV6_TCP,
    NETDEV_DOCA_RSS_IPV6_UDP,
    NETDEV_DOCA_RSS_IPV6_ICMP,
    NETDEV_DOCA_RSS_IPV6_ESP,
    NETDEV_DOCA_RSS_IPV6_OTHER,
    NETDEV_DOCA_RSS_OTHER,  /* Must be the last enum type. */
};
#define NETDEV_DOCA_RSS_NUM_ENTRIES (NETDEV_DOCA_RSS_OTHER + 1)

struct netdev_doca_tx_stats {
    PADDED_MEMBERS(CACHE_LINE_SIZE,
        atomic_uint64_t n_packets;
        atomic_uint64_t n_bytes;
    );
};

enum pre_miss_type {
    PRE_MISS_TYPE_LACP,
    PRE_MISS_TYPE_LLDP,
    PRE_MISS_N_TYPES,
};

struct netdev_doca_port_queue {
    PADDED_MEMBERS(CACHE_LINE_SIZE,
        struct rte_ring *ring;
        atomic_uint64_t n_packets;
        atomic_uint64_t n_bytes;
    );
};

struct netdev_doca_esw_ctx {
    struct netdev_doca_port_queue *port_queues[RTE_MAX_ETHPORTS];
    dpdk_port_t port_id;
    struct ovs_doca_steering_queue
        steering_queues[OVS_DOCA_MAX_STEERING_QUEUES];
    struct doca_flow_port *esw_port;
    struct netdev *esw_netdev;

    /* Miss-path. */
    struct doca_flow_pipe *egress_pipe;
    struct doca_flow_pipe *rss_pipe;
    struct doca_flow_pipe *meta_tag0_pipe;
    struct doca_flow_pipe_entry *meta_tag0_entry;
    struct doca_flow_pipe *pre_miss_pipe;
    struct doca_flow_pipe_entry *pre_miss_entries[PRE_MISS_N_TYPES];
    struct doca_flow_pipe *root_pipe;

    unsigned int n_rxq;
    char pci_addr[PCI_PRI_STR_SIZE];
    struct doca_dev *dev;
    int cmd_fd;

    /* The representors that hold the context. */
    struct ovs_mutex reps_mutex;
    struct ovs_list reps;
};

struct netdev_doca {
    PADDED_MEMBERS(CACHE_LINE_SIZE,
        atomic_bool started;
        /* The ESW manager of this port.  The Rx and Tx of all the ports use
         * its Ethernet device.  It is this port itself for an ESW manager.
         * A representor is stopped, and unbound, when its ESW manager is
         * destroyed. */
        struct netdev_doca *esw_dev;
        struct netdev_doca_tx_stats *sw_tx_stats;
        bool is_representor;
        /* If true, the Rx path drops the frames larger than the MTU of this
         * representor. */
        atomic_bool rx_drop_oversized;

        /* No datapath fields below for this block. */

        struct doca_flow_port *port;
        struct netdev_doca_esw_ctx *esw_ctx;
        /* Device arguments generated for the port, without those that are
         * added for the DOCA device to be shared. */
        char *devargs;
        /* Number of Tx queues requested for a representor.  Its Ethernet
         * device has no queues, so it can't hold the number. */
        int requested_n_txq;
    );

    /* The Ethernet device of this port.  The one of the ESW manager has the
     * queues that all the DOCA ports use.  The one of a representor has no
     * queues, and is used for its configuration and link. */
    struct netdev_dpdk_eth eth;

    /* No datapath fields below for the rest of the structure. */

    /* A representor is in the list of the ESW context it holds. */
    struct ovs_list rep_node;

    struct doca_flow_pipe_entry *rss_entries[NETDEV_DOCA_RSS_NUM_ENTRIES];
    struct doca_flow_pipe_entry *egress_entry;
    struct doca_dev_rep *dev_rep;
};

void netdev_doca_register(void);

struct netdev_doca *netdev_doca_cast(const struct netdev *netdev);

#endif /* NETDEV_DOCA_H */
