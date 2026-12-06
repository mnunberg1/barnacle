/* SPDX-License-Identifier: GPL-2.0 */
#pragma once

/**
 * @file kagent.h
 * [AISLOP]: Maps and messages shared by kagent.bpf.c and the daemon.
 *
 * Programs:
 * - sk_msg on bncl_smap_agent and bncl_smap_daemon
 * - cgroup/setsockopt: SO_BNCL_UNSPLICE, SO_BNCL_RECONNECT
 * - cgroup/getsockopt: SO_BNCL_AGENT_PREPSOCK, SO_BNCL_AGENT_PREPREG, SO_BNCL_AGENT_GETREG
 * - tracepoint sched_process_exit: drops the exiting agent's leases and registration
 * - cgroup/sock_release: client socket closed
 * - sockops: daemon-side socket closed
 */

#include "common/defs.h"

#define BNCL_MAP_ARENA "bncl_arena"
#define BNCL_MAP_SMAP_DAEMON "bncl_smap_daemon"
#define BNCL_MAP_SMAP_AGENT "bncl_smap_agent"
#define BNCL_MAP_SKINFO "bncl_map_skinfo"
#define BNCL_MAP_DPINFO "bncl_map_dpinfo"
#define BNCL_MAP_REAPQ_CLIENT "bncl_reapq_client"
#define BNCL_MAP_REAPQ_DAEMON "bncl_reapq_daemon"
#define BNCL_MAP_RECONN_QUEUE "bncl_agent_reconn_queue"
#define BNCL_MAP_AGENTID_PID "bncl_agentid_pid_map"
#define BNCL_MAP_PROC_AGENTREG "bncl_proc_agentreg_map"
#define BNCL_MAP_CTRLSOCK_TAG "bncl_ctrlsock_tag"

/** Default max_entries of bncl_proc_agentreg_map and bncl_agentid_pid_map; see `pid_max`. */
#define BNCL_BPF_PROC_MAX 10240

/** bncl_proc_agentreg_map value: arena offset of the process's bncl_agent_reg. */
#define BNCL_AGENT_REG_PLACEHOLDER ((__u64) - 1)
/** The bncl_proc_agentreg_map value is a registration block. */
#define BNCL_AGENT_REG_VALID(r) ((r) != 0 && (r) != BNCL_AGENT_REG_PLACEHOLDER)

/** bncl_map_skinfo value, on a spliced client socket. */
struct bncl_skinfo {
    __u32 dpipe_id;
};

/** bncl_map_dpinfo value, on a DPipe's daemon end. */
struct bncl_daemon_dpinfo {
    __u32 dpipe_id;
};

/** bncl_reapq_client and bncl_reapq_daemon. */
struct bncl_reapq_msg {
    __u32 dpipe_id;
};

/** bncl_agent_reconn_queue message. */
struct bncl_agent_reconn_queue_msg {
    /** From the agent's registration block (GETREG). */
    bncl_agentid agentid;
    /** Daemon end of the new socketpair. */
    int pipe_fd;
};
