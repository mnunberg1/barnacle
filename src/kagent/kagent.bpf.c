// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "common/proto.h"
#include "kagent/kagent.h"

char LICENSE[] SEC("license") = "GPL";

#define EPERM 1
#define EAGAIN 11

/* Inode of the daemon's pid namespace; set by the daemon before load. */
const volatile __u32 bncl_pidns_ino = 0;

/** @return `t`'s tgid as the daemon's /proc names it, or 0 if the daemon cannot see it */
static __always_inline __u32
ns_tgid(struct task_struct* t) {
    struct pid* p = BPF_CORE_READ(t, group_leader, thread_pid);
    unsigned int level = BPF_CORE_READ(p, level);

    for (unsigned int ii = 0; ii < 8 && ii <= level; ii++) {
        struct upid u = {};

        bpf_core_read(&u, sizeof(u), &p->numbers[ii]);
        if (BPF_CORE_READ(u.ns, ns.inum) == bncl_pidns_ino) {
            return u.nr;
        }
    }
    return 0;
}

struct {
    __uint(type, BPF_MAP_TYPE_ARENA);
    __uint(map_flags, BPF_F_MMAPABLE);
    __uint(max_entries, BNCL_ARENA_PAGES);
    __ulong(map_extra, BNCL_ARENA_VA);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} bncl_arena SEC(".maps");

/* The arena's only global; it lands at offset 0. */
struct bncl_arena __arena bncl_arena_g;

#define BNCL_SOCKMAP(name)                   \
    struct {                                 \
        __uint(type, BPF_MAP_TYPE_SOCKMAP);  \
        __uint(max_entries, BNCL_DPIPE_MAX); \
        __type(key, __u32);                  \
        __type(value, __u64);                \
        __uint(pinning, LIBBPF_PIN_BY_NAME); \
    } name SEC(".maps")

BNCL_SOCKMAP(bncl_smap_daemon);
BNCL_SOCKMAP(bncl_smap_agent);

struct {
    __uint(type, BPF_MAP_TYPE_SK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct bncl_skinfo);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} bncl_map_skinfo SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_SK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct bncl_daemon_dpinfo);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} bncl_map_dpinfo SEC(".maps");

#define BNCL_RINGBUF(name)                   \
    struct {                                 \
        __uint(type, BPF_MAP_TYPE_RINGBUF);  \
        __uint(max_entries, 256 * 1024);     \
        __uint(pinning, LIBBPF_PIN_BY_NAME); \
    } name SEC(".maps")

BNCL_RINGBUF(bncl_reapq_client);
BNCL_RINGBUF(bncl_reapq_daemon);
BNCL_RINGBUF(bncl_agent_reconn_queue);

/* Per process (tgid, as the daemon sees it): arena offset of its bncl_agent_reg, or
 * BNCL_AGENT_REG_PLACEHOLDER. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, BNCL_BPF_PROC_MAX);
    __type(key, __u32);
    __type(value, __u64);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} bncl_proc_agentreg_map SEC(".maps");

/* agent id -> tgid. Not exported to agents. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, BNCL_BPF_PROC_MAX);
    __type(key, bncl_agentid);
    __type(value, __u32);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} bncl_agentid_pid_map SEC(".maps");

/* Control sockets tagged by SO_BNCL_AGENT_PREPSOCK. */
struct {
    __uint(type, BPF_MAP_TYPE_SK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, bool);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} bncl_ctrlsock_tag SEC(".maps");

static __always_inline __u32
dp_state(__u32 id) {
    if (id >= BNCL_DPIPE_MAX) {
        return BNCL_DPIPE_FREE;
    }
    return bncl_arena_g.dpipes[id].state;
}

static __always_inline void
dp_cas(__u32 id, __u32 from, __u32 to) {
    if (id >= BNCL_DPIPE_MAX) {
        return;
    }
    __sync_val_compare_and_swap(&bncl_arena_g.dpipes[id].state, from, to);
}

/* Marks the dpipe released and queues it for the daemon to reap. */
static __always_inline void
reap_client(__u32 id) {
    struct bncl_reapq_msg msg = {.dpipe_id = id};

    dp_cas(id, BNCL_DPIPE_BUSY, BNCL_DPIPE_REAP_CLIENT);
    dp_cas(id, BNCL_DPIPE_REAP_DAEMON, BNCL_DPIPE_REAP_CLIENT);
    bpf_ringbuf_output(&bncl_reapq_client, &msg, sizeof(msg), 0);
}

/* Client -> daemon. Attached to bncl_smap_agent. */
SEC("sk_msg")
int
bncl_c2d(struct sk_msg_md* msg) {
    struct bncl_skinfo* si;

    if (!msg->sk) {
        return SK_PASS;
    }
    si = bpf_sk_storage_get(&bncl_map_skinfo, msg->sk, NULL, 0);
    if (!si || si->dpipe_id >= BNCL_DPIPE_MAX) {
        return SK_PASS;
    }
    return bpf_msg_redirect_map(msg, &bncl_smap_daemon, si->dpipe_id, BPF_F_INGRESS);
}

/* Daemon -> client. Attached to bncl_smap_daemon. */
SEC("sk_msg")
int
bncl_d2c(struct sk_msg_md* msg) {
    struct bncl_daemon_dpinfo* di;
    __u32 st;

    if (!msg->sk) {
        return SK_DROP;
    }
    di = bpf_sk_storage_get(&bncl_map_dpinfo, msg->sk, NULL, 0);
    if (!di || di->dpipe_id >= BNCL_DPIPE_MAX) {
        return SK_DROP;
    }
    st = dp_state(di->dpipe_id);
    if (st != BNCL_DPIPE_BUSY && st != BNCL_DPIPE_REAP_DAEMON) {
        return SK_DROP;
    }
    return bpf_msg_redirect_map(msg, &bncl_smap_agent, di->dpipe_id, BPF_F_INGRESS);
}

SEC("cgroup/setsockopt")
int
bncl_setsockopt(struct bpf_sockopt* ctx) {
    if (ctx->level != SOL_BNCL) {
        return 1;
    }
    ctx->optlen = -1;

    if (ctx->optname == SO_BNCL_UNSPLICE) {
        struct bncl_skinfo* si;

        if (!ctx->sk) {
            return 1;
        }
        si = bpf_sk_storage_get(&bncl_map_skinfo, ctx->sk, NULL, 0);
        if (!si) {
            return 1;
        }
        reap_client(si->dpipe_id);
        bpf_sk_storage_delete(&bncl_map_skinfo, ctx->sk);
        return 1;
    }

    if (ctx->optname == SO_BNCL_RECONNECT) {
        struct bncl_agent_reconn_queue_msg* m = ctx->optval;
        struct bncl_agent_reconn_queue_msg out;

        if ((void*)(m + 1) > ctx->optval_end) {
            return 1;
        }
        out = *m;
        bpf_ringbuf_output(&bncl_agent_reconn_queue, &out, sizeof(out), 0);
        return 1;
    }
    return 1;
}

static __always_inline __u64
reg_off(__u32 i) {
    return __builtin_offsetof(struct bncl_arena, agents) + (__u64)i * sizeof(struct bncl_agent_reg);
}

/* Takes a free registration block; its agent id is its index + 1. */
static __always_inline __u64
allocate_agent(__u32 tgid) {
    __u32 ii;

    for (ii = 0; ii < BNCL_AGENT_REG_MAX; ii++) {
        if (__sync_val_compare_and_swap(&bncl_arena_g.agents[ii].agentid, 0, ii + 1) == 0) {
            bncl_agentid aid = ii + 1;

            bpf_map_update_elem(&bncl_agentid_pid_map, &aid, &tgid, BPF_ANY);
            return reg_off(ii);
        }
    }
    return 0;
}

/* Drops every lease's statement refcount, removes the agent id -> pid mapping and
 * frees the block. */
static __always_inline void
agent_reg_release(__u64 off) {
    struct bncl_agent_reg __arena* r;
    bncl_agentid aid;
    __u32 idx;
    __u32 ii;

    idx = (off - __builtin_offsetof(struct bncl_arena, agents)) / sizeof(struct bncl_agent_reg);
    if (idx >= BNCL_AGENT_REG_MAX) {
        return;
    }
    r = &bncl_arena_g.agents[idx];
    for (ii = 0; ii < BNCL_LEASES_MAX; ii++) {
        struct bncl_lease __arena* l = &r->leases.leases[ii];
        char __arena* obj = (char __arena*)&bncl_arena_g + l->obj;

        if (l->refcount && l->obj) {
            if (l->flags & BNCL_LEASE_F_LOOKUP) {
                __sync_fetch_and_sub(&((struct bncl_stmt_map __arena*)obj)->refcount, 1);
            } else {
                __sync_fetch_and_sub(&((struct bncl_stmt __arena*)obj)->refcount, 1);
            }
        }
        l->refcount = 0;
    }
    aid = r->agentid;
    bpf_map_delete_elem(&bncl_agentid_pid_map, &aid);
    r->agentid = 0;
}

SEC("cgroup/getsockopt")
int
bncl_getsockopt(struct bpf_sockopt* ctx) {
    __u32 tgid = ns_tgid(bpf_get_current_task_btf());
    __u64 ph = BNCL_AGENT_REG_PLACEHOLDER;
    __u64* reg;
    bool* tag;

    if (ctx->level != SOL_BNCL || !ctx->sk) {
        return 1;
    }
    switch (ctx->optname) {
    case SO_BNCL_AGENT_PREPSOCK:
        if (!bpf_map_lookup_elem(&bncl_proc_agentreg_map, &tgid)) {
            ctx->retval = -EPERM;
            return 1;
        }
        tag = bpf_sk_storage_get(&bncl_ctrlsock_tag, ctx->sk, NULL, BPF_SK_STORAGE_GET_F_CREATE);
        if (!tag) {
            ctx->retval = -EPERM;
            return 1;
        }
        *tag = true;
        break;
    case SO_BNCL_AGENT_PREPREG:
        tag = bpf_sk_storage_get(&bncl_ctrlsock_tag, ctx->sk, NULL, 0);
        if (!tag || !*tag) {
            ctx->retval = -EPERM;
            return 1;
        }
        if (bpf_map_update_elem(&bncl_proc_agentreg_map, &tgid, &ph, BPF_ANY)) {
            ctx->retval = -EPERM;
            return 1;
        }
        break;
    case SO_BNCL_AGENT_GETREG: {
        __u64* out = ctx->optval;

        if ((void*)(out + 1) > ctx->optval_end) {
            return 1;
        }
        reg = bpf_map_lookup_elem(&bncl_proc_agentreg_map, &tgid);
        tag = bpf_sk_storage_get(&bncl_ctrlsock_tag, ctx->sk, NULL, 0);
        if (!reg || !tag || !*tag) {
            ctx->retval = -EPERM;
            return 1;
        }
        if (*reg == BNCL_AGENT_REG_PLACEHOLDER) {
            *reg = allocate_agent(tgid);
        }
        if (!BNCL_AGENT_REG_VALID(*reg)) {
            ctx->retval = -EAGAIN;
            return 1;
        }
        *out = *reg;
        ctx->optlen = sizeof(*out);
        break;
    }
    default:
        return 1;
    }
    ctx->retval = 0;
    return 1;
}

SEC("tp_btf/sched_process_exit")
int
bncl_exit(void* ctx) {
    struct task_struct* task = bpf_get_current_task_btf();
    __u32 tgid = ns_tgid(bpf_get_current_task_btf());
    __u64* p;
    __u64 reg;

    /* only the process's last thread */
    if (BPF_CORE_READ(task, signal, live.counter) != 0) {
        return 0;
    }
    p = bpf_map_lookup_elem(&bncl_proc_agentreg_map, &tgid);
    if (!p) {
        return 0;
    }
    reg = *p;
    bpf_map_delete_elem(&bncl_proc_agentreg_map, &tgid);
    if (!BNCL_AGENT_REG_VALID(reg)) {
        return 0;
    }
    agent_reg_release(reg);
    return 0;
}

SEC("cgroup/sock_release")
int
bncl_sock_release(struct bpf_sock* sk) {
    struct bncl_skinfo* si;

    si = bpf_sk_storage_get(&bncl_map_skinfo, sk, NULL, 0);
    if (si) {
        reap_client(si->dpipe_id);
    }
    return 1;
}

SEC("sockops")
int
bncl_sockops(struct bpf_sock_ops* skops) {
    struct bncl_daemon_dpinfo* di;
    struct bncl_reapq_msg msg;
    struct bpf_sock* sk;

    switch (skops->op) {
    case BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB:
    case BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB:
        /* dpipes are loopback connections */
        if (skops->family == 2 /* AF_INET */ && skops->remote_ip4 == bpf_htonl(0x7f000001)) {
            bpf_sock_ops_cb_flags_set(skops, BPF_SOCK_OPS_STATE_CB_FLAG);
        }
        return 1;
    case BPF_SOCK_OPS_STATE_CB:
        if (skops->args[1] != BPF_TCP_CLOSE) {
            return 1;
        }
        sk = skops->sk;
        if (!sk) {
            return 1;
        }
        di = bpf_sk_storage_get(&bncl_map_dpinfo, sk, NULL, 0);
        if (!di || di->dpipe_id >= BNCL_DPIPE_MAX) {
            return 1;
        }
        if (__sync_val_compare_and_swap(&bncl_arena_g.dpipes[di->dpipe_id].state, BNCL_DPIPE_BUSY,
                                        BNCL_DPIPE_REAP_DAEMON) == BNCL_DPIPE_BUSY) {
            msg.dpipe_id = di->dpipe_id;
            bpf_ringbuf_output(&bncl_reapq_daemon, &msg, sizeof(msg), 0);
        }
        return 1;
    default:
        return 1;
    }
}
