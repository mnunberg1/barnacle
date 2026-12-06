// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "daemon/monitor.h"

char LICENSE[] SEC("license") = "GPL";

#define AF_INET 2
#define AF_INET6 10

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
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} bncl_mon_queue SEC(".maps");

static __always_inline void
emit(__u32 type, __u32 pid) {
    struct bncl_mon_ev* ev = bpf_ringbuf_reserve(&bncl_mon_queue, sizeof(*ev), 0);

    if (!ev) {
        return;
    }
    __builtin_memset(ev, 0, sizeof(*ev));
    ev->type = type;
    ev->pid = pid;
    bpf_ringbuf_submit(ev, 0);
}

SEC("tp_btf/sched_process_exec")
int
BPF_PROG(bncl_mon_exec, struct task_struct* p, pid_t old_pid, struct linux_binprm* bprm) {
    emit(BNCL_MON_PROCESS_SPAWN, ns_tgid(p));
    return 0;
}

SEC("tp_btf/sched_process_exit")
int
BPF_PROG(bncl_mon_exit, struct task_struct* p) {
    if (p->pid == p->tgid) {
        emit(BNCL_MON_PROCESS_DEATH, ns_tgid(p));
    }
    return 0;
}

SEC("fentry/tcp_connect")
int
BPF_PROG(bncl_mon_connect, struct sock* sk) {
    struct bncl_mon_ev* ev;
    __u16 family = sk->__sk_common.skc_family;

    if (family != AF_INET && family != AF_INET6) {
        return 0;
    }
    ev = bpf_ringbuf_reserve(&bncl_mon_queue, sizeof(*ev), 0);
    if (!ev) {
        return 0;
    }
    __builtin_memset(ev, 0, sizeof(*ev));
    ev->type = BNCL_MON_SOCKET_ESTABLISHED;
    ev->pid = ns_tgid(bpf_get_current_task_btf());
    ev->family = family;
    ev->dport = sk->__sk_common.skc_dport;
    if (family == AF_INET) {
        __builtin_memcpy(ev->daddr, &sk->__sk_common.skc_daddr, 4);
    } else {
        __builtin_memcpy(ev->daddr, &sk->__sk_common.skc_v6_daddr, 16);
    }
    bpf_ringbuf_submit(ev, 0);
    return 0;
}
