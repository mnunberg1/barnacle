/* SPDX-License-Identifier: GPL-2.0 */
#pragma once

/**
 * @file monitor.h
 * Finds processes to attach to: PID monitoring (sched_process_exec) and
 * socket monitoring (outgoing connections matching host/port).
 */

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

enum bncl_mon_ev_type {
    BNCL_MON_PROCESS_SPAWN,
    BNCL_MON_PROCESS_DEATH,
    BNCL_MON_SOCKET_ESTABLISHED,
};

/** Queue message from monitor.bpf.c. */
struct bncl_mon_ev {
    /** enum bncl_mon_ev_type */
    __u32 type;
    /** The process, as the daemon's /proc names it. */
    __u32 pid;
    /** SOCKET_ESTABLISHED: AF_INET or AF_INET6. */
    __u16 family;
    /** SOCKET_ESTABLISHED: destination port, network order. */
    __u16 dport;
    /** SOCKET_ESTABLISHED: destination address; 4 bytes for AF_INET. */
    __u8 daddr[16];
};

#define BNCL_MAP_MON_QUEUE "bncl_mon_queue"

#ifdef __cplusplus

#include "config/config.h"

#include <atomic>
#include <functional>
#include <mutex>
#include <regex.h>
#include <set>
#include <string>
#include <sys/types.h>
#include <thread>
#include <vector>

struct monitor_bpf;
struct ring_buffer;

namespace bncl::daemon {

using MonitorConfig = bncl::Config;

class MonitorEvent {
public:
    bncl_mon_ev_type
    type() const {
        return static_cast<bncl_mon_ev_type>(ev.type);
    }
    pid_t
    pid() const {
        return static_cast<pid_t>(ev.pid);
    }
    /** argv from /proc/<pid>/cmdline. */
    const std::vector<std::string>&
    commandline() const {
        return argv;
    }
    /** /proc/<pid>/exe. */
    const std::string&
    exe() const {
        return exe_path;
    }
    const bncl_mon_ev&
    raw() const {
        return ev;
    }

    bncl_mon_ev ev = {};
    std::vector<std::string> argv;
    std::string exe_path;
};

class Monitor {
public:
    using Callback = std::function<void(pid_t)>;

    /** Starts monitoring; `cb` runs, on the monitor thread, for each new matching pid. */
    Monitor(MonitorConfig& config, Callback cb);
    ~Monitor();

    bool
    ok() const {
        return started;
    }

    /** Stop considering `pid` (attached, or ignored by the caller). */
    void
    exclude_pid(pid_t pid);

    /** Whether `pid`'s command line matches an on_load or on_demand rule. */
    bool
    wanted(pid_t pid) const;

private:
    enum ActionType { ALWAYS_ADD, ALWAYS_EXCLUDE, NO_DECISION };

    void
    do_monitor();
    void
    handle_event(MonitorEvent& ev);
    /** Feed `pid`'s already established TCP connections through handle_event. */
    void
    scan_sockets(pid_t pid);
    ActionType
    parse_commandline(const MonitorEvent& ev) const;
    bool
    can_trace(const bncl_mon_ev& ev) const;
    static int
    on_ring(void* ctx, void* data, size_t len);

    std::set<pid_t> excluded;
    /** Guards `excluded`. */
    std::mutex lock;
    Callback callback;
    MonitorConfig& config;
    /** Compiled argument regexes, by `intercept_cli` rule, then argument. */
    std::vector<std::vector<regex_t>> res;
    monitor_bpf* skel = nullptr;
    ring_buffer* rb = nullptr;
    std::atomic<bool> stop{false};
    /** The BPF programs are attached and the thread is running. */
    bool started = false;
    std::thread thr;
};

} // namespace bncl::daemon

#endif
