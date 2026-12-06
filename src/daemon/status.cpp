// SPDX-License-Identifier: GPL-2.0
/* status and procs: what the daemon reports about itself, its agents and statements. */
#include "daemon/status.h"

#include "daemon/daemon.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <map>
#include <string>
#include <time.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "kagent.skel.h"

namespace bncl::daemon {

namespace {

/**
 * Reads a process's host name (its HOSTNAME, which is the pod name in
 * Kubernetes) and command line.
 * @param pid as this daemon's /proc names it
 * @param host filled with HOSTNAME, or "-"
 * @param cmd filled with the command line, arguments separated by spaces
 */
void
proc_info(int pid, std::string& host, std::string& cmd) {
    char path[64];
    char buf[4096];

    host = "-";
    snprintf(path, sizeof(path), "/proc/%d/environ", pid);
    if (FILE* f = fopen(path, "r")) {
        size_t n = fread(buf, 1, sizeof(buf), f);
        fclose(f);
        std::string_view env(buf, n);
        while (!env.empty()) {
            size_t end = env.find('\0');
            std::string_view kv = env.substr(0, end);
            if (kv.starts_with("HOSTNAME=")) {
                host = std::string(kv.substr(9));
            }
            if (end == std::string_view::npos) {
                break;
            }
            env.remove_prefix(end + 1);
        }
    }
    snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
    if (FILE* f = fopen(path, "r")) {
        size_t n = fread(buf, 1, sizeof(buf), f);
        fclose(f);
        cmd.assign(buf, n);
        for (char& c : cmd) {
            if (c == '\0') {
                c = ' ';
            }
        }
        while (!cmd.empty() && cmd.back() == ' ') {
            cmd.pop_back();
        }
    }
}

} // namespace

/*
 * [AISLOP]: Samples this process's CPU time (utime + stime from
 * /proc/self/stat) once per call, and keeps the use since the previous call
 * in `cpu_pct`, as a percentage of one CPU. Called once a second from the
 * tick.
 */
void
DaemonStatus::sample_cpu() {
    char buf[1024];
    FILE* f = fopen("/proc/self/stat", "r");
    if (!f) {
        return;
    }
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = 0;
    /* utime and stime are fields 14 and 15; field 2 ends with the last ')' */
    const char* p = strrchr(buf, ')');
    unsigned long ut = 0;
    unsigned long st = 0;
    if (!p || sscanf(p + 2, "%*c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u %lu %lu", &ut, &st) != 2) {
        return;
    }
    timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t now = static_cast<uint64_t>(ts.tv_sec) * 1000 + static_cast<uint64_t>(ts.tv_nsec) / 1000000;
    uint64_t ticks = ut + st;
    if (cpu_ms && now > cpu_ms) {
        double hz = static_cast<double>(sysconf(_SC_CLK_TCK));
        cpu_pct = static_cast<double>(ticks - cpu_ticks) / hz * 100000.0 / static_cast<double>(now - cpu_ms);
    }
    cpu_ticks = ticks;
    cpu_ms = now;
}

/** @return this process's resident memory, in KiB */
static unsigned long
rss_kb() {
    char buf[4096];
    FILE* f = fopen("/proc/self/status", "r");
    if (!f) {
        return 0;
    }
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = 0;
    const char* p = strstr(buf, "VmRSS:");
    if (!p) {
        return 0;
    }
    return strtoul(p + 6, nullptr, 10);
}

void
DaemonStatus::status(Daemon& dm, std::string& out) {
    char line[512];
    const char* vk = "disconnected";
    if (dm.cache.connected()) {
        vk = "connected";
    }
    const char* mon = "off";
    if (dm.monitor_on) {
        mon = "on";
    }
    snprintf(line, sizeof(line),
             "daemon %d\nvalkey %s\nmonitor %s\ndpipes %u/%zu free\ncpu %.1f%%\nmemory %lu MiB\n"
             "agents %zu\n",
             getpid(), vk, mon, dm.pool.free_count(), dm.pool.dpipes.size(), cpu_pct, rss_kb() / 1024,
             dm.agents.size());
    out += line;
    for (auto& kv : dm.agents) {
        std::string host;
        std::string cmd;
        bool on = false;
        const char* state = "unknown";
        if (dm.get_enabled(kv.second, on)) {
            state = "detached";
            if (on) {
                state = "attached";
            }
        }
        proc_info(kv.second.pid, host, cmd);
        snprintf(line, sizeof(line), "  agent pid %d host %s state %s  %.*s\n", kv.second.pid,
                 host.c_str(), state, static_cast<int>(std::min<size_t>(cmd.size(), 100)),
                 cmd.c_str());
        out += line;
    }
    static const char* names[] = {"uncached", "cached", "pending", "error"};
    snprintf(line, sizeof(line), "statements %zu\n", dm.stmts.size());
    out += line;
    bncl::mysql::MapPtr cur = dm.lookup.current();
    if (!cur) {
        return;
    }
    auto row = [&](const bncl_stmt& st, const char* pfx, std::string& to) {
        uint32_t s = st.state.load(std::memory_order_relaxed);
        std::string key;
        dm.stmt_key(st, key);
        const char* sname = "?";
        if (s < 4) {
            sname = names[s];
        }
        size_t klen = key.size();
        if (klen > 80) {
            klen = 80;
        }
        bncl_arptr off = bncl::mysql::StmtPtr::from(&st).offset();
        size_t dlen = 0;
        if (auto it = dm.sdata.find(off); it != dm.sdata.end()) {
            dlen = it->second.size();
        }
        uint64_t n = st.hits.load(std::memory_order_relaxed);
        snprintf(line, sizeof(line), "  %s[%#x] %-8s hits %llu  bytes %zu  %.*s\n", pfx, off, sname,
                 static_cast<unsigned long long>(n), dlen, static_cast<int>(klen), key.c_str());
        to += line;
        return n;
    };
    const bncl_stmt_map& m = *static_cast<const bncl_stmt_map*>(cur);
    const bncl_arptr* fps = bncl::mysql::map_fps(m);
    for (uint32_t kk = 0; kk < m.nhash; kk++) {
        if (fps[kk] == 0) {
            continue;
        }
        const bncl_stmt& st = *static_cast<const bncl_stmt*>(bncl::mysql::StmtPtr(fps[kk]));
        bncl::mysql::StmtPtr next = st.next.load(std::memory_order_relaxed);
        if (!st.tmpl && !next) {
            row(st, "", out);
            continue;
        }
        std::string kids;
        uint64_t total = 0;
        for (bncl::mysql::StmtPtr p = next; p; p = p->next.load(std::memory_order_relaxed)) {
            total += row(*static_cast<const bncl_stmt*>(p), "  ", kids);
        }
        std::string_view name = bncl::mysql::stmt_name(st);
        snprintf(line, sizeof(line), "  [%#x] template %u variant(s) hits %llu  %.*s\n", fps[kk],
                 st.nvariants.load(std::memory_order_relaxed),
                 static_cast<unsigned long long>(total), static_cast<int>(name.size()),
                 name.data());
        out += line;
        out += kids;
    }
}

void
DaemonStatus::procs(Daemon& dm, std::string& out) {
    char line[512];
    std::map<int, AgentConn*> by_pid;
    for (auto& kv : dm.agents) {
        by_pid[kv.second.pid] = &kv.second;
    }
    std::vector<int> pids;
    for (auto& kv : by_pid) {
        pids.push_back(kv.first);
    }
    if (Monitor* m = dm.monitor.get()) {
        DIR* d = opendir("/proc");
        dirent* e = nullptr;
        while (d && (e = readdir(d))) {
            char* endp = nullptr;
            long pid = strtol(e->d_name, &endp, 10);
            if (*endp || pid <= 0 || pid == getpid() || by_pid.count(static_cast<int>(pid)) ||
                !m->wanted(static_cast<pid_t>(pid))) {
                continue;
            }
            pids.push_back(static_cast<int>(pid));
        }
        if (d) {
            closedir(d);
        }
    }
    int regfd = bpf_map__fd(dm.skel->maps.bncl_proc_agentreg_map);
    for (int pid : pids) {
        const char* state = "unattached";
        uint32_t key = static_cast<uint32_t>(pid);
        uint64_t reg = 0;
        AgentConn tmp;
        AgentConn* a = nullptr;
        if (auto it = by_pid.find(pid); it != by_pid.end()) {
            a = it->second;
        } else if (bpf_map_lookup_elem(regfd, &key, &reg) == 0) {
            /* ERTL-loaded, but its agent has not connected to this daemon yet */
            tmp.pid = pid;
            a = &tmp;
        }
        if (a) {
            bool on = false;
            state = "unknown";
            if (dm.get_enabled(*a, on)) {
                state = "detached";
                if (on) {
                    state = "attached";
                }
            }
        }
        std::string host;
        std::string cmd;
        proc_info(pid, host, cmd);
        snprintf(line, sizeof(line), "proc %d %s host %s  %.*s\n", pid, state, host.c_str(),
                 static_cast<int>(std::min<size_t>(cmd.size(), 200)), cmd.c_str());
        out += line;
    }
}

} // namespace bncl::daemon
