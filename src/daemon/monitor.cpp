// SPDX-License-Identifier: GPL-2.0
#include "daemon/monitor.h"

#include "monitor.skel.h"

#include <arpa/inet.h>
#include <bpf/libbpf.h>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

namespace bncl::daemon {

namespace {

bool
read_proc(pid_t pid, MonitorEvent& ev) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
    FILE* f = fopen(path, "rb");
    if (!f) {
        return false;
    }
    std::string raw;
    char buf[4096];
    size_t got;
    while ((got = fread(buf, 1, sizeof(buf), f)) > 0) {
        raw.append(buf, got);
    }
    fclose(f);
    ev.argv.clear();
    size_t start = 0;
    for (size_t ii = 0; ii < raw.size(); ii++) {
        if (raw[ii] == 0) {
            ev.argv.emplace_back(raw, start, ii - start);
            start = ii + 1;
        }
    }
    if (start < raw.size()) {
        ev.argv.emplace_back(raw, start);
    }
    char exe[4096];
    snprintf(path, sizeof(path), "/proc/%d/exe", pid);
    ssize_t n = readlink(path, exe, sizeof(exe) - 1);
    if (n > 0) {
        ev.exe_path = std::string(exe, static_cast<size_t>(n));
    } else {
        ev.exe_path = std::string();
    }
    return !ev.argv.empty();
}

bool
ends_with_component(std::string_view path, std::string_view name) {
    if (path.size() <= name.size()) {
        return false;
    }
    return path.substr(path.size() - name.size()) == name &&
           path[path.size() - name.size() - 1] == '/';
}

} // namespace

Monitor::Monitor(MonitorConfig& cfg, Callback cb) : callback(std::move(cb)), config(cfg) {
    for (const CliRule& r : config.intercept_cli) {
        std::vector<regex_t> v;
        for (size_t ii = 1; ii < r.argv.size(); ii++) {
            regex_t re;
            std::string pat = "^(" + r.argv[ii] + ")$";
            if (regcomp(&re, pat.c_str(), REG_EXTENDED | REG_NOSUB) != 0) {
                fprintf(stderr, "monitor: bad regex %s\n", r.argv[ii].c_str());
                regcomp(&re, "^$a", REG_EXTENDED | REG_NOSUB);
            }
            v.push_back(re);
        }
        res.push_back(v);
    }

    struct stat ns = {};
    skel = monitor_bpf__open();
    if (!skel || stat("/proc/self/ns/pid", &ns) != 0) {
        fprintf(stderr, "monitor: cannot open BPF object\n");
        return;
    }
    skel->rodata->bncl_pidns_ino = static_cast<uint32_t>(ns.st_ino);
    if (monitor_bpf__load(skel)) {
        fprintf(stderr, "monitor: cannot load BPF object\n");
        return;
    }
    if (monitor_bpf__attach(skel)) {
        fprintf(stderr, "monitor: cannot attach BPF programs\n");
        return;
    }
    rb = ring_buffer__new(bpf_map__fd(skel->maps.bncl_mon_queue), on_ring, this, nullptr);
    if (!rb) {
        fprintf(stderr, "monitor: cannot open queue\n");
        return;
    }
    started = true;
    thr = std::thread([this] { do_monitor(); });
}

Monitor::~Monitor() {
    stop = true;
    if (thr.joinable()) {
        thr.join();
    }
    if (rb) {
        ring_buffer__free(rb);
    }
    if (skel) {
        monitor_bpf__destroy(skel);
    }
    for (auto& v : res) {
        for (regex_t& re : v) {
            regfree(&re);
        }
    }
}

void
Monitor::exclude_pid(pid_t pid) {
    std::lock_guard<std::mutex> lk(lock);
    excluded.insert(pid);
}

int
Monitor::on_ring(void* ctx, void* data, size_t len) {
    Monitor* m = static_cast<Monitor*>(ctx);
    MonitorEvent ev;
    if (len < sizeof(bncl_mon_ev)) {
        return 0;
    }
    memcpy(&ev.ev, data, sizeof(ev.ev));
    m->handle_event(ev);
    return 0;
}

void
Monitor::do_monitor() {
    DIR* d = opendir("/proc");
    if (d) {
        pid_t self = getpid();
        while (dirent* e = readdir(d)) {
            char* end = nullptr;
            long pid = strtol(e->d_name, &end, 10);
            if (*end || pid <= 0 || pid == self) {
                continue;
            }
            MonitorEvent ev;
            ev.ev.type = BNCL_MON_PROCESS_SPAWN;
            ev.ev.pid = static_cast<uint32_t>(pid);
            handle_event(ev);
        }
        closedir(d);
    }
    while (!stop) {
        ring_buffer__poll(rb, 200);
    }
}

void
Monitor::scan_sockets(pid_t pid) {
    char path[64];
    std::set<unsigned long> inodes;

    snprintf(path, sizeof(path), "/proc/%d/fd", pid);
    DIR* d = opendir(path);
    if (!d) {
        return;
    }
    while (dirent* e = readdir(d)) {
        char link[320];
        char target[64];
        snprintf(link, sizeof(link), "/proc/%d/fd/%s", pid, e->d_name);
        ssize_t n = readlink(link, target, sizeof(target) - 1);
        if (n <= 0) {
            continue;
        }
        target[n] = 0;
        unsigned long ino;
        if (sscanf(target, "socket:[%lu]", &ino) == 1) {
            inodes.insert(ino);
        }
    }
    closedir(d);
    if (inodes.empty()) {
        return;
    }

    const char* tables[] = {"tcp", "tcp6"};
    for (const char* t : tables) {
        snprintf(path, sizeof(path), "/proc/%d/net/%s", pid, t);
        FILE* f = fopen(path, "r");
        if (!f) {
            continue;
        }
        char line[512];
        if (!fgets(line, sizeof(line), f)) {
            fclose(f);
            continue;
        }
        while (fgets(line, sizeof(line), f)) {
            char rem[64];
            unsigned st, port;
            unsigned long ino;
            if (sscanf(line, "%*s %*s %63[0-9A-Fa-f]:%x %x %*s %*s %*s %*s %*s %lu", rem, &port,
                       &st, &ino) != 4 ||
                st != 0x01 || !inodes.count(ino)) {
                continue;
            }
            MonitorEvent ev;
            ev.ev.type = BNCL_MON_SOCKET_ESTABLISHED;
            ev.ev.pid = static_cast<uint32_t>(pid);
            ev.ev.dport = htons(static_cast<uint16_t>(port));
            size_t words = strlen(rem) / 8;
            if (words == 1) {
                ev.ev.family = AF_INET;
            } else {
                ev.ev.family = AF_INET6;
            }
            for (size_t ii = 0; ii < words && ii < 4; ii++) {
                char hex[9] = {};
                memcpy(hex, rem + ii * 8, 8);
                uint32_t v = static_cast<uint32_t>(strtoul(hex, nullptr, 16));
                memcpy(ev.ev.daddr + ii * 4, &v, 4);
            }
            if (words == 4 && memcmp(ev.ev.daddr, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12) == 0) {
                ev.ev.family = AF_INET;
                memmove(ev.ev.daddr, ev.ev.daddr + 12, 4);
            }
            handle_event(ev);
        }
        fclose(f);
    }
}

bool
Monitor::wanted(pid_t pid) const {
    MonitorEvent ev;
    if (!read_proc(pid, ev)) {
        return false;
    }
    return parse_commandline(ev) != ALWAYS_EXCLUDE;
}

Monitor::ActionType
Monitor::parse_commandline(const MonitorEvent& ev) const {
    const std::vector<std::string>& argv = ev.commandline();
    ActionType best = ALWAYS_EXCLUDE;
    bool excl = false;

    for (size_t ii = 0; ii < config.intercept_cli.size(); ii++) {
        const CliRule& r = config.intercept_cli[ii];
        const std::string& r0 = r.argv[0];
        bool ok;
        if (r0[0] == '/') {
            ok = argv[0] == r0 || ev.exe() == r0;
        } else {
            ok = argv[0] == r0 || ends_with_component(argv[0], r0) ||
                 ends_with_component(ev.exe(), r0);
        }
        for (size_t kk = 1; ok && kk < r.argv.size(); kk++) {
            ok =
                kk < argv.size() && regexec(&res[ii][kk - 1], argv[kk].c_str(), 0, nullptr, 0) == 0;
        }
        if (!ok) {
            continue;
        }
        if (r.mode == CliRule::EXCLUDE) {
            excl = true;
        } else if (r.mode == CliRule::ON_LOAD) {
            best = ALWAYS_ADD;
        } else if (best != ALWAYS_ADD) {
            best = NO_DECISION;
        }
    }
    if (excl) {
        return ALWAYS_EXCLUDE;
    }
    return best;
}

bool
Monitor::can_trace(const bncl_mon_ev& ev) const {
    const bncl_cfg& s = config.shared;
    uint16_t port = ntohs(ev.dport);
    bool port_ok = false;
    for (uint32_t ii = 0; ii < s.nports; ii++) {
        if (s.intercept_port[ii] == port) {
            port_ok = true;
        }
    }
    if (!port_ok) {
        return false;
    }
    if (s.nhosts == 0) {
        return true;
    }
    bool inc = false;
    for (uint32_t ii = 0; ii < s.nhosts; ii++) {
        const bncl_cfg_host& h = s.intercept_host[ii];
        size_t alen = 16;
        if (h.family == AF_INET) {
            alen = 4;
        }
        bool any = h.family == AF_INET && memcmp(h.addr, "\0\0\0\0", 4) == 0;
        bool hit = any || (h.family == ev.family && memcmp(h.addr, ev.daddr, alen) == 0);
        if (!hit) {
            continue;
        }
        if (h.exclude) {
            return false;
        }
        inc = true;
    }
    return inc;
}

void
Monitor::handle_event(MonitorEvent& ev) {
    pid_t pid = ev.pid();

    switch (ev.type()) {
    case BNCL_MON_PROCESS_SPAWN: {
        {
            std::lock_guard<std::mutex> lk(lock);
            excluded.erase(pid);
        }
        if (!read_proc(pid, ev)) {
            break;
        }
        ActionType at = parse_commandline(ev);
        if (at == ALWAYS_ADD) {
            exclude_pid(pid);
            callback(pid);
        } else if (at == ALWAYS_EXCLUDE) {
            exclude_pid(pid);
        } else {
            scan_sockets(pid);
        }
        break;
    }
    case BNCL_MON_PROCESS_DEATH: {
        std::lock_guard<std::mutex> lk(lock);
        excluded.erase(pid);
        break;
    }
    case BNCL_MON_SOCKET_ESTABLISHED: {
        {
            std::lock_guard<std::mutex> lk(lock);
            if (excluded.count(pid)) {
                break;
            }
        }
        if (!can_trace(ev.raw()) || !read_proc(pid, ev)) {
            break;
        }
        if (parse_commandline(ev) == ALWAYS_EXCLUDE) {
            exclude_pid(pid);
            break;
        }
        exclude_pid(pid);
        callback(pid);
        break;
    }
    }
}

} // namespace bncl::daemon
