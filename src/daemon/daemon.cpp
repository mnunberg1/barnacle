// SPDX-License-Identifier: GPL-2.0
#include "daemon/daemon.h"

#include "ertl/attach.h"
#include "kagent.skel.h"

#include <arpa/inet.h>
#include <atomic>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <cerrno>
#include <climits>
#include <csignal>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <event2/event.h>
#include <event2/http.h>
#include <fcntl.h>
#include <format>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <thread>
#include <time.h>
#include <unistd.h>
#include <valkey/adapters/libevent.h>
#include <valkey/async.h>
#include <valkey/valkey.h>

namespace bncl::daemon {

namespace {

/** Replies to an agent are small; an agent that cannot take one is gone. */
constexpr int SEND_TMO_MS = 1000;

uint64_t
now_ms() {
    timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000 + static_cast<uint64_t>(ts.tv_nsec) / 1000000;
}

uint32_t
now_s() {
    return static_cast<uint32_t>(now_ms() / 1000);
}

int
sys_pidfd_open(int pid) {
    return static_cast<int>(syscall(SYS_pidfd_open, pid, 0));
}

int
sys_pidfd_getfd(int pidfd, int fd) {
    return static_cast<int>(syscall(SYS_pidfd_getfd, pidfd, fd, 0));
}

bool
send_all(int fd, const uint8_t* p, size_t n) {
    while (n) {
        ssize_t k = send(fd, p, n, MSG_NOSIGNAL);
        if (k < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN) {
                pollfd pfd = {fd, POLLOUT, 0};
                if (poll(&pfd, 1, 1000) <= 0) {
                    return false;
                }
                continue;
            }
            return false;
        }
        p += k;
        n -= static_cast<size_t>(k);
    }
    return true;
}

int
cb_reap_client(void* ctx, void* data, size_t len) {
    if (len >= sizeof(bncl_reapq_msg)) {
        static_cast<Daemon*>(ctx)->on_reap_client(static_cast<bncl_reapq_msg*>(data)->dpipe_id);
    }
    return 0;
}

int
cb_reap_daemon(void* ctx, void* data, size_t len) {
    if (len >= sizeof(bncl_reapq_msg)) {
        static_cast<Daemon*>(ctx)->on_reap_daemon(static_cast<bncl_reapq_msg*>(data)->dpipe_id);
    }
    return 0;
}

int
cb_reconn(void* ctx, void* data, size_t len) {
    if (len >= sizeof(bncl_agent_reconn_queue_msg)) {
        static_cast<Daemon*>(ctx)->handle_reconnect(
            *static_cast<bncl_agent_reconn_queue_msg*>(data));
    }
    return 0;
}

} // namespace

/* --- DPipePool ------------------------------------------------------------- */

bool
DPipePool::make(uint32_t id) {
    sockaddr_in addr{};
    socklen_t alen = sizeof(addr);
    DaemonDPipe& d = dpipes[id];
    int one = 1;
    timeval tv = {1, 0};

    if (getsockname(listen_fd, reinterpret_cast<sockaddr*>(&addr), &alen)) {
        return false;
    }
    int cfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (cfd < 0 || connect(cfd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr))) {
        return false;
    }
    int sfd = accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
    if (sfd < 0) {
        close(cfd);
        return false;
    }
    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    setsockopt(sfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    setsockopt(sfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    d.daemon_fd = sfd;
    d.client_fd = cfd;

    uint64_t v = static_cast<uint64_t>(sfd);
    if (bpf_map_update_elem(maps.smap_daemon, &id, &v, BPF_ANY)) {
        fprintf(stderr, "dpipe %u: smap_daemon: %s\n", id, strerror(errno));
        return false;
    }
    bncl_daemon_dpinfo di = {id};
    if (bpf_map_update_elem(maps.dpinfo, &sfd, &di, BPF_ANY)) {
        fprintf(stderr, "dpipe %u: dpinfo: %s\n", id, strerror(errno));
        return false;
    }
    return true;
}

void
DPipePool::push_free(uint32_t id) {
    DPipeFreelist::push(arena->freelist, id);
}

bool
DPipePool::init(bncl_arena* a, const DPipeMaps& m, size_t count, bool recover) {
    sockaddr_in addr{};

    arena = a;
    maps = m;
    if (count > BNCL_DPIPE_MAX) {
        count = BNCL_DPIPE_MAX;
    }
    listen_fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (listen_fd < 0 || bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) ||
        listen(listen_fd, 128)) {
        fprintf(stderr, "dpipe: listener: %s\n", strerror(errno));
        return false;
    }
    dpipes.resize(count);
    DPipeFreelist::init(arena->freelist);
    for (uint32_t ii = 0; ii < count; ii++) {
        if (!recover) {
            arena->dpipes[ii].state = BNCL_DPIPE_FREE;
        }
        if (!make(ii)) {
            return false;
        }
    }
    for (uint32_t ii = 0; ii < count; ii++) {
        if (arena->dpipes[ii].state.load(std::memory_order_acquire) == BNCL_DPIPE_FREE) {
            push_free(ii);
        }
    }
    return true;
}

uint32_t
DPipePool::lease(int fd) {
    uint32_t id = DPipeFreelist::pop(arena->freelist);
    if (id == BNCL_DPIPE_NONE) {
        return BNCL_DPIPE_NONE;
    }
    DaemonDPipe& d = dpipes[id];

    arena->dpipes[id].state.store(BNCL_DPIPE_BUSY, std::memory_order_release);
    bncl_skinfo si = {id};
    uint64_t v = static_cast<uint64_t>(fd);
    if (bpf_map_update_elem(maps.skinfo, &fd, &si, BPF_ANY) ||
        bpf_map_update_elem(maps.smap_agent, &id, &v, BPF_ANY)) {
        fprintf(stderr, "dpipe %u: splice failed: %s\n", id, strerror(errno));
        bpf_map_delete_elem(maps.skinfo, &fd);
        arena->dpipes[id].state.store(BNCL_DPIPE_FREE, std::memory_order_release);
        push_free(id);
        return BNCL_DPIPE_NONE;
    }
    d.gen++;
    d.rbuf.clear();
    return id;
}

void
DPipePool::reap_client(uint32_t id) {
    if (id >= dpipes.size()) {
        return;
    }
    uint32_t st = arena->dpipes[id].state.load(std::memory_order_acquire);
    if (st == BNCL_DPIPE_FREE || st == BNCL_DPIPE_BUSY) {
        return;
    }
    DaemonDPipe& d = dpipes[id];
    bpf_map_delete_elem(maps.smap_agent, &id);
    uint8_t junk[4096];
    while (recv(d.daemon_fd, junk, sizeof(junk), MSG_DONTWAIT) > 0) {
    }
    d.gen++;
    d.rbuf.clear();
    arena->dpipes[id].state.store(BNCL_DPIPE_FREE, std::memory_order_release);
    push_free(id);
}

void
DPipePool::reap_daemon(uint32_t id) {
    if (id >= dpipes.size()) {
        return;
    }
    if (arena->dpipes[id].state.load(std::memory_order_acquire) != BNCL_DPIPE_REAP_DAEMON) {
        return;
    }
    uint8_t b = 0;
    send(dpipes[id].daemon_fd, &b, 1, MSG_NOSIGNAL | MSG_DONTWAIT);
}

DaemonDPipe*
DPipePool::by_id(uint32_t id) {
    if (id >= dpipes.size()) {
        return nullptr;
    }
    return &dpipes[id];
}

uint32_t
DPipePool::free_count() const {
    if (!arena) {
        return 0;
    }
    return static_cast<uint32_t>(DPipeFreelist::size(arena->freelist));
}

/* --- StatementCacheWaitQueue ----------------------------------------------- */

void
StatementCacheWaitQueue::add_waiter(bncl_arptr stmt, uint32_t dpipe_id, uint64_t deadline) {
    by_deadline.emplace(deadline, Waiter{stmt, dpipe_id});
}

void
StatementCacheWaitQueue::pop_waiters(bncl_arptr stmt, std::vector<uint32_t>& dpipes) {
    for (auto it = by_deadline.begin(); it != by_deadline.end();) {
        if (it->second.stmt == stmt) {
            dpipes.push_back(it->second.dpipe_id);
            it = by_deadline.erase(it);
        } else {
            ++it;
        }
    }
}

void
StatementCacheWaitQueue::clear_conn(uint32_t dpipe_id) {
    for (auto it = by_deadline.begin(); it != by_deadline.end();) {
        if (it->second.dpipe_id == dpipe_id) {
            it = by_deadline.erase(it);
        } else {
            ++it;
        }
    }
}

uint64_t
StatementCacheWaitQueue::get_deadline() const {
    if (by_deadline.empty()) {
        return 0;
    }
    return by_deadline.begin()->first;
}

void
StatementCacheWaitQueue::pop_expired(uint64_t now, std::vector<uint32_t>& dpipes) {
    while (!by_deadline.empty() && by_deadline.begin()->first <= now) {
        dpipes.push_back(by_deadline.begin()->second.dpipe_id);
        by_deadline.erase(by_deadline.begin());
    }
}

/* --- ValkeyCache ----------------------------------------------------------- */

namespace {

ValkeyCache*
vk(const valkeyAsyncContext* c) {
    return static_cast<ValkeyCache*>(c->data);
}

void
vk_connect(valkeyAsyncContext* c, int status) {
    vk(c)->on_connect(status);
}

void
vk_disconnect(const valkeyAsyncContext* c, int) {
    vk(c)->on_disconnect();
}

void
vk_get(valkeyAsyncContext*, void* r, void* priv) {
    auto* fn = static_cast<ValkeyCache::GetFn*>(priv);
    auto* rep = static_cast<valkeyReply*>(r);
    if (!rep) {
        (*fn)(BNCL_STATUS_ERROR, nullptr, 0);
    } else if (rep->type == VALKEY_REPLY_STRING) {
        (*fn)(BNCL_STATUS_OK, reinterpret_cast<const uint8_t*>(rep->str), rep->len);
    } else if (rep->type == VALKEY_REPLY_NIL) {
        (*fn)(BNCL_STATUS_NOT_FOUND, nullptr, 0);
    } else {
        (*fn)(BNCL_STATUS_ERROR, nullptr, 0);
    }
    delete fn;
}

} // namespace

bool
ValkeyCache::open(const bncl::Config& c, event_base* b) {
    std::string_view u = c.valkey_uri;
    base = b;
    db = c.valkey_db;

    size_t scheme = u.find("://");
    if (scheme != std::string_view::npos) {
        if (u.substr(0, scheme) == "valkeys") {
            fprintf(stderr, "valkey: TLS (valkeys://) is not supported in this build\n");
            return false;
        }
        u = u.substr(scheme + 3);
    }
    size_t at = u.rfind('@');
    if (at != std::string_view::npos) {
        std::string_view cred = u.substr(0, at);
        size_t colon = cred.find(':');
        if (colon == std::string_view::npos) {
            pass = std::string(cred);
        } else {
            user = std::string(cred.substr(0, colon));
            pass = std::string(cred.substr(colon + 1));
        }
        u = u.substr(at + 1);
    }
    size_t colon = u.rfind(':');
    if (colon != std::string_view::npos) {
        host = std::string(u.substr(0, colon));
        port = atoi(std::string(u.substr(colon + 1)).c_str());
    } else {
        host = std::string(u);
    }
    if (host.empty()) {
        host = "localhost";
    }
    connect();
    return true;
}

bool
ValkeyCache::connect() {
    std::string ip = host;
    addrinfo hints = {};
    addrinfo* res = nullptr;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host.c_str(), nullptr, &hints, &res) == 0 && res) {
        char buf[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &reinterpret_cast<sockaddr_in*>(res->ai_addr)->sin_addr, buf,
                  sizeof(buf));
        ip = buf;
        freeaddrinfo(res);
    }
    ac = valkeyAsyncConnect(ip.c_str(), port);
    if (!ac) {
        return false;
    }
    if (ac->err) {
        fprintf(stderr, "valkey: %s\n", ac->errstr);
        valkeyAsyncFree(ac);
        ac = nullptr;
        return false;
    }
    ac->data = this;
    valkeyLibeventAttach(ac, base);
    valkeyAsyncSetConnectCallback(ac, vk_connect);
    valkeyAsyncSetDisconnectCallback(ac, vk_disconnect);
    return true;
}

void
ValkeyCache::close() {
    if (ac) {
        valkeyAsyncFree(ac);
        ac = nullptr;
    }
}

void
ValkeyCache::tick() {
    if (!ac) {
        connect();
    }
}

void
ValkeyCache::on_connect(int status) {
    if (status != VALKEY_OK) {
        fprintf(stderr, "valkey: cannot connect to %s:%d\n", host.c_str(), port);
        up = false;
        ac = nullptr;
        return;
    }
    up = true;
    fprintf(stderr, "valkey: connected to %s:%d\n", host.c_str(), port);
    if (!pass.empty()) {
        if (user.empty()) {
            valkeyAsyncCommand(ac, nullptr, nullptr, "AUTH %s", pass.c_str());
        } else {
            valkeyAsyncCommand(ac, nullptr, nullptr, "AUTH %s %s", user.c_str(), pass.c_str());
        }
    }
    if (db) {
        valkeyAsyncCommand(ac, nullptr, nullptr, "SELECT %d", db);
    }
}

void
ValkeyCache::on_disconnect() {
    up = false;
    ac = nullptr;
}

void
ValkeyCache::get(std::string_view key, GetFn done) {
    if (!ac || !up) {
        done(BNCL_STATUS_ERROR, nullptr, 0);
        return;
    }
    auto* fn = new GetFn(std::move(done));
    const char* argv[] = {"GET", key.data()};
    size_t lens[] = {3, key.size()};
    if (valkeyAsyncCommandArgv(ac, vk_get, fn, 2, argv, lens) != VALKEY_OK) {
        (*fn)(BNCL_STATUS_ERROR, nullptr, 0);
        delete fn;
    }
}

void
ValkeyCache::put(std::string_view key, const uint8_t* data, size_t len, uint32_t ttl_s) {
    if (!ac || !up) {
        return;
    }
    std::string ttl = std::to_string(ttl_s);
    const char* argv[] = {"SET", key.data(), reinterpret_cast<const char*>(data), "EX",
                          ttl.c_str()};
    size_t lens[] = {3, key.size(), len, 2, ttl.size()};
    valkeyAsyncCommandArgv(ac, nullptr, nullptr, 5, argv, lens);
}

/* --- event loop ------------------------------------------------------------ */

namespace {

void
ev_dpipe(evutil_socket_t, short, void* arg) {
    auto* p = static_cast<std::pair<Daemon*, uint32_t>*>(arg);
    p->first->on_dpipe(p->second);
}

void
ev_agent(evutil_socket_t, short, void* arg) {
    auto* a = static_cast<AgentConn*>(arg);
    Daemon* d = a->daemon;
    int chan = a->chan;
    if (!d->on_control(*a)) {
        fprintf(stderr, "daemon: agent pid %d disconnected\n", a->pid);
        d->drop_agent(chan);
    }
}

void
ev_ring(evutil_socket_t, short, void* arg) {
    static_cast<Daemon*>(arg)->on_ring();
}

void
ev_wake(evutil_socket_t, short, void* arg) {
    static_cast<Daemon*>(arg)->on_wake();
}

void
ev_tick(evutil_socket_t, short, void* arg) {
    static_cast<Daemon*>(arg)->on_tick();
}

void
ev_wait(evutil_socket_t, short, void* arg) {
    static_cast<Daemon*>(arg)->on_wait_timer();
}

void
ev_admin_stop(evutil_socket_t, short, void* arg) {
    static_cast<Daemon*>(arg)->on_admin_stop();
}

void
ev_signal(evutil_socket_t, short, void* arg) {
    static_cast<Daemon*>(arg)->stop();
}

} // namespace

void
Daemon::watch_agent(AgentConn& a) {
    a.daemon = this;
    a.ev = event_new(base, a.chan, EV_READ | EV_PERSIST, ev_agent, &a);
    event_add(a.ev, nullptr);
}

void
Daemon::arm_wait_timer() {
    uint64_t dl = waitq.get_deadline();
    if (!dl) {
        return;
    }
    uint64_t now = now_ms();
    uint64_t ms = 0;
    if (dl > now) {
        ms = dl - now;
    }
    timeval tv = {static_cast<time_t>(ms / 1000), static_cast<suseconds_t>((ms % 1000) * 1000)};
    evtimer_add(wait_ev, &tv);
}

void
Daemon::on_wait_timer() {
    std::vector<uint32_t> expired;
    waitq.pop_expired(now_ms(), expired);
    for (uint32_t id : expired) {
        reply_dpipe(id, pool.dpipes[id].gen, BNCL_STATUS_NOT_FOUND, nullptr, 0);
    }
    arm_wait_timer();
}

void
Daemon::on_tick() {
    std::vector<bncl_arptr> freed;
    cache.tick();
    lookup.gc(freed);
    for (bncl_arptr blk : freed) {
        sdata.erase(blk);
    }
    dstatus.sample_cpu();
}

void
Daemon::on_ring() {
    ring_buffer__consume(rings);
}

void
Daemon::on_wake() {
    uint64_t v;
    (void)!read(evfd, &v, sizeof(v));
    finish_attach();
    run_loop_calls();
}

void
Daemon::run_loop_calls() {
    std::vector<LoopCall> calls;
    {
        std::lock_guard<std::mutex> lk(qlock);
        calls.swap(loop_calls);
    }
    for (LoopCall& c : calls) {
        (*c.fn)();
        c.done->set_value(true);
    }
}

void
Daemon::stop() {
    event_base_loopbreak(base);
}

int
Daemon::run() {
    int rv = 0;
    std::vector<LoopCall> calls;

    admin_thr = std::thread([this] { event_base_dispatch(admin_base); });
    if (event_base_dispatch(base) < 0) {
        rv = 1;
    }
    {
        std::lock_guard<std::mutex> lk(qlock);
        loop_gone = true;
        calls.swap(loop_calls);
    }
    for (LoopCall& c : calls) {
        c.done->set_value(false);
    }
    uint64_t one = 1;
    (void)!write(admin_stop_fd, &one, sizeof(one));
    admin_thr.join();
    return rv;
}

/* --- Daemon: setup --------------------------------------------------------- */

bool
Daemon::load_bpf() {
    const size_t arena_len = static_cast<size_t>(BNCL_ARENA_PAGES) * 4096;
    void* va = reinterpret_cast<void*>(static_cast<uintptr_t>(BNCL_ARENA_VA));

    struct stat ns = {};
    LIBBPF_OPTS(bpf_object_open_opts, oo, .pin_root_path = BNCL_PIN_DIR);
    skel = kagent_bpf__open_opts(&oo);
    if (!skel) {
        fprintf(stderr, "daemon: cannot open BPF object\n");
        return false;
    }
    if (stat("/proc/self/ns/pid", &ns) != 0) {
        fprintf(stderr, "daemon: cannot stat /proc/self/ns/pid\n");
        return false;
    }
    skel->rodata->bncl_pidns_ino = static_cast<uint32_t>(ns.st_ino);
    if (bpf_map__set_max_entries(skel->maps.bncl_proc_agentreg_map, cfg.pid_max) ||
        bpf_map__set_max_entries(skel->maps.bncl_agentid_pid_map, cfg.pid_max)) {
        fprintf(stderr, "daemon: cannot size the process maps\n");
        return false;
    }
    if (kagent_bpf__load(skel)) {
        fprintf(stderr, "daemon: cannot load BPF object: %s\n", strerror(errno));
        return false;
    }

    void* p = mmap(va, arena_len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED,
                   bpf_map__fd(skel->maps.bncl_arena), 0);
    if (p != va) {
        fprintf(stderr, "daemon: cannot map the arena: %s\n", strerror(errno));
        return false;
    }
    bpf_map_info info = {};
    uint32_t ilen = sizeof(info);
    if (bpf_map_get_info_by_fd(bpf_map__fd(skel->maps.bncl_arena), &info, &ilen) ||
        info.map_extra != BNCL_ARENA_VA) {
        fprintf(stderr, "daemon: arena is not at %#llx\n",
                static_cast<unsigned long long>(BNCL_ARENA_VA));
        return false;
    }
    shm = static_cast<bncl_arena*>(p);
    bncl_arenas_g.main_arena = p;
    return true;
}

bool
Daemon::attach_progs() {
    if (bpf_prog_attach(bpf_program__fd(skel->progs.bncl_c2d),
                        bpf_map__fd(skel->maps.bncl_smap_agent), BPF_SK_MSG_VERDICT, 0) ||
        bpf_prog_attach(bpf_program__fd(skel->progs.bncl_d2c),
                        bpf_map__fd(skel->maps.bncl_smap_daemon), BPF_SK_MSG_VERDICT, 0)) {
        fprintf(stderr, "daemon: sk_msg attach: %s\n", strerror(errno));
        return false;
    }

    int cg = open("/proc/1/root/sys/fs/cgroup", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (cg < 0) {
        cg = open("/sys/fs/cgroup", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    }
    if (cg < 0) {
        fprintf(stderr, "daemon: no cgroup2 root\n");
        return false;
    }

    struct Prog {
        bpf_program* prog;
        const char* name;
        bool cgroup;
    } progs[] = {
        {skel->progs.bncl_setsockopt, "setsockopt", true},
        {skel->progs.bncl_getsockopt, "getsockopt", true},
        {skel->progs.bncl_sockops, "sockops", true},
        {skel->progs.bncl_sock_release, "sock_release", true},
        {skel->progs.bncl_exit, "exit", false},
    };
    for (Prog& pr : progs) {
        std::string pin = std::string(BNCL_PIN_DIR) + "/link_" + pr.name;
        bpf_link* l;
        unlink(pin.c_str());
        if (pr.cgroup) {
            l = bpf_program__attach_cgroup(pr.prog, cg);
        } else {
            l = bpf_program__attach(pr.prog);
        }
        if (!l) {
            fprintf(stderr, "daemon: attach %s: %s\n", pr.name, strerror(errno));
            close(cg);
            return false;
        }
        if (bpf_link__pin(l, pin.c_str())) {
            fprintf(stderr, "daemon: pin %s: %s\n", pr.name, strerror(errno));
        }
    }
    close(cg);
    return true;
}

bool
Daemon::publish_stmts(std::string& err) {
    if (!lookup.begin(static_cast<unsigned>(stmts.size()))) {
        err = "the previous statement list is still in use";
        return false;
    }
    for (const bncl::StatementConfig& st : stmts) {
        std::string why;
        if (!lookup.add(st, why)) {
            fprintf(stderr, "daemon: statement %s skipped: %s\n", st.name.c_str(), why.c_str());
        }
    }
    lookup.publish();
    return true;
}

bool
Daemon::reload(std::string& err) {
    bncl::Config c;
    std::vector<bncl::StatementConfig> l;
    config_defaults(c);
    if (!config_load(conf_path, c, err)) {
        return false;
    }
    if (!bncl::statements_load(c.statement_match_path, l, err)) {
        return false;
    }
    std::swap(stmts, l);
    if (!publish_stmts(err)) {
        std::swap(stmts, l);
        return false;
    }
    monitor.reset();
    cfg = c;
    shm->cfg = cfg.shared;
    if (monitor_on) {
        monitor = std::make_unique<Monitor>(cfg, [this](pid_t pid) {
            std::lock_guard<std::mutex> lk(qlock);
            monitor_pids.push_back(pid);
            uint64_t one = 1;
            (void)!write(evfd, &one, sizeof(one));
        });
    }
    fprintf(stderr, "daemon: %zu statement(s)\n", stmts.size());
    return true;
}

bool
Daemon::init(const std::string& path, bool mon) {
    std::string err;
    char exe[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);

    conf_path = path;
    monitor_on = mon;
    if (n > 0) {
        exe[n] = 0;
        bindir = exe;
        bindir = bindir.substr(0, bindir.rfind('/'));
    }

    config_defaults(cfg);
    if (!config_load(conf_path, cfg, err)) {
        fprintf(stderr, "daemon: %s\n", err.c_str());
        return false;
    }
    if (!bncl::statements_load(cfg.statement_match_path, stmts, err)) {
        fprintf(stderr, "daemon: %s (no statements)\n", err.c_str());
    }

    mkdir(BNCL_RUN_DIR, 0755);
    mkdir(BNCL_PIN_DIR, 0700);

    rlimit rl{};
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0) {
        rl.rlim_cur = rl.rlim_max;
        setrlimit(RLIMIT_NOFILE, &rl);
    }

    signal(SIGPIPE, SIG_IGN);
    base = event_base_new();
    if (!base) {
        return false;
    }
    sig_evs[0] = evsignal_new(base, SIGTERM, ev_signal, this);
    sig_evs[1] = evsignal_new(base, SIGINT, ev_signal, this);
    event_add(sig_evs[0], nullptr);
    event_add(sig_evs[1], nullptr);
    evfd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    wake_ev = event_new(base, evfd, EV_READ | EV_PERSIST, ev_wake, this);
    event_add(wake_ev, nullptr);
    wait_ev = evtimer_new(base, ev_wait, this);
    tick_ev = event_new(base, -1, EV_PERSIST, ev_tick, this);
    timeval second = {1, 0};
    event_add(tick_ev, &second);

    if (!load_bpf() || !attach_progs()) {
        return false;
    }
    bool recover = DPipeFreelist::size(shm->freelist) != 0;
    if (!recover) {
        bncl::mysql::arena_heap_init(*shm);
    }
    lookup = bncl::mysql::SqlStatementLookup(shm);
    shm->cfg = cfg.shared;

    DPipeMaps m;
    m.smap_daemon = bpf_map__fd(skel->maps.bncl_smap_daemon);
    m.smap_agent = bpf_map__fd(skel->maps.bncl_smap_agent);
    m.skinfo = bpf_map__fd(skel->maps.bncl_map_skinfo);
    m.dpinfo = bpf_map__fd(skel->maps.bncl_map_dpinfo);
    if (!pool.init(shm, m, cfg.shared.dpipes_max, recover)) {
        return false;
    }
    dpipe_args.resize(pool.dpipes.size());
    for (uint32_t ii = 0; ii < pool.dpipes.size(); ii++) {
        dpipe_args[ii] = {this, ii};
        event* e = event_new(base, pool.dpipes[ii].daemon_fd, EV_READ | EV_PERSIST, ev_dpipe,
                             &dpipe_args[ii]);
        event_add(e, nullptr);
        dpipe_evs.push_back(e);
    }
    if (!publish_stmts(err)) {
        fprintf(stderr, "daemon: %s\n", err.c_str());
    }

    rings =
        ring_buffer__new(bpf_map__fd(skel->maps.bncl_reapq_client), cb_reap_client, this, nullptr);
    if (!rings ||
        ring_buffer__add(rings, bpf_map__fd(skel->maps.bncl_reapq_daemon), cb_reap_daemon, this) ||
        ring_buffer__add(rings, bpf_map__fd(skel->maps.bncl_agent_reconn_queue), cb_reconn, this)) {
        fprintf(stderr, "daemon: cannot open queues\n");
        return false;
    }
    ring_ev = event_new(base, ring_buffer__epoll_fd(rings), EV_READ | EV_PERSIST, ev_ring, this);
    event_add(ring_ev, nullptr);

    if (!cache.open(cfg, base)) {
        return false;
    }

    admin_base = event_base_new();
    admin_stop_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (!admin_base || admin_stop_fd < 0) {
        return false;
    }
    admin_stop_ev = event_new(admin_base, admin_stop_fd, EV_READ, ev_admin_stop, this);
    event_add(admin_stop_ev, nullptr);
    if (!open_admin() || !open_http()) {
        return false;
    }

    FILE* pf = fopen(BNCL_RUN_DIR "/daemon.pid", "w");
    if (pf) {
        fprintf(pf, "%d\n", getpid());
        fclose(pf);
    }

    if (recover) {
        sweep();
    }
    ring_buffer__consume(rings);

    if (monitor_on) {
        monitor = std::make_unique<Monitor>(cfg, [this](pid_t pid) {
            std::lock_guard<std::mutex> lk(qlock);
            monitor_pids.push_back(pid);
            uint64_t one = 1;
            (void)!write(evfd, &one, sizeof(one));
        });
    }
    const char* rec = "";
    if (recover) {
        rec = ", recovered";
    }
    fprintf(stderr, "daemon: ready, %zu dpipes, %zu statement(s)%s\n", pool.dpipes.size(),
            stmts.size(), rec);
    return true;
}

void
Daemon::sweep() {
    for (uint32_t ii = 0; ii < pool.dpipes.size(); ii++) {
        uint32_t st = shm->dpipes[ii].state.load(std::memory_order_acquire);
        if (st == BNCL_DPIPE_BUSY) {
            shm->dpipes[ii].state.store(BNCL_DPIPE_REAP_DAEMON, std::memory_order_release);
            st = BNCL_DPIPE_REAP_DAEMON;
        }
        if (st == BNCL_DPIPE_REAP_CLIENT) {
            pool.reap_client(ii);
        } else if (st == BNCL_DPIPE_REAP_DAEMON) {
            pool.reap_daemon(ii);
        }
    }
}

void
Daemon::shutdown() {
    monitor.reset();
    cache.close();
    if (admin_fd >= 0) {
        close(admin_fd);
        unlink(BNCL_ADMIN_SOCK);
    }
    if (http) {
        evhttp_free(http);
        http = nullptr;
    }
    if (admin_ev) {
        event_free(admin_ev);
        admin_ev = nullptr;
    }
    if (admin_stop_ev) {
        event_free(admin_stop_ev);
        admin_stop_ev = nullptr;
    }
    if (admin_base) {
        event_base_free(admin_base);
        admin_base = nullptr;
    }
    if (admin_stop_fd >= 0) {
        close(admin_stop_fd);
        admin_stop_fd = -1;
    }
    if (base) {
        event_base_free(base);
        base = nullptr;
    }
    unlink(BNCL_RUN_DIR "/daemon.pid");
}

/* --- Daemon: agents -------------------------------------------------------- */

bool
Daemon::attach_to_client(int pid, int afd) {
    int pfd = bpf_map__fd(skel->maps.bncl_proc_agentreg_map);
    uint32_t key = static_cast<uint32_t>(pid);
    uint64_t reg = BNCL_AGENT_REG_PLACEHOLDER;

    if (pid <= 0 || pid == getpid()) {
        reply_admin(afd, "error: bad pid\n");
        return false;
    }
    if (bpf_map_update_elem(pfd, &key, &reg, BPF_NOEXIST)) {
        if (errno == EEXIST) {
            reply_admin(afd, "already attached\n");
        } else {
            reply_admin(afd, "error: process map full\n");
        }
        return false;
    }

    std::string lib = bindir + "/libbnclattach.so";
    std::string so = bindir + "/libbnclagent.so";
    std::thread([this, pid, afd, lib, so] {
        AttachResult r;
        r.pid = pid;
        r.admin_fd = afd;
        void* h = dlopen(lib.c_str(), RTLD_NOW);
        int (*fn)(int, const char*, int*, unsigned long*) = nullptr;
        if (h) {
            fn = reinterpret_cast<int (*)(int, const char*, int*, unsigned long*)>(
                dlsym(h, "bncl_attach_agent"));
        }
        if (!fn) {
            fprintf(stderr, "daemon: cannot load %s: %s\n", lib.c_str(), dlerror());
        } else if (fn(pid, so.c_str(), &r.chan, &r.ctrl_addr) != 0) {
            r.chan = -1;
        }
        std::lock_guard<std::mutex> lk(qlock);
        attached.push_back(r);
        uint64_t one = 1;
        (void)!write(evfd, &one, sizeof(one));
    }).detach();
    return true;
}

void
Daemon::finish_attach() {
    std::vector<AttachResult> done;
    std::vector<int> pids;
    {
        std::lock_guard<std::mutex> lk(qlock);
        done.swap(attached);
        pids.swap(monitor_pids);
    }
    for (int pid : pids) {
        attach_to_client(pid, -1);
    }
    for (AttachResult& r : done) {
        char msg[128];
        if (r.chan < 0) {
            uint32_t key = static_cast<uint32_t>(r.pid);
            bpf_map_delete_elem(bpf_map__fd(skel->maps.bncl_proc_agentreg_map), &key);
            fprintf(stderr, "daemon: attach to %d failed\n", r.pid);
            snprintf(msg, sizeof(msg), "error: attach to %d failed\n", r.pid);
            reply_admin(r.admin_fd, msg);
            continue;
        }
        AgentConn& a = agents[r.chan];
        a.chan = r.chan;
        a.pid = r.pid;
        a.ctrl_addr = r.ctrl_addr;
        watch_agent(a);
        if (monitor) {
            monitor->exclude_pid(r.pid);
        }
        fprintf(stderr, "daemon: attached to %d\n", r.pid);
        snprintf(msg, sizeof(msg), "attached %d\n", r.pid);
        reply_admin(r.admin_fd, msg);
    }
}

void
Daemon::handle_reconnect(const bncl_agent_reconn_queue_msg& m) {
    bncl_agentid aid = m.agentid;
    uint32_t pid = 0;
    if (bpf_map_lookup_elem(bpf_map__fd(skel->maps.bncl_agentid_pid_map), &aid, &pid)) {
        return;
    }
    int pfd = sys_pidfd_open(static_cast<int>(pid));
    if (pfd < 0) {
        return;
    }
    int fd = sys_pidfd_getfd(pfd, m.pipe_fd);
    close(pfd);
    if (fd < 0) {
        return;
    }
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    AgentConn& a = agents[fd];
    a.chan = fd;
    a.pid = static_cast<int>(pid);
    a.reconnecting = true;
    watch_agent(a);
    if (monitor) {
        monitor->exclude_pid(a.pid);
    }
    fprintf(stderr, "daemon: agent %u (pid %u) reconnected\n", aid, pid);
}

void
Daemon::drop_agent(int chan) {
    auto it = agents.find(chan);
    if (it == agents.end()) {
        return;
    }
    for (int fd : it->second.fds) {
        close(fd);
    }
    if (it->second.ev) {
        event_free(it->second.ev);
    }
    close(chan);
    agents.erase(it);
}

bool
Daemon::on_control(AgentConn& a) {
    uint8_t buf[65536];
    int fds[8];
    size_t nfds = 8;
    ssize_t n = bncl_fd_recv(a.chan, buf, sizeof(buf), fds, &nfds, 0);
    if (n <= 0) {
        for (size_t ii = 0; ii < nfds; ii++) {
            close(fds[ii]);
        }
        return n < 0 && (errno == EAGAIN || errno == ETIMEDOUT);
    }
    for (size_t ii = 0; ii < nfds; ii++) {
        a.fds.push_back(fds[ii]);
    }
    const uint8_t* p = buf;
    const uint8_t* end = buf + n;
    std::vector<uint8_t> out;

    while (p < end) {
        if (!a.have_op) {
            if (bncl::proto::parse_op(p, end, a.op) == bncl::proto::Rc::BAD) {
                return false;
            }
            a.have_op = true;
            a.put = bncl::proto::CachePutReq();
            if (a.reconnecting && a.op != BNCL_OP_RECONNECT) {
                return false;
            }
            a.reconnecting = false;
        }
        out.clear();
        switch (a.op) {
        case BNCL_OP_HELLO: {
            bncl_fdtype types[] = {BNCL_FD_ARENA, BNCL_FD_RECONNECT_QUEUE};
            int sfds[] = {bpf_map__fd(skel->maps.bncl_arena),
                          bpf_map__fd(skel->maps.bncl_agent_reconn_queue)};
            bncl::proto::enc_hello_resp(types, 2, out);
            bncl_fd_send(a.chan, out.data(), out.size(), sfds, 2, SEND_TMO_MS);
            a.have_op = false;
            break;
        }
        case BNCL_OP_SPLICE: {
            uint32_t id = BNCL_DPIPE_NONE;
            int fd = -1;
            if (!a.fds.empty()) {
                fd = a.fds.front();
                a.fds.pop_front();
                id = pool.lease(fd);
            }
            if (id == BNCL_DPIPE_NONE) {
                bncl::proto::enc_splice_resp(BNCL_STATUS_NOT_FOUND, 0, out);
            } else {
                bncl::proto::enc_splice_resp(BNCL_STATUS_OK, id, out);
            }
            if (bncl_fd_send(a.chan, out.data(), out.size(), nullptr, 0, SEND_TMO_MS) != 0 &&
                id != BNCL_DPIPE_NONE) {
                /* the agent gave up waiting; it must not stay spliced */
                bpf_map_delete_elem(bpf_map__fd(skel->maps.bncl_map_skinfo), &fd);
                shm->dpipes[id].state.store(BNCL_DPIPE_REAP_CLIENT, std::memory_order_release);
                on_reap_client(id);
            }
            if (fd >= 0) {
                close(fd);
            }
            a.have_op = false;
            break;
        }
        case BNCL_OP_RECONNECT:
            bncl::proto::enc_reconnect_resp(BNCL_STATUS_OK, out);
            bncl_fd_send(a.chan, out.data(), out.size(), nullptr, 0, SEND_TMO_MS);
            a.have_op = false;
            break;
        case BNCL_OP_CACHE_PUT: {
            bncl::proto::Rc rc = a.put.feed(p, end);
            if (rc == bncl::proto::Rc::BAD) {
                return false;
            }
            if (rc == bncl::proto::Rc::DONE) {
                cache_put(a.put.stmt, a.put.opts.error, a.put.data.data(), a.put.data.size());
                a.have_op = false;
            }
            break;
        }
        default:
            return false;
        }
    }
    return true;
}

/* --- Daemon: cache --------------------------------------------------------- */

bncl_stmt*
Daemon::stmt_at(bncl_arptr off) const {
    if (off < sizeof(bncl_arena) || off % BNCL_ALLOC_ALIGN != 0 ||
        off > BNCL_ARENA_PAGES * 4096ull - sizeof(bncl_stmt)) {
        return nullptr;
    }
    bncl_stmt* st = bncl::mysql::StmtPtr(off);
    if ((st->flags & BNCL_STMT_F_MAP) || st->refcount.load(std::memory_order_acquire) == 0) {
        return nullptr;
    }
    return st;
}

const bncl::StatementConfig*
Daemon::stmt_cfg(const bncl_stmt& st) const {
    std::string_view name = bncl::mysql::stmt_name(st);
    for (const bncl::StatementConfig& c : stmts) {
        if (c.name == name) {
            return &c;
        }
    }
    return nullptr;
}

void
Daemon::stmt_key(const bncl_stmt& st, std::string& key) const {
    const bncl::StatementConfig* c = stmt_cfg(st);
    key.clear();
    if (c && !c->key.empty()) {
        key = c->key;
    } else if (c) {
        key = c->prefix + std::string(bncl::mysql::stmt_name(st));
    } else {
        key = "bncl:" + std::string(bncl::mysql::stmt_name(st));
    }
    if (!st.tmpl) {
        return;
    }
    /* an instance: append its placeholder values */
    const bncl_stmt& t = *static_cast<const bncl_stmt*>(st.tmpl);
    for (uint32_t ii = 0; ii < st.nslots; ii++) {
        if ((t.fixed >> ii) & 1) {
            continue;
        }
        key += ':';
        /* the first byte is the value's type */
        std::string_view v = bncl::mysql::stmt_val(st, ii);
        if (!v.empty()) {
            v.remove_prefix(1);
        }
        for (char ch : v) {
            if (ch == ':' || ch == '\\') {
                key += '\\';
            }
            key += ch;
        }
    }
    if (t.flags & BNCL_STMT_F_PARAM) {
        key += std::format(":{}:{}", st.limit_off, st.limit_cnt);
    }
}

void
Daemon::reply_dpipe(uint32_t id, uint32_t gen, bncl_status st, const uint8_t* data, size_t len) {
    DaemonDPipe* d = pool.by_id(id);
    if (!d || d->gen != gen ||
        shm->dpipes[id].state.load(std::memory_order_acquire) != BNCL_DPIPE_BUSY) {
        return;
    }
    std::vector<uint8_t> out;
    bncl::proto::enc_cache_get_resp(st, data, len, out);
    send_all(d->daemon_fd, out.data(), out.size());
}

namespace {

/** `local-copy` and `auto` keep a copy in the arena; `remote-only` does not. */
bool
keep_local(const bncl::StatementConfig* c) {
    return c && c->storage != bncl::Storage::REMOTE_ONLY;
}

} // namespace

void
Daemon::store_local(bncl_stmt& st, const uint8_t* data, size_t len) {
    std::vector<uint8_t>& d = sdata[bncl::mysql::StmtPtr::from(&st).offset()];
    if (keep_local(stmt_cfg(st))) {
        d.assign(data, data + len);
    } else {
        d.clear();
    }
    st.mtime.store(now_s(), std::memory_order_release);
    st.state.store(BNCL_STMT_CACHED, std::memory_order_release);
}

void
Daemon::cache_get(uint32_t id, bncl_arptr stmt, bool wait, uint32_t wait_s) {
    DaemonDPipe* d = pool.by_id(id);
    uint32_t gen = 0;
    if (d) {
        gen = d->gen;
    }
    bncl_stmt* st = stmt_at(stmt);

    if (!d) {
        return;
    }
    if (!st) {
        reply_dpipe(id, gen, BNCL_STATUS_ERROR, nullptr, 0);
        return;
    }
    uint32_t state = st->state.load(std::memory_order_acquire);
    uint32_t age = now_s() - st->mtime.load(std::memory_order_acquire);
    const std::vector<uint8_t>& sd = sdata[stmt];
    const bncl::StatementConfig* c = stmt_cfg(*st);
    if (keep_local(c) && state == BNCL_STMT_CACHED && !sd.empty() && age < c->expiration) {
        st->hits.fetch_add(1, std::memory_order_relaxed);
        reply_dpipe(id, gen, BNCL_STATUS_OK, sd.data(), sd.size());
        return;
    }
    if (wait && state == BNCL_STMT_PENDING) {
        waitq.add_waiter(stmt, id, now_ms() + static_cast<uint64_t>(wait_s) * 1000);
        arm_wait_timer();
        return;
    }
    std::string key;
    stmt_key(*st, key);
    cache.get(key, [this, id, gen, st](bncl_status s, const uint8_t* data, size_t len) {
        uint32_t cached = BNCL_STMT_CACHED;
        if (s == BNCL_STATUS_OK) {
            st->hits.fetch_add(1, std::memory_order_relaxed);
            store_local(*st, data, len);
        } else if (s == BNCL_STATUS_NOT_FOUND &&
                   st->state.compare_exchange_strong(cached, BNCL_STMT_UNCACHED,
                                                     std::memory_order_acq_rel)) {
            /* expired in Valkey: the next reader repopulates it */
            sdata.erase(bncl::mysql::StmtPtr::from(st).offset());
        }
        reply_dpipe(id, gen, s, data, len);
    });
}

void
Daemon::cache_put(bncl_arptr stmt, bool error, const uint8_t* data, size_t len) {
    bncl_stmt* st = stmt_at(stmt);
    std::vector<uint32_t> waiters;

    if (!st) {
        return;
    }
    waitq.pop_waiters(stmt, waiters);
    if (error) {
        st->mtime.store(now_s(), std::memory_order_release);
        uint32_t pending = BNCL_STMT_PENDING;
        st->state.compare_exchange_strong(pending, BNCL_STMT_UNCACHED, std::memory_order_acq_rel);
        for (uint32_t id : waiters) {
            reply_dpipe(id, pool.dpipes[id].gen, BNCL_STATUS_ERROR, nullptr, 0);
        }
        return;
    }
    store_local(*st, data, len);
    const bncl::StatementConfig* c = stmt_cfg(*st);
    uint32_t ttl = bncl::StatementConfig().expiration;
    if (c) {
        ttl = c->expiration;
    }
    std::string key;
    stmt_key(*st, key);
    cache.put(key, data, len, ttl);
    for (uint32_t id : waiters) {
        reply_dpipe(id, pool.dpipes[id].gen, BNCL_STATUS_OK, data, len);
    }
}

void
Daemon::on_dpipe(uint32_t id) {
    DaemonDPipe* d = pool.by_id(id);
    uint8_t buf[65536];

    if (!d) {
        return;
    }
    for (;;) {
        ssize_t n = recv(d->daemon_fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (n <= 0) {
            break;
        }
        d->rbuf.insert(d->rbuf.end(), buf, buf + n);
    }
    if (shm->dpipes[id].state.load(std::memory_order_acquire) != BNCL_DPIPE_BUSY) {
        d->rbuf.clear();
        return;
    }
    while (!d->rbuf.empty()) {
        const uint8_t* p = d->rbuf.data();
        const uint8_t* end = p + d->rbuf.size();
        bncl_op op;
        if (bncl::proto::parse_op(p, end, op) != bncl::proto::Rc::DONE) {
            d->rbuf.clear();
            return;
        }
        if (op == BNCL_OP_CACHE_GET) {
            bncl::proto::CacheGetReq g;
            bncl::proto::Rc rc = g.feed(p, end);
            if (rc == bncl::proto::Rc::NEED_MORE) {
                return;
            }
            if (rc == bncl::proto::Rc::BAD) {
                d->rbuf.clear();
                return;
            }
            d->rbuf.erase(d->rbuf.begin(), d->rbuf.begin() + (p - d->rbuf.data()));
            cache_get(id, g.stmt, g.opts.has_wait_pending, g.opts.wait_pending);
        } else if (op == BNCL_OP_CACHE_PUT) {
            bncl::proto::CachePutReq r;
            bncl::proto::Rc rc = r.feed(p, end);
            if (rc == bncl::proto::Rc::NEED_MORE) {
                return;
            }
            if (rc == bncl::proto::Rc::BAD) {
                d->rbuf.clear();
                return;
            }
            d->rbuf.erase(d->rbuf.begin(), d->rbuf.begin() + (p - d->rbuf.data()));
            cache_put(r.stmt, r.opts.error, r.data.data(), r.data.size());
        } else {
            d->rbuf.clear();
            return;
        }
    }
}

void
Daemon::on_reap_client(uint32_t id) {
    waitq.clear_conn(id);
    pool.reap_client(id);
}

void
Daemon::on_reap_daemon(uint32_t id) {
    pool.reap_daemon(id);
}

} // namespace bncl::daemon

int
main(int argc, char** argv) {
    const char* env = getenv("BARNACLE_CONF");
    std::string conf = "/etc/barnacle/barnacle.conf";
    if (env) {
        conf = env;
    }
    bool mon = true;

    auto nargs = static_cast<unsigned>(argc);
    for (unsigned ii = 1; ii < nargs; ii++) {
        std::string_view a = argv[ii];
        if (a == "-c" && ii + 1 < nargs) {
            conf = argv[++ii];
        } else if (a == "--monitor=off") {
            mon = false;
        } else if (a == "--monitor=on") {
            mon = true;
        } else {
            fprintf(stderr, "usage: bncl-daemon [-c conf] [--monitor=on|off]\n");
            return 2;
        }
    }
    bncl::daemon::Daemon d;
    if (!d.init(conf, mon)) {
        d.shutdown();
        return 1;
    }
    int rc = d.run();
    d.shutdown();
    return rc;
}
