/* SPDX-License-Identifier: GPL-2.0 */
#pragma once

/**
 * @file daemon.h
 * bncl-daemon: DPipe pool, cache, agent control channels, reap/reconnect
 * queues, and the admin socket and HTTP listener on their own thread.
 */

#include "common/defs.h"
#include "common/proto.h"
#include "config/config.h"
#include "daemon/monitor.h"
#include "daemon/status.h"
#include "kagent/kagent.h"
#include "mysql/lookup.h"

#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

struct event;
struct event_base;
struct evhttp;
struct evhttp_request;
struct kagent_bpf;
struct ring_buffer;
struct valkeyAsyncContext;

namespace bncl::daemon {

/** Daemon-private shadow of a DPipe; index is the DPipe id. */
struct DaemonDPipe {
    /** Daemon end; in bncl_smap_daemon. */
    int daemon_fd = -1;
    /** Inactive far end of the loopback connection. */
    int client_fd = -1;
    /** The agent's origin socket, via SCM_RIGHTS; closed once spliced. */
    int spliced_fd = -1;

    /** Bumped on every lease, so late cache replies can be discarded. */
    uint32_t gen = 0;
    /** Request bytes received on `daemon_fd`, not yet parsed. */
    std::vector<uint8_t> rbuf;
};

struct DPipeMaps {
    int smap_daemon = -1;
    int smap_agent = -1;
    int skinfo = -1;
    int dpinfo = -1;
};

/** The daemon's DPipes and the shared freelist. */
class DPipePool {
public:
    /**
     * Create `count` DPipes. With `recover`, the shared array is kept: FREE
     * ids go back on the freelist and the rest are left for the sweep.
     * @param a the mapped arena
     * @param m the maps the DPipes go in
     */
    bool
    init(bncl_arena* a, const DPipeMaps& m, size_t count, bool recover);

    /**
     * Pop the freelist tail, mark it BUSY, splice `fd`.
     * @return the id, or BNCL_DPIPE_NONE if the freelist is empty
     */
    uint32_t
    lease(int fd);

    /** Client reap: remove from bncl_smap_agent, FREE, back on the freelist. */
    void
    reap_client(uint32_t id);

    /** Daemon reap: write a byte if the DPipe is still REAP_DAEMON. */
    void
    reap_daemon(uint32_t id);

    /** @return DPipe `id`, or nullptr if out of range */
    DaemonDPipe*
    by_id(uint32_t id);

    uint32_t
    free_count() const;

    std::vector<DaemonDPipe> dpipes;

private:
    /** Connect DPipe `id`'s loopback pair and add it to the maps. */
    bool
    make(uint32_t id);
    void
    push_free(uint32_t id);

    bncl_arena* arena = nullptr;
    DPipeMaps maps;
    /** Loopback listener the DPipes are accepted from. */
    int listen_fd = -1;
};

/** DPipes waiting on a PENDING statement (CACHE_GET with wait_pending). */
class StatementCacheWaitQueue {
public:
    /** @param deadline monotonic ms */
    void
    add_waiter(bncl_arptr stmt, uint32_t dpipe_id, uint64_t deadline);
    /** Remove the waiters on `stmt`, appending their DPipes to `dpipes`. */
    void
    pop_waiters(bncl_arptr stmt, std::vector<uint32_t>& dpipes);
    /** Remove `dpipe_id`'s waits. */
    void
    clear_conn(uint32_t dpipe_id);
    /** Earliest deadline, 0 if empty. */
    uint64_t
    get_deadline() const;
    /** Remove the waiters due at `now` or earlier, appending their DPipes to `dpipes`. */
    void
    pop_expired(uint64_t now, std::vector<uint32_t>& dpipes);

private:
    struct Waiter {
        bncl_arptr stmt;
        uint32_t dpipe_id;
    };
    std::multimap<uint64_t, Waiter> by_deadline;
};

/** Valkey-backed cache over libvalkey, on the daemon's event loop. */
class ValkeyCache {
public:
    using GetFn = std::function<void(bncl_status, const uint8_t*, size_t)>;

    /** Parse `valkey_uri` and connect on `base`. */
    bool
    open(const bncl::Config& c, event_base* base);
    void
    close();

    /** Reconnect if needed. */
    void
    tick();

    /** `done(OK, data, len)`, `done(NOT_FOUND, ...)` or `done(ERROR, ...)`. */
    void
    get(std::string_view key, GetFn done);

    /** SET `key` to `data` with an expiry of `ttl_s` seconds. */
    void
    put(std::string_view key, const uint8_t* data, size_t len, uint32_t ttl_s);

    bool
    connected() const {
        return up;
    }

    /* libvalkey callbacks */
    void
    on_connect(int status);
    void
    on_disconnect();

private:
    bool
    connect();

    std::string host;
    int port = 6379;
    /** AUTH user; empty for password-only AUTH. */
    std::string user;
    /** AUTH password; empty for no AUTH. */
    std::string pass;
    int db = 0;
    event_base* base = nullptr;
    bool up = false;
    valkeyAsyncContext* ac = nullptr;
};

class Daemon;

/** Send `s` on an admin connection and close it. No-op for -1. */
void
reply_admin(int fd, std::string_view s);

struct AgentConn {
    /** Control channel, daemon end. */
    int chan = -1;
    /** `op` has been parsed; its payload has not. */
    bool have_op = false;
    /** Came from the reconnect queue: the first command must be RECONNECT. */
    bool reconnecting = false;
    bncl_op op = BNCL_OP_HELLO;
    bncl::proto::CachePutReq put;
    /** Descriptors received, not yet claimed by a SPLICE. */
    std::deque<int> fds;
    /** The agent's pid, as this daemon sees it. */
    int pid = 0;
    /** Address of BNCL_CTRL_SYM in the agent; 0 if not known yet. */
    unsigned long ctrl_addr = 0;
    Daemon* daemon = nullptr;
    event* ev = nullptr;
};

/** An attach finished on a worker thread. */
struct AttachResult {
    int pid = 0;
    /** Control channel, daemon end; -1 if the attach failed. */
    int chan = -1;
    /** Address of BNCL_CTRL_SYM in the target. */
    unsigned long ctrl_addr = 0;
    /** Admin connection to reply on, or -1. */
    int admin_fd = -1;
};

/** A call from the admin thread, to run on the event loop. */
struct LoopCall {
    const std::function<void()>* fn = nullptr;
    /** Set to whether `fn` ran: false if the event loop had exited. */
    std::promise<bool>* done = nullptr;
};

class Daemon {
    friend class DaemonStatus;

public:
    /**
     * Load the config, the BPF objects and the arena, and open the sockets.
     * @param conf_path the ini config
     * @param monitor_on start the monitor
     */
    bool
    init(const std::string& conf_path, bool monitor_on);
    /** Run the event loop until stop(). @return exit status */
    int
    run();
    /** Close everything init() opened; the BPF pins are kept. */
    void
    shutdown();

    /**
     * Set the registration placeholder and load the agent (ERTL) on a worker thread.
     * @param admin_fd admin connection to reply on, or -1
     */
    bool
    attach_to_client(int pid, int admin_fd);

    /** Write `enabled` into the agent's control section. */
    bool
    set_enabled(AgentConn& a, bool on);
    /**
     * Read `enabled` from the agent's control section.
     * @param on filled with the flag
     * @return false if it cannot be read
     */
    bool
    get_enabled(AgentConn& a, bool& on);

    /** One request on the admin socket. Admin thread. */
    void
    on_admin(int conn);
    void
    on_admin_accept();
    /** Leave the admin loop. Admin thread. */
    void
    on_admin_stop();

    /**
     * Runs `fn` on the event loop and waits for it. Admin thread.
     * @return false if the event loop has exited and `fn` did not run
     */
    bool
    on_loop(const std::function<void()>& fn);

    /** One request on the HTTP admin listener. Path is `/cmd[/arg]`. Admin thread. */
    void
    on_http(evhttp_request* req);

    /* event loop callbacks */
    void
    on_wake();
    void
    on_tick();
    void
    on_wait_timer();
    void
    on_ring();
    void
    stop();

    /** HELLO, SPLICE, RECONNECT, CACHE_PUT on a control channel. */
    bool
    on_control(AgentConn& a);

    /** CACHE_GET (and CACHE_PUT) on a DPipe. */
    void
    on_dpipe(uint32_t id);

    /** Take over the agent's new control channel. */
    void
    handle_reconnect(const bncl_agent_reconn_queue_msg& m);

    /** Close an agent's control channel and the descriptors it sent. */
    void
    drop_agent(int chan);

    /** Publish `stmts` as a new lookup version. @param err filled on failure */
    bool
    publish_stmts(std::string& err);

    /* ring buffer callbacks */
    void
    on_reap_client(uint32_t id);
    void
    on_reap_daemon(uint32_t id);

private:
    bool
    load_bpf();
    bool
    attach_progs();
    bool
    reload(std::string& err);
    void
    sweep();
    void
    cache_get(uint32_t id, bncl_arptr stmt, bool wait, uint32_t wait_s);
    void
    cache_put(bncl_arptr stmt, bool error, const uint8_t* data, size_t len);
    void
    store_local(bncl_stmt& st, const uint8_t* data, size_t len);
    void
    reply_dpipe(uint32_t id, uint32_t gen, bncl_status st, const uint8_t* data, size_t len);
    void
    finish_attach();
    /** Runs the admin thread's queued calls. */
    void
    run_loop_calls();
    /** Resolve `a.ctrl_addr`. @return false if it cannot be found */
    bool
    find_ctrl(AgentConn& a);
    /**
     * Adds or removes one `key = value` line in the [hijack] section of the
     * config file, then reloads. The file is put back if the reload fails.
     * @param key intercept_cli or intercept_port
     * @param add true to add, false to remove
     * @param val the line's value, as written after `=`
     * @param err filled on failure
     */
    bool
    conf_edit(std::string_view key, bool add, std::string_view val, std::string& err);
    /** @param out filled with the config file and the statement file, verbatim */
    void
    config_text(std::string& out);
    /**
     * [AISLOP]: Runs an admin command whose reply is immediate.
     * @param cmd status, config, reload, monitor, attach (no pid), detach or enable
     * @param arg the command's argument, if any
     * @param out filled with the reply
     */
    void
    admin_cmd(std::string_view cmd, std::string_view arg, std::string& out);
    /**
     * Adds a statement to, or removes one from, the statement file, then
     * reloads. The file is put back if the reload fails.
     * @param add true to add, false to remove
     * @param name the statement's name
     * @param query the statement's query; ignored when removing
     * @param err filled on failure
     */
    bool
    stmt_edit(bool add, std::string_view name, std::string_view query, std::string& err);
    bool
    open_admin();
    bool
    open_http();
    void
    watch_agent(AgentConn& a);
    void
    arm_wait_timer();
    /** @return the statement's config: its own, or its template's */
    const bncl::StatementConfig*
    stmt_cfg(const bncl_stmt& st) const;
    /** @param out filled with the statement's Valkey key */
    void
    stmt_key(const bncl_stmt& st, std::string& out) const;
    /**
     * @param off a statement's arena offset, as sent by an agent
     * @return a live statement (not a map version) or nullptr
     */
    bncl_stmt*
    stmt_at(bncl_arptr off) const;

    std::string conf_path;
    /** Directory of this executable, where the agent and ERTL library are. */
    std::string bindir;
    bncl::Config cfg;
    std::vector<bncl::StatementConfig> stmts;
    bncl::mysql::SqlStatementLookup lookup{nullptr};
    /** Local copy of each statement's cached result, by arena offset. */
    std::unordered_map<bncl_arptr, std::vector<uint8_t>> sdata;
    /** `status` and `procs`, and the CPU samples behind them. */
    DaemonStatus dstatus;

    bool monitor_on = true;
    std::unique_ptr<Monitor> monitor;

    kagent_bpf* skel = nullptr;
    /** The reap and reconnect queues. */
    ring_buffer* rings = nullptr;
    bncl_arena* shm = nullptr;
    DPipePool pool;
    ValkeyCache cache;
    /** CACHE_GETs waiting on a PENDING statement. */
    StatementCacheWaitQueue waitq;
    /** Agents, by control channel. */
    std::unordered_map<int, AgentConn> agents;

    event_base* base = nullptr;
    /** Event loop of the admin socket and HTTP listener, run by `admin_thr`. */
    event_base* admin_base = nullptr;
    std::thread admin_thr;
    event* admin_ev = nullptr;
    /** `admin_stop_fd` readable. */
    event* admin_stop_ev = nullptr;
    evhttp* http = nullptr;
    /** `rings` readable. */
    event* ring_ev = nullptr;
    /** `evfd` readable: attaches finished or pids found. */
    event* wake_ev = nullptr;
    /** Once a second: Valkey reconnect and lookup gc. */
    event* tick_ev = nullptr;
    /** `waitq` deadline. */
    event* wait_ev = nullptr;
    /** SIGTERM and SIGINT. */
    event* sig_evs[2] = {};
    /** Callback arguments of `dpipe_evs`, by DPipe id. */
    std::vector<std::pair<Daemon*, uint32_t>> dpipe_args;
    /** Read events on the DPipes' daemon ends, by DPipe id. */
    std::vector<event*> dpipe_evs;
    int admin_fd = -1;
    /** Wakes the admin loop to leave. */
    int admin_stop_fd = -1;
    /** Wakes the loop from worker, monitor and admin threads. */
    int evfd = -1;

    /** Guards `monitor_pids`, `attached`, `loop_calls` and `loop_gone`. */
    std::mutex qlock;
    /** Pids the monitor found, to attach to. */
    std::vector<int> monitor_pids;
    /** Attaches finished on worker threads. */
    std::vector<AttachResult> attached;
    /** Calls from the admin thread, waiting for the event loop. */
    std::vector<LoopCall> loop_calls;
    /** The event loop has exited; calls are no longer run. */
    bool loop_gone = false;
};

} // namespace bncl::daemon
