/* SPDX-License-Identifier: GPL-2.0 */
#pragma once

/**
 * @file agent.h
 * The ERTL-loaded agent: fd tracking, per-connection state, and the control
 * channel to the daemon.
 */

#include "common/defs.h"
#include "common/proto.h"
#include "ertl/hook.h"
#include "mysql/lookup.h"
#include "mysql/mysql.h"
#include "mysql/query.h"

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string_view>
#include <sys/socket.h>
#include <unordered_map>
#include <vector>

namespace bncl::agent {

/** The two ends of the control socketpair in bncl_ctrl_g. */
class CtrlSockMgr {
public:
    enum Type { Agent = BNCL_CTRL_SOCK_AGENT, Daemon = BNCL_CTRL_SOCK_DAEMON };

    /** @return the agent end, or -1 */
    static int
    agent() {
        return get(Agent);
    }

    /** @return the daemon end, or -1 */
    static int
    daemon() {
        return get(Daemon);
    }

    static void
    close(Type type) {
        auto& fd = get(type);
        if (fd != -1) {
            bncl_real_g.close(fd);
            fd = -1;
        }
    }

    /**
     * New socketpair; SO_BNCL_AGENT_PREPSOCK on the agent end.
     * @return 0 on success, -1 on failure (both ends left at -1)
     */
    static int
    create() {
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, bncl_ctrl_g.sock) != 0) {
            bncl_ctrl_g.sock[Agent] = -1;
            bncl_ctrl_g.sock[Daemon] = -1;
            return -1;
        }
        socklen_t len = 0;
        getsockopt(agent(), SOL_BNCL, SO_BNCL_AGENT_PREPSOCK, nullptr, &len);
        return 0;
    }

    static void
    reset() {
        close(Agent);
        close(Daemon);
    }

private:
    static int&
    get(Type type) {
        return bncl_ctrl_g.sock[type];
    }
};

class AgentID {
public:
    AgentID() = default;
    explicit AgentID(bncl_agentid v) : v(v) {
    }

    bool
    valid() const {
        return BNCL_AGENTID_IS_VALID(v);
    }

    bncl_agentid
    raw() const {
        return v;
    }

    bool
    operator==(const AgentID&) const = default;

private:
    bncl_agentid v = BNCL_AGENTID_INVALID;
};

/** The process's registration block in the arena. Set once per process. */
class AgentRegistration {
public:
    typedef bncl_agent_reg* Ptr;

    /** @return the agent id; only when valid() */
    static AgentID
    id() {
        return AgentID(ptr->agentid);
    }

    /**
     * Point at the block at `offset` in the arena and reset its lease table.
     * @param offset from SO_BNCL_AGENT_GETREG
     * @return 0, or -1 if `offset` is not inside the arena
     */
    static int
    map_ptr(uint64_t offset);

    /** Forget the block; a fork child gets its own. */
    static void
    reset() {
        ptr = nullptr;
    }

    /** @return the lease table; only when valid() */
    static bncl_lease_table&
    leases() {
        return ptr->leases;
    }

    static bool
    valid() {
        return ptr != nullptr;
    }

private:
    static Ptr ptr;
};

enum FdIgnore : uint8_t {
    FDIGNORE_NONE = 0x00,
    /** send/recv */
    FDIGNORE_SYS = 0x01,
    /** SSL_write/SSL_read */
    FDIGNORE_TLS = 0x02,
    FDIGNORE_ALL = FDIGNORE_SYS | FDIGNORE_TLS,
};

struct ClientFDInfo {
    /** 1 + index into the tracker's connections; 0 is none. */
    uint32_t oconn_idx : 24;
    /** FDIGNORE_* bits. */
    uint32_t ignored : 8;
};

/** Agent-side state of one client-origin connection. */
class OConn {
public:
    enum class State : uint8_t { INIT, CACHE_FETCH, ORIGIN_READ_THROUGH, ORIGIN_REWRITE };
    /** The hooked call the agent is running in. */
    enum class Hook : uint8_t { SEND, RECV, SSL_WRITE, SSL_WRITE_EX, SSL_READ, SSL_READ_EX };

    ~OConn();

    State state = State::INIT;
    /** Requests and responses go through `ssl`. */
    bool tls = false;
    /** The pending CACHE_GET was sent with `wait_pending`. */
    uint8_t waited : 1 = 0;
    /** The query differs from `stmt`'s canonical query. */
    uint8_t rewrite : 1 = 0;
    /** The last SSL read was answered "would block" while waiting on the DPipe. */
    uint8_t want_read : 1 = 0;
    int fd = -1;
    /** Bytes of complete request packets at the front of `obuf`. */
    uint32_t qlen = 0;
    /** Offset of the first unsent byte in `obuf`. */
    uint32_t ooff = 0;
    /** Bytes of the client's last write that failed; its retry is already in `obuf`. */
    uint32_t skip = 0;
    void* ssl = nullptr;
    /** Client request bytes: `qlen` bytes of complete packets, then a partial packet. */
    std::vector<uint8_t> obuf;
    /** Cached response being handed to the client. */
    std::vector<uint8_t> resp;
    /** Bytes of `resp` already handed to the client. */
    size_t resp_off = 0;

    mysql::Conn proto;
    mysql::Query<mysql::SqlQuery> sql;

    /** The leased statement of the current query, or nullptr. */
    bncl_stmt* stmt = nullptr;
    /** The leased DPipe, or BNCL_DPIPE_NONE. */
    uint32_t dpipe_id = BNCL_DPIPE_NONE;
    /** When the pending CACHE_GET gives up, in monotonic ms. */
    uint64_t deadline_ms = 0;
    bncl::proto::CacheGetResp getresp;
    /** What to project from `stmt`'s rows for the current query. */
    mysql::QueryCustomization qc;

    /** Origin response being captured (ORIGIN_*). */
    std::vector<uint8_t> iobuf;

    /** send(2) on this connection; same arguments and result. */
    ssize_t
    handle_send(const void* buf, size_t len, int flags);

    /** recv(2) on this connection; same arguments and result. */
    ssize_t
    handle_recv(void* buf, size_t len, int flags);

    /** SSL_write on this connection's `ssl`; same arguments and result. */
    int
    handle_SSL_write(const void* buf, int num);

    /** SSL_write_ex on this connection's `ssl`; same arguments and result. */
    int
    handle_SSL_write_ex(const void* buf, size_t num, size_t* written);

    /** SSL_read on this connection's `ssl`; same arguments and result. */
    int
    handle_SSL_read(void* buf, int num);

    /** SSL_read_ex on this connection's `ssl`; same arguments and result. */
    int
    handle_SSL_read_ex(void* buf, size_t num, size_t* readbytes);

    /** setsockopt(SO_BNCL_UNSPLICE). */
    void
    release();

    /** Release `stmt`. */
    void
    drop_stmt();

private:
    bool
    is_intercepting() const {
        return state == State::CACHE_FETCH || state == State::ORIGIN_REWRITE ||
               resp_off < resp.size();
    }

    /**
     * Send the unsent held request to the origin first.
     * @param h, flags the hooked call and its send/recv flags (0 for SSL)
     * @param rv out: the failing write's result
     * @return true if nothing is left to send
     */
    bool
    send_leftover(Hook h, int flags, ssize_t& rv);

    /**
     * Send the unsent complete packets of `obuf` to the origin with the write
     * call matching `h`. A plain read (`RECV`) blocks until they are sent.
     * @param h, flags the hooked call and its send/recv flags (0 for SSL)
     * @param rv out: the failing write's result
     * @return 1 if all is sent, 0 if the write would block, -1 on error
     */
    int
    flush_to_origin(Hook h, int flags, ssize_t& rv);

    /**
     * Send the bytes after the request in `obuf` to the DPipe without waiting, then drop them.
     * @return false unless all were sent
     */
    bool
    flush_to_dpipe();

    /**
     * A client write: buffer it, and on a packet's last bytes decide and send.
     * @param buf, len the hooked call's buffer
     * @param h, flags the hooked call and its send/recv flags (0 for SSL)
     * @return bytes accepted, or the failing write's result
     */
    ssize_t
    write_request(const void* buf, size_t len, Hook h, int flags);

    /**
     * Origin response bytes seen by a read.
     * @param p, n the bytes read
     */
    void
    parse_recv(const uint8_t* p, size_t n);

    /**
     * The buffered request is complete. Decide whether to intercept it.
     * @param query the statement text
     * @return true if it was redirected to the DPipe; otherwise `obuf` goes
     * to the origin
     */
    bool
    intercept_begin(std::string_view query);

    /**
     * A read while intercepting: serve the client from the cache or the origin.
     * @param dst, len the hooked call's buffer
     * @param h, flags the hooked call and its send/recv flags (0 for SSL)
     * @param rv out: bytes served, or the failing call's result
     * @return false if the original read should run instead
     */
    bool
    intercept_continue(void* dst, size_t len, Hook h, int flags, ssize_t& rv);

    /** @param wait send with `wait_pending` */
    bool
    send_cache_get(bool wait);

    ssize_t
    serve(void* dst, size_t len);

    /**
     * Send the held request to the origin.
     * @param h, flags the hooked call and its send/recv flags (0 for SSL)
     * @param rv out: the failing write's result
     * @return as flush_to_origin()
     */
    int
    resend(Hook h, int flags, ssize_t& rv);

    /**
     * Unsplice and send the held request to the origin.
     * @param capture read the response through, for CACHE_PUT
     * @param h, flags the hooked call and its send/recv flags (0 for SSL)
     * @param rv out: the failing write's result
     * @return as flush_to_origin()
     */
    int
    give_up(bool capture, Hook h, int flags, ssize_t& rv);

    /**
     * give_up() during a read, then continue the read.
     * @param capture read the response through, for CACHE_PUT
     * @param dst, len the hooked call's buffer
     * @param h, flags the hooked call and its send/recv flags (0 for SSL)
     * @param rv out: as intercept_continue()
     * @return as intercept_continue()
     */
    bool
    fall_back(bool capture, void* dst, size_t len, Hook h, int flags, ssize_t& rv);

    /** Drop the current query's state; a pending read-through is PUT as failed. errno is kept. */
    void
    abandon();

    void
    finish_capture(bool ok);

    /** Replace the request in `obuf` with the canonical query. */
    void
    begin_rewrite();

    /**
     * Read the canonical result from the origin with the read call matching `h`,
     * then serve the projection.
     * @param dst, len the hooked call's buffer
     * @param h, flags the hooked call and its send/recv flags (0 for SSL)
     * @param rv out: as intercept_continue()
     * @return true
     */
    bool
    read_origin(void* dst, size_t len, Hook h, int flags, ssize_t& rv);

    /** Cache the canonical result in `iobuf` and queue the projection in `resp`. */
    void
    finish_rewrite(bool ok);
};

class FDTracker {
public:
    static constexpr size_t TRACK_LIMIT = 500000;

    /**
     * [AISLOP]:
     * @param ctx FDIGNORE_SYS or FDIGNORE_TLS
     * @param info out: the fd's entry
     * @return the connection (allocated on first use), or nullptr if the fd
     * is ignored in `ctx`
     */
    OConn*
    get(int fd, uint8_t ctx, ClientFDInfo*& info);

    /** Called on connect() and close(). */
    void
    reset(int fd);

    /** @param bits FDIGNORE_* bits to add */
    void
    ignore(int fd, uint8_t bits);

    /** Drop every entry; for a fork child. */
    void
    reset_all();

private:
    std::vector<ClientFDInfo> fds;
    /** Connections, by `oconn_idx - 1`; nullptr if free. */
    std::vector<OConn*> oconns;
    std::vector<uint32_t> free_slots;
};

class Agent {
public:
    static Agent&
    get();

    /** Create the channel, send HELLO, spawn the reader. */
    int
    channel_init();

    /** Reconnect if there is no control socket. */
    bool
    ensure_control_socket();

    /**
     * New socketpair; setsockopt(SO_BNCL_RECONNECT) with
     * `{agent id, daemon end}`; send RECONNECT; wait for OK.
     * @return 0 on success
     */
    int
    reconnect();

    /**
     * SPLICE `oc.fd`.
     * @return false if disabled, no channel, NOT_FOUND or timeout
     */
    bool
    splice(OConn& oc);

    /**
     * Send CACHE_PUT on the control channel.
     * @param st the statement the result is for
     * @param error `data` is the SQL error
     * @param data, len the result set or error
     */
    void
    put(const bncl_stmt* st, bool error, const uint8_t* data, size_t len);

    /**
     * Find the statement for `q` and lease it, leasing the current map
     * version first.
     * @return the statement, or nullptr
     */
    bncl_stmt*
    find_statement(mysql::Query<mysql::SqlQuery>& q);

    /** Drop a lease taken by find_statement. */
    void
    release_statement(bncl_stmt* st);

    /** Fork child: PREPREG, close the inherited channel, drop the registration and tracked fds. */
    void
    fork_child();

    /** Serializes `tracker`. */
    std::mutex lock;
    FDTracker tracker;
    /** The mapped arena, or nullptr before HELLO. */
    bncl_arena* arena = nullptr;
    const bncl_hook_ops* hooks = nullptr;

private:
    enum ChanState { CHAN_NONE, CHAN_PENDING, CHAN_READY };

    /** @return true if the daemon sent OK within `timeout_ms` */
    bool
    wait_status(int timeout_ms);
    /** SO_BNCL_AGENT_GETREG once; maps the AgentRegistration. Under ctl. */
    bool
    ensure_registration();
    /**
     * Lease the statement or map version at `obj`; the first lease per object
     * takes a reference. Under lease_lock.
     * @param flags BNCL_LEASE_F_*
     */
    bool
    lease(bncl_arptr obj, uint32_t flags);
    /** Drop a lease on `obj`. Under lease_lock. */
    void
    unlease(bncl_arptr obj);
    /** Waits for the HELLO response, maps the arena and installs the hooks. */
    void
    hello_reader();

    /** Serializes the lease table, `map` and `stmt2lease`. */
    std::mutex lease_lock;
    /** Leased map version, or 0. */
    mysql::MapPtr map = 0;
    /** Statement or map version -> lease slot. */
    std::unordered_map<bncl_arptr, uint32_t> stmt2lease;
    mysql::SqlStatementLookup lookup{nullptr};

    /** Serializes the control channel and registration. */
    std::timed_mutex ctl;
    ChanState chan = CHAN_NONE;
    /** No reconnect attempts before this time (ms). */
    uint64_t retry_at = 0;
    /** When `chan` became CHAN_PENDING (ms). */
    uint64_t pending_since = 0;
    /** No registration attempts before this time (ms); see `registration_retry_interval`. */
    uint64_t reg_after = 0;
};

} // namespace bncl::agent

extern "C" {

/** Initial attach. */
int
bncl_agent_channel_init();
}
