// SPDX-License-Identifier: GPL-2.0
#include "agent/agent.h"

#include "kagent/kagent.h"

#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <thread>
#include <time.h>
#include <unistd.h>

extern "C" {
__attribute__((visibility("default"))) struct bncl_ipc_ctrl bncl_ctrl_g = {{-1, -1}, 1};

struct bncl_real bncl_real_g = {send,    recv,    connect, close,   nullptr,
                                nullptr, nullptr, nullptr, nullptr, nullptr};
}

namespace bncl::agent {

AgentRegistration::Ptr AgentRegistration::ptr = nullptr;

namespace {
/** ClientFDInfo::ignored: the peer has been checked. */
constexpr uint8_t FD_CHECKED = 0x80;
constexpr int HELLO_TMO_MS = 10000;
constexpr int RETRY_MS = 1000;
/** How long one CACHE_PUT send may take. */
constexpr int PUT_TMO_MS = 5000;
constexpr int SSL_ERROR_WANT_READ_V = 2;
constexpr int SSL_ERROR_WANT_WRITE_V = 3;
constexpr uint16_t ER_UNKNOWN_ERROR = 1105;

bool
nonblocking(int fd) {
    int fl = fcntl(fd, F_GETFL);
    return fl >= 0 && (fl & O_NONBLOCK);
}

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

uint32_t
readthru_s(const bncl_cfg& c) {
    uint32_t s = c.cache_readthru_tmo / 1000;
    if (!s) {
        return 1;
    }
    return s;
}

/** Whether `fd` is a TCP connection to an intercept_port/intercept_host. */
bool
peer_wanted(int fd, const bncl_cfg& c) {
    sockaddr_storage ss{};
    socklen_t sl = sizeof(ss);
    int type = 0;
    socklen_t tl = sizeof(type);

    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tl) || type != SOCK_STREAM) {
        return false;
    }
    if (getpeername(fd, reinterpret_cast<sockaddr*>(&ss), &sl)) {
        return false;
    }
    uint16_t port;
    uint8_t addr[16] = {};
    int fam = ss.ss_family;
    if (fam == AF_INET) {
        auto* s4 = reinterpret_cast<sockaddr_in*>(&ss);
        port = ntohs(s4->sin_port);
        memcpy(addr, &s4->sin_addr, 4);
    } else if (fam == AF_INET6) {
        auto* s6 = reinterpret_cast<sockaddr_in6*>(&ss);
        port = ntohs(s6->sin6_port);
        if (IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr)) {
            fam = AF_INET;
            memcpy(addr, reinterpret_cast<uint8_t*>(&s6->sin6_addr) + 12, 4);
        } else {
            memcpy(addr, &s6->sin6_addr, 16);
        }
    } else {
        return false;
    }
    bool port_ok = false;
    for (uint32_t ii = 0; ii < c.nports && ii < BNCL_CFG_PORT_MAX; ii++) {
        if (c.intercept_port[ii] == port) {
            port_ok = true;
        }
    }
    if (!port_ok) {
        return false;
    }
    if (c.nhosts == 0) {
        return true;
    }
    bool inc = false;
    size_t alen = 16;
    if (fam == AF_INET) {
        alen = 4;
    }
    for (uint32_t ii = 0; ii < c.nhosts && ii < BNCL_CFG_HOST_MAX; ii++) {
        const bncl_cfg_host& h = c.intercept_host[ii];
        bool any = h.family == AF_INET && memcmp(h.addr, "\0\0\0\0", 4) == 0;
        bool hit = any || (h.family == fam && memcmp(h.addr, addr, alen) == 0);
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
child_after_fork() {
    Agent::get().fork_child();
}
} // namespace

/* --- FDTracker --------------------------------------------------------------- */

OConn*
FDTracker::get(int fd, uint8_t ctx, ClientFDInfo*& info) {
    Agent& ag = Agent::get();
    if (fd < 0 || static_cast<size_t>(fd) >= TRACK_LIMIT || !ag.arena) {
        return nullptr;
    }
    std::lock_guard<std::mutex> lk(ag.lock);
    if (fds.empty()) {
        fds.resize(TRACK_LIMIT, ClientFDInfo{0, 0});
    }
    info = &fds[static_cast<size_t>(fd)];
    if (!(info->ignored & FD_CHECKED)) {
        const bncl_cfg& c = ag.arena->cfg;
        uint8_t ign = FD_CHECKED;
        if (!peer_wanted(fd, c)) {
            ign |= FDIGNORE_ALL;
        } else if (c.trans_proto == BNCL_TRANS_TLS) {
            ign |= FDIGNORE_SYS;
        } else if (c.trans_proto == BNCL_TRANS_PLAIN) {
            ign |= FDIGNORE_TLS;
        }
        info->ignored = ign;
    }
    if (info->ignored & ctx) {
        return nullptr;
    }
    if (!info->oconn_idx) {
        OConn* oc = new OConn();
        oc->fd = fd;
        uint32_t slot;
        if (!free_slots.empty()) {
            slot = free_slots.back();
            free_slots.pop_back();
            oconns[slot] = oc;
        } else {
            slot = static_cast<uint32_t>(oconns.size());
            oconns.push_back(oc);
        }
        info->oconn_idx = slot + 1;
    }
    return oconns[info->oconn_idx - 1];
}

void
FDTracker::reset(int fd) {
    Agent& ag = Agent::get();
    if (fd < 0 || static_cast<size_t>(fd) >= TRACK_LIMIT) {
        return;
    }
    std::lock_guard<std::mutex> lk(ag.lock);
    if (fds.empty()) {
        return;
    }
    ClientFDInfo& info = fds[static_cast<size_t>(fd)];
    if (info.oconn_idx) {
        uint32_t slot = info.oconn_idx - 1;
        delete oconns[slot];
        oconns[slot] = nullptr;
        free_slots.push_back(slot);
    }
    info = ClientFDInfo{0, 0};
}

void
FDTracker::ignore(int fd, uint8_t bits) {
    Agent& ag = Agent::get();
    if (fd < 0 || static_cast<size_t>(fd) >= TRACK_LIMIT) {
        return;
    }
    std::lock_guard<std::mutex> lk(ag.lock);
    if (!fds.empty()) {
        fds[static_cast<size_t>(fd)].ignored |= bits | FD_CHECKED;
    }
}

void
FDTracker::reset_all() {
    std::lock_guard<std::mutex> lk(Agent::get().lock);
    for (OConn* oc : oconns) {
        delete oc;
    }
    oconns.clear();
    free_slots.clear();
    std::fill(fds.begin(), fds.end(), ClientFDInfo{0, 0});
}

/* --- OConn ----------------------------------------------------------------- */

void
OConn::release() {
    uint32_t id = dpipe_id;
    if (id == BNCL_DPIPE_NONE) {
        return;
    }
    obuf.resize(qlen);
    ooff = qlen;
    setsockopt(fd, SOL_BNCL, SO_BNCL_UNSPLICE, &id, sizeof(id));
    dpipe_id = BNCL_DPIPE_NONE;
}

int
OConn::flush_to_origin(Hook h, int flags, ssize_t& rv) {
    while (ooff < qlen) {
        const uint8_t* p = obuf.data() + ooff;
        size_t n = qlen - ooff;
        if (h == Hook::SEND || h == Hook::RECV) {
            int sf = flags;
            if (h == Hook::RECV) {
                /* the read path blocks until the request is out */
                sf = MSG_NOSIGNAL;
            }
            ssize_t nw = bncl_real_g.send(fd, p, n, sf);
            if (nw < 0) {
                if (h == Hook::RECV && errno == EINTR) {
                    continue;
                }
                if (h == Hook::RECV && errno == EAGAIN) {
                    pollfd pfd = {fd, POLLOUT, 0};
                    poll(&pfd, 1, -1);
                    continue;
                }
                rv = nw;
                if (errno == EAGAIN || errno == EINTR) {
                    return 0;
                }
                return -1;
            }
            ooff += static_cast<uint32_t>(nw);
            continue;
        }
        /* retried with the same buffer until it goes through */
        int r;
        size_t nw = 0;
        if (h == Hook::SSL_WRITE_EX || h == Hook::SSL_READ_EX) {
            r = bncl_real_g.ssl_write_ex(ssl, p, n, &nw);
        } else {
            r = bncl_real_g.ssl_write(ssl, p, static_cast<int>(n));
            if (r > 0) {
                nw = static_cast<size_t>(r);
            }
        }
        if (r <= 0) {
            rv = r;
            int e = bncl_real_g.ssl_get_error(ssl, r);
            if (e == SSL_ERROR_WANT_READ_V || e == SSL_ERROR_WANT_WRITE_V) {
                return 0;
            }
            return -1;
        }
        ooff += static_cast<uint32_t>(nw);
    }
    obuf.erase(obuf.begin(), obuf.begin() + qlen);
    qlen = 0;
    ooff = 0;
    return 1;
}

bool
OConn::flush_to_dpipe() {
    size_t n = obuf.size() - qlen;
    ssize_t nw;
    do {
        nw = bncl_real_g.send(fd, obuf.data() + qlen, n, MSG_NOSIGNAL | MSG_DONTWAIT);
    } while (nw < 0 && errno == EINTR);
    obuf.resize(qlen);
    ooff = qlen;
    return nw == static_cast<ssize_t>(n);
}

bool
OConn::send_cache_get(bool wait) {
    const bncl_cfg& c = Agent::get().arena->cfg;
    bncl::proto::Opts o;
    if (wait) {
        o.has_wait_pending = true;
        o.wait_pending = readthru_s(c);
    }
    bncl::proto::enc_cache_get(mysql::StmtPtr::from(stmt).offset(), o, obuf);
    getresp = bncl::proto::CacheGetResp();
    waited = wait;
    deadline_ms = now_ms() + c.dpipe_cache_get_tmo;
    if (wait) {
        deadline_ms += o.wait_pending * 1000ull;
    }
    return flush_to_dpipe();
}

OConn::~OConn() {
    drop_stmt();
}

void
OConn::drop_stmt() {
    if (stmt) {
        Agent::get().release_statement(stmt);
        stmt = nullptr;
    }
}

bool
OConn::intercept_begin(std::string_view q) {
    Agent& ag = Agent::get();
    bncl_arena* a = ag.arena;

    drop_stmt();
    if (!a || !bncl_ctrl_g.enabled) {
        return false;
    }
    const bncl_cfg& c = a->cfg;
    if (!(c.flags & BNCL_CFG_F_NO_TXNS) && (!proto.txn_known() || proto.in_txn())) {
        return false;
    }
    if (proto.deprecate_eof() < 0) {
        return false;
    }
    if (!sql.parse(q)) {
        return false;
    }
    bncl_stmt* st = ag.find_statement(sql);
    if (!st) {
        return false;
    }
    std::string canon;
    sql.canonicalQuery(*st, canon, qc);
    uint64_t qcnt = BNCL_LIMIT_ALL;
    if (qc.limit.set) {
        qcnt = qc.limit.count;
    }
    rewrite = (st->flags & BNCL_STMT_F_FOLDS) || qc.limit.offset != st->limit_off ||
              qcnt != st->limit_cnt;
    if (rewrite && canon.size() + 1 >= mysql::MAX_PAYLOAD) {
        ag.release_statement(st);
        return false;
    }
    stmt = st;
    bool wait = false;
    uint32_t state = st->state.load(std::memory_order_acquire);
    if (state == BNCL_STMT_PENDING) {
        uint32_t now = now_s();
        if (bncl_stmt_elect(st, now, readthru_s(c))) {
            iobuf.clear();
            if (rewrite) {
                begin_rewrite();
                return false;
            }
            this->state = State::ORIGIN_READ_THROUGH;
            return false;
        }
        wait = true;
    }
    if (!ag.splice(*this)) {
        drop_stmt();
        return false;
    }
    if (!send_cache_get(wait)) {
        release();
        drop_stmt();
        return false;
    }
    this->state = State::CACHE_FETCH;
    return true;
}

int
OConn::resend(Hook h, int flags, ssize_t& rv) {
    ooff = 0;
    return flush_to_origin(h, flags, rv);
}

int
OConn::give_up(bool capture, Hook h, int flags, ssize_t& rv) {
    uint8_t junk[4096];
    release();
    while (bncl_real_g.recv(fd, junk, sizeof(junk), MSG_DONTWAIT) > 0) {
    }
    iobuf.clear();
    if (capture && rewrite) {
        begin_rewrite();
        return resend(h, flags, rv);
    }
    if (capture) {
        state = State::ORIGIN_READ_THROUGH;
    } else {
        state = State::INIT;
        drop_stmt();
    }
    return resend(h, flags, rv);
}

bool
OConn::fall_back(bool capture, void* dst, size_t len, Hook h, int flags, ssize_t& rv) {
    int r = give_up(capture, h, flags, rv);
    if (r == -1) {
        abandon();
        obuf.clear();
        qlen = 0;
        ooff = 0;
    }
    if (r != 1) {
        return true;
    }
    if (state == State::ORIGIN_REWRITE) {
        return read_origin(dst, len, h, flags, rv);
    }
    return false;
}

ssize_t
OConn::serve(void* dst, size_t len) {
    size_t n = resp.size() - resp_off;
    if (n > len) {
        n = len;
    }
    memcpy(dst, resp.data() + resp_off, n);
    resp_off += n;
    if (resp_off >= resp.size()) {
        resp.clear();
        resp_off = 0;
    }
    return static_cast<ssize_t>(n);
}

bool
OConn::intercept_continue(void* dst, size_t len, Hook h, int flags, ssize_t& rv) {
    Agent& ag = Agent::get();
    uint8_t buf[65536];

    if (resp_off < resp.size()) {
        rv = serve(dst, len);
        return true;
    }
    if (state == State::ORIGIN_REWRITE) {
        return read_origin(dst, len, h, flags, rv);
    }
    if (state != State::CACHE_FETCH) {
        return false;
    }
    for (;;) {
        uint64_t now = now_ms();
        if (dpipe_id < BNCL_DPIPE_MAX && ag.arena->dpipes[dpipe_id].state.load(
                                             std::memory_order_acquire) == BNCL_DPIPE_REAP_DAEMON) {
            return fall_back(false, dst, len, h, flags, rv);
        }
        if (now >= deadline_ms) {
            return fall_back(false, dst, len, h, flags, rv);
        }
        ssize_t nr = bncl_real_g.recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (nr == 0) {
            return fall_back(false, dst, len, h, flags, rv);
        }
        if (nr < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno != EAGAIN) {
                return fall_back(false, dst, len, h, flags, rv);
            }
            if ((flags & MSG_DONTWAIT) || nonblocking(fd)) {
                want_read = 1;
                errno = EAGAIN;
                rv = -1;
                return true;
            }
            /* a blocking read waits for data, so this does too, to the deadline */
            pollfd pfd = {fd, POLLIN, 0};
            poll(&pfd, 1, static_cast<int>(deadline_ms - now));
            continue;
        }
        const uint8_t* p = buf;
        bncl::proto::Rc rc = getresp.feed(p, buf + nr);
        if (rc == bncl::proto::Rc::NEED_MORE) {
            continue;
        }
        if (rc == bncl::proto::Rc::BAD) {
            return fall_back(false, dst, len, h, flags, rv);
        }
        switch (getresp.status) {
        case BNCL_STATUS_OK: {
            release();
            mysql::ResultSet rs;
            std::string_view json(reinterpret_cast<const char*>(getresp.rs.data()),
                                  getresp.rs.size());
            if (!mysql::resultset_from_json(json, rs)) {
                /* unreadable entry: read through and replace it */
                return fall_back(true, dst, len, h, flags, rv);
            }
            if (rewrite) {
                mysql::ResultSet out;
                if (!mysql::customize_resultset(rs, qc, stmt->limit_off, out)) {
                    return fall_back(false, dst, len, h, flags, rv);
                }
                rs = std::move(out);
            }
            resp.clear();
            mysql::encode_resultset(rs, proto.deprecate_eof() == 1,
                                    static_cast<uint8_t>(proto.seq() + 1), resp);
            proto.feed_response(
                std::string_view(reinterpret_cast<const char*>(resp.data()), resp.size()));
            resp_off = 0;
            obuf.clear();
            qlen = 0;
            ooff = 0;
            state = State::INIT;
            drop_stmt();
            rv = serve(dst, len);
            return true;
        }
        case BNCL_STATUS_NOT_FOUND:
            if (bncl_stmt_elect(stmt, now_s(), readthru_s(ag.arena->cfg))) {
                return fall_back(true, dst, len, h, flags, rv);
            }
            if (!waited && send_cache_get(true)) {
                continue;
            }
            return fall_back(false, dst, len, h, flags, rv);
        default:
            return fall_back(false, dst, len, h, flags, rv);
        }
    }
}

void
OConn::finish_capture(bool ok) {
    Agent& ag = Agent::get();
    if (stmt) {
        mysql::ResultSet rs;
        std::string json;
        std::string_view raw(reinterpret_cast<const char*>(iobuf.data()), iobuf.size());
        if (ok && mysql::parse_resultset(raw, proto.deprecate_eof() == 1, rs)) {
            mysql::resultset_to_json(rs, json);
            ag.put(stmt, false, reinterpret_cast<const uint8_t*>(json.data()),
                   json.size());
        } else {
            ag.put(stmt, true, nullptr, 0);
        }
    }
    iobuf.clear();
    state = State::INIT;
    drop_stmt();
}

void
OConn::begin_rewrite() {
    std::string canon;
    sql.canonicalQuery(*stmt, canon, qc);
    obuf.clear();
    mysql::encode_query(canon, obuf);
    qlen = static_cast<uint32_t>(obuf.size());
    ooff = qlen;
    iobuf.clear();
    state = State::ORIGIN_REWRITE;
}

void
OConn::abandon() {
    int e = errno;
    if (stmt && (state == State::ORIGIN_READ_THROUGH || state == State::ORIGIN_REWRITE)) {
        Agent::get().put(stmt, true, nullptr, 0);
    }
    iobuf.clear();
    state = State::INIT;
    drop_stmt();
    errno = e;
}

bool
OConn::read_origin(void* dst, size_t len, Hook h, int flags, ssize_t& rv) {
    uint8_t buf[65536];

    for (;;) {
        ssize_t nr;
        if (h == Hook::SEND || h == Hook::RECV) {
            nr = bncl_real_g.recv(fd, buf, sizeof(buf), flags & MSG_DONTWAIT);
            if (nr < 0 && (errno == EAGAIN || errno == EINTR)) {
                rv = nr;
                return true;
            }
        } else {
            int r;
            size_t got = 0;
            if (h == Hook::SSL_READ_EX || h == Hook::SSL_WRITE_EX) {
                r = bncl_real_g.ssl_read_ex(ssl, buf, sizeof(buf), &got);
            } else {
                r = bncl_real_g.ssl_read(ssl, buf, sizeof(buf));
                if (r > 0) {
                    got = static_cast<size_t>(r);
                }
            }
            if (r <= 0) {
                int e = bncl_real_g.ssl_get_error(ssl, r);
                if (e == SSL_ERROR_WANT_READ_V || e == SSL_ERROR_WANT_WRITE_V) {
                    rv = r;
                    return true;
                }
                nr = r;
            } else {
                nr = static_cast<ssize_t>(got);
            }
        }
        if (nr <= 0) {
            rv = nr;
            abandon();
            return true;
        }
        iobuf.insert(iobuf.end(), buf, buf + nr);
        std::string_view result;
        int err = 0;
        mysql::ParseStatus st = proto.feed_response_caching(
            std::string_view(reinterpret_cast<const char*>(iobuf.data()), iobuf.size()), result, err);
        if (st == mysql::ParseStatus::NEED_MORE) {
            continue;
        }
        const bncl_cfg& c = Agent::get().arena->cfg;
        bool ok = st == mysql::ParseStatus::OK && proto.cacheable() && proto.deprecate_eof() >= 0 &&
                  ((c.flags & BNCL_CFG_F_NO_TXNS) || !proto.in_txn());
        iobuf.resize(result.size());
        finish_rewrite(ok);
        rv = serve(dst, len);
        return true;
    }
}

void
OConn::finish_rewrite(bool ok) {
    Agent& ag = Agent::get();
    mysql::ResultSet rs;
    mysql::ResultSet out;
    std::string json;
    std::string_view raw(reinterpret_cast<const char*>(iobuf.data()), iobuf.size());
    bool deof = proto.deprecate_eof() == 1;
    auto seq = static_cast<uint8_t>(proto.seq() + 1);

    resp.clear();
    resp_off = 0;
    if (ok && mysql::parse_resultset(raw, deof, rs)) {
        mysql::resultset_to_json(rs, json);
        if (json.size() <= BNCL_PUT_MAX) {
            ag.put(stmt, false, reinterpret_cast<const uint8_t*>(json.data()),
                   json.size());
        } else {
            ag.put(stmt, true, nullptr, 0);
        }
        if (mysql::customize_resultset(rs, qc, stmt->limit_off, out)) {
            mysql::encode_resultset(out, deof, seq, resp);
        } else {
            mysql::encode_error(ER_UNKNOWN_ERROR, "barnacle: cannot project the cached result", seq,
                                resp);
        }
    } else {
        ag.put(stmt, true, nullptr, 0);
        resp.swap(iobuf);
    }
    iobuf.clear();
    state = State::INIT;
    drop_stmt();
}

void
OConn::parse_recv(const uint8_t* p, size_t n) {
    std::string_view chunk(reinterpret_cast<const char*>(p), n);
    proto.last_op = mysql::LastIOOp::RECV;

    if (state != State::ORIGIN_READ_THROUGH) {
        proto.feed_response(chunk);
        return;
    }
    iobuf.insert(iobuf.end(), p, p + n);
    if (iobuf.size() >= BNCL_PUT_MAX) {
        finish_capture(false);
        return;
    }
    std::string_view result;
    int err = 0;
    mysql::ParseStatus st = proto.feed_response_caching(
        std::string_view(reinterpret_cast<const char*>(iobuf.data()), iobuf.size()), result, err);
    if (st == mysql::ParseStatus::NEED_MORE) {
        return;
    }
    const bncl_cfg& c = Agent::get().arena->cfg;
    bool ok = st == mysql::ParseStatus::OK && proto.cacheable() && proto.deprecate_eof() >= 0 &&
              ((c.flags & BNCL_CFG_F_NO_TXNS) || !proto.in_txn());
    iobuf.resize(result.size());
    finish_capture(ok);
}

/* --- Agent ----------------------------------------------------------------- */

Agent&
Agent::get() {
    static Agent a;
    return a;
}

bool
Agent::wait_status(int timeout_ms) {
    uint8_t b;
    auto fd = CtrlSockMgr::agent();
    if (bncl_fd_recv(fd, &b, 1, nullptr, nullptr, timeout_ms) != 1) {
        return false;
    }
    return b == BNCL_STATUS_OK;
}

void
Agent::hello_reader() {
    auto fd = CtrlSockMgr::agent();
    bncl::proto::HelloResp resp;
    std::vector<int> fds;
    uint64_t deadline = now_ms() + HELLO_TMO_MS;
    uint8_t buf[256];

    for (;;) {
        uint64_t now = now_ms();
        if (now >= deadline) {
            fprintf(stderr, "agent: no HELLO response\n");
            return;
        }
        int got[8];
        size_t n = 8;
        ssize_t k = bncl_fd_recv(fd, buf, sizeof(buf), got, &n, static_cast<int>(deadline - now));
        for (size_t ii = 0; ii < n; ii++) {
            fds.push_back(got[ii]);
        }
        if (k <= 0) {
            if (k < 0 && (errno == EINTR || errno == EAGAIN)) {
                continue;
            }
            fprintf(stderr, "agent: control channel closed during HELLO\n");
            return;
        }
        const uint8_t* p = buf;
        bncl::proto::Rc rc = resp.feed(p, buf + k);
        if (rc == bncl::proto::Rc::BAD) {
            fprintf(stderr, "agent: bad HELLO response\n");
            return;
        }
        if (rc == bncl::proto::Rc::DONE) {
            break;
        }
    }

    for (size_t ii = 0; ii < fds.size(); ii++) {
        if (ii < resp.types.size() && resp.types[ii] == BNCL_FD_ARENA && !arena) {
            void* va = reinterpret_cast<void*>(static_cast<uintptr_t>(BNCL_ARENA_VA));
            void* m = mmap(va, static_cast<size_t>(BNCL_ARENA_PAGES) * 4096, PROT_READ | PROT_WRITE,
                           MAP_SHARED | MAP_FIXED, fds[ii], 0);
            if (m == va) {
                arena = static_cast<bncl_arena*>(m);
                bncl_arenas_g.main_arena = m;
                lookup = mysql::SqlStatementLookup(arena);
            } else {
                fprintf(stderr, "agent: cannot map the arena: %s\n", strerror(errno));
            }
        }
        bncl_real_g.close(fds[ii]);
    }
    {
        std::lock_guard<std::timed_mutex> lk(ctl);
        CtrlSockMgr::close(CtrlSockMgr::Daemon);
        chan = CHAN_READY;
    }
    if (!arena) {
        return;
    }
    if (!hooks) {
        hooks = bncl_hook_frida();
        if (hooks->install(&bncl_real_g) != 0) {
            fprintf(stderr, "agent: cannot install hooks\n");
            return;
        }
        pthread_atfork(nullptr, nullptr, child_after_fork);
    }
    bncl_agentid aid = BNCL_AGENTID_INVALID;
    {
        std::lock_guard<std::timed_mutex> lk(ctl);
        if (ensure_registration()) {
            aid = AgentRegistration::id().raw();
        }
    }
    fprintf(stderr, "agent: ready in pid %d as agent %u\n", getpid(), aid);
}

int
Agent::channel_init() {
    {
        std::lock_guard<std::timed_mutex> lk(ctl);
        CtrlSockMgr::reset();
        chan = CHAN_NONE;
        if (CtrlSockMgr::create() != 0) {
            return -1;
        }
        bncl_ctrl_g.enabled = 1;
        chan = CHAN_PENDING;
        pending_since = now_ms();
        std::vector<uint8_t> msg;
        bncl::proto::enc_op(BNCL_OP_HELLO, msg);
        bncl_fd_send(CtrlSockMgr::agent(), msg.data(), msg.size(), nullptr, 0, 0);
    }
    std::thread([this] { hello_reader(); }).detach();
    return 0;
}

int
Agent::reconnect() {
    CtrlSockMgr::reset();
    chan = CHAN_NONE;
    if (CtrlSockMgr::create() != 0) {
        retry_at = now_ms() + RETRY_MS;
        return -1;
    }
    AgentID aid;
    if (arena && ensure_registration()) {
        aid = AgentRegistration::id();
    }
    if (!aid.valid()) {
        CtrlSockMgr::reset();
        chan = CHAN_NONE;
        retry_at = now_ms() + RETRY_MS;
        return -1;
    }
    bncl_agent_reconn_queue_msg msg = {aid.raw(), CtrlSockMgr::daemon()};
    setsockopt(CtrlSockMgr::agent(), SOL_BNCL, SO_BNCL_RECONNECT, &msg, sizeof(msg));
    std::vector<uint8_t> op;
    bncl::proto::enc_op(BNCL_OP_RECONNECT, op);
    bncl_fd_send(CtrlSockMgr::agent(), op.data(), op.size(), nullptr, 0, 0);
    chan = CHAN_PENDING;
    pending_since = now_ms();
    int tmo = 100;
    if (arena) {
        tmo = static_cast<int>(arena->cfg.dpipe_splice_tmo);
    }
    if (wait_status(tmo)) {
        CtrlSockMgr::close(CtrlSockMgr::Daemon);
        chan = CHAN_READY;
        return 0;
    }
    retry_at = now_ms() + RETRY_MS;
    return -1;
}

bool
Agent::ensure_control_socket() {
    if (chan == CHAN_READY && CtrlSockMgr::agent() >= 0) {
        return true;
    }
    uint64_t now = now_ms();
    if (chan == CHAN_PENDING && CtrlSockMgr::daemon() >= 0 && now - pending_since < 5000) {
        /* the reader thread or a queued reconnect may still complete */
        if (wait_status(0)) {
            CtrlSockMgr::close(CtrlSockMgr::Daemon);
            chan = CHAN_READY;
            return true;
        }
        return false;
    }
    if (now < retry_at) {
        return false;
    }
    return reconnect() == 0;
}

bool
Agent::splice(OConn& oc) {
    if (!bncl_ctrl_g.enabled || !arena) {
        return false;
    }
    uint64_t deadline = now_ms() + arena->cfg.dpipe_splice_tmo;
    std::unique_lock<std::timed_mutex> lk(ctl, std::defer_lock);
    if (!lk.try_lock_for(std::chrono::milliseconds(arena->cfg.dpipe_splice_tmo))) {
        return false;
    }
    if (!ensure_control_socket()) {
        return false;
    }
    auto sock = CtrlSockMgr::agent();
    std::vector<uint8_t> msg;
    bncl::proto::enc_op(BNCL_OP_SPLICE, msg);
    uint64_t now = now_ms();
    int left = 0;
    if (now < deadline) {
        left = static_cast<int>(deadline - now);
    }
    if (bncl_fd_send(sock, msg.data(), msg.size(), &oc.fd, 1, left) != 0) {
        CtrlSockMgr::reset();
        chan = CHAN_NONE;
        retry_at = now + RETRY_MS;
        return false;
    }
    bncl::proto::SpliceResp resp;
    for (;;) {
        now = now_ms();
        uint8_t buf[16];
        if (now >= deadline) {
            /* the daemon unsplices if its response cannot be delivered */
            CtrlSockMgr::reset();
            chan = CHAN_NONE;
            retry_at = now + RETRY_MS;
            return false;
        }
        ssize_t k = bncl_fd_recv(sock, buf, sizeof(buf), nullptr, nullptr,
                                 static_cast<int>(deadline - now));
        if (k == 0 || (k < 0 && errno != EINTR && errno != EAGAIN && errno != ETIMEDOUT)) {
            CtrlSockMgr::reset();
            chan = CHAN_NONE;
            retry_at = now + RETRY_MS;
            return false;
        }
        if (k < 0) {
            continue;
        }
        const uint8_t* p = buf;
        bncl::proto::Rc rc = resp.feed(p, buf + k);
        if (rc == bncl::proto::Rc::BAD) {
            CtrlSockMgr::reset();
            chan = CHAN_NONE;
            return false;
        }
        if (rc == bncl::proto::Rc::DONE) {
            break;
        }
    }
    if (resp.status != BNCL_STATUS_OK) {
        return false;
    }
    oc.dpipe_id = resp.dpipe_id;
    return true;
}

void
Agent::put(const bncl_stmt* st, bool error, const uint8_t* data, size_t len) {
    bncl::proto::Opts o;
    o.error = error;
    std::vector<uint8_t> msg;
    bncl::proto::enc_cache_put(mysql::StmtPtr::from(st).offset(), o, data, len, msg);

    std::lock_guard<std::timed_mutex> lk(ctl);
    if (!ensure_control_socket()) {
        return;
    }
    if (bncl_fd_send(CtrlSockMgr::agent(), msg.data(), msg.size(), nullptr, 0, PUT_TMO_MS) != 0) {
        CtrlSockMgr::reset();
        chan = CHAN_NONE;
        retry_at = now_ms() + RETRY_MS;
    }
}

void
Agent::fork_child() {
    if (CtrlSockMgr::agent() >= 0) {
        socklen_t len = 0;
        getsockopt(CtrlSockMgr::agent(), SOL_BNCL, SO_BNCL_AGENT_PREPREG, nullptr, &len);
    }
    {
        /* the parent's leases are in the parent's block */
        std::lock_guard<std::mutex> lk(lease_lock);
        stmt2lease.clear();
        AgentRegistration::reset();
        map = 0;
    }
    reg_after = 0;
    CtrlSockMgr::reset();
    chan = CHAN_NONE;
    retry_at = 0;
    tracker.reset_all();
}

int
AgentRegistration::map_ptr(uint64_t offset) {
    if (offset + sizeof(bncl_agent_reg) > sizeof(bncl_arena)) {
        return -1;
    }
    auto* r = reinterpret_cast<Ptr>(static_cast<char*>(bncl_arenas_g.main_arena) + offset);
    bncl_lease_table& t = r->leases;
    LeaseFreelist::init(t);
    for (uint16_t ii = 0; ii < BNCL_LEASES_MAX; ii++) {
        t.leases[ii].refcount = 0;
        LeaseFreelist::push(t, ii);
    }
    ptr = r;
    return 0;
}

bool
Agent::ensure_registration() {
    if (AgentRegistration::valid()) {
        return true;
    }
    if (now_ms() < reg_after) {
        return false;
    }
    const bncl_cfg& c = arena->cfg;
    auto sock = CtrlSockMgr::agent();
    for (uint32_t ii = 0; sock >= 0 && ii < c.reg_tries; ii++) {
        uint64_t off = 0;
        socklen_t len = sizeof(off);
        if (getsockopt(sock, SOL_BNCL, SO_BNCL_AGENT_GETREG, &off, &len) == 0 &&
            AgentRegistration::map_ptr(off) == 0) {
            return true;
        }
        if (ii + 1 < c.reg_tries) {
            usleep(c.reg_wait);
        }
    }
    reg_after = now_ms() + c.reg_backoff;
    return false;
}

bool
Agent::lease(bncl_arptr obj, uint32_t flags) {
    bncl_lease_table& t = AgentRegistration::leases();
    auto it = stmt2lease.find(obj);
    if (it != stmt2lease.end()) {
        t.leases[it->second].refcount++;
        return true;
    }
    uint16_t slot = LeaseFreelist::pop(t);
    if (slot == LeaseFList::NONE) {
        return false;
    }
    std::atomic<uint32_t>* rcp = &mysql::StmtPtr(obj)->refcount;
    if (flags & BNCL_LEASE_F_LOOKUP) {
        rcp = &mysql::MapPtr(obj)->refcount;
    }
    auto& rc = *rcp;
    uint32_t cur = rc.load(std::memory_order_acquire);
    do {
        if (cur == 0) {
            LeaseFreelist::push(t, slot);
            return false;
        }
    } while (!rc.compare_exchange_weak(cur, cur + 1, std::memory_order_acq_rel));

    t.leases[slot].obj = obj;
    t.leases[slot].refcount = 1;
    t.leases[slot].flags = flags;
    stmt2lease.emplace(obj, slot);
    return true;
}

void
Agent::unlease(bncl_arptr obj) {
    auto it = stmt2lease.find(obj);
    if (it == stmt2lease.end()) {
        return;
    }
    bncl_lease_table& t = AgentRegistration::leases();
    bncl_lease& l = t.leases[it->second];
    if (--l.refcount != 0) {
        return;
    }
    uint32_t flags = l.flags;
    LeaseFreelist::push(t, static_cast<uint16_t>(it->second));
    stmt2lease.erase(it);
    if (flags & BNCL_LEASE_F_LOOKUP) {
        mysql::MapPtr(obj)->refcount.fetch_sub(1, std::memory_order_acq_rel);
    } else {
        mysql::StmtPtr(obj)->refcount.fetch_sub(1, std::memory_order_acq_rel);
    }
}

bncl_stmt*
Agent::find_statement(mysql::Query<mysql::SqlQuery>& q) {
    if (!arena) {
        return nullptr;
    }
    if (!AgentRegistration::valid()) {
        /* a forked child registers through reconnect() */
        std::unique_lock<std::timed_mutex> ck(ctl, std::try_to_lock);
        if (!ck.owns_lock() || !ensure_control_socket() || !ensure_registration()) {
            return nullptr;
        }
    }
    std::lock_guard<std::mutex> lk(lease_lock);
    mysql::MapPtr cur = lookup.current();
    if (!cur) {
        return nullptr;
    }
    if (cur.offset() != map.offset()) {
        if (!lease(cur.offset(), BNCL_LEASE_F_LOOKUP)) {
            return nullptr;
        }
        if (lookup.current().offset() != cur.offset()) {
            /* the version was released and its block reused before the lease */
            unlease(cur.offset());
            return nullptr;
        }
        if (map) {
            unlease(map.offset());
        }
        map = cur;
    }
    bncl_stmt* st = lookup.find(q, true, map);
    if (!st || !lease(mysql::StmtPtr::from(st).offset(), 0)) {
        return nullptr;
    }
    return st;
}

void
Agent::release_statement(bncl_stmt* st) {
    std::lock_guard<std::mutex> lk(lease_lock);
    if (AgentRegistration::valid()) {
        unlease(mysql::StmtPtr::from(st).offset());
    }
}
} // namespace bncl::agent

/* --- requests -------------------------------------------------------------- */

namespace bncl::agent {

bool
OConn::send_leftover(Hook h, int flags, ssize_t& rv) {
    if (ooff >= qlen || dpipe_id != BNCL_DPIPE_NONE) {
        return true;
    }
    int r = flush_to_origin(h, flags, rv);
    if (r == -1) {
        abandon();
        obuf.clear();
        qlen = 0;
        ooff = 0;
        skip = 0;
    }
    return r == 1;
}

ssize_t
OConn::write_request(const void* buf, size_t len, Hook h, int flags) {
    ssize_t rv;
    if (skip) {
        if (flush_to_origin(h, flags, rv) != 1) {
            return rv;
        }
        size_t n = skip;
        skip = 0;
        if (n > len) {
            n = len;
        }
        return static_cast<ssize_t>(n);
    }

    proto.last_op = mysql::LastIOOp::SEND;
    if (state == State::CACHE_FETCH) {
        give_up(false, h, flags, rv);
    } else if (state == State::ORIGIN_READ_THROUGH || state == State::ORIGIN_REWRITE) {
        iobuf.clear();
        state = State::INIT;
    }

    const auto* b = static_cast<const uint8_t*>(buf);
    obuf.insert(obuf.end(), b, b + len);
    bool upgrade = false;
    for (;;) {
        std::string_view rest(reinterpret_cast<const char*>(obuf.data()) + qlen,
                              obuf.size() - qlen);
        size_t used = mysql::request_size(rest);
        if (!used) {
            break;
        }
        std::string_view q;
        mysql::ParseStatus st = proto.feed_request(rest.substr(0, used), q);
        if (st == mysql::ParseStatus::OK && qlen == 0 && used == obuf.size() && !q.empty()) {
            qlen = static_cast<uint32_t>(used);
            ooff = qlen;
            if (intercept_begin(q)) {
                return static_cast<ssize_t>(len);
            }
            ooff = 0;
            break;
        }
        qlen += static_cast<uint32_t>(used);
        if (st == mysql::ParseStatus::TLS_UPGRADE) {
            upgrade = true;
            break;
        }
        if (st != mysql::ParseStatus::OK) {
            qlen = static_cast<uint32_t>(obuf.size());
            break;
        }
    }
    int r = flush_to_origin(h, flags, rv);
    if (r != 1) {
        if (r == -1) {
            abandon();
        }
        skip = static_cast<uint32_t>(len);
        return rv;
    }
    if (upgrade) {
        Agent::get().tracker.ignore(fd, FDIGNORE_SYS);
    }
    return static_cast<ssize_t>(len);
}

ssize_t
OConn::handle_send(const void* buf, size_t len, int flags) {
    want_read = 0;
    return write_request(buf, len, Hook::SEND, flags);
}

int
OConn::handle_SSL_write(const void* buf, int num) {
    want_read = 0;
    return static_cast<int>(write_request(buf, static_cast<size_t>(num), Hook::SSL_WRITE, 0));
}

int
OConn::handle_SSL_write_ex(const void* buf, size_t num, size_t* written) {
    want_read = 0;
    ssize_t rv = write_request(buf, num, Hook::SSL_WRITE_EX, 0);
    if (rv <= 0) {
        if (written) {
            *written = 0;
        }
        return 0;
    }
    if (written) {
        *written = static_cast<size_t>(rv);
    }
    return 1;
}

ssize_t
OConn::handle_recv(void* buf, size_t len, int flags) {
    ssize_t rv;
    want_read = 0;
    if (!send_leftover(Hook::RECV, flags, rv)) {
        return rv;
    }
    if (is_intercepting() && intercept_continue(buf, len, Hook::RECV, flags, rv)) {
        return rv;
    }
    ssize_t nr = bncl_real_g.recv(fd, buf, len, flags);
    if (nr > 0) {
        parse_recv(static_cast<const uint8_t*>(buf), static_cast<size_t>(nr));
    }
    return nr;
}

int
OConn::handle_SSL_read(void* buf, int num) {
    ssize_t rv;
    want_read = 0;
    if (!send_leftover(Hook::SSL_READ, 0, rv)) {
        return static_cast<int>(rv);
    }
    if (is_intercepting() &&
        intercept_continue(buf, static_cast<size_t>(num), Hook::SSL_READ, 0, rv)) {
        return static_cast<int>(rv);
    }
    int nr = bncl_real_g.ssl_read(ssl, buf, num);
    if (nr > 0) {
        parse_recv(static_cast<const uint8_t*>(buf), static_cast<size_t>(nr));
    }
    return nr;
}

int
OConn::handle_SSL_read_ex(void* buf, size_t num, size_t* readbytes) {
    ssize_t rv;
    want_read = 0;
    if (!send_leftover(Hook::SSL_READ_EX, 0, rv)) {
        if (readbytes) {
            *readbytes = 0;
        }
        return 0;
    }
    if (is_intercepting() && intercept_continue(buf, num, Hook::SSL_READ_EX, 0, rv)) {
        if (rv <= 0) {
            if (readbytes) {
                *readbytes = 0;
            }
            return 0;
        }
        if (readbytes) {
            *readbytes = static_cast<size_t>(rv);
        }
        return 1;
    }
    int r = bncl_real_g.ssl_read_ex(ssl, buf, num, readbytes);
    if (r == 1 && readbytes && *readbytes) {
        parse_recv(static_cast<const uint8_t*>(buf), *readbytes);
    }
    return r;
}

} // namespace bncl::agent

/* --- wrappers -------------------------------------------------------------- */

namespace {

using bncl::agent::Agent;
using bncl::agent::OConn;
using bncl::agent::SSL_ERROR_WANT_READ_V;

OConn*
conn(int fd, uint8_t ctx) {
    Agent& ag = Agent::get();
    bncl::agent::ClientFDInfo* info = nullptr;
    if (!ag.arena) {
        return nullptr;
    }
    return ag.tracker.get(fd, ctx, info);
}

OConn*
ssl_conn(void* ssl) {
    int fd = -1;
    if (bncl_real_g.ssl_get_fd) {
        fd = bncl_real_g.ssl_get_fd(ssl);
    }
    OConn* oc = conn(fd, bncl::agent::FDIGNORE_TLS);
    if (oc && !oc->tls) {
        oc->tls = true;
        oc->ssl = ssl;
        Agent::get().tracker.ignore(fd, bncl::agent::FDIGNORE_SYS);
    }
    return oc;
}

} // namespace

extern "C" ssize_t
bncl_send_wrapper(int fd, const void* buf, size_t len, int flags) {
    OConn* oc = nullptr;
    if (len) {
        oc = conn(fd, bncl::agent::FDIGNORE_SYS);
    }
    if (oc) {
        return oc->handle_send(buf, len, flags);
    }
    return bncl_real_g.send(fd, buf, len, flags);
}

extern "C" ssize_t
bncl_recv_wrapper(int fd, void* buf, size_t len, int flags) {
    OConn* oc = nullptr;
    if (len) {
        oc = conn(fd, bncl::agent::FDIGNORE_SYS);
    }
    if (oc) {
        return oc->handle_recv(buf, len, flags);
    }
    return bncl_real_g.recv(fd, buf, len, flags);
}

extern "C" int
bncl_connect_wrapper(int fd, const struct sockaddr* addr, socklen_t alen) {
    Agent::get().tracker.reset(fd);
    return bncl_real_g.connect(fd, addr, alen);
}

extern "C" int
bncl_close_wrapper(int fd) {
    Agent::get().tracker.reset(fd);
    return bncl_real_g.close(fd);
}

extern "C" int
bncl_ssl_write_wrapper(void* ssl, const void* buf, int num) {
    OConn* oc = nullptr;
    if (num > 0) {
        oc = ssl_conn(ssl);
    }
    if (oc) {
        return oc->handle_SSL_write(buf, num);
    }
    return bncl_real_g.ssl_write(ssl, buf, num);
}

extern "C" int
bncl_ssl_write_ex_wrapper(void* ssl, const void* buf, size_t num, size_t* written) {
    OConn* oc = nullptr;
    if (num) {
        oc = ssl_conn(ssl);
    }
    if (oc) {
        return oc->handle_SSL_write_ex(buf, num, written);
    }
    return bncl_real_g.ssl_write_ex(ssl, buf, num, written);
}

extern "C" int
bncl_ssl_read_wrapper(void* ssl, void* buf, int num) {
    OConn* oc = nullptr;
    if (num > 0) {
        oc = ssl_conn(ssl);
    }
    if (oc) {
        return oc->handle_SSL_read(buf, num);
    }
    return bncl_real_g.ssl_read(ssl, buf, num);
}

extern "C" int
bncl_ssl_read_ex_wrapper(void* ssl, void* buf, size_t num, size_t* readbytes) {
    OConn* oc = nullptr;
    if (num) {
        oc = ssl_conn(ssl);
    }
    if (oc) {
        return oc->handle_SSL_read_ex(buf, num, readbytes);
    }
    return bncl_real_g.ssl_read_ex(ssl, buf, num, readbytes);
}

extern "C" int
bncl_ssl_get_error_wrapper(const void* ssl, int ret) {
    if (ret <= 0 && bncl_real_g.ssl_get_fd) {
        bncl::agent::ClientFDInfo* info = nullptr;
        int fd = bncl_real_g.ssl_get_fd(ssl);
        OConn* oc = Agent::get().tracker.get(fd, bncl::agent::FDIGNORE_TLS, info);
        if (oc && oc->want_read) {
            return SSL_ERROR_WANT_READ_V;
        }
    }
    return bncl_real_g.ssl_get_error(ssl, ret);
}

extern "C" int
bncl_agent_channel_init() {
    return bncl::agent::Agent::get().channel_init();
}
