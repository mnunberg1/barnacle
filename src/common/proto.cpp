// SPDX-License-Identifier: GPL-2.0
#include "common/proto.h"

#include <cerrno>
#include <cstring>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

/* --- descriptor passing --------------------------------------------------- */

#define BNCL_MAX_FDS 8

extern "C" int
bncl_fd_send(int sock, const void* buf, size_t len, const int* fds, size_t nfds, int timeout_ms) {
    union {
        char raw[CMSG_SPACE(sizeof(int) * BNCL_MAX_FDS)];
        cmsghdr align;
    } u;
    iovec iov = {const_cast<void*>(buf), len};
    msghdr m = {};
    const char* p = static_cast<const char*>(buf);
    size_t off = 0;

    if (nfds > BNCL_MAX_FDS) {
        errno = EINVAL;
        return -1;
    }
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    if (nfds) {
        memset(&u, 0, sizeof(u));
        m.msg_control = u.raw;
        m.msg_controllen = CMSG_SPACE(sizeof(int) * nfds);
        cmsghdr* c = CMSG_FIRSTHDR(&m);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(int) * nfds);
        memcpy(CMSG_DATA(c), fds, sizeof(int) * nfds);
    }
    while (off < len) {
        iov.iov_base = const_cast<char*>(p + off);
        iov.iov_len = len - off;
        ssize_t n = sendmsg(sock, &m, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN) {
                pollfd pfd = {sock, POLLOUT, 0};
                if (poll(&pfd, 1, timeout_ms) <= 0) {
                    errno = EAGAIN;
                    return -1;
                }
                continue;
            }
            return -1;
        }
        off += static_cast<size_t>(n);
        m.msg_control = nullptr;
        m.msg_controllen = 0;
    }
    return 0;
}

extern "C" ssize_t
bncl_fd_recv(int sock, void* buf, size_t len, int* fds, size_t* nfds, int timeout_ms) {
    union {
        char raw[CMSG_SPACE(sizeof(int) * BNCL_MAX_FDS)];
        cmsghdr align;
    } u;
    iovec iov = {buf, len};
    msghdr m = {};
    size_t cap = 0;
    if (nfds) {
        cap = *nfds;
    }

    if (nfds) {
        *nfds = 0;
    }
    if (timeout_ms >= 0) {
        pollfd pfd = {sock, POLLIN, 0};
        int r;
        do {
            r = poll(&pfd, 1, timeout_ms);
        } while (r < 0 && errno == EINTR);
        if (r <= 0) {
            if (r == 0) {
                errno = ETIMEDOUT;
            }
            return -1;
        }
    }
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = u.raw;
    m.msg_controllen = sizeof(u.raw);
    int rflags = MSG_CMSG_CLOEXEC;
    if (timeout_ms >= 0) {
        rflags |= MSG_DONTWAIT;
    }
    ssize_t n;
    do {
        n = recvmsg(sock, &m, rflags);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        return -1;
    }
    for (cmsghdr* c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
        if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) {
            continue;
        }
        size_t k = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        int* got = reinterpret_cast<int*>(CMSG_DATA(c));
        for (size_t ii = 0; ii < k; ii++) {
            if (nfds && *nfds < cap) {
                fds[(*nfds)++] = got[ii];
            } else {
                close(got[ii]);
            }
        }
    }
    return n;
}

/* --- codec ----------------------------------------------------------------- */

namespace bncl::proto {

namespace {

void
put8(std::vector<uint8_t>& out, uint8_t v) {
    out.push_back(v);
}

void
put32(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v));
    out.push_back(static_cast<uint8_t>(v >> 8));
    out.push_back(static_cast<uint8_t>(v >> 16));
    out.push_back(static_cast<uint8_t>(v >> 24));
}

uint32_t
get32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | static_cast<uint32_t>(p[1]) << 8 |
           static_cast<uint32_t>(p[2]) << 16 | static_cast<uint32_t>(p[3]) << 24;
}

/** Accumulate until `acc` holds `n` bytes. */
bool
take(const uint8_t*& p, const uint8_t* end, std::vector<uint8_t>& acc, size_t n) {
    while (acc.size() < n && p < end) {
        size_t k = n - acc.size();
        if (k > static_cast<size_t>(end - p)) {
            k = static_cast<size_t>(end - p);
        }
        acc.insert(acc.end(), p, p + k);
        p += k;
    }
    return acc.size() >= n;
}

void
enc_opts(const Opts& o, std::vector<uint8_t>& out) {
    uint8_t n = 0;
    if (o.has_wait_pending) {
        n++;
    }
    if (o.error) {
        n++;
    }
    put8(out, n);
    if (o.has_wait_pending) {
        put8(out, BNCL_OPT_WAIT_PENDING);
        put32(out, o.wait_pending);
    }
    if (o.error) {
        put8(out, BNCL_OPT_ERROR);
        put32(out, 1);
    }
}

constexpr size_t OPT_LEN = 5;

/** Apply one 5-byte option. @return false if unknown */
bool
dec_opt(const uint8_t* b, Opts& o) {
    switch (b[0]) {
    case BNCL_OPT_WAIT_PENDING:
        o.has_wait_pending = true;
        o.wait_pending = get32(b + 1);
        return true;
    case BNCL_OPT_ERROR:
        o.error = true;
        return true;
    default:
        return false;
    }
}

bool
valid_status(uint8_t s) {
    return s == BNCL_STATUS_OK || s == BNCL_STATUS_NOT_FOUND || s == BNCL_STATUS_ERROR;
}

} // namespace

void
enc_op(bncl_op op, std::vector<uint8_t>& out) {
    put8(out, static_cast<uint8_t>(op));
}

void
enc_cache_get(uint32_t stmt, const Opts& o, std::vector<uint8_t>& out) {
    put8(out, BNCL_OP_CACHE_GET);
    enc_opts(o, out);
    put32(out, stmt);
}

void
enc_cache_put(uint32_t stmt, const Opts& o, const uint8_t* data, size_t len,
              std::vector<uint8_t>& out) {
    put8(out, BNCL_OP_CACHE_PUT);
    enc_opts(o, out);
    put32(out, stmt);
    put32(out, static_cast<uint32_t>(len));
    out.insert(out.end(), data, data + len);
}

void
enc_hello_resp(const bncl_fdtype* types, size_t n, std::vector<uint8_t>& out) {
    put8(out, BNCL_STATUS_OK);
    put32(out, static_cast<uint32_t>(n * 4));
    for (size_t ii = 0; ii < n; ii++) {
        put32(out, static_cast<uint32_t>(types[ii]));
    }
}

void
enc_splice_resp(bncl_status st, uint32_t dpipe_id, std::vector<uint8_t>& out) {
    put8(out, static_cast<uint8_t>(st));
    if (st == BNCL_STATUS_OK) {
        put32(out, dpipe_id);
    }
}

void
enc_reconnect_resp(bncl_status st, std::vector<uint8_t>& out) {
    put8(out, static_cast<uint8_t>(st));
}

void
enc_cache_get_resp(bncl_status st, const uint8_t* rs, size_t len, std::vector<uint8_t>& out) {
    put8(out, static_cast<uint8_t>(st));
    if (st == BNCL_STATUS_OK) {
        put32(out, static_cast<uint32_t>(len));
        out.insert(out.end(), rs, rs + len);
    }
}

Rc
parse_op(const uint8_t*& p, const uint8_t* end, bncl_op& op) {
    if (p >= end) {
        return Rc::NEED_MORE;
    }
    uint8_t b = *p++;
    if (b > BNCL_OP_CACHE_PUT) {
        return Rc::BAD;
    }
    op = static_cast<bncl_op>(b);
    return Rc::DONE;
}

Rc
parse_status(const uint8_t*& p, const uint8_t* end, bncl_status& st) {
    if (p >= end) {
        return Rc::NEED_MORE;
    }
    uint8_t b = *p++;
    if (!valid_status(b)) {
        return Rc::BAD;
    }
    st = static_cast<bncl_status>(b);
    return Rc::DONE;
}

/* States: 0 num_options, 1 options, 2 stmt */
Rc
CacheGetReq::feed(const uint8_t*& p, const uint8_t* end) {
    for (;;) {
        switch (st) {
        case 0:
            if (!take(p, end, acc, 1)) {
                return Rc::NEED_MORE;
            }
            if (acc[0]) {
                st = 1;
            } else {
                st = 2;
            }
            break;
        case 1:
            if (!take(p, end, acc, 1 + acc[0] * OPT_LEN)) {
                return Rc::NEED_MORE;
            }
            for (size_t ii = 0; ii < acc[0]; ii++) {
                if (!dec_opt(acc.data() + 1 + ii * OPT_LEN, opts)) {
                    return Rc::BAD;
                }
            }
            st = 2;
            break;
        case 2: {
            size_t base = 1 + acc[0] * OPT_LEN;
            if (!take(p, end, acc, base + 4)) {
                return Rc::NEED_MORE;
            }
            stmt = get32(acc.data() + base);
            return Rc::DONE;
        }
        default:
            return Rc::BAD;
        }
    }
}

/* States: 0 num_options, 1 options, 2 stmt + size, 3 data */
Rc
CachePutReq::feed(const uint8_t*& p, const uint8_t* end) {
    for (;;) {
        switch (st) {
        case 0:
            if (!take(p, end, acc, 1)) {
                return Rc::NEED_MORE;
            }
            if (acc[0]) {
                st = 1;
            } else {
                st = 2;
            }
            break;
        case 1:
            if (!take(p, end, acc, 1 + acc[0] * OPT_LEN)) {
                return Rc::NEED_MORE;
            }
            for (size_t ii = 0; ii < acc[0]; ii++) {
                if (!dec_opt(acc.data() + 1 + ii * OPT_LEN, opts)) {
                    return Rc::BAD;
                }
            }
            st = 2;
            break;
        case 2: {
            size_t base = 1 + acc[0] * OPT_LEN;
            if (!take(p, end, acc, base + 8)) {
                return Rc::NEED_MORE;
            }
            stmt = get32(acc.data() + base);
            want = get32(acc.data() + base + 4);
            if (want > BNCL_PUT_MAX) {
                return Rc::BAD;
            }
            data.clear();
            data.reserve(want);
            st = 3;
            break;
        }
        case 3: {
            size_t k = want - data.size();
            if (k > static_cast<size_t>(end - p)) {
                k = static_cast<size_t>(end - p);
            }
            data.insert(data.end(), p, p + k);
            p += k;
            if (data.size() == want) {
                return Rc::DONE;
            }
            return Rc::NEED_MORE;
        }
        default:
            return Rc::BAD;
        }
    }
}

/* States: 0 status, 1 size, 2 types */
Rc
HelloResp::feed(const uint8_t*& p, const uint8_t* end) {
    for (;;) {
        switch (st) {
        case 0:
            if (!take(p, end, acc, 1)) {
                return Rc::NEED_MORE;
            }
            if (acc[0] != BNCL_STATUS_OK) {
                return Rc::BAD;
            }
            st = 1;
            break;
        case 1:
            if (!take(p, end, acc, 5)) {
                return Rc::NEED_MORE;
            }
            left = get32(acc.data() + 1);
            if (left % 4 || left > 4 * 64) {
                return Rc::BAD;
            }
            st = 2;
            break;
        case 2:
            if (!take(p, end, acc, 5 + left)) {
                return Rc::NEED_MORE;
            }
            types.clear();
            for (uint32_t ii = 0; ii < left / 4; ii++) {
                types.push_back(static_cast<bncl_fdtype>(get32(acc.data() + 5 + ii * 4)));
            }
            return Rc::DONE;
        default:
            return Rc::BAD;
        }
    }
}

/* States: 0 status, 1 dpipe_id */
Rc
SpliceResp::feed(const uint8_t*& p, const uint8_t* end) {
    for (;;) {
        switch (st) {
        case 0:
            if (!take(p, end, acc, 1)) {
                return Rc::NEED_MORE;
            }
            if (!valid_status(acc[0])) {
                return Rc::BAD;
            }
            status = static_cast<bncl_status>(acc[0]);
            if (status != BNCL_STATUS_OK) {
                return Rc::DONE;
            }
            st = 1;
            break;
        case 1:
            if (!take(p, end, acc, 5)) {
                return Rc::NEED_MORE;
            }
            dpipe_id = get32(acc.data() + 1);
            return Rc::DONE;
        default:
            return Rc::BAD;
        }
    }
}

/* States: 0 status, 1 size, 2 rows */
Rc
CacheGetResp::feed(const uint8_t*& p, const uint8_t* end) {
    for (;;) {
        switch (st) {
        case 0:
            if (!take(p, end, acc, 1)) {
                return Rc::NEED_MORE;
            }
            if (!valid_status(acc[0])) {
                return Rc::BAD;
            }
            status = static_cast<bncl_status>(acc[0]);
            if (status != BNCL_STATUS_OK) {
                return Rc::DONE;
            }
            st = 1;
            break;
        case 1:
            if (!take(p, end, acc, 5)) {
                return Rc::NEED_MORE;
            }
            want = get32(acc.data() + 1);
            if (want > BNCL_PUT_MAX) {
                return Rc::BAD;
            }
            rs.clear();
            rs.reserve(want);
            st = 2;
            break;
        case 2: {
            size_t k = want - rs.size();
            if (k > static_cast<size_t>(end - p)) {
                k = static_cast<size_t>(end - p);
            }
            rs.insert(rs.end(), p, p + k);
            p += k;
            if (rs.size() == want) {
                return Rc::DONE;
            }
            return Rc::NEED_MORE;
        }
        default:
            return Rc::BAD;
        }
    }
}

} // namespace bncl::proto
