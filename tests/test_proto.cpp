// SPDX-License-Identifier: GPL-2.0
#include "common/defs.h"
#include "common/proto.h"

#include <gtest/gtest.h>
#include <sys/socket.h>
#include <unistd.h>

namespace bncl::proto {

/** Feed one byte at a time; return the final rc. */
template <typename P>
Rc
feed_bytes(P& parser, const std::vector<uint8_t>& b, size_t from) {
    Rc rc = Rc::NEED_MORE;
    for (size_t ii = from; ii < b.size(); ii++) {
        const uint8_t* p = &b[ii];
        rc = parser.feed(p, &b[ii] + 1);
        if (rc != Rc::NEED_MORE) {
            EXPECT_EQ(ii + 1, b.size());
            return rc;
        }
    }
    return rc;
}

TEST(Proto, OpOnly) {
    std::vector<uint8_t> b;
    enc_op(BNCL_OP_SPLICE, b);
    ASSERT_EQ(b.size(), 1u);
    const uint8_t* p = b.data();
    bncl_op op;
    ASSERT_EQ(parse_op(p, b.data() + b.size(), op), Rc::DONE);
    EXPECT_EQ(op, BNCL_OP_SPLICE);
}

TEST(Proto, CacheGetNoOptions) {
    std::vector<uint8_t> b;
    enc_cache_get(42, Opts(), b);
    const uint8_t* p = b.data();
    bncl_op op;
    ASSERT_EQ(parse_op(p, b.data() + b.size(), op), Rc::DONE);
    ASSERT_EQ(op, BNCL_OP_CACHE_GET);
    CacheGetReq r;
    ASSERT_EQ(feed_bytes(r, b, 1), Rc::DONE);
    EXPECT_EQ(r.stmt, 42u);
    EXPECT_FALSE(r.opts.has_wait_pending);
}

TEST(Proto, CacheGetWaitPending) {
    std::vector<uint8_t> b;
    Opts o;
    o.has_wait_pending = true;
    o.wait_pending = 3;
    enc_cache_get(7, o, b);
    CacheGetReq r;
    ASSERT_EQ(feed_bytes(r, b, 1), Rc::DONE);
    EXPECT_EQ(r.stmt, 7u);
    EXPECT_TRUE(r.opts.has_wait_pending);
    EXPECT_EQ(r.opts.wait_pending, 3u);
}

TEST(Proto, CachePutData) {
    std::vector<uint8_t> b;
    std::vector<uint8_t> rs = {1, 2, 3, 4, 5};
    enc_cache_put(9, Opts(), rs.data(), rs.size(), b);
    CachePutReq r;
    ASSERT_EQ(feed_bytes(r, b, 1), Rc::DONE);
    EXPECT_EQ(r.stmt, 9u);
    EXPECT_FALSE(r.opts.error);
    EXPECT_EQ(r.data, rs);
}

TEST(Proto, CachePutError) {
    std::vector<uint8_t> b;
    Opts o;
    o.error = true;
    enc_cache_put(9, o, nullptr, 0, b);
    CachePutReq r;
    ASSERT_EQ(feed_bytes(r, b, 1), Rc::DONE);
    EXPECT_TRUE(r.opts.error);
    EXPECT_TRUE(r.data.empty());
}

TEST(Proto, CachePutUnknownOption) {
    std::vector<uint8_t> b = {BNCL_OP_CACHE_PUT, 1, 99, 0, 0, 0, 0};
    CachePutReq r;
    const uint8_t* p = b.data() + 1;
    EXPECT_EQ(r.feed(p, b.data() + b.size()), Rc::BAD);
}

TEST(Proto, HelloResp) {
    std::vector<uint8_t> b;
    bncl_fdtype t[] = {BNCL_FD_ARENA, BNCL_FD_RECONNECT_QUEUE};
    enc_hello_resp(t, 2, b);
    HelloResp r;
    ASSERT_EQ(feed_bytes(r, b, 0), Rc::DONE);
    ASSERT_EQ(r.types.size(), 2u);
    EXPECT_EQ(r.types[0], BNCL_FD_ARENA);
    EXPECT_EQ(r.types[1], BNCL_FD_RECONNECT_QUEUE);
}

TEST(Proto, SpliceResp) {
    std::vector<uint8_t> ok, nf;
    enc_splice_resp(BNCL_STATUS_OK, 17, ok);
    enc_splice_resp(BNCL_STATUS_NOT_FOUND, 0, nf);
    SpliceResp a, b;
    ASSERT_EQ(feed_bytes(a, ok, 0), Rc::DONE);
    EXPECT_EQ(a.status, BNCL_STATUS_OK);
    EXPECT_EQ(a.dpipe_id, 17u);
    ASSERT_EQ(feed_bytes(b, nf, 0), Rc::DONE);
    EXPECT_EQ(b.status, BNCL_STATUS_NOT_FOUND);
    EXPECT_EQ(nf.size(), 1u);
}

TEST(Proto, CacheGetResp) {
    std::vector<uint8_t> rs(1000, 0xab);
    std::vector<uint8_t> ok, err;
    enc_cache_get_resp(BNCL_STATUS_OK, rs.data(), rs.size(), ok);
    enc_cache_get_resp(BNCL_STATUS_ERROR, nullptr, 0, err);
    CacheGetResp a, b;
    ASSERT_EQ(feed_bytes(a, ok, 0), Rc::DONE);
    EXPECT_EQ(a.rs, rs);
    ASSERT_EQ(feed_bytes(b, err, 0), Rc::DONE);
    EXPECT_EQ(b.status, BNCL_STATUS_ERROR);
}

TEST(Proto, BadStatus) {
    std::vector<uint8_t> b = {0x77};
    CacheGetResp r;
    const uint8_t* p = b.data();
    EXPECT_EQ(r.feed(p, b.data() + 1), Rc::BAD);
}

TEST(Proto, FdPassing) {
    int sp[2];
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sp), 0);
    int pass[2] = {dup(0), dup(1)};
    uint8_t msg[] = {BNCL_OP_SPLICE};
    ASSERT_EQ(bncl_fd_send(sp[0], msg, 1, pass, 2, 0), 0);
    uint8_t buf[8];
    int fds[4];
    size_t n = 4;
    ASSERT_EQ(bncl_fd_recv(sp[1], buf, sizeof(buf), fds, &n, 1000), 1);
    EXPECT_EQ(buf[0], BNCL_OP_SPLICE);
    ASSERT_EQ(n, 2u);
    close(fds[0]);
    close(fds[1]);
    close(pass[0]);
    close(pass[1]);
    n = 4;
    EXPECT_EQ(bncl_fd_recv(sp[1], buf, sizeof(buf), fds, &n, 10), -1);
    close(sp[0]);
    close(sp[1]);
}

TEST(Defs, FreelistEmpty) {
    bncl_dpipe_freelist fl{};
    DPipeFreelist::init(fl);
    EXPECT_EQ(DPipeFreelist::size(fl), 0u);
    EXPECT_EQ(DPipeFreelist::pop(fl), (uint32_t)BNCL_DPIPE_NONE);
}

TEST(Defs, FreelistLastInFirstOut) {
    bncl_dpipe_freelist fl{};
    DPipeFreelist::init(fl);
    DPipeFreelist::push(fl, 3);
    DPipeFreelist::push(fl, 7);
    DPipeFreelist::push(fl, 0);
    EXPECT_EQ(DPipeFreelist::size(fl), 3u);
    EXPECT_EQ(DPipeFreelist::pop(fl), 0u);
    EXPECT_EQ(DPipeFreelist::pop(fl), 7u);
    EXPECT_EQ(DPipeFreelist::pop(fl), 3u);
    EXPECT_EQ(DPipeFreelist::pop(fl), (uint32_t)BNCL_DPIPE_NONE);
    EXPECT_EQ(DPipeFreelist::size(fl), 0u);
}

TEST(Defs, FreelistZeroTries) {
    bncl_dpipe_freelist fl{};
    DPipeFreelist::init(fl);
    DPipeFreelist::push(fl, 1);
    EXPECT_EQ(DPipeFreelist::pop(fl, 0), (uint32_t)BNCL_DPIPE_NONE);
    EXPECT_EQ(DPipeFreelist::pop(fl), 1u);
}

TEST(Defs, FreelistLeaseSlots) {
    bncl_lease_table t{};
    LeaseFreelist::init(t);
    for (uint16_t ii = 0; ii < BNCL_LEASES_MAX; ii++) {
        LeaseFreelist::push(t, ii);
    }
    EXPECT_EQ(LeaseFreelist::size(t), (size_t)BNCL_LEASES_MAX);
    for (uint16_t ii = BNCL_LEASES_MAX; ii > 0; ii--) {
        EXPECT_EQ(LeaseFreelist::pop(t), ii - 1);
    }
    EXPECT_EQ(LeaseFreelist::pop(t), LeaseFList::NONE);
}

TEST(Defs, StmtElect) {
    bncl_stmt st{};

    EXPECT_EQ(bncl_stmt_elect(&st, 100, 5), 1);
    EXPECT_EQ(st.state.load(), (uint32_t)BNCL_STMT_PENDING);
    EXPECT_EQ(bncl_stmt_elect(&st, 103, 5), 0);
    EXPECT_EQ(bncl_stmt_elect(&st, 106, 5), 1);
    EXPECT_EQ(st.mtime.load(), 106u);
    st.state = BNCL_STMT_CACHED;
    EXPECT_EQ(bncl_stmt_elect(&st, 200, 5), 0);
}

} // namespace bncl::proto
