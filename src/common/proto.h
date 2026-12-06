/* SPDX-License-Identifier: GPL-2.0 */
#pragma once

/**
 * @file proto.h
 * [AISLOP]: Agent<->daemon protocol: names, the agent's control section, descriptor
 * passing, and the TLV codec.
 *
 * - Command: `[OPCODE][PAYLOAD]`, or with options
 *   `[OPCODE][num_options][option,value]...[PAYLOAD]`
 * - Variable-length payloads are size-prefixed; fixed-length ones are not
 * - One parsing state machine per command
 */

#ifdef __cplusplus
extern "C" {
#endif

enum bncl_op {
    BNCL_OP_HELLO,
    BNCL_OP_SPLICE,
    BNCL_OP_RECONNECT,
    BNCL_OP_CACHE_GET,
    BNCL_OP_CACHE_PUT,
};

enum bncl_status {
    BNCL_STATUS_OK,
    BNCL_STATUS_NOT_FOUND,
    BNCL_STATUS_ERROR,
};

enum bncl_opt {
    BNCL_OPT_WAIT_PENDING, /* CACHE_GET, seconds */
    BNCL_OPT_ERROR,        /* CACHE_PUT: payload is the SQL error */
};

/** Types of the descriptors in a HELLO response. */
enum bncl_fdtype {
    BNCL_FD_ARENA,
    BNCL_FD_RECONNECT_QUEUE,
};

/** Largest CACHE_PUT / CACHE_GET payload. */
#define BNCL_PUT_MAX (16u * 1024 * 1024)

#define SOL_BNCL 0x424e43
#define SO_BNCL_UNSPLICE 1
#define SO_BNCL_RECONNECT 3
/** Arena offset of the caller's `bncl_agent_reg`; allocated if it is a placeholder. */
#define SO_BNCL_AGENT_GETREG 4
/** Fork child: mark the process as waiting for a registration block. */
#define SO_BNCL_AGENT_PREPREG 5
/** Tag a new control socket. */
#define SO_BNCL_AGENT_PREPSOCK 6

#ifndef __bpf__
#include <stddef.h>
#include <sys/types.h>

/** The agent's control section. The daemon finds it by BNCL_CTRL_SYM. */
struct bncl_ipc_ctrl {
    /** Control socketpair, by BNCL_CTRL_SOCK_*; -1 if closed. */
    int sock[2];
    /** Set to 0 by the daemon (`detach`) to stop intercepting. */
    int enabled;
};

#define BNCL_CTRL_SOCK_AGENT 0
#define BNCL_CTRL_SOCK_DAEMON 1
#define BNCL_CTRL_SYM "bncl_ctrl_g"

extern struct bncl_ipc_ctrl bncl_ctrl_g;

/**
 * Send `len` bytes with `nfds` descriptors attached (SCM_RIGHTS).
 * @param timeout_ms how long to wait for buffer space; negative waits forever
 * @return 0 on success
 */
int
bncl_fd_send(int sock, const void* buf, size_t len, const int* fds, size_t nfds, int timeout_ms);

/**
 * [AISLOP]: Receive up to `len` bytes and any descriptors.
 * @param nfds in: capacity of `fds`; out: descriptors received
 * @param timeout_ms negative blocks
 * @return bytes received, 0 on EOF, -1 on error/timeout
 */
ssize_t
bncl_fd_recv(int sock, void* buf, size_t len, int* fds, size_t* nfds, int timeout_ms);
#endif

#ifdef __cplusplus
}

#include <cstdint>
#include <vector>

namespace bncl::proto {

enum class Rc { DONE, NEED_MORE, BAD };

struct Opts {
    bool has_wait_pending = false;
    /** CACHE_PUT: the payload is the SQL error. */
    bool error = false;
    /** CACHE_GET `wait_pending`, in seconds. */
    uint32_t wait_pending = 0;
};

/*
 * Encoders append to `out`.
 */

/** A command with no payload: HELLO, SPLICE or RECONNECT. */
void
enc_op(bncl_op op, std::vector<uint8_t>& out);

/** @param stmt the statement's arena offset */
void
enc_cache_get(uint32_t stmt, const Opts& o, std::vector<uint8_t>& out);

/**
 * CACHE_PUT for `stmt`, the statement's arena offset. No response.
 * @param data the result set, or the SQL error if `o.error`
 * @param len length of `data`
 */
void
enc_cache_put(uint32_t stmt, const Opts& o, const uint8_t* data, size_t len,
              std::vector<uint8_t>& out);

/**
 * HELLO response; the descriptors themselves go with it as SCM_RIGHTS.
 * @param types the type of each descriptor, in order
 * @param n number of descriptors
 */
void
enc_hello_resp(const bncl_fdtype* types, size_t n, std::vector<uint8_t>& out);

/** SPLICE response; `dpipe_id` is sent only with BNCL_STATUS_OK. */
void
enc_splice_resp(bncl_status st, uint32_t dpipe_id, std::vector<uint8_t>& out);

void
enc_reconnect_resp(bncl_status st, std::vector<uint8_t>& out);

/**
 * CACHE_GET response.
 * @param rs the result set, sent only with BNCL_STATUS_OK
 * @param len length of `rs`
 */
void
enc_cache_get_resp(bncl_status st, const uint8_t* rs, size_t len, std::vector<uint8_t>& out);

/**
 * Per-command parsers. `feed` consumes from `p` up to `end` and advances `p`;
 * call again with more bytes on NEED_MORE.
 */

/** Daemon side: the opcode byte of a request. */
Rc
parse_op(const uint8_t*& p, const uint8_t* end, bncl_op& op);

/** CACHE_GET request, after its opcode. */
class CacheGetReq {
public:
    Rc
    feed(const uint8_t*& p, const uint8_t* end);
    /** The statement's arena offset. */
    uint32_t stmt = 0;
    Opts opts;

private:
    int st = 0;
    /** Bytes of the fixed-size part received so far. */
    std::vector<uint8_t> acc;
};

/** CACHE_PUT request, after its opcode. */
class CachePutReq {
public:
    Rc
    feed(const uint8_t*& p, const uint8_t* end);
    /** The statement's arena offset. */
    uint32_t stmt = 0;
    Opts opts;
    /** The result set, or the SQL error if `opts.error`. */
    std::vector<uint8_t> data;

private:
    int st = 0;
    /** Length of `data` when complete. */
    uint32_t want = 0;
    /** Bytes of the fixed-size part received so far. */
    std::vector<uint8_t> acc;
};

/** Agent side: HELLO response. */
class HelloResp {
public:
    Rc
    feed(const uint8_t*& p, const uint8_t* end);
    /** Type of each descriptor that came with the response, in order. */
    std::vector<bncl_fdtype> types;

private:
    int st = 0;
    /** Length of the type list, in bytes. */
    uint32_t left = 0;
    /** Bytes received so far. */
    std::vector<uint8_t> acc;
};

/** Agent side: SPLICE response. */
class SpliceResp {
public:
    Rc
    feed(const uint8_t*& p, const uint8_t* end);
    bncl_status status = BNCL_STATUS_ERROR;
    /** The leased DPipe, if BNCL_STATUS_OK. */
    uint32_t dpipe_id = 0;

private:
    int st = 0;
    /** Bytes received so far. */
    std::vector<uint8_t> acc;
};

/** Agent side: CACHE_GET response. */
class CacheGetResp {
public:
    Rc
    feed(const uint8_t*& p, const uint8_t* end);
    bncl_status status = BNCL_STATUS_ERROR;
    /** The result set, if BNCL_STATUS_OK. */
    std::vector<uint8_t> rs;

private:
    int st = 0;
    /** Length of `rs` when complete. */
    uint32_t want = 0;
    /** Bytes of the fixed-size part received so far. */
    std::vector<uint8_t> acc;
};

/** RECONNECT response: a status only. */
Rc
parse_status(const uint8_t*& p, const uint8_t* end, bncl_status& st);

} // namespace bncl::proto
#endif
