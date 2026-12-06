/* SPDX-License-Identifier: GPL-2.0 */
#pragma once

/**
 * @file defs.h
 * [AISLOP]: Shared arena contents, used by the kernel program, the agent and the
 * daemon. The arena is mapped at BNCL_ARENA_VA in every process, so pointers
 * in it are valid everywhere. It never holds file descriptors.
 */

#ifndef __VMLINUX_H__
#include <linux/bpf.h>
#include <stdint.h>
#endif

#include "common/alloc.h"

#ifdef __bpf__
#define __arena __attribute__((address_space(1)))
#else
#define __arena
#endif

#define BNCL_DPIPE_MAX 4096
#define BNCL_DPIPE_NONE 0xffffffffu
#define BNCL_STMT_NAME_MAX 256
#define BNCL_STMT_SLOT_MAX 32
#define BNCL_STMT_VALS_MAX 1024
#define BNCL_STMT_COLS_MAX 1024
#define BNCL_LEASES_MAX 64
#define BNCL_AGENT_REG_MAX 256
#define BNCL_STR_MAX 256
#define BNCL_ARENA_PAGES 4096
#define BNCL_ARENA_VA (1ULL << 44)

#define BNCL_RUN_DIR "/run/barnacle"
#define BNCL_PIN_DIR "/sys/fs/bpf/barnacle"
#define BNCL_ATTACH_SO "libbnclattach.so"
#define BNCL_ADMIN_SOCK BNCL_RUN_DIR "/admin.sock"

enum bncl_trans_proto {
    BNCL_TRANS_AUTO,
    BNCL_TRANS_TLS,
    BNCL_TRANS_PLAIN,
};

#define BNCL_CFG_PORT_MAX 16
#define BNCL_CFG_HOST_MAX 64

/** An intercept_host address, resolved at load time. 0.0.0.0 matches any. */
struct bncl_cfg_host {
    /** AF_INET or AF_INET6. */
    uint16_t family;
    /** Nonzero if the entry had a `!` prefix. */
    uint16_t exclude;
    /** The address; 4 bytes for AF_INET. */
    uint8_t addr[16];
};

/** `flags` of bncl_cfg */
#define BNCL_CFG_F_NO_TXNS 0x1u
#define BNCL_CFG_F_TRACK_NEW 0x2u

/** Configuration the agent and kernel read. Timeouts in milliseconds. */
struct bncl_cfg {
    /** BNCL_CFG_F_* */
    uint32_t flags;
    uint32_t nports;
    uint16_t intercept_port[BNCL_CFG_PORT_MAX];
    uint32_t nhosts;
    struct bncl_cfg_host intercept_host[BNCL_CFG_HOST_MAX];
    /** `trans_proto`; enum bncl_trans_proto. */
    uint32_t trans_proto;
    uint32_t dpipes_max;
    uint32_t dpipe_splice_tmo;
    uint32_t dpipe_cache_get_tmo;
    uint32_t cache_readthru_tmo;
    /** `registration_retry_attempts`: number of tries. */
    uint32_t reg_tries;
    /** `registration_retry_attempts`: microseconds between tries. */
    uint32_t reg_wait;
    /** `registration_retry_interval`. */
    uint32_t reg_backoff;
};

enum bncl_dpipe_state {
    BNCL_DPIPE_FREE,
    BNCL_DPIPE_BUSY,
    BNCL_DPIPE_REAP_CLIENT,
    BNCL_DPIPE_REAP_DAEMON,
};

/** Shared DPipe. Its id is its index in `bncl_arena.dpipes`. */
struct bncl_dpipe {
    /** enum bncl_dpipe_state; changed by CAS only. */
    BNCL_ATOMIC(uint32_t) state;
};

/** Free DPipe ids; a bncl::DPipeFreelist. */
struct bncl_dpipe_freelist {
    /** Low 32 bits the top free id or BNCL_DPIPE_NONE, high 32 bits a tag. */
    BNCL_ATOMIC(uint64_t) head;
    BNCL_ATOMIC(uint32_t) num;
    /** By free id: the free id below it. */
    BNCL_ATOMIC(uint32_t) next[BNCL_DPIPE_MAX];
};

/** Row count of a statement without `LIMIT`. */
#define BNCL_LIMIT_ALL 0xffffffffffffffffull
/** `Limit.param`: the count is `?`. */
#define BNCL_LIMIT_F_CNT 0x1
/** `Limit.param`: the offset is `?`. */
#define BNCL_LIMIT_F_OFF 0x2

enum bncl_stmt_state {
    BNCL_STMT_UNCACHED,
    BNCL_STMT_CACHED,
    BNCL_STMT_PENDING,
    BNCL_STMT_ERROR,
};

/** `flags` of bncl_stmt and bncl_stmt_map: the block is a bncl_stmt_map. */
#define BNCL_STMT_F_MAP 0x1u
/** The fingerprint excludes the outer selector. */
#define BNCL_STMT_F_FOLDS 0x2u
/** Template only: `LIMIT ?`. */
#define BNCL_STMT_F_PARAM_CNT 0x4u
/** Template only: `OFFSET ?`. */
#define BNCL_STMT_F_PARAM_OFF 0x8u
/** Template only: `LIMIT ?` or `OFFSET ?`. */
#define BNCL_STMT_F_PARAM (BNCL_STMT_F_PARAM_CNT | BNCL_STMT_F_PARAM_OFF)
/** `mrg_limit` is a percentage. */
#define BNCL_STMT_F_PCT_CNT 0x10u
/** `mrg_off` is a percentage. */
#define BNCL_STMT_F_PCT_OFF 0x20u

/**
 * [AISLOP]: A statement: configured, or an instance of a configured template.
 * - A block from `bncl_arena.alloc`; an instance's `vals` follow it in the
 *   same block.
 * - An instance shares its template's `cols` and `name`, and holds a
 *   reference on the template.
 */
struct bncl_stmt {
    /** BNCL_STMT_F_*; first in both bncl_stmt and bncl_stmt_map */
    uint32_t flags;
    /**
     * One per map holding it, one per instance of it, one while it is linked
     * into its template's instances, plus one per agent lease. 0 is final.
     */
    BNCL_ATOMIC(uint32_t) refcount;
    /** fp_body if BNCL_STMT_F_FOLDS, else fp_nolimit. */
    uint64_t fp;
    /** Bit i: slot i is fixed; its value is in `vals`. Else a placeholder. */
    uint32_t fixed;
    uint8_t nslots;
    uint16_t vals_len;
    /** `uint16_t off[nslots + 1]`, then the values; slot i is [off[i], off[i + 1]). */
    BNCL_ARENA_PTR(const char, MainArena) vals;
    /** Cached columns, as the canonical selector text; empty is `*`. */
    BNCL_ARENA_PTR(const char, MainArena) cols;
    uint16_t cols_len;
    uint16_t name_len;
    /** The configured name. */
    BNCL_ARENA_PTR(const char, MainArena) name;

    /** First cached row of the full result. */
    uint64_t limit_off;
    /** Number of cached rows; BNCL_LIMIT_ALL if there is no `LIMIT`. */
    uint64_t limit_cnt;
    /** `margins.offset`: rows, or a percentage if BNCL_STMT_F_PCT_OFF. */
    uint32_t mrg_off;
    /** `margins.limit`: rows, or a percentage if BNCL_STMT_F_PCT_CNT. */
    uint32_t mrg_limit;

    /** enum bncl_stmt_state; changed by CAS only. */
    BNCL_ATOMIC(uint32_t) state;
    /** Seconds; when `state` last changed. */
    BNCL_ATOMIC(uint32_t) mtime;

    /** Instance: its template. Otherwise 0. */
    BNCL_ARENA_PTR(bncl_stmt, MainArena) tmpl;
    /** Template: first instance. Instance: next instance. 0 ends. */
    BNCL_ATOMIC(BNCL_ARENA_PTR(bncl_stmt, MainArena)) next;
    /** Instance: seconds; last returned by a lookup. For LRU eviction. */
    BNCL_ATOMIC(uint32_t) atime;
    /** Template only: number of instances. */
    BNCL_ATOMIC(uint32_t) nvariants;
    /** Results served from the cache. Templates count none; their instances do. */
    BNCL_ATOMIC(uint64_t) hits;
    /** Hash of the set of referenced tables. */
    uint64_t tables;
    /** Template only; -1 is unlimited. */
    int32_t max_variants;
};

/** One version of the statement lookup table; a block from `bncl_arena.alloc`. */
struct bncl_stmt_map {
    /** BNCL_STMT_F_MAP */
    uint32_t flags;
    /** One for the daemon until it is retired, plus one per agent lease. 0 is final. */
    BNCL_ATOMIC(uint32_t) refcount;
    uint32_t nstmts;
    /** Entries in `tables`, and in the `bncl_arptr by_fp[nhash]` that follows it. */
    uint32_t nhash;
    /** Next older retired version, or 0. Daemon only. */
    BNCL_ARENA_PTR(bncl_stmt_map, MainArena) retired_next;
    /**
     * Set of `bncl_stmt.tables` values; 0 is empty. Linear probing.
     * `by_fp`: fp -> statement; 0 is empty. Linear probing; an fp may repeat.
     */
    uint64_t tables[];
};

/** Opaque; only accessed through the BNCL_AGENTID_ macros. */
typedef uint32_t bncl_agentid;
#define BNCL_AGENTID_INVALID ((bncl_agentid)0)
#define BNCL_AGENTID_IS_VALID(id) ((id) != BNCL_AGENTID_INVALID)

/** `flags` of bncl_lease: `obj` is a bncl_stmt_map rather than a bncl_stmt. */
#define BNCL_LEASE_F_LOOKUP 0x1u

/** An agent's hold on a statement or map version. */
struct bncl_lease {
    /** The leased statement or map version. */
    BNCL_ARENA_PTR(void, MainArena) obj;
    /** Holders within the agent, e.g. threads running the same statement. */
    uint32_t refcount;
    /** BNCL_LEASE_F_* */
    uint32_t flags;
};

/** All leases held by one agent; part of its registration block. */
struct bncl_lease_table {
    /** Low 32 bits the top free slot or 0xffff, high 32 bits a tag; a bncl::LeaseFreelist. */
    BNCL_ATOMIC(uint64_t) freehead;
    /** By free slot: the free slot below it. */
    BNCL_ATOMIC(uint16_t) freelist[BNCL_LEASES_MAX];
    struct bncl_lease leases[BNCL_LEASES_MAX];
    BNCL_ATOMIC(uint16_t) numfree;
};

struct bncl_agent_reg {
    /** The agent's id; maps to its pid in bncl_agentid_pid_map. */
    bncl_agentid agentid;
    struct bncl_lease_table leases;
};

/** The arena, from offset 0. */
struct bncl_arena {
    struct bncl_cfg cfg;
    struct bncl_dpipe dpipes[BNCL_DPIPE_MAX];
    /** Free DPipe ids. Daemon only. */
    struct bncl_dpipe_freelist freelist;
    /** The current map version, or 0. */
    BNCL_ATOMIC(BNCL_ARENA_PTR(bncl_stmt_map, MainArena)) map_cur;
    /** Newest superseded version not yet released, or 0. Daemon only. */
    BNCL_ARENA_PTR(bncl_stmt_map, MainArena) map_retired;
    /** Agent registration blocks; allocated by SO_BNCL_AGENT_GETREG. */
    struct bncl_agent_reg agents[BNCL_AGENT_REG_MAX];
    /** Manages the rest of the arena, after this struct. */
    struct bncl_alloc alloc;
};

#ifdef __cplusplus
static_assert(sizeof(struct bncl_arena) < BNCL_ARENA_PAGES * 4096ull, "arena too small");
#elif !defined(__bpf__)
_Static_assert(sizeof(struct bncl_arena) < BNCL_ARENA_PAGES * 4096ull, "arena too small");
#endif

#ifdef __cplusplus
inline bncl_alloc*
bncl::arena::traits::MainArena::state() {
    return &static_cast<bncl_arena*>(base())->alloc;
}

namespace bncl {

/** Freelist layout of `bncl_dpipe_freelist`. */
struct DPipeFList {
    using Type = bncl_dpipe_freelist;
    using Idx = uint32_t;
    using Head = BNCL_ATOMIC(uint64_t);
    using Link = BNCL_ATOMIC(Idx);
    static constexpr Idx NONE = BNCL_DPIPE_NONE;

    static Head& head(Type& t) {
        return t.head;
    }

    static Link*
    next(Type& t) {
        return t.next;
    }

    static Link&
    count(Type& t) {
        return t.num;
    }
};

/** Freelist layout of `bncl_lease_table`. */
struct LeaseFList {
    using Type = bncl_lease_table;
    using Idx = uint16_t;
    using Head = BNCL_ATOMIC(uint64_t);
    using Link = BNCL_ATOMIC(Idx);
    static constexpr Idx NONE = 0xffff;

    static Head&
    head(Type& t) {
        return t.freehead;
    }

    static Link*
    next(Type& t) {
        return t.freelist;
    }

    static Link&
    count(Type& t) {
        return t.numfree;
    }
};

using DPipeFreelist = Freelist<DPipeFList>;
using LeaseFreelist = Freelist<LeaseFList>;

} // namespace bncl
#endif

#ifndef __bpf__
#ifdef __cplusplus
extern "C" {
#endif

/**
 * [AISLOP]: Elect the caller as the reader for a statement.
 * CAS UNCACHED -> PENDING; or, if PENDING for longer than `tmo` seconds,
 * CAS `mtime` to `now`.
 * @return 1 if the caller is the reader
 */
int
bncl_stmt_elect(struct bncl_stmt* st, unsigned now, unsigned tmo);

#ifdef __cplusplus
}
#endif
#endif
