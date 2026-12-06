/* SPDX-License-Identifier: GPL-2.0 */
#pragma once

/**
 * @file lookup.h
 * Statement lookup over the arena's `bncl_stmt_map`, keyed by `SqlQuery`
 * fingerprints. The agent finds; the daemon builds and publishes versions.
 */

#include "common/defs.h"
#include "config/config.h"
#include "mysql/query.h"

#include <atomic>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace bncl::mysql {

using StmtPtr = arena::ArenaPtr<bncl_stmt, arena::MainArena>;
using MapPtr = arena::ArenaPtr<bncl_stmt_map, arena::MainArena>;

/** @return `m`'s fp -> statement table, of `m.nhash` entries */
inline bncl_arptr*
map_fps(const bncl_stmt_map& m) {
    return const_cast<bncl_arptr*>(reinterpret_cast<const bncl_arptr*>(m.tables + m.nhash));
}

/** @return `st`'s name */
inline std::string_view
stmt_name(const bncl_stmt& st) {
    return std::string_view(st.name, st.name_len);
}

/** @return `st`'s cached columns; empty is `*` */
inline std::string_view
stmt_cols(const bncl_stmt& st) {
    return std::string_view(st.cols, st.cols_len);
}

/** @return the value of fixed slot `i` */
inline std::string_view
stmt_val(const bncl_stmt& st, uint32_t i) {
    const char* p = st.vals;
    const auto* off = reinterpret_cast<const uint16_t*>(p);
    p += sizeof(uint16_t) * (st.nslots + 1u);
    return std::string_view(p + off[i], off[i + 1] - off[i]);
}

/**
 * Give the arena after `bncl_arena` to its allocator, and mark it as having no
 * map version. Daemon only, on a new arena.
 */
void
arena_heap_init(bncl_arena& a);

class SqlStatementLookup {
public:
    using MyQuery = Query<SqlQuery>;

    explicit SqlStatementLookup(bncl_arena* a) : arena(a) {
    }

    /* agent; callers serialize */

    /**
     * [AISLOP]: Screen `q` by its table set, run pass 2, then match fingerprint and
     * fixed slots. A matched template resolves to its instance for `q`'s
     * values.
     * @param generateFromPlaceholders create the instance if there is none
     * @param map a map version the caller holds a lease on
     * @return a statement that is not a template, or nullptr; no reference
     * is taken
     */
    bncl_stmt*
    find(MyQuery& q, bool generateFromPlaceholders, MapPtr map);

    /** The current map version, to lease; 0 if there is none. */
    MapPtr
    current() const;

    /* daemon */

    /**
     * Start building a new version.
     * @param n number of statements to be added
     * @return false if the arena is full
     */
    bool
    begin(unsigned n);

    /**
     * Parse `cfg.query` and add it to the version being built. A statement
     * whose name and parse are unchanged is kept, with its state.
     * @param err filled on failure
     */
    bool
    add(const StatementConfig& cfg, std::string& err);

    /** Make the built version current. */
    void
    publish();

    /**
     * Evict least recently used instances beyond `max_variants`, and release
     * what superseded map versions and templates hold once nothing else holds
     * them.
     * @param freed appended with the blocks freed
     */
    void
    gc(std::vector<bncl_arptr>& freed);

private:
    bncl_stmt*
    match(const bncl_stmt_map& m, const SqlQuery& q, uint64_t fp) const;
    bncl_stmt_map&
    building_map();
    /** Release a retired version's statements and the version itself. */
    void
    retire(bncl_stmt_map& old);

    /** Walk `t`'s instances for `q`'s values; create one if `gen`. */
    bncl_stmt*
    instance(bncl_stmt& t, const SqlQuery& q, bool gen);

    /**
     * Copy `s` into a new block.
     * @param out the block; 0 if `s` is empty
     * @return false if the arena is full
     */
    bool
    dup(std::string_view s, arena::ArenaPtr<const char, arena::MainArena>& out);

    bncl_arena* arena;

    /* daemon */
    /** Drop the daemon's hold on the statement or map version at `blk`. */
    void
    drop(bncl_arptr blk);
    /** Unlink `t`'s least recently used instances beyond `max_variants`. */
    void
    evict(bncl_stmt& t);
    /**
     * Free the members of `dropped` whose refcount is 0.
     * @param freed appended with the blocks freed
     */
    void
    sweep(std::vector<bncl_arptr>& freed);

    using NameMap = std::unordered_map<std::string, StmtPtr, SvHash, std::equal_to<>>;

    /** The version being built, or 0. */
    MapPtr building = 0;
    /** Unlinked instances; their holds are dropped on the next gc. */
    std::vector<StmtPtr> pending;
    /** Blocks the daemon has dropped a hold on, until they are freed. */
    std::unordered_set<bncl_arptr> dropped;
    /** Statement name -> statement, so `add` can keep an unchanged statement. */
    NameMap by_name;
};

} // namespace bncl::mysql
