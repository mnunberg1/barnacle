/* SPDX-License-Identifier: GPL-2.0 */
#pragma once

/**
 * @file query.h
 * [AISLOP]: SQL statement parsing for statement lookup.
 *
 * - Pass 1 (`parse`): tokenize and screen. Cheap; rejects most queries.
 * - Pass 2 (`build`): lemon parse of the SELECT subset into a normalized tree.
 *   Run by the lookup, only for queries that pass the screen.
 */

#include "common/defs.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace bncl::mysql {

class SqlStatementLookup;

constexpr uint32_t SQL_NONE = 0xffffffffu;

struct Token {
    /** Token code from the generated grammar header. */
    uint16_t type;
    /** Offset in the statement text. */
    uint32_t off;
    uint32_t len;
};

enum class NodeKind : uint8_t {
    SELECT,
    /* SELECT clauses, children of SELECT */
    ITEMS,
    FROM,
    WHERE,
    GROUP,
    HAVING,
    ORDER,
    LIMIT,
    /* select item; `op` is ASC/DESC under ORDER */
    ITEM,
    STAR,
    COLUMN,
    LITERAL,
    PARAM,
    FUNC,
    UNARY,
    BINARY,
    IN,
    BETWEEN,
    SUBQUERY,
    TABLE,
    JOIN,
};

enum NodeFlag : uint8_t {
    NODE_NOT = 0x01,
    NODE_DISTINCT = 0x02,
    /** ITEM/TABLE/SUBQUERY: the last token of the span is an alias. */
    NODE_ALIAS = 0x04,
};

/** Tree node; children are a sibling list. Indexes are into `SqlQuery::nodes`. */
struct Node {
    NodeKind kind;
    /** NODE_* bits. */
    uint8_t flags;
    /** Operator or modifier token code. */
    uint16_t op;
    /** First token of the span. */
    uint32_t tok;
    uint32_t ntok;
    /** First child, or SQL_NONE. */
    uint32_t kid;
    /** Next sibling, or SQL_NONE. */
    uint32_t next;
    /** LITERAL/PARAM: slot number, in canonical order. */
    uint32_t slot;
    /** Shape hash of the subtree; literal values excluded. */
    uint64_t hash;
};

/** The outer `LIMIT`; rows [offset, offset + count). */
struct Limit {
    bool set = false;
    uint64_t count = 0;
    uint64_t offset = 0;
    /** BNCL_LIMIT_F_* bits: which of the two are `?`. */
    uint32_t param = 0;
};

/**
 * The delta between the user's query and the canonical one: what to project
 * out of a canonical result set. Owns its strings.
 */
struct QueryCustomization {
    struct Col {
        /** Qualifying table, if any. */
        std::string table;
        /** Column name. */
        std::string name;
        /** Alias the application asked for, if any. */
        std::string alias;
    };

    /** Requested columns in order; empty means all columns, as cached. */
    std::vector<Col> cols;
    Limit limit;

    /** Reset to all columns and no `LIMIT`. */
    void
    clear();
};

/** The parsed form of one statement, used by `SqlStatementLookup`. */
class SqlQuery {
public:
    using Lookup = SqlStatementLookup;

    /**
     * Pass 1. Tokenize; reject anything that is not a plain SELECT.
     * @param sql the statement text; must outlive this object's use
     * @return false if the query cannot be cached
     */
    bool
    parse(std::string_view sql);

    /**
     * Pass 2. Parse the tokens into a tree and normalize it.
     * @return false if the query is outside the supported subset
     */
    bool
    build();

    /** Hash of the set of referenced tables, from pass 1. */
    uint64_t
    tables() const {
        return tbl_hash;
    }

    /** Fingerprint with the outer limiter excluded, from pass 2. */
    uint64_t
    fp_nolimit() const {
        return fp_nl;
    }

    /** Fingerprint with the outer selector and limiter excluded, from pass 2. */
    uint64_t
    fp_body() const {
        return fp_nosel;
    }

    /** Number of value slots, literals and placeholders. */
    size_t
    nslots() const {
        return slot_nodes.size();
    }

    /** @return whether slot `i` is a `?` placeholder */
    bool
    is_param(size_t i) const;

    /** Canonical value of slot `i`; empty for a placeholder. */
    std::string_view
    value(size_t i) const;

    /** Fill `out` from the outer limiter, from pass 2. */
    void
    limiter(Limit& out) const;

    /**
     * Fill `qc` from the outer limiter and selector.
     * @return false if the selector is not plain columns; `qc.limit` is
     * filled regardless
     */
    bool
    customization(QueryCustomization& qc) const;

    /**
     * The query to send to the origin for `st`: the outer limiter replaced by
     * `st`'s rows, and the outer selector by its columns if it folds them.
     */
    void
    canonical(const bncl_stmt& st, std::string& out) const;

    /* used by the grammar */
    uint32_t
    add(NodeKind k, uint16_t op, uint32_t tok, uint32_t ntok);
    /** A LITERAL or PARAM node for token `tok`. */
    uint32_t
    add_value(uint32_t tok);
    /** Append `kid` and its siblings to `parent`'s children. */
    void
    append(uint32_t parent, uint32_t kid);
    /** Append `b` and its siblings to `a`'s siblings. */
    void
    link(uint32_t a, uint32_t b);
    void
    flag(uint32_t n, uint8_t f) {
        nodes[n].flags |= f;
    }
    void
    set_root(uint32_t n) {
        root = n;
    }

private:
    friend bool
    sql_parse(SqlQuery& q);

    /** @param valued literal values are part of the hash, not slots */
    void
    normalize(uint32_t n, bool valued);
    void
    number_slots(uint32_t n);
    void
    span(uint32_t n);
    uint32_t
    clause(NodeKind k) const;
    uint64_t
    ident(uint32_t tok, bool lower) const;
    uint64_t
    column(const Node& n) const;
    void
    literal(const Node& n, std::string& out) const;

    std::string_view sql;
    std::vector<Token> toks;
    std::vector<Node> nodes;
    /** The node of each slot, by slot. */
    std::vector<uint32_t> slot_nodes;
    /** Canonical slot values, by slot; see `val_off`. */
    std::string vals;
    /** Start of each slot's value in `vals`, plus the end. */
    std::vector<uint32_t> val_off;
    /** Sort space for normalize; segments stack with recursion. */
    std::vector<uint32_t> scratch;
    /** Table alias -> table name hash, for qualified columns. */
    std::vector<std::pair<uint64_t, uint64_t>> aliases;
    bool single_table = false;
    /** The SELECT node. */
    uint32_t root = SQL_NONE;
    /** Backs tables(). */
    uint64_t tbl_hash = 0;
    /** Backs fp_nolimit(). */
    uint64_t fp_nl = 0;
    /** Backs fp_body(). */
    uint64_t fp_nosel = 0;
};

/** Run the generated parser over `q`'s tokens. Defined in sql.y. */
bool
sql_parse(SqlQuery& q);

template <typename QueryInternals>
class Query {
public:
    /**
     * Pass 1; resets the object.
     * @return false if the query cannot be cached
     */
    bool
    parse(std::string_view buf) {
        return m_query.parse(buf);
    }

    /**
     * @param stmt the matched statement
     * @param ss out: the canonical query, for the origin
     * @param qc out: what to project from the canonical result; no columns
     * unless `stmt` has BNCL_STMT_F_FOLDS
     */
    void
    canonicalQuery(const bncl_stmt& stmt, std::string& ss, QueryCustomization& qc) const {
        m_query.canonical(stmt, ss);
        qc.clear();
        m_query.customization(qc);
        if (!(stmt.flags & BNCL_STMT_F_FOLDS)) {
            qc.cols.clear();
        }
    }

    const QueryInternals&
    internals() const {
        return m_query;
    }

private:
    QueryInternals m_query;
    friend typename QueryInternals::Lookup;
};

} // namespace bncl::mysql
