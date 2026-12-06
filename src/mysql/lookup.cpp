// SPDX-License-Identifier: GPL-2.0
#include "mysql/lookup.h"

#include <atomic>
#include <cstddef>
#include <cstring>
#include <ctime>
#include <strings.h>

namespace bncl::mysql {

static_assert(offsetof(bncl_stmt, flags) == 0 && offsetof(bncl_stmt_map, flags) == 0,
              "a block's flags come first");

namespace {

constexpr unsigned MAP_HASH_MIN = 16;

uint32_t
now_s() {
    return static_cast<uint32_t>(time(nullptr));
}

uint32_t
load(const std::atomic<uint32_t>& v) {
    return v.load(std::memory_order_acquire);
}

StmtPtr
load(const std::atomic<StmtPtr>& v) {
    return v.load(std::memory_order_acquire);
}

/** @return the refcount of the statement or map version at `blk` */
std::atomic<uint32_t>&
refs(bncl_arptr blk) {
    StmtPtr st = blk;
    if (st->flags & BNCL_STMT_F_MAP) {
        return MapPtr(blk)->refcount;
    }
    return st->refcount;
}

/** Increment `rc` unless it is 0. @return false if it was 0 */
bool
ref(std::atomic<uint32_t>& rc) {
    uint32_t cur = rc.load(std::memory_order_acquire);
    do {
        if (cur == 0) {
            return false;
        }
    } while (!rc.compare_exchange_weak(cur, cur + 1, std::memory_order_acq_rel));
    return true;
}

uint32_t
slot_mask(uint32_t n) {
    if (n >= 32) {
        return 0xffffffffu;
    }
    return (1u << n) - 1;
}

bool
is_template(const bncl_stmt& st) {
    return !st.tmpl &&
           ((st.fixed & slot_mask(st.nslots)) != slot_mask(st.nslots) ||
            (st.flags & BNCL_STMT_F_PARAM));
}

uint64_t
add_sat(uint64_t a, uint64_t b) {
    if (a > BNCL_LIMIT_ALL - 1 - b) {
        return BNCL_LIMIT_ALL - 1;
    }
    return a + b;
}

/** Rows [off, off + cnt) hold the rows `ql` asks for. */
bool
covers(uint64_t off, uint64_t cnt, const Limit& ql) {
    if (ql.offset < off) {
        return false;
    }
    if (cnt == BNCL_LIMIT_ALL) {
        return true;
    }
    return ql.set && ql.count <= cnt && ql.offset - off <= cnt - ql.count;
}

/** `m` of `base`: rows, or a percentage of `base`. */
uint64_t
margin(uint32_t m, bool pct, uint64_t base) {
    if (!pct) {
        return m;
    }
    return base / 100 * m + base % 100 * m / 100;
}

/**
 * The rows an instance of `t` caches for a query asking for `ql`.
 * @return false if no instance of `t` can hold them
 */
bool
inst_window(const bncl_stmt& t, const Limit& ql, uint64_t& off, uint64_t& cnt) {
    off = t.limit_off;
    if (t.flags & BNCL_STMT_F_PARAM_OFF) {
        uint64_t m = margin(t.mrg_off, t.flags & BNCL_STMT_F_PCT_OFF, ql.offset);
        if (m > ql.offset) {
            m = ql.offset;
        }
        off = ql.offset - m;
    }
    if (ql.offset < off) {
        return false;
    }
    cnt = t.limit_cnt;
    if (t.flags & BNCL_STMT_F_PARAM_CNT) {
        if (!ql.set) {
            return false;
        }
        cnt = add_sat(ql.count, margin(t.mrg_limit, t.flags & BNCL_STMT_F_PCT_CNT, ql.count));
        cnt = add_sat(cnt, ql.offset - off);
    }
    return covers(off, cnt, ql);
}

bool
slots_match(const bncl_stmt& st, const SqlQuery& q) {
    if (st.nslots != q.nslots()) {
        return false;
    }
    for (uint32_t ii = 0; ii < st.nslots; ii++) {
        if (q.is_param(ii)) {
            return false;
        }
        if (((st.fixed >> ii) & 1) && stmt_val(st, ii) != q.value(ii)) {
            return false;
        }
    }
    return true;
}

/** `name` is one of the comma-separated, backquoted names in `st.cols`. */
bool
has_col(const bncl_stmt& st, std::string_view name) {
    std::string_view cols = stmt_cols(st);
    size_t ii = 0;
    while (ii < cols.size()) {
        std::string c;
        /* opening backquote */
        ii++;
        while (ii < cols.size()) {
            if (cols[ii] != '`') {
                c += cols[ii++];
            } else if (ii + 1 < cols.size() && cols[ii + 1] == '`') {
                c += '`';
                ii += 2;
            } else {
                ii++;
                break;
            }
        }
        /* comma */
        ii++;
        if (c.size() == name.size() && strncasecmp(c.data(), name.data(), c.size()) == 0) {
            return true;
        }
    }
    return false;
}

/** A folding statement can serve `q`'s selector and limiter. */
bool
fold_ok(const bncl_stmt& st, const SqlQuery& q) {
    QueryCustomization qc;
    if (!q.customization(qc)) {
        return false;
    }
    if (st.cols_len) {
        if (qc.cols.empty()) {
            return false;
        }
        for (const QueryCustomization::Col& c : qc.cols) {
            if (!has_col(st, c.name)) {
                return false;
            }
        }
    }
    return true;
}

/** `a` is `b`, whose values, columns and name are not in the arena yet. */
bool
same(const bncl_stmt& a, const bncl_stmt& b, std::string_view vals, std::string_view cols,
     std::string_view name) {
    if (a.flags != b.flags || a.fp != b.fp || a.tables != b.tables || a.limit_off != b.limit_off ||
        a.limit_cnt != b.limit_cnt || a.mrg_off != b.mrg_off || a.mrg_limit != b.mrg_limit ||
        a.nslots != b.nslots || a.fixed != b.fixed || a.max_variants != b.max_variants ||
        a.vals_len != vals.size() || a.cols_len != cols.size() || a.name_len != name.size()) {
        return false;
    }
    return std::string_view(a.vals, a.vals_len) == vals && stmt_cols(a) == cols &&
           stmt_name(a) == name;
}

/**
 * Lay out slot values as `bncl_stmt.vals` holds them.
 * @param vals one per slot; empty for a placeholder
 * @param n number of slots
 * @param out filled; empty if there are no slots
 */
void
pack_vals(const std::string_view* vals, uint32_t n, std::string& out) {
    out.clear();
    if (n == 0) {
        return;
    }
    out.assign(sizeof(uint16_t) * (n + 1), '\0');
    uint16_t off = 0;
    for (uint32_t ii = 0; ii < n; ii++) {
        memcpy(&out[sizeof(uint16_t) * ii], &off, sizeof(off));
        out.append(vals[ii]);
        off = static_cast<uint16_t>(off + vals[ii].size());
    }
    memcpy(&out[sizeof(uint16_t) * n], &off, sizeof(off));
}

size_t
map_len(uint32_t nhash) {
    return sizeof(bncl_stmt_map) + nhash * (sizeof(uint64_t) + sizeof(bncl_arptr));
}

void
quote_col(std::string_view name, std::string& out) {
    if (!out.empty()) {
        out += ',';
    }
    out += '`';
    for (char ch : name) {
        out += ch;
        if (ch == '`') {
            out += '`';
        }
    }
    out += '`';
}

} // namespace

void
arena_heap_init(bncl_arena& a) {
    arena::alloc_init(a.alloc, sizeof(bncl_arena),
                      static_cast<uint32_t>(BNCL_ARENA_PAGES * 4096ull));
    a.map_cur.store(MapPtr(0), std::memory_order_release);
    a.map_retired = 0;
}

bool
SqlStatementLookup::dup(std::string_view s, arena::ArenaPtr<const char, arena::MainArena>& out) {
    out = 0;
    if (s.empty()) {
        return true;
    }
    auto p = arena::alloc<char>(s.size());
    if (!p) {
        return false;
    }
    memcpy(p, s.data(), s.size());
    out = p.offset();
    return true;
}

MapPtr
SqlStatementLookup::current() const {
    return arena->map_cur.load(std::memory_order_acquire);
}

bncl_stmt_map&
SqlStatementLookup::building_map() {
    return *static_cast<bncl_stmt_map*>(building);
}

bncl_stmt*
SqlStatementLookup::match(const bncl_stmt_map& m, const SqlQuery& q, uint64_t fp) const {
    bool body = fp == q.fp_body();
    Limit ql;
    q.limiter(ql);
    if (ql.param) {
        return nullptr;
    }
    const bncl_arptr* fps = map_fps(m);
    for (uint32_t ii = 0; ii < m.nhash; ii++) {
        bncl_arptr e = fps[(fp + ii) % m.nhash];
        if (e == 0) {
            return nullptr;
        }
        bncl_stmt* st = StmtPtr(e);
        if (st->fp != fp || ((st->flags & BNCL_STMT_F_FOLDS) != 0) != body ||
            !slots_match(*st, q)) {
            continue;
        }
        if ((st->flags & BNCL_STMT_F_FOLDS) && !fold_ok(*st, q)) {
            continue;
        }
        uint64_t off = 0;
        uint64_t cnt = 0;
        if ((st->flags & BNCL_STMT_F_PARAM) && !inst_window(*st, ql, off, cnt)) {
            continue;
        }
        if (!(st->flags & BNCL_STMT_F_PARAM) && !covers(st->limit_off, st->limit_cnt, ql)) {
            continue;
        }
        return st;
    }
    return nullptr;
}

bncl_stmt*
SqlStatementLookup::find(MyQuery& mq, bool generateFromPlaceholders, MapPtr map) {
    SqlQuery& q = mq.m_query;
    if (!map) {
        return nullptr;
    }
    const bncl_stmt_map& m = *static_cast<const bncl_stmt_map*>(map);
    uint64_t t = q.tables();
    bool seen = false;
    for (uint32_t ii = 0; ii < m.nhash; ii++) {
        uint64_t v = m.tables[(t + ii) % m.nhash];
        if (v == 0 || v == t) {
            seen = v == t;
            break;
        }
    }
    if (!seen || !q.build()) {
        return nullptr;
    }
    bncl_stmt* st = match(m, q, q.fp_nolimit());
    if (!st) {
        st = match(m, q, q.fp_body());
    }
    if (!st) {
        return nullptr;
    }
    if (is_template(*st)) {
        return instance(*st, q, generateFromPlaceholders);
    }
    return st;
}

bncl_stmt*
SqlStatementLookup::instance(bncl_stmt& t, const SqlQuery& q, bool gen) {
    uint32_t now = now_s();
    Limit ql;
    uint64_t woff = 0;
    uint64_t wcnt = 0;
    q.limiter(ql);
    if (t.flags & BNCL_STMT_F_PARAM) {
        inst_window(t, ql, woff, wcnt);
    } else {
        woff = t.limit_off;
        wcnt = t.limit_cnt;
    }

    StmtPtr self = StmtPtr::from(&t);
    StmtPtr head = load(t.next);
    for (StmtPtr p = head; p; p = load(p->next)) {
        bncl_stmt& s = *static_cast<bncl_stmt*>(p);
        if (s.tmpl.offset() == self.offset() && slots_match(s, q) &&
            covers(s.limit_off, s.limit_cnt, ql)) {
            if (load(s.atime) != now) {
                s.atime.store(now, std::memory_order_relaxed);
            }
            return &s;
        }
    }
    if (!gen) {
        return nullptr;
    }

    size_t vlen = 0;
    for (size_t kk = 0; kk < q.nslots(); kk++) {
        vlen += q.value(kk).size();
    }
    if (vlen > BNCL_STMT_VALS_MAX) {
        return nullptr;
    }
    std::string_view vs[BNCL_STMT_SLOT_MAX];
    for (uint32_t kk = 0; kk < t.nslots; kk++) {
        vs[kk] = q.value(kk);
    }
    std::string vals;
    pack_vals(vs, t.nslots, vals);

    /* the instance shares the template's name and cols */
    if (!ref(t.refcount)) {
        return nullptr;
    }
    auto sp = arena::alloc<char>(sizeof(bncl_stmt) + vals.size());
    if (!sp) {
        t.refcount.fetch_sub(1, std::memory_order_acq_rel);
        return nullptr;
    }
    bncl_stmt& s = *reinterpret_cast<bncl_stmt*>(static_cast<char*>(sp));
    memcpy(static_cast<void*>(&s), &t, sizeof(s));
    s.refcount.store(1, std::memory_order_relaxed);
    s.tmpl = self;
    s.vals = 0;
    if (!vals.empty()) {
        s.vals = static_cast<uint32_t>(sp.offset() + sizeof(bncl_stmt));
        memcpy(static_cast<char*>(sp) + sizeof(bncl_stmt), vals.data(), vals.size());
    }
    s.vals_len = static_cast<uint16_t>(vals.size());
    s.max_variants = -1;
    s.nvariants = 0;
    s.hits = 0;
    s.atime = now;
    s.mtime = now;
    s.state = BNCL_STMT_UNCACHED;
    s.fixed = slot_mask(s.nslots);
    s.flags &= ~BNCL_STMT_F_PARAM;
    s.limit_off = woff;
    s.limit_cnt = wcnt;
    s.next.store(head, std::memory_order_relaxed);
    while (!t.next.compare_exchange_weak(head, StmtPtr(sp.offset()), std::memory_order_acq_rel)) {
        s.next.store(head, std::memory_order_relaxed);
    }
    t.nvariants.fetch_add(1, std::memory_order_relaxed);
    return &s;
}

bool
SqlStatementLookup::begin(unsigned n) {
    if (building) {
        /* an unpublished version */
        retire(building_map());
        building = 0;
    }
    std::vector<bncl_arptr> freed;
    gc(freed);
    by_name.clear();
    MapPtr cur = current();
    if (cur) {
        const bncl_stmt_map& m = *static_cast<const bncl_stmt_map*>(cur);
        const bncl_arptr* fps = map_fps(m);
        for (uint32_t ii = 0; ii < m.nhash; ii++) {
            if (fps[ii] == 0) {
                continue;
            }
            StmtPtr st = fps[ii];
            by_name[std::string(stmt_name(*static_cast<const bncl_stmt*>(st)))] = st;
        }
    }

    uint32_t nhash = 2 * n;
    if (nhash < MAP_HASH_MIN) {
        nhash = MAP_HASH_MIN;
    }
    size_t len = map_len(nhash);
    auto mp = arena::alloc<char>(len);
    if (!mp) {
        return false;
    }
    auto& m = *reinterpret_cast<bncl_stmt_map*>(static_cast<char*>(mp));
    memset(static_cast<void*>(&m), 0, len);
    m.flags = BNCL_STMT_F_MAP;
    m.refcount.store(1, std::memory_order_relaxed);
    m.nhash = nhash;
    m.retired_next = 0;
    building = mp.offset();
    return true;
}

bool
SqlStatementLookup::add(const StatementConfig& cfg, std::string& err) {
    SqlQuery q;
    bncl_stmt n;

    if (!building) {
        err = "no version being built";
        return false;
    }
    if (!q.parse(cfg.query) || !q.build()) {
        err = "query is not a cacheable SELECT";
        return false;
    }
    if (q.nslots() > BNCL_STMT_SLOT_MAX) {
        err = "too many values";
        return false;
    }
    if (cfg.name.size() > BNCL_STMT_NAME_MAX) {
        err = "name too long";
        return false;
    }
    if (building_map().nstmts >= building_map().nhash) {
        err = "more statements than the version was started with";
        return false;
    }

    memset(static_cast<void*>(&n), 0, sizeof(n));
    n.max_variants = cfg.max_variants;
    if (!cfg.prefetch_columns.empty()) {
        n.flags |= BNCL_STMT_F_FOLDS;
    }
    if (n.flags & BNCL_STMT_F_FOLDS) {
        n.fp = q.fp_body();
    } else {
        n.fp = q.fp_nolimit();
    }
    Limit limit;
    q.limiter(limit);
    if (limit.param & BNCL_LIMIT_F_CNT) {
        n.flags |= BNCL_STMT_F_PARAM_CNT;
    }
    if (limit.param & BNCL_LIMIT_F_OFF) {
        n.flags |= BNCL_STMT_F_PARAM_OFF;
    }
    n.limit_off = limit.offset;
    n.limit_cnt = BNCL_LIMIT_ALL;
    if (limit.set) {
        n.limit_cnt = limit.count;
    }
    n.mrg_off = cfg.margin_off.val;
    n.mrg_limit = cfg.margin_limit.val;
    if (cfg.margin_off.pct) {
        n.flags |= BNCL_STMT_F_PCT_OFF;
    }
    if (cfg.margin_limit.pct) {
        n.flags |= BNCL_STMT_F_PCT_CNT;
    }
    n.tables = q.tables();
    n.nslots = static_cast<uint8_t>(q.nslots());
    std::string_view vs[BNCL_STMT_SLOT_MAX];
    size_t vlen = 0;
    for (uint32_t ii = 0; ii < n.nslots; ii++) {
        if (q.is_param(ii)) {
            continue;
        }
        vs[ii] = q.value(ii);
        vlen += vs[ii].size();
        if (vlen > BNCL_STMT_VALS_MAX) {
            err = "values too long";
            return false;
        }
        n.fixed |= 1u << ii;
    }
    std::string vals;
    pack_vals(vs, n.nslots, vals);

    std::string cols;

    if (n.flags & BNCL_STMT_F_FOLDS) {
        QueryCustomization qc;
        if (!q.customization(qc)) {
            err = "prefetch needs a selector of plain columns";
            return false;
        }
        bool all = qc.cols.empty();
        for (const QueryCustomization::Col& c : qc.cols) {
            if (!c.table.empty()) {
                err = "prefetch needs unqualified columns";
                return false;
            }
            quote_col(c.name, cols);
        }
        for (const std::string& c : cfg.prefetch_columns) {
            all = all || c == "*";
            quote_col(c, cols);
        }
        if (all) {
            cols.clear();
        }
        if (cols.size() > BNCL_STMT_COLS_MAX) {
            err = "prefetch columns too long";
            return false;
        }
    }
    n.vals_len = static_cast<uint16_t>(vals.size());
    n.cols_len = static_cast<uint16_t>(cols.size());
    n.name_len = static_cast<uint16_t>(cfg.name.size());

    StmtPtr sp = 0;
    auto it = by_name.find(cfg.name);
    const bncl_stmt* prev = nullptr;
    if (it != by_name.end() && load(it->second->refcount) != 0) {
        prev = it->second;
    }
    if (prev && same(*prev, n, vals, cols, cfg.name)) {
        sp = it->second;
        sp->refcount.fetch_add(1, std::memory_order_acq_rel);
    } else {
        sp = arena::alloc<bncl_stmt>().offset();
        if (!sp) {
            err = "arena full";
            return false;
        }
        bool ok = dup(vals, n.vals) && dup(cols, n.cols) && dup(cfg.name, n.name);
        n.refcount.store(1, std::memory_order_relaxed);
        n.state = BNCL_STMT_UNCACHED;
        n.mtime = now_s();
        memcpy(static_cast<void*>(static_cast<bncl_stmt*>(sp)), &n, sizeof(n));
        if (!ok) {
            /* sweep() frees what was allocated */
            drop(sp.offset());
            err = "arena full";
            return false;
        }
    }
    by_name[cfg.name] = sp;

    bncl_stmt_map& m = building_map();
    bncl_arptr* fps = map_fps(m);
    for (uint32_t ii = 0; ii < m.nhash; ii++) {
        bncl_arptr& e = fps[(n.fp + ii) % m.nhash];
        if (e == 0) {
            e = sp.offset();
            break;
        }
    }
    for (uint32_t ii = 0; ii < m.nhash; ii++) {
        uint64_t& v = m.tables[(n.tables + ii) % m.nhash];
        if (v == 0 || v == n.tables) {
            v = n.tables;
            break;
        }
    }
    m.nstmts++;
    return true;
}

void
SqlStatementLookup::publish() {
    if (!building) {
        return;
    }
    MapPtr old = current();
    arena->map_cur.store(building, std::memory_order_release);
    building = 0;
    if (old) {
        old->retired_next = arena->map_retired;
        arena->map_retired = old;
    }
}

void
SqlStatementLookup::drop(bncl_arptr blk) {
    refs(blk).fetch_sub(1, std::memory_order_acq_rel);
    dropped.insert(blk);
}

void
SqlStatementLookup::evict(bncl_stmt& t) {
    for (;;) {
        uint32_t n = load(t.nvariants);
        if (t.max_variants < 0 || n <= static_cast<uint32_t>(t.max_variants)) {
            return;
        }
        StmtPtr prev = 0;
        StmtPtr vprev = 0;
        StmtPtr victim = 0;
        uint32_t oldest = 0xffffffffu;
        for (StmtPtr p = load(t.next); p; p = load(p->next)) {
            uint32_t at = load(p->atime);
            if (at <= oldest) {
                oldest = at;
                victim = p;
                vprev = prev;
            }
            prev = p;
        }
        if (!victim) {
            return;
        }
        StmtPtr after = load(victim->next);
        if (!vprev) {
            StmtPtr exp = victim;
            if (!t.next.compare_exchange_strong(exp, after, std::memory_order_acq_rel)) {
                continue;
            }
        } else {
            vprev->next.store(after, std::memory_order_release);
        }
        t.nvariants.fetch_sub(1, std::memory_order_relaxed);
        pending.push_back(victim);
    }
}

void
SqlStatementLookup::sweep(std::vector<bncl_arptr>& freed) {
    std::vector<bncl_arptr> blks(dropped.begin(), dropped.end());
    for (bncl_arptr blk : blks) {
        if (load(refs(blk)) != 0) {
            continue;
        }
        dropped.erase(blk);
        StmtPtr sp = blk;
        if (sp->flags & BNCL_STMT_F_MAP) {
            arena::release<char>(blk, map_len(MapPtr(blk)->nhash));
        } else if (sp->tmpl) {
            /* an instance; its vals are in the same block */
            StmtPtr tmpl = sp->tmpl;
            arena::release<char>(blk, sizeof(bncl_stmt) + sp->vals_len);
            drop(tmpl.offset());
        } else {
            arena::release(sp->vals, sp->vals_len);
            arena::release(sp->cols, sp->cols_len);
            arena::release(sp->name, sp->name_len);
            arena::release<bncl_stmt>(blk);
        }
        freed.push_back(blk);
    }
}

void
SqlStatementLookup::retire(bncl_stmt_map& old) {
    const bncl_arptr* fps = map_fps(old);
    for (uint32_t ii = 0; ii < old.nhash; ii++) {
        bncl_arptr e = fps[ii];
        if (e == 0) {
            continue;
        }
        bncl_stmt& st = *static_cast<bncl_stmt*>(StmtPtr(e));
        /* only this map and the template's own instances hold it */
        if (is_template(st) && load(st.refcount) == 1 + load(st.nvariants)) {
            for (StmtPtr p = load(st.next); p; p = load(p->next)) {
                pending.push_back(p);
            }
            st.next.store(StmtPtr(0), std::memory_order_release);
            st.nvariants = 0;
        }
        drop(e);
    }
    drop(MapPtr::from(&old).offset());
}

void
SqlStatementLookup::gc(std::vector<bncl_arptr>& freed) {
    for (StmtPtr p : pending) {
        drop(p.offset());
    }
    pending.clear();
    sweep(freed);

    /* superseded versions that only the daemon still holds */
    MapPtr* link = &arena->map_retired;
    while (*link) {
        bncl_stmt_map& old = *static_cast<bncl_stmt_map*>(*link);
        if (load(old.refcount) == 1) {
            *link = old.retired_next;
            retire(old);
        } else {
            link = &old.retired_next;
        }
    }

    MapPtr cur = current();
    if (!cur) {
        return;
    }
    const bncl_stmt_map& m = *static_cast<const bncl_stmt_map*>(cur);
    const bncl_arptr* fps = map_fps(m);
    for (uint32_t ii = 0; ii < m.nhash; ii++) {
        if (fps[ii] == 0) {
            continue;
        }
        bncl_stmt& st = *static_cast<bncl_stmt*>(StmtPtr(fps[ii]));
        if (is_template(st)) {
            evict(st);
        }
    }
}

} // namespace bncl::mysql
