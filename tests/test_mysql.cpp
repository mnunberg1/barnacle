// SPDX-License-Identifier: GPL-2.0
#include "mysql/lookup.h"
#include "mysql/mysql.h"
#include "mysql/query.h"

#include <algorithm>
#include <cstdlib>
#include <gtest/gtest.h>
#include <memory>
#include <string>
#include <vector>

using bncl::mysql::Conn;
using bncl::mysql::ParseStatus;

namespace {

void
pkt(std::string& out, uint8_t seq, const std::string& payload) {
    size_t n = payload.size();
    out.push_back(static_cast<char>(n & 0xff));
    out.push_back(static_cast<char>((n >> 8) & 0xff));
    out.push_back(static_cast<char>((n >> 16) & 0xff));
    out.push_back(static_cast<char>(seq));
    out += payload;
}

std::string
query(const std::string& sql) {
    std::string out;
    pkt(out, 0, std::string(1, '\x03') + sql);
    return out;
}

std::string
ok(uint16_t status, char hdr = '\x00') {
    std::string p;
    p.push_back(hdr);
    p.push_back(0); // affected
    p.push_back(0); // insert id
    p.push_back(static_cast<char>(status & 0xff));
    p.push_back(static_cast<char>(status >> 8));
    p.push_back(0);
    p.push_back(0); // warnings
    return p;
}

std::string
eof(uint16_t status) {
    std::string p = "\xfe";
    p.push_back(0);
    p.push_back(0);
    p.push_back(static_cast<char>(status & 0xff));
    p.push_back(static_cast<char>(status >> 8));
    return p;
}

/** One column, two rows. */
std::string
resultset(bool deprecate_eof, uint16_t status) {
    std::string out;
    uint8_t seq = 1;
    pkt(out, seq++, "\x01");
    pkt(out, seq++,
        std::string("\x03"
                    "def\x00\x00\x00\x01"
                    "a\x00\x0c\x21\x00\x01\x00\x00\x00\x03\x00\x00\x00\x00\x00",
                    22));
    if (!deprecate_eof) {
        pkt(out, seq++, eof(status));
    }
    pkt(out, seq++, "\x01x");
    pkt(out, seq++, "\x01y");
    if (deprecate_eof) {
        pkt(out, seq++, ok(status, '\xfe'));
    } else {
        pkt(out, seq++, eof(status));
    }
    return out;
}

} // namespace

TEST(Mysql, QueryExtracted) {
    Conn c;
    std::string q = query("SELECT 1");
    std::string_view out;
    ASSERT_EQ(c.feed_request(q, out), ParseStatus::OK);
    EXPECT_EQ(out, "SELECT 1");
}

TEST(Mysql, PartialRequestNeedsMore) {
    Conn c;
    std::string q = query("SELECT 1");
    std::string_view out;
    EXPECT_EQ(c.feed_request(std::string_view(q).substr(0, 6), out), ParseStatus::NEED_MORE);
    EXPECT_EQ(c.feed_request(q, out), ParseStatus::OK);
    EXPECT_EQ(out, "SELECT 1");
}

TEST(Mysql, QueryAttributesHeuristic) {
    Conn c;
    std::string q;
    pkt(q, 0, std::string("\x03\x00\x01SELECT 2", 11));
    std::string_view out;
    ASSERT_EQ(c.feed_request(q, out), ParseStatus::OK);
    EXPECT_EQ(out, "SELECT 2");
}

TEST(Mysql, NotAQuery) {
    Conn c;
    std::string q;
    pkt(q, 0, "\x0e");
    std::string_view out;
    ASSERT_EQ(c.feed_request(q, out), ParseStatus::OK);
    EXPECT_TRUE(out.empty());
}

TEST(Mysql, SslRequest) {
    Conn c;
    std::string p(32, '\0');
    p[0] = 0x00;
    p[1] = 0x0a; // CLIENT_PROTOCOL_41 | CLIENT_SSL
    std::string q;
    pkt(q, 1, p);
    std::string_view out;
    EXPECT_EQ(c.feed_request(q, out), ParseStatus::TLS_UPGRADE);
}

TEST(Mysql, OkResponseTracksTxn) {
    Conn c;
    std::string_view out;
    c.feed_request(query("BEGIN"), out);
    EXPECT_FALSE(c.txn_known());
    std::string r;
    pkt(r, 1, ok(0x0003));
    EXPECT_EQ(c.feed_response(r), ParseStatus::OK);
    EXPECT_TRUE(c.txn_known());
    EXPECT_TRUE(c.in_txn());
    EXPECT_FALSE(c.cacheable());
}

TEST(Mysql, ResultSetClassicEof) {
    Conn c;
    std::string_view out;
    c.feed_request(query("SELECT a FROM t"), out);
    std::string r = resultset(false, 0x0002);
    std::string_view result;
    int err = 0;
    ASSERT_EQ(c.feed_response_caching(r, result, err), ParseStatus::OK);
    EXPECT_EQ(result.size(), r.size());
    EXPECT_EQ(c.deprecate_eof(), 0);
    EXPECT_TRUE(c.cacheable());
    EXPECT_FALSE(c.in_txn());
}

TEST(Mysql, ResultSetDeprecateEof) {
    Conn c;
    std::string_view out;
    c.feed_request(query("SELECT a FROM t"), out);
    std::string r = resultset(true, 0x0002);
    EXPECT_EQ(c.feed_response(r), ParseStatus::OK);
    EXPECT_EQ(c.deprecate_eof(), 1);
    EXPECT_TRUE(c.cacheable());
}

TEST(Mysql, ResultSetByteAtATime) {
    Conn c;
    std::string_view out;
    c.feed_request(query("SELECT a FROM t"), out);
    std::string r = resultset(false, 0x0002);
    std::string acc;
    std::string_view result;
    int err = 0;
    ParseStatus st = ParseStatus::NEED_MORE;
    for (size_t ii = 0; ii < r.size(); ii++) {
        acc.push_back(r[ii]);
        st = c.feed_response_caching(acc, result, err);
        if (st != ParseStatus::NEED_MORE) {
            EXPECT_EQ(ii + 1, r.size());
            break;
        }
    }
    EXPECT_EQ(st, ParseStatus::OK);
    EXPECT_EQ(result, r);
}

TEST(Mysql, ErrorResponse) {
    Conn c;
    std::string_view out;
    c.feed_request(query("SELECT nope"), out);
    std::string r;
    pkt(r, 1, std::string("\xff\x7a\x04#42S02missing", 16));
    std::string_view result;
    int err = 0;
    EXPECT_EQ(c.feed_response_caching(r, result, err), ParseStatus::SQL_ERR);
    EXPECT_EQ(err, 0x047a);
    EXPECT_FALSE(c.cacheable());
}

TEST(Mysql, MultiResultNotCacheable) {
    Conn c;
    std::string_view out;
    c.feed_request(query("CALL p()"), out);
    std::string r = resultset(false, 0x0008 | 0x0002);
    std::string tail;
    pkt(tail, 7, ok(0x0002));
    EXPECT_EQ(c.feed_response(r), ParseStatus::NEED_MORE);
    EXPECT_EQ(c.feed_response(tail), ParseStatus::OK);
    EXPECT_FALSE(c.cacheable());
}

namespace {

bncl::mysql::ResultSet
sample() {
    bncl::mysql::ResultSet rs;
    bncl::mysql::Column a, b;
    a.catalog = "def";
    a.schema = "shop";
    a.table = a.org_table = "t";
    a.name = a.org_name = "name";
    a.charset = 255;
    a.length = 1020;
    a.type = 253;
    b = a;
    b.name = b.org_name = "blob";
    b.charset = 63;
    b.type = 252;
    b.flags = 0x90;
    rs.cols = {a, b};
    rs.rows.push_back({std::string("plain"), std::string("\x00\xff\x80 bin", 7)});
    rs.rows.push_back(
        {std::string("quote \" back \\ tab\t \xc3\xa9 \xf0\x9f\x98\x80"), std::nullopt});
    rs.rows.push_back({std::string(""), std::string("x")});
    rs.status = 0x0002;
    rs.warnings = 1;
    return rs;
}

void
same(const bncl::mysql::ResultSet& x, const bncl::mysql::ResultSet& y) {
    ASSERT_EQ(x.cols.size(), y.cols.size());
    for (size_t ii = 0; ii < x.cols.size(); ii++) {
        EXPECT_EQ(x.cols[ii].name, y.cols[ii].name);
        EXPECT_EQ(x.cols[ii].schema, y.cols[ii].schema);
        EXPECT_EQ(x.cols[ii].charset, y.cols[ii].charset);
        EXPECT_EQ(x.cols[ii].length, y.cols[ii].length);
        EXPECT_EQ(x.cols[ii].type, y.cols[ii].type);
        EXPECT_EQ(x.cols[ii].flags, y.cols[ii].flags);
    }
    EXPECT_EQ(x.rows, y.rows);
    EXPECT_EQ(x.status, y.status);
    EXPECT_EQ(x.warnings, y.warnings);
}

} // namespace

TEST(ResultSet, RoundTripBothFramings) {
    bncl::mysql::ResultSet rs = sample();
    for (bool deof : {false, true}) {
        std::vector<uint8_t> wire;
        bncl::mysql::encode_resultset(rs, deof, 1, wire);
        std::string_view v(reinterpret_cast<const char*>(wire.data()), wire.size());
        bncl::mysql::ResultSet back;
        ASSERT_TRUE(bncl::mysql::parse_resultset(v, deof, back));
        same(rs, back);
        std::vector<uint8_t> again;
        bncl::mysql::encode_resultset(back, deof, 1, again);
        EXPECT_EQ(wire, again);

        Conn c;
        std::string_view q;
        c.feed_request(query("SELECT 1"), q);
        EXPECT_EQ(c.feed_response(v), ParseStatus::OK);
        EXPECT_EQ(c.deprecate_eof(), static_cast<int>(deof));
        EXPECT_TRUE(c.cacheable());
    }
}

TEST(ResultSet, CrossFraming) {
    std::vector<uint8_t> classic, dep;
    bncl::mysql::encode_resultset(sample(), false, 1, classic);
    bncl::mysql::ResultSet rs;
    ASSERT_TRUE(bncl::mysql::parse_resultset(
        std::string_view(reinterpret_cast<const char*>(classic.data()), classic.size()), false,
        rs));
    bncl::mysql::encode_resultset(rs, true, 1, dep);
    bncl::mysql::ResultSet back;
    ASSERT_TRUE(bncl::mysql::parse_resultset(
        std::string_view(reinterpret_cast<const char*>(dep.data()), dep.size()), true, back));
    same(sample(), back);
    EXPECT_EQ(dep.size(),
              classic.size() - 9 + 2); /* no column EOF; OK terminator is 2 bytes longer */
}

TEST(ResultSet, SequenceIds) {
    std::vector<uint8_t> wire;
    bncl::mysql::encode_resultset(sample(), false, 5, wire);
    EXPECT_EQ(wire[3], 5);
}

TEST(ResultSet, Json) {
    bncl::mysql::ResultSet rs = sample();
    std::string json;
    bncl::mysql::resultset_to_json(rs, json);
    EXPECT_NE(json.find("\"name\":\"name\""), std::string::npos);
    EXPECT_NE(json.find("{\"b64\":"), std::string::npos);
    EXPECT_NE(json.find("null"), std::string::npos);
    bncl::mysql::ResultSet back;
    ASSERT_TRUE(bncl::mysql::resultset_from_json(json, back));
    same(rs, back);
    EXPECT_FALSE(bncl::mysql::resultset_from_json("{\"columns\":[],\"rows\":[]}", back));
    EXPECT_FALSE(bncl::mysql::resultset_from_json("not json", back));
}

TEST(ResultSet, NotAResultSet) {
    std::string r;
    pkt(r, 1, ok(0x0002));
    bncl::mysql::ResultSet rs;
    EXPECT_FALSE(bncl::mysql::parse_resultset(r, false, rs));
}

namespace {

using bncl::mysql::SqlQuery;

/** Both passes. */
bool
parsed(SqlQuery& q, std::string_view sql) {
    return q.parse(sql) && q.build();
}

bool
same_shape(std::string_view a, std::string_view b) {
    SqlQuery x, y;
    EXPECT_TRUE(parsed(x, a)) << a;
    EXPECT_TRUE(parsed(y, b)) << b;
    return x.fp_nolimit() == y.fp_nolimit() && x.tables() == y.tables();
}

} // namespace

TEST(Query, ScreenRejects) {
    SqlQuery q;
    EXPECT_FALSE(q.parse("INSERT INTO t VALUES (1)"));
    EXPECT_FALSE(q.parse("UPDATE t SET a = 1"));
    EXPECT_FALSE(q.parse("SELECT 1"));
    EXPECT_FALSE(q.parse("SELECT * FROM t FOR UPDATE"));
    EXPECT_FALSE(q.parse("SELECT * FROM t LOCK IN SHARE MODE"));
    EXPECT_FALSE(q.parse("SELECT a INTO @x FROM t"));
    EXPECT_FALSE(q.parse("SELECT * FROM t WHERE a = @v"));
    EXPECT_FALSE(q.parse("SELECT * FROM a UNION SELECT * FROM b"));
    EXPECT_FALSE(q.parse("SELECT /*! STRAIGHT_JOIN */ * FROM t"));
    EXPECT_FALSE(q.parse("SELECT * FROM t WHERE a = _utf8mb4'x'"));
    EXPECT_FALSE(q.parse("SELECT * FROM t WHERE a = 'open"));
    EXPECT_FALSE(q.parse("SELECT * FROM t; SELECT * FROM u"));
    EXPECT_TRUE(q.parse("SELECT * FROM t;"));
}

TEST(Query, Tables) {
    SqlQuery a, b, c;
    ASSERT_TRUE(a.parse("SELECT * FROM x JOIN y ON x.id = y.id"));
    ASSERT_TRUE(b.parse("SELECT * FROM y, x WHERE 1"));
    ASSERT_TRUE(c.parse("SELECT * FROM db.x JOIN y ON 1"));
    EXPECT_EQ(a.tables(), b.tables());
    EXPECT_NE(a.tables(), c.tables());
}

TEST(Query, Whitespace) {
    EXPECT_TRUE(same_shape("SELECT * FROM t WHERE a = 1",
                           "select  *\n from t -- note\n where /* x */ a=1 # end"));
}

TEST(Query, Literals) {
    SqlQuery q;
    ASSERT_TRUE(parsed(
        q, "SELECT * FROM t WHERE a = 'x\\'y' AND b = -5 AND c = 0x1F AND d = 2.5 AND e IS NULL"));
    ASSERT_EQ(q.nslots(), 4u);
    std::vector<std::string> v;
    for (size_t ii = 0; ii < q.nslots(); ii++) {
        v.emplace_back(q.value(ii));
    }
    std::sort(v.begin(), v.end());
    EXPECT_EQ(v, (std::vector<std::string>{"n-5", "n2.5", "sx'y", "x0x1f"}));
}

TEST(Query, PlaceholderMatchesLiteral) {
    SqlQuery c, l;
    ASSERT_TRUE(parsed(c, "SELECT * FROM t WHERE gid = ? AND kind = 'a'"));
    ASSERT_TRUE(parsed(l, "SELECT * FROM t WHERE kind = 'a' AND gid = 55"));
    EXPECT_EQ(c.fp_nolimit(), l.fp_nolimit());
    ASSERT_EQ(c.nslots(), 2u);
    ASSERT_EQ(l.nslots(), 2u);
    for (size_t ii = 0; ii < 2; ii++) {
        if (c.is_param(ii)) {
            EXPECT_EQ(l.value(ii), "n55");
        } else {
            EXPECT_EQ(c.value(ii), l.value(ii));
        }
    }
}

TEST(Query, Normalization) {
    EXPECT_TRUE(same_shape("SELECT * FROM t WHERE a = 1 AND (b = 2 AND c = 3)",
                           "SELECT * FROM t WHERE c = 3 AND b = 2 AND a = 1"));
    EXPECT_TRUE(same_shape("SELECT * FROM t WHERE 5 < a", "SELECT * FROM t WHERE a > 5"));
    EXPECT_TRUE(same_shape("SELECT * FROM t WHERE 5 = a", "SELECT * FROM t WHERE a = 5"));
    EXPECT_TRUE(
        same_shape("SELECT * FROM users u WHERE u.gid = 1", "SELECT * FROM users WHERE gid = 1"));
    EXPECT_TRUE(same_shape("SELECT * FROM a x JOIN b y ON x.id = y.id",
                           "SELECT * FROM a JOIN b ON a.id = b.id"));
    EXPECT_TRUE(same_shape("SELECT COUNT(*) FROM t", "select count(*) from t"));
    EXPECT_FALSE(same_shape("SELECT * FROM t WHERE a > 5", "SELECT * FROM t WHERE a < 5"));
    EXPECT_FALSE(same_shape("SELECT * FROM t WHERE a = 1 OR b = 2",
                            "SELECT * FROM t WHERE a = 1 AND b = 2"));
    EXPECT_FALSE(same_shape("SELECT a FROM t", "SELECT b FROM t"));
    EXPECT_TRUE(same_shape("SELECT * FROM t LIMIT 5", "SELECT * FROM t LIMIT 6"));
    EXPECT_FALSE(same_shape("SELECT * FROM t ORDER BY a", "SELECT * FROM t ORDER BY a DESC"));
}

TEST(Query, Body) {
    SqlQuery a, b, c;
    ASSERT_TRUE(parsed(a, "SELECT a, b FROM t WHERE k = 1 ORDER BY a LIMIT 10"));
    ASSERT_TRUE(parsed(b, "SELECT * FROM t WHERE k = 2 ORDER BY a LIMIT 20, 10"));
    ASSERT_TRUE(parsed(c, "SELECT DISTINCT a FROM t WHERE k = 2 ORDER BY a"));
    EXPECT_NE(a.fp_nolimit(), b.fp_nolimit());
    EXPECT_EQ(a.fp_body(), b.fp_body());
    EXPECT_NE(a.fp_body(), c.fp_body());
    ASSERT_TRUE(parsed(c, "SELECT * FROM t WHERE k = 2 ORDER BY a"));
    EXPECT_EQ(b.fp_nolimit(), c.fp_nolimit());
}

TEST(Query, Subset) {
    SqlQuery q;
    EXPECT_TRUE(parsed(q,
                       "SELECT a.x, COUNT(DISTINCT b.y) AS n FROM a LEFT JOIN b USING (id) "
                       "WHERE a.z IN (1, 2, 3) AND b.w NOT BETWEEN 1 AND 9 AND b.v NOT LIKE 'q%' "
                       "AND EXISTS (SELECT 1 FROM c WHERE c.id = a.id) GROUP BY a.x HAVING n > 1 "
                       "ORDER BY n DESC LIMIT 5 OFFSET 10"));
    EXPECT_TRUE(parsed(q, "SELECT * FROM (SELECT id FROM t) AS d WHERE d.id <=> 3"));
    EXPECT_FALSE(q.parse("SELECT CASE WHEN a THEN 1 END FROM t"));
    ASSERT_TRUE(q.parse("SELECT * FROM t WHERE a = = 1"));
    EXPECT_FALSE(q.build());
}

TEST(Query, Customization) {
    SqlQuery q;
    bncl::mysql::QueryCustomization qc;
    ASSERT_TRUE(parsed(q, "SELECT t.a, b AS bee, `c` 'cee' FROM t LIMIT 20, 10"));
    ASSERT_TRUE(q.customization(qc));
    ASSERT_EQ(qc.cols.size(), 3u);
    EXPECT_EQ(qc.cols[0].table, "t");
    EXPECT_EQ(qc.cols[0].name, "a");
    EXPECT_EQ(qc.cols[1].alias, "bee");
    EXPECT_EQ(qc.cols[2].name, "c");
    EXPECT_EQ(qc.cols[2].alias, "cee");
    EXPECT_TRUE(qc.limit.set);
    EXPECT_EQ(qc.limit.count, 10u);
    EXPECT_EQ(qc.limit.offset, 20u);

    qc.clear();
    ASSERT_TRUE(parsed(q, "SELECT COUNT(*) FROM t"));
    EXPECT_FALSE(q.customization(qc));
}

namespace {

using bncl::mysql::MapPtr;
using bncl::mysql::SqlStatementLookup;
using bncl::mysql::StmtPtr;
using MyQuery = bncl::mysql::Query<SqlQuery>;

struct ArenaFree {
    void
    operator()(bncl_arena* a) const {
        free(a);
    }
};

class Lookup : public ::testing::Test {
protected:
    std::unique_ptr<bncl_arena, ArenaFree> arena{
        static_cast<bncl_arena*>(calloc(1, BNCL_ARENA_PAGES * 4096ull))};
    SqlStatementLookup lk{arena.get()};

    void
    SetUp() override {
        bncl_arenas_g.main_arena = arena.get();
        bncl::mysql::arena_heap_init(*arena);
    }

    void
    load(const std::vector<bncl::StatementConfig>& cfgs) {
        std::string err;
        ASSERT_TRUE(lk.begin(static_cast<unsigned>(cfgs.size())));
        for (const auto& c : cfgs) {
            ASSERT_TRUE(lk.add(c, err)) << c.name << ": " << err;
        }
        lk.publish();
    }

    bncl_stmt*
    find(std::string_view sql, bool gen = true) {
        MyQuery q;
        if (!q.parse(sql)) {
            return nullptr;
        }
        return lk.find(q, gen, lk.current());
    }

    /** Blocks freed by the gc calls so far. */
    std::vector<bncl_arptr> freed;

    void
    gc() {
        lk.gc(freed);
    }

    bool
    was_freed(bncl_arptr blk) const {
        return std::find(freed.begin(), freed.end(), blk) != freed.end();
    }

    uint32_t
    refs(const bncl_stmt* st) const {
        return st->refcount;
    }

    uint32_t
    refs(MapPtr m) const {
        return m->refcount;
    }
};

bncl::StatementConfig
cfg(std::string name, std::string query) {
    bncl::StatementConfig c;
    c.name = std::move(name);
    c.query = std::move(query);
    return c;
}

} // namespace

TEST_F(Lookup, Exact) {
    load({cfg("a", "SELECT * FROM t WHERE k = 'x'")});
    bncl_stmt* st = find("select * from t where k='x'");
    ASSERT_NE(st, nullptr);
    EXPECT_EQ(bncl::mysql::stmt_name(*st), "a");
    EXPECT_EQ(find("SELECT * FROM t WHERE k = 'y'"), nullptr);
    EXPECT_EQ(find("SELECT * FROM u WHERE k = 'x'"), nullptr);
}

TEST_F(Lookup, Template) {
    load({cfg("g", "SELECT * FROM users WHERE gid = ?")});
    EXPECT_EQ(find("SELECT * FROM users WHERE gid = 55", false), nullptr);
    bncl_stmt* a = find("SELECT * FROM users WHERE gid = 55");
    bncl_stmt* b = find("SELECT * FROM users WHERE gid = 56");
    ASSERT_NE(a, nullptr);
    ASSERT_NE(b, nullptr);
    EXPECT_NE(a, b);
    EXPECT_NE(a->tmpl.offset(), 0u);
    EXPECT_EQ(a->tmpl.offset(), b->tmpl.offset());
    EXPECT_EQ(find("SELECT * FROM users u WHERE u.gid = 55", false), a);
    EXPECT_EQ(a->tmpl->nvariants, 2u);
}

TEST_F(Lookup, PartialTemplate) {
    load({cfg("p", "SELECT * FROM t WHERE kind = 'a' AND gid = ?")});
    EXPECT_NE(find("SELECT * FROM t WHERE gid = 3 AND kind = 'a'"), nullptr);
    EXPECT_EQ(find("SELECT * FROM t WHERE gid = 3 AND kind = 'b'"), nullptr);
}

TEST_F(Lookup, Reload) {
    load({cfg("a", "SELECT * FROM t"), cfg("b", "SELECT * FROM u")});
    bncl_stmt* a = find("SELECT * FROM t");
    bncl_stmt* b = find("SELECT * FROM u");
    MapPtr m1 = lk.current();

    load({cfg("a", "SELECT * FROM t"), cfg("b", "SELECT * FROM u WHERE x = 1")});
    EXPECT_EQ(find("SELECT * FROM t"), a);
    EXPECT_EQ(find("SELECT * FROM u"), nullptr);
    EXPECT_NE(find("SELECT * FROM u WHERE x = 1"), b);
    EXPECT_EQ(refs(a), 2u);

    gc();
    EXPECT_EQ(refs(m1), 0u);
    EXPECT_EQ(refs(a), 1u);
    EXPECT_EQ(refs(b), 0u);
}

TEST_F(Lookup, ReloadKeepsLeasedVersions) {
    load({cfg("a", "SELECT * FROM t")});
    MapPtr m1 = lk.current();
    m1->refcount++; /* an agent's lease */
    load({cfg("a", "SELECT * FROM t")});
    load({cfg("a", "SELECT * FROM t")});
    MapPtr m3 = lk.current();
    gc();
    EXPECT_EQ(refs(m1), 2u);
    EXPECT_NE(m3.offset(), m1.offset());

    m1->refcount--;
    gc();
    EXPECT_EQ(refs(m1), 0u);
    gc();
    EXPECT_TRUE(was_freed(m1.offset()));
    EXPECT_EQ(lk.current().offset(), m3.offset());
}

TEST_F(Lookup, Lru) {
    auto c = cfg("g", "SELECT * FROM users WHERE gid = ?");
    c.max_variants = 1;
    load({c});
    bncl_stmt* a = find("SELECT * FROM users WHERE gid = 1");
    bncl_stmt* b = find("SELECT * FROM users WHERE gid = 2");
    ASSERT_NE(a, nullptr);
    ASSERT_NE(b, nullptr);
    a->atime = 100;
    b->atime = 200;
    bncl_arptr aid = StmtPtr::from(a).offset();
    gc();
    EXPECT_EQ(find("SELECT * FROM users WHERE gid = 1", false), nullptr);
    EXPECT_EQ(find("SELECT * FROM users WHERE gid = 2", false), b);
    EXPECT_EQ(refs(a), 1u);
    gc();
    EXPECT_TRUE(was_freed(aid));
}

TEST_F(Lookup, InstanceSharesTemplate) {
    load({cfg("g", "SELECT * FROM users WHERE gid = ?")});
    bncl_stmt* a = find("SELECT * FROM users WHERE gid = 55");
    ASSERT_NE(a, nullptr);
    const bncl_stmt& t = *static_cast<const bncl_stmt*>(a->tmpl);
    EXPECT_EQ(a->name.offset(), t.name.offset());
    EXPECT_EQ(bncl::mysql::stmt_name(*a), "g");
    EXPECT_NE(a->vals.offset(), 0u);
    EXPECT_NE(a->vals.offset(), t.vals.offset());
    /* the map and the instance */
    EXPECT_EQ(refs(&t), 2u);
}

TEST_F(Lookup, ReleaseFreesBlocks) {
    load({cfg("g", "SELECT * FROM users WHERE gid = ?")});
    bncl_stmt* a = find("SELECT * FROM users WHERE gid = 55");
    ASSERT_NE(a, nullptr);
    bncl_arptr aid = StmtPtr::from(a).offset();
    StmtPtr t = a->tmpl;

    load({cfg("h", "SELECT * FROM t")});
    gc();
    EXPECT_EQ(refs(t), 1u);
    gc();
    EXPECT_TRUE(was_freed(aid));
    EXPECT_EQ(refs(t), 0u);
    gc();
    EXPECT_TRUE(was_freed(t.offset()));
}

TEST_F(Lookup, ArenaFull) {
    std::string err;
    ASSERT_TRUE(lk.begin(1));
    /* leave 64 bytes; the version being built keeps its block */
    bncl::arena::alloc_init(arena->alloc, sizeof(bncl_arena), sizeof(bncl_arena) + 64);
    EXPECT_FALSE(lk.add(cfg(std::string(100, 'n'), "SELECT * FROM t WHERE k = 'x'"), err));
    EXPECT_EQ(err, "arena full");
    gc();
    EXPECT_TRUE(freed.empty());
}

TEST_F(Lookup, MapSizedByBegin) {
    ASSERT_TRUE(lk.begin(20));
    lk.publish();
    EXPECT_EQ(lk.current()->nhash, 40u);
    ASSERT_TRUE(lk.begin(1));
    lk.publish();
    EXPECT_EQ(lk.current()->nhash, 16u);
}

TEST_F(Lookup, MapFull) {
    std::string err;
    ASSERT_TRUE(lk.begin(1));
    for (unsigned ii = 0; ii < 16; ii++) {
        std::string n = "s" + std::to_string(ii);
        ASSERT_TRUE(lk.add(cfg(n, "SELECT * FROM t" + std::to_string(ii)), err)) << err;
    }
    EXPECT_FALSE(lk.add(cfg("x", "SELECT * FROM x"), err));
}

TEST_F(Lookup, BeginArenaFull) {
    bncl::arena::alloc_init(arena->alloc, sizeof(bncl_arena), sizeof(bncl_arena) + 64);
    EXPECT_FALSE(lk.begin(1));
    EXPECT_EQ(lk.current().offset(), 0u);
}

TEST_F(Lookup, Folding) {
    auto c = cfg("f", "SELECT a, b FROM t WHERE k = ? ORDER BY a LIMIT 100");
    c.prefetch_columns = {"c"};
    load({c});
    bncl_stmt* st = find("SELECT b FROM t WHERE k = 1 ORDER BY a LIMIT 20, 10");
    ASSERT_NE(st, nullptr);
    EXPECT_EQ(find("SELECT a FROM t WHERE k = 1 ORDER BY a LIMIT 95, 10"), nullptr);
    EXPECT_EQ(find("SELECT d FROM t WHERE k = 1 ORDER BY a LIMIT 10"), nullptr);
    EXPECT_EQ(find("SELECT a FROM t WHERE k = 1 ORDER BY a"), nullptr);
    EXPECT_EQ(find("SELECT c, a FROM t WHERE k = 1 ORDER BY a LIMIT 10"), st);

    MyQuery q;
    ASSERT_TRUE(q.parse("SELECT b AS x FROM t WHERE k = 1 ORDER BY a LIMIT 20, 10"));
    ASSERT_EQ(lk.find(q, true, lk.current()), st);
    std::string sql;
    bncl::mysql::QueryCustomization qc;
    q.canonicalQuery(*st, sql, qc);
    EXPECT_EQ(sql, "SELECT `a`,`b`,`c` FROM t WHERE k = 1 ORDER BY a LIMIT 100");
    ASSERT_EQ(qc.cols.size(), 1u);
    EXPECT_EQ(qc.cols[0].alias, "x");
    EXPECT_EQ(qc.limit.offset, 20u);
}
