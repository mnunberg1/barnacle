// SPDX-License-Identifier: GPL-2.0
/*
 * Statement matching, as text in and text out: a set of configured statements,
 * a query, which statement it matches, and the query sent to the origin on a
 * miss. See doc/statement-matching.md.
 */
#include "config/config.h"
#include "mysql/lookup.h"
#include "mysql/mysql.h"
#include "mysql/query.h"

#include <cstdlib>
#include <gtest/gtest.h>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace {

using bncl::StatementConfig;
using bncl::mysql::QueryCustomization;
using bncl::mysql::SqlStatementLookup;
using MyQuery = bncl::mysql::Query<bncl::mysql::SqlQuery>;

struct Case {
    const char* query;
    /** Statement it matches; nullptr: none. */
    const char* name;
    /** Sent to the origin on a miss; nullptr: `query` itself. */
    const char* origin;
};

struct ArenaFree {
    void
    operator()(bncl_arena* a) const {
        free(a);
    }
};

StatementConfig
stmt(std::string name, std::string query) {
    StatementConfig c;
    c.name = std::move(name);
    c.query = std::move(query);
    return c;
}

class Match : public ::testing::Test {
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
    load(const std::vector<StatementConfig>& cfgs) {
        std::string err;
        ASSERT_TRUE(lk.begin(static_cast<unsigned>(cfgs.size())));
        for (const StatementConfig& c : cfgs) {
            ASSERT_TRUE(lk.add(c, err)) << c.name << ": " << err;
        }
        lk.publish();
    }

    bncl_stmt*
    find(std::string_view sql) {
        MyQuery q;
        if (!q.parse(sql)) {
            return nullptr;
        }
        return lk.find(q, true, lk.current());
    }

    /** What the agent sends to the origin for `sql`, found as `q`, matched to `st`. */
    std::string
    origin(const MyQuery& q, std::string_view sql, const bncl_stmt& st) const {
        std::string canon;
        QueryCustomization qc;
        q.canonicalQuery(st, canon, qc);
        uint64_t cnt = BNCL_LIMIT_ALL;
        if (qc.limit.set) {
            cnt = qc.limit.count;
        }
        if (!(st.flags & BNCL_STMT_F_FOLDS) && qc.limit.offset == st.limit_off &&
            cnt == st.limit_cnt) {
            return std::string(sql);
        }
        return canon;
    }

    /** Cases run in order; earlier ones may create the instances later ones use. */
    void
    check(const std::vector<Case>& cases) {
        for (const Case& c : cases) {
            MyQuery q;
            bncl_stmt* st = nullptr;
            if (q.parse(c.query)) {
                st = lk.find(q, true, lk.current());
            }
            if (!c.name) {
                EXPECT_EQ(st, nullptr) << c.query << "\n  matched " << bncl::mysql::stmt_name(*st);
                continue;
            }
            if (!st) {
                ADD_FAILURE() << c.query << "\n  matched nothing, expected " << c.name;
                continue;
            }
            EXPECT_EQ(bncl::mysql::stmt_name(*st), c.name) << c.query;
            std::string want = c.query;
            if (c.origin) {
                want = c.origin;
            }
            EXPECT_EQ(origin(q, c.query, *st), want) << c.query;
        }
    }
};

} // namespace

TEST_F(Match, TextForms) {
    load({stmt("a", "SELECT id, name FROM goats WHERE breed = 'boer' AND age > 2")});
    check({
        {"SELECT id, name FROM goats WHERE breed = 'boer' AND age > 2", "a", nullptr},
        {"select id,name from goats where breed='boer' and age>2", "a", nullptr},
        {"SELECT id, name\n  FROM goats -- herd\n  WHERE /* x */ breed = 'boer' AND age > 2 # end",
         "a", nullptr},
        {"SELECT `id`, `name` FROM `goats` WHERE `breed` = 'boer' AND `age` > 2", "a", nullptr},
        {"SELECT id, name FROM goats WHERE age > 2 AND breed = 'boer'", "a", nullptr},
        {"SELECT id, name FROM goats WHERE 2 < age AND 'boer' = breed", "a", nullptr},
        {"SELECT id, name FROM goats WHERE (breed = 'boer') AND (age > 2)", "a", nullptr},
        {"SELECT g.id, g.name FROM goats g WHERE g.breed = 'boer' AND g.age > 2", "a", nullptr},
        {"SELECT goats.id, goats.name FROM goats WHERE goats.breed = 'boer' AND goats.age > 2", "a",
         nullptr},
        {"SELECT id, name FROM goats WHERE breed = 'boer' AND age > 2;", "a", nullptr},

        {"SELECT id, name FROM goats WHERE breed = 'angora' AND age > 2", nullptr, nullptr},
        {"SELECT id, name FROM goats WHERE breed = 'boer' AND age > 3", nullptr, nullptr},
        {"SELECT id, name FROM goats WHERE breed = 'boer' AND age >= 2", nullptr, nullptr},
        {"SELECT id, name FROM goats WHERE breed = 'boer' OR age > 2", nullptr, nullptr},
        {"SELECT id, name FROM goats WHERE breed = 'boer'", nullptr, nullptr},
        {"SELECT name, id FROM goats WHERE breed = 'boer' AND age > 2", nullptr, nullptr},
        {"SELECT id FROM goats WHERE breed = 'boer' AND age > 2", nullptr, nullptr},
        {"SELECT * FROM goats WHERE breed = 'boer' AND age > 2", nullptr, nullptr},
        {"SELECT id, name FROM sheep WHERE breed = 'boer' AND age > 2", nullptr, nullptr},
        {"SELECT id, name FROM goats WHERE breed = 'boer' AND age > 2 ORDER BY id", nullptr,
         nullptr},
    });
}

TEST_F(Match, Templates) {
    load({
        stmt("by-breed", "SELECT * FROM goats WHERE breed = ?"),
        stmt("by-price", "SELECT * FROM goats WHERE breed = 'boer' AND price BETWEEN ? AND ?"),
        stmt("by-ids", "SELECT * FROM goats WHERE id IN (?, ?, ?)"),
    });
    check({
        {"SELECT * FROM goats WHERE breed = 'boer'", "by-breed", nullptr},
        {"SELECT * FROM goats WHERE breed = 'angora'", "by-breed", nullptr},
        {"SELECT * FROM goats WHERE 'nubian' = breed", "by-breed", nullptr},
        {"SELECT * FROM goats WHERE breed = 'boer' AND price BETWEEN 100 AND 200", "by-price",
         nullptr},
        {"SELECT * FROM goats WHERE price BETWEEN 5 AND 10 AND breed = 'boer'", "by-price",
         nullptr},
        {"SELECT * FROM goats WHERE id IN (3, 1, 2)", "by-ids", nullptr},

        {"SELECT * FROM goats WHERE breed = 'nubian' AND price BETWEEN 100 AND 200", nullptr,
         nullptr},
        {"SELECT * FROM goats WHERE id IN (1, 2)", nullptr, nullptr},
        {"SELECT * FROM goats WHERE breed LIKE 'b%'", nullptr, nullptr},
        {"SELECT * FROM goats WHERE breed = ?", nullptr, nullptr},
    });
}

TEST_F(Match, TemplateInstances) {
    load({stmt("by-breed", "SELECT * FROM goats WHERE breed = ?")});
    bncl_stmt* a = find("SELECT * FROM goats WHERE breed = 'boer'");
    bncl_stmt* b = find("select * from goats where breed='boer'");
    bncl_stmt* c = find("SELECT * FROM goats WHERE breed = 'angora'");
    ASSERT_NE(a, nullptr);
    ASSERT_NE(c, nullptr);
    EXPECT_EQ(a, b);
    EXPECT_NE(a, c);
    /* a string and a number are different values */
    bncl_stmt* d = find("SELECT * FROM goats WHERE breed = '5'");
    bncl_stmt* e = find("SELECT * FROM goats WHERE breed = 5");
    ASSERT_NE(d, nullptr);
    EXPECT_NE(d, e);
}

TEST_F(Match, RowsNoLimit) {
    load({stmt("all", "SELECT * FROM goats ORDER BY id")});
    check({
        {"SELECT * FROM goats ORDER BY id", "all", nullptr},
        {"SELECT * FROM goats ORDER BY id LIMIT 10", "all", "SELECT * FROM goats ORDER BY id"},
        {"SELECT * FROM goats ORDER BY id LIMIT 10 OFFSET 20", "all",
         "SELECT * FROM goats ORDER BY id"},
        {"SELECT * FROM goats ORDER BY id LIMIT 20, 10", "all", "SELECT * FROM goats ORDER BY id"},
        {"SELECT * FROM goats ORDER BY id DESC LIMIT 10", nullptr, nullptr},
        {"SELECT * FROM goats", nullptr, nullptr},
    });
}

TEST_F(Match, RowsFixedLimit) {
    load({
        stmt("page", "SELECT * FROM goats ORDER BY id LIMIT 100 OFFSET 50"),
        stmt("top", "SELECT * FROM goats ORDER BY price DESC LIMIT 5"),
    });
    check({
        /* rows [50, 150) */
        {"SELECT * FROM goats ORDER BY id LIMIT 100 OFFSET 50", "page", nullptr},
        {"SELECT * FROM goats ORDER BY id LIMIT 50, 100", "page", nullptr},
        {"SELECT * FROM goats ORDER BY id LIMIT 10 OFFSET 50", "page",
         "SELECT * FROM goats ORDER BY id LIMIT 100 OFFSET 50"},
        {"SELECT * FROM goats ORDER BY id LIMIT 10 OFFSET 140", "page",
         "SELECT * FROM goats ORDER BY id LIMIT 100 OFFSET 50"},
        {"SELECT * FROM goats ORDER BY id LIMIT 10 OFFSET 141", nullptr, nullptr},
        {"SELECT * FROM goats ORDER BY id LIMIT 10 OFFSET 40", nullptr, nullptr},
        {"SELECT * FROM goats ORDER BY id LIMIT 10", nullptr, nullptr},
        {"SELECT * FROM goats ORDER BY id", nullptr, nullptr},

        /* rows [0, 5) */
        {"SELECT * FROM goats ORDER BY price DESC LIMIT 5", "top", nullptr},
        {"SELECT * FROM goats ORDER BY price DESC LIMIT 3", "top",
         "SELECT * FROM goats ORDER BY price DESC LIMIT 5"},
        {"SELECT * FROM goats ORDER BY price DESC LIMIT 2 OFFSET 3", "top",
         "SELECT * FROM goats ORDER BY price DESC LIMIT 5"},
        {"SELECT * FROM goats ORDER BY price DESC LIMIT 2 OFFSET 4", nullptr, nullptr},
        {"SELECT * FROM goats ORDER BY price DESC LIMIT 6", nullptr, nullptr},
    });
}

TEST_F(Match, RowsTemplateWithFixedLimit) {
    load({stmt("reviews",
               "SELECT * FROM reviews WHERE breed_id = ? ORDER BY created DESC LIMIT 5")});
    check({
        {"SELECT * FROM reviews WHERE breed_id = 7 ORDER BY created DESC LIMIT 5", "reviews",
         nullptr},
        {"SELECT * FROM reviews WHERE breed_id = 7 ORDER BY created DESC LIMIT 1", "reviews",
         "SELECT * FROM reviews WHERE breed_id = 7 ORDER BY created DESC LIMIT 5"},
        {"SELECT * FROM reviews WHERE breed_id = 8 ORDER BY created DESC LIMIT 10", nullptr,
         nullptr},
    });
}

TEST_F(Match, RowsPlaceholders) {
    load({stmt("pages", "SELECT * FROM goats ORDER BY id LIMIT ? OFFSET ?")});
    check({
        /* new instance: rows [5, 15) */
        {"SELECT * FROM goats ORDER BY id LIMIT 10 OFFSET 5", "pages", nullptr},
        /* inside [5, 15) */
        {"SELECT * FROM goats ORDER BY id LIMIT 5 OFFSET 8", "pages",
         "SELECT * FROM goats ORDER BY id LIMIT 10 OFFSET 5"},
        /* new instance: rows [8, 28) */
        {"SELECT * FROM goats ORDER BY id LIMIT 20 OFFSET 8", "pages", nullptr},
        /* new instance: rows [0, 10) */
        {"SELECT * FROM goats ORDER BY id LIMIT 10", "pages", nullptr},
        {"SELECT * FROM goats ORDER BY id LIMIT 3, 4", "pages",
         "SELECT * FROM goats ORDER BY id LIMIT 10"},
        {"SELECT * FROM goats ORDER BY id", nullptr, nullptr},
    });
}

TEST_F(Match, RowsPlaceholderInstances) {
    load({stmt("pages", "SELECT * FROM goats ORDER BY id LIMIT ? OFFSET ?")});
    bncl_stmt* a = find("SELECT * FROM goats ORDER BY id LIMIT 10 OFFSET 5");
    bncl_stmt* b = find("SELECT * FROM goats ORDER BY id LIMIT 5 OFFSET 8");
    bncl_stmt* c = find("SELECT * FROM goats ORDER BY id LIMIT 20 OFFSET 8");
    ASSERT_NE(a, nullptr);
    ASSERT_NE(c, nullptr);
    EXPECT_EQ(a, b);
    EXPECT_NE(a, c);
    EXPECT_EQ(a->limit_off, 5u);
    EXPECT_EQ(a->limit_cnt, 10u);
    EXPECT_EQ(c->limit_off, 8u);
    EXPECT_EQ(c->limit_cnt, 20u);
    EXPECT_EQ(a->tmpl->nvariants, 2u);
}

TEST_F(Match, RowsMargins) {
    StatementConfig pct = stmt("pct", "SELECT * FROM goats ORDER BY id LIMIT ? OFFSET ?");
    pct.margin_off = {40, true};
    pct.margin_limit = {20, true};
    StatementConfig rows = stmt("rows", "SELECT * FROM goats ORDER BY price LIMIT ? OFFSET ?");
    rows.margin_off = {100, false};
    rows.margin_limit = {500, false};
    StatementConfig head = stmt("head", "SELECT * FROM goats ORDER BY age LIMIT ?");
    head.margin_limit = {50, false};
    load({pct, rows, head});
    check({
        /* 100 + 20% of 100 + the 400 rows the offset moved: rows [600, 1120) */
        {"SELECT * FROM goats ORDER BY id LIMIT 100 OFFSET 1000", "pct",
         "SELECT * FROM goats ORDER BY id LIMIT 520 OFFSET 600"},
        {"SELECT * FROM goats ORDER BY id LIMIT 50 OFFSET 700", "pct",
         "SELECT * FROM goats ORDER BY id LIMIT 520 OFFSET 600"},
        /* past 1120: 1115 - 446 = 669; 10 + 2 + 446 = 458 */
        {"SELECT * FROM goats ORDER BY id LIMIT 10 OFFSET 1115", "pct",
         "SELECT * FROM goats ORDER BY id LIMIT 458 OFFSET 669"},

        /* the offset stops at 0, so the limit grows by 50, not 100 */
        {"SELECT * FROM goats ORDER BY price LIMIT 10 OFFSET 50", "rows",
         "SELECT * FROM goats ORDER BY price LIMIT 560"},
        /* inside [0, 560) */
        {"SELECT * FROM goats ORDER BY price LIMIT 100 OFFSET 400", "rows",
         "SELECT * FROM goats ORDER BY price LIMIT 560"},
        /* 1000 - 100 = 900; 100 + 500 + 100 = 700 */
        {"SELECT * FROM goats ORDER BY price LIMIT 100 OFFSET 1000", "rows",
         "SELECT * FROM goats ORDER BY price LIMIT 700 OFFSET 900"},

        /* no `OFFSET ?`: the offset stays 0 */
        {"SELECT * FROM goats ORDER BY age LIMIT 10 OFFSET 5", "head",
         "SELECT * FROM goats ORDER BY age LIMIT 65"},
        {"SELECT * FROM goats ORDER BY age LIMIT 20", "head",
         "SELECT * FROM goats ORDER BY age LIMIT 65"},
        {"SELECT * FROM goats ORDER BY age", nullptr, nullptr},
    });
}

TEST_F(Match, KeywordFunctions) {
    load({
        stmt("left", "SELECT LEFT(c, 2) AS p, COUNT(*) AS n FROM t GROUP BY p"),
        stmt("right", "SELECT RIGHT(name, 3) FROM goats WHERE breed = ?"),
        stmt("mod", "SELECT MOD(id, 10) AS m, COUNT(*) FROM goats GROUP BY m"),
        stmt("join", "SELECT g.id FROM goats g LEFT JOIN herds h ON h.id = g.herd WHERE g.id = 1"),
    });
    check({
        {"SELECT LEFT(c, 2) AS p, COUNT(*) AS n FROM t GROUP BY p", "left", nullptr},
        {"select left(c,2) as p, count(*) as n from t group by p", "left", nullptr},
        {"SELECT RIGHT(name, 3) FROM goats WHERE breed = 'boer'", "right", nullptr},
        {"SELECT MOD(id, 10) AS m, COUNT(*) FROM goats GROUP BY m", "mod", nullptr},
        {"SELECT g.id FROM goats g LEFT JOIN herds h ON h.id = g.herd WHERE g.id = 1", "join",
         nullptr},

        {"SELECT LEFT(c, 3) AS p, COUNT(*) AS n FROM t GROUP BY p", nullptr, nullptr},
        {"SELECT RIGHT(c, 2) AS p, COUNT(*) AS n FROM t GROUP BY p", nullptr, nullptr},
        {"SELECT id MOD 10 AS m, COUNT(*) FROM goats GROUP BY m", nullptr, nullptr},
    });
}

TEST_F(Match, Columns) {
    StatementConfig some = stmt("some", "SELECT id, name FROM goats WHERE breed = ?");
    some.prefetch_columns = {"price"};
    StatementConfig all = stmt("all", "SELECT id FROM herds WHERE farm = ?");
    all.prefetch_columns = {"*"};
    load({some, all});
    check({
        {"SELECT name FROM goats WHERE breed = 'boer'", "some",
         "SELECT `id`,`name`,`price` FROM goats WHERE breed = 'boer'"},
        {"SELECT price, id FROM goats WHERE breed = 'boer' LIMIT 3", "some",
         "SELECT `id`,`name`,`price` FROM goats WHERE breed = 'boer'"},
        {"SELECT name AS n, goats.price FROM goats WHERE breed = 'boer'", "some",
         "SELECT `id`,`name`,`price` FROM goats WHERE breed = 'boer'"},
        {"SELECT * FROM goats WHERE breed = 'boer'", nullptr, nullptr},
        {"SELECT age FROM goats WHERE breed = 'boer'", nullptr, nullptr},
        {"SELECT COUNT(*) FROM goats WHERE breed = 'boer'", nullptr, nullptr},
        {"SELECT DISTINCT name FROM goats WHERE breed = 'boer'", nullptr, nullptr},

        {"SELECT name, size FROM herds WHERE farm = 'north'", "all",
         "SELECT * FROM herds WHERE farm = 'north'"},
        {"SELECT * FROM herds WHERE farm = 'north'", "all",
         "SELECT * FROM herds WHERE farm = 'north'"},
    });
}

TEST_F(Match, Complex) {
    load({
        stmt("join", "SELECT g.name, b.origin FROM goats g JOIN breeds b ON g.breed_id = b.id "
                     "WHERE b.name = ? ORDER BY g.name"),
        stmt("sub", "SELECT * FROM goats WHERE breed_id IN "
                    "(SELECT id FROM breeds WHERE region = ?)"),
        stmt("top-breeds", "SELECT breed_id, COUNT(*) AS n FROM goats GROUP BY breed_id "
                           "HAVING n > ? ORDER BY n DESC LIMIT 10"),
    });
    check({
        {"SELECT goats.name, breeds.origin FROM goats JOIN breeds ON breeds.id = goats.breed_id "
         "WHERE breeds.name = 'boer' ORDER BY goats.name",
         "join", nullptr},
        {"SELECT x.name, y.origin FROM goats x JOIN breeds y ON x.breed_id = y.id "
         "WHERE y.name = 'boer' ORDER BY x.name LIMIT 10",
         "join",
         "SELECT x.name, y.origin FROM goats x JOIN breeds y ON x.breed_id = y.id "
         "WHERE y.name = 'boer' ORDER BY x.name"},
        {"SELECT g.name, b.origin FROM goats g LEFT JOIN breeds b ON g.breed_id = b.id "
         "WHERE b.name = 'boer' ORDER BY g.name",
         nullptr, nullptr},

        {"SELECT * FROM goats WHERE breed_id IN (SELECT id FROM breeds WHERE region = 'africa')",
         "sub", nullptr},
        {"SELECT * FROM goats WHERE breed_id IN (SELECT id FROM breeds WHERE region = 'africa' "
         "LIMIT 1)",
         nullptr, nullptr},

        {"SELECT breed_id, count(*) AS n FROM goats GROUP BY breed_id HAVING n > 5 "
         "ORDER BY n DESC LIMIT 3",
         "top-breeds",
         "SELECT breed_id, count(*) AS n FROM goats GROUP BY breed_id HAVING n > 5 "
         "ORDER BY n DESC LIMIT 10"},
        {"SELECT breed_id, COUNT(*) AS n FROM goats GROUP BY breed_id HAVING n > 5 "
         "ORDER BY n DESC LIMIT 11",
         nullptr, nullptr},
    });
}

namespace {

bncl::mysql::ResultSet
goats(unsigned first, unsigned n) {
    bncl::mysql::ResultSet rs;
    for (const char* name : {"id", "name", "price"}) {
        bncl::mysql::Column c;
        c.name = name;
        c.org_name = name;
        rs.cols.push_back(c);
    }
    for (unsigned ii = first; ii < first + n; ii++) {
        rs.rows.push_back({std::to_string(ii), "g" + std::to_string(ii), std::nullopt});
    }
    return rs;
}

/** First column of each row. */
std::vector<std::string>
ids(const bncl::mysql::ResultSet& rs) {
    std::vector<std::string> out;
    for (const auto& row : rs.rows) {
        out.push_back(row[0].value_or("NULL"));
    }
    return out;
}

} // namespace

TEST(Project, Rows) {
    /* the cached rows are [50, 60) */
    bncl::mysql::ResultSet in = goats(50, 10);
    bncl::mysql::ResultSet out;
    QueryCustomization qc;

    qc.limit = {true, 3, 52, 0};
    ASSERT_TRUE(bncl::mysql::customize_resultset(in, qc, 50, out));
    EXPECT_EQ(ids(out), (std::vector<std::string>{"52", "53", "54"}));
    EXPECT_EQ(out.cols.size(), 3u);

    qc.limit = {true, 5, 58, 0};
    ASSERT_TRUE(bncl::mysql::customize_resultset(in, qc, 50, out));
    EXPECT_EQ(ids(out), (std::vector<std::string>{"58", "59"}));

    qc.limit = {false, 0, 50, 0};
    ASSERT_TRUE(bncl::mysql::customize_resultset(in, qc, 50, out));
    EXPECT_EQ(out.rows.size(), 10u);

    qc.limit = {true, 0, 50, 0};
    ASSERT_TRUE(bncl::mysql::customize_resultset(in, qc, 50, out));
    EXPECT_TRUE(out.rows.empty());
}

TEST(Project, Columns) {
    bncl::mysql::ResultSet in = goats(0, 3);
    bncl::mysql::ResultSet out;
    QueryCustomization qc;

    qc.cols = {{"", "PRICE", ""}, {"goats", "id", "goat_id"}};
    ASSERT_TRUE(bncl::mysql::customize_resultset(in, qc, 0, out));
    ASSERT_EQ(out.cols.size(), 2u);
    EXPECT_EQ(out.cols[0].name, "price");
    EXPECT_EQ(out.cols[1].name, "goat_id");
    ASSERT_EQ(out.rows.size(), 3u);
    EXPECT_FALSE(out.rows[1][0].has_value());
    EXPECT_EQ(out.rows[1][1], "1");

    qc.cols = {{"", "age", ""}};
    EXPECT_FALSE(bncl::mysql::customize_resultset(in, qc, 0, out));
}
