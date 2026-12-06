// SPDX-License-Identifier: GPL-2.0
#include "config/config.h"

#include <gtest/gtest.h>
#include <string>
#include <unistd.h>

using bncl::CliRule;
using bncl::Config;

namespace {

std::string
write_tmp(const std::string& body) {
    char path[] = "/tmp/bncl-test-XXXXXX";
    int fd = mkstemp(path);
    EXPECT_GE(fd, 0);
    EXPECT_EQ(write(fd, body.data(), body.size()), static_cast<ssize_t>(body.size()));
    close(fd);
    return path;
}

} // namespace

TEST(Config, Defaults) {
    Config c;
    bncl::config_defaults(c);
    std::string p = write_tmp("");
    std::string err;
    ASSERT_TRUE(bncl::config_load(p, c, err)) << err;
    EXPECT_EQ(c.shared.nports, 1u);
    EXPECT_EQ(c.shared.intercept_port[0], 3306);
    EXPECT_EQ(c.shared.dpipe_splice_tmo, 100u);
    EXPECT_EQ(c.shared.cache_readthru_tmo, 2000u);
    EXPECT_EQ(c.valkey_uri, "localhost:6379");
    unlink(p.c_str());
}

TEST(Config, Options) {
    Config c;
    bncl::config_defaults(c);
    std::string p = write_tmp("[hijack]\n"
                              "intercept_port = 3306\n"
                              "intercept_port = 3307\n"
                              "intercept_host = 127.0.0.1\n"
                              "intercept_host = !10.0.0.1\n"
                              "intercept_cli = on_load,\"python3\" \"/app/app\\.py\"\n"
                              "intercept_cli = exclude,/usr/bin/mysql\n"
                              "[connections]\n"
                              "no_txns = true\n"
                              "trans_proto = tls\n"
                              "[resources]\n"
                              "dpipe_cache_get_timeout = 2s\n"
                              "statement_match_path = /x/s.txt\n"
                              "[errors]\n"
                              "registration_retry_attempts = [50,200µs]\n"
                              "registration_retry_interval = 5s\n");
    std::string err;
    ASSERT_TRUE(bncl::config_load(p, c, err)) << err;
    EXPECT_EQ(c.shared.nports, 2u);
    EXPECT_EQ(c.shared.intercept_port[1], 3307);
    ASSERT_EQ(c.shared.nhosts, 2u);
    EXPECT_EQ(c.shared.intercept_host[0].exclude, 0);
    EXPECT_EQ(c.shared.intercept_host[1].exclude, 1);
    ASSERT_EQ(c.intercept_cli.size(), 2u);
    EXPECT_EQ(c.intercept_cli[0].mode, CliRule::ON_LOAD);
    ASSERT_EQ(c.intercept_cli[0].argv.size(), 2u);
    EXPECT_EQ(c.intercept_cli[0].argv[1], "/app/app\\.py");
    EXPECT_EQ(c.intercept_cli[1].mode, CliRule::EXCLUDE);
    EXPECT_EQ(c.shared.flags & BNCL_CFG_F_NO_TXNS, BNCL_CFG_F_NO_TXNS);
    EXPECT_EQ(c.shared.trans_proto, (uint32_t)BNCL_TRANS_TLS);
    EXPECT_EQ(c.shared.dpipe_cache_get_tmo, 2000u);
    EXPECT_EQ(c.shared.cache_readthru_tmo, 4000u);
    EXPECT_EQ(c.statement_match_path, "/x/s.txt");
    EXPECT_EQ(c.shared.reg_tries, 50u);
    EXPECT_EQ(c.shared.reg_wait, 200u);
    EXPECT_EQ(c.shared.reg_backoff, 5000u);
    unlink(p.c_str());
}

TEST(Config, RegistrationRetry) {
    Config c;
    bncl::config_defaults(c);
    EXPECT_EQ(c.shared.reg_tries, 100u);
    EXPECT_EQ(c.shared.reg_wait, 100u);
    EXPECT_EQ(c.shared.reg_backoff, 10000u);
    std::string p = write_tmp("registration_retry_attempts = 3, 1ms\n");
    std::string err;
    ASSERT_TRUE(bncl::config_load(p, c, err)) << err;
    EXPECT_EQ(c.shared.reg_tries, 3u);
    EXPECT_EQ(c.shared.reg_wait, 1000u);
    unlink(p.c_str());
    p = write_tmp("registration_retry_attempts = 3\n");
    EXPECT_FALSE(bncl::config_load(p, c, err));
    unlink(p.c_str());
    p = write_tmp("cache_ttl = 90\n");
    EXPECT_FALSE(bncl::config_load(p, c, err));
    unlink(p.c_str());
}

TEST(Config, RejectsUnknown) {
    Config c;
    bncl::config_defaults(c);
    std::string p = write_tmp("bogus = 1\n");
    std::string err;
    EXPECT_FALSE(bncl::config_load(p, c, err));
    EXPECT_NE(err.find("bogus"), std::string::npos);
    unlink(p.c_str());
}

TEST(Statements, Load) {
    std::string p = write_tmp("---\n"
                              "statement:\n"
                              "  name: a\n"
                              "  query: >\n"
                              "    SELECT * FROM t WHERE k = ?\n"
                              "  max_variants: 10\n"
                              "  prefetch_columns: [x, y]\n"
                              "  margins:\n"
                              "    offset: 100\n"
                              "    limit: 15%\n"
                              "  expiration: 5m\n"
                              "  storage: auto\n"
                              "---\n"
                              "statement:\n"
                              "  name: b\n"
                              "  query: SELECT * FROM u\n"
                              "  expiration: 30\n");
    std::vector<bncl::StatementConfig> v;
    std::string err;
    ASSERT_TRUE(bncl::statements_load(p, v, err)) << err;
    ASSERT_EQ(v.size(), 2u);
    EXPECT_EQ(v[0].name, "a");
    EXPECT_EQ(v[0].query, "SELECT * FROM t WHERE k = ?\n");
    EXPECT_EQ(v[0].max_variants, 10);
    EXPECT_EQ(v[0].prefetch_columns, (std::vector<std::string>{"x", "y"}));
    EXPECT_EQ(v[0].margin_off.val, 100u);
    EXPECT_FALSE(v[0].margin_off.pct);
    EXPECT_EQ(v[0].margin_limit.val, 15u);
    EXPECT_TRUE(v[0].margin_limit.pct);
    EXPECT_EQ(v[0].expiration, 300u);
    EXPECT_EQ(v[0].storage, bncl::Storage::AUTO);
    EXPECT_EQ(v[1].max_variants, -1);
    EXPECT_EQ(v[1].expiration, 30u);
    EXPECT_EQ(v[1].storage, bncl::Storage::REMOTE_ONLY);
    EXPECT_EQ(v[1].prefix, "bncl:");
    unlink(p.c_str());
}

TEST(Statements, Defaults) {
    std::string p = write_tmp("defaults:\n"
                              "  max_variants: 5\n"
                              "  margins:\n"
                              "    offset: \"10%\"\n"
                              "  expiration: 60\n"
                              "  storage: local-copy\n"
                              "  prefix: \"goats:\"\n"
                              "---\n"
                              "statement:\n"
                              "  name: a\n"
                              "  query: SELECT * FROM t\n"
                              "---\n"
                              "statement:\n"
                              "  name: b\n"
                              "  query: SELECT * FROM u\n"
                              "  expiration: 30\n"
                              "  storage: remote-only\n");
    std::vector<bncl::StatementConfig> v;
    std::string err;
    ASSERT_TRUE(bncl::statements_load(p, v, err)) << err;
    ASSERT_EQ(v.size(), 2u);
    EXPECT_EQ(v[0].max_variants, 5);
    EXPECT_EQ(v[0].margin_off.val, 10u);
    EXPECT_TRUE(v[0].margin_off.pct);
    EXPECT_EQ(v[0].margin_limit.val, 0u);
    EXPECT_EQ(v[0].expiration, 60u);
    EXPECT_EQ(v[0].storage, bncl::Storage::LOCAL_COPY);
    EXPECT_EQ(v[0].prefix, "goats:");
    EXPECT_EQ(v[1].expiration, 30u);
    EXPECT_EQ(v[1].storage, bncl::Storage::REMOTE_ONLY);
    EXPECT_EQ(v[1].prefix, "goats:");
    unlink(p.c_str());

    p = write_tmp("defaults:\n  storage: auto\n---\ndefaults:\n  storage: auto\n");
    EXPECT_FALSE(bncl::statements_load(p, v, err));
    unlink(p.c_str());
    p = write_tmp("defaults:\n  name: x\n");
    EXPECT_FALSE(bncl::statements_load(p, v, err));
    unlink(p.c_str());
    p = write_tmp("defaults:\n  storage: cache-only\n");
    EXPECT_FALSE(bncl::statements_load(p, v, err));
    unlink(p.c_str());
}

TEST(Statements, Errors) {
    std::vector<bncl::StatementConfig> v;
    std::string err;
    std::string p = write_tmp("statement:\n  name: a\n  bogus: 1\n  query: SELECT 1\n");
    EXPECT_FALSE(bncl::statements_load(p, v, err));
    EXPECT_NE(err.find("bogus"), std::string::npos);
    unlink(p.c_str());
    p = write_tmp("statement:\n  query: SELECT 1\n");
    EXPECT_FALSE(bncl::statements_load(p, v, err));
    unlink(p.c_str());
    p = write_tmp("- statement:\n    name: a\n    query: SELECT 1\n");
    EXPECT_FALSE(bncl::statements_load(p, v, err));
    unlink(p.c_str());
    p = write_tmp("statement:\n  name: a\n  query: SELECT 1\n  margins:\n    rows: 5\n");
    EXPECT_FALSE(bncl::statements_load(p, v, err));
    unlink(p.c_str());
    p = write_tmp("statement:\n  name: a\n  query: SELECT 1\n  margins:\n    limit: x%\n");
    EXPECT_FALSE(bncl::statements_load(p, v, err));
    EXPECT_NE(err.find("margins.limit"), std::string::npos);
    unlink(p.c_str());
}

TEST(Statements, Empty) {
    std::vector<bncl::StatementConfig> v;
    std::string err;
    std::string p = write_tmp("# nothing yet\n");
    ASSERT_TRUE(bncl::statements_load(p, v, err)) << err;
    EXPECT_TRUE(v.empty());
    unlink(p.c_str());
}
