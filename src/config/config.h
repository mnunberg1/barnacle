/* SPDX-License-Identifier: GPL-2.0 */
#pragma once

/**
 * @file config.h
 * The ini config and the statement list.
 */

#include "common/defs.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace bncl {

/** One `intercept_cli` entry. A relative argv[0] also matches its absolute path. */
struct CliRule {
    enum Mode { ON_LOAD, ON_DEMAND, EXCLUDE };
    Mode mode = ON_LOAD;
    /** The executable, then one regex per argument. */
    std::vector<std::string> argv;
};

struct Config {
    /** The part published in the arena. */
    bncl_cfg shared = {};
    std::vector<CliRule> intercept_cli;
    std::string valkey_uri;
    int valkey_db = 0;
    std::string statement_match_path;
    /** Process map capacity; `pid_max`. */
    uint32_t pid_max = 0;
    /** `admin_http`: `addr:port` for the HTTP admin listener; empty is off. */
    std::string admin_http;
};

/** Fill `c` with the documented defaults. */
void
config_defaults(Config& c);

/**
 * Read the ini config into `c`. Hostnames in intercept_host are resolved here, once.
 * @param err filled on failure
 * @return false if the file is unreadable or a value is malformed
 */
bool
config_load(std::string_view path, Config& c, std::string& err);

/** Heterogeneous hash for `std::string` keys looked up by `std::string_view`. */
struct SvHash {
    using is_transparent = void;
    size_t
    operator()(std::string_view s) const {
        return std::hash<std::string_view>{}(s);
    }
};

/** Where a cached result set is kept, besides Valkey. */
enum class Storage { REMOTE_ONLY, LOCAL_COPY, AUTO };

/** One of `margins`: a number of rows, or a percentage of the query's value. */
struct Margin {
    /** Rows, or a percentage if `pct`. */
    uint32_t val = 0;
    bool pct = false;
};

/**
 * One entry of the statement file, with the file's `defaults:` already
 * applied. See data-and-queries.md.
 */
struct StatementConfig {
    std::string name;
    /** Empty: `prefix` followed by `name`. */
    std::string key;
    /** `prefix` from `defaults:`. */
    std::string prefix = "bncl:";
    std::string query;
    /** `max_variants`; -1 is unlimited. */
    int max_variants = -1;
    /** `["*"]` selects all columns. */
    std::vector<std::string> prefetch_columns;
    Margin margin_off;
    Margin margin_limit;
    /** `expiration`, in seconds. */
    uint32_t expiration = 300;
    Storage storage = Storage::REMOTE_ONLY;
};

/**
 * Reads a statement file: an optional `defaults:` document and the statements.
 * @param out filled with the file's statements, in order
 * @param err filled on failure
 * @return false if the file is unreadable or malformed
 */
bool
statements_load(std::string_view path, std::vector<StatementConfig>& out, std::string& err);

} // namespace bncl
