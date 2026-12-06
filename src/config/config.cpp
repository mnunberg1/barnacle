// SPDX-License-Identifier: GPL-2.0
#include "config/config.h"
#include "kagent/kagent.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <netdb.h>
#include <sys/socket.h>
#include <yaml-cpp/yaml.h>

namespace bncl {

namespace {

/**
 * @param path the file
 * @param out filled with the file's contents
 * @return false if the file cannot be opened
 */
bool
read_file(const std::string& path, std::string& out) {
    FILE* f = fopen(path.c_str(), "r");
    if (!f) {
        return false;
    }
    char buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        out.append(buf, n);
    }
    fclose(f);
    return true;
}

std::string_view
trim(std::string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) {
        s.remove_prefix(1);
    }
    while (!s.empty() &&
           (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
        s.remove_suffix(1);
    }
    return s;
}

bool
parse_bool(std::string_view v, bool& out) {
    if (v == "true" || v == "yes" || v == "on" || v == "1") {
        out = true;
        return true;
    }
    if (v == "false" || v == "no" || v == "off" || v == "0") {
        out = false;
        return true;
    }
    return false;
}

/** "100ms", "1s", "5m", or a bare number of milliseconds. */
bool
parse_ms(std::string_view v, uint32_t& out) {
    std::string s(v);
    char* end = nullptr;
    unsigned long n = strtoul(s.c_str(), &end, 10);
    if (end == s.c_str()) {
        return false;
    }
    std::string_view unit = trim(std::string_view(end));
    if (unit.empty() || unit == "ms") {
        out = static_cast<uint32_t>(n);
    } else if (unit == "s") {
        out = static_cast<uint32_t>(n * 1000);
    } else if (unit == "m") {
        out = static_cast<uint32_t>(n * 60000);
    } else {
        return false;
    }
    return true;
}

bool
parse_num(std::string_view v, unsigned long& out);

/** `100`, `100us`, `100µs`, `5ms` or `1s`, in microseconds. */
bool
parse_us(std::string_view v, uint32_t& out) {
    std::string s(v);
    char* end = nullptr;
    unsigned long n = strtoul(s.c_str(), &end, 10);
    if (end == s.c_str()) {
        return false;
    }
    std::string_view unit = trim(std::string_view(end));
    if (unit.empty() || unit == "us" || unit == "µs") {
        out = static_cast<uint32_t>(n);
    } else if (unit == "ms") {
        out = static_cast<uint32_t>(n * 1000);
    } else if (unit == "s") {
        out = static_cast<uint32_t>(n * 1000000);
    } else {
        return false;
    }
    return true;
}

/** `[tries,wait]`, e.g. `[100,100µs]`; the brackets are optional. */
bool
parse_tries(std::string_view v, uint32_t& tries, uint32_t& wait_us) {
    unsigned long n = 0;
    if (v.starts_with("[") && v.ends_with("]")) {
        v = v.substr(1, v.size() - 2);
    }
    size_t comma = v.find(',');
    if (comma == std::string_view::npos || !parse_num(trim(v.substr(0, comma)), n)) {
        return false;
    }
    tries = static_cast<uint32_t>(n);
    return parse_us(trim(v.substr(comma + 1)), wait_us);
}

bool
parse_num(std::string_view v, unsigned long& out) {
    std::string s(v);
    char* end = nullptr;
    out = strtoul(s.c_str(), &end, 10);
    return end != s.c_str() && *end == 0;
}

bool
add_host(Config& c, std::string_view v, std::string& err) {
    bool exclude = false;
    if (!v.empty() && v.front() == '!') {
        exclude = true;
        v.remove_prefix(1);
    }
    std::string name(trim(v));
    addrinfo hints = {};
    addrinfo* res = nullptr;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(name.c_str(), nullptr, &hints, &res) != 0) {
        err = "cannot resolve intercept_host " + name;
        return false;
    }
    for (addrinfo* ai = res; ai; ai = ai->ai_next) {
        bncl_cfg& s = c.shared;
        if (s.nhosts >= BNCL_CFG_HOST_MAX) {
            break;
        }
        bncl_cfg_host& h = s.intercept_host[s.nhosts];
        memset(&h, 0, sizeof(h));
        h.exclude = exclude;
        if (ai->ai_family == AF_INET) {
            h.family = AF_INET;
            memcpy(h.addr, &reinterpret_cast<sockaddr_in*>(ai->ai_addr)->sin_addr, 4);
        } else if (ai->ai_family == AF_INET6) {
            h.family = AF_INET6;
            memcpy(h.addr, &reinterpret_cast<sockaddr_in6*>(ai->ai_addr)->sin6_addr, 16);
        } else {
            continue;
        }
        bool dup = false;
        for (uint32_t ii = 0; ii < s.nhosts; ii++) {
            if (memcmp(&s.intercept_host[ii], &h, sizeof(h)) == 0) {
                dup = true;
            }
        }
        if (!dup) {
            s.nhosts++;
        }
    }
    freeaddrinfo(res);
    return true;
}

/** `mode,"/path" "arg"...`; quotes optional for tokens without spaces. */
bool
add_cli(Config& c, std::string_view v, std::string& err) {
    size_t comma = v.find(',');
    if (comma == std::string_view::npos) {
        err = "intercept_cli needs mode,command";
        return false;
    }
    CliRule r;
    std::string_view mode = trim(v.substr(0, comma));
    if (mode == "on_load") {
        r.mode = CliRule::ON_LOAD;
    } else if (mode == "on_demand") {
        r.mode = CliRule::ON_DEMAND;
    } else if (mode == "exclude") {
        r.mode = CliRule::EXCLUDE;
    } else {
        err = "unknown intercept_cli mode " + std::string(mode);
        return false;
    }
    std::string_view rest = v.substr(comma + 1);
    size_t i = 0;
    while (i < rest.size()) {
        while (i < rest.size() && (rest[i] == ' ' || rest[i] == '\t')) {
            i++;
        }
        if (i >= rest.size()) {
            break;
        }
        std::string tok;
        if (rest[i] == '"') {
            i++;
            while (i < rest.size() && rest[i] != '"') {
                tok.push_back(rest[i++]);
            }
            i++;
        } else {
            while (i < rest.size() && rest[i] != ' ' && rest[i] != '\t') {
                tok.push_back(rest[i++]);
            }
        }
        if (!tok.empty()) {
            r.argv.push_back(tok);
        }
    }
    if (r.argv.empty()) {
        err = "intercept_cli has no executable";
        return false;
    }
    c.intercept_cli.push_back(r);
    return true;
}

bool
apply(Config& c, std::string_view key, std::string_view val, std::string& err) {
    bncl_cfg& s = c.shared;
    unsigned long n = 0;
    bool b = false;

    if (key == "intercept_port") {
        if (!parse_num(val, n) || n == 0 || n > 65535 || s.nports >= BNCL_CFG_PORT_MAX) {
            err = "bad intercept_port";
            return false;
        }
        s.intercept_port[s.nports++] = static_cast<uint16_t>(n);
        return true;
    }
    if (key == "intercept_host") {
        return add_host(c, val, err);
    }
    if (key == "intercept_cli") {
        return add_cli(c, val, err);
    }
    if (key == "valkey_uri") {
        c.valkey_uri = std::string(val);
        return true;
    }
    if (key == "valkey_db") {
        if (!parse_num(val, n)) {
            err = "bad valkey_db";
            return false;
        }
        c.valkey_db = static_cast<int>(n);
        return true;
    }
    if (key == "no_txns") {
        if (!parse_bool(val, b)) {
            err = "bad no_txns";
            return false;
        }
        if (b) {
            s.flags |= BNCL_CFG_F_NO_TXNS;
        } else {
            s.flags &= ~BNCL_CFG_F_NO_TXNS;
        }
        return true;
    }
    if (key == "track_new") {
        if (!parse_bool(val, b)) {
            err = "bad track_new";
            return false;
        }
        if (b) {
            s.flags |= BNCL_CFG_F_TRACK_NEW;
        } else {
            s.flags &= ~BNCL_CFG_F_TRACK_NEW;
        }
        return true;
    }
    if (key == "trans_proto") {
        if (val == "auto") {
            s.trans_proto = BNCL_TRANS_AUTO;
        } else if (val == "tls") {
            s.trans_proto = BNCL_TRANS_TLS;
        } else if (val == "plain") {
            s.trans_proto = BNCL_TRANS_PLAIN;
        } else {
            err = "bad trans_proto";
            return false;
        }
        return true;
    }
    if (key == "dpipes_max") {
        if (!parse_num(val, n) || n == 0 || n > BNCL_DPIPE_MAX) {
            err = "bad dpipes_max";
            return false;
        }
        s.dpipes_max = static_cast<uint32_t>(n);
        return true;
    }
    if (key == "pid_max") {
        if (!parse_num(val, n) || n == 0 || n > UINT32_MAX) {
            err = "bad pid_max";
            return false;
        }
        c.pid_max = static_cast<uint32_t>(n);
        return true;
    }
    if (key == "dpipe_splice_timeout") {
        return parse_ms(val, s.dpipe_splice_tmo) || (err = "bad dpipe_splice_timeout", false);
    }
    if (key == "dpipe_cache_get_timeout") {
        return parse_ms(val, s.dpipe_cache_get_tmo) || (err = "bad dpipe_cache_get_timeout", false);
    }
    if (key == "cache_readthru_timeout") {
        return parse_ms(val, s.cache_readthru_tmo) || (err = "bad cache_readthru_timeout", false);
    }
    if (key == "registration_retry_attempts") {
        return parse_tries(val, s.reg_tries, s.reg_wait) ||
               (err = "bad registration_retry_attempts", false);
    }
    if (key == "registration_retry_interval") {
        return parse_ms(val, s.reg_backoff) || (err = "bad registration_retry_interval", false);
    }
    if (key == "statement_match_path") {
        c.statement_match_path = std::string(val);
        return true;
    }
    if (key == "admin_http") {
        if (val.rfind(':') == std::string_view::npos) {
            err = "bad admin_http";
            return false;
        }
        c.admin_http = std::string(val);
        return true;
    }
    err = "unknown option " + std::string(key);
    return false;
}

} // namespace

void
config_defaults(Config& c) {
    c = Config();
    c.shared.trans_proto = BNCL_TRANS_AUTO;
    c.shared.dpipes_max = 1024;
    c.shared.dpipe_splice_tmo = 100;
    c.shared.dpipe_cache_get_tmo = 1000;
    c.shared.reg_tries = 100;
    c.shared.reg_wait = 100;
    c.shared.reg_backoff = 10000;
    c.pid_max = BNCL_BPF_PROC_MAX;
    c.valkey_uri = "localhost:6379";
    c.statement_match_path = "statements.yaml";
}

bool
config_load(std::string_view path, Config& c, std::string& err) {
    std::string data;
    unsigned lineno = 0;
    bool readthru_set = false;

    if (!read_file(std::string(path), data)) {
        err = "cannot open " + std::string(path);
        return false;
    }
    size_t pos = 0;
    while (pos < data.size()) {
        size_t nl = data.find('\n', pos);
        if (nl == std::string::npos) {
            nl = data.size();
        }
        std::string_view line(data.data() + pos, nl - pos);
        pos = nl + 1;
        lineno++;
        std::string_view l = trim(line);
        if (l.empty() || l[0] == '#' || l[0] == ';' || l[0] == '[') {
            continue;
        }
        size_t eq = l.find('=');
        if (eq == std::string_view::npos) {
            err = std::string(path) + ":" + std::to_string(lineno) + ": expected key = value";
            return false;
        }
        std::string_view key = trim(l.substr(0, eq));
        std::string_view val = trim(l.substr(eq + 1));
        if (key == "cache_readthru_timeout") {
            readthru_set = true;
        }
        if (!apply(c, key, val, err)) {
            err = std::string(path) + ":" + std::to_string(lineno) + ": " + err;
            return false;
        }
    }
    if (c.shared.nports == 0) {
        c.shared.intercept_port[c.shared.nports++] = 3306;
    }
    if (!readthru_set) {
        c.shared.cache_readthru_tmo = c.shared.dpipe_cache_get_tmo * 2;
    }
    if (!c.statement_match_path.empty() && c.statement_match_path[0] != '/') {
        std::string dir(path);
        size_t slash = dir.rfind('/');
        if (slash != std::string::npos) {
            c.statement_match_path = dir.substr(0, slash + 1) + c.statement_match_path;
        }
    }
    return true;
}

namespace {

/** `100` rows, or `15%`. */
bool
parse_margin(std::string_view v, Margin& out) {
    unsigned long n = 0;
    out.pct = !v.empty() && v.back() == '%';
    if (out.pct) {
        v.remove_suffix(1);
    }
    if (!parse_num(trim(v), n) || n > UINT32_MAX) {
        return false;
    }
    out.val = static_cast<uint32_t>(n);
    return true;
}

bool
stmt_field(StatementConfig& st, const std::string& k, const YAML::Node& v, std::string& err) {
    if (k == "name") {
        st.name = v.as<std::string>();
    } else if (k == "key") {
        st.key = v.as<std::string>();
    } else if (k == "query") {
        st.query = v.as<std::string>();
    } else if (k == "max_variants") {
        st.max_variants = v.as<int>();
    } else if (k == "prefetch_columns") {
        for (const YAML::Node& c : v) {
            st.prefetch_columns.push_back(c.as<std::string>());
        }
    } else if (k == "margins") {
        if (!v.IsMap()) {
            err = "expected `margins:` offset and limit";
            return false;
        }
        for (const auto& kv : v) {
            std::string mk = kv.first.as<std::string>();
            Margin* m = nullptr;
            if (mk == "offset") {
                m = &st.margin_off;
            } else if (mk == "limit") {
                m = &st.margin_limit;
            } else {
                err = "unknown margin " + mk;
                return false;
            }
            if (!parse_margin(kv.second.as<std::string>(), *m)) {
                err = "bad margins." + mk;
                return false;
            }
        }
    } else if (k == "expiration") {
        uint32_t ms = 0;
        std::string s = v.as<std::string>();
        if (s.find_first_not_of("0123456789") == std::string::npos) {
            s += "s";
        }
        if (!parse_ms(s, ms)) {
            err = "bad expiration";
            return false;
        }
        st.expiration = ms / 1000;
    } else if (k == "storage") {
        std::string s = v.as<std::string>();
        if (s == "remote-only") {
            st.storage = Storage::REMOTE_ONLY;
        } else if (s == "local-copy") {
            st.storage = Storage::LOCAL_COPY;
        } else if (s == "auto") {
            st.storage = Storage::AUTO;
        } else {
            err = "bad storage";
            return false;
        }
    } else if (k != "type") {
        err = "unknown option " + k;
        return false;
    }
    return true;
}

/** The options a `defaults:` document may set. */
bool
default_field(StatementConfig& d, const std::string& k, const YAML::Node& v, std::string& err) {
    if (k == "prefix") {
        d.prefix = v.as<std::string>();
        return true;
    }
    if (k == "max_variants" || k == "margins" || k == "expiration" || k == "storage") {
        return stmt_field(d, k, v, err);
    }
    err = "unknown default " + k;
    return false;
}

} // namespace

bool
statements_load(std::string_view path, std::vector<StatementConfig>& out, std::string& err) {
    std::vector<YAML::Node> docs;
    try {
        docs = YAML::LoadAllFromFile(std::string(path));
    } catch (const YAML::Exception& e) {
        err = std::string(path) + ": " + e.what();
        return false;
    }

    out.clear();
    StatementConfig defs;
    bool have_defs = false;
    for (const YAML::Node& e : docs) {
        if (e.IsMap() && e["defaults"]) {
            YAML::Node body = e["defaults"];
            std::string ferr;
            if (have_defs) {
                ferr = "more than one `defaults:`";
            } else if (!body.IsMap()) {
                ferr = "expected `defaults:` options";
            }
            try {
                for (auto it = body.begin(); ferr.empty() && it != body.end(); ++it) {
                    default_field(defs, it->first.as<std::string>(), it->second, ferr);
                }
            } catch (const YAML::Exception& x) {
                ferr = x.what();
            }
            if (!ferr.empty()) {
                err = std::string(path) + ":" + std::to_string(body.Mark().line + 1) + ": " + ferr;
                return false;
            }
            have_defs = true;
        }
    }
    for (const YAML::Node& e : docs) {
        if (e.IsNull() || (e.IsMap() && e["defaults"])) {
            continue;
        }
        if (!e.IsMap()) {
            err = std::string(path) + ":" + std::to_string(e.Mark().line + 1) +
                  ": expected `statement:`";
            return false;
        }
        YAML::Node body = e["statement"];
        StatementConfig st = defs;
        std::string ferr;
        if (!body || !body.IsMap()) {
            err = std::string(path) + ":" + std::to_string(e.Mark().line + 1) +
                  ": expected `statement:`";
            return false;
        }
        try {
            for (const auto& kv : body) {
                if (!stmt_field(st, kv.first.as<std::string>(), kv.second, ferr)) {
                    break;
                }
            }
        } catch (const YAML::Exception& x) {
            ferr = x.what();
        }
        if (ferr.empty() && (st.name.empty() || st.query.empty())) {
            ferr = "`name` and `query` are required";
        }
        if (!ferr.empty()) {
            err = std::string(path) + ":" + std::to_string(body.Mark().line + 1) + ": " + ferr;
            return false;
        }
        out.push_back(std::move(st));
    }
    return true;
}

} // namespace bncl
