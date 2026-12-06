// SPDX-License-Identifier: GPL-2.0
#include "mysql/mysql.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <strings.h>

namespace bncl::mysql {

namespace {

constexpr uint32_t CLIENT_PROTOCOL_41 = 0x00000200;
constexpr uint32_t CLIENT_SSL = 0x00000800;
constexpr uint32_t CLIENT_QUERY_ATTRIBUTES = 0x08000000;

constexpr uint16_t SERVER_STATUS_IN_TRANS = 0x0001;
constexpr uint16_t SERVER_MORE_RESULTS_EXISTS = 0x0008;

constexpr uint8_t COM_QUERY = 0x03;

uint32_t
le24(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | static_cast<uint32_t>(p[1]) << 8 |
           static_cast<uint32_t>(p[2]) << 16;
}

uint16_t
le16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | p[1] << 8);
}

uint32_t
le32(const uint8_t* p) {
    return le24(p) | static_cast<uint32_t>(p[3]) << 24;
}

/** Length-encoded integer at `p`. @return bytes consumed, 0 if truncated/invalid */
size_t
lenenc(const uint8_t* p, size_t avail, uint64_t& out) {
    if (avail < 1) {
        return 0;
    }
    uint8_t b = p[0];
    if (b < 0xFB) {
        out = b;
        return 1;
    }
    size_t n = 0;
    if (b == 0xFC) {
        n = 2;
    } else if (b == 0xFD) {
        n = 3;
    } else if (b == 0xFE) {
        n = 8;
    }
    if (!n || avail < n + 1) {
        return 0;
    }
    out = 0;
    for (size_t ii = 0; ii < n; ii++) {
        out |= static_cast<uint64_t>(p[1 + ii]) << (8 * ii);
    }
    return n + 1;
}

/** Status flags of an OK packet (0x00 or 0xFE header). */
bool
ok_status(const uint8_t* p, size_t len, uint16_t& status) {
    uint64_t v;
    size_t pos = 1;
    size_t k = lenenc(p + pos, len - pos, v);
    if (!k) {
        return false;
    }
    pos += k;
    k = lenenc(p + pos, len - pos, v);
    if (!k) {
        return false;
    }
    pos += k;
    if (pos + 2 > len) {
        return false;
    }
    status = le16(p + pos);
    return true;
}

} // namespace

size_t
request_size(std::string_view buf) {
    const uint8_t* b = reinterpret_cast<const uint8_t*>(buf.data());
    size_t n = buf.size();
    size_t off = 0;
    for (;;) {
        if (n - off < 4) {
            return 0;
        }
        uint32_t len = le24(b + off);
        if (n - off - 4 < len) {
            return 0;
        }
        off += 4 + len;
        if (len < MAX_PAYLOAD) {
            return off;
        }
    }
}

void
Conn::reset() {
    *this = Conn();
}

ParseStatus
Conn::feed_request(std::string_view buf, std::string_view& query) {
    const uint8_t* b = reinterpret_cast<const uint8_t*>(buf.data());
    size_t n = buf.size();
    size_t off = 0;
    uint32_t first_len = 0;
    uint8_t seq = 0;

    query = {};
    for (;;) {
        if (n - off < 4) {
            return ParseStatus::NEED_MORE;
        }
        uint32_t len = le24(b + off);
        if (off == 0) {
            first_len = len;
        }
        seq = b[off + 3];
        if (n - off - 4 < len) {
            return ParseStatus::NEED_MORE;
        }
        off += 4 + len;
        if (len < MAX_PAYLOAD) {
            break;
        }
    }

    const uint8_t* pl = b + 4;
    uint8_t first_seq = b[3];
    last_seq = seq;

    if (first_seq != 0) {
        /* handshake response, SSLRequest or auth continuation */
        handshake = true;
        if (first_seq == 1 && first_len >= 32) {
            uint32_t c = le32(pl);
            if (c & CLIENT_PROTOCOL_41) {
                caps = c;
                caps_known = true;
            }
            if (first_len == 32 && (c & CLIENT_SSL)) {
                return ParseStatus::TLS_UPGRADE;
            }
        } else if (first_seq == 2 && first_len > 32) {
            uint32_t c = le32(pl);
            if (c & CLIENT_PROTOCOL_41) {
                caps = c;
                caps_known = true;
            }
        }
        return ParseStatus::OK;
    }

    handshake = false;
    rs = RState::IDLE;
    cols_left = 0;
    multi = false;
    plain_rs = false;
    err_code = 0;
    hdr_len = 0;
    pkt_left = 0;
    cont = false;
    fed = 0;

    if (first_len < 1 || first_len == MAX_PAYLOAD || pl[0] != COM_QUERY) {
        return ParseStatus::OK;
    }
    size_t pos = 1;
    bool attrs;
    if (caps_known) {
        attrs = (caps & CLIENT_QUERY_ATTRIBUTES) != 0;
    } else {
        attrs = first_len > 2 && pl[1] == 0x00;
    }
    if (attrs) {
        uint64_t nparams = 0, nsets = 0;
        size_t k = lenenc(pl + pos, first_len - pos, nparams);
        if (!k) {
            return ParseStatus::PARSE_ERR;
        }
        pos += k;
        k = lenenc(pl + pos, first_len - pos, nsets);
        if (!k) {
            return ParseStatus::PARSE_ERR;
        }
        pos += k;
        if (nparams != 0) {
            return ParseStatus::OK;
        }
    }
    query = std::string_view(reinterpret_cast<const char*>(pl + pos), first_len - pos);
    return ParseStatus::OK;
}

ParseStatus
Conn::packet() {
    uint32_t len = pkt_len;
    const uint8_t* h = head;
    uint16_t status = 0;

    if (cont) {
        cont = len == MAX_PAYLOAD;
        return ParseStatus::NEED_MORE;
    }
    cont = len == MAX_PAYLOAD;

    if (handshake || len == 0) {
        if (len >= 7 && h[0] == 0x00 && ok_status(h, head_len, status)) {
            txn = status & SERVER_STATUS_IN_TRANS;
            txn_seen = true;
        }
        return ParseStatus::NEED_MORE;
    }

    auto finish = [&](uint16_t st) {
        txn = st & SERVER_STATUS_IN_TRANS;
        txn_seen = true;
        if (st & SERVER_MORE_RESULTS_EXISTS) {
            multi = true;
            rs = RState::IDLE;
            return ParseStatus::NEED_MORE;
        }
        rs = RState::DONE;
        return ParseStatus::OK;
    };

    switch (rs) {
    case RState::IDLE:
        if (h[0] == 0x0A && hdr[3] == 0) {
            /* server greeting */
            return ParseStatus::NEED_MORE;
        }
        if (h[0] == 0x00 && len >= 7) {
            plain_rs = false;
            if (!ok_status(h, head_len, status)) {
                rs = RState::DONE;
                return ParseStatus::PARSE_ERR;
            }
            return finish(status);
        }
        if (h[0] == 0xFF) {
            err_code = 0;
            if (head_len >= 3) {
                err_code = le16(h + 1);
            }
            plain_rs = false;
            rs = RState::DONE;
            return ParseStatus::SQL_ERR;
        }
        if (h[0] == 0xFB || (h[0] == 0xFE && len < 9)) {
            plain_rs = false;
            rs = RState::DONE;
            return ParseStatus::OK;
        }
        if (!lenenc(h, head_len, cols_left) || cols_left == 0) {
            rs = RState::DONE;
            return ParseStatus::PARSE_ERR;
        }
        rs = RState::COLS;
        return ParseStatus::NEED_MORE;
    case RState::COLS:
        if (--cols_left == 0) {
            rs = RState::COL_EOF;
        }
        return ParseStatus::NEED_MORE;
    case RState::COL_EOF:
        if (h[0] == 0xFE && len < 9) {
            if (len == 5) {
                deof = 0;
                rs = RState::ROWS;
                return ParseStatus::NEED_MORE;
            }
            deof = 1;
            plain_rs = !multi;
            if (!ok_status(h, head_len, status)) {
                rs = RState::DONE;
                return ParseStatus::PARSE_ERR;
            }
            return finish(status);
        }
        if (h[0] == 0xFF) {
            err_code = 0;
            if (head_len >= 3) {
                err_code = le16(h + 1);
            }
            plain_rs = false;
            rs = RState::DONE;
            return ParseStatus::SQL_ERR;
        }
        deof = 1;
        rs = RState::ROWS;
        return ParseStatus::NEED_MORE;
    case RState::ROWS:
        if (h[0] == 0xFE && len < 9) {
            plain_rs = !multi;
            if (len == 5) {
                status = le16(h + 3);
            } else if (!ok_status(h, head_len, status)) {
                rs = RState::DONE;
                return ParseStatus::PARSE_ERR;
            }
            return finish(status);
        }
        if (h[0] == 0xFF) {
            err_code = 0;
            if (head_len >= 3) {
                err_code = le16(h + 1);
            }
            plain_rs = false;
            rs = RState::DONE;
            return ParseStatus::SQL_ERR;
        }
        return ParseStatus::NEED_MORE;
    case RState::DONE:
        return ParseStatus::NEED_MORE;
    }
    return ParseStatus::NEED_MORE;
}

ParseStatus
Conn::stream(const uint8_t* p, size_t n, size_t& used) {
    size_t i = 0;
    ParseStatus st = ParseStatus::NEED_MORE;

    while (i < n) {
        if (hdr_len < 4) {
            hdr[hdr_len++] = p[i++];
            if (hdr_len < 4) {
                continue;
            }
            pkt_len = le24(hdr);
            pkt_left = pkt_len;
            head_len = 0;
            if (pkt_len != 0) {
                continue;
            }
        } else {
            size_t k = n - i;
            if (k > pkt_left) {
                k = pkt_left;
            }
            if (head_len < sizeof(head)) {
                size_t c = sizeof(head) - head_len;
                if (c > k) {
                    c = k;
                }
                memcpy(head + head_len, p + i, c);
                head_len += static_cast<uint8_t>(c);
            }
            i += k;
            pkt_left -= static_cast<uint32_t>(k);
            if (pkt_left) {
                continue;
            }
        }
        hdr_len = 0;
        st = packet();
        if (st != ParseStatus::NEED_MORE) {
            break;
        }
    }
    used = i;
    return st;
}

ParseStatus
Conn::feed_response(std::string_view buf) {
    size_t used = 0;
    return stream(reinterpret_cast<const uint8_t*>(buf.data()), buf.size(), used);
}

ParseStatus
Conn::feed_response_caching(std::string_view buf, std::string_view& result, int& sql_error) {
    size_t used = 0;

    result = {};
    sql_error = 0;
    if (buf.size() < fed) {
        return ParseStatus::PARSE_ERR;
    }
    ParseStatus st =
        stream(reinterpret_cast<const uint8_t*>(buf.data()) + fed, buf.size() - fed, used);
    fed += used;
    if (st == ParseStatus::NEED_MORE) {
        return st;
    }
    result = buf.substr(0, fed);
    sql_error = err_code;
    fed = 0;
    return st;
}

/* --- result sets ----------------------------------------------------------- */

namespace {

void
put16(std::vector<uint8_t>& v, uint16_t x) {
    v.push_back(static_cast<uint8_t>(x));
    v.push_back(static_cast<uint8_t>(x >> 8));
}

void
put32(std::vector<uint8_t>& v, uint32_t x) {
    for (unsigned ii = 0; ii < 4; ii++) {
        v.push_back(static_cast<uint8_t>(x >> (8 * ii)));
    }
}

void
put_lenenc(std::vector<uint8_t>& v, uint64_t x) {
    if (x < 0xFB) {
        v.push_back(static_cast<uint8_t>(x));
        return;
    }
    unsigned n;
    if (x <= 0xFFFF) {
        v.push_back(0xFC);
        n = 2;
    } else if (x <= 0xFFFFFF) {
        v.push_back(0xFD);
        n = 3;
    } else {
        v.push_back(0xFE);
        n = 8;
    }
    for (unsigned ii = 0; ii < n; ii++) {
        v.push_back(static_cast<uint8_t>(x >> (8 * ii)));
    }
}

void
put_str(std::vector<uint8_t>& v, std::string_view s) {
    put_lenenc(v, s.size());
    v.insert(v.end(), s.begin(), s.end());
}

/** Append `payload` as one packet (result-set packets stay under 16MB). */
void
emit(std::vector<uint8_t>& out, const std::vector<uint8_t>& payload, uint8_t& seq) {
    size_t n = payload.size();
    out.push_back(static_cast<uint8_t>(n));
    out.push_back(static_cast<uint8_t>(n >> 8));
    out.push_back(static_cast<uint8_t>(n >> 16));
    out.push_back(seq++);
    out.insert(out.end(), payload.begin(), payload.end());
}

bool
get_str(const uint8_t* d, size_t len, size_t& pos, std::string& out) {
    uint64_t n;
    size_t k = lenenc(d + pos, len - pos, n);
    if (!k || len - pos - k < n) {
        return false;
    }
    out.assign(reinterpret_cast<const char*>(d + pos + k), n);
    pos += k + n;
    return true;
}

/** Next packet in `resp` at `off`. */
bool
next_packet(std::string_view resp, size_t& off, const uint8_t*& p, size_t& len) {
    const auto* b = reinterpret_cast<const uint8_t*>(resp.data());
    if (resp.size() - off < 4) {
        return false;
    }
    len = le24(b + off);
    if (len == MAX_PAYLOAD || resp.size() - off - 4 < len) {
        return false;
    }
    p = b + off + 4;
    off += 4 + len;
    return true;
}

} // namespace

bool
parse_resultset(std::string_view resp, bool deof, ResultSet& out) {
    const uint8_t* p;
    size_t len, off = 0, pos = 0;
    uint64_t ncols;

    out = ResultSet();
    if (!next_packet(resp, off, p, len) || len == 0 || p[0] == 0x00 || p[0] == 0xFF ||
        p[0] == 0xFB || !lenenc(p, len, ncols) || ncols == 0) {
        return false;
    }
    for (uint64_t ii = 0; ii < ncols; ii++) {
        Column c;
        uint64_t fixed;
        pos = 0;
        if (!next_packet(resp, off, p, len) || !get_str(p, len, pos, c.catalog) ||
            !get_str(p, len, pos, c.schema) || !get_str(p, len, pos, c.table) ||
            !get_str(p, len, pos, c.org_table) || !get_str(p, len, pos, c.name) ||
            !get_str(p, len, pos, c.org_name)) {
            return false;
        }
        size_t k = lenenc(p + pos, len - pos, fixed);
        if (!k || len - pos - k < 10) {
            return false;
        }
        pos += k;
        c.charset = le16(p + pos);
        c.length = le32(p + pos + 2);
        c.type = p[pos + 6];
        c.flags = le16(p + pos + 7);
        c.decimals = p[pos + 9];
        out.cols.push_back(std::move(c));
    }
    if (!deof && !next_packet(resp, off, p, len)) {
        return false;
    }
    for (;;) {
        if (!next_packet(resp, off, p, len) || len == 0 || p[0] == 0xFF) {
            return false;
        }
        if (p[0] == 0xFE && len < 9) {
            if (deof) {
                uint16_t st;
                if (!ok_status(p, len, st) || len < 7) {
                    return false;
                }
                out.status = st;
                out.warnings = le16(p + len - 2);
            } else if (len >= 5) {
                out.warnings = le16(p + 1);
                out.status = le16(p + 3);
            }
            return off == resp.size() && !(out.status & SERVER_MORE_RESULTS_EXISTS);
        }
        std::vector<Value> row;
        pos = 0;
        for (size_t ii = 0; ii < out.cols.size(); ii++) {
            if (pos < len && p[pos] == 0xFB) {
                pos++;
                row.emplace_back(std::nullopt);
                continue;
            }
            std::string v;
            if (!get_str(p, len, pos, v)) {
                return false;
            }
            row.emplace_back(std::move(v));
        }
        out.rows.push_back(std::move(row));
    }
}

void
encode_resultset(const ResultSet& rs, bool deof, uint8_t seq, std::vector<uint8_t>& out) {
    std::vector<uint8_t> p;

    put_lenenc(p, rs.cols.size());
    emit(out, p, seq);
    for (const Column& c : rs.cols) {
        p.clear();
        put_str(p, c.catalog);
        put_str(p, c.schema);
        put_str(p, c.table);
        put_str(p, c.org_table);
        put_str(p, c.name);
        put_str(p, c.org_name);
        put_lenenc(p, 0x0c);
        put16(p, c.charset);
        put32(p, c.length);
        p.push_back(c.type);
        put16(p, c.flags);
        p.push_back(c.decimals);
        put16(p, 0);
        emit(out, p, seq);
    }
    if (!deof) {
        p.assign({0xFE});
        put16(p, rs.warnings);
        put16(p, rs.status);
        emit(out, p, seq);
    }
    for (const std::vector<Value>& row : rs.rows) {
        p.clear();
        for (const Value& v : row) {
            if (v) {
                put_str(p, *v);
            } else {
                p.push_back(0xFB);
            }
        }
        emit(out, p, seq);
    }
    p.assign({0xFE});
    if (deof) {
        put_lenenc(p, 0);
        put_lenenc(p, 0);
        put16(p, rs.status);
        put16(p, rs.warnings);
    } else {
        put16(p, rs.warnings);
        put16(p, rs.status);
    }
    emit(out, p, seq);
}

bool
customize_resultset(const ResultSet& in, const QueryCustomization& qc, uint64_t base,
                    ResultSet& out) {
    std::vector<size_t> idx;

    out = ResultSet();
    out.status = in.status;
    out.warnings = in.warnings;
    if (qc.cols.empty()) {
        out.cols = in.cols;
    }
    for (const QueryCustomization::Col& c : qc.cols) {
        size_t ii = 0;
        while (ii < in.cols.size() &&
               (in.cols[ii].name.size() != c.name.size() ||
                strncasecmp(in.cols[ii].name.data(), c.name.data(), c.name.size()) != 0)) {
            ii++;
        }
        if (ii == in.cols.size()) {
            return false;
        }
        idx.push_back(ii);
        out.cols.push_back(in.cols[ii]);
        if (!c.alias.empty()) {
            out.cols.back().name = c.alias;
        }
    }

    uint64_t first = 0;
    if (qc.limit.offset > base) {
        first = qc.limit.offset - base;
    }
    uint64_t n = in.rows.size();
    if (first > n) {
        first = n;
    }
    n -= first;
    if (qc.limit.set && qc.limit.count < n) {
        n = qc.limit.count;
    }
    for (uint64_t ii = first; ii < first + n; ii++) {
        const std::vector<Value>& row = in.rows[ii];
        if (qc.cols.empty()) {
            out.rows.push_back(row);
            continue;
        }
        std::vector<Value> r;
        for (size_t kk : idx) {
            r.push_back(row[kk]);
        }
        out.rows.push_back(std::move(r));
    }
    return true;
}

bool
encode_query(std::string_view sql, std::vector<uint8_t>& out) {
    std::vector<uint8_t> p;
    uint8_t seq = 0;
    if (sql.size() + 1 >= MAX_PAYLOAD) {
        return false;
    }
    p.push_back(0x03);
    p.insert(p.end(), sql.begin(), sql.end());
    emit(out, p, seq);
    return true;
}

void
encode_error(uint16_t code, std::string_view msg, uint8_t seq, std::vector<uint8_t>& out) {
    std::vector<uint8_t> p;
    p.push_back(0xFF);
    put16(p, code);
    p.push_back('#');
    for (char ch : std::string_view("HY000")) {
        p.push_back(static_cast<uint8_t>(ch));
    }
    p.insert(p.end(), msg.begin(), msg.end());
    emit(out, p, seq);
}

/* --- JSON ------------------------------------------------------------------ */

namespace {

const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

bool
valid_utf8(std::string_view s) {
    size_t i = 0;
    while (i < s.size()) {
        auto c = static_cast<uint8_t>(s[i]);
        size_t k = 4;
        if (c < 0x80) {
            k = 0;
        } else if ((c >> 5) == 0x6) {
            k = 1;
        } else if ((c >> 4) == 0xE) {
            k = 2;
        } else if ((c >> 3) == 0x1E) {
            k = 3;
        }
        if (k == 4 || s.size() - i <= k) {
            return false;
        }
        for (size_t ii = 1; ii <= k; ii++) {
            if ((static_cast<uint8_t>(s[i + ii]) & 0xC0) != 0x80) {
                return false;
            }
        }
        i += k + 1;
    }
    return true;
}

void
json_str(std::string& out, std::string_view s) {
    out.push_back('"');
    for (char ch : s) {
        auto c = static_cast<uint8_t>(ch);
        if (c == '"' || c == '\\') {
            out.push_back('\\');
            out.push_back(ch);
        } else if (c < 0x20) {
            char buf[8];
            snprintf(buf, sizeof(buf), "\\u%04x", c);
            out += buf;
        } else {
            out.push_back(ch);
        }
    }
    out.push_back('"');
}

void
json_value(std::string& out, const Value& v) {
    if (!v) {
        out += "null";
        return;
    }
    if (valid_utf8(*v)) {
        json_str(out, *v);
        return;
    }
    out += "{\"b64\":\"";
    const auto* d = reinterpret_cast<const uint8_t*>(v->data());
    size_t n = v->size();
    for (size_t ii = 0; ii < n; ii += 3) {
        uint32_t x = static_cast<uint32_t>(d[ii]) << 16;
        if (ii + 1 < n) {
            x |= static_cast<uint32_t>(d[ii + 1]) << 8;
        }
        if (ii + 2 < n) {
            x |= d[ii + 2];
        }
        out.push_back(B64[(x >> 18) & 63]);
        out.push_back(B64[(x >> 12) & 63]);
        if (ii + 1 < n) {
            out.push_back(B64[(x >> 6) & 63]);
        } else {
            out.push_back('=');
        }
        if (ii + 2 < n) {
            out.push_back(B64[x & 63]);
        } else {
            out.push_back('=');
        }
    }
    out += "\"}";
}

/** Minimal reader for the JSON resultset_to_json writes. */
struct JsonIn {
    std::string_view s;
    size_t i = 0;

    void
    ws() {
        while (i < s.size() && (s[i] == ' ' || s[i] == '\n' || s[i] == '\t' || s[i] == '\r')) {
            i++;
        }
    }

    bool
    lit(char c) {
        ws();
        if (i < s.size() && s[i] == c) {
            i++;
            return true;
        }
        return false;
    }

    bool
    str(std::string& out) {
        out.clear();
        if (!lit('"')) {
            return false;
        }
        while (i < s.size() && s[i] != '"') {
            char c = s[i++];
            if (c != '\\') {
                out.push_back(c);
                continue;
            }
            if (i >= s.size()) {
                return false;
            }
            char e = s[i++];
            if (e == 'u') {
                if (s.size() - i < 4) {
                    return false;
                }
                uint32_t cp = static_cast<uint32_t>(
                    strtoul(std::string(s.substr(i, 4)).c_str(), nullptr, 16));
                i += 4;
                if (cp >= 0xD800 && cp < 0xDC00 && s.size() - i >= 6 && s[i] == '\\' &&
                    s[i + 1] == 'u') {
                    uint32_t lo = static_cast<uint32_t>(
                        strtoul(std::string(s.substr(i + 2, 4)).c_str(), nullptr, 16));
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                    i += 6;
                }
                if (cp < 0x80) {
                    out.push_back(static_cast<char>(cp));
                } else if (cp < 0x800) {
                    out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
                    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                } else if (cp < 0x10000) {
                    out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
                    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                } else {
                    out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
                    out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
                    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                }
                continue;
            }
            switch (e) {
            case 'n':
                out.push_back('\n');
                break;
            case 't':
                out.push_back('\t');
                break;
            case 'r':
                out.push_back('\r');
                break;
            case 'b':
                out.push_back('\b');
                break;
            case 'f':
                out.push_back('\f');
                break;
            default:
                out.push_back(e);
                break;
            }
        }
        if (i >= s.size()) {
            return false;
        }
        i++;
        return true;
    }

    bool
    num(uint64_t& out) {
        ws();
        size_t st = i;
        while (i < s.size() && s[i] >= '0' && s[i] <= '9') {
            i++;
        }
        if (st == i) {
            return false;
        }
        out = strtoull(std::string(s.substr(st, i - st)).c_str(), nullptr, 10);
        return true;
    }

    bool
    b64(std::string& out) {
        std::string enc;
        if (!str(enc)) {
            return false;
        }
        out.clear();
        uint32_t acc = 0;
        int bits = 0;
        for (char c : enc) {
            if (c == '=') {
                break;
            }
            const char* f = strchr(B64, c);
            if (!f || !c) {
                return false;
            }
            acc = (acc << 6) | static_cast<uint32_t>(f - B64);
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                out.push_back(static_cast<char>((acc >> bits) & 0xFF));
            }
        }
        return true;
    }

    bool
    value(Value& v) {
        ws();
        if (s.substr(i, 4) == "null") {
            i += 4;
            v.reset();
            return true;
        }
        std::string x;
        if (lit('{')) {
            std::string key;
            if (!str(key) || key != "b64" || !lit(':') || !b64(x) || !lit('}')) {
                return false;
            }
        } else if (!str(x)) {
            return false;
        }
        v = std::move(x);
        return true;
    }

    bool
    column(Column& c) {
        if (!lit('{')) {
            return false;
        }
        if (lit('}')) {
            return true;
        }
        do {
            std::string key;
            uint64_t n = 0;
            if (!str(key) || !lit(':')) {
                return false;
            }
            std::string* sv = nullptr;
            if (key == "catalog") {
                sv = &c.catalog;
            } else if (key == "schema") {
                sv = &c.schema;
            } else if (key == "table") {
                sv = &c.table;
            } else if (key == "org_table") {
                sv = &c.org_table;
            } else if (key == "name") {
                sv = &c.name;
            } else if (key == "org_name") {
                sv = &c.org_name;
            }
            if (sv) {
                if (!str(*sv)) {
                    return false;
                }
                continue;
            }
            if (!num(n)) {
                return false;
            }
            if (key == "charset") {
                c.charset = static_cast<uint16_t>(n);
            } else if (key == "length") {
                c.length = static_cast<uint32_t>(n);
            } else if (key == "type") {
                c.type = static_cast<uint8_t>(n);
            } else if (key == "flags") {
                c.flags = static_cast<uint16_t>(n);
            } else if (key == "decimals") {
                c.decimals = static_cast<uint8_t>(n);
            }
        } while (lit(','));
        return lit('}');
    }
};

} // namespace

void
resultset_to_json(const ResultSet& rs, std::string& out) {
    char buf[160];
    out = "{\"columns\":[";
    for (size_t ii = 0; ii < rs.cols.size(); ii++) {
        const Column& c = rs.cols[ii];
        if (ii) {
            out += ',';
        }
        out += '{';
        out += "\"catalog\":";
        json_str(out, c.catalog);
        out += ",\"schema\":";
        json_str(out, c.schema);
        out += ",\"table\":";
        json_str(out, c.table);
        out += ",\"org_table\":";
        json_str(out, c.org_table);
        out += ",\"name\":";
        json_str(out, c.name);
        out += ",\"org_name\":";
        json_str(out, c.org_name);
        snprintf(buf, sizeof(buf),
                 ",\"charset\":%u,\"length\":%u,\"type\":%u,\"flags\":%u,\"decimals\":%u}",
                 c.charset, c.length, c.type, c.flags, c.decimals);
        out += buf;
    }
    out += "],\"rows\":[";
    for (size_t ii = 0; ii < rs.rows.size(); ii++) {
        if (ii) {
            out += ',';
        }
        out += '[';
        for (size_t kk = 0; kk < rs.rows[ii].size(); kk++) {
            if (kk) {
                out.push_back(',');
            }
            json_value(out, rs.rows[ii][kk]);
        }
        out.push_back(']');
    }
    snprintf(buf, sizeof(buf), "],\"status\":%u,\"warnings\":%u}", rs.status, rs.warnings);
    out += buf;
}

bool
resultset_from_json(std::string_view json, ResultSet& out) {
    JsonIn in{json};
    out = ResultSet();
    if (!in.lit('{')) {
        return false;
    }
    do {
        std::string key;
        if (!in.str(key) || !in.lit(':')) {
            return false;
        }
        if (key == "columns" || key == "rows") {
            if (!in.lit('[')) {
                return false;
            }
            if (in.lit(']')) {
                continue;
            }
            do {
                if (key == "columns") {
                    Column c;
                    if (!in.column(c)) {
                        return false;
                    }
                    out.cols.push_back(std::move(c));
                    continue;
                }
                std::vector<Value> row;
                if (!in.lit('[')) {
                    return false;
                }
                if (!in.lit(']')) {
                    do {
                        Value v;
                        if (!in.value(v)) {
                            return false;
                        }
                        row.push_back(std::move(v));
                    } while (in.lit(','));
                    if (!in.lit(']')) {
                        return false;
                    }
                }
                out.rows.push_back(std::move(row));
            } while (in.lit(','));
            if (!in.lit(']')) {
                return false;
            }
        } else {
            uint64_t n;
            if (!in.num(n)) {
                return false;
            }
            if (key == "status") {
                out.status = static_cast<uint16_t>(n);
            } else if (key == "warnings") {
                out.warnings = static_cast<uint16_t>(n);
            }
        }
    } while (in.lit(','));
    if (!in.lit('}') || out.cols.empty()) {
        return false;
    }
    for (const std::vector<Value>& row : out.rows) {
        if (row.size() != out.cols.size()) {
            return false;
        }
    }
    return true;
}

} // namespace bncl::mysql
