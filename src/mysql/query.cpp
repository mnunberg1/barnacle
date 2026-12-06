// SPDX-License-Identifier: GPL-2.0
#include "mysql/query.h"

#include "common/defs.h"
#include "mysql/lookup.h"
#include "sql.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <strings.h>

namespace bncl::mysql {

namespace {

constexpr uint64_t FNV_OFF = 14695981039346656037ull;
constexpr uint64_t FNV_PRIME = 1099511628211ull;
/** Stands in for a literal value or `?` in a hash. */
constexpr uint64_t SLOT_MARK = 0x51a7c0de51a7c0deull;

uint64_t
mix(uint64_t h, uint64_t v) {
    return h ^ (v + 0x9e3779b97f4a7c15ull + (h << 6) + (h >> 2));
}

uint64_t
fmix(uint64_t x) {
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ull;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebull;
    x ^= x >> 31;
    return x;
}

uint64_t
fnv(std::string_view s) {
    uint64_t h = FNV_OFF;
    for (unsigned char ch : s) {
        h = (h ^ ch) * FNV_PRIME;
    }
    return h;
}

struct Kw {
    const char* s;
    uint16_t t;
};

/* TK_VARIABLE: syntax outside the subset; the screen rejects it. */
const Kw KWS[] = {
    {"ALL", TK_ALL},
    {"AND", TK_AND},
    {"AS", TK_AS},
    {"ASC", TK_ASC},
    {"BETWEEN", TK_BETWEEN},
    {"BINARY", TK_VARIABLE},
    {"BY", TK_BY},
    {"CASE", TK_VARIABLE},
    {"COLLATE", TK_VARIABLE},
    {"CROSS", TK_CROSS},
    {"DESC", TK_DESC},
    {"DISTINCT", TK_DISTINCT},
    {"DIV", TK_DIV},
    {"ESCAPE", TK_VARIABLE},
    {"EXISTS", TK_EXISTS},
    {"FALSE", TK_FALSE},
    {"FOR", TK_FOR},
    {"FROM", TK_FROM},
    {"GROUP", TK_GROUP},
    {"HAVING", TK_HAVING},
    {"HIGH_PRIORITY", TK_VARIABLE},
    {"IN", TK_IN},
    {"INNER", TK_INNER},
    {"INTERVAL", TK_VARIABLE},
    {"INTO", TK_INTO},
    {"IS", TK_IS},
    {"JOIN", TK_JOIN},
    {"LEFT", TK_LEFT},
    {"LIKE", TK_LIKE},
    {"LIMIT", TK_LIMIT},
    {"LOCK", TK_LOCK},
    {"MOD", TK_MOD},
    {"NATURAL", TK_VARIABLE},
    {"NOT", TK_NOT},
    {"NULL", TK_NULL},
    {"OFFSET", TK_OFFSET},
    {"ON", TK_ON},
    {"OR", TK_OR},
    {"ORDER", TK_ORDER},
    {"OUTER", TK_OUTER},
    {"OVER", TK_VARIABLE},
    {"PARTITION", TK_VARIABLE},
    {"REGEXP", TK_VARIABLE},
    {"RIGHT", TK_RIGHT},
    {"RLIKE", TK_VARIABLE},
    {"SELECT", TK_SELECT},
    {"SQL_BIG_RESULT", TK_VARIABLE},
    {"SQL_BUFFER_RESULT", TK_VARIABLE},
    {"SQL_CACHE", TK_VARIABLE},
    {"SQL_CALC_FOUND_ROWS", TK_VARIABLE},
    {"SQL_NO_CACHE", TK_VARIABLE},
    {"SQL_SMALL_RESULT", TK_VARIABLE},
    {"STRAIGHT_JOIN", TK_VARIABLE},
    {"TRUE", TK_TRUE},
    {"UNION", TK_UNION},
    {"USING", TK_USING},
    {"WHERE", TK_WHERE},
    {"WINDOW", TK_VARIABLE},
    {"XOR", TK_XOR},
};

uint16_t
keyword(std::string_view w) {
    for (const Kw& k : KWS) {
        if (strlen(k.s) == w.size() && strncasecmp(k.s, w.data(), w.size()) == 0) {
            return k.t;
        }
    }
    return TK_ID;
}

bool
is_ident(unsigned char ch) {
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
           ch == '_' || ch == '$' || ch >= 0x80;
}

bool
is_digit(unsigned char ch) {
    return ch >= '0' && ch <= '9';
}

bool
is_space(unsigned char ch) {
    return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\f' || ch == '\v';
}

enum class Lex { OK, END, BAD };

/** Scan a quoted run starting at `i` (the opening quote). */
bool
quoted(std::string_view s, size_t& i, bool escapes) {
    char q = s[i++];
    while (i < s.size()) {
        if (escapes && s[i] == '\\') {
            i += 2;
            continue;
        }
        if (s[i] == q) {
            if (i + 1 < s.size() && s[i + 1] == q) {
                i += 2;
                continue;
            }
            i++;
            return true;
        }
        i++;
    }
    return false;
}

Lex
lex(std::string_view s, size_t& i, Token& t) {
    for (;;) {
        while (i < s.size() && is_space(s[i])) {
            i++;
        }
        if (i >= s.size()) {
            return Lex::END;
        }
        if (s[i] == '#' || (s[i] == '-' && i + 2 <= s.size() && s[i + 1] == '-' &&
                            (i + 2 == s.size() || is_space(s[i + 2]) ||
                             static_cast<unsigned char>(s[i + 2]) < 0x20))) {
            while (i < s.size() && s[i] != '\n') {
                i++;
            }
            continue;
        }
        if (s[i] == '/' && i + 1 < s.size() && s[i + 1] == '*') {
            if (i + 2 < s.size() && (s[i + 2] == '!' || s[i + 2] == '+')) {
                return Lex::BAD;
            }
            size_t e = s.find("*/", i + 2);
            if (e == std::string_view::npos) {
                return Lex::BAD;
            }
            i = e + 2;
            continue;
        }
        break;
    }

    size_t b = i;
    unsigned char ch = s[i];
    uint16_t type = 0;

    if (ch == '\'' || ch == '"') {
        if (!quoted(s, i, true)) {
            return Lex::BAD;
        }
        type = TK_STRING;
    } else if (ch == '`') {
        if (!quoted(s, i, false)) {
            return Lex::BAD;
        }
        type = TK_ID;
    } else if ((ch == 'x' || ch == 'X' || ch == 'b' || ch == 'B') && i + 1 < s.size() &&
               s[i + 1] == '\'') {
        i++;
        if (!quoted(s, i, false)) {
            return Lex::BAD;
        }
        type = TK_HEX;
    } else if (is_digit(ch) || (ch == '.' && i + 1 < s.size() && is_digit(s[i + 1]))) {
        if (ch == '0' && i + 1 < s.size() && (s[i + 1] == 'x' || s[i + 1] == 'X')) {
            i += 2;
            while (i < s.size() && isxdigit(static_cast<unsigned char>(s[i]))) {
                i++;
            }
            type = TK_HEX;
        } else {
            type = TK_INTEGER;
            while (i < s.size() && is_digit(s[i])) {
                i++;
            }
            if (i < s.size() && s[i] == '.') {
                type = TK_FLOAT;
                i++;
                while (i < s.size() && is_digit(s[i])) {
                    i++;
                }
            }
            if (i < s.size() && (s[i] == 'e' || s[i] == 'E')) {
                size_t e = i + 1;
                if (e < s.size() && (s[e] == '+' || s[e] == '-')) {
                    e++;
                }
                if (e < s.size() && is_digit(s[e])) {
                    type = TK_FLOAT;
                    i = e;
                    while (i < s.size() && is_digit(s[i])) {
                        i++;
                    }
                }
            }
        }
        if (i < s.size() && is_ident(s[i])) {
            return Lex::BAD;
        }
    } else if (is_ident(ch)) {
        while (i < s.size() && is_ident(s[i])) {
            i++;
        }
        if (i < s.size() && (s[i] == '\'' || s[i] == '"')) {
            /* charset introducer or N'..' */
            return Lex::BAD;
        }
        type = keyword(s.substr(b, i - b));
    } else {
        char n = 0;
        char n2 = 0;
        if (i + 1 < s.size()) {
            n = s[i + 1];
        }
        if (i + 2 < s.size()) {
            n2 = s[i + 2];
        }
        size_t len = 1;
        switch (ch) {
        case '<':
            if (n == '=' && n2 == '>') {
                type = TK_NSEQ;
                len = 3;
            } else if (n == '=') {
                type = TK_LE;
                len = 2;
            } else if (n == '>') {
                type = TK_NE;
                len = 2;
            } else if (n == '<') {
                type = TK_LSHIFT;
                len = 2;
            } else {
                type = TK_LT;
            }
            break;
        case '>':
            if (n == '=') {
                type = TK_GE;
                len = 2;
            } else if (n == '>') {
                type = TK_RSHIFT;
                len = 2;
            } else {
                type = TK_GT;
            }
            break;
        case '!':
            if (n == '=') {
                type = TK_NE;
                len = 2;
            } else {
                type = TK_BANG;
            }
            break;
        case '|':
            if (n == '|') {
                type = TK_OR;
                len = 2;
            } else {
                type = TK_BITOR;
            }
            break;
        case '&':
            if (n == '&') {
                type = TK_AND;
                len = 2;
            } else {
                type = TK_BITAND;
            }
            break;
        case '=':
            type = TK_EQ;
            break;
        case '^':
            type = TK_BITXOR;
            break;
        case '~':
            type = TK_BITNOT;
            break;
        case '+':
            type = TK_PLUS;
            break;
        case '-':
            type = TK_MINUS;
            break;
        case '*':
            type = TK_STAR;
            break;
        case '/':
            type = TK_SLASH;
            break;
        case '%':
            type = TK_REM;
            break;
        case '(':
            type = TK_LP;
            break;
        case ')':
            type = TK_RP;
            break;
        case ',':
            type = TK_COMMA;
            break;
        case '.':
            type = TK_DOT;
            break;
        case ';':
            type = TK_SEMI;
            break;
        case '?':
            type = TK_PARAM;
            break;
        case '@':
            type = TK_VARIABLE;
            break;
        default:
            return Lex::BAD;
        }
        i += len;
    }
    t.type = type;
    t.off = static_cast<uint32_t>(b);
    t.len = static_cast<uint32_t>(i - b);
    return Lex::OK;
}

/** Identifier text without backquotes. */
void
unquote(std::string_view w, std::string& out) {
    if (w.size() >= 2 && w.front() == '`') {
        w = w.substr(1, w.size() - 2);
        for (size_t ii = 0; ii < w.size(); ii++) {
            out += w[ii];
            if (w[ii] == '`' && ii + 1 < w.size() && w[ii + 1] == '`') {
                ii++;
            }
        }
        return;
    }
    out.append(w);
}

/** String literal contents, escapes resolved. */
void
unescape(std::string_view w, std::string& out) {
    char q = w.front();
    w = w.substr(1, w.size() - 2);
    for (size_t ii = 0; ii < w.size(); ii++) {
        char ch = w[ii];
        if (ch == '\\' && ii + 1 < w.size()) {
            char e = w[++ii];
            switch (e) {
            case '0':
                out += '\0';
                break;
            case 'n':
                out += '\n';
                break;
            case 'r':
                out += '\r';
                break;
            case 't':
                out += '\t';
                break;
            case 'b':
                out += '\b';
                break;
            case 'Z':
                out += '\x1a';
                break;
            case '%':
            case '_':
                out += '\\';
                out += e;
                break;
            default:
                out += e;
                break;
            }
            continue;
        }
        if (ch == q && ii + 1 < w.size() && w[ii + 1] == q) {
            ii++;
        }
        out += ch;
    }
}

bool
is_value(const Node& n) {
    return n.kind == NodeKind::PARAM || (n.kind == NodeKind::LITERAL && n.slot != SQL_NONE);
}

} // namespace

void
QueryCustomization::clear() {
    cols.clear();
    limit = Limit();
}

uint32_t
SqlQuery::add(NodeKind k, uint16_t op, uint32_t tok, uint32_t ntok) {
    nodes.push_back(Node{k, 0, op, tok, ntok, SQL_NONE, SQL_NONE, SQL_NONE, 0});
    return static_cast<uint32_t>(nodes.size() - 1);
}

uint32_t
SqlQuery::add_value(uint32_t tok) {
    if (toks[tok].type == TK_PARAM) {
        return add(NodeKind::PARAM, 0, tok, 1);
    }
    return add(NodeKind::LITERAL, 0, tok, 1);
}

void
SqlQuery::append(uint32_t parent, uint32_t kid) {
    uint32_t* at = &nodes[parent].kid;
    while (*at != SQL_NONE) {
        at = &nodes[*at].next;
    }
    *at = kid;
}

void
SqlQuery::link(uint32_t a, uint32_t b) {
    while (nodes[a].next != SQL_NONE) {
        a = nodes[a].next;
    }
    nodes[a].next = b;
}

uint64_t
SqlQuery::ident(uint32_t tok, bool lower) const {
    std::string_view w = sql.substr(toks[tok].off, toks[tok].len);
    uint64_t h = FNV_OFF;
    bool bq = w.size() >= 2 && w.front() == '`';
    if (bq) {
        w = w.substr(1, w.size() - 2);
    }
    for (size_t ii = 0; ii < w.size(); ii++) {
        unsigned char ch = w[ii];
        if (bq && ch == '`') {
            ii++;
        }
        if (lower && ch >= 'A' && ch <= 'Z') {
            ch = static_cast<unsigned char>(ch - 'A' + 'a');
        }
        h = (h ^ ch) * FNV_PRIME;
    }
    return h;
}

bool
SqlQuery::parse(std::string_view s) {
    constexpr int DEPTH = 32;
    uint8_t from[DEPTH] = {};
    int depth = 0;
    bool want = false;
    bool semi = false;
    /* table name being read: first token and dotted length so far */
    uint32_t tb = SQL_NONE;
    uint32_t tn = 0;
    int ntables = 0;
    size_t i = 0;
    Token t;

    sql = s;
    toks.clear();
    nodes.clear();
    slot_nodes.clear();
    vals.clear();
    val_off.clear();
    root = SQL_NONE;
    tbl_hash = 0;
    fp_nl = 0;
    fp_nosel = 0;

    if (lex(s, i, t) != Lex::OK || t.type != TK_SELECT) {
        return false;
    }
    toks.push_back(t);

    auto table_done = [&]() {
        uint64_t h = ident(tb, false);
        if (tn == 3) {
            h = mix(h, ident(tb + 2, false));
        }
        tbl_hash += fmix(h);
        ntables++;
        tb = SQL_NONE;
    };

    Lex rc;
    while ((rc = lex(s, i, t)) == Lex::OK) {
        uint32_t at = static_cast<uint32_t>(toks.size());
        if (semi) {
            return false;
        }
        if (tb != SQL_NONE) {
            if (tn == 1 && t.type == TK_DOT) {
                tn = 2;
            } else if (tn == 2 && t.type == TK_ID) {
                tn = 3;
                toks.push_back(t);
                table_done();
                continue;
            } else if (tn == 2) {
                return false;
            } else {
                table_done();
            }
        }
        switch (t.type) {
        case TK_FOR:
        case TK_INTO:
        case TK_LOCK:
        case TK_UNION:
        case TK_VARIABLE:
            return false;
        case TK_LP:
            if (++depth >= DEPTH) {
                return false;
            }
            from[depth] = 0;
            want = false;
            break;
        case TK_RP:
            if (depth == 0) {
                return false;
            }
            depth--;
            want = false;
            break;
        case TK_FROM:
        case TK_JOIN:
            from[depth] = 1;
            want = true;
            break;
        case TK_COMMA:
            want = from[depth] != 0;
            break;
        case TK_WHERE:
        case TK_GROUP:
        case TK_HAVING:
        case TK_ORDER:
        case TK_LIMIT:
        case TK_ON:
        case TK_USING:
            from[depth] = 0;
            want = false;
            break;
        case TK_SEMI:
            semi = true;
            break;
        case TK_ID:
            if (want) {
                tb = at;
                tn = 1;
            }
            want = false;
            break;
        default:
            want = false;
            break;
        }
        toks.push_back(t);
    }
    if (tb != SQL_NONE) {
        if (tn == 2) {
            return false;
        }
        table_done();
    }
    if (rc == Lex::BAD || depth != 0 || ntables == 0) {
        return false;
    }
    if (tbl_hash == 0) {
        tbl_hash = 1;
    }
    return true;
}

void
SqlQuery::span(uint32_t n) {
    Node& x = nodes[n];
    uint32_t lo = x.tok;
    uint32_t hi = 0;
    if (x.tok != SQL_NONE) {
        hi = x.tok + x.ntok;
    }
    for (uint32_t kk = x.kid; kk != SQL_NONE; kk = nodes[kk].next) {
        span(kk);
        const Node& y = nodes[kk];
        if (lo == SQL_NONE || y.tok < lo) {
            lo = y.tok;
        }
        hi = std::max(hi, y.tok + y.ntok);
    }
    x.tok = lo;
    x.ntok = hi - lo;
}

uint64_t
SqlQuery::column(const Node& n) const {
    uint64_t h = mix(FNV_OFF, static_cast<uint64_t>(NodeKind::COLUMN));
    if (n.ntok >= 3 && !single_table) {
        uint64_t q = ident(n.tok, false);
        if (n.ntok == 5) {
            q = mix(q, ident(n.tok + 2, false));
        } else {
            for (const auto& [a, tbl] : aliases) {
                if (a == q) {
                    q = tbl;
                    break;
                }
            }
        }
        h = mix(h, q);
    }
    return mix(h, ident(n.tok + n.ntok - 1, true));
}

void
SqlQuery::literal(const Node& n, std::string& out) const {
    const Token& t = toks[n.tok + n.ntok - 1];
    std::string_view w = sql.substr(t.off, t.len);
    switch (t.type) {
    case TK_STRING:
        out += 's';
        unescape(w, out);
        break;
    case TK_HEX:
        out += 'x';
        for (char ch : w) {
            out += static_cast<char>(tolower(static_cast<unsigned char>(ch)));
        }
        break;
    default:
        out += 'n';
        if (n.ntok == 2) {
            out += '-';
        }
        out.append(w);
        break;
    }
}

void
SqlQuery::normalize(uint32_t n, bool valued) {
    Node& x = nodes[n];
    bool kv = valued || x.kind == NodeKind::ITEMS || x.kind == NodeKind::LIMIT;

    for (uint32_t kk = x.kid; kk != SQL_NONE; kk = nodes[kk].next) {
        normalize(kk, kv);
    }

    if (x.kind == NodeKind::UNARY && x.op == TK_MINUS) {
        const Node& k = nodes[x.kid];
        uint16_t tt = toks[k.tok].type;
        if (k.kind == NodeKind::LITERAL && k.tok == x.tok + 1 &&
            (tt == TK_INTEGER || tt == TK_FLOAT)) {
            x.kind = NodeKind::LITERAL;
            x.op = 0;
            x.kid = SQL_NONE;
            x.slot = k.slot;
        }
    }

    if (x.kind == NodeKind::LITERAL) {
        uint16_t tt = toks[x.tok].type;
        if (tt == TK_NULL || tt == TK_TRUE || tt == TK_FALSE) {
            x.slot = SQL_NONE;
            x.hash = fmix(mix(mix(FNV_OFF, static_cast<uint64_t>(x.kind)), tt));
        } else if (kv) {
            std::string v;
            literal(x, v);
            x.slot = SQL_NONE;
            x.hash = fmix(mix(mix(FNV_OFF, static_cast<uint64_t>(x.kind)), fnv(v)));
        } else {
            /* a value slot; numbered later */
            x.slot = 0;
            x.hash = SLOT_MARK;
        }
        return;
    }
    if (x.kind == NodeKind::PARAM) {
        if (kv) {
            x.slot = SQL_NONE;
            x.hash = fmix(mix(FNV_OFF, static_cast<uint64_t>(x.kind)));
        } else {
            x.slot = 0;
            x.hash = SLOT_MARK;
        }
        return;
    }

    /* order the children */
    size_t seg = scratch.size();
    bool flat = x.kind == NodeKind::BINARY && (x.op == TK_AND || x.op == TK_OR || x.op == TK_XOR);
    for (uint32_t kk = x.kid; kk != SQL_NONE; kk = nodes[kk].next) {
        const Node& y = nodes[kk];
        if (flat && y.kind == NodeKind::BINARY && y.op == x.op && y.flags == x.flags) {
            for (uint32_t jj = y.kid; jj != SQL_NONE; jj = nodes[jj].next) {
                scratch.push_back(jj);
            }
        } else {
            scratch.push_back(kk);
        }
    }
    uint32_t* b = scratch.data() + seg;
    uint32_t* e = scratch.data() + scratch.size();
    auto by_hash = [this](uint32_t l, uint32_t r) { return nodes[l].hash < nodes[r].hash; };

    if (flat) {
        std::stable_sort(b, e, by_hash);
    } else if (x.kind == NodeKind::BINARY && e - b == 2) {
        bool lv = is_value(nodes[b[0]]);
        bool rv = is_value(nodes[b[1]]);
        switch (x.op) {
        case TK_EQ:
        case TK_NSEQ:
        case TK_NE:
            if (lv != rv) {
                if (lv) {
                    std::swap(b[0], b[1]);
                }
            } else if (nodes[b[1]].hash < nodes[b[0]].hash) {
                std::swap(b[0], b[1]);
            }
            break;
        case TK_LT:
        case TK_LE:
        case TK_GT:
        case TK_GE:
            if (lv && !rv) {
                std::swap(b[0], b[1]);
                switch (x.op) {
                case TK_LT:
                    x.op = TK_GT;
                    break;
                case TK_GT:
                    x.op = TK_LT;
                    break;
                case TK_LE:
                    x.op = TK_GE;
                    break;
                default:
                    x.op = TK_LE;
                    break;
                }
            }
            break;
        default:
            break;
        }
    } else if (x.kind == NodeKind::IN && e - b > 1 && nodes[b[1]].kind != NodeKind::SUBQUERY) {
        std::stable_sort(b + 1, e, by_hash);
    }
    x.kid = SQL_NONE;
    if (b != e) {
        x.kid = *b;
    }
    for (uint32_t* p = b; p != e; p++) {
        if (p + 1 == e) {
            nodes[*p].next = SQL_NONE;
        } else {
            nodes[*p].next = p[1];
        }
    }

    uint64_t fl = x.flags & ~NODE_ALIAS;
    uint64_t h = mix(FNV_OFF, (static_cast<uint64_t>(x.kind) << 24) | (fl << 16) | x.op);
    switch (x.kind) {
    case NodeKind::COLUMN:
        h = column(x);
        break;
    case NodeKind::STAR:
        if (x.ntok == 3) {
            h = mix(h, column(x));
        }
        break;
    case NodeKind::TABLE: {
        uint64_t name = ident(x.tok, false);
        if (x.ntok >= 3 && toks[x.tok + 1].type == TK_DOT) {
            name = mix(name, ident(x.tok + 2, false));
        }
        h = mix(h, name);
        if (aliases.empty() && (x.flags & NODE_ALIAS) && !single_table) {
            h = mix(h, ident(x.tok + x.ntok - 1, false));
        }
        break;
    }
    case NodeKind::FUNC:
        h = mix(h, ident(x.tok, true));
        break;
    case NodeKind::UNARY:
        if (x.op == TK_IS) {
            h = mix(h, toks[x.tok].type);
        }
        break;
    default:
        break;
    }
    for (uint32_t* p = b; p != e; p++) {
        h = mix(h, nodes[*p].hash);
    }
    x.hash = fmix(h);
    scratch.resize(seg);
}

void
SqlQuery::number_slots(uint32_t n) {
    const Node& x = nodes[n];
    if (x.kind == NodeKind::ITEMS || x.kind == NodeKind::LIMIT) {
        return;
    }
    if (is_value(x)) {
        nodes[n].slot = static_cast<uint32_t>(slot_nodes.size());
        slot_nodes.push_back(n);
        return;
    }
    for (uint32_t kk = x.kid; kk != SQL_NONE; kk = nodes[kk].next) {
        number_slots(kk);
    }
}

uint32_t
SqlQuery::clause(NodeKind k) const {
    for (uint32_t kk = nodes[root].kid; kk != SQL_NONE; kk = nodes[kk].next) {
        if (nodes[kk].kind == k) {
            return kk;
        }
    }
    return SQL_NONE;
}

bool
SqlQuery::build() {
    nodes.clear();
    slot_nodes.clear();
    vals.clear();
    val_off.clear();
    aliases.clear();
    scratch.clear();
    single_table = false;
    root = SQL_NONE;

    if (!sql_parse(*this)) {
        return false;
    }
    span(root);

    /* aliases resolve to table names unless a table appears twice */
    int ntab = 0;
    int nsub = 0;
    bool dup = false;
    for (const Node& x : nodes) {
        if (x.kind == NodeKind::SUBQUERY) {
            nsub++;
        }
        if (x.kind != NodeKind::TABLE) {
            continue;
        }
        ntab++;
        uint64_t name = ident(x.tok, false);
        if (x.ntok >= 3 && toks[x.tok + 1].type == TK_DOT) {
            name = mix(name, ident(x.tok + 2, false));
        }
        for (const auto& [a, tbl] : aliases) {
            if (tbl == name) {
                dup = true;
            }
        }
        aliases.emplace_back(name, name);
        if (x.flags & NODE_ALIAS) {
            aliases.emplace_back(ident(x.tok + x.ntok - 1, false), name);
        }
    }
    if (dup) {
        aliases.clear();
    }
    single_table = ntab == 1 && nsub == 0;

    normalize(root, false);
    number_slots(root);
    for (uint32_t s : slot_nodes) {
        val_off.push_back(static_cast<uint32_t>(vals.size()));
        if (nodes[s].kind == NodeKind::LITERAL) {
            literal(nodes[s], vals);
        }
    }
    val_off.push_back(static_cast<uint32_t>(vals.size()));

    const Node& r = nodes[root];
    uint64_t h = mix(FNV_OFF, (static_cast<uint64_t>(r.kind) << 24) |
                                  (static_cast<uint64_t>(r.flags) << 16));
    uint64_t hn = h;
    for (uint32_t kk = r.kid; kk != SQL_NONE; kk = nodes[kk].next) {
        if (nodes[kk].kind == NodeKind::LIMIT) {
            continue;
        }
        h = mix(h, nodes[kk].hash);
        if (nodes[kk].kind != NodeKind::ITEMS) {
            hn = mix(hn, nodes[kk].hash);
        }
    }
    fp_nl = fmix(h);
    fp_nosel = fmix(hn);
    return true;
}

bool
SqlQuery::is_param(size_t i) const {
    return nodes[slot_nodes[i]].kind == NodeKind::PARAM;
}

std::string_view
SqlQuery::value(size_t i) const {
    return std::string_view(vals).substr(val_off[i], val_off[i + 1] - val_off[i]);
}

void
SqlQuery::limiter(Limit& out) const {
    out = Limit();
    uint32_t l = clause(NodeKind::LIMIT);
    if (l == SQL_NONE) {
        return;
    }
    const Node& cnt = nodes[nodes[l].kid];
    out.set = true;
    if (cnt.kind == NodeKind::PARAM) {
        out.param |= BNCL_LIMIT_F_CNT;
    } else {
        out.count = strtoull(sql.data() + toks[cnt.tok].off, nullptr, 10);
    }
    if (cnt.next == SQL_NONE) {
        return;
    }
    const Node& off = nodes[cnt.next];
    if (off.kind == NodeKind::PARAM) {
        out.param |= BNCL_LIMIT_F_OFF;
    } else {
        out.offset = strtoull(sql.data() + toks[off.tok].off, nullptr, 10);
    }
}

bool
SqlQuery::customization(QueryCustomization& qc) const {
    const Node& r = nodes[root];
    limiter(qc.limit);
    if (r.flags & NODE_DISTINCT) {
        return false;
    }
    uint32_t items = clause(NodeKind::ITEMS);
    for (uint32_t kk = nodes[items].kid; kk != SQL_NONE; kk = nodes[kk].next) {
        const Node& it = nodes[kk];
        if (it.kind == NodeKind::STAR) {
            if (it.ntok != 1 || kk != nodes[items].kid || it.next != SQL_NONE) {
                return false;
            }
            continue;
        }
        const Node& c = nodes[it.kid];
        if (c.kind != NodeKind::COLUMN || c.ntok == 5) {
            return false;
        }
        QueryCustomization::Col col;
        if (c.ntok == 3) {
            unquote(sql.substr(toks[c.tok].off, toks[c.tok].len), col.table);
        }
        const Token& nt = toks[c.tok + c.ntok - 1];
        unquote(sql.substr(nt.off, nt.len), col.name);
        if (it.flags & NODE_ALIAS) {
            const Token& at = toks[it.tok + it.ntok - 1];
            std::string_view w = sql.substr(at.off, at.len);
            if (at.type == TK_STRING) {
                unescape(w, col.alias);
            } else {
                unquote(w, col.alias);
            }
        }
        qc.cols.push_back(std::move(col));
    }
    return true;
}

void
SqlQuery::canonical(const bncl_stmt& st, std::string& out) const {
    const Node& r = nodes[root];
    const Token& last = toks[r.tok + r.ntok - 1];
    size_t end = last.off + last.len;
    size_t lb = end;
    size_t le = end;
    uint32_t l = clause(NodeKind::LIMIT);
    if (l != SQL_NONE) {
        const Node& ln = nodes[l];
        const Token& lt = toks[ln.tok + ln.ntok - 1];
        lb = toks[ln.tok].off;
        le = lt.off + lt.len;
    }

    out.clear();
    if (st.flags & BNCL_STMT_F_FOLDS) {
        const Node& it = nodes[clause(NodeKind::ITEMS)];
        const Token& il = toks[it.tok + it.ntok - 1];
        size_t ib = toks[it.tok].off;
        size_t ie = il.off + il.len;
        out.append(sql.substr(0, ib));
        if (st.cols_len) {
            out.append(stmt_cols(st));
        } else {
            out += '*';
        }
        out.append(sql.substr(ie, lb - ie));
    } else {
        out.append(sql.substr(0, lb));
    }
    while (!out.empty() && (out.back() == ' ' || out.back() == '\t')) {
        out.pop_back();
    }
    if (st.limit_cnt != BNCL_LIMIT_ALL || st.limit_off) {
        out += " LIMIT ";
        out += std::to_string(st.limit_cnt);
        if (st.limit_off) {
            out += " OFFSET ";
            out += std::to_string(st.limit_off);
        }
    }
    out.append(sql.substr(le, end - le));
}

} // namespace bncl::mysql
