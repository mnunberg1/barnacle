/* SPDX-License-Identifier: GPL-2.0 */
/* The SELECT subset Barnacle can cache. Anything else fails to parse. */

%name SqlParser
%token_prefix TK_
%token_type {uint32_t}
%default_type {uint32_t}
%extra_argument {SqlCtx* c}
%stack_size 128

%include {
#include "mysql/query.h"

using bncl::mysql::NodeKind;
using bncl::mysql::SQL_NONE;

struct SqlCtx {
    bncl::mysql::SqlQuery* q;
    bool bad;
};

static uint32_t mk(SqlCtx* c, NodeKind k, uint16_t op, uint32_t tok, uint32_t ntok)
{
    return c->q->add(k, op, tok, ntok);
}

static uint32_t kid(SqlCtx* c, uint32_t p, uint32_t k)
{
    if (k != SQL_NONE) {
        c->q->append(p, k);
    }
    return p;
}
}

%syntax_error { c->bad = true; }
%parse_failure { c->bad = true; }
%stack_overflow { c->bad = true; }

/* Tokens the screen rejects; never shifted. */
%token FOR INTO LOCK UNION VARIABLE.

%fallback ID OFFSET.

%left OR.
%left XOR.
%left AND.
%right NOT.
%left BETWEEN IS LIKE IN EQ NSEQ NE LT LE GT GE.
%left BITOR.
%left BITAND.
%left LSHIFT RSHIFT.
%left PLUS MINUS.
%left STAR SLASH REM DIV MOD.
%left BITXOR.
%right BANG BITNOT UMINUS.

input ::= select(S). { c->q->set_root(S); }
input ::= select(S) SEMI. { c->q->set_root(S); }

select(A) ::= SELECT(T) distinct(D) items(I) from(F) where(W) group(G) having(H) order(O) limit(L). {
    A = mk(c, NodeKind::SELECT, 0, T, 1);
    if (D) {
        c->q->flag(A, bncl::mysql::NODE_DISTINCT);
    }
    kid(c, A, I);
    kid(c, A, F);
    kid(c, A, W);
    kid(c, A, G);
    kid(c, A, H);
    kid(c, A, O);
    kid(c, A, L);
}

distinct(A) ::= . { A = 0; }
distinct(A) ::= ALL. { A = 0; }
distinct(A) ::= DISTINCT. { A = 1; }

items(A) ::= item(X). { A = kid(c, mk(c, NodeKind::ITEMS, 0, SQL_NONE, 0), X); }
items(A) ::= items(A) COMMA item(X). { kid(c, A, X); }

item(A) ::= STAR(T). { A = mk(c, NodeKind::STAR, 0, T, 1); }
item(A) ::= ID(T) DOT STAR. { A = mk(c, NodeKind::STAR, 0, T, 3); }
item(A) ::= expr(X) alias(L). {
    uint32_t n = 0;
    if (L != SQL_NONE) {
        n = 1;
    }
    A = kid(c, mk(c, NodeKind::ITEM, 0, L, n), X);
    if (L != SQL_NONE) {
        c->q->flag(A, bncl::mysql::NODE_ALIAS);
    }
}

alias(A) ::= . { A = SQL_NONE; }
alias(A) ::= AS ID|STRING(T). { A = T; }
alias(A) ::= ID|STRING(T). { A = T; }

from(A) ::= . { A = SQL_NONE; }
from(A) ::= FROM(T) sources(S). { A = kid(c, mk(c, NodeKind::FROM, 0, T, 1), S); }

sources(A) ::= source(A).
sources(A) ::= sources(L) COMMA(T) source(R). {
    A = mk(c, NodeKind::JOIN, TK_JOIN, T, 1);
    kid(c, A, L);
    kid(c, A, R);
}

source(A) ::= tref(A).
source(A) ::= source(L) joinop(J) tref(R) joincond(C). {
    A = mk(c, NodeKind::JOIN, static_cast<uint16_t>(J), SQL_NONE, 0);
    kid(c, A, L);
    kid(c, A, R);
    kid(c, A, C);
}

joinop(A) ::= JOIN. { A = TK_JOIN; }
joinop(A) ::= INNER JOIN. { A = TK_JOIN; }
joinop(A) ::= CROSS JOIN. { A = TK_JOIN; }
joinop(A) ::= LEFT JOIN. { A = TK_LEFT; }
joinop(A) ::= LEFT OUTER JOIN. { A = TK_LEFT; }
joinop(A) ::= RIGHT JOIN. { A = TK_RIGHT; }
joinop(A) ::= RIGHT OUTER JOIN. { A = TK_RIGHT; }

joincond(A) ::= . { A = SQL_NONE; }
joincond(A) ::= ON(T) expr(X). { A = kid(c, mk(c, NodeKind::UNARY, TK_ON, T, 1), X); }
joincond(A) ::= USING(T) LP cols(L) RP. { A = kid(c, mk(c, NodeKind::UNARY, TK_USING, T, 1), L); }

cols(A) ::= ID(T). { A = mk(c, NodeKind::COLUMN, 0, T, 1); }
cols(A) ::= cols(A) COMMA ID(T). { c->q->link(A, mk(c, NodeKind::COLUMN, 0, T, 1)); }

tref(A) ::= ID(T) alias(L). {
    uint32_t n = 1;
    if (L != SQL_NONE) {
        n = L - T + 1;
    }
    A = mk(c, NodeKind::TABLE, 0, T, n);
    if (L != SQL_NONE) {
        c->q->flag(A, bncl::mysql::NODE_ALIAS);
    }
}
tref(A) ::= ID(T) DOT ID alias(L). {
    uint32_t n = 3;
    if (L != SQL_NONE) {
        n = L - T + 1;
    }
    A = mk(c, NodeKind::TABLE, 0, T, n);
    if (L != SQL_NONE) {
        c->q->flag(A, bncl::mysql::NODE_ALIAS);
    }
}
tref(A) ::= LP(T) select(S) RP alias(L). {
    uint32_t n = 0;
    if (L != SQL_NONE) {
        n = L - T + 1;
    }
    A = kid(c, mk(c, NodeKind::SUBQUERY, 0, T, n), S);
    if (L != SQL_NONE) {
        c->q->flag(A, bncl::mysql::NODE_ALIAS);
    }
}

where(A) ::= . { A = SQL_NONE; }
where(A) ::= WHERE(T) expr(X). { A = kid(c, mk(c, NodeKind::WHERE, 0, T, 1), X); }

group(A) ::= . { A = SQL_NONE; }
group(A) ::= GROUP(T) BY elist(L). { A = kid(c, mk(c, NodeKind::GROUP, 0, T, 1), L); }

having(A) ::= . { A = SQL_NONE; }
having(A) ::= HAVING(T) expr(X). { A = kid(c, mk(c, NodeKind::HAVING, 0, T, 1), X); }

order(A) ::= . { A = SQL_NONE; }
order(A) ::= ORDER(T) BY olist(L). { A = kid(c, mk(c, NodeKind::ORDER, 0, T, 1), L); }

olist(A) ::= oitem(A).
olist(A) ::= olist(A) COMMA oitem(X). { c->q->link(A, X); }

oitem(A) ::= expr(X) dir(D). { A = kid(c, mk(c, NodeKind::ITEM, static_cast<uint16_t>(D), SQL_NONE, 0), X); }

dir(A) ::= . { A = 0; }
dir(A) ::= ASC. { A = 0; }
dir(A) ::= DESC. { A = TK_DESC; }

limit(A) ::= . { A = SQL_NONE; }
limit(A) ::= LIMIT(T) INTEGER|PARAM(N). {
    A = mk(c, NodeKind::LIMIT, 0, T, N - T + 1);
    kid(c, A, c->q->add_value(N));
}
limit(A) ::= LIMIT(T) INTEGER|PARAM(O) COMMA INTEGER|PARAM(N). {
    A = mk(c, NodeKind::LIMIT, 0, T, N - T + 1);
    kid(c, A, c->q->add_value(N));
    kid(c, A, c->q->add_value(O));
}
limit(A) ::= LIMIT(T) INTEGER|PARAM(N) OFFSET INTEGER|PARAM(O). {
    A = mk(c, NodeKind::LIMIT, 0, T, O - T + 1);
    kid(c, A, c->q->add_value(N));
    kid(c, A, c->q->add_value(O));
}

elist(A) ::= expr(A).
elist(A) ::= elist(A) COMMA expr(X). { c->q->link(A, X); }

expr(A) ::= INTEGER|FLOAT|STRING|HEX|NULL|TRUE|FALSE(T). { A = mk(c, NodeKind::LITERAL, 0, T, 1); }
expr(A) ::= PARAM(T). { A = mk(c, NodeKind::PARAM, 0, T, 1); }
expr(A) ::= ID(T). { A = mk(c, NodeKind::COLUMN, 0, T, 1); }
expr(A) ::= ID(T) DOT ID. { A = mk(c, NodeKind::COLUMN, 0, T, 3); }
expr(A) ::= ID(T) DOT ID DOT ID. { A = mk(c, NodeKind::COLUMN, 0, T, 5); }
expr(A) ::= ID(T) LP RP. { A = mk(c, NodeKind::FUNC, 0, T, 1); }
expr(A) ::= ID(T) LP STAR(S) RP. { A = kid(c, mk(c, NodeKind::FUNC, 0, T, 1), mk(c, NodeKind::STAR, 0, S, 1)); }
expr(A) ::= ID(T) LP elist(L) RP. { A = kid(c, mk(c, NodeKind::FUNC, 0, T, 1), L); }
/* functions named by a keyword: LEFT(s, n), RIGHT(s, n), MOD(a, b) */
expr(A) ::= LEFT|RIGHT|MOD(T) LP elist(L) RP. { A = kid(c, mk(c, NodeKind::FUNC, 0, T, 1), L); }
expr(A) ::= ID(T) LP DISTINCT elist(L) RP. {
    A = kid(c, mk(c, NodeKind::FUNC, 0, T, 1), L);
    c->q->flag(A, bncl::mysql::NODE_DISTINCT);
}
expr(A) ::= LP expr(X) RP. { A = X; }
expr(A) ::= LP(T) select(S) RP. { A = kid(c, mk(c, NodeKind::SUBQUERY, 0, T, 0), S); }
expr(A) ::= EXISTS(T) LP(P) select(S) RP. {
    A = kid(c, mk(c, NodeKind::UNARY, TK_EXISTS, T, 1), kid(c, mk(c, NodeKind::SUBQUERY, 0, P, 0), S));
}

expr(A) ::= MINUS(T) expr(X). [UMINUS] { A = kid(c, mk(c, NodeKind::UNARY, TK_MINUS, T, 1), X); }
expr(A) ::= PLUS expr(X). [UMINUS] { A = X; }
expr(A) ::= BANG|NOT(T) expr(X). [NOT] { A = kid(c, mk(c, NodeKind::UNARY, TK_NOT, T, 1), X); }
expr(A) ::= BITNOT(T) expr(X). { A = kid(c, mk(c, NodeKind::UNARY, TK_BITNOT, T, 1), X); }

%include {
static uint32_t bin(SqlCtx* c, uint16_t op, uint32_t l, uint32_t r)
{
    uint32_t n = mk(c, NodeKind::BINARY, op, SQL_NONE, 0);
    kid(c, n, l);
    kid(c, n, r);
    return n;
}
}

expr(A) ::= expr(L) OR expr(R). { A = bin(c, TK_OR, L, R); }
expr(A) ::= expr(L) XOR expr(R). { A = bin(c, TK_XOR, L, R); }
expr(A) ::= expr(L) AND expr(R). { A = bin(c, TK_AND, L, R); }
expr(A) ::= expr(L) EQ expr(R). { A = bin(c, TK_EQ, L, R); }
expr(A) ::= expr(L) NSEQ expr(R). { A = bin(c, TK_NSEQ, L, R); }
expr(A) ::= expr(L) NE expr(R). { A = bin(c, TK_NE, L, R); }
expr(A) ::= expr(L) LT expr(R). { A = bin(c, TK_LT, L, R); }
expr(A) ::= expr(L) LE expr(R). { A = bin(c, TK_LE, L, R); }
expr(A) ::= expr(L) GT expr(R). { A = bin(c, TK_GT, L, R); }
expr(A) ::= expr(L) GE expr(R). { A = bin(c, TK_GE, L, R); }
expr(A) ::= expr(L) BITOR expr(R). { A = bin(c, TK_BITOR, L, R); }
expr(A) ::= expr(L) BITAND expr(R). { A = bin(c, TK_BITAND, L, R); }
expr(A) ::= expr(L) BITXOR expr(R). { A = bin(c, TK_BITXOR, L, R); }
expr(A) ::= expr(L) LSHIFT expr(R). { A = bin(c, TK_LSHIFT, L, R); }
expr(A) ::= expr(L) RSHIFT expr(R). { A = bin(c, TK_RSHIFT, L, R); }
expr(A) ::= expr(L) PLUS expr(R). { A = bin(c, TK_PLUS, L, R); }
expr(A) ::= expr(L) MINUS expr(R). { A = bin(c, TK_MINUS, L, R); }
expr(A) ::= expr(L) STAR expr(R). { A = bin(c, TK_STAR, L, R); }
expr(A) ::= expr(L) SLASH expr(R). { A = bin(c, TK_SLASH, L, R); }
expr(A) ::= expr(L) REM|MOD expr(R). { A = bin(c, TK_REM, L, R); }
expr(A) ::= expr(L) DIV expr(R). { A = bin(c, TK_DIV, L, R); }

expr(A) ::= expr(L) LIKE expr(R). { A = bin(c, TK_LIKE, L, R); }
expr(A) ::= expr(L) NOT LIKE expr(R). [LIKE] {
    A = bin(c, TK_LIKE, L, R);
    c->q->flag(A, bncl::mysql::NODE_NOT);
}

expr(A) ::= expr(X) IS NULL|TRUE|FALSE(V). { A = kid(c, mk(c, NodeKind::UNARY, TK_IS, V, 1), X); }
expr(A) ::= expr(X) IS NOT NULL|TRUE|FALSE(V). {
    A = kid(c, mk(c, NodeKind::UNARY, TK_IS, V, 1), X);
    c->q->flag(A, bncl::mysql::NODE_NOT);
}

expr(A) ::= expr(X) BETWEEN expr(L) AND expr(H). [BETWEEN] {
    A = mk(c, NodeKind::BETWEEN, 0, SQL_NONE, 0);
    kid(c, A, X);
    kid(c, A, L);
    kid(c, A, H);
}
expr(A) ::= expr(X) NOT BETWEEN expr(L) AND expr(H). [BETWEEN] {
    A = mk(c, NodeKind::BETWEEN, 0, SQL_NONE, 0);
    kid(c, A, X);
    kid(c, A, L);
    kid(c, A, H);
    c->q->flag(A, bncl::mysql::NODE_NOT);
}

expr(A) ::= expr(X) IN LP elist(L) RP. { A = kid(c, kid(c, mk(c, NodeKind::IN, 0, SQL_NONE, 0), X), L); }
expr(A) ::= expr(X) NOT IN LP elist(L) RP. [IN] {
    A = kid(c, kid(c, mk(c, NodeKind::IN, 0, SQL_NONE, 0), X), L);
    c->q->flag(A, bncl::mysql::NODE_NOT);
}
expr(A) ::= expr(X) IN LP(P) select(S) RP. {
    A = kid(c, mk(c, NodeKind::IN, 0, SQL_NONE, 0), X);
    kid(c, A, kid(c, mk(c, NodeKind::SUBQUERY, 0, P, 0), S));
}
expr(A) ::= expr(X) NOT IN LP(P) select(S) RP. [IN] {
    A = kid(c, mk(c, NodeKind::IN, 0, SQL_NONE, 0), X);
    kid(c, A, kid(c, mk(c, NodeKind::SUBQUERY, 0, P, 0), S));
    c->q->flag(A, bncl::mysql::NODE_NOT);
}

%code {
bool bncl::mysql::sql_parse(SqlQuery& q)
{
    yyParser p;
    SqlCtx c = {&q, false};

    SqlParserInit(&p);
    for (uint32_t ii = 0; ii < q.toks.size() && !c.bad; ii++) {
        SqlParser(&p, q.toks[ii].type, ii, &c);
    }
    if (!c.bad) {
        SqlParser(&p, 0, 0, &c);
    }
    SqlParserFinalize(&p);
    return !c.bad && q.root != SQL_NONE;
}
}
