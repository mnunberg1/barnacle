# Statement lookup: fingerprints and the shared lookup table

How the agent decides whether a query is a configured statement, and how the
statements are laid out in the arena. Code: `src/mysql/query.{h,cpp}`,
`src/mysql/sql.y`, `src/mysql/lookup.{h,cpp}`, `struct bncl_stmt` and
`struct bncl_stmt_map` in `src/common/defs.h`.

## Where this comes from

What the docs require (`doc/data-and-queries.md`, `doc/architecture.md`):

- Matching is token based: whitespace, comments and aliases do not matter.
- A `?` makes a template; `findStatement` instantiates a separate statement per
  set of values, linked from the template (`next`), and the instance is found
  before the template. A changed template invalidates its instances.
- With `prefetch_rows` / `prefetch_columns`, the selector and limiter are not
  part of the match ("query folding").
- The table lives in shared memory (the arena), can be replaced as a whole,
  and agents hold leases (refcounts) on what they use.
- Two passes: a cheap one that rules most queries out, then a full parse (your
  instruction when choosing the parser).
- The statement map itself is leased, with an id from the same pool as
  statements (your instruction).

What is not in the docs and was chosen during implementation:

- **Fingerprints** instead of the "statement trie" the doc mentions. A query is
  reduced to a normalized tree and hashed; lookup is a hash probe. This is the
  same approach as existing query-digest tools:
  - MySQL `performance_schema` statement digests (`DIGEST`, `DIGEST_TEXT`):
    literals replaced by `?`, then hashed.
  - PostgreSQL `pg_stat_statements` `queryid`: a hash ("jumble") of the parse
    tree with constants left out.
  - Percona `pt-query-digest` fingerprints and ProxySQL query digests.

  Unlike those, the literal values are kept separately (as "slots"), because
  Barnacle must tell `status = 'shipped'` from `status = 'pending'`.
- **Table-set screen** for pass 1: a hash of the set of referenced tables.
- **Open addressing** (linear probing) for both tables in `bncl_stmt_map`.
- **Allocated map versions** with publish-then-reclaim, in the style of RCU;
  any number of old versions can drain at once.
- **Lock-free instance creation**: slot claimed by CAS on its refcount, linked
  by CAS on the template's list head.
- **Holding period** for evicted instances (one gc tick).

## Pass 1: screen (`SqlQuery::parse`)

Runs on every query the agent sees. Tokenizes and rejects anything that is not
a plain `SELECT` (`FOR UPDATE`, `INTO`, `LOCK`, `UNION`, user variables,
optimizer hints and unsupported keywords).

While tokenizing it builds `tables()`: each table name is hashed and the hashes
are **added**, so the result does not depend on order (`FROM a JOIN b` and
`FROM b JOIN a` give the same value). The lookup checks that value against the
map's `tables` set; if no configured statement uses that set of tables, pass 2
never runs.

## Pass 2: parse and normalize (`SqlQuery::build`)

The lemon grammar (`sql.y`) turns the tokens into a flat array of `Node`s.
`normalize()` then rewrites the tree bottom-up and computes a 64-bit `hash` per
node from its kind, operator, flags and its children's hashes:

| Rule | Effect |
|---|---|
| Keywords, column and function names | case-insensitive |
| Table names and table aliases | case-sensitive, as MySQL on Linux |
| `AND` / `OR` / `XOR` | nested chains flattened, operands sorted by hash |
| `=`, `<=>`, `<>` | the value goes on the right |
| `<`, `<=`, `>`, `>=` | value moved right, operator flipped |
| `IN (...)` list | items sorted |
| `-5` | unary minus folded into the literal |
| Table aliases | resolved to the table name (unless a table appears twice) |
| Single table, no subquery | `t.col` and `col` are the same |

Literals and `?` hash to a fixed marker, so the shape is independent of values.
`number_slots()` then numbers them in normalized order; each slot holds the
canonical value (unescaped string, number, lowercased hex) or "placeholder".
Literals in the select list and `LIMIT` are hashed by value instead, so they
are part of the shape.

Two fingerprints come out of the root:

- `fp_full()`: the whole query.
- `fp_body()`: without the outer select list (`ITEMS`) and `LIMIT`; used for
  folding statements.

## The lookup table (arena)

```
bncl_arena
  blocks[BNCL_STMT_MAX]     shared id pool: offset of the statement or map block
  refcount[BNCL_STMT_MAX]   0 = free
  map_cur                   id of the current map version
  map_retired               newest superseded version not yet released
  agents[].leases           per-agent leases (see architecture.md)
  alloc                     allocator for the rest of the arena

bncl_stmt                   a 104-byte block; vals, cols and name are blocks too
bncl_stmt_map               a block, sized by begin(n): nhash = max(16, 2n)
  map_id                    id from the same pool; leased like a statement
  retired_next              next older retired version
  tables[nhash]             set of table-set hashes, linear probing
  by_fp[nhash]              fingerprint -> stmt_id + 1, linear probing
```

Statements and map versions both get their id, refcount and freeing from the
same pool; `BNCL_STMT_F_MAP` in the block's leading `flags` tells them apart.

The agent leases `current()`, then checks it is still current (the id may have
been released and reused before the lease), and passes that id to `find()`.

`find()`:

1. Probe `tables` with `q.tables()`; stop if absent.
2. `build()` (pass 2).
3. Probe `by_fp` with `fp_full()`, then with `fp_body()`. An entry matches if
   its `fp` is equal, its folding flag matches the fingerprint used, and its
   slots match: same count, no `?` in the query, and every fixed slot has the
   same value. Folding statements also check that the requested columns and
   `LIMIT` fit what is cached.
4. A template match goes to `instance()`.

## Templates and instances (`instance()`)

A template is a statement with at least one placeholder slot.

1. Walk the template's instance list (`next`); return the one whose values
   match, updating its `atime`.
2. Otherwise claim a free id (CAS `refcount` 0 → 1), copy the template into
   it, take a reference on the template, allocate a block for the values, and
   CAS it onto the head of the list. If the CAS loses a race, the slot is
   released and the walk retried (up to 4 times).

The name, cached columns and slot values are blocks from the arena allocator
(`src/common/alloc.h`, `doc/arena-allocator.md`); `bncl_stmt` holds their
addresses. An instance shares its template's name and columns, which is why
it holds a reference on the template. Only the daemon frees: each gc tick,
`sweep()` claims slots whose refcount reached 0 and still have blocks
(`unfreed`), frees them, and drops the instance's template reference.
`alloc_id()` skips such slots until then.

Instances are never seen by the agent as templates; `find()` only returns
instances or plain statements.

## Versions and reclamation (daemon)

- `begin(n)` claims an id and allocates a new map block for `n` statements. It only fails if the
  id pool or the arena is full.
- `add()` parses each config entry the same way and inserts it. A statement
  whose definition is unchanged keeps its id (and cache state).
- `publish()` sets `map_cur` and pushes the old version onto the retired list
  (kept in the arena, so it survives a daemon restart). Agents notice the new
  map id on their next lookup, lease it and drop their lease on the old one.
- `gc()` (each daemon tick): for each retired version whose refcount is down
  to the daemon's own reference, it releases its statements and, for templates
  held only by that map and their own instances, the instances; then the
  version itself. Versions still leased by an agent stay on the list.
- `evict()` (each tick): for templates over `max_variants`, unlink the least
  recently used instances. Their final release is deferred to the next tick
  (`pending`), so an agent that read the list just before the unlink is not
  left holding a reused slot.

## Known limits

- A 64-bit fingerprint match is trusted: two different shapes with the same
  hash would be treated as the same statement. Values are compared exactly;
  shapes are not.
- `BNCL_STMT_MAX` (1024) covers statements, instances and map versions
  together.
- Values longer than `BNCL_STMT_VALS_MAX` (1KB in total) are not instantiated;
  those queries go to the origin.
- The holding period for evicted instances is not in the docs.
