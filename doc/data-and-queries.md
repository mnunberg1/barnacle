# Data and Query Handling & Spec

This section defines how data is converted to and from Valkey and (My)SQL.
The aim is to be able to interact with the cache directly from Valkey using
native Valkey datatypes, and to be able to inspect and debug any potential
issues.

All SQL queries ultimately emit *columns* and *rows*, and this is what we end
up expressing, but there are ways in which we can make the data more compact
and its shape more natural. For example:

- Single column => List
- Single row => hash
- Large amount of columns with NULL value => hash
- Single value => String

Data can also be stored as JSON (and read via the Valkey JSON module). The
possibilities are many.

By default, however, row data should be stored as a list -- this allows the same
'base' query to accept multiple variants of `OFFSET..LIMIT` as a single query
and translate those into `LRANGE` calls within the resultset itself.

## Statement File Options

```yaml
defaults:
  max_variants: -1
  expiration: 300
  storage: remote-only
  storage: local-copy
  storage: auto
  prefix: "bncl:"
  composable: false
  margins:
    offset: 100
    offset: "10%"
    limit: 500
    limit: "15%"
---

statement:
  name: statement-identifier
  key: cache-key
  query: >
    SELECT * FROM tbl WHERE col1 = "foo" ORDER BY col2 ASC LIMIT 5 OFFSET 50
  # or, a query with placeholders
  query: >
    SELECT * FROM tbl WHERE col1 = ? AND col2 = ? -- etc
  max_variants: -1
  prefetch_columns: []
  expiration: 300
  storage: auto
  type: ...
    column_mapper:
      row_column_1: user_column_1
      row_column_2: user_column_2
```

A statement file holds one statement per YAML document. Documents are
separated by a line containing only `---`:

```yaml
---
statement:
  name: first-statement
  query: SELECT * FROM tbl1
---
statement:
  name: second-statement
  query: SELECT * FROM tbl2 WHERE col1 = ?
```

Some options can be specified as defaults in the `defaults` section

#### Options

##### `name`

Name is a unique name for the query, meant to identify it for configuration
purposes

##### `prefix`

This is the prefix of the key to be used in valkey, if any

##### `key`

This is the key used in the cache for the result row data. If not specified,
it defaults to `${cache_prefix}:name`

##### `query`

The query text that should be matched. Note that whitespace, comments, and so on
are ignored -- this should be a token-based matching system. If
`prefetch_columns: ["*"]` is selected, then the selected columns are also
ignored (see note on query folding).

If a placeholder (`?`) is detected in the query then it is treated as a
template. Templates don't use strict string matching, but create a new cache
entry for each placeholder value supplied at runtime. So for example, the
configuration query

```sql
SELECT * FROM tbl WHERE firstName LIKE ? AND lastName LIKE ?;
```

Will match (by default)

```sql
SELECT * FROM tbl WHERE firstName LIKE M% and lastName LIKE N%;
SELECT * FROM tbl WHERE firstName LIKE K% and lastName LIKE D%;
```

and so on.

##### `max_variants`

For template queries, the maximum number of instantiations to use before purging
from the statement cache. `-1` means unlimited -- but this means an unbounded
number of queries.

If the maximum number of queries is exceeded, then older config entries will
become evicted

##### `prefetch_columns`

The columns to prefetch in the query. This means that in addition to the columns
_requested_ in the query, the other columns in `prefetch_columns` are selected
as well, so that similar queries requesting other columns can also use this same
cache entry.

If the value is `[*]` then a `SELECT *` is issued instead.


##### `margins`

See `LIMIT` and `OFFSET` handling section.

##### `composable`

Whether the result set from multiple statement objects can be combined to
produce a single result set for a given query. This is for use with ranges.

If the global/default is false then only statements that all have the composable
setting enabled can participate in query matching.

##### `expiration`

Override the default expiration value for cache entries. This can be used to
lengthen or shorten the expiration, for example if the data is highly volatile
(shorter expiration) or mostly unchanging (shorter expiration)


##### `storage`

Determine how/where the cached resultset is stored. This can be one of
`cache-only` (never keep a local copy), `local-copy` (keep a local copy) or
`auto` which makes the daemon decide.

##### `type`

See _Data Shape_ section

#### Data Shape

Allowing individual rows to be represented as first-class objects makes the
cache more versatile and allows other subsystems to inspect the contents of
the results without needing to issue its own query.

In order to facilitate this, the row-set from the query must be divided into
multiple Valkey keys. One key will be used the list as an index into the rows,
and the other keys represent the data objects themselves, i.e. the row data.

This allows other applications to perform `GET ${key1}` and receive the row
data, while at the same time, allowing `key1` to be a member of the index;

By default, however, the row and index data are consolidated into a single
key, e.g.


```json5
[
  ["item1", "item2", "item3"], // first row
  ["item1", "item2", "item3"], // second row
]
```


In order to extract rows into their own keys, Barnacle must know which column
functions as the primary key, and then indexes each row as the value of that
column


```py
key = row[k_col_index] # k_col_index is the numeric index of the primary key
valkey.set(key, row)
rowlist.append(key)
```

The object can also be stored as a hash key (to `HSET`), e.g.

```
HSET "hsname" "key" row
```

Or even a JSON object

```
JSON.SET "jsname" $."key" row
```

In order to allow shared data between the application and cache layers, the
configuration file needs to know how the internal row data is to be formatted -
JSON obviously requires JSON formatted data, whereas a Redis hash needs a
string. But perhaps most importantly, the application needs to be able to access
the data on its own, and cannot understand Barnacle's internal format.

***

The `type` option controls the data shape. It takes two arguments, defining
the data layout. The first is the data layout itself, and the second is options
defining this layout. The various layout options are:

##### `internal`.

This is the simplest format, where the rows are stored together in a custom
format opaque to the user within a single Valkey list and accessed using
`LRANGE` commands

```yaml
type:
  internal
```

#### `consolidated_json_array`

This stores the rows as a JSON array, with the row body itself being stored
either as JSON arrays in their own right (dictated by the row ordering of the
query) or as JSON objects (based on the column names).

Rows are accessed via `JSON.GET`

```yaml
type:
  consolidated_json_array:
    rows: array # use this for a row array
    rows: object # use a dedicated object for each list item
    rows: scalar # only valid if there is a single column
```


#### `consolidated_json_object`

This stores the rows as a JSON object, with the row body itself being stored
either as JSON arrays or as JSON objects. There are some more configuration
settings here

```yaml
type:
  consolidated_json_object:
    index_field: __rowlist # key in object used for row ordering
    row_field: rows # key used for the row data
    # column used as primary key for index_field AND for row_field
    primary_key: pk_column
    rows: array # or 'object', per the `consolidated_json_array` field
```

Note that if the rows are scalar then the pk_column directive is ignored and
the data is duplicated.

In this setting, the row is stored like this...

```json
{
  "__rowlist": ["pk1", "pk2", "pk3"],
  "__rows": {
    "pk1": 
  }
}
```

#### `split_discreet`

This stores the rows as discreet objects (either as strings or as JSON), and
the index list as a series of strings stored within a Valkey list.

Split formats have more configuration objects because there are multiple keys
being employed.

- `index_key` is the format of the key used for the row index as stored in
  Valkey
- `item_key` is the format of the per-item key as stored in Valkey

The following variables can be used in the template

- `${prefix}` this is the cache prefix from the master configuration
- `${name}` this is the name of the statement configuration directive
- `${pk}` the primary key of the row

```yaml
type:
  split_discreet:
    index_key: "${prefix}:__index:${name}" ## name of the index key
    item_key: "${prefix}:${pk}"
    primary_key: pk_column
    rows: array # stringified json array
    rows: object # stringified json object
    rows: scalar ## possible, but pointless in this case
```

Using this option, the data will be shaped like this:

Index key:
```json
["pk1", "pk2", "pk3"]
```

And then the data

```
> GET pk1
< {"col1":"data1", "col2":"data2", ...}

> GET pk2
< {"col1":"data...", "col2":"data.", ...}
```

#### `split_grouped`

This stores the index as a discreet key, but consolidates all the rows into
a single key as well (sans the index key). This is useful if the rows represent
individual entries of a larger JSON object.

```yaml
type:
  split_grouped:
    index_key: "${prefix}:__index:${name}"
    rows_key: "${prefix}:__data:${name}"
    primary_key: pk_column
    
    # items are stored in a json object and accessed via the JSON module
    grouping: json
    
    # items are stored in a Valkey hash and are accessed via HGET, HSET, etc
    grouping: hash 
```

### `LIMIT` and `OFFSET` Handling

Each statement object could be considered to represent a window of contiguous
rows from a result set. By default, without any `OFFSET` or `LIMIT`, this
window is equal to `[0, total)`. `OFFSET` increases the first number, and
`LIMIT` decreases the second number (`range[1] = LIMIT + range[0]`)

There are two different semantic systems regarding limits:

1. Pre-fetch a subset of rows at a fixed range -- in this instance, the admin
   (or author of the config) knows exactly which rows are needed for this
   statement, and assumes that the application will access a subset of these
   rows

2. Dynamically size offsets and limits based on predefined amounts. In this
   case, the administrator does *not* know which rows will be fetched, but
   would like to provide some wiggle room in case a `LIMIT` (or `OFFSET`)
   is supplied.

In both cases, the administrator provides the subset, but the question is
whether such a subset is absolute or relative to the user's input.


Absolute subsets and offsets can be hard-coded into the statement text itself,
for example `LIMIT 100 OFFSET 50` without any additional configuration means
that this statement contains rows 50-149, not more and not less.

If placeholders are used for `OFFSET` and `LIMIT`, then each new combination
of `OFFSET` and `LIMIT` become their own statement instances, e.g.

```
LIMIT ? OFFSET ?
```

Becomes

```
LIMIT 10 OFFSET 5
LIMIT 20 OFFSET 8
```

And so on

A query uses an existing instance if the query's window lies entirely within
the instance's window; otherwise a new instance is created.

The configuration directives of `margins.offset` and `margins.limit` can be used
to expand the window of a placeholder query. `margins.offset` decrements the
`OFFSET` specified by a certain amount (to no less than 0), and `margins.limit`
increments `LIMIT` by a certain amount, plus the amount by which `OFFSET` was
actually decreased via `margins.offset`.

`margins.limit` and `margins.offset` can be specified as percentages as well, in
which case, they expand their affected value by a given percentage, using the
mentioned semantics above, e.g. if `margins.limit == "20%"` then `LIMIT 100`
becomes `LIMIT 120`, or if `margins.offset == "40%"` then `OFFSET 1000` becomes
`OFFSET 600`, and so on.

With both, `LIMIT 100 OFFSET 1000` becomes `LIMIT 520 OFFSET 600`
(`100 + 20 + 400`).

## Parsing SQL Statements

Knowing how statements are parsed is important both to have a deterministic way
of returning correct data, and allowing the administrator the full power and
competency to make informed configuration decisions.

For Barnacle, a statement is a form of addressing for data. Because Barnacle is
not a query engine, we do not care about which indexes or tables are used, or
which kinds of shortcuts we can use to 'optimize' the query. Our are of concern
is in consolidating and locating data so that the MySQL origin server does as
little work as possible, while still allowing us to return identical or
comparable results.

Statements consist of a selector (_what_ to return), a predicate (what we are
searching for), and a limiter (_how much_ to return).

* Selector: the columns of the result set(s), implicitly or explicitly specified
* Source: Where the columns originate (e.g. table, database, and so on)
* Predicate: input into the SQL engine itself that tells us how the data is
  generated and refined.
* Limiter: How much of this data should be returned (`LIMIT` and `OFFSET`)

Generally speaking, the predicate is a black box for Barnacle, and includes
anything that isn't purely formatting the data, e.g. most `WHERE ...` clauses
are opaque to us, because we do not have access to the full dataset that allows
us to filter on the specified criteria.

This is likewise the case for aggregate (`SUM`, `COUNT`) functions.

Grouping functions can be folded/unfolded assuming that this happens _after_
the `WHERE` clause, though sometimes the `GROUP BY` is hiding behind many, many
rows.


## Internal Parsing Structure

Parsing SQL statements consists of the following

1. Verify the SQL statement is covered by our configuration:
   i. extract the source
   ii. extract the predicate
   iii. see if key+predicate exists in the statement trie (shm)
2. The selectors and data sources are normalized, e.g. if there
   are any aliases (`AS`), they are memorized client-side
3. Get a hold of the `Statement` object 
4. The parser engine (client-side) splits the query into its selector and
   limiter components. These are passed to the daemon as discreet parameters
   in the `CACHE_GET` request
5. The daemon responds with the appropriate selected data and limit/offset
   settings
6. The agent then applies any aliasing and sends the data back to the
   application server.


For example, for the following configuration statement:

```yaml
name: mystmt
query: >
  -- get all users for a given group
  SELECT * FROM tbl1 JOIN tbl2 ON tbl1.uid = tbl2.uid WHERE gid = ?
```

In this case, the predicate is a combination of:

- Selector (`*`)
- Sources: (`tbl1 JOIN tbl2 ON tbl1.uid = tbl2.uid`)
- Predicate (`WHERE gid = ?`)

When the parser looks up the statement list, he normalizes the parameters and
placeholder values (e.g. if the original query hardcodes `WHERE gid = 55`
then the parser will need to separate that into `WHERE gid = ?` and add `55`
into a separate parameter section).

The key itself is then generated to find the base query and then its
parameterized form, which could then possibly be created on the fly (since a
cache for `gid = 55` is different than a cache for `gid = 56`, and so on)

Anyway, I digress, here is the parser API:


```c++

// This structure contains information that maps aliases from normalized to
// user-requested forms. This is used as input when a query is normalized to
// temporarily store the user-specific parts (e.g. specific columns and offset
// limit data). The query is then submited to the database and the result
// returned. The result itself is then passed through this object in order to
// undo/reverse any normalization and give the user what he wants.
//
// QueryCustomization owns its strings internally
struct QueryCustomization;


template <typename QueryInternals>
struct Query {
public:
    // instantiate new query object
    Query() = default;
    
    // parse the query, returning ok/error/etc -- this resets the current
    // object
    bool parse(std::string_view buf);
    
    // Return a canonical query string
    // stmt is the statement configuration which contains the appropriate limit,
    // offset, and columns to select, and qc is the mapping between the original
    // column-set, and so on, including the ordering.
    //
    // The canonical query is often times identical to the statement, unless
    // it contains placeholders that are specific to this query. The canonical
    // statement is what is actually stored inside the database, which might
    // contain more (but never less!!) information/columns/rows than the
    // original query. QC is used to store information about the original
    // user query, so that things like column order, aliases, and limits
    // can be applied.
    // Essentially, QC is the delta between the user and canonical query.
    void canonicalQuery(const Statement& stmt, std::string& ss, QueryCustomization& qc) const;

private:
    // implementation-specific class -- maybe this contains the AST..
    // who knows! ...
    QueryInternals m_query;
    friend class StatementLookup<QueryInternals>;
};

enum ColumnType {
    String,
    Char,
    Boolean,
    Integer,
    Blob
};

// Represents the description of a column in a resultset
struct ColumnDesc {
    uint32_t id; // column ID (within the context of the result set)
    std::string_view name; // name (within the context of result set; optional)
    ColumnType type;
};

// A row in a resultset
class Row {
public:
    // Get the value at a given column position..
    template <typename T>
    T get(const ColumnDesc&) const;
    
    template <typename T>
    T get(size_t idx) const;
    
    // Whether the column at a given position is NULL
    bool isNULL(const ColumnDesc&) const;
private:
    // ptr to raw offset
    void *data;
};

class ResultSet {
public:
    size_t numColumns() const;
    size_t numRows() const;

    // remaps the data, essentially undoing unaliasing so that the client
    // receives the data in its original intended format..
    // if Qc is empty then nothing happens
    void customize(const Query&, const QueryCustomization&);

    // get column descriptors.. desc is an array of numColumns() size
    void getColumns(ColumnDesc* desc) const;

    Row getRow(size_t index); // get row data
};

// Statement lookup table
// llm: implementations of these classes should be their own file.. we don't
// exactly care about the semantics of the table so long as it's tested
// and can fit within reasonable memory constraints, and can work within a
// shm segment or a bpf arena.
// we also need an update mechanism -- either replacing the table entirely,
// or using structures which allow surgical and/or atomic updates.
template <typename Q>
class StatementLookup {
public:
#ifdef BNCL_AGENT // only agent has Query classes?
    // Returns the statement object for the key.. if found
    // if generateFromPlaceholders is true, then placeholder-like configurations
    // the statement has its reference count incremented and must be decremented
    // at some future point
    Statement* find(Q& key, bool generateFromPlaceholders) = 0;
#endif

#ifdef BNCL_DAEMON // only daemon has StatementConfig?
    // add a statement configuration. The statement configuration is an entry
    // from the file. Note that it might also make sense to have some parsers
    // pre-process the file for redundancies and so on. This just adds it to the
    // memory layout so it can be found later by the agents (they share a single
    // unified table).
    void add(const StatementConfig&) = 0;
#endif
};

class StrStrStatementLookup : public StatementLookup<Query<StrStrQuery>> {
public:
#ifdef BNCL_AGENT
    using MyQuery = Query<StrStrQuery>;    
    Statement* find(MyQuery& key, bool generateFromPlaceholders);
#endif

#ifdef BNCL_DAEMON
    void add(const StatementConfig&) override;
#endif
    
private:
    void *data;
};


// the calling code should look something like this...
void OConn::handleBuffer() {
    std::string_view rbuf = getStatementBegin();
    
    auto& [query, qc] = getParserObjects();
    
    if (!query.parse(rbuf)) {
        // error.. handle it..
    }

    // note that in practice we would make this a convenience method so there's
    // no accessing the (more or less fixed) agent pointer.
    auto stmt = agent.findStatement(query, true);
    if (!stmt) {
        // no entry... handle negative case
    }

    doSplice(); // pseudo call

    // note, for demonstration purposes. findInCache() is actually split into
    // async and non-async.
    // the query is passed in so that parameters can be extracted -- specific
    // columns, limit, and offset
    ResultSet entry = getFromCache(stmt, query);
    if (entry) {
        // todo: does entry give us the raw entry, or does the daemon extract
        // the relevant rows for us???
        sendToClient(entry);
    } else if (isElectedLeader(stmt)) {
        // If we are the elected leader, then we get from the server, perform
        // a read-through, and upload the cache contents.
        //
        // First, canonicalize the query itself so it usable per the
        // configuration.
        // todo: maybe we store the new string inside the QueryCustomization
        // object instead of asking the user to do it? in the case of a
        // simple non-paremeterized query, the string does not need to be
        // duplicated at all..
        std::string canonical;
        query.canonicalQuery(stmt, canonical, qc);
        
        // issue the canonical query
        ResultSet result = sendToServer(canonical);
        // send the canonical result to the daemon/cache
        sendToCache(result);
        
        // convert the canonical result into a custom result (which is always
        // a subset of the canonical one)   `
        result.customize(query, qc);
        sendToClient(result);
    }
    
    // finally
    Agent.releaseStatement(stmt);
}
```

Note that `findStatement` should create a new Statement object if the query
matches a statement object with a placeholder. In this case, it should
instantiate a new statement object with the placeholder values replaced with the
actual parameters, and return that object as its output value. The new 
instantiated statement object is then placed into the statement map.

In order to facilitate this, the map should also have an internal mapping of
placeholder statements to their instantiated variants.

```c++
class Statement {
    // pointer to next instantiation
    ArenaPtr<Statement, StatementArena> next;

    // Pointer to parent
    ArenaPtr<Statement, StatementArena> parent;
};
```

If the master statement has changed, then all the child statements are
invalidated.

An instantiated statement shares its master's name and columns, and holds a
reference on the master for as long as it exists. Its own placeholder values are
allocated from the arena allocator (see [Arena Allocator](arena-allocator.md)).

The lookup must be implemented in a way that an instantiated version is always
picked up before the placeholder variant, in order that the placeholder variant
does not end up recreating the same statement again.

The agent code (beyond findStatement and other functions whose task it is to
manage statements) should never receive templated/placeholder objects.

## Local Cache and Configuration Management

Until now we've discussed the cache and query lookup at the interface layer, but
we also need to discuss the physical properties of the cache and configuration
storage. This is needed for scenarios such as:

1. Agent receives response that's about to expire, and another agent has
   already updated the cache. The cache should be updated but the current query
   should go through.
2. Configuration update -- statement that agent is referencing is either expired
   or modified. In this case the statement should be locked until either the
   client is done with it or the configuration is done.


### Row/Statement Data

Since the daemon ultimately runs on the same machine as the agent, it stands to
reason that the daemon can write to shared memory and have the agent read it,
rather than pass the entire result set over the wire. Care must be taken,
however, to ensure that the data is not somehow overwritten while it is being
read by an agent -- this might happen during cache refreshes and/or updates.

This means some kind of acquisition/release mechanism -- how do we do this
with statements and row data?

### Statement Configuration Changes

When statement configurations change, the map must be modified in a way that
doesn't make existing clients crash. The easiest way is to simply build another
copy of that configuration, and have the clients silently update their
`StatementLookup*` objects to the newer version, while the older one is drained
and deallocated

When a statement is modified or removed in a configuration update, its refcount
is decremented. If the new reference count is 0 then it can be deallocated
immediately. If not, the pointer is moved to an internal queue within the
daemon and is slated for garbage collection. The implementation of the GC algo
itself is left up to the LLM.

The statement lookup map itself is also reference counted.