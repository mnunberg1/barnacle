## Configuration Options

Barnacle is designed to be zero-config, but it should be configurable and
tunable in case the defaults are insufficient.

The config file format is ini-style, organized into different sections, though
this can change if we find another format to be more amenable.

#### Interception Options

- **Section**: `[hijack]`

##### `intercept_port`

- Internal name: `BNCL_CFG_INTERCEPT_PORT`
- Meaning: only intercept sockets connected to this destination port
- Format: 1234545 (any number)
- Default: 3306

This option can be specified multiple times for multiple ports

##### `intercept_host`

- Internal name: `BNCL_CFG_INTERCEPT_HOST`
- Meaning: only intercept sockets connected to this destination host
- Format: myhost.mydomain or 1.2.3.4 (ipaddr). Prefix with `!` to exclude
- Default: <none>

0.0.0.0 can be used to mean 'any host'

This option can be specified multiple times for multiple hosts

> Note: Hostname is resolved to its IP(s) _once_ during load-time. We don't
> implement DNS handling/caching yet...


##### `intercept_cli`

- Internal name: `BNCL_CFG_INTERCEPT_CLI`
- Meaning: only intercept processes matching this command line.
- Format: mode,""/path/to/executable" "and" "command" "line" "arguments"
- Default: <mode,none> (also, required for now)

`mode` can be one of the following

- `on_load`: Attach when the process is created
- `on_demand`: Inspect for matching outgoing traffic before attaching
- `exclude`: Ignore sockets originating from this process

This option can be specified multiple times for multiple processes

If the executable (first argument) is an absolute path, then only the absolute
path is matched. If it is a relative path, then both the relative and absolute
paths are matched.

The arguments should be interpreted as a regular expression via POSIX regexp,
but matching should be done in userspace (of course) rather than in Kernel
(if it's even possible to do this within the kernel?)

The difference between `on_load` and `on_demand` is subtle in practice, but
allows not loading the agent (ERTL) until the process actually ends up making an
outbound connection. The potential downside of `on_demand` however is that
the attach may happen after a request is already in flight, and this in-flight
query could have been sped up if it had been captured and redirected to the
cache.

#### Valkey Options

- **Section**: `[valkey]`

These options are required for the cache, and tells the daemon how to connect
to Valkey

##### `valkey_uri`

- Internal name: `BNCL_CFG_VALKEY_URI`
- Meaning: `scheme://user:password@host:port` connection string for valkey.
  `scheme` can either be `valkey` or `valkeys` for plain or TLS connections.
- Default: `localhost:6379`

##### `valkey_db`

- Internal name: `BNCL_CFG_VALKEY_DBNUM`
- Meaning: the Valkey database to use (e.g. 0, 1, 2)
- Default: `0`


#### Connection Tracking Options

- **Section**: `[connections]`

These options control how Barnacle traces and interprets connections between
the client and origin server. These options can be tuned to improve performance
or fix bugs.

The default setting employs heuristics to figure out the 'right' mode, but these
heuristics require analyzing a small amount of traffic flowing between Client
and Origin Server. That small traffic may contain queries that could have
otherwise been cached.

##### `no_txns`

- Internal name: `BNCL_CFG_NO_TXNS`
- Meaning: application never issues transactions, so don't track them
- Default: `false`

By default we assume that transactions are performed and don't get items from
cache unless we are certain (via a protocol message) that no transactions
are being performed. Often times this means needing to track the reply from
the server, costing an extra query that could have gone through the cache.

##### `trans_proto`

- Internal name: `BNCL_CFG_TRANS_PROTO`
- Meaning: What transport protocol is used between client and origin server.
  Possible values are:
  - `tls`: SSL/TLS is always used, no need to analyze plain `send` or `recv`
  - `plain`: plain/clear (i.e. non-TLS) is always used, no need to override
    `SSL_*`: functions
  - `auto`: Automatically detect the type of transport being used
- Default: `auto`. You can change the value in order to save some network bytes


##### `track_new`

- Internal name: `BNCL_CFG_TRACK_NEW`
- Meaning: Only track new connections from their point of `connect(2)`. Don't
    analyze untracked connections from their `send` or `recv` calls unless 
    they had previously been tagged and assigned their relevant `SK_STORAGE`
    structures at connection.
- Default: `false`. Connections are tracked greedily by default.


#### Resource Usage Options

- **Section**: `[resources]`

##### `dpipes_max`

- Internal Name: `BNCL_CFG_DPIPE_MAX`
- Meaning: Maximum number of DPipes allocated. This limits the number of
  simultaneous queries that can go to the cache
- Default: TBD

##### `dpipe_splice_timeout`

- Internal Name: `BNCL_CFG_DPIPE_SPLICE_TMO`
- Meaning: How long to wait on the control socket for a splice request before
  giving up
- Default: 100ms

##### `dpipe_cache_get_timeout`

- Internal Name: `BNCL_CFG_DPIPE_CACHE_GET_TMO`
- Meaning: How long to wait for Barnacle to retrieve the rows from the cache
- Default: 1s

##### `pid_max`

- Internal Name: `BNCL_CFG_PID_MAX`
- Meaning: Maximum number of processes to be traced. This includes processes
  themselves and any living forks
- Default: 10240

##### `cache_readthru_timeout`

- Internal Name: `BNCL_CFG_CACHE_READTHRU_TMO`
- Meaning: How long to wait for the elected cache read-thru agent to return
  with rows before electing another reader.
- Default: `dpipe_cache_get_timeout * 2`


#### Caching Options

- **Section**: `[cache]` or `[caching]`

##### `cache_ttl`

- Internal Name: `BNCL_CFG_CACHE_TTL`
- Meaning: What the TTL for a statement cache entry is
- Default: 5m

##### `cache_local`

- Internal Name: `BNCL_CFG_CACHE_LOCAL`
- Meaning: Whether to retain a local cache, or always defer to Valkey
- Default: no

While this option is quicker, it can consume unnecessary resources and also
(for this initial version's case) makes it harder to demo and show valkey
traffic.

##### `cache_prefix`

- Internal Name: `BNCL_CFG_CACHE_PREFIX`
- Meaning: the prefix used for cache keys in Valkey
- Default: `bncl:`


#### Error Handling Options

- **Section**: `[errors]`

##### `registration_retry_attempts`

- Internal Name: `BNCL_CFG_REGISTRATION_RETRY_MAX`
- Meaning: How many times to wait until the agent gets a registration.
  This is two values, the first is the number of loop iterations, the
  second is the number of microseconds to wait between iterations.
- Default: `[100,100µs]`

##### `registration_retry_interval`

- Internal Name: `BNCL_CFG_REGISTRATION_RETRY_INTERVAL`
- Meaning: How long to wait between registration retry attempts
- Default: 10s

Note that registration happen while statements are being looked up, so that
the program doesn't stall on each SQL statement in case there is a bug with
registration.

#### Statement List

This is a list of statements that should be analyzed.
See [Data and Queries](data-and-queries-edit.md) for more information.

- Internal Name: `BNCL_CFG_STATEMENT_MATCH_PATH`
- Meaning: path to file containing statements to be matched
- Default: `statements.yaml`

#### Admin Options

- **Section**: `[admin]`

##### `admin_http`

- Internal name: `BNCL_CFG_ADMIN_HTTP`
- Meaning: `addr:port` of an HTTP listener that takes the same commands as the
  admin socket
- Default: <none> (off)
