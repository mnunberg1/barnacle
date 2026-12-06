# Barnacle

A transparent query cache that attaches to a running program.

Barnacle aims to provide a turnkey query cache allowing system administrators
to quickly accelerate slow DB queries without explicitly configuring a cache or
maintaining more infrastructure. It attaches to processes that are already
running and know nothing about it, and detaches again without restarting them.

The name is the shape of the thing: it fastens onto something already moving,
travels with it, and comes off without leaving a mark. `bncl` is the internal
prefix -- macros, C symbols, namespaces and the components other than the
command line itself, which is just `barnacle`.

The only configuration required is:

1. Location of the cache
2. How to identify outbound DB connections
3. Which queries to optimize

There are two cache tiers: Valkey, which every host shares, and a per-host
copy in a BPF arena that each attached process has mapped, so a hit there
costs no round trip. `local_cache = off` gives the local tier up and sends
every lookup to Valkey, which is slower but makes the shared copy the only
authority.

Strictly speaking, however, all except #1 can be inferred through heuristics

## Requirements

Full detail, with the kernel features behind each version, is in
[doc/compatibility.md](doc/compatibility.md).

### Host

- Linux 6.10 or newer (developed against 6.12), `x86_64` or `arm64` (ARMv8.1+)
- Kernel built with `CONFIG_BPF_SYSCALL`, `CONFIG_BPF_JIT`,
  `CONFIG_DEBUG_INFO_BTF`, `CONFIG_CGROUP_BPF`, `CONFIG_NET_SOCK_MSG` and
  `CONFIG_FUNCTION_TRACER`
- cgroup v2 at `/sys/fs/cgroup`, bpffs at `/sys/fs/bpf`
- `kernel.yama.ptrace_scope` below 3
- A Valkey server reachable from the host

### Client processes

- Dynamically linked against glibc no older than the agent was built
  against; musl and static binaries (e.g. Go) are not supported
- MySQL over plain TCP, or over TLS with a dynamically loaded OpenSSL
  (`libssl.so.3` or `libssl.so`)

### Runtime libraries (daemon)

libbpf, libelf, zlib, libevent, yaml-cpp and libvalkey 0.5.0 (built without
TLS). The `barnacle` command needs Python 3, standard library only.

One dependency is frida-gum, which for the time being does the heavy lifting
of external runtime loading (ERTL) and patching at a few points in the
program. This is needed in order to intercept I/O of applications using
OpenSSL without having to run a full-blown man-in-the-middle proxy. Instead,
we intercept calls to the SSL functions themselves, and determine whether or
not they involve caching. It is linked statically into the agent and the
ERTL library, so it is a build dependency only.

### Build

| | version |
|---|---|
| clang/LLVM | 19+ (BPF programs) |
| gcc/g++ | 13+ (C++20, `std::format`) |
| bpftool | `vmlinux.h` and skeletons |
| libbpf, libelf, zlib, libevent, yaml-cpp | development headers |
| libvalkey | 0.5.0 |
| frida-gum and frida-core devkits | 17.2.11, unpacked into `/opt/frida` |
| lemon | SQL grammar |
| GoogleTest | `make check` only |

`dev/Dockerfile` (Debian trixie) installs all of them and is the reference
build environment.

## Building

On Linux, with the dependencies above:

```
make            # build/barnacle, bncl-daemon, libbnclagent.so, libbnclattach.so
make check      # unit tests; no kernel, no root
make test       # check, plus loading the BPF objects (root)
```

`FRIDA_DIR` (default `/opt/frida`), `CLANG`, `BPFTOOL`, `LEMON` and `LEMPAR`
can be overridden on the `make` command line.

From any host with Docker (including macOS), the `dev/` scripts run the same
`make` in the reference container, with the repository bind-mounted so output
lands in `build/`:

```
dev/build.sh                  # make all
dev/test.sh                   # make check
dev/test.sh --privileged      # make test
dev/shell.sh                  # a shell in the container
```

See [dev/README.md](dev/README.md), including IDE setup on macOS.

## Installing

The four outputs must sit in one directory: `barnacle` starts `bncl-daemon`
from beside itself, and the daemon loads both libraries from beside itself.

```
install -d /opt/barnacle /etc/barnacle
install build/barnacle build/bncl-daemon build/libbnclagent.so build/libbnclattach.so /opt/barnacle/
```

## Configuring

```
cp config/barnacle.conf.example /etc/barnacle/barnacle.conf
cp config/statements.yaml.example /etc/barnacle/statements.yaml
```

In `barnacle.conf`, set at least:

- `valkey_uri`: the Valkey server
- `intercept_port` (default 3306), and optionally `intercept_host`: which
  outbound connections are the database
- `intercept_cli`: which processes to attach to
- `statement_match_path`: the statement file; a relative path is resolved
  against the directory of `barnacle.conf`

Every option is in [doc/config-options.md](doc/config-options.md). The
statement file lists the queries to cache; see
[doc/data-and-queries.md](doc/data-and-queries.md).

`barnacle` reads `/etc/barnacle/barnacle.conf` unless given `-c PATH` or
`BARNACLE_CONF`.

## Running

The daemon runs as root, or with `CAP_BPF`, `CAP_PERFMON`, `CAP_NET_ADMIN`,
`CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH`, in the host's pid namespace (in a
container: `hostPID`, with `/sys/fs/bpf` mounted). See
[doc/security.md](doc/security.md).

```
sudo /opt/barnacle/barnacle up        # start; logs to /run/barnacle/daemon.log
sudo /opt/barnacle/barnacle status    # daemon, agents and statements
sudo /opt/barnacle/barnacle down
```

The client applications need no changes, restarts or configuration.

## Components

| | what it is | language |
|---|---|---|
| `barnacle` | front end. Starts/stops the daemon and talks to it over its admin socket. | Python |
| `bncl-daemon` | the daemon. Owns the BPF objects, the arena, the DPipe pool and the Valkey cache; monitors for processes to attach to. | C++ |
| `libbnclagent.so` | the agent loaded into each client process via ERTL. Hooks send/recv and the TLS library's read/write. | C++ |
| `libbnclattach.so` | dlopen'd by the daemon to load the agent (ERTL), via frida-core. | C++ |
| `kagent.bpf.o`, `monitor.bpf.o` | kernel side: the DPipe splice, release and crash handling; process and connection monitoring. | C |

## The command line

```
barnacle [-c CONFIG] COMMAND

barnacle up [--monitor=on|off]   start the daemon
barnacle down                    stop it
barnacle reload                  re-read the config and statement list
barnacle monitor on|off          attach to new matching processes or not
barnacle attach [pid]            attach to one pid, or scan once
barnacle detach [pid]            stop intercepting in one or all agents
barnacle enable [pid]            undo detach
barnacle status                  daemon, agents and statements
barnacle procs                   processes the monitor matches, and their state
barnacle cli add|rm RULE         add or remove an intercept_cli rule and reload
barnacle port add|rm PORT        add or remove an intercept_port and reload
barnacle config                  the config and statement files the daemon reads
barnacle stmt add NAME QUERY     add a statement to the statement file and reload
barnacle stmt rm NAME            remove a statement from the statement file and reload
```

With the monitor on (the default), the daemon attaches to processes matching
`intercept_cli` as they start, or when they connect to an intercepted port.

## Running the demo

A Kubernetes demo lives in `k8s_demo/`: a Django goat shop on Percona MySQL,
Valkey, PMM, k6 load and Barnacle. See [k8s_demo/README.md](k8s_demo/README.md).
