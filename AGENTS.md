# AGENTS.md

## Barnacle in one minute
Barnacle is a transparent query cache for live processes. The main pieces are
`barnacle` (Python front end), `bncl-daemon` (userspace cache/arena owner),
`libbnclagent.so` (agent loaded into the client via ERTL),
`libbnclattach.so` (ERTL, dlopen'd by the daemon on a thread), and two
eBPF objects, `src/kagent/kagent.bpf.c` and `src/daemon/monitor.bpf.c`.
`doc/architecture.md` is the specification.

## Read the flow before changing code
- `barnacle` starts/stops the daemon and sends it admin commands over
  `/run/barnacle/admin.sock`.
- The daemon owns the pinned BPF maps (`/sys/fs/bpf/barnacle`), the arena, the
  DPipe pool and the Valkey connection, and attaches agents via the monitor.
- ERTL-loaded agents run inside the client process; they do **not** use eBPF.
  They talk to the daemon over a control socketpair and spliced DPipes.
- Cache data is shared with Valkey; the per-host copy lives in the BPF arena.

## Build and test the project the supported way
- Use the Makefile on Linux / in the controller container; `CMakeLists.txt` is
  for IDE parsing only.
- Common commands: `make all`, `make check` (userspace tests, no root),
  `make test` (also load-tests the BPF objects, needs root).
- From a mac, the same commands through the container: `dev/build.sh`,
  `dev/test.sh`, `dev/shell.sh`. `dev/setup.sh` once first.
- Demo: `k8s_demo/README.md`.

## Project conventions that matter here
- Use `bncl_` for non-static C functions/structs and `BNCL_` for macros;
  namespaces are `bncl`, `bncl::daemon`, and `bncl::agent`.
- Prefer C-like, small, direct code in C++; no `using namespace`, `#pragma once`,
  4-space indentation, C++20.
- Keep includes relative to the source root (`-Isrc`); do not use `../` in
  include paths.
- Globals should end in `_g` / `_s` when used.

## Repo-specific patterns to follow
- `src/common/` holds the arena layout, allocator and agent<->daemon protocol
  shared by daemon, agent and tests; `src/mysql/` the MySQL protocol, SQL
  parser and statement lookup.
- `dev/ide_sysroot/` is the container's real headers, mirrored by `dev/setup.sh`,
  and is what the IDE parses against on a mac. Generated, gitignored.
- `dev/ide_shims/` are parse-only stand-ins for the same headers, used only when
  there is no docker; they are not runnable code.
- Statements are matched by parsed structure (`src/mysql/query.cpp`), not by
  text; see `doc/data-and-queries.md`.

## Integration boundaries to keep in mind
- Frida is the userspace ERTL mechanism; libbpf is used by the daemon and
  tests, not by the ERTL-loaded agent.
- Runtime state crosses process boundaries through BPF maps, the arena and
  Valkey keys with the `bncl:` prefix.
- The daemon keeps its BPF pins on shutdown so a restart recovers state.

## Don’t forget
- Do not edit `doc/architecture.md`.
- Re-run `dev/setup.sh` after changing `dev/Dockerfile`; nothing else
  keeps the mirror in step. Touch `dev/ide_shims/` only when working without
  docker.
- Check CLAUDE.md for added instructions
