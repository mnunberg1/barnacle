# Barnacle Compatibility

> NOTE: Like `security.md`, this document is descriptive. It lists what the
> current code needs from the host, the kernel and the processes it attaches
> to.

## Summary

| | Minimum |
|---|---|
| OS | Linux |
| Kernel | 6.10 (developed against 6.12) |
| Architecture | `x86_64`, or `arm64` with LSE atomics (ARMv8.1+) |

## Kernel

### Version

| Feature | Used for | Since | Released | First in |
|---|---|---|---|---|
| `BPF_MAP_TYPE_ARENA`, `mmap` of the arena | shared memory between kernel, daemon and agents | 6.9 | 2024 | Ubuntu 24.04 HWE, Debian 13, RHEL 10 |
| arena on the arm64 JIT; atomics on arena memory (x86_64, arm64 LSE) | statement refcounts released from BPF | 6.10 | 2024 | Ubuntu 24.04 HWE, Debian 13, RHEL 10 |
| `tp_btf`, `fentry` | process exec/exit, `tcp_connect` monitoring | 5.5 (x86_64), 6.0 (arm64) | 2020, 2022 | Ubuntu 22.04, Debian 11, RHEL 9 (arm64: Ubuntu 24.04, Debian 12, RHEL 10) |
| `bpf_get_current_task_btf` | pid namespace translation | 5.11 | 2021 | Ubuntu 22.04, Debian 12, RHEL 9 |
| `cgroup/sock_release` | crash cleanup | 5.9 | 2020 | Ubuntu 22.04, Debian 11, RHEL 9 |
| `BPF_MAP_TYPE_RINGBUF` | kernel to daemon queues | 5.8 | 2020 | Ubuntu 22.04, Debian 11, RHEL 9 |
| `CAP_BPF`, `CAP_PERFMON` | privilege split | 5.8 | 2020 | Ubuntu 22.04, Debian 11, RHEL 9 |
| `pidfd_getfd` | control channel handoff | 5.6 | 2020 | Ubuntu 22.04, Debian 11, RHEL 9 |
| `pidfd_open` | | 5.3 | 2019 | Ubuntu 20.04, Debian 11, RHEL 9 |
| `cgroup/getsockopt`, `cgroup/setsockopt` | agent registration, `SO_BNCL_UNSPLICE` | 5.3 | 2019 | Ubuntu 20.04, Debian 11, RHEL 9 |
| `BPF_MAP_TYPE_SK_STORAGE` | per-socket splice state | 5.2 | 2019 | Ubuntu 20.04, Debian 11, RHEL 9 |
| `sockops`, `sk_msg`, `BPF_MAP_TYPE_SOCKMAP` | DPipe splicing, daemon socket close | 4.17 | 2018 | Ubuntu 20.04, Debian 10, RHEL 8 |

"First in" lists the first release of each distribution whose kernel is at
least that version. "HWE" is Ubuntu's hardware-enablement kernel (24.04.2 and
later). RHEL backports BPF features, so older RHEL kernels may already have
some of them.

### Configuration

- `CONFIG_BPF_SYSCALL`
- `CONFIG_BPF_JIT`, with the JIT enabled (arena programs do not run in the
  interpreter)
- `CONFIG_DEBUG_INFO_BTF` (`/sys/kernel/btf/vmlinux`, for CO-RE, `tp_btf` and
  `fentry`)
- `CONFIG_CGROUP_BPF`
- `CONFIG_NET_SOCK_MSG`
- `CONFIG_FUNCTION_TRACER` (`fentry` attach points)
- arm64: `CONFIG_ARM64_VA_BITS` of 48 or more. The arena is mapped at a fixed
  address (`BNCL_ARENA_VA`, 16 TiB) in the daemon and in every attached
  process; 39- and 42-bit address spaces do not reach it.
- Yama `kernel.yama.ptrace_scope` below 3. ERTL uses `ptrace`.

## Host

- cgroup v2 mounted at `/sys/fs/cgroup` of the host's mount namespace (the
  daemon reads it through `/proc/1/root`). The socket programs attach at its
  root.
- bpffs mounted at `/sys/fs/bpf`. The daemon pins its maps and links under
  `/sys/fs/bpf/barnacle` and does not load without it.
- The daemon must see client processes in its own pid namespace; processes it
  cannot see are not attached.

## Client processes

- Dynamically linked against glibc. The agent links libc dynamically and
  everything else statically, so the target's glibc must be at least as new
  as the one the agent was built against. musl (e.g. Alpine) and statically
  linked binaries (e.g. Go) are not supported.
- Plain TCP: MySQL traffic through libc `send`, `recv`, `connect` and `close`.
- TLS: OpenSSL loaded as `libssl.so.3` or `libssl.so`; `SSL_read`,
  `SSL_read_ex`, `SSL_write`, `SSL_write_ex` are hooked. TLS libraries that
  are statically linked, or are not OpenSSL, are not intercepted.
- The client needs no capabilities, mounts or configuration of its own.
- The address range at `BNCL_ARENA_VA` must be free in the client.

## Daemon runtime

| Library | Notes | Source | Size |
|---|---|---|---|
| libbpf | with arena support | [libbpf/libbpf](https://github.com/libbpf/libbpf) | 2 MB |
| libelf | libbpf dependency | [elfutils](https://sourceware.org/git/?p=elfutils.git) (not on GitHub) | |
| zlib | libbpf dependency | [madler/zlib](https://github.com/madler/zlib) | 1.6 MB |
| libvalkey | 0.5.0, built without TLS | [valkey-io/libvalkey](https://github.com/valkey-io/libvalkey) | 1 MB |
| libevent | | [libevent/libevent](https://github.com/libevent/libevent) | 2.6 MB |
| yaml-cpp | | [jbeder/yaml-cpp](https://github.com/jbeder/yaml-cpp) | 4 MB |

The `barnacle` command line needs Python 3 (standard library only).

## Building

Builds run on Linux only; `dev/Dockerfile` (Debian trixie) is the reference
environment.

### Compilers

| Compiler | Version | Notes |
|---|---|---|
| clang/LLVM | 19+ | BPF programs; `addr_space_cast` for `__arena` pointers; BPF target `-mcpu=v3` |
| gcc/g++ | 13+ (C++20 with `std::format`) | daemon, agent, ERTL |

### Tools and libraries

| Tool | Version | Notes | Source | Size |
|---|---|---|---|---|
| bpftool | 7.5 (reference image) | `vmlinux.h` from the running kernel's BTF, skeletons | [libbpf/bpftool](https://github.com/libbpf/bpftool) | 1 MB |
| frida-gum, frida-core devkits | 17.2.11 | `x86_64` or `arm64` | [frida/frida-gum](https://github.com/frida/frida-gum), [frida/frida-core](https://github.com/frida/frida-core) | 8 MB, 4.4 MB |
| lemon | | SQL grammar | [sqlite/sqlite](https://github.com/sqlite/sqlite) (`tool/lemon.c`) | 180 KB |
| GoogleTest | | `make check` | [google/googletest](https://github.com/google/googletest) | 3 MB |

Size is the approximate amount of C, C++, Vala and assembly source in each
repository, as reported by GitHub.

`make test` loads the BPF objects and needs root on a kernel meeting the
requirements above.
