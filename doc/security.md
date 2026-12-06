# Barnacle Security Specification

> NOTE: Unlike the other documents in this folder, which are prescriptive,
> this document is descriptive and explains Barnacle from a security
> perspective.


Barnacle uses established technologies in new and innovative ways, but this does
not mean that it poses any additional security risks. In fact, compared to other
applications in its class, Barnacle is actually quite limited in its scope.

Barnacle utilizes the following technologies in the following ways:

### eBPF (`CAP_BPF`)

- **Process discovery (requires `hostPID`)**:
  Finds processes which match the configuration and checks for outgoing
  MySQL connections. It then attaches to these processes

- **Socket splicing (uses `CAP_NET_ADMIN`)**:
  A client process' outbound MySQL socket is temporarily rerouted to a local
  socket owned by the Barnacle daemon. This socket receives the response from
  the valkey cache. Once the cache response arrives, the original routing
  to the MySQL server is restored.

- **Cleanup and sentinel (uses `CAP_PERFMON`, `hostPID`)**:
  Hooks on (internal) socket closes and (attached) process exit notifications
  in order to free any resources created by the Barnacle subsystem, such as
  memory and shared Barnacle locks

- **Shared memory**:
  Shared memory is used by all components of the Barnacle system to coordinate
  resource allocation and propagate configuration. The shared memory region
  does not (by default) contain any MySQL data or passwords or cryptography
  keys.

- **System Call Hooks (uses `CAP_NET_ADMIN`)**:
  agents register and communicate with the BPF-level Barnacle components
  through private socket options via `getsockopt` and `setsockopt`. These
  private options do not on their own control any data. Additionally, they
  can only be called by programs that Barnacle is already attached to, and
  are unusable by unrelated or rogue processes.
  
  Additionally, system calls such as `send`, `recv`, `connect`, `socket`,
  and `close` are traced -- but the tracing only affects sockets that are
  connected to MySQL and are specifically selected by the configuration.
  

- **Restart survival via `bpffs`**:
  Barnacle state is kept under `/sys/fs/bpf/barnacle`, so a restarted daemon
  can reconnect to previously-connected processes

### Process Modification (`CAP_SYS_PTRACE`)

- Loads the agent runtime into a running client process, avoiding the need of
  an application restart or the changing of client command line arguments or
  environment variables.

- The agent runtime is only loaded into processes that match the configuration

- **`pidfd_`, `process_vm_` (`CAP_SYS_PTRACE`, `hostPID`)**:
  These routines are used to create an initial point of entry for the
  runtime loading. They read and write 4 bytes in the target process, and are
  not used beyond this. Using this mechanism, we avoid the need for a common
  filesystem path or socket address that would be shared between the Barnacle
  daemon and the loaded agent.

- **Enable/disable**: the daemon sets a flag in the agent's memory to turn
  interception on or off (`detach`).

### procfs (`CAP_DAC_READ_SEARCH`)

- Reads a process's command line, executable and open sockets to decide
  whether to attach to it.
- Reads the host name for `status`.
- Reads the target's `/proc/<pid>/auxv` and memory maps while loading the
  agent runtime. These files are readable only by the process's owner, so
  attaching to a process owned by another user (e.g. an application running
  as `nobody`) needs `CAP_DAC_READ_SEARCH`. It grants reading, not writing,
  and is not needed for processes owned by the daemon's own user.

### `LD_PRELOAD` (alternative to ERTL)

> NOT IMPLEMENTED YET. Would eliminate some but not all privileges


## Comparison with other eBPF products

Settings are those of each product's default Helm chart or manifest.

- `privileged` grants every capability and device.
- Barnacle can also run with `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE` and
  `CAP_DAC_READ_SEARCH` instead, since `CAP_SYS_ADMIN` covers its other
  capabilities.

| Product | Capabilities | Host namespaces | Scope | bpffs |
|---|---|---|---|---|
| **Barnacle** | `BPF`, `PERFMON`, `NET_ADMIN`, `SYS_PTRACE`, `DAC_READ_SEARCH` | PID | MySQL sockets of processes matching the configuration | Recommended |
| Cilium | `SYS_ADMIN` (`BPF`, `PERFMON`, ...), `NET_ADMIN`, `NET_RAW`, `SYS_MODULE`, `SYS_RESOURCE`, `IPC_LOCK`, `KILL`, `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETUID`, `SETGID`, `SYS_CHROOT`, `SYS_PTRACE` | Network | All traffic on every interface and cgroup of the node | Required |
| Tetragon | `SYS_ADMIN` (`BPF`, `PERFMON`, ...), `SYS_PTRACE`, `SYS_RESOURCE`, `DAC_OVERRIDE` | Network; host `/proc` | All processes; can kill processes and override syscalls | Required |
| Datadog system-probe | `SYS_ADMIN` (`BPF`, `PERFMON`, ...), `SYS_PTRACE`, `SYS_RESOURCE`, `NET_ADMIN`, `NET_RAW`, `NET_BROADCAST`, `IPC_LOCK`, `CHOWN`, `DAC_READ_SEARCH` | PID (feature dependent) | All processes, including decrypted TLS payloads | No |
| Falco | `privileged`; opt-in least-privileged mode: `BPF`, `PERFMON`, `SYS_RESOURCE`, `SYS_PTRACE` | Host `/proc` | Every syscall on the node | No |
| Pixie | `privileged` | PID, network | All processes, including decrypted TLS and MySQL payloads | No |
| Grafana Beyla | `privileged`; opt-in reduced mode | PID, network | Processes matching its discovery rules; writes trace context into their memory | No |

- Falco's opt-in least-privileged mode is the closest: it swaps `NET_ADMIN`
  and `DAC_READ_SEARCH` for `SYS_RESOURCE`.
- Barnacle does not use the host network namespace.
- Cilium and Tetragon mount bpffs on the host. Barnacle uses it only for
  restart survival; without it, processes attached by a previous daemon
  cannot reconnect to a new one.

## Container Security Profiles

| Mechanism | Effect on Barnacle | Required setting |
|---|---|---|
| Seccomp `RuntimeDefault` | Allows `bpf`, `perf_event_open`, `ptrace`, `process_vm_readv`/`writev` and `pidfd_getfd` once the matching capability is granted | None |
| AppArmor runtime default profile | Denies ptrace across profiles, including the host's PID 1 | `appArmorProfile: Unconfined` (as Cilium, Tetragon, Datadog) |
| SELinux `container_t` | Separates containers by MCS label, denying access to other containers' processes | `seLinuxOptions.type: spc_t` (as Cilium, Datadog) |

## Alerts from Intrusion Detection Tools

Intrusion detection tools on the node (Falco, Tetragon, Datadog Workload
Protection) watch syscalls for unusual patters. So Barnacle's agent loading
may trigger warnings on these tools. For example, with Falco:

| Rule | Default | Triggered by | Allowlist |
|---|---|---|---|
| `PTRACE attached to process` | Enabled | Agent ERTL | `bncl-daemon` in `known_ptrace_binaries` |
| `BPF Program Not Profiled` | Disabled (incubating) | Daemon start | `bncl-daemon` in `bpf_profiled_binaries` |



With Falco at least, it is possible to submit a Barnacle exclusion to their
[official repository](https://github.com/falcosecurity/rules)

## Security Requirements for other components


### Runtime Loading Mode (default)

**NONE.**

Barnacle requires no special permissions to be granted to target
applications. This is by design.

### LD_PRELOAD Mode (Not Yet Implemented)

A shared filesystem and/or TCP socket access between the Barnacle daemon and
any client application container.