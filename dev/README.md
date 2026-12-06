# dev

Host-side helpers. Nothing here is part of barnacle; it is how a mac drives
the Linux toolchain that is.

Barnacle builds on Linux and nowhere else — eBPF, libbpf, the frida devkits,
`/sys/kernel/btf`. The toolchain image (`dev/Dockerfile`) has all of
it, the repo is bind-mounted there at `/workspace`, and these scripts put that
container behind the commands you would otherwise type.

## Start here

    dev/setup.sh

Once per machine, and again after `dev/Dockerfile` changes. Idempotent.
It does three things:

1. Runs `dev/sysroot.sh` — generates `build/vmlinux.h` and
   `build/kagent.skel.h` in the container, then mirrors the container's own
   headers into `dev/ide_sysroot/` and writes a CMake toolchain file beside them.
2. Clears stale CMake caches, because cmake will not switch toolchains inside
   a cache that another compiler configured.
3. Installs CLion's External Tools (`Barnacle > Build / Clean / Check`) and the
   `barnacle (container)` build target, so Cmd-F9 builds in the container.

Then restart CLion and reload the CMake project. `CMakeLists.txt` finds
`dev/ide_sysroot/toolchain.cmake` on its own, so there is no CLion toolchain,
profile or generation option to set.

## The scripts

| | |
|---|---|
| `setup.sh` | everything above, in order |
| `sysroot.sh` | the header mirror alone |
| `build.sh` | `make` in the container — every argument passes through |
| `test.sh` | `make check`; `--privileged` for `make test` |
| `shell.sh` | a shell in the container, at the repo |
| `common.sh` | the shared docker plumbing; sourced, not run |

All of them run in a throwaway `docker run --rm` of that image. Build output
lands in `build/` on the host, through the bind mount.

## The mirror, and why it replaces `dev/ide_shims/`

`dev/ide_shims/` exists because `<linux/bpf.h>`, `<bpf/libbpf.h>`, `<sys/epoll.h>`
and `<frida-gum.h>` are not on a workstation. They are all in the container,
so `dev/sysroot.sh` copies them out — real headers beat hand-written
stand-ins, whose structs are truncated to the fields this code happens to read
and which have no skeleton headers at all.

Every directory is asked of the container's own compilers rather than guessed
— `gcc -dumpmachine` for the triple, `gcc`/`g++ -v` for their include search
paths — so a Debian or frida bump needs no edit. What lands in `dev/ide_sysroot/`:

| Copied | Covers |
|---|---|
| `/usr/include` | glibc, `linux/*`, `bpf/*`, `asm/*`, `elf.h`, `sys/epoll.h`, libstdc++ 14, gtest, gmock |
| `/usr/lib/gcc/<triple>/14/include`, `/usr/local/include` | the rest of the search path |
| `/opt/frida/frida-{gum,core}.h` | the two headers `dev/ide_shims/` deliberately does not fake |

Not copied: `libfrida-core.a` and `libfrida-gum.a`, 364 MB of archive no parse
needs; and the container's own compiler builtins, since `stddef.h` and friends
have to come from the clang doing the parsing, not from clang-19 in Debian.

Two headers are generated rather than copied. `build/vmlinux.h` comes from the
running kernel's BTF and `build/kagent.skel.h` from a compiled `.bpf.o`, so
`dev/sysroot.sh` runs `make build/kagent.skel.h` in the container first and
picks them up through the bind mount. `make clean` removes them, and
`CMakeLists.txt` warns when they are missing — re-run `dev/sysroot.sh`.

## What CMake does with it

`CMakeLists.txt` has two off-Linux modes and picks between them by whether
`dev/ide_sysroot/toolchain.cmake` exists:

| | |
|---|---|
| mirror present | `CMAKE_SYSTEM_NAME Linux`, the container's headers, every source in the tree configured — including `src/ertl/`, `src/daemon/` and the `.bpf.c` files, which shim mode cannot parse at all |
| mirror absent | `dev/ide_shims/`, as before. No docker needed, and the pure-userspace gtest executables still build and run natively |

The two never mix. `target_include_directories` is `-I`, which clang searches
ahead of every `-isystem`, so a shim on the path shadows the real header of
the same name wherever it is added — `dev/ide_shims/sys/syscall.h` declaring four
`SYS_*` numbers is enough to stop libstdc++'s `<atomic>` finding `SYS_futex`.

In mirror mode the gtest executables are not configured, because the mirror
has headers and no libraries. The test sources are still compiled as a
parse-only target, so `tests/` stays in the code model; run them with
`dev/test.sh`.

## Using the flags without CMake

`dev/sysroot.sh` also writes three clang response files, one flag per line:

    clang++ @dev/ide_sysroot/flags-cxx.txt -std=c++20 -Isrc -Ibuild -fsyntax-only src/daemon/daemon.cpp
    clang   @dev/ide_sysroot/flags-c.txt   -std=gnu11 -Isrc -Ibuild -fsyntax-only src/ertl/attach.c
    clang   @dev/ide_sysroot/flags-bpf.txt            -Isrc -Ibuild -fsyntax-only src/kagent/kagent.bpf.c

For clangd, `cmake-build-debug/compile_commands.json` is already right. By
hand:

    { cat dev/ide_sysroot/flags-cxx.txt; printf -- '-std=c++20\n-Isrc\n-Ibuild\n'; } > compile_flags.txt

### `-nostdinc`, and why the flags restate the whole search path

Left to itself, clang pointed at a foreign sysroot runs its
gcc-installation probe, which wants `crt*.o` and `libstdc++.so` sitting next
to the headers. Neither is copied, the probe fails, and `<string>` stops
resolving. So `-nostdinc` turns the search off and the flag files name every
directory outright.

## What none of this does

Parse and diagnose only — no linking. Apple clang will not produce or link
ELF, and the mirror has no libraries to link against. Binaries come from
`make` in the container. The mirror lives on disk, so the code model stays
correct with the stack down; only building needs it up.
