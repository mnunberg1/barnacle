#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
#
# sysroot.sh - mirror the container's Linux headers onto this mac.
#
# dev/ide_shims/ exists because <linux/bpf.h>, <bpf/libbpf.h>, <sys/epoll.h> and
# <frida-gum.h> are not on a workstation. They are all in the controller
# container. This copies them out, so an editor parses the tree against the
# real headers instead of hand-written stand-ins.
#
# Writes, all gitignored:
#   dev/ide_sysroot/                  the headers, at the paths the container has them
#   dev/ide_sysroot/flags-c.txt       clang flags that use them, one per line
#   dev/ide_sysroot/flags-cxx.txt
#   dev/ide_sysroot/flags-bpf.txt
#   dev/ide_sysroot/toolchain.cmake   picked up by CMakeLists.txt on its own
#
# Also runs `make build/kagent.skel.h` in the container: vmlinux.h and the
# skeleton are generated rather than copied.
#
# Nothing here links. Binaries still come from `make` in the container; this
# is the code model only.
#
# Usage: dev/sysroot.sh

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

SYSROOT=$DEV_ROOT/dev/ide_sysroot

case "${1:-}" in
-h | --help)
    sed -n '3,25p' "$0" | sed -e 's/^# //' -e 's/^#$//'
    exit 0
    ;;
esac

# [AISLOP]: The parse happens with THIS clang, so its own builtin headers are
# the ones that have to be on the path -- stddef.h and friends ship with a
# compiler and are version-matched to it, and the container's clang-19 set
# would be the wrong ones for whatever is installed here. Resolved to an
# absolute path and written into the flag files and the toolchain file, so
# all three name one compiler however PATH changes later.
HOSTCC=$(command -v clang) || { echo "no clang on PATH" >&2; exit 1; }
HOSTCXX=$(command -v clang++) || { echo "no clang++ on PATH" >&2; exit 1; }
hostres=$("$HOSTCC" -print-resource-dir)/include

# [AISLOP]: build/vmlinux.h comes from the running kernel's BTF and
# build/kagent.skel.h from a compiled .bpf.o, so neither can be copied out of
# an image -- they have to be generated. The container writes them through the
# bind mount, which puts them on this host already real, and makes this the
# one part of the mirror that is a build rather than a copy. Cheap: bpftool
# dumps BTF and compiles one .bpf.c, and nothing links.
dev_say "generating build/vmlinux.h and build/kagent.skel.h"
dev_exec make build/kagent.skel.h build/monitor.skel.h

# Every directory is asked of the container's own compilers rather than
# spelled out here, so a Debian or frida bump needs no edit to this file.
PROBE=$(cat <<'EOF'
srch() {
    "$1" -E -x "$2" - -v </dev/null 2>&1 |
        sed -n '/search starts here/,/End of search list/p' |
        sed -e '1d' -e '$d' -e 's/^ //'
}

echo "triple $(gcc -dumpmachine)"
echo "builtin $(gcc -print-file-name=include)"

srch gcc c | while read -r d; do
    [ -d "$d" ] && echo "c $d"
done
srch g++ c++ | while read -r d; do
    [ -d "$d" ] && echo "cxx $d"
done

for f in /opt/frida/frida-gum.h /opt/frida/frida-core.h; do
    [ -f "$f" ] && echo "frida $f"
done
EOF
)

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
probe=$TMP/probe

dev_say "asking the container where its headers are"
dev_exec sh -c "$PROBE" >"$probe"
field() { awk -v k="$1" '$1 == k { print $2 }' "$probe"; }

triple=$(field triple)
builtin=$(field builtin)
[ -n "$triple" ] || { echo "probe failed" >&2; exit 1; }

# [AISLOP]: The search paths nest -- /usr/include/aarch64-linux-gnu and
# /usr/include/c++/14 both sit under /usr/include. Handing tar a path and its
# own parent copies those files twice, and the second copy arrives as a
# hardlink to itself, which bsdtar rejects. Only the shallowest paths are
# copied; the nested ones still exist inside the tree, and the flags files
# still name them.
prune() {
    local keep="" p k skip
    while read -r p; do
        skip=0
        for k in $keep; do
            case "$p" in "$k"/*)
                skip=1
                break
                ;;
            esac
        done
        if [ "$skip" = 0 ]; then
            keep="$keep $p"
            echo "$p"
        fi
    done
}

# The copy list: the search paths and the two frida headers -- not
# /opt/frida wholesale, which is a 364 MB archive, and not the container's
# own compiler builtins, which this host's clang supplies itself.
{
    field c
    field cxx
    field frida
} | sed 's#^/##' | sort -u | prune >"$TMP/paths"

paths=()
while read -r p; do paths+=("$p"); done <"$TMP/paths"

dev_say "copying ${#paths[@]} paths out of the container"
rm -rf "$SYSROOT"
mkdir -p "$SYSROOT"
# [AISLOP]: -h, so symlinks arrive as the files they point at. Debian trixie
# keeps the kernel uapi headers in /usr/lib/linux/uapi/<arch>/ and fills
# /usr/include/<triple>/asm with symlinks into it -- a directory no compiler
# names, so it is not in the list above and the links would all dangle.
# Dereferencing costs some duplication and needs no second list to keep in
# step with whatever layout Debian picks next.
dev_exec tar -ch -C / "${paths[@]}" | tar -x -C "$SYSROOT"

# [AISLOP]: -nostdinc, then the search path restated in full. Letting clang
# find its own way into a foreign sysroot means its gcc-installation probe,
# which wants crt*.o and libstdc++.so next to the headers -- neither is
# copied, so the probe fails and <string> stops resolving. Stating the list
# is what makes this deterministic. gcc's builtin include directory is the
# one entry not taken from the container: this clang's own resource dir
# stands in its place, at its real path outside the mirror.
flags() {
    local out=$1 kind=$2
    {
        echo "--target=$triple"
        echo "--sysroot=$SYSROOT"
        echo "-nostdinc"
        field "$kind" | while read -r d; do
            if [ "$d" = "$builtin" ]; then
                echo "-isystem $hostres"
            else
                echo "-isystem $SYSROOT$d"
            fi
        done
        if [ -n "$(field frida)" ]; then
            echo "-isystem $SYSROOT/opt/frida"
        fi
    } >"$out"
}

flags "$SYSROOT/flags-c.txt" c
flags "$SYSROOT/flags-cxx.txt" cxx

# src/kagent/kagent.bpf.c, a BPF program in the tree. Same headers,
# with the target and the arch define the Makefile gives it.
bpfarch=$(echo "${triple%%-*}" | sed 's/x86_64/x86/; s/aarch64/arm64/')
{
    echo "--target=bpf"
    echo "-D__TARGET_ARCH_$bpfarch"
    echo "-nostdinc"
    grep '^-isystem' "$SYSROOT/flags-c.txt"
} >"$SYSROOT/flags-bpf.txt"

# [AISLOP]: toolchain.cmake, which CMakeLists.txt picks up by itself when it
# finds it -- so a mirror is the whole of the setup and CLion needs no
# profile, no toolchain entry and no generation options. CMAKE_SYSTEM_NAME
# stops cmake adding -isysroot and -mmacosx-version-min, which a Linux target
# has no use for. The compiler checks are turned off because they link a test
# binary, and there is no Linux linker here.
cmake_flags() {
    grep -v -e '^--target=' -e '^--sysroot=' "$1" | tr '\n' ' ' | sed 's/ $//'
}

cat >"$SYSROOT/toolchain.cmake" <<EOF
# Generated by dev/sysroot.sh -- do not edit.

set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR ${triple%%-*})
set(CMAKE_SYSROOT $SYSROOT)

set(CMAKE_C_COMPILER $HOSTCC)
set(CMAKE_CXX_COMPILER $HOSTCXX)
set(CMAKE_C_COMPILER_TARGET $triple)
set(CMAKE_CXX_COMPILER_TARGET $triple)

set(CMAKE_C_COMPILER_WORKS TRUE)
set(CMAKE_CXX_COMPILER_WORKS TRUE)
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)

set(CMAKE_C_FLAGS_INIT "$(cmake_flags "$SYSROOT/flags-c.txt")")
set(CMAKE_CXX_FLAGS_INIT "$(cmake_flags "$SYSROOT/flags-cxx.txt")")

set(BNCL_SYSROOT $SYSROOT)
set(BNCL_BPF_FLAGS --target=bpf -D__TARGET_ARCH_$bpfarch)
EOF

dev_say "done: dev/ide_sysroot ($(du -sh "$SYSROOT" | cut -f1))"
printf 'parse a file against it:\n'
printf '  clang++ @dev/ide_sysroot/flags-cxx.txt -Isrc -Ibuild -fsyntax-only src/daemon/daemon.cpp\n'
