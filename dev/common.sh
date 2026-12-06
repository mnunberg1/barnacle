#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
#
# common.sh - the docker plumbing the dev/ scripts share.
#
# The toolchain image is dev/Dockerfile: clang, libbpf, bpftool, gtest, lemon,
# libvalkey and the frida devkits. k8s_demo/barnacle/Dockerfile builds on the
# same image.
#
# Every command runs in a throwaway `docker run --rm` with the repo
# bind-mounted at /workspace, so build/ lands on the host.
#
# Not meant to be run directly; the other scripts source it.

set -u

DEV_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd) || exit 1
DEV_IMAGE=barnacle-ctl
DEV_DOCKERFILE=$DEV_ROOT/dev/Dockerfile

DEV_PATH=/workspace/build:/opt/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

dev_say() { printf '\n== %s\n' "$1"; }

dev_build_image() {
    docker image inspect "$DEV_IMAGE" >/dev/null 2>&1 && return 0
    dev_say "building the $DEV_IMAGE image (first run only)"
    docker build -t "$DEV_IMAGE" -f "$DEV_DOCKERFILE" "$(dirname "$DEV_DOCKERFILE")"
}

# dev_exec <command...> -- run a command in the toolchain container, at the
# repo. Privileged, with /sys mounted: generating vmlinux.h reads
# /sys/kernel/btf/vmlinux.
dev_exec() {
    local tty=()
    [ -t 0 ] && [ -t 1 ] && tty=(-it)

    dev_build_image || return 1
    docker run --rm "${tty[@]}" \
        --privileged \
        -v "$DEV_ROOT:/workspace" \
        -v /sys/kernel/debug:/sys/kernel/debug \
        -v /sys/fs/bpf:/sys/fs/bpf \
        -w /workspace \
        -e "PATH=$DEV_PATH" \
        "$DEV_IMAGE" "$@"
}
