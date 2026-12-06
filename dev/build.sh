#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
#
# build.sh - build barnacle in the container, from the host.
#
# The Makefile only runs on Linux, and this tree is usually edited on a mac.
# This is `make` with the container in front of it, and nothing else: every
# argument goes straight through.
#
# Usage:
#   dev/build.sh              make all
#   dev/build.sh check        make check
#   dev/build.sh -j8          make all -j8
#   dev/build.sh clean all    make clean all
#
# Output lands in build/ on the host.

set -u

. "$(dirname "$0")/common.sh"

if [ "$#" -eq 0 ]; then
    set -- all
fi

case "${1:-}" in
-h | --help)
    sed -n '3,17p' "$0" | sed -e 's/^# //' -e 's/^#$//'
    exit 0
    ;;
esac

dev_exec make "$@"
