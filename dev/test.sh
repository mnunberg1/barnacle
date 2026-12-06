#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
#
# test.sh - run the test suite in the container, from the host.
#
# Two suites, because the Makefile has two:
#
#   make check   the userspace unit tests; no kernel, no root.
#   make test    the above plus a load test of the BPF objects (root).
#
# Usage:
#   dev/test.sh                 make check
#   dev/test.sh --privileged    make test, including the BPF tests
#   dev/test.sh -- -j8          anything after -- goes to make
#
# The binaries are built first if they are missing; make decides that, not
# this script.

set -u

. "$(dirname "$0")/common.sh"

TARGET=check

while [ "$#" -gt 0 ]; do
    case "$1" in
    --privileged) TARGET=test ;;
    --)
        shift
        break
        ;;
    -h | --help)
        sed -n '3,17p' "$0" | sed -e 's/^# //' -e 's/^#$//'
        exit 0
        ;;
    *)
        echo "unknown option: $1" >&2
        exit 2
        ;;
    esac
    shift
done

dev_exec make "$TARGET" "$@"
