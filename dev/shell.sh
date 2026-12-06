#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
#
# shell.sh - a shell in the container, at the repo.
#
# For everything the other two scripts do not cover: running one test binary,
# reading a core file, poking at bpftool, or typing `barnacle` by hand.
#
# A throwaway container that goes away when the shell exits -- the repo is
# mounted, so edits and build output survive; nothing else does.
#
# Usage:
#   dev/shell.sh                  interactive bash
#   dev/shell.sh bpftool map show run one command and exit

set -u

. "$(dirname "$0")/common.sh"

case "${1:-}" in
-h | --help)
    sed -n '3,16p' "$0" | sed -e 's/^# //' -e 's/^#$//'
    exit 0
    ;;
esac

if [ "$#" -eq 0 ]; then
    set -- bash
fi

dev_exec "$@"
