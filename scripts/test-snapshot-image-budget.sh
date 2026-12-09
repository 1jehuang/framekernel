#!/bin/sh
# Host replay of the same C gate used after the guest's authenticated import.
set -eu
cd "$(dirname "$0")/.."
bin=$(mktemp "${TMPDIR:-/tmp}/snapshot-budget.XXXXXX")
trap 'rm -f "$bin"' EXIT
${CC:-cc} -std=c11 -O2 -Wall -Wextra -Werror -Icrates/usertest scripts/test-snapshot-image-budget.c -o "$bin"
"$bin"
