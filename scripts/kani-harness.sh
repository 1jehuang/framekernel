#!/usr/bin/env bash
# Run selected Kani harnesses of one crate (no justrust needed; for cloud-qemu --mem64 rk-kani).
# usage: scripts/kani-harness.sh <crate> <harness>...
set -euo pipefail
cd "$(dirname "$0")/.."
crate=$1; shift
args=()
for h in "$@"; do args+=(--harness "$h"); done
time cargo kani -p "$crate" --lib --output-format terse "${args[@]}"
