#!/usr/bin/env bash
# Run selected Kani harnesses of one crate, e.g. on the --mem64 runner:
#   RK_IMAGE=rk-kani scripts/cloud-qemu.sh --mem64 scripts/kani-harness.sh kernel prove_filedata_clone_write_isolated
set -euo pipefail
crate=$1; shift
args=()
for h in "$@"; do args+=(--harness "$h"); done
jobs=()
[ -z "${KANI_JOBS:-}" ] || jobs=(-j "$KANI_JOBS")
cargo kani -p "$crate" --lib --output-format terse -Z stubbing "${jobs[@]}" "${args[@]}"
