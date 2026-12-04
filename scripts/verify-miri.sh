#!/usr/bin/env bash
# Miri gate: run every host unit test of `hal` and `kernel` under Miri's
# undefined-behavior interpreter (Stacked Borrows, alignment, data races,
# uninitialized reads, leaks) with strict provenance.
#
# Heavy: run on the cloud runner, never the laptop:
#   scripts/cloud-qemu.sh --mem64 scripts/verify-miri.sh
#
# Plain cargo (not justrust): Miri is a cargo subcommand on a pinned nightly
# that justrust does not drive.
#
# Tests that cannot run under Miri (and why) are listed in
# scripts/miri-skip.txt as `<crate> <test-name-filter>  # reason`; every
# entry is an explicit, documented exclusion, never a silenced UB report.
# Env: MIRI_TOOLCHAIN, MIRI_CRATES ("hal kernel"), MIRI_EXTRA_FLAGS.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
[[ "${1:-}" == --discover ]] && MIRI_DISCOVER=1

TC="${MIRI_TOOLCHAIN:-nightly-2026-10-08}"
if ! rustup run "$TC" cargo miri --version >/dev/null 2>&1; then
  rustup toolchain install "$TC" --profile minimal --component miri,rust-src
fi
cargo +"$TC" miri setup >/dev/null

export MIRIFLAGS="-Zmiri-strict-provenance ${MIRI_EXTRA_FLAGS:-}"
rc=0
for crate in ${MIRI_CRATES:-hal kernel}; do
  skips=()
  while read -r c filt _; do
    [[ -z "$c" || "$c" == \#* ]] && continue
    [[ "$c" == "$crate" ]] && skips+=(--skip "$filt")
  done < scripts/miri-skip.txt
  # MIRI_DISCOVER=1: a test hitting a Miri *unsupported operation* (inline
  # asm, foreign fn) aborts the whole binary, hiding every later test. In
  # discovery mode such tests are skipped and printed as miri-skip.txt lines
  # to review; real UB reports still fail.
  for attempt in $(seq 1 "${MIRI_DISCOVER_MAX:-60}"); do
    echo "=== miri: $crate (MIRIFLAGS=$MIRIFLAGS, ${#skips[@]} skip args) ==="
    log="$(mktemp)"
    if cargo +"$TC" miri test -p "$crate" --lib -- "${skips[@]}" 2>&1 | tee "$log"; [[ ${PIPESTATUS[0]} == 0 ]]; then
      break
    fi
    t="$(sed -n 's/^test \([^ ]*\) \.\.\. error: unsupported operation.*/\1/p' "$log" | head -1)"
    if [[ "${MIRI_DISCOVER:-0}" == 1 && -n "$t" ]] && ! grep -q "Undefined Behavior" "$log"; then
      echo "MIRI-SKIP-CANDIDATE: $crate $t  # $(grep -m1 -o 'unsupported operation: .*' "$log")"
      skips+=(--skip "$t")
      continue
    fi
    echo "FAIL: miri $crate" >&2
    rc=1
    break
  done
done
[[ $rc == 0 ]] && echo "OK: miri clean on ${MIRI_CRATES:-hal kernel}"
exit $rc
