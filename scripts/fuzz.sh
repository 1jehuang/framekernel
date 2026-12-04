#!/usr/bin/env bash
# P3.1 bounded cargo-fuzz run of the kernel parser targets (cloud runner only:
#   scripts/cloud-qemu.sh --dirty scripts/fuzz.sh [secs-per-target] [target...]).
# Crashing inputs are copied to $JOB_OUT/fuzz-artifacts; exit non-zero on a crash.
set -uo pipefail
cd "$(dirname "$0")/../crates/kernel/fuzz"
SECS=${1:-300}; shift || true
TARGETS=("$@"); [[ ${#TARGETS[@]} -eq 0 ]] && TARGETS=(elf tar snapshot_image rk_index dispatch)
command -v rustup >/dev/null && rustup toolchain list | grep -q nightly || rustup toolchain install nightly --profile minimal
# The runner's ~/.cargo may be read-only: install into a writable job-local root.
FUZZ_ROOT="${CARGO_FUZZ_ROOT:-${TMPDIR:-/tmp}/rk-cargo-fuzz}"
export PATH="$FUZZ_ROOT/bin:$PATH"
cargo +nightly fuzz --version >/dev/null 2>&1 || cargo +nightly install cargo-fuzz --locked --root "$FUZZ_ROOT"
fail=0
for t in "${TARGETS[@]}"; do
  echo "=== fuzz $t for ${SECS}s"
  if ! cargo +nightly fuzz run "$t" -- -max_total_time="$SECS" -rss_limit_mb=4096 -max_len=65536 -timeout=${FUZZ_TIMEOUT:-10} ${FUZZ_EXTRA:-}; then
    echo "!!! fuzz target $t crashed"; fail=1
  fi
done
if [[ -n "${JOB_OUT:-}" && -d artifacts ]]; then mkdir -p "$JOB_OUT/fuzz-artifacts"; cp -r artifacts/. "$JOB_OUT/fuzz-artifacts/"; fi
exit $fail
