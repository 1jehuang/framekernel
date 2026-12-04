#!/usr/bin/env bash
# P3.1 long `dispatch` fuzz campaign seeded from real git + rustc syscall traces,
# with a source-coverage report (cloud runner only):
#   scripts/cloud-qemu.sh --mem64 --rev X scripts/fuzz-dispatch-long.sh [secs]
# Writes $JOB_OUT/fuzz-artifacts (crashes) and $JOB_OUT/dispatch-coverage.txt.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SECS=${1:-14400}
FUZZ="$ROOT/crates/kernel/fuzz"
TR="${TMPDIR:-/tmp}/rk-dispatch-traces"
mkdir -p "$TR"
W="$TR/ws"; rm -rf "$W"; mkdir -p "$W"
export PATH="$HOME/.cargo/bin:$PATH"
command -v strace >/dev/null || sudo -n apt-get install -y -qq strace >/dev/null 2>&1 \
  || sudo -n pacman -S --noconfirm --needed strace >/dev/null 2>&1 \
  || sudo -n dnf install -y -q strace >/dev/null 2>&1 || echo "WARNING: strace unavailable"
st() {
  strace -f -n -e raw=all -o "$TR/$1.trace" "${@:2}" >/dev/null 2>"$TR/$1.err" \
    || { echo "trace $1 failed:"; tail -3 "$TR/$1.err"; }
  return 0
}
# git: the Jcode workspace hot path (init, add, commit, status, diff, log).
(cd "$W" && st git-init git init -q . && echo 'fn main(){println!("hi");}' > main.rs \
  && st git-add git add main.rs \
  && st git-commit git -c user.email=f@z -c user.name=f commit -qm s \
  && echo '//x' >> main.rs && st git-status git status --porcelain \
  && st git-diff git diff && st git-log git log --oneline)
# rustc: the justrust build hot path (compile + link a binary, emit metadata).
(cd "$W" && st rustc-bin rustc -O main.rs -o hello \
  && st rustc-meta rustc --emit=metadata --crate-type=lib main.rs -o m.rmeta \
  && st cargo-new cargo new -q --vcs none pkg && cd pkg && st cargo-build cargo build -q --offline)
ls -la "$TR"
shopt -s nullglob
traces=("$TR"/*.trace)
if [[ ${#traces[@]} -gt 0 ]]; then
  python3 "$ROOT/scripts/fuzz-dispatch-seeds.py" "$FUZZ/corpus/dispatch" "${traces[@]}"
else
  echo "WARNING: no syscall traces; fuzzing unseeded"
fi
# Keep going past findings so one hang does not end a 4 h campaign: every
# crash/timeout is still written to artifacts/ and fails the job.
FUZZ_EXTRA="-fork=${FUZZ_FORKS:-8} -ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1" \
  FUZZ_TIMEOUT=${FUZZ_TIMEOUT:-10} "$ROOT/scripts/fuzz.sh" "$SECS" dispatch
rc=$?
ls "$FUZZ/artifacts/dispatch" 2>/dev/null | grep -q . && rc=1
# Coverage of the kernel sources over the final corpus.
FUZZ_ROOT="${CARGO_FUZZ_ROOT:-${TMPDIR:-/tmp}/rk-cargo-fuzz}"
export PATH="$FUZZ_ROOT/bin:$PATH"
cd "$FUZZ"
rustup component add --toolchain nightly llvm-tools-preview >/dev/null 2>&1 || true
if cargo +nightly fuzz coverage dispatch >/dev/null 2>&1; then
  LLVM_BIN="$(rustc +nightly --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin"
  BIN=$(ls target/x86_64-unknown-linux-gnu/coverage/x86_64-unknown-linux-gnu/release/dispatch)
  "$LLVM_BIN/llvm-cov" report "$BIN" -instr-profile=coverage/dispatch/coverage.profdata \
    -ignore-filename-regex='(\.cargo|rustc|/library/|fuzz_targets)' \
    > "${JOB_OUT:-.}/dispatch-coverage.txt" 2>&1
  tail -3 "${JOB_OUT:-.}/dispatch-coverage.txt"
  grep -E 'linux_abi|syscall|vfs\.rs' "${JOB_OUT:-.}/dispatch-coverage.txt" | head -20
  # Per-function coverage of the syscall layer; the top uncovered handlers.
  "$LLVM_BIN/llvm-cov" report "$BIN" -instr-profile=coverage/dispatch/coverage.profdata \
    -show-functions $(ls "$ROOT"/crates/kernel/src/linux_abi.rs "$ROOT"/crates/kernel/src/linux_abi/*.rs) \
    > "${JOB_OUT:-.}/dispatch-functions.txt" 2>&1
  echo "== uncovered sys_* handlers (0 executed regions), largest first"
  awk '$1 ~ /sys_/ && $3 == $2 {print $2, $1}' "${JOB_OUT:-.}/dispatch-functions.txt" \
    | sort -rn | head -20 | tee "${JOB_OUT:-.}/dispatch-uncovered-top20.txt"
else
  echo "coverage build failed"
fi
echo "corpus: $(ls corpus/dispatch | wc -l) inputs"
exit $rc
