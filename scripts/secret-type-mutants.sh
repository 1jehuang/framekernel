#!/usr/bin/env bash
# Compiler-checked mutants for the `snapshot_seal::SealKey` no-export marker
# (AGENTS.md invariant 4). Each mutant adds an escape hatch that would let
# control-plane key bytes be copied, formatted or viewed; the real compiler
# (NO_EXPORT const or compile_fail doctests) must reject every one.
# Runs only on a scratch `git archive` copy, never the shared tree.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REV="${1:-HEAD}"
SCRATCH="${JCODE_SCRATCH_DIR:-${TMPDIR:-/tmp}}/secret-type-mutants.$$"
mkdir -p "$SCRATCH"
trap 'rm -rf "$SCRATCH"' EXIT
F=crates/kernel/src/snapshot_seal.rs
fresh() {
  rm -rf "$SCRATCH/src" && mkdir -p "$SCRATCH/src"
  git -C "$ROOT" archive "$REV" | tar -x -C "$SCRATCH/src"
}
# check <name> <expect: pass|fail> <mode: lib|doc>
check() {
  local mode=$3 out
  if [ "$mode" = lib ]; then
    (cd "$SCRATCH/src" && justrust check -p kernel --lib) >"$SCRATCH/out" 2>&1 && out=pass || out=fail
  else
    (cd "$SCRATCH/src" && justrust test -p kernel --doc SealKey) >"$SCRATCH/out" 2>&1 && out=pass || out=fail
  fi
  # A kill only counts if the compiler names the marker, not an unrelated break.
  if [ "$out" = fail ] && [ "$2" = fail ] && ! grep -qE 'AmbiguousIfImpl|SealKey|compile_fail|private field' "$SCRATCH/out"; then
    out=fail-unrelated
  fi
  if [ "$out" = "$2" ]; then
    echo "[secret-type] $1: $out (expected)"
  else
    echo "[secret-type] FAIL $1: $out, expected $2" >&2
    tail -40 "$SCRATCH/out" >&2
    bad=1
  fi
}
mutate() { python3 - "$SCRATCH/src/$F" "$1" "$2" <<'EOF'
import sys
p, old, new = sys.argv[1:]
s = open(p).read()
assert s.count(old) == 1, old
open(p, "w").write(s.replace(old, new))
EOF
}
bad=0
S='pub struct SealKey([u8; 32]);'
fresh; check control-lib pass lib
fresh; check control-doc pass doc
fresh; mutate "$S" "#[derive(Clone)]
$S"; check derive-clone fail lib
fresh; mutate "$S" "#[derive(Debug)]
$S"; check derive-debug fail lib
fresh; mutate 'impl Drop for SealKey {' 'impl AsRef<[u8]> for SealKey { fn as_ref(&self) -> &[u8] { &self.0 } }
impl Drop for SealKey {'; check asref-bytes fail lib
fresh; mutate 'impl Drop for SealKey {' 'impl core::ops::Deref for SealKey { type Target = [u8; 32]; fn deref(&self) -> &[u8; 32] { &self.0 } }
impl Drop for SealKey {'; check deref-bytes fail lib
fresh; mutate 'impl Drop for SealKey {' 'impl From<SealKey> for [u8; 32] { fn from(k: SealKey) -> [u8; 32] { k.0 } }
impl Drop for SealKey {'; check into-array fail lib
fresh; mutate "$S" 'pub struct SealKey(pub [u8; 32]);'; check pub-field fail doc
exit $bad
