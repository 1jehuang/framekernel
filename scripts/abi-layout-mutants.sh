#!/usr/bin/env bash
# Mutation gate for the Linux ABI layout tests (linux_abi/layout_tests.rs).
# Runs on a scratch copy of the tree (never mutates the shared checkout).
# Base must pass; every mutant must make `layout_tests` FAIL.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
S="${JCODE_SCRATCH_DIR:-/tmp}/rk-abi-mutants"
mkdir -p "$S"
rsync -a --delete --exclude target --exclude .git "$ROOT/" "$S/"
cd "$S"
F=crates/kernel/src/linux_abi.rs
orig=$(mktemp); cp $F "$orig"
run() { justrust test -p kernel --lib layout_tests >"$1" 2>&1; }
run "$S/base.log" && echo "BASE OK" || { echo "BASE FAIL"; tail -30 "$S/base.log"; exit 1; }
rc=0
mut() { # name old new
  cp "$orig" $F
  python3 - "$F" "$2" "$3" <<'PY' || { echo "$1 APPLY-FAILED"; rc=1; return; }
import sys
p,a,b=sys.argv[1:]; s=open(p).read()
assert s.count(a)==1, a; open(p,'w').write(s.replace(a,b))
PY
  if run "$S/$1.log"; then echo "$1 SURVIVED"; rc=1; else echo "$1 KILLED"; fi
}
mut statx_mode_shift '    stx[28..30].copy_from_slice(&mode.to_le_bytes());' '    stx[30..32].copy_from_slice(&mode.to_le_bytes());'
mut statx_size_at_ino '    stx[40..48].copy_from_slice(&size.to_le_bytes());' '    stx[48..56].copy_from_slice(&size.to_le_bytes());'
mut statx_nlink_shift '    stx[16..20].copy_from_slice(&nlink.to_le_bytes());' '    stx[20..24].copy_from_slice(&nlink.to_le_bytes());'
mut statx_dev_minor '    stx[140..144].copy_from_slice(&dev_minor.to_le_bytes());' '    stx[136..140].copy_from_slice(&dev_minor.to_le_bytes());'
mut statx_mask '0x7ffu32.to_le_bytes()); // stx_mask' '0x7feu32.to_le_bytes()); // stx_mask'
cp "$orig" $F
exit $rc
