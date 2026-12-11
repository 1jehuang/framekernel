#!/usr/bin/env bash
# Boot parser mutants: each mutant of the UEFI memory-map helpers (hal::boot)
# or the MADT parser (hal::acpi_madt) must be KILLED by the Kani harnesses.
# Runs on a scratch copy of HEAD (scripts/lib/mutant-scratch.sh).
# usage: RK_IMAGE=rk-kani KANI_JOBS=1 scripts/cloud-qemu.sh --mem64 --dirty scripts/kani-bootparse-mutants.sh [B1 B4 ...]
set -eu
ONLY="$*"
. "$(dirname "$0")/lib/mutant-scratch.sh"
mutant_scratch_enter
H="--harness prove_efi_memory_map_parser_bounded --harness prove_madt_parser_panic_free_and_bounded"
kani() { cargo kani -p hal --lib --output-format terse $H >"$1" 2>&1; }
mut() { # name file old new
  if [ -n "$ONLY" ]; then case " $ONLY " in *" $1 "*) ;; *) return;; esac; fi
  git -C "$MUTANT_ROOT" show "${MUTANT_REV:-HEAD}:$2" >"$2"
  python3 - "$2" "$3" "$4" <<'PY' || { echo "$1 APPLY-FAILED"; exit 2; }
import sys
p,a,b=sys.argv[1:]; s=open(p).read()
assert s.count(a)==1, (p, s.count(a)); open(p,'w').write(s.replace(a,b,1))
PY
  local log="$MUTANT_SCRATCH/bp-$1.log"
  if kani "$log"; then echo "$1 SURVIVED"; exit 1; fi
  git -C "$MUTANT_ROOT" show "${MUTANT_REV:-HEAD}:$2" >"$2"
  if grep -Eiq 'out of memory|CBMC failed|unwinding assertion' "$log" || ! grep -Eq 'Failed Checks: ' "$log"; then
    echo "$1 INCONCLUSIVE"; tail -20 "$log"; exit 2
  fi
  echo "$1 KILLED"
}
if kani "$MUTANT_SCRATCH/bp-base.log"; then echo "BASE OK"; else
  echo "BASE FAIL"; tail -20 "$MUTANT_SCRATCH/bp-base.log"; exit 2
fi
B=crates/hal/src/boot.rs; M=crates/hal/src/acpi_madt.rs
mut B1 $B "    if desc_min > map_size - off {" "    if false {"
mut B2 $B "    if i > map_size / desc_size {" "    if i > map_size / desc_size + 1 {"
mut B3 $B "    if bytes == 0 || bytes > capacity || stride == 0" "    if bytes == 0 || stride == 0"
mut B4 $M "        if entry_type == 0 && entry_len >= 8 {" "        if entry_type == 0 && entry_len >= 4 {"
mut B5 $M "        if entry_type == 0 && entry_len >= 8 {" "        if entry_type == 0 && entry_len >= 2 {"
echo "kani-bootparse-mutants: all killed"
