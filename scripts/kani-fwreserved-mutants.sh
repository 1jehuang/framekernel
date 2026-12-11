#!/usr/bin/env bash
# DMA-5 mutants: each mutant of FrameAllocator::excludes_range (F*) and of
# the boot-time carve-out FrameAllocator::exclude_range (E*) must be KILLED by
# the Kani harnesses. Each mutant runs the cheap harnesses first and the slow
# symbolic-sequence harnesses only if they pass. The harnesses no longer
# free frames: the free path (cowref/dmaguard/pin/recycle) OOMed CBMC on
# --mem64 (scorpion's 69f95e56 baseline); recycling composes via Verus FA-1.
# Runs on a scratch copy (scripts/lib/mutant-scratch.sh).
# usage: RK_IMAGE=rk-kani KANI_JOBS=1 scripts/cloud-qemu.sh --mem64 --dirty scripts/kani-fwreserved-mutants.sh [F1 F3 ...]
set -eu
ONLY="$*"
. "$(dirname "$0")/lib/mutant-scratch.sh"
mutant_scratch_enter
F=crates/hal/src/mm.rs
O=$MUTANT_SCRATCH/.fw-orig.rs
cp $F $O
FAST="firmware_reserved_gate_not_vacuous excluded_firmware_range_keeps_other_ram"
SLOW="firmware_reserved_ranges_never_issued excluded_firmware_ranges_never_issued"
k1() { cargo kani -p hal --lib --output-format terse -Z stubbing $(printf -- '--harness %s ' $2) >"$1" 2>&1; }
kani() { k1 "$1" "$FAST" && k1 "$1" "$SLOW"; }
mut() { # name old new
  if [ -n "$ONLY" ]; then case " $ONLY " in *" $1 "*) ;; *) return;; esac; fi
  cp $O $F
  python3 - "$2" "$3" <<'PY' || { echo "$1 APPLY-FAILED"; exit 2; }
import sys
p='crates/hal/src/mm.rs'; s=open(p).read(); a,b=sys.argv[1],sys.argv[2]
assert s.count(a)==1; open(p,'w').write(s.replace(a,b,1))
PY
  local log="$MUTANT_SCRATCH/fw-$1.log"
  if kani "$log"; then echo "$1 SURVIVED"; exit 1; fi
  if grep -Eiq 'out of memory|CBMC failed|unwinding assertion' "$log" || ! grep -Eq 'Failed Checks: assert(ion)? ' "$log"; then
    echo "$1 INCONCLUSIVE"; tail -20 "$log"; exit 2
  fi
  echo "$1 KILLED"
}
if kani "$MUTANT_SCRATCH/fw-base.log"; then echo "BASE OK"; else
  echo "BASE FAIL"; tail -20 "$MUTANT_SCRATCH/fw-base.log"; exit 2
fi
NL=$'\n'
mut F1 "        if base > limit {${NL}            return false;${NL}        }${NL}        let lo" "        let lo"
mut F2 "        let hi = limit | (PAGE_SIZE - 1);" "        let hi = limit;"
mut F3 "            if s < e && s <= hi && lo < e {" "            if s < e && s < hi && lo < e {"
mut F4 "            let s = self.region_starts[i];" "            let s = self.regions[i].start;"
mut F5 "        for i in 0..self.region_count.min(MAX_MEMORY_REGIONS) {${NL}            let s = self.region_starts" "        for i in 0..self.region_count.min(1) {${NL}            let s = self.region_starts"
mut F6 "            if s < e && s <= hi && lo < e {" "            if s < e && s <= hi && lo + PAGE_SIZE < e {"
L="limit | (PAGE_SIZE - 1)).saturating_add(1);"
mut E1 "        let lo = base & !(PAGE_SIZE - 1);${NL}        // Exclusive" "        let lo = base;${NL}        // Exclusive"
mut E2 "        let hi = ($L" "        let hi = (limit).saturating_add(1);"
mut E3 "                [(s, lo.min(e)), (hi.max(s), e)]" "                [(s, e), (0, 0)]"
mut E4 "                if ps < pe && n < MAX_MEMORY_REGIONS {" "                if ps < pe {"
mut E5 "            || self.allocated_frames != 0${NL}" ""
mut E6 "            self.region_starts[i] = self.regions[i].start;${NL}            self.total_frames += self.regions[i].len / PAGE_SIZE;${NL}        }${NL}        true" "            self.total_frames += self.regions[i].len / PAGE_SIZE;${NL}        }${NL}        true"
