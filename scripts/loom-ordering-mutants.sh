#!/usr/bin/env bash
# Ordering mutants for the Loom weak-memory checks of the SMP atomics
# (crates/modelcheck/tests/loom_orderings.rs): each mutant weakens one
# production Acquire/Release/SeqCst to Relaxed in a scratch copy of the
# workspace (never the checkout) and must make a Loom test FAIL. A control
# run on the unmutated copy must pass. Orderings whose weakening Loom does
# not detect are listed in REDUNDANT with the reason (another edge, e.g. a
# lock, already orders them); they are run too and must still pass, so a
# change that makes them load-bearing is noticed.
#
#   scripts/loom-ordering-mutants.sh          (hosted justrust build)
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRATCH=$(mktemp -d "${JCODE_SCRATCH_DIR:-${TMPDIR:-/tmp}}/loom-ordering-mutants.XXXXXXXX")
trap 'rm -rf "$SCRATCH"' EXIT
builder=cargo
if command -v justrust >/dev/null 2>&1; then builder=justrust; fi
TEST=loom_orderings
P=crates/hal/src/tlb_protocol.rs
L=crates/kernel/src/lease_handshake.rs
N=crates/hal/src/nvme_claim.rs

# "file|old|new|what"
MUTANTS=(
  "$N|Ordering::Acquire|Ordering::Relaxed|NVMe new owner misses prior retirement"
  "$N|Ordering::Release|Ordering::Relaxed|NVMe prior owner fails to publish retirement"
  "$P|self.req.store(generation, Ordering::SeqCst);|self.req.store(generation, Ordering::Relaxed);|shootdown publish not ordered after the PTE change"
  "$P|self.req.load(Ordering::SeqCst)|self.req.load(Ordering::Relaxed)|responder generation read not ordered before its refill"
  "$P|self.ack[cpu].store(generation, Ordering::Release);|self.ack[cpu].store(generation, Ordering::Relaxed);|ack store not ordered after the flush"
  "$P|self.ack[cpu].load(Ordering::Acquire)|self.ack[cpu].load(Ordering::Relaxed)|initiator ack read not ordered before the free"
  "$L|        self.held.store(0, Ordering::Release);|        self.held.store(0, Ordering::Relaxed);|lease left() not ordered after leaving the root / deposit"
  "$L|is_settled(self.held.load(Ordering::Acquire), pml4)|is_settled(self.held.load(Ordering::Relaxed), pml4)|reclaimer settled() read not ordered before the free"
  "$L|        let held = self.held.load(Ordering::Acquire);|        let held = self.held.load(Ordering::Relaxed);|reclaimer request() misses a completed hand-back's ordering"
)
# "file|old|new|why it is not load-bearing"
REDUNDANT=(
  "$L|        self.held.store(pml4, Ordering::Release);|        self.held.store(pml4, Ordering::Relaxed);|publish runs under the owner's dock, which the reclaimer holds"
  "$L|            self.want.store(true, Ordering::Release);|            self.want.store(true, Ordering::Relaxed);|want only drives liveness; the image is ordered by held"
)

copy() {
  local x c
  rm -rf "$SCRATCH/ws"
  mkdir -p "$SCRATCH/ws/crates"
  cp "$ROOT/Cargo.toml" "$ROOT/Cargo.lock" "$SCRATCH/ws/"
  for x in rust-toolchain rust-toolchain.toml .cargo; do
    [[ -e "$ROOT/$x" ]] && cp -r "$ROOT/$x" "$SCRATCH/ws/"
  done
  for c in hal kernel boot-uefi boot-bios modelcheck; do
    (cd "$ROOT/crates" && tar --exclude=target -cf - "$c") | (cd "$SCRATCH/ws/crates" && tar -xf -)
  done
}

mutate() { # file old new
  OLD="$2" NEW="$3" python3 - "$SCRATCH/ws/$1" <<'EOF'
import os, sys
p = sys.argv[1]; s = open(p).read(); o, n = os.environ["OLD"], os.environ["NEW"]
if s.count(o) != 1:
    sys.exit(1)
open(p, "w").write(s.replace(o, n))
EOF
}

run() { # -> 0 pass, 1 test failure, 2 other error
  local out
  if out=$(cd "$SCRATCH/ws" && "$builder" test -p modelcheck --release --test "$TEST" 2>&1); then
    return 0
  fi
  if grep -qE "test result: FAILED|tests? failed" <<<"$out"; then return 1; fi
  echo "$out" | grep -m5 -E '^error' >&2 || true
  return 2
}

fail=0
copy
if run; then echo "[loom-ord] control: unmutated copy passes"; else echo "[loom-ord] FAIL control did not pass" >&2; exit 1; fi
for m in "${MUTANTS[@]}"; do
  IFS='|' read -r f old new what <<<"$m"
  copy
  if ! mutate "$f" "$old" "$new"; then
    echo "[loom-ord] FAIL mutant '$what': pattern not found exactly once in $f" >&2; fail=1; continue
  fi
  set +e; run; rc=$?; set -e
  case $rc in
    1) echo "[loom-ord] killed mutant: $what" ;;
    0) echo "[loom-ord] FAIL mutant survived: $what ($f)" >&2; fail=1 ;;
    *) echo "[loom-ord] FAIL mutant '$what' VACUOUS (build error)" >&2; fail=1 ;;
  esac
done
for m in "${REDUNDANT[@]}"; do
  IFS='|' read -r f old new why <<<"$m"
  copy
  if ! mutate "$f" "$old" "$new"; then
    echo "[loom-ord] FAIL redundant row: pattern not found exactly once in $f" >&2; fail=1; continue
  fi
  set +e; run; rc=$?; set -e
  case $rc in
    0) echo "[loom-ord] redundant (not load-bearing, $why): ${old// /}" ;;
    1) echo "[loom-ord] NOTE ordering became load-bearing; move it to MUTANTS: ${old// /}" >&2; fail=1 ;;
    *) echo "[loom-ord] FAIL redundant row build error" >&2; fail=1 ;;
  esac
done
[[ $fail == 0 ]] && echo "[loom-ord] OK: every load-bearing SMP ordering is required by Loom"
exit $fail
