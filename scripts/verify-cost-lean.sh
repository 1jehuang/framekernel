#!/usr/bin/env bash
# Lean cost/billing gate for proofs/lean/RkProofs/RustCost.lean.
# 1. Drift: cpu_acct.rs must still generate RkProofs/RustCostGen.lean (scripts/cost_lean.py).
# 2. Profile checker self-test (scripts/cost-profile-check.py).
# 3. Proof: RkProofs.RustCost builds, no sorry, standard axioms only.
# 4. Mutants: 2 on cpu_acct.rs, 2 on the Lean billing model; each must break the proofs.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LEAN="$ROOT/proofs/lean"
KERNEL_SRC_DIR="${KERNEL_SRC_DIR:-$ROOT/crates/kernel/src}"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
python3 "$ROOT/scripts/cost_lean.py" --check
python3 "$ROOT/scripts/cost-profile-check.py" --self-test >/dev/null
python3 "$ROOT/scripts/perf-op-contract.py" --self-test >/dev/null
(cd "$LEAN" && lake build RkProofs.RustCost >/dev/null)
cax=$(cd "$LEAN" && printf 'import RkProofs.RustCost\n%s\n' "$(for t in mmap_cycles munmap_cycles mprotect_cycles \
  rw_cycles worst_case snapshot_fork_cycles c8a_munmap1 c8i_munmap1 statStep_sound conservation idle_never_billed \
  bills_only_running bill_mono charge_implements_step charge_sample_invariant billing_facts_pinned; do echo "#print axioms RkProofs.RustCost.$t"; done)" \
  | lake env lean --stdin 2>&1)
if grep -Eq 'sorryAx|error' <<<"$cax" || grep -o 'axioms: \[[^]]*\]' <<<"$cax" | tr -d '[]' | tr ',' '\n' \
   | sed 's/axioms://; s/ //g' | grep -v '^$' | grep -vxE 'propext|Classical.choice|Quot.sound' | grep -q .; then
  echo "$cax"; echo "[cost-lean] FAIL: RustCost sorry/error/axiom"; exit 1; fi
mkdir -p "$tmp/RkProofs" "$tmp/k" "$tmp/FormLang"
cp -r "$LEAN/.lake/packages/form-lang/.lake/build/lib/lean/FormLang/." "$tmp/FormLang/"
cp "$LEAN/.lake/packages/form-lang/.lake/build/lib/lean/FormLang.olean" "$tmp/" 2>/dev/null || true
cp "$LEAN/.lake/build/lib/lean/RkProofs/"*.olean "$tmp/RkProofs/"
cost_relean() {  # $1 = kernel src dir; 0 = RustCost still proves
  KERNEL_SRC_DIR="$1" COST_LEAN_OUT="$tmp/RkProofs/RustCostGen.lean" python3 "$ROOT/scripts/cost_lean.py" --write >/dev/null 2>&1 || return 2
  local f; for f in RustCostGen RustCost; do
    (cd "$tmp" && LEAN_PATH="$tmp" lean --root="$tmp" "RkProofs/$f.lean" -o "RkProofs/$f.olean" >"$tmp/last.log" 2>&1) || return 1
  done
}
cp "$LEAN/RkProofs/RustCost.lean" "$tmp/RkProofs/"
cost_relean "$KERNEL_SRC_DIR" || { cat "$tmp/last.log"; echo "[cost-lean] FAIL: RustCost control"; exit 1; }
cp "$KERNEL_SRC_DIR/cpu_acct.rs" "$tmp/k/"
for m in 's/        acc + d$/        acc + d \/ 2/' 's/let d = if now > since { now - since } else { 0 };/let d = if now > since { now - since } else { since - now };/'; do
  sed "$m" "$KERNEL_SRC_DIR/cpu_acct.rs" > "$tmp/k/cpu_acct.rs"
  if cmp -s "$tmp/k/cpu_acct.rs" "$KERNEL_SRC_DIR/cpu_acct.rs"; then echo "[cost-lean] cost mutant did not apply: $m"; exit 1; fi
  if KERNEL_SRC_DIR="$tmp/k" python3 "$ROOT/scripts/cost_lean.py" --check >/dev/null 2>&1; then echo "[cost-lean] FAIL: cost drift missed: $m"; exit 1; fi
  rc=0; cost_relean "$tmp/k" || rc=$?
  [ $rc = 0 ] && { echo "[cost-lean] FAIL: RustCost survived cpu_acct mutant: $m"; exit 1; }
  echo "[cost-lean] cost mutant killed (rc=$rc): $m"
done
for m in 's/^def delta (since now : Nat) : Nat := if now > since then now - since else 0$/def delta (since now : Nat) : Nat := if now > since then now - since else since - now/' \
         's/^  let total := if usage > floor then usage else floor$/  let total := usage/'; do
  sed "$m" "$LEAN/RkProofs/RustCost.lean" > "$tmp/RkProofs/RustCost.lean"
  if cmp -s "$tmp/RkProofs/RustCost.lean" "$LEAN/RkProofs/RustCost.lean"; then echo "[cost-lean] cost mutant did not apply: $m"; exit 1; fi
  rc=0; cost_relean "$KERNEL_SRC_DIR" || rc=$?
  [ $rc = 0 ] && { echo "[cost-lean] FAIL: RustCost survived mutant: $m"; exit 1; }
  echo "[cost-lean] cost mutant killed: $m"
done
cp "$LEAN/RkProofs/RustCost.lean" "$tmp/RkProofs/"
echo "[cost-lean] PASS"
