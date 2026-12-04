#!/usr/bin/env bash
# Lean <-> Rust link gate for the side door (docs/LEAN-RUST-LINK.md).
#
# 1. Drift: sidedoor.rs must still generate exactly ~/form-lang/FormLang/
#    RustSidedoorGen.lean, and hand-mirrored fns must match their pinned hashes.
# 2. Proof: FormLang.RustLink (Tenancy theorems instantiated with the Rust code)
#    builds with no sorry and only standard axioms.
# 3. Mutants: each semantic mutation of sidedoor.rs below must make the Lean
#    proofs FAIL (so the link is not vacuous) and the drift check fail.
# Light: a few seconds of Lean elaboration once form-lang is built.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FORM="${FORM_LANG:-$HOME/form-lang}"
export FORM_LANG="$FORM"
X="$ROOT/scripts/sidedoor-lean-extract.py"
SRC="$ROOT/crates/kernel/src/sidedoor.rs"

echo "[lean-link] drift check"
python3 "$X" --check

echo "[lean-link] lake build FormLang.RustLink"
(cd "$FORM" && lake build FormLang.RustLink >/dev/null)
ax=$(cd "$FORM" && printf 'import FormLang.RustLink\n%s\n' \
  "$(for t in linux_run_exact rk_linux_zero_cost check_sound restrict_sub rk_cap_tenant_scoped \
      rk_share_public_only rk_cross_tenant_flush_unskippable snapshotCost_le rk_snapshot_o1 \
      restoreOk_owner rk_restore_owner_only shared_always_flushes unaware_always_flushes \
      rk_unaware_linux_only linuxRef_cost rk_quota_bounds_aware; do echo "#print axioms FormLang.RustLink.$t"; done)" \
  | lake env lean --stdin 2>&1)
if grep -Eq 'sorryAx|error' <<<"$ax"; then echo "$ax"; echo "[lean-link] FAIL: sorry/error"; exit 1; fi
if grep -o 'axioms: \[[^]]*\]' <<<"$ax" | tr -d '[]' | tr ',' '\n' | sed 's/axioms://; s/ //g' \
   | grep -v '^$' | grep -vxE 'propext|Classical.choice|Quot.sound' | grep -q .; then
  echo "$ax"; echo "[lean-link] FAIL: non-standard axiom"; exit 1; fi

echo "[lean-link] mutants (each must break the Lean link)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/FormLang"
cp "$FORM/FormLang/RustLink.lean" "$tmp/FormLang/"
LP="$tmp:$FORM/.lake/build/lib/lean"
mutants=(
  's/pub const FLUSH: Cost = c(0, 0, 0, 1, 0, 0);/pub const FLUSH: Cost = c(0, 0, 0, 0, 0, 0);/'
  's/LinuxOp::Munmap { pages } => price::UNMAP_4K.scale(pages).add(price::FLUSH),/LinuxOp::Munmap { pages } => price::UNMAP_4K.scale(pages),/'
  's/self.charge(price::MAP_4K);/self.charge(price::REMAP_4K);/'
  's/|| cap.tenant != owner //'
  's/rights: self.rights \& keep,/rights: self.rights | keep,/'
)
for m in "${mutants[@]}"; do
  sed "$m" "$SRC" > "$tmp/sidedoor.rs"
  if cmp -s "$tmp/sidedoor.rs" "$SRC"; then echo "[lean-link] mutant did not apply: $m"; exit 1; fi
  if SIDEDOOR_SRC="$tmp/sidedoor.rs" python3 "$X" --check >/dev/null 2>&1; then
    echo "[lean-link] FAIL: drift check missed mutant: $m"; exit 1; fi
  if ! SIDEDOOR_SRC="$tmp/sidedoor.rs" SIDEDOOR_LEAN_OUT="$tmp/FormLang/RustSidedoorGen.lean" \
       SIDEDOOR_PINS="$tmp/pins.txt" python3 "$X" --write >/dev/null 2>&1; then
    echo "[lean-link] mutant rejected by extractor (ok): $m"; continue; fi
  ok=1
  (cd "$FORM" && LEAN_PATH="$LP" lean "$tmp/FormLang/RustSidedoorGen.lean" \
      -o "$tmp/FormLang/RustSidedoorGen.olean" >/dev/null 2>&1 &&
   LEAN_PATH="$LP" lean "$tmp/FormLang/RustLink.lean" >/dev/null 2>&1) || ok=0
  if [[ $ok == 1 ]]; then echo "[lean-link] FAIL: Lean proofs survived mutant: $m"; exit 1; fi
  echo "[lean-link] mutant killed: $m"
done
echo "[lean-link] PASS"
