#!/usr/bin/env bash
# Lean link for snapshot freeze/thaw/fork (RkProofs.RustSnapshot).
#
# 1. Drift: clock_resync.rs, rng_core.rs, rng.rs, snapshot.rs and
#    linux_abi/tasks/live_snapshot.rs must still generate exactly
#    proofs/lean/RkProofs/RustSnapshotGen.lean (scripts/verus_facts_lean.py --snapshot).
# 2. Proof: RkProofs.RustSnapshot (snapshots preserve RustIsolation.Good,
#    tenant noninterference with snapshots, owner-only restore, reseeded fork
#    child != parent, drift-free clock resync) compiles with no sorry and only
#    standard axioms.
# 3. Mutants: each semantic mutation of the Rust code must fail the drift
#    check AND break the Lean proof (or be rejected by the extractor). A
#    control (unmutated) sandbox build must pass first.
# Needs the RkProofs oleans (form-lang FormLang.RustIsolation; lake build) to exist.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
X="$ROOT/scripts/verus_facts_lean.py"
LEAN="$ROOT/proofs/lean"
KSRC="${KERNEL_SRC_DIR:-$ROOT/crates/kernel/src}"
cd "$LEAN"

echo "[snapshot-lean] drift check"
KERNEL_SRC_DIR="$KSRC" python3 "$X" --snapshot

echo "[snapshot-lean] lake build RkProofs.RustSnapshot"
lake build RkProofs.RustSnapshot >/dev/null
T=(cancel stepSpec_injective never_converge mix_injective mix_cancel thawRng_eq forkRng_eq
   child_differs_parent fork_differs_parent children_diverge thaw_resumes_exact thaw_no_drift
   thaw_monotone chain_resumes may_thaw_owner_only live_resolve_iff live_deny_iff goodS_step restore_only_own
   respectS consistentS sni_gen snapshot_preserves_good snapshot_noninterference
   restore_child_reseeded fork_child_reseeded fork_siblings_distinct freeze_restore_clock allocation_iff retired_retries slot_step slot_run restore_after_trace snapshot_facts_pinned)
ax=$(printf 'import RkProofs.RustSnapshot\n%s\n' \
  "$(for t in "${T[@]}"; do echo "#print axioms FormLang.RustSnapshot.$t"; done)" | lake env lean --stdin 2>&1)
if grep -Eq 'sorryAx|error' <<<"$ax"; then echo "$ax"; echo "[snapshot-lean] FAIL: sorry/error"; exit 1; fi
if grep -o 'axioms: \[[^]]*\]' <<<"$ax" | tr -d '[]' | tr ',' '\n' | sed 's/axioms://; s/ //g' \
   | grep -v '^$' | grep -vxE 'propext|Classical.choice|Quot.sound' | grep -q .; then
  echo "$ax"; echo "[snapshot-lean] FAIL: non-standard axiom"; exit 1; fi
[ "$(grep -c 'depends on axioms\|does not depend on any axioms' <<<"$ax")" = "${#T[@]}" ] \
  || { echo "$ax"; echo "[snapshot-lean] FAIL: missing theorem"; exit 1; }

echo "[snapshot-lean] mutants (each must break the Lean link)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/RkProofs" "$tmp/k/linux_abi/tasks/live_snapshot"
cp -r "$LEAN/.lake/packages/form-lang/.lake/build/lib/lean/." "$tmp/"
cp "$LEAN/.lake/build/lib/lean/RkProofs/"*.olean "$tmp/RkProofs/"
cp "$LEAN/RkProofs/RustSnapshot.lean" "$tmp/RkProofs/"
FILES=(snap_scope.rs clock_resync.rs rng_core.rs rng.rs snapshot.rs linux_abi/tasks/live_snapshot.rs linux_abi/tasks/live_snapshot/image_io.rs)
reset_k() { local f; for f in "${FILES[@]}"; do cp "$KSRC/$f" "$tmp/k/$f"; done; }
build() {  # 0 = proofs hold, 1 = proof broken, 2 = extractor rejected
  KERNEL_SRC_DIR="$tmp/k" SNAPSHOT_LEAN_OUT="$tmp/RkProofs/RustSnapshotGen.lean" \
    python3 "$X" --snapshot --write >"$tmp/last.log" 2>&1 || return 2
  local f
  for f in RustSnapshotGen RustSnapshot; do
    (cd "$tmp" && LEAN_PATH="$tmp" lean --root="$tmp" "RkProofs/$f.lean" -o "RkProofs/$f.olean" >"$tmp/last.log" 2>&1) || return 1
    if grep -q 'error\|sorry' "$tmp/last.log"; then return 1; fi
  done
}
reset_k
build || { cat "$tmp/last.log"; echo "[snapshot-lean] FAIL: control (unmutated) does not compile in sandbox"; exit 1; }
echo "[snapshot-lean] control compiles in sandbox"
# Kani harness pinned into snapshotFacts; its semantic mutant is the may_thaw one below:
#   kani:snapshot.rs:restore_owner_only_thaw
mutants=(
  'snap_scope.rs|s/if retired .* count >= limit {/if count >= limit {/|late importer bypasses retirement'
  'snap_scope.rs|s/count >= limit {/count > limit {/|admit one beyond table quota'
  'clock_resync.rs|s/    src_lag.wrapping_add(now_ns.wrapping_sub(frozen_ns))/    src_lag.wrapping_add(now_ns)/|thaw lag ignores the freeze time (clock jumps)'
  'clock_resync.rs|/^pub const fn guest_mono/,/^}/s/wrapping_sub(mono_lag)/wrapping_add(mono_lag)/|guest clock adds the lag'
  'rng.rs|s/^        rng_core::reseed_mix(&mut self.state, e, self.fork_epoch);$//|fork/thaw drops the entropy reseed (child replays parent)'
  'rng_core.rs|/spec fn mix_spec/,/^    }/s/s.0 ^ wadd(e.0, epoch)/s.0 ^ wadd(e.1, epoch)/|mix ignores an entropy word'
  'snapshot.rs|s/Requester::Tenant(t) => t.0 == owner.0 \&\& new_tenant.0 == owner.0,/Requester::Tenant(t) => new_tenant.0 == owner.0,/|may_thaw lets any tenant thaw'
  'snap_scope.rs|/^pub fn may_resolve/,/^}/s/owner == caller \&\& epoch == cur_epoch/epoch == cur_epoch/|owner check removed from session resolver'
  'snap_scope.rs|/^pub fn may_resolve/,/^}/s/owner == caller \&\& epoch == cur_epoch/owner == caller/|stale snapshot allowed after pid reuse'
  'linux_abi/tasks/live_snapshot.rs|s/^\( *\)crate::clock::thaw_mono_lag(src.mono_lag, snap.frozen_mono_ns, thaw_now);/\1src.mono_lag;/|live thaw keeps the stale clock lag'
)
# These are production wiring checks. Rejection must happen during extraction,
# not as a side effect of a later Lean build failure.
source_guards=(
  'rng.rs|/let _ = self.reset_output(hal::rng::try_hardware_entropy_u64);/d|fork skips DRBG reset'
  'rng.rs|/pub fn fork(/,/^    }/s/remaining: 0,/remaining: self.remaining,/|fork inherits parent output credit'
  'rng.rs|/pub fn thaw(/,/^    }/s/output: None,/output: Some(key),/|thaw restores a DRBG key'
  'linux_abi/tasks/live_snapshot.rs|s/table.retired = true;/table.retired = false;/|drain without retirement'
  'linux_abi/tasks/live_snapshot.rs|s/alloc(self.retired,/alloc(false,/|allocate in detached store'
  'linux_abi/tasks/live_snapshot.rs|/let Some((id, epoch)) = snaps.allocate()/,+1s/Return(-ENOSPC)/Return(0)/|false success on freeze refusal'
  'linux_abi/tasks/live_snapshot/image_io.rs|/let Some((id, epoch)) = snaps.allocate()/,+2s/Err(-ENOSPC)/Ok(0)/|false success on import refusal'
  'linux_abi/tasks/live_snapshot.rs|s/let snap = match snaps.resolve(id, cur.pid)/let snap = match snaps.resolve(id, 0)/|thaw resolves as another caller'
  'linux_abi/tasks/live_snapshot.rs|/fn thaw(/,/^}/s/let Some(store) = s.life.snapshots.clone()/let Some(store) = Some(Store::new())/|thaw selects an unrelated store'
  'linux_abi/tasks/live_snapshot.rs|/fn thaw(/,/^}/ { /let Some(store) = s.life.snapshots.clone() else {/,+1s/Return(-ENOSYS)/Return(0)/; }|thaw reports success on missing store'
  'linux_abi/tasks/live_snapshot.rs|/fn thaw(/,/^}/s/let Some(store) = s.life.snapshots.clone()/let Some(store) = Some(s.life.snapshots.clone().unwrap())/|thaw panics on missing store'
  'linux_abi/tasks/live_snapshot.rs|s/snap.epoch, caller, self.scope.epoch/snap.epoch, caller, snap.epoch/|resolver compares against the saved epoch instead of the current epoch'
  'linux_abi/tasks/live_snapshot.rs|/fn thaw(/,/^}/s/Err(e) => return SyscallAction::Return(e),/Err(_) => return SyscallAction::Return(0),/|thaw reports success on resolution error'
)
for e in "${mutants[@]}" "${source_guards[@]}"; do
  IFS='|' read -r f m label <<<"$e"
  reset_k
  sed "$m" "$KSRC/$f" > "$tmp/k/$f"
  if cmp -s "$tmp/k/$f" "$KSRC/$f"; then echo "[snapshot-lean] mutant did not apply: $label"; exit 1; fi
  if KERNEL_SRC_DIR="$tmp/k" SNAPSHOT_LEAN_OUT="$LEAN/RkProofs/RustSnapshotGen.lean" python3 "$X" --snapshot >/dev/null 2>&1; then
    echo "[snapshot-lean] FAIL: drift check missed: $label"; exit 1; fi
  rc=0; build || rc=$?
  for guard in "${source_guards[@]}"; do
    if [[ "$e" == "$guard" && $rc != 2 ]]; then
      echo "[snapshot-lean] FAIL: extractor accepted source-guard mutant: $label"; exit 1
    fi
  done
  case $rc in
    0) echo "[snapshot-lean] FAIL: Lean proofs survived mutant: $label"; exit 1;;
    2) echo "[snapshot-lean] mutant rejected by extractor (ok): $label"; tail -1 "$tmp/last.log" | sed 's/^/    /';;
    *) echo "[snapshot-lean] mutant killed: $label"; grep -m1 -o 'error[^:]*: .\{0,100\}' "$tmp/last.log" | sed 's/^/    /' || true;;
  esac
done
echo "[snapshot-lean] PASS"
