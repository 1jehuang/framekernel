#!/usr/bin/env bash
# Pin the manual u64 -> Nat translation. Publication proofs assume external
# happens-before edges, coherent counter observations and faithful FD lookup.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 - <<'PY'
from pathlib import Path
abi = Path('crates/kernel/src/linux_abi.rs').read_text()
live = Path('crates/kernel/src/linux_abi/tasks/live_snapshot.rs').read_text()
issuer = Path('crates/kernel/src/linux_abi/pipe_serial.rs').read_text()
def pin(text, fragment):
    if ''.join(text.split()).count(''.join(fragment.split())) != 1:
        raise SystemExit(f'Review worker serial wiring: {fragment}')

pin(abi, 'static PIPE_SERIAL: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);')
pin(abi, '''serial: PIPE_SERIAL.fetch_update(core::sync::atomic::Ordering::AcqRel,
    core::sync::atomic::Ordering::Relaxed, pipe_serial::advance,).unwrap_or(0),''')
if abi.count('PIPE_SERIAL') != 2 or live.count('PIPE_SERIAL') != 1:
    raise SystemExit('Review all pipe counter modifications for RMW ordering')
pin(issuer, 'ensures match r { Some(next) => next == n + 1, None => n == u64::MAX, },')
pin(live, 'fresh_pipe_floor: Some(PIPE_SERIAL.fetch_add(0, Ordering::AcqRel)),')
pin(live, '''let input_serial = r.0.lock().serial;
    let output_serial = w.lock().serial;
    if !pipe_generation::eligible(floor, input_serial, output_serial, Arc::ptr_eq(&r.0, w)) {
        return SyscallAction::Return(-EINVAL);
    }''')
rust = Path('crates/kernel/src/linux_abi/tasks/live_snapshot/pipe_generation.rs').read_text()
lean = Path('proofs/lean/RkProofs/WorkerPipes.lean').read_text()
pin(lean, 'def attempt (n : Nat) : Nat × Nat := if n < limit then (n+1, n) else (n, 0)')
if rust.count('''ensures r == (!same_pipe && floor > 0 && floor <= input && floor <= output
        && input < u64::MAX && output < u64::MAX),''') != 1 or lean.count('''def limit : Nat := 2^64 - 1

def eligible (floor i o : Nat) (same : Bool) : Prop :=
  same = false ∧ floor > 0 ∧ floor ≤ i ∧ floor ≤ o ∧ i < limit ∧ o < limit''') != 1:
    raise SystemExit('Review the worker pipe Verus/Lean contract translation')
PY
python3 scripts/verify-pipe-identity.py --selftest
bash scripts/test-pipe-atomic.sh
bash scripts/verify-verus.sh --roots crates/kernel/verus/pipe_generation.rs
cd proofs/lean
export PATH="$PATH:$HOME/.elan/bin"
# Never import stale oleans from an earlier candidate.
tmp=$(mktemp -d "${JCODE_SCRATCH_DIR:-${TMPDIR:-/tmp}}/pipe-cut.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/RkProofs"
export LEAN_PATH="$tmp"
for module in WorkerPipes PipeTransfer WorkerPipeCut; do
  lean -DwarningAsError=true -o "$tmp/RkProofs/$module.olean" "RkProofs/$module.lean"
done
# Weakening either coherence bound by one should break the cut proof.
python3 - <<'PY'
from pathlib import Path
import subprocess

transfer = Path('RkProofs/PipeTransfer.lean').read_text()
old = 'bind receiver dst (t src)'
if transfer.count(old) != 1:
    raise SystemExit('review SCM capture point')
late = subprocess.run(['lean', '--stdin'], input=transfer.replace(old, 'bind receiver dst (receiver src)'),
                      text=True, capture_output=True)
if late.returncode != 1 or 'unsolved goals' not in late.stdout or 'cons.scm' not in late.stdout:
    raise SystemExit('late SCM lookup did not fail the transfer proof: ' + late.stdout)
print('Rejected SCM lookup after slot reuse')
source = Path('RkProofs/WorkerPipes.lean').read_text()
for old, new in [('x + 1 ≤ f', 'x ≤ f'), ('f < x + 1', 'f ≤ x + 1')]:
    if source.count(old) != 1:
        raise SystemExit(f'Review coherence mutant: {old}')
    result = subprocess.run(['lean', '--stdin'], input=source.replace(old, new),
                            text=True, capture_output=True)
    if result.returncode != 1 or 'omega could not prove' not in result.stdout:
        raise SystemExit(f'Expected arithmetic proof failure for {new}:\n{result.stdout}{result.stderr}')
    print(f'Rejected weakened coherence: {new}')
PY
