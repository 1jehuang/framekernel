#!/usr/bin/env bash
# The source checks pin the proof adapters, not scheduler quiescence or atomics.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 - <<'PY'
from pathlib import Path
s = ' '.join(Path('crates/kernel/src/linux_abi/tasks.rs').read_text().split())
for clause in (
    'static NEXT: AtomicU64 = AtomicU64::new(1); let Ok(epoch) = NEXT.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |e| e.checked_add(1)) else { return false; }; self.lease_epoch = epoch;',
    'let ticket = root_drain::issue(self.root, self.lease_epoch, self.draining, pid)?; self.draining = true; Some(ticket)',
    'fn finish_drain(&mut self, ticket: root_drain::Ticket) -> bool { if !root_drain::accepts(self.root, self.lease_epoch, self.draining, ticket) { return false; }',
    'fn finish_root_drain(&mut self, ticket: root_drain::Ticket) { if !self.life.finish_drain(ticket) { return; }',
):
    if s.count(clause) != 1:
        raise SystemExit('review scheduler drain adapter: ' + clause)
PY
scripts/verify-verus.sh --roots crates/kernel/verus/root_drain.rs
cd proofs/lean
export PATH="$PATH:$HOME/.elan/bin"
model=RkProofs/RootDrain.lean
lean -DwarningAsError=true "$model"
if out=$(sed 's/then n + 1 else n/then n else n/' "$model" | lean --stdin 2>&1); then
    echo 'reissued epoch survived' >&2
    exit 1
fi
grep -q 'omega could not prove' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Root drain: rejected epoch reuse'
