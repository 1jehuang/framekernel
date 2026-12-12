#!/usr/bin/env bash
# Atomic linearization is an assumption. Pin the adapter alongside the proofs.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 - <<'PY'
from pathlib import Path
src = Path('crates/hal/src/percpu.rs').read_text()
body = src.split('fn advance_session(', 1)[1].split('/// Advance the global', 1)[0]
expected = '''slot: &AtomicU64) -> Option<u64> {
    let mut current = slot.load(Ordering::Acquire);
    loop {
        let next = session_step::next(current)?;
        match slot.compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(next),
            Err(now) => current = now,
        }
    }
}'''
if body.split() != expected.split() or src.count('advance_session(&SESSION)') != 1:
    raise SystemExit('review changed session publication adapter')
PY
scripts/verify-verus.sh --roots crates/hal/verus/session_step.rs
cd proofs/lean
export PATH="$PATH:$HOME/.elan/bin"
model=RkProofs/SessionChain.lean
lean -DwarningAsError=true "$model"
if out=$(sed 's/old < cap then/old ≤ cap then/' "$model" | lean --stdin 2>&1); then
    echo 'session exhaustion mutant survived' >&2
    exit 1
fi
grep -q 'case cons.update' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Session history: rejected publication after exhaustion'
