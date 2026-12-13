#!/usr/bin/env bash
# Atomic linearization is an assumption. Pin the adapter alongside the proofs.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 scripts/verify-session-sites.py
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
if out=$(sed 's/(raw _entry : Nat) := raw/(raw entry : Nat) := selectTenant raw entry/' "$model" | lean --stdin 2>&1); then
    echo 'resolved override mutant survived' >&2
    exit 1
fi
grep -q 'unsolved goals' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'AP scope: rejected freezing the session fallback'
if out=$(sed 's/:= selectTenant issued observed/:= observed/' "$model" | lean --stdin 2>&1); then
    echo 'global adoption mutant survived' >&2
    exit 1
fi
grep -q 'unsolved goals' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'BSP to AP: rejected reloading global tenant at adoption'
if out=$(sed 's/else (none, s)$/else (none, claim s)/' "$model" | lean --stdin 2>&1); then
    echo 'invalid AP consumed work' >&2
    exit 1
fi
grep -q 'claim s = s' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'AP token: rejected consuming work on invalid dispatch'
