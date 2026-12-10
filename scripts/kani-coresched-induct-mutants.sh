#!/usr/bin/env bash
# Mutation gate for the inductive core-scheduling proof
# (hal/src/coresched_induct.rs). Base must pass; every mutant must be KILLED.
# Mutants are applied to a scratch copy of the repo, never the checkout.
# Runs Kani on justrust hosted.
set -u
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
W="${JCODE_SCRATCH_DIR:-/tmp}/rk-coresched-induct"
H=(--harness prove_coresched_inv_boot --harness prove_coresched_inv_step --harness prove_coresched_exit_releases_claim)
if command -v justrust >/dev/null 2>&1; then KANI=(justrust verify); else KANI=(cargo kani); fi
sync() { mkdir -p "$W"; rsync -a --delete --exclude target --exclude .git "$SRC/" "$W/"; }
run() { (cd "$W" && "${KANI[@]}" -p hal --lib "${H[@]}") >"$1" 2>&1; }
rc=0
sync
run "$W.base.log" && echo "BASE OK" || { echo "BASE FAIL"; tail -20 "$W.base.log"; exit 1; }
mut() { # name file old new
  sync
  python3 - "$W/$2" "$3" "$4" <<'PY' || { echo "$1 APPLY-FAILED"; rc=1; return; }
import sys
p,a,b=sys.argv[1:4]; s=open(p).read()
assert a in s, a; open(p,'w').write(s.replace(a,b,1))
PY
  if run "$W.$1.log"; then echo "$1 SURVIVED"; rc=1; else echo "$1 KILLED"; fi
}
C=crates/hal/src/coresched.rs
mut claim_any_tenant $C '    } else if word / HOLDERS == tenant && n < HOLDERS - 1 {' '    } else if n < HOLDERS - 1 {'
mut release_drops_all $C '    if word % HOLDERS <= 1 { 0 } else { word - 1 }' '    0'
mut release_keeps_word $C '    if word % HOLDERS <= 1 { 0 } else { word - 1 }' '    word'
mut claim_skips_fence $C '                    ph: Ph::Fence,
                },
                Some(w2),' '                    ph: Ph::Ready,
                },
                Some(w2),'
mut plan_no_release $C '        release: claim && held != NO_TENANT,' '        release: false,'
# ring3_exit never releasing is liveness-only (the safety invariant rightly
# survives it); `prove_coresched_exit_releases_claim` kills it.
mut exit_never_releases $C '        Ph::Kern => {
            if g.held != NO_TENANT {' '        Ph::Kern => {
            if false {'
mut fence_never_flushes crates/hal/src/mitigation_policy.rs '    if prev == next {' '    if true {'
exit $rc
