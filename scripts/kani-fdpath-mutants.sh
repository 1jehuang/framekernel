#!/usr/bin/env bash
# Kani gate for per-path fd quota (kernel/src/ownership.rs `kani_fd_paths`):
# every fd-creating path and its error unwinds move the tenant ledger by
# exactly the fds left open. Base must pass; every mutant must be KILLED.
# Mutants run on a scratch `git archive` copy, never the working tree.
# usage: RK_NO_LAUNCH=1 RK_IMAGE=rk-kani scripts/cloud-qemu.sh --mem64 scripts/kani-fdpath-mutants.sh
set -u
cd "$(dirname "${BASH_SOURCE[0]}")/.."
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
git archive HEAD | tar -x -C "$W" 2>/dev/null || cp -a . "$W"
F=crates/kernel/src/ownership.rs
HS=(prove_fdpath_single prove_fdpath_pair prove_fdpath_dupfd prove_fdpath_dup2
    prove_fdpath_scm_rights prove_fdtable_charge_matches_slots)
args=(); for h in "${HS[@]}"; do args+=(--harness "$h"); done
cp "$W/$F" "$W/orig.rs"
run() { (cd "$W" && cargo kani -p kernel --lib --output-format terse "${args[@]}") >"$1" 2>&1; }
rc=0
[ -n "${FDMUT_N:-}" ] || run /tmp/rk-fdpath-base.log && echo "BASE OK${FDMUT_N:+ (skipped)}" || { echo "BASE FAIL"; tail -30 /tmp/rk-fdpath-base.log; exit 1; }
i=0
# FDMUT_N=k[,k..] runs only those mutants (1-based) and skips the base run
# (already recorded BASE OK) so a subset fits one hosted job.
mut() { # name old new
  i=$((i+1)); [ -n "${FDMUT_N:-}" ] && [[ ",$FDMUT_N," != *",$i,"* ]] && return
  cp "$W/orig.rs" "$W/$F"
  python3 - "$W/$F" "$2" "$3" <<'PY' || { echo "$1 APPLY-FAILED"; rc=1; return; }
import sys
p,a,b=sys.argv[1:]; s=open(p).read()
assert a in s, a; s=s.replace(a,b,1); open(p,'w').write(s)
PY
  if run /tmp/rk-fdpath-$1.log; then echo "$1 SURVIVED"; rc=1; else echo "$1 KILLED"; fi
}
mut pair_no_unwind '                self.take(fa);
                Err(full)' '                Err(full)'
mut take_no_refund '        self.ledger.sub(sub);
        Some(e)' '        Some(e)'
mut install_uncharged '        if add > 0 && self.ledger.try_add(add).is_err() {' '        if add > 1 && self.ledger.try_add(add).is_err() {'
mut install_leaks_on_err '            return Err(e);
        }
        self.charged = charged;' '            self.ledger.add_forced(1);
            return Err(e);
        }
        self.charged = charged;'
mut dupfd_ignores_min '        let Some(fd) = (min..self.slots.len())' '        let Some(fd) = (0..self.slots.len())'
mut pair_full_flag '            Err((_, full)) => {
                self.take(fa);
                Err(full)' '            Err((_, _full)) => {
                self.take(fa);
                Err(false)'
exit $rc
