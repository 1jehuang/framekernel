#!/usr/bin/env bash
# Kani gate for the cross-CPU signal mailbox tenant-isolation harness
# (kernel/src/sigmail.rs `prove_take_only_own_mail`, composed by
# FormLang/RustIsolation.lean). Base must pass; every mutant must be KILLED.
# usage: RK_IMAGE=rk-kani scripts/cloud-qemu.sh --mem64 scripts/kani-sigmail-mutants.sh
set -u
cd "$(dirname "${BASH_SOURCE[0]}")/.."
F=crates/kernel/src/sigmail.rs
H=prove_take_only_own_mail
orig=$(mktemp); cp $F "$orig"; trap 'cp "$orig" $F; rm -f "$orig"' EXIT
run() { cargo kani -p kernel --lib --output-format terse --harness $H >"$1" 2>&1; }
rc=0
run /tmp/rk-sigmail-base.log && echo "BASE $H OK" || { echo "BASE $H FAIL"; tail -20 /tmp/rk-sigmail-base.log; exit 1; }
mut() { # name old new
  cp "$orig" $F
  python3 - "$2" "$3" <<'PY' || { echo "$1 APPLY-FAILED"; rc=1; return; }
import sys
p='crates/kernel/src/sigmail.rs'; s=open(p).read(); a,b=sys.argv[1],sys.argv[2]
assert a in s, a; s=s.replace(a,b,1); open(p,'w').write(s)
PY
  if run /tmp/rk-sigmail-$1.log; then echo "$1 SURVIVED"; rc=1; else echo "$1 KILLED"; fi
}
mut take_all_unparks '            if p != pid {' '            if false {'
mut take_other_sigs '        if let Some(bits) = self.sig.remove(&pid) {' '        if let Some(bits) = self.sig.pop_first().map(|(_, b)| b) {'
mut post_misroutes '        let e = self.sig.entry(pid).or_insert_with(|| {' '        let e = self.sig.entry(pid ^ 1).or_insert_with(|| {'
exit $rc
