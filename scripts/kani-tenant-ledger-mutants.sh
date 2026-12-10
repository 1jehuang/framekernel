#!/usr/bin/env bash
# Kani gate for kernel/src/tenant_ledger.rs: per-tenant mount/DMA ledger keeps
# used<=max under racing set_max, and destroy zeroes exactly one tenant.
# Base must pass; every mutant must be KILLED. Mutants run on a git-archive copy.
# usage: RK_NO_LAUNCH=1 RK_IMAGE=rk-kani scripts/cloud-qemu.sh --mem64 scripts/kani-tenant-ledger-mutants.sh
set -u
cd "$(dirname "${BASH_SOURCE[0]}")/.."
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
git archive HEAD | tar -x -C "$W" 2>/dev/null || cp -a . "$W"
F=crates/kernel/src/tenant_ledger.rs
args=(--harness prove_steps_keep_usage_le_limit --harness prove_cas_race_with_set_max
      --harness prove_destroy_zeroes_only_that_tenant
      --harness prove_tenant_domain_excludes_kernel
      --harness prove_tenant_session_never_kernel_domain)
cp "$W/$F" "$W/orig.rs"
run() { (cd "$W" && cargo kani -p kernel --lib --output-format terse "${args[@]}") >"$1" 2>&1; }
rc=0
run /tmp/rk-tl-base.log && echo "BASE OK" || { echo "BASE FAIL"; tail -30 /tmp/rk-tl-base.log; exit 1; }
mut() {
  cp "$W/orig.rs" "$W/$F"
  python3 - "$W/$F" "$2" "$3" <<'PY' || { echo "$1 APPLY-FAILED"; rc=1; return; }
import sys
p,a,b=sys.argv[1:]; s=open(p).read()
assert a in s, a; s=s.replace(a,b,1); open(p,'w').write(s)
PY
  if run /tmp/rk-tl-$1.log; then echo "$1 SURVIVED"; rc=1; else echo "$1 KILLED"; fi
}
mut charge_lt_check 'Some(v) if v <= m' 'Some(v) if v <= m.saturating_add(1)'
mut charge_wrapping 'match u.checked_add(n) {' 'match Some(u.wrapping_add(n)) {'
mut release_wraps 'match u.checked_sub(n) {' 'match Some(u.wrapping_sub(n)) {'
mut destroy_keeps 'pack(0, unpack(w).1)' 'pack(unpack(w).0 / 2, unpack(w).1)'
mut set_max_clamps 'pack(unpack(w).0, max)' 'pack(unpack(w).0.min(max.saturating_add(1)), max.saturating_add(1))'
mut cell_tenant_alias 'self.cells.get(t as usize)' 'self.cells.get((t as usize) & !1)'
mut tenant_includes_kernel 'd > hal::mm::DEFAULT_DOMAIN &&' 'd >= hal::mm::DEFAULT_DOMAIN &&'
mut tenant_session_kernel_ok 'SessionKind::Tenant => is_tenant_domain(d),' 'SessionKind::Tenant => d != 0,'
exit $rc
