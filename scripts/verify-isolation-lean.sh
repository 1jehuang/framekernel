#!/usr/bin/env bash
# Lean link for the composed tenant-isolation machine's extracted ops
# (RkProofs.RustIsolationGen, used by RkProofs.RustIsolation).
#
# 1. Drift: quota_step.rs, mount_path.rs, tenant_roots.rs, pid_space.rs and
#    cpu_acct.rs must still generate exactly proofs/lean/RkProofs/
#    RustIsolationGen.lean (scripts/isolation_ops_lean.py --check).
# 2. Proof: RkProofs.RustIsolation compiles with no sorry and only standard
#    axioms (noninterference with C2/C3 discharged, roots_disjoint,
#    quota/pid/cpu properties of the extracted ops).
# 3. Mutants: each semantic mutation of those Rust bodies must fail the drift
#    check AND break the Lean proof (or be rejected by the extractor). A
#    control (unmutated) sandbox build must pass first.
# Needs the RkProofs oleans (lake build) to exist.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
X="$ROOT/scripts/isolation_ops_lean.py"
LEAN="${LEAN_DIR:-$ROOT/proofs/lean}"  # LEAN_DIR: a copy of proofs/lean (keeps the stock build untouched)
KSRC="${KERNEL_SRC_DIR:-$ROOT/crates/kernel/src}"
cd "$LEAN"

echo "[isolation-lean] drift check"
KERNEL_SRC_DIR="$KSRC" python3 "$X" --check

echo "[isolation-lean] lake build RkProofs.RustIsolation"
lake build RkProofs.RustIsolation >/dev/null
T=(noninterference respect consistent tstep_view roots_disjoint admitted_ok underP_eq pids_isolated
   shm_isolated cpu_isolated files_isolated quota_reach pid_reach spawn_first chargeStep_some
   cpuCharge_exact cpuCharge_mono statStep_mono)
ax=$(printf 'import RkProofs.RustIsolation\n%s\n' \
  "$(for t in "${T[@]}"; do echo "#print axioms FormLang.RustIsolation.$t"; done)" | lake env lean --stdin 2>&1)
if grep -Eq 'sorryAx|error' <<<"$ax"; then echo "$ax"; echo "[isolation-lean] FAIL: sorry/error"; exit 1; fi
if grep -o 'axioms: \[[^]]*\]' <<<"$ax" | tr -d '[]' | tr ',' '\n' | sed 's/axioms://; s/ //g' \
   | grep -v '^$' | grep -vxE 'propext|Classical.choice|Quot.sound' | grep -q .; then
  echo "$ax"; echo "[isolation-lean] FAIL: non-standard axiom"; exit 1; fi
[ "$(grep -c 'depends on axioms\|does not depend on any axioms' <<<"$ax")" = "${#T[@]}" ] \
  || { echo "$ax"; echo "[isolation-lean] FAIL: missing theorem"; exit 1; }

echo "[isolation-lean] mutants (each must break the Lean link)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/RkProofs" "$tmp/k"
cp -r "$LEAN/.lake/packages/form-lang/.lake/build/lib/lean/." "$tmp/"
cp "$LEAN/.lake/build/lib/lean/RkProofs/"*.olean "$tmp/RkProofs/"
cp "$LEAN/RkProofs/RustIsolation.lean" "$tmp/RkProofs/"
FILES=(quota_step.rs mount_path.rs tenant_roots.rs pid_space.rs cpu_acct.rs)
reset_k() { local f; for f in "${FILES[@]}"; do cp "$KSRC/$f" "$tmp/k/$f"; done; }
build() {  # 0 = proofs hold, 1 = proof broken, 2 = extractor rejected
  KERNEL_SRC_DIR="$tmp/k" ISOLATION_LEAN_OUT="$tmp/RkProofs/RustIsolationGen.lean" \
    python3 "$X" --write >"$tmp/last.log" 2>&1 || return 2
  local f
  for f in RustIsolationGen RustIsolation; do
    (cd "$tmp" && LEAN_PATH="$tmp" lean --root="$tmp" "RkProofs/$f.lean" -o "RkProofs/$f.olean" >"$tmp/last.log" 2>&1) || return 1
    if grep -q 'error\|sorry' "$tmp/last.log"; then return 1; fi
  done
}
reset_k
build || { cat "$tmp/last.log"; echo "[isolation-lean] FAIL: control (unmutated) does not compile in sandbox"; exit 1; }
echo "[isolation-lean] control compiles in sandbox"
# "file|python-old|python-new|what it breaks"
mutants=(
  'quota_step.rs|    if n > max \|\| used > max - n {|    if n > max {|memory.max exceeded (quota_reach)'
  'tenant_roots.rs|                \|\| is_under_bytes(&root, &self.roots[i])|                \|\| false|C2: a root nested under another tenant root admitted (roots_disjoint)'
  'tenant_roots.rs|                \|\| is_under_bytes(&self.roots[i], &root);|                \|\| false;|C2: a root covering another tenant root admitted (roots_disjoint)'
  'tenant_roots.rs|\|\| root.len() <= 1 {|\|\| root.len() < 1 {|C2: tenant root / admitted (roots_disjoint)'
  'tenant_roots.rs|let busy = self.tenants[i] == tenant|let busy = false|C2: a tenant mounts a second root'
  'mount_path.rs|(path.len() == prefix.len() \|\| path[prefix.len() as int] == 0x2f)|(path.len() == prefix.len() \|\| path[prefix.len() as int] != 0x2f)|under_spec accepts /ab under /a (underP_eq, roots_disjoint)'
  'pid_space.rs|        self.next = p + 1;|        self.next = p;|C3: visible pid reissued while live (pid_reach)'
  'pid_space.rs|        if self.next > PID_LAST {|        if self.next > PID_LAST + 1 {|pid space passes pid_max (pidAlloc_some)'
  'cpu_acct.rs|    let d = if now > since { now - since } else { 0 };|    let d = if now > since { now - since + 1 } else { 0 };|cgroup slice over-billed (cpuCharge_exact)'
  'cpu_acct.rs|    let s = if sys < ps {|    let s = if false {|cpu.stat system_usec goes backward (statStep_mono)'
)
for m in "${mutants[@]}"; do
  IFS='|' read -r f old new what <<<"${m//\\|/$'\x01'}"
  old=${old//$'\x01'/|}; new=${new//$'\x01'/|}
  reset_k
  if ! OLD="$old" NEW="$new" python3 - "$tmp/k/$f" <<'EOF'
import os, sys
p = sys.argv[1]; s = open(p).read(); o = os.environ["OLD"]; n = os.environ["NEW"]
if s.count(o) != 1:
    sys.exit(1)
open(p, "w").write(s.replace(o, n))
EOF
  then echo "[isolation-lean] FAIL: mutant did not apply exactly once: $what"; exit 1; fi
  if KERNEL_SRC_DIR="$tmp/k" python3 "$X" --check >/dev/null 2>&1; then
    echo "[isolation-lean] FAIL: drift check missed: $what"; exit 1; fi
  rc=0; build || rc=$?
  case $rc in
    0) echo "[isolation-lean] FAIL: Lean proofs survived mutant: $what"; exit 1;;
    2) echo "[isolation-lean] mutant rejected by extractor (ok): $what";;
    *) echo "[isolation-lean] mutant killed: $what"; grep -m1 -o 'error[^:]*: .\{0,100\}' "$tmp/last.log" | sed 's/^/    /' || true;;
  esac
done
echo "[isolation-lean] PASS"
