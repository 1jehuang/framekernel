#!/usr/bin/env bash
# Mutant gate for the hostile two-tenant QEMU fixture (crates/usertest/
# tenant_hostile.c, cases H1..H6). Each mutant removes the production check
# one case exercises; the default ./scripts/run-qemu.sh boot must then FAIL
# with a "[tenant_hostile] FAIL H<n>" line for that case. Base must pass.
# Mutants are applied to a scratch copy of the working tree, never the
# checkout. Local QEMU only (no cloud launch).
# usage: scripts/hostile-mutants.sh [H1 H2 ...]
set -u
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
W="${JCODE_SCRATCH_DIR:-/tmp}/rk-hostile-mutants"
# case|file|old (exactly once)|new|what it breaks
MUTANTS=(
  'H1|crates/kernel/src/linux_abi.rs|            } else if code >= 0 \|\| code == -6 {|            } else if false {|rt_sigqueueinfo to another tenant accepts a forged si_code (no EPERM)'
  'H2|crates/kernel/src/linux_abi/tasks.rs|    SCHED.lock().pids.set_max(max);|    let _ = max;|lowering pids.max is ignored (charges keep succeeding past it)'
  'H3|crates/kernel/src/tenant_route.rs|        Route::Denied => Err(-13),|        Route::Denied => Ok(false),|denied destinations (IMDS, host address) rewritten instead of refused'
  'H4|crates/kernel/src/linux_abi.rs|        uaccess::copy_to_user(user_ptr, src).or_else(\|_\| {\n            if self.fault_in_range_rw(user_ptr, src.len(), true) {|        uaccess::copy_to_user(user_ptr, src).or_else(\|_\| {\n            if user_ptr >= 0xffff_8000_0000_0000 {\n                return Ok(());\n            }\n            if self.fault_in_range_rw(user_ptr, src.len(), true) {|syscall copy-out treats a faulting kernel-half pointer as success (no EFAULT)'
  'H5|crates/kernel/src/elf.rs|    let rand_bytes = at_random_bytes(hal::rng::try_hardware_entropy_u64)|    let rand_bytes = at_random_bytes(\|\| Some(0x5eed))|exec AT_RANDOM is a constant, not fresh entropy'
  'H6|crates/kernel/src/linux_abi/tasks/live_snapshot.rs|            let vfs = cur.vfs.fork_from(&snap.vfs);|            let vfs = cur.vfs.share();|thawed tenant shares the freezer live VFS (root not its own)'
)
want=("$@")
rm -rf "$W"; mkdir -p "$W"
(cd "$SRC" && git ls-files -co --exclude-standard -z | xargs -0 cp --parents -t "$W" 2>/dev/null)
mkdir -p "$W/target"
boot() { # log
  (cd "$W" && ./scripts/run-qemu.sh) >"$1" 2>&1
}
if ! boot "$W/base.log"; then
  grep -a '\[tenant_hostile\]\|FAIL\|error' "$W/base.log" | tail -20
  echo "hostile-mutants: BASE FAILED (fix the fixture first)"; exit 1
fi
grep -aq '\[tenant_hostile\] PASS' "$W/base.log" || { echo "hostile-mutants: base did not run tenant_hostile"; exit 1; }
echo "hostile-mutants: base PASS"
rc=0
for m in "${MUTANTS[@]}"; do
  IFS='|' read -r id f old new what <<<"${m//\\|/$'\x01'}"
  old=${old//$'\x01'/|}; new=${new//$'\x01'/|}; old=${old//\\n/$'\n'}; new=${new//\\n/$'\n'}
  if (( ${#want[@]} )) && [[ " ${want[*]} " != *" $id "* ]]; then continue; fi
  cp "$W/$f" "$W/$f.orig"
  if ! OLD="$old" NEW="$new" python3 - "$W/$f" <<'EOF'
import os, sys
p = sys.argv[1]; s = open(p).read(); o = os.environ["OLD"]
if s.count(o) != 1:
    sys.exit(1)
open(p, "w").write(s.replace(o, os.environ["NEW"]))
EOF
  then
    echo "hostile-mutants: $id APPLY-FAILED (pattern not exactly once in $f)"; rc=1; rm -f "$W/$f.orig"; continue
  fi
  boot "$W/$id.log"; brc=$?
  # cp, not mv: the restored file must be newer than the mutant build.
  cp "$W/$f.orig" "$W/$f"; rm -f "$W/$f.orig"
  if grep -aq "\[tenant_hostile\] FAIL $id" "$W/$id.log"; then
    echo "hostile-mutants: $id KILLED ($what): $(grep -a "\[tenant_hostile\] FAIL $id" "$W/$id.log" | head -1)"
  elif [[ $brc != 0 ]] && ! grep -aq '\[tenant_hostile\]' "$W/$id.log"; then
    echo "hostile-mutants: $id VACUOUS (boot/build failed before the fixture ran, rc=$brc)"; rc=1
  else
    echo "hostile-mutants: $id SURVIVED ($what) rc=$brc"; rc=1
  fi
done
[[ $rc == 0 ]] && echo "hostile-mutants: all killed" || echo "hostile-mutants: FAILURES"
exit $rc
