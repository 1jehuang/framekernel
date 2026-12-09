#!/usr/bin/env bash
# Instrument only an archived checkout. Never enable a breakpoint.
set -euo pipefail
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
rev=$(git -C "$root" rev-parse 'HEAD^{commit}')
d=$(mktemp -d "${JCODE_SCRATCH_DIR:-${TMPDIR:-/tmp}}/debugreg-readback.XXXXXXXX")
echo "source=$rev evidence=$d"
git -C "$root" archive "$rev" | tar -x -C "$d"
cd "$d"
mkdir -p target
# The reset checks run during CPU bring-up; no user workload is needed.
tar -cf target/dyn-rootfs.tar --files-from /dev/null
unset CARGO_TARGET_DIR
python3 - <<'PY'
from pathlib import Path
p = Path('crates/hal/src/debugreg.rs')
s = p.read_text()
needle = '        let dr7 = hw::reset_cpu();'
assert s.count(needle) == 1
before = ['unsafe { core::arch::asm!("mov dr7, {}", in(reg) DR7_RESET); }']
after = []
for n in range(4):
    before += [f'unsafe {{ core::arch::asm!("mov dr{n}, {{}}", in(reg) {0x1000 + n*8}u64); }}']
    read = f'let v: u64; unsafe {{ core::arch::asm!("mov {{}}, dr{n}", out(reg) v); }}'
    before += [read, f'assert_eq!(v, {0x1000 + n*8});']
    after += [read, f'assert_eq!(v, 0, "DR{n} not cleared");']
read_status = 'let status: u64; unsafe { core::arch::asm!("mov {}, dr6", out(reg) status); }'
# B0..B3 report prior hits; setting these status bits does not arm DR7.
# Ignore reserved and feature-dependent DR6 bits in both observations.
before += ['unsafe { core::arch::asm!("mov dr6, {}", in(reg) (DR6_RESET | 15)); }',
           read_status, 'assert_eq!(status & 15, 15, "DR6 seed not observed");']
after += [read_status, 'assert_eq!(status & 15, 0, "DR6 hit status not cleared");']
p.write_text(s.replace(needle, '\n'.join(before + [needle] + after + [
    'assert_eq!(dr7, DR7_RESET);',
    'crate::kprintln!("debug address readback: four dirty slots cleared bsp={}", bsp);'])))
PY
export CARGO_NET_OFFLINE=true
SMP=4 timeout 240 scripts/run-qemu.sh >target/positive.log 2>&1 || { tail -30 target/positive.log; exit 1; }
[[ $(grep -acFx 'debug address readback: four dirty slots cleared bsp=true' <(tr -d '\r' <target/positive.log)) == 1 ]]
[[ $(grep -acFx 'debug address readback: four dirty slots cleared bsp=false' <(tr -d '\r' <target/positive.log)) == 3 ]]
grep -aF 'SMP bring-up ok: 4/4 CPUs online' target/positive.log
cp crates/hal/src/debugreg.rs target/instrumented-debugreg.rs
sed -i '/^ *"mov dr3, {z}",$/d' crates/hal/src/debugreg.rs
rc=0; timeout 240 scripts/run-qemu.sh >target/negative.log 2>&1 || rc=$?
[[ $rc == 35 ]]
grep -aF 'assertion `left == right` failed: DR3 not cleared' target/negative.log
# Keep the asm operand in use while dropping the DR6 write only.
sed 's/"mov dr6, {dr6}"/"\/* {dr6} *\/"/' target/instrumented-debugreg.rs >crates/hal/src/debugreg.rs
rc=0; timeout 240 scripts/run-qemu.sh >target/negative-dr6.log 2>&1 || rc=$?
[[ $rc == 35 ]]
grep -aF 'assertion `left == right` failed: DR6 hit status not cleared' target/negative-dr6.log
