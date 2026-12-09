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
cp "$root/target/dyn-rootfs.tar" target/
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
p.write_text(s.replace(needle, '\n'.join(before + [needle] + after + [
    'assert_eq!(dr7, DR7_RESET);',
    'if bsp { crate::kprintln!("debug address readback: four dirty slots cleared"); }'])))
PY
export CARGO_NET_OFFLINE=true
timeout 240 scripts/run-qemu.sh >target/positive.log 2>&1 || { tail -30 target/positive.log; exit 1; }
grep -aF 'debug address readback: four dirty slots cleared' target/positive.log
sed -i '/^ *"mov dr3, {z}",$/d' crates/hal/src/debugreg.rs
rc=0; timeout 240 scripts/run-qemu.sh >target/negative.log 2>&1 || rc=$?
[[ $rc == 35 ]]
grep -aF 'assertion `left == right` failed: DR3 not cleared' target/negative.log
