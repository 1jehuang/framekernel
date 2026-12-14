#!/usr/bin/env bash
# Refuse the first ordinary and leased AP entries independently, in one clean guest.
set -euo pipefail
export GIT_NO_REPLACE_OBJECTS=1
cd "$(dirname "$0")/.."
rev=$(git rev-parse --verify --end-of-options "${1:-HEAD}^{commit}")
scratch=${JCODE_SCRATCH_DIR:-$HOME/.cache/rk-tests}
mkdir -p "$scratch"
d=$(mktemp -d "$scratch/ap-refusals.XXXXXXXX")
echo "AP refusals: $rev in $d"
git archive "$rev" | tar -x -C "$d"
python3 -I scripts/check-revision-tree.py "$(git rev-parse "$rev^{tree}")" "$d"
cd "$d"
python3 - <<'PY'
from pathlib import Path
p = Path('crates/kernel/src/linux_abi/tasks.rs')
s = p.read_text()
for arg in ('regs', '&regs'):
    call = f'hal::syscall::try_resume_user({arg}, pml4, super::handle_syscall)'
    if s.count(call) != 1:
        raise SystemExit('review AP resume sites')
    # Separate block-local statics. Leave the real retry and handback logic intact.
    s = s.replace(call, '''{
        use core::sync::atomic::{AtomicBool, Ordering};
        static FIRST: AtomicBool = AtomicBool::new(true);
        if FIRST.swap(false, Ordering::SeqCst) { Err(-1) } else { ''' + call + ''' }
    }''')
retry = 'enter().unwrap_or_else(|errno| errno)'
restore = 'lease::refused_entry(cpu);'
if s.count(retry) != 1 or s.count(restore) != 1:
    raise SystemExit('review AP recovery branches')
s = s.replace(retry, '{ let r = ' + retry + '; if r == AP_IDLE_EXIT { hal::kprintln!("AP retry reached idle"); } r }')
s = s.replace(restore, restore + ' hal::kprintln!("AP refused lease returned");')
p.write_text(s)
PY
export RUSTC_QEMU_RUN_DIR="$d/target" RUSTC_QEMU_SERIAL_LOG="$d/target/qemu-rustc.serial.log"
scripts/run-qemu-smp4-leases.sh
LC_ALL=C awk '{sub(/\r$/, "")}
  /^AP retry reached idle$/ {retry++}
  /^AP refused lease returned$/ {returned++}
  END {exit !(retry == 1 && returned == 1)}' "$RUSTC_QEMU_SERIAL_LOG" ||
  { echo 'FAIL: expected one ordinary retry and one leased refusal' >&2; exit 1; }
echo 'PASS: ordinary AP retry and refused lease handback'
