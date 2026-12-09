#!/usr/bin/env bash
# Read CR4 on each AP before it is registered online. Instrument an archive only.
set -euo pipefail
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
rev=$(git -C "$root" rev-parse HEAD)
d=$(mktemp -d "${JCODE_SCRATCH_DIR:-${TMPDIR:-/tmp}}/ap-access.XXXXXXXX")
echo "source=$rev evidence=$d"
git -C "$root" archive "$rev" | tar -xC "$d"
cd "$d"; mkdir -p target; tar -cf target/dyn-rootfs.tar --files-from /dev/null
unset CARGO_TARGET_DIR
export CARGO_NET_OFFLINE=true RELEASE=1 QEMU_KVM=0 SMP=4 QEMU_EXTRA_ARGS=''
python3 - <<'PY'
from pathlib import Path
p = Path('crates/hal/src/smp.rs')
s = p.read_text()
needle = '        crate::uaccess::init_access_protection(false);'
assert s.count(needle) == 1
p.write_text(s.replace(needle, needle + '''
        let protection: u64;
        unsafe { asm!("mov {}, cr4", out(reg) protection, options(nostack, preserves_flags)); }
        crate::kprintln!("AP access readback: apic={} bits={}", crate::lapic::current_apic_id(), (protection >> 20) & 3);
'''))
PY
for pair in '+smep,+smap 3' '+smep,-smap 1' '-smep,-smap 0'; do
  read -r feature bits <<< "$pair"
  log=target/ap-$bits.log
  QEMU_CPU="max,$feature" timeout 240 bash scripts/run-qemu.sh >"$log" 2>&1 || { tail -20 "$log"; exit 1; }
  python3 - "$log" "$bits" <<'PY'
import re, sys
from pathlib import Path
lines = [x for x in Path(sys.argv[1]).read_bytes().splitlines() if x.startswith(b'AP access readback:')]
rows = [re.fullmatch(rb'AP access readback: apic=(\d+) bits=(\d+)', line) for line in lines]
if len(rows) != 3 or not all(rows) or len({int(m[1]) for m in rows}) != 3 or any(int(m[2]) != int(sys.argv[2]) for m in rows):
    raise SystemExit(f'incorrect AP access readbacks: {lines!r}')
print(*[x.decode() for x in lines], sep='\n')
PY
done
