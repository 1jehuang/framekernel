#!/usr/bin/env bash
# Suppress both startup IPIs in a disposable tree. The BSP must stop boot.
set -euo pipefail
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/ap-timeout.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
cd "$root"
revision=$(git rev-parse --verify 'HEAD^{commit}')
printf 'AP check-in timeout clean source: %s\n' "$revision"
git archive "$revision" | tar -x -C "$tmp"
cd "$tmp"
unset CARGO_TARGET_DIR
mkdir -p target
tar -cf target/dyn-rootfs.tar --files-from /dev/null
cp crates/hal/src/smp.rs target/original-smp.rs
for stop in 2 3; do # expected online count includes the BSP
python3 - "$stop" <<'PY'
from pathlib import Path
import sys
p = Path('crates/hal/src/smp.rs')
s = Path('target/original-smp.rs').read_text()
sipi = 'crate::lapic::send_ipi(lapic_base, apic_id as u32, 0x0000_4600 | SIPI_VECTOR);'
assert s.count(sipi) == 2
mark = 'let online = || ONLINE_CPUS.load(Ordering::Acquire) >= expected;'
assert s.count(mark) == 1
s = s.replace(mark, 'crate::kprintln!("AP mailbox published expected={expected} apic={apic_id}");\n            ' + mark)
p.write_text(s.replace(sipi, f'if expected != {int(sys.argv[1])} {{ {sipi} }}'))
PY
rc=0
SMP=4 CARGO_NET_OFFLINE=true timeout 300 scripts/run-qemu.sh >target/serial.log 2>&1 || rc=$?
mapfile -t attempts < <(tr -d '\r' <target/serial.log | sed -nE 's/^AP mailbox published expected=([0-9]+) apic=([0-9]+)$/\1:\2/p')
[[ ${#attempts[@]} == $((stop - 1)) ]]
for ((i=0; i<stop-1; i++)); do [[ ${attempts[i]%%:*} == $((i+2)) ]]; done
last=${attempts[stop-2]#*:}
if [[ $rc != 35 ]] || ! grep -aF "AP $last did not check in; stopping before mailbox reuse" target/serial.log; then
    cat target/serial.log >&2
    exit 1
fi
printf 'Verified mailbox publications: %s\n' "${attempts[*]}"
done
