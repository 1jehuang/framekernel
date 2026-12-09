#!/usr/bin/env bash
# Test-owned pages only. The second CPU reads each owner's marker and leaves
# its root before the first CPU destroys it. Not a scheduler migration test.
set -euo pipefail
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
tmp=$(mktemp -d "${JCODE_SCRATCH_DIR:-${TMPDIR:-/tmp}}/pcid-migrate.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
git -C "$root" archive HEAD | tar -xC "$tmp"
cd "$tmp"
python3 - <<'PY'
from pathlib import Path
p=Path('crates/hal/src/tlb.rs');p.write_text(p.read_text()+'\npub(crate) fn migration_loaded_pcid() -> u16 { hw::current_pcid() }\n')
p=Path('crates/hal/src/smp.rs'); s=p.read_text(); anchor='asm!("sti", "hlt", "cli", options(nomem, nostack));\n            }\n'; assert s.count(anchor)==1
s=s.replace(anchor, anchor + '            if index == 1 { migration_read(); }\n')
s+='''
use core::sync::atomic::AtomicU64 as MigrationWord;
static MIG_ROOT: MigrationWord = MigrationWord::new(0);
static MIG_VALUE: MigrationWord = MigrationWord::new(0);
const MIG_VA: u64 = 0x0000_0080_0600_0000;
pub fn migration_observe(root: u64) -> u64 {
    use core::sync::atomic::Ordering::{Acquire,Release};
    MIG_ROOT.store(root, Release);
    crate::percpu::send_resched_ipi(1);
    while MIG_ROOT.load(Acquire) != 0 { crate::tlb::service_pending(); core::hint::spin_loop(); }
    MIG_VALUE.load(Acquire)
}
fn migration_read() {
    use core::sync::atomic::Ordering::{Acquire,Release};
    let root = MIG_ROOT.load(Acquire);
    if root == 0 { return; }
    let before = crate::paging::active_pml4();
    crate::paging::switch_pml4(root);
    let assigned = crate::paging::root_pcid(root).expect("AP has PCIDE and tagged root");
    assert_ne!(assigned, 0);
    assert_eq!(crate::tlb::migration_loaded_pcid(), assigned, "AP CR3 tag mismatch");
    let mut buf = [0;8];
    crate::uaccess::copy_from_user(MIG_VA, &mut buf).unwrap();
    crate::paging::switch_pml4(before);
    MIG_VALUE.store(u64::from_le_bytes(buf), Release);
    MIG_ROOT.store(0, Release);
}
''';p.write_text(s)
p=Path('crates/kernel/src/lib.rs');s=p.read_text()
a='        assert_eq!(u64::from_le_bytes(buf), 0xA000 + tries as u64);';assert s.count(a)==1
s=s.replace(a,a+'\n        assert_eq!(hal::smp::migration_observe(a), 0xA000 + tries as u64);')
a='        hal::paging::destroy_user_pml4(b).expect("pcid-recycle: destroy b");';assert s.count(a)==1
s=s.replace(a,'''        assert_eq!(hal::smp::migration_observe(b), 0xB000 + tries as u64, "AP observed incorrect replacement marker");
'''+a); p.write_text(s)
PY
mkdir -p target; tar -cf target/dyn-rootfs.tar --files-from /dev/null
unset CARGO_TARGET_DIR; export CARGO_NET_OFFLINE=true SMP=2
if ! timeout 240 scripts/run-qemu-noinvpcid.sh >target/migration.log 2>&1; then tail -40 target/migration.log; exit 1; fi
grep -aF 'pcid-recycle ok:' target/migration.log
# Change only the AP expectation. The BSP still checks the original value.
sed -i 's/migration_observe(b), 0xB000/migration_observe(b), 0xB001/' crates/kernel/src/lib.rs
if timeout 240 scripts/run-qemu-noinvpcid.sh >target/negative.log 2>&1; then
    echo 'unexpected pass with wrong AP marker' >&2; exit 1
fi
grep -aF 'assertion `left == right` failed: AP observed incorrect replacement marker' target/negative.log
