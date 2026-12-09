#!/usr/bin/env bash
# Worker user PTEs and a device grant cannot coexist in one allocation lifetime.
# Exercise both directions on one physical address, without forging a token.
set -euo pipefail
case "${1:-intel}" in
    intel) mode=1; unit=VT-d ;;
    amd) mode=amd; unit=AMD-Vi ;;
    *) echo 'usage: run-qemu-combined-retirement.sh [intel|amd]' >&2; exit 2 ;;
esac
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
tmp=$(mktemp -d "${JCODE_SCRATCH_DIR:-${TMPDIR:-/tmp}}/combined-retire.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
rev=$(git -C "$root" rev-parse HEAD); echo "Combined retirement clean source: $rev"
git -C "$root" archive "$rev" | tar -x -C "$tmp"
cd "$tmp"
python3 - <<'PY'
from pathlib import Path
p = Path('crates/hal/src/nvme.rs')
s = p.read_text()
anchor = '    impl NvmeController {'
assert s.count(anchor) == 1
s = s.replace(anchor, anchor + r'''
        // The fixture owns an isolated QEMU disk; LBAs 32..40 are preseeded by the host.
        pub(super) fn write_witness_page(&mut self, f: &PhysFrame) -> Result<(), &'static str> {
            let mut cmd = SqEntry::ZERO;
            cmd.cdw0 = 0x01;
            cmd.nsid = 1;
            cmd.prp1 = f.addr();
            cmd.cdw10 = 32;
            cmd.cdw12 = 7;
            self.submit(true, cmd, &[]).map(|_| ())
        }
        // Test-only: submit through the production PRP grant gate to the caller's page.
        pub(super) fn identify_into_granted(&mut self, f: &PhysFrame) -> Result<[u8; 20], &'static str> {
            let mut cmd = SqEntry::ZERO;
            cmd.cdw0 = 0x06;
            cmd.prp1 = f.addr();
            cmd.cdw10 = 1;
            self.submit(false, cmd, &[])?;
            let mut serial = [0; 20];
            // SAFETY: the completed Identify wrote this allocated and still pinned page;
            // the serial is within the initialized 4 KiB response, at offsets 4..24.
            unsafe { core::ptr::copy_nonoverlapping(crate::phys::ptr::<u8>(f.addr()).add(4), serial.as_mut_ptr(), 20); }
            Ok(serial)
        }
''')
anchor = '        let serial = ctrl.identify_serial()?;'
assert s.count(anchor) == 1
p.write_text(s.replace(anchor, r'''        let serial = ctrl.identify_serial()?;
        use crate::{iommu, mm, paging};
        use paging::PageFlags;
        assert!(iommu::translates(dev));
        let kernel = paging::active_pml4();
        let user = paging::create_user_pml4().unwrap();
        let va = 0x6432_1000_0000;
        assert_eq!(paging::translate(va), None);
        let alloc = || mm::alloc_frame_charged().unwrap();
        let f = alloc();
        let addr = f.addr();
        iommu::map_dma(dev, &f, true)?;
        assert!(iommu::granted(dev, addr));
        assert!(serial.iter().any(|b| *b != 0));
        assert_eq!(ctrl.identify_into_granted(&f)?, serial);
        for pinned in [true, false] {
            assert_eq!(mm::is_dma_pinned(addr), pinned);
            paging::switch_pml4(user);
            assert_eq!(paging::map_4k_borrowed(va, &f, PageFlags::USER_RO),
                       Err("user mapping of a DMA-pinned frame"));
            assert_eq!(paging::translate(va), None);
            paging::switch_pml4(kernel);
            if pinned { assert!(iommu::unmap_dma(dev, &f)); }
        }
        mm::dealloc_frame(f);
        let f = alloc();
        assert_eq!(f.addr(), addr);
        // Negative control: the very same VA, flags and PFN now admit a user leaf.
        paging::switch_pml4(user);
        let refs = mm::shared_frame_stats();
        let owner = f.into_shared().unwrap();
        paging::map_4k_shared(va, owner.frame(), PageFlags::USER_RO)?;
        owner.release();
        assert_eq!(paging::translate(va), Some(addr));
        let mut observed = [0xffu8; 4096];
        crate::uaccess::copy_from_user(va, &mut observed).expect("read recycled DMA page through user leaf");
        assert!(observed.iter().all(|b| *b == 0), "device payload visible through recycled user PTE");
        let stale = paging::unmap_4k_stale(va).unwrap();
        assert_eq!(paging::translate(va), None);
        assert_eq!(mm::shared_frame_stats(), (refs.0 + 1, refs.1));
        let ack = paging::flush_stale(stale.root());
        assert!(ack.acked());
        let _ = paging::retire_stale(stale, &ack);
        assert_eq!(mm::shared_frame_stats(), (refs.0, refs.1 + 1));
        let f = alloc();
        assert_eq!(f.addr(), addr);
        paging::map_4k(va, f, PageFlags::USER_RW)?;
        observed.fill(0xa5);
        crate::uaccess::copy_to_user(va, &observed).expect("dirty owned user page");
        observed.fill(0);
        crate::uaccess::copy_from_user(va, &mut observed).expect("read back dirty user page");
        assert!(observed.iter().all(|b| *b == 0xa5));
        let stale = paging::unmap_4k_stale(va).unwrap();
        let ack = paging::flush_stale(stale.root());
        let Some(paging::Unmapped::Owned(f)) = paging::retire_stale(stale, &ack) else {
            panic!("covered private leaf not retired");
        };
        assert_eq!(f.addr(), addr);
        paging::switch_pml4(kernel);
        assert!(iommu::map_dma(dev, &f, true).is_err());
        assert!(!mm::is_dma_pinned(addr) && !iommu::granted(dev, addr));
        mm::dealloc_frame(f);
        let f = alloc();
        assert_eq!(f.addr(), addr);
        iommu::map_dma(dev, &f, true)?;
        ctrl.read_page(32, &mut observed)?;
        assert!(observed.iter().all(|b| *b == 0x6d), "scratch witness missing");
        ctrl.write_witness_page(&f)?;
        ctrl.read_page(32, &mut observed)?;
        assert!(observed.iter().all(|b| *b == 0), "user payload survived recycled device grant");
        assert!(iommu::granted(dev, addr) && iommu::unmap_dma(dev, &f));
        mm::dealloc_frame(f);
        paging::destroy_user_pml4(user)?;
        crate::kprintln!("combined retirement: same PFN crossed DMA/user only after allocator free; last shared PTE retired");
        crate::kprintln!("combined retirement: completed Identify serial matched, all 4096 bytes zero via recycled user leaf");
        if iommu::translates(dev) { crate::exit_qemu(0x10); }'''))
PY
unset CARGO_TARGET_DIR
export CARGO_NET_OFFLINE=true SMP=4 IOMMU="$mode" RK_REQUIRE_IOMMU=1 QEMU_EXTRA_ARGS='-nic none'
mkdir -p target
tar -cf target/dyn-rootfs.tar --files-from /dev/null
# Exclusive archive-local backing file. Seed neighbors too, so the host can
# distinguish the intended device write from truncation or an off-by-one LBA.
python3 - <<'SEED'
from pathlib import Path
with Path('target/nvme-scratch.img').open('xb') as disk:
    disk.truncate(8 << 20)
    disk.seek(31 * 512)
    disk.write(bytes([0x6d]) * (10 * 512))
SEED
timeout 300 scripts/run-qemu.sh >target/serial.log 2>&1 || { tail -60 target/serial.log >&2; exit 1; }
grep -aF '4/4 CPUs online' target/serial.log
grep -aE "IOMMU: $unit unit 0 at .* translating" target/serial.log
grep -aF 'combined retirement: same PFN crossed DMA/user only after allocator free; last shared PTE retired' target/serial.log
grep -aF 'combined retirement: completed Identify serial matched, all 4096 bytes zero via recycled user leaf' target/serial.log
python3 - <<'CHECK'
from pathlib import Path
with Path('target/nvme-scratch.img').open('rb') as disk:
    disk.seek(31 * 512)
    expected = bytes([0x6d]) * 512 + bytes(4096) + bytes([0x6d]) * 512
    if disk.read(len(expected)) != expected:
        raise SystemExit('scratch witness payload or adjacent sectors mismatched')
print('combined retirement: device wrote 4096 zero bytes from recycled user PFN; adjacent sectors unchanged')
CHECK
