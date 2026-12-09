#!/usr/bin/env bash
# Worker user PTEs and a device grant cannot coexist in one allocation lifetime.
# Exercise both directions on one physical address, without forging a token.
set -euo pipefail
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
tmp=$(mktemp -d "${JCODE_SCRATCH_DIR:-${TMPDIR:-/tmp}}/combined-retire.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
git -C "$root" archive HEAD | tar -x -C "$tmp"
cd "$tmp"
python3 - <<'PY'
from pathlib import Path
p = Path('crates/hal/src/nvme.rs')
s = p.read_text()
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
        let stale = paging::unmap_4k_stale(va).unwrap();
        assert_eq!(paging::translate(va), None);
        assert_eq!(mm::shared_frame_stats(), (refs.0 + 1, refs.1));
        let ack = paging::flush_stale(stale.root());
        assert!(ack.acked());
        let _ = paging::retire_stale(stale, &ack);
        assert_eq!(mm::shared_frame_stats(), (refs.0, refs.1 + 1));
        let f = alloc();
        assert_eq!(f.addr(), addr);
        paging::map_4k(va, f, PageFlags::USER_RO)?;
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
        assert!(iommu::granted(dev, addr) && iommu::unmap_dma(dev, &f));
        mm::dealloc_frame(f);
        paging::destroy_user_pml4(user)?;
        crate::kprintln!("combined retirement: same PFN crossed DMA/user only after allocator free; last shared PTE retired");
        if iommu::translates(dev) { crate::exit_qemu(0x10); }'''))
PY
unset CARGO_TARGET_DIR
export CARGO_NET_OFFLINE=true SMP=4 IOMMU=1 RK_REQUIRE_IOMMU=1 QEMU_EXTRA_ARGS='-nic none'
mkdir -p target
tar -cf target/dyn-rootfs.tar --files-from /dev/null
timeout 300 scripts/run-qemu.sh >target/serial.log 2>&1 || { tail -60 target/serial.log >&2; exit 1; }
grep -aF '4/4 CPUs online' target/serial.log
grep -aF 'combined retirement: same PFN crossed DMA/user only after allocator free; last shared PTE retired' target/serial.log
