#!/usr/bin/env bash
# Run on a committed tree. No changes to the checkout or production build.
set -euo pipefail
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/nvme-reset.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
cd "$root"
git archive HEAD | tar -x -C "$tmp"
cd "$tmp"
python3 - <<'PY'
from pathlib import Path
p = Path('crates/hal/src/nvme.rs')
s = p.read_text()
def replace(old, new):
    global s
    if s.count(old) != 1:
        raise SystemExit('NVMe injection anchor drift: ' + old)
    s = s.replace(old, new)
replace('    const BULK_PAGES:', '''    static LOSE_RESET: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    static FAIL_INITIAL_AT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(usize::MAX);
    const BULK_PAGES:''')
replace('super::acquire_initial_frames(mm::alloc_frame, mm::dealloc_frame)', '''{
                    let mut index = 0usize;
                    super::acquire_initial_frames(|| {
                        let fail = index == FAIL_INITIAL_AT.load(core::sync::atomic::Ordering::Relaxed);
                        index += 1;
                        if fail { None } else { mm::alloc_frame() }
                    }, mm::dealloc_frame)
                }''')
w = 'core::ptr::write_volatile((self.bar0 + 0x14) as *mut u32, cc & !1);'
replace(w, 'if !LOSE_RESET.load(core::sync::atomic::Ordering::Relaxed) { ' + w + ' }')
replace('        pub fn init(dev:', '''        pub(super) fn probe_drop(self, lose: bool) {
            assert!(crate::iommu::translates(&self.dev));
            assert!(!self.bulk.is_empty());
            let dev = self.dev;
            let frames: alloc::vec::Vec<_> = [&self.admin.sq, &self.admin.cq, &self.io.sq, &self.io.cq,
                &self.dma_buf, &self.prp_list].into_iter().chain(self.bulk.iter()).map(|f| f.addr()).collect();
            for &a in &frames { assert!(mm::is_dma_pinned(a) && crate::iommu::granted(&dev, a)); }
            LOSE_RESET.store(lose, core::sync::atomic::Ordering::Relaxed);
            let before = mm::frame_stats().0;
            drop(self);
            assert_eq!(before - mm::frame_stats().0, if lose { 0 } else { frames.len() as u64 });
            for &a in &frames {
                assert_eq!(mm::is_dma_pinned(a), lose);
                assert_eq!(crate::iommu::granted(&dev, a), lose);
            }
            crate::kprintln!("NVMe drop checked: lost_reset={} frames={}", lose, frames.len());
        }
        pub(super) fn probe_partial_init(dev: &PciDevice) {
            for index in 0..6 {
                let frames = mm::frame_stats().0;
                let grants = crate::iommu::usage();
                FAIL_INITIAL_AT.store(index, core::sync::atomic::Ordering::Relaxed);
                assert!(matches!(Self::init(dev), Err("OOM allocating NVMe controller frames")));
                assert_eq!(mm::frame_stats().0, frames);
                assert_eq!(crate::iommu::usage(), grants);
            }
            FAIL_INITIAL_AT.store(usize::MAX, core::sync::atomic::Ordering::Relaxed);
            crate::kprintln!("NVMe partial init: all six OOM sites restored frame and grant counts");
        }
        pub fn init(dev:''')
replace('        let mut ctrl = driver::NvmeController::init(dev)?;', '''        for lose in [false, true] {
            driver::NvmeController::init(dev)?.probe_drop(lose);
            if !lose { driver::NvmeController::probe_partial_init(dev); }
        }
        crate::exit_qemu(0x10);
        #[allow(unreachable_code)]
        let mut ctrl = driver::NvmeController::init(dev)?;''')
p.write_text(s)
PY
unset CARGO_TARGET_DIR
export CARGO_NET_OFFLINE=true IOMMU=1 RK_REQUIRE_IOMMU=1 QEMU_EXTRA_ARGS="-nic none"
mkdir -p target
# The probe exits before any rootfs access. No external rootfs download.
tar -cf target/dyn-rootfs.tar --files-from /dev/null
timeout 300 scripts/run-qemu.sh | tee target/serial.log
for marker in 'NVMe drop checked: lost_reset=false frames=' 'NVMe partial init: all six OOM sites restored frame and grant counts' 'NVMe reset timeout: retaining controller DMA frames' 'NVMe drop checked: lost_reset=true frames='; do
    grep -aFq "$marker" target/serial.log
done
