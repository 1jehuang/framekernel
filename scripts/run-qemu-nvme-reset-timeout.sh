#!/usr/bin/env bash
# Run on a committed tree. No changes to the checkout or production build.
set -euo pipefail
export GIT_NO_REPLACE_OBJECTS=1
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/nvme-reset.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
cd "$root"
revision=$(git rev-parse --verify --end-of-options "${2:-HEAD}^{commit}")
printf 'NVMe reset-timeout clean source: %s\n' "$revision"
git archive "$revision" | tar -x -C "$tmp"
tree=$(git rev-parse "$revision^{tree}")
python3 -I scripts/check-revision-tree.py "$tree" "$tmp"
echo "Verified pre-injection source tree: $tree"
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
anchor = '            if !crate::iommu::unmap_dma(&self.dev, &f) {'
replace(anchor, '''            if option_env!("RK_TEST_PARTIAL_RESET_LOSS") == Some("probe") {
                assert!(granted_ok && wrote && crate::iommu::granted(&self.dev, f.addr()));
                crate::iommu::LOSE_FLUSH.store(f.addr(), Ordering::Relaxed);
            }
''' + anchor)
replace('    const BULK_PAGES:', '''    static LOSE_RESET: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    static FAIL_INITIAL_AT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(usize::MAX);
    static FAIL_AFTER_GRANT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
    static GRANTED_ADDRS: [core::sync::atomic::AtomicU64; 6] = [const { core::sync::atomic::AtomicU64::new(0) }; 6];
    const BULK_PAGES:''')
# Inject only after real RDY so normal disable and revocation still run.
replace('&mut || core::ptr::read_volatile((bar0 + 0x1C) as *const u32),', '''&mut || {
                        let raw = core::ptr::read_volatile((bar0 + 0x1C) as *const u32);
                        if raw & 1 == 0 { return raw; }
                        match FAIL_AFTER_GRANT.load(core::sync::atomic::Ordering::Relaxed) {
                            8 => raw | 2,
                            9 => u32::MAX,
                            _ => raw,
                        }
                    },''')
# Establish a dirty witness before the device has any grant to this page.
replace('                if crate::iommu::map_dma(dev, &f, true).is_err() {', '''                mm::write_frame(&f, 0, &[0xa5; 4096]).unwrap();
                if crate::iommu::map_dma(dev, &f, true).is_err() {''')
replace('            for f in [\n                &me.admin.sq,', '''            let mut observed = 0;
            for f in [
                &me.admin.sq,''')
replace('                crate::iommu::map_dma(dev, f, true)?;', '''                crate::iommu::map_dma(dev, f, true)?;
                if FAIL_AFTER_GRANT.load(core::sync::atomic::Ordering::Relaxed) != 0 {
                    assert!(crate::iommu::granted(dev, f.addr()));
                    GRANTED_ADDRS[observed].store(f.addr(), core::sync::atomic::Ordering::Relaxed);
                    observed += 1;
                    if observed == FAIL_AFTER_GRANT.load(core::sync::atomic::Ordering::Relaxed) {
                        return Err("injected after grant");
                    }
                }''')
replace('            .submit_and_wait(&mut me.guard, bar0, dstrd, create_sq)?;', '''            .submit_and_wait(&mut me.guard, bar0, dstrd, create_sq)?;
            if FAIL_AFTER_GRANT.load(core::sync::atomic::Ordering::Relaxed) == 7 {
                return Err("injected after queue creation");
            }''')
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
# Lose the disable write on a live controller and present a bogus RDY=0,
# CFS=1 sample instead of progress. Require the full quarantine path.
replace('core::ptr::read_volatile((self.bar0 + 0x1C) as *const u32)', '''{
                        let raw = core::ptr::read_volatile((self.bar0 + 0x1C) as *const u32);
                        if option_env!("RK_TEST_PARTIAL_RESET_LOSS") == Some("fatal") {
                            assert_eq!(raw & 3, 1);
                            crate::kprintln!("NVMe fatal disable: live controller reports synthetic CFS with RDY clear");
                            2u32
                        } else { raw }
                    }''')
replace('        pub fn init(dev:', '''        fn probe_retries(dev: &PciDevice) {
            Self::probe_retries_preserving(dev, &[]);
        }
        fn probe_retries_preserving(dev: &PciDevice, retained: &[u64]) {
            let frames = mm::frame_stats().0;
            let grants = crate::iommu::usage();
            for _ in 0..3 {
                for irq in [false, true] {
                    let result = if irq { Self::init_irq(dev) } else { Self::init(dev) };
                    assert_eq!(result.err(), Some("NVMe function owned or quarantined"));
                    assert_eq!(mm::frame_stats().0, frames);
                    assert_eq!(crate::iommu::usage(), grants);
                    for &addr in retained {
                        assert!(mm::is_dma_pinned(addr) && crate::iommu::granted(dev, addr),
                                "quarantine retry lost an original DMA grant");
                    }
                }
            }
        }
        pub(super) fn probe_revoke_loss(mut self, mode: &str) {
            let dev = self.dev;
            if mode == "pair" {
                let first = self.admin.sq.addr();
                let last = self.bulk.last().unwrap().addr();
                assert_ne!(first, last);
                let addresses: alloc::vec::Vec<_> = [&self.admin.sq, &self.admin.cq,
                    &self.io.sq, &self.io.cq, &self.dma_buf, &self.prp_list].into_iter()
                    .chain(self.bulk.iter()).map(|f| f.addr()).collect();
                for &addr in &addresses {
                    assert!(mm::is_dma_pinned(addr) && crate::iommu::granted(&dev, addr));
                }
                let before = mm::frame_stats().0;
                let ledger = crate::iommu::usage().1;
                crate::iommu::LOSE_FLUSH.store(first, Ordering::Relaxed);
                crate::iommu::LOSE_LAST.store(last, Ordering::Relaxed);
                drop(self);
                let check = || {
                    for &addr in &addresses {
                        assert!(!crate::iommu::granted(&dev, addr));
                        assert_eq!(mm::is_dma_pinned(addr), addr == first || addr == last);
                    }
                    assert_eq!(before - mm::frame_stats().0, (addresses.len() - 2) as u64);
                    assert_eq!(ledger - crate::iommu::usage().1, addresses.len() - 2);
                };
                check();
                // Only invoke the production bitmap operations on synthetic
                // BDFs; never program PCI registers or DMA for those peers.
                let (word, mask) = super::plan::claim_slot(dev.bus, dev.dev, dev.func).unwrap();
                let bits = || CLAIMED[word].load(Ordering::Acquire);
                assert_eq!(bits(), mask);
                let mut peers = alloc::vec::Vec::new();
                for bit in 0..64u8 {
                    if 1u64 << bit == mask { continue; }
                    let peer = PciDevice { dev: (dev.dev & !7) | (bit >> 3), func: bit & 7, ..dev };
                    let before = bits();
                    let token = ControllerClaim::acquire(&peer).unwrap();
                    assert_eq!(bits(), before | (1u64 << bit));
                    assert!(ControllerClaim::acquire(&peer).is_err());
                    peers.push((bit, token));
                }
                assert_eq!(bits(), u64::MAX);
                for (bit, token) in peers {
                    let before = bits();
                    drop(token);
                    assert_eq!(bits(), before & !(1u64 << bit));
                    assert!(ControllerClaim::acquire(&dev).is_err());
                }
                assert_eq!(bits(), mask);
                check();
                crate::kprintln!("NVMe quarantine survived 63 simultaneous sibling claims and releases");
                for irq in [false, true, false, true, false, true] {
                    let result = if irq { Self::init_irq(&dev) } else { Self::init(&dev) };
                    assert_eq!(result.err(), Some("NVMe function owned or quarantined"));
                    check();
                }
                crate::kprintln!("NVMe paired loss: only first and final pins retained across six retries");
                return;
            }
            let lost = match mode {
                "bounce" => {
                    // Use the second PRP, not just a mapped but unused frame.
                    self.read_pages(0, &mut [0u8; 8192]).unwrap();
                    self.bulk[1].addr()
                }
                "probe" => {
                    let frames = mm::frame_stats().0;
                    let grants = crate::iommu::usage().1;
                    assert_eq!(self.stale_dma_probe(), Err("stale probe: revocation did not complete (frame leaked)"));
                    let addr = crate::iommu::LOSE_FLUSH.load(Ordering::Relaxed);
                    assert!(mm::is_dma_pinned(addr) && !crate::iommu::granted(&dev, addr));
                    for _ in 0..6 {
                        assert!(self.stale_dma_probe().is_err());
                        assert_eq!(mm::frame_stats().0, frames + 1);
                        assert_eq!(crate::iommu::usage().1, grants + 1);
                    }
                    addr
                }
                _ => self.admin.sq.addr(),
            };
            let count = 6 + self.bulk.len();
            assert_eq!(crate::iommu::granted(&dev, lost), mode != "probe");
            let count = count + usize::from(mode == "probe");
            let before = mm::frame_stats().0;
            let ledger = crate::iommu::usage().1;
            crate::iommu::LOSE_FLUSH.store(lost, Ordering::Relaxed);
            drop(self);
            // Leaf removal is not invalidation completion. Exactly the failed
            // frame must remain pinned and accounted, despite no live PTE.
            assert!(!crate::iommu::granted(&dev, lost));
            assert!(mm::is_dma_pinned(lost));
            assert_eq!(before - mm::frame_stats().0, (count - 1) as u64);
            assert_eq!(ledger - crate::iommu::usage().1, count - 1);
            Self::probe_retries(&dev);
            assert!(mm::is_dma_pinned(lost));
            crate::kprintln!("NVMe lost invalidation: one pin and ledger slot retained, six retries refused mode={}", mode);
        }
        pub(super) fn probe_drop(self, lose: bool) {
            Self::probe_retries(&self.dev);
            assert!(crate::iommu::translates(&self.dev));
            assert!(!self.bulk.is_empty());
            let dev = self.dev;
            let frames: alloc::vec::Vec<_> = [&self.admin.sq, &self.admin.cq, &self.io.sq, &self.io.cq,
                &self.dma_buf, &self.prp_list].into_iter().chain(self.bulk.iter()).map(|f| f.addr()).collect();
            for &a in &frames { assert!(mm::is_dma_pinned(a) && crate::iommu::granted(&dev, a)); }
            LOSE_RESET.store(lose, core::sync::atomic::Ordering::Relaxed);
            let before = mm::frame_stats().0;
            drop(self);
            if lose { Self::probe_retries(&dev); }
            assert_eq!(before - mm::frame_stats().0, if lose { 0 } else { frames.len() as u64 });
            for &a in &frames {
                assert_eq!(mm::is_dma_pinned(a), lose);
                assert_eq!(crate::iommu::granted(&dev, a), lose);
            }
            let original = mm::current_domain();
            mm::set_current_domain(2);
            let charged = mm::domain_stats(2);
            let mut held = alloc::vec::Vec::with_capacity(1024);
            let next = loop {
                let page = mm::alloc_frame_charged().unwrap();
                if lose || frames[6..].contains(&page.addr()) { break page; }
                held.push(page);
                assert!(held.len() < 1024, "did not observe reuse of a marked bounce page");
            };
            if lose {
                assert!(!frames.contains(&next.addr()), "tenant received a live DMA frame");
            } else {
                assert!(!crate::iommu::granted(&dev, next.addr()));
                for offset in 0..4096 {
                    // SAFETY: the charged frame is exclusively held and no longer granted;
                    // every volatile load is within its direct-mapped page.
                    assert_eq!(unsafe { crate::phys::ptr::<u8>(next.addr()).add(offset).read_volatile() }, 0, "retired DMA byte {offset} not scrubbed");
                }
            }
            mm::dealloc_frame(next);
            for page in held { mm::dealloc_frame(page); }
            assert_eq!(mm::domain_stats(2), charged);
            mm::set_current_domain(original);
            crate::kprintln!("NVMe tenant allocation checked: reset_lost={}", lose);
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
            for point in 1..=9 {
                let frames = mm::frame_stats().0;
                let grants = crate::iommu::usage();
                for a in &GRANTED_ADDRS { a.store(0, core::sync::atomic::Ordering::Relaxed); }
                FAIL_AFTER_GRANT.store(point, core::sync::atomic::Ordering::Relaxed);
                let expected = if point >= 8 { "NVMe controller failed to become ready" } else if point == 7 { "injected after queue creation" } else { "injected after grant" };
                assert_eq!(Self::init(dev).err(), Some(expected));
                assert_eq!(mm::frame_stats().0, frames);
                assert_eq!(crate::iommu::usage(), grants);
                for (i, a) in GRANTED_ADDRS.iter().enumerate() {
                    let a = a.load(core::sync::atomic::Ordering::Relaxed);
                    assert_eq!(a != 0, i < point.min(6));
                    if a != 0 { assert!(!mm::is_dma_pinned(a) && !crate::iommu::granted(dev, a)); }
                }
            }
            crate::kprintln!("NVMe fatal enable: RDY+CFS and unavailable status rolled back");
            FAIL_AFTER_GRANT.store(0, core::sync::atomic::Ordering::Relaxed);
            crate::kprintln!("NVMe partial init: six granted prefixes and live queue pair rolled back");
        }
        pub fn init(dev:''')
replace('        let mut ctrl = driver::NvmeController::init(dev)?;', '''        if let Some(mode @ ("revoke" | "bounce" | "probe" | "pair")) = option_env!("RK_TEST_PARTIAL_RESET_LOSS") {
            driver::NvmeController::init(dev)?.probe_revoke_loss(mode);
            crate::exit_qemu(0x10);
        }
        if matches!(option_env!("RK_TEST_PARTIAL_RESET_LOSS"), Some("1" | "fatal")) {
            driver::NvmeController::probe_partial_reset_loss(dev);
            crate::exit_qemu(0x10);
        }
        for lose in [false, true] {
            driver::NvmeController::init(dev)?.probe_drop(lose);
            if !lose { driver::NvmeController::probe_partial_init(dev); }
        }
        crate::exit_qemu(0x10);
        #[allow(unreachable_code)]
        let mut ctrl = driver::NvmeController::init(dev)?;''')
replace('        pub(super) fn probe_partial_init(dev:', '''        pub(super) fn probe_partial_reset_loss(dev: &PciDevice) {
            let before = mm::frame_stats().0;
            FAIL_AFTER_GRANT.store(7, core::sync::atomic::Ordering::Relaxed);
            LOSE_RESET.store(true, core::sync::atomic::Ordering::Relaxed);
            assert_eq!(Self::init(dev).err(), Some("injected after queue creation"));
            assert!(mm::frame_stats().0 >= before + 6);
            let mut observed = alloc::vec::Vec::new();
            for slot in &GRANTED_ADDRS {
                let a = slot.load(core::sync::atomic::Ordering::Relaxed);
                assert!(a != 0 && !observed.contains(&a));
                assert!(mm::is_dma_pinned(a) && crate::iommu::granted(dev, a));
                observed.push(a);
            }
            Self::probe_retries_preserving(dev, &observed);
            crate::kprintln!("NVMe partial reset loss: six distinct live DMA grants retained across all six retries");
        }
        pub(super) fn probe_partial_init(dev:''')
p.write_text(s)
p = Path('crates/hal/src/iommu.rs')
s = p.read_text()
replace('pub fn unmap_dma(', 'pub(crate) static LOSE_LAST: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(u64::MAX);\npub(crate) static LOSE_FLUSH: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(u64::MAX);\npub fn unmap_dma(')
anchor = 'st.space.revoke_after(&a.dom, frame, |_| {'
replace(anchor, anchor + ' if super::LOSE_LAST.load(core::sync::atomic::Ordering::Relaxed) == frame || super::LOSE_FLUSH.load(core::sync::atomic::Ordering::Relaxed) == frame { return false; }')
p.write_text(s)
PY
unset CARGO_TARGET_DIR RK_TEST_PARTIAL_RESET_LOSS
case "${1:-intel}" in
    intel) mode=1; unit=VT-d ;;
    amd) mode=amd; unit=AMD-Vi ;;
    *) echo 'usage: run-qemu-nvme-reset-timeout.sh [intel|amd] [revision]' >&2; exit 2 ;;
esac
export CARGO_NET_OFFLINE=true IOMMU="$mode" RK_REQUIRE_IOMMU=1 QEMU_EXTRA_ARGS="-nic none"
mkdir -p target
# The probe exits before any rootfs access. No external rootfs download.
tar -cf target/dyn-rootfs.tar --files-from /dev/null
timeout 300 scripts/run-qemu.sh | tee target/serial.log
for marker in 'NVMe drop checked: lost_reset=false frames=' 'NVMe partial init: all six OOM sites restored frame and grant counts' 'NVMe reset timeout: retaining controller DMA frames' 'NVMe drop checked: lost_reset=true frames='; do
    grep -aFq "$marker" target/serial.log
done
grep -aFq 'NVMe partial init: six granted prefixes and live queue pair rolled back' target/serial.log
grep -aF 'NVMe fatal enable: RDY+CFS and unavailable status rolled back' target/serial.log
for lost in false true; do
    grep -aFq "NVMe tenant allocation checked: reset_lost=$lost" target/serial.log
done
# In this disposable build only, under-clear the last byte of charged frames.
RK_TEST_PARTIAL_RESET_LOSS=1 timeout 300 scripts/run-qemu.sh >target/partial-reset.log 2>&1 || { tail -50 target/partial-reset.log; exit 1; }
grep -aF 'NVMe partial reset loss: six distinct live DMA grants retained across all six retries' target/partial-reset.log
RK_TEST_PARTIAL_RESET_LOSS=fatal timeout 300 scripts/run-qemu.sh >target/fatal.log 2>&1 || { tail -50 target/fatal.log; exit 1; }
[[ $(grep -acF 'NVMe fatal disable: live controller reports synthetic CFS with RDY clear' target/fatal.log) == 1 ]]
grep -aF 'NVMe partial reset loss: six distinct live DMA grants retained across all six retries' target/fatal.log
for kind in revoke bounce probe; do
    RK_TEST_PARTIAL_RESET_LOSS="$kind" timeout 300 scripts/run-qemu.sh >"target/$kind.log" 2>&1 || { tail -50 "target/$kind.log"; exit 1; }
    grep -aF "NVMe lost invalidation: one pin and ledger slot retained, six retries refused mode=$kind" "target/$kind.log"
done
RK_TEST_PARTIAL_RESET_LOSS=pair timeout 300 scripts/run-qemu.sh >target/pair.log 2>&1 || { tail -50 target/pair.log; exit 1; }
grep -aF 'NVMe paired loss: only first and final pins retained across six retries' target/pair.log
grep -aF 'NVMe quarantine survived 63 simultaneous sibling claims and releases' target/pair.log
# A generic guest failure is not a witness: require the dirty DMA byte itself.
python3 - <<'MUTANT'
from pathlib import Path
p = Path('crates/hal/src/mm.rs'); s = p.read_text()
a = 'scrub_before_exposure(issued, 1, zero_frame)\n}'
assert s.count(a) == 1
p.write_text(s.replace(a, 'scrub_before_exposure(issued, 1, |f| { write_frame(f, 0, &[0; 4095]).unwrap(); })\n}'))
MUTANT
rc=0; timeout 300 scripts/run-qemu.sh >target/mutant.log 2>&1 || rc=$?
[[ $rc == 35 ]] || exit 1
grep -aF 'retired DMA byte 4095 not scrubbed' target/mutant.log
for log in target/{serial,partial-reset,fatal,revoke,bounce,probe,pair,mutant}.log; do
    grep -aE "IOMMU: $unit unit 0 at .* translating" "$log"
done
