#!/usr/bin/env bash
# Inject a deadline after a real doorbell but before observing any CQE.
set -euo pipefail
case "${1:-intel}" in
    intel) mode=1; unit=VT-d ;;
    amd) mode=amd; unit=AMD-Vi ;;
    *) echo 'usage: run-qemu-nvme-command-timeout.sh [intel|amd]' >&2; exit 2 ;;
esac
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/nvme-command.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
cd "$root"
revision=$(git rev-parse --verify HEAD^{commit})
printf 'NVMe command-timeout clean source: %s\n' "$revision"
git archive "$revision" | tar -x -C "$tmp"
cd "$tmp"
python3 - <<'PY'
from pathlib import Path
p = Path('crates/hal/src/nvme.rs')
s = p.read_text()
def inject(anchor, extra):
    global s
    assert s.count(anchor) == 1, anchor
    s = s.replace(anchor, anchor + extra)
inject('    const QUEUE_DEPTH: u16 = super::NVME_QUEUE_DEPTH;', '''
    static LOSE_RESET: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    static EXPIRE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);''')
disable = 'core::ptr::write_volatile((self.bar0 + 0x14) as *mut u32, cc & !1);'
assert s.count(disable) == 1
s = s.replace(disable, 'if !LOSE_RESET.load(core::sync::atomic::Ordering::Relaxed) { ' + disable + ' }')
inject('            let mut spins = 0u64;', '''
            if EXPIRE.swap(false, core::sync::atomic::Ordering::Relaxed) { spins = 5_000_000; }''')
inject('    impl NvmeController {', '''
        pub(super) fn check_probe_timeout(mut self, lose_reset: bool) {
            let dev = self.dev;
            EXPIRE.store(true, core::sync::atomic::Ordering::Relaxed);
            assert_eq!(self.stale_dma_probe().err(), Some("NVMe outstanding command requires reset"));
            let a = self.retired_probe.as_ref().unwrap().addr();
            assert!(mm::is_dma_pinned(a) && crate::iommu::granted(&dev, a));
            LOSE_RESET.store(lose_reset, core::sync::atomic::Ordering::Relaxed);
            let before = (mm::frame_stats().0, crate::iommu::usage());
            drop(self);
            assert_eq!(mm::is_dma_pinned(a), lose_reset);
            assert_eq!(crate::iommu::granted(&dev, a), lose_reset);
            if lose_reset {
                for irq in [false, true] {
                    let retry = if irq { Self::init_irq(&dev) } else { Self::init(&dev) };
                    assert_eq!(retry.err(), Some("NVMe function owned or quarantined"));
                    assert_eq!((mm::frame_stats().0, crate::iommu::usage()), before);
                    assert!(mm::is_dma_pinned(a), "retry released original probe pin");
                    assert!(crate::iommu::granted(&dev, a), "retry removed original probe grant");
                }
                crate::kprintln!("NVMe outstanding probe: reset lost, same probe frame pinned and granted, retries refused");
            } else {
                crate::kprintln!("NVMe outstanding probe: reset confirmed, probe frame unpinned and grant removed");
            }
        }
        pub(super) fn check_late(&mut self, admin: bool) {
            use core::sync::atomic::Ordering::Relaxed;
            EXPIRE.store(true, Relaxed);
            let mut page = [0xA5; 4096];
            let e = if admin { self.identify_serial().err() } else { self.read_page(0, &mut page).err() };
            assert_eq!(e, Some("NVMe command timed out"));
            let frames = [&self.admin.sq, &self.admin.cq, &self.io.sq, &self.io.cq,
                          &self.dma_buf, &self.prp_list].into_iter().chain(self.bulk.iter());
            let mut watched = 0;
            for frame in frames {
                crate::phys::WATCH[watched].store(frame.addr(), Relaxed);
                watched += 1;
            }
            assert_eq!(watched, 6 + self.bulk.len(), "incomplete controller DMA watch list");
            for slot in &crate::phys::WATCH[watched..] { slot.store(u64::MAX, Relaxed); }
            crate::phys::CHECK.store(true, Relaxed);
            let blocked = Some("NVMe outstanding command requires reset");
            let tails = (self.admin.sq_tail, self.io.sq_tail);
            assert_eq!(self.read_page(0, &mut page).err(), blocked);
            assert_eq!(self.identify_serial().err(), blocked);
            assert_eq!(self.write_sector(0, &[0; 512]).err(), blocked);
            let mut dst = [0x39; 12288];
            let sector: &mut [u8; 512] = (&mut dst[..512]).try_into().unwrap();
            assert_eq!(self.read_sector(0, sector).err(), blocked);
            assert!(dst.iter().all(|&b| b == 0x39), "refused sector read changed destination");
            assert_eq!(self.read_pages(0, &mut dst).err(), blocked);
            assert!(dst.iter().all(|&b| b == 0x39), "refused bulk read changed destination");
            assert_eq!(self.irq_probe().err(), blocked);
            assert_eq!(self.stale_dma_probe().err(), blocked);
            assert_eq!(self.unmapped_dma_probe().err(), blocked);
            assert_eq!((self.admin.sq_tail, self.io.sq_tail), tails);
            assert_eq!(page, [0xA5; 4096]);
            crate::phys::CHECK.store(false, Relaxed);
            crate::kprintln!("NVMe refused read destinations unchanged: admin_timeout={}", admin);
        }''')
anchor = '        let mut ctrl = driver::NvmeController::init(dev)?;'
assert s.count(anchor) == 1
s = s.replace(anchor, '''        for admin in [true, false] {
            driver::NvmeController::init(dev)?.check_late(admin);
        }
        driver::NvmeController::init(dev)?.check_probe_timeout(false);
        let mut recovered_ctrl = driver::NvmeController::init(dev)?;
        let recovered = recovered_ctrl.identify_serial()?;
        assert_eq!(&recovered, b"rustkernel          ", "post-reset Identify serial mismatch");
        let mut sector = [0xa5; 512];
        recovered_ctrl.read_sector(7, &mut sector)?;
        for (i, b) in sector.iter().enumerate() {
            assert_eq!(*b, ((i * 37 + 11) & 255) as u8, "post-reset sector mismatch");
        }
        for b in &mut sector { *b ^= 0xff; }
        recovered_ctrl.write_sector(7, &sector)?;
        let mut readback = [0; 512];
        recovered_ctrl.read_sector(7, &mut readback)?;
        assert_eq!(readback, sector, "post-reset guest write/read mismatch");
        crate::kprintln!("NVMe post-reset guest readback: all 512 replacement bytes matched");
        drop(recovered_ctrl);
        crate::kprintln!("NVMe post-reset I/O: all 512 seeded bytes matched at sector 7");
        crate::kprintln!("NVMe late completion: both queues blocked until reset; fresh Identify passed");
        driver::NvmeController::init(dev)?.check_probe_timeout(true);
        crate::exit_qemu(0x10);
        #[allow(unreachable_code)]
''' + anchor)
p.write_text(s)
# Detect staging-buffer writes even when a later submit would refuse them.
p = Path('crates/hal/src/phys.rs')
s = p.read_text()
inject('pub fn p2v(pa: u64) -> u64 {', """
    if CHECK.load(Ordering::Relaxed) {
        assert!(!WATCH.iter().any(|slot| slot.load(Ordering::Relaxed) == (pa & !4095)),
                "CPU attempted to access outstanding controller DMA storage");
    }""")
p.write_text(s + """
pub(crate) static CHECK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub(crate) static WATCH: [core::sync::atomic::AtomicU64; 262] = [const { core::sync::atomic::AtomicU64::new(u64::MAX) }; 262];
""")
PY
unset CARGO_TARGET_DIR
export CARGO_NET_OFFLINE=true IOMMU="$mode" RK_REQUIRE_IOMMU=1 QEMU_EXTRA_ARGS='-nic none'
mkdir -p target
tar -cf target/dyn-rootfs.tar --files-from /dev/null
# run-qemu.sh resizes this private file to 8 MiB and stages the tar at LBA 100.
python3 - <<'PY'
with open('target/nvme-scratch.img', 'xb') as disk:
    # Both blocked write_sector calls target LBA 0 with zeros. A zero-filled
    # image cannot distinguish refusal from an unintended media write.
    disk.write(bytes(1 + i % 255 for i in range(512)))
    disk.seek(6 * 512)
    disk.write(bytes([0x39]) * 512)
    disk.write(bytes((i * 37 + 11) & 255 for i in range(512)))
    disk.write(bytes([0x72]) * 512)
PY
timeout 300 scripts/run-qemu.sh | tee target/serial.log
grep -aE "IOMMU: $unit unit 0 at .* translating" target/serial.log
for queue in true false; do
    grep -aFq "NVMe refused read destinations unchanged: admin_timeout=$queue" target/serial.log
done
grep -aFq 'NVMe outstanding probe: reset confirmed, probe frame unpinned and grant removed' target/serial.log
grep -aFq 'NVMe late completion: both queues blocked until reset; fresh Identify passed' target/serial.log
grep -aFq 'NVMe post-reset guest readback: all 512 replacement bytes matched' target/serial.log
grep -aFxq $'NVMe post-reset I/O: all 512 seeded bytes matched at sector 7\r' target/serial.log || grep -aFxq 'NVMe post-reset I/O: all 512 seeded bytes matched at sector 7' target/serial.log
grep -aFq 'NVMe outstanding probe: reset lost, same probe frame pinned and granted, retries refused' target/serial.log
# An administrative completion or guest-side buffer echo cannot satisfy this.
python3 - <<'PY'
with open('target/nvme-scratch.img', 'rb') as disk:
    if disk.read(512) != bytes(1 + i % 255 for i in range(512)):
        raise SystemExit('refused NVMe write changed LBA 0')
    disk.seek(6 * 512)
    expected = (bytes([0x39]) * 512, bytes(255 - ((i * 37 + 11) & 255) for i in range(512)), bytes([0x72]) * 512)
    for lba, data in enumerate(expected, 6):
        if disk.read(512) != data:
            raise SystemExit(f'post-reset host readback mismatch at LBA {lba}')
print('NVMe post-reset host readback: sector 7 updated; sectors 6 and 8 preserved')
print('NVMe refused write host readback: all 512 seeded bytes at sector 0 preserved')
PY
