#!/usr/bin/env bash
# Test real bytes, not the hosted HAL's no-op physical-memory backend.
set -euo pipefail
export GIT_NO_REPLACE_OBJECTS=1
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
base=${JCODE_SCRATCH_DIR:-${TMPDIR:-/tmp}}
tmp=$(mktemp -d "$base/domain-scrub.XXXXXXXX")
evidence=$(mktemp -d "$base/domain-scrub-logs.XXXXXXXX")
echo "Frame scrub evidence: $evidence"
trap 'rm -rf -- "$tmp"' EXIT
cd "$root"; rev=$(git rev-parse --verify --end-of-options "${1:-HEAD}^{commit}"); echo "Frame scrub clean source: $rev"
git archive "$rev" | tar -x -C "$tmp"
python3 -I scripts/check-revision-tree.py "$(git rev-parse "$rev^{tree}")" "$tmp"
cd "$tmp"
python3 - <<'PY'
from pathlib import Path
p = Path('crates/kernel/src/lib.rs'); s = p.read_text()
a = '    let (total_frames, heap_pages) = hal::mm::init(boot_info, heap_pages);'
assert s.count(a) == 1
p.write_text(s.replace(a, a + '\n    hal::mm::check_cross_domain_scrub();'))
p = Path('crates/hal/src/mm.rs')
s = p.read_text()
anchor = '    scrub_before_exposure(issued, count, zero_frame).ok()'
assert s.count(anchor) == 1
s = s.replace(anchor, '''    if SEED_RUN.swap(false, core::sync::atomic::Ordering::Relaxed) {
        assert_eq!(count, 3);
        let head = issued.as_ref().unwrap().addr();
        for i in 0..count {
            let page = PhysFrame::from_raw(head + i * PAGE_SIZE);
            let seed = 0x5a + i as u8;
            write_frame(&page, 0, &[seed; 4096]).unwrap();
        }
        for i in 0..count {
            let addr = head + i * PAGE_SIZE;
            for offset in 0..PAGE_SIZE as usize {
                // SAFETY: the test owns this issued run before publication.
                let b = unsafe { crate::phys::ptr::<u8>(addr).add(offset).read_volatile() };
                assert_eq!(b, 0x5a + i as u8, "contiguous seed mismatch: page {i} byte {offset}");
            }
        }
    }
''' + anchor)
p.write_text(s)
with p.open('a') as f:
    f.write('''
static SEED_RUN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
#[cfg(target_os = "uefi")]
pub fn check_cross_domain_scrub() {
    // This fixture runs on the BSP before SMP or any tenant starts.
    fn verify(frame: &PhysFrame, value: u8) {
        for i in 0..PAGE_SIZE as usize {
            // SAFETY: live exclusive token for one allocated direct-mapped page;
            // offset is within that page. Volatile observes the physical bytes.
            assert_eq!(unsafe { crate::phys::ptr::<u8>(frame.addr()).add(i).read_volatile() }, value,
                       "physical frame scrub mismatch at byte {i}");
        }
    }
    let initial = frame_stats();
    let plain = alloc_frame().unwrap();
    let plain_addr = plain.addr();
    write_frame(&plain, 0, &[0x96; 4096]).unwrap();
    verify(&plain, 0x96);
    dealloc_frame(plain);
    let reused = alloc_frame().unwrap();
    assert_eq!(reused.addr(), plain_addr, "uncharged fixture must reuse the seeded frame");
    verify(&reused, 0);
    dealloc_frame(reused);
    assert_eq!(frame_stats(), initial);
    crate::kprintln!("uncharged allocation scrub: all 4096 seeded bytes zero on same-frame reuse");
    SEED_RUN.store(true, core::sync::atomic::Ordering::Relaxed);
    let run = alloc_contiguous(3).unwrap();
    assert_eq!(frame_stats().0, initial.0 + 3);
    for i in 0..3 {
        let page = PhysFrame::from_raw(run.addr() + i * PAGE_SIZE);
        for offset in 0..PAGE_SIZE as usize {
            // SAFETY: this fixture owns the whole three-page run, with no mappings or DMA users.
            let b = unsafe { crate::phys::ptr::<u8>(page.addr()).add(offset).read_volatile() };
            assert_eq!(b, 0, "contiguous scrub mismatch: page {i} byte {offset}");
        }
    }
    for i in 1..3 { dealloc_frame(PhysFrame::from_raw(run.addr() + i * PAGE_SIZE)); }
    dealloc_frame(run);
    assert_eq!(frame_stats(), initial);
    crate::kprintln!("contiguous scrub verified: all 12288 seeded bytes zero before caller use");
    let original = current_domain();
    let before = (domain_stats(1), domain_stats(2), frame_stats());
    set_current_domain(1);
    let first = alloc_frame_charged().unwrap();
    let addr = first.addr();
    write_frame(&first, 0, &[0xa5; 4096]).unwrap();
    verify(&first, 0xa5);
    let (live, freed) = shared_frame_stats();
    let owner = first.into_shm().unwrap();
    let snapshot = owner.share().unwrap();
    owner.release();
    assert_eq!(shared_frame_stats(), (live + 1, freed));
    assert_eq!(domain_stats(1).0, before.0.0 + 1);
    set_current_domain(2);
    let competitor = alloc_frame_charged().unwrap();
    assert_ne!(competitor.addr(), addr, "allocator recycled a live shared frame");
    write_frame(&competitor, 0, &[0x3c; 4096]).unwrap();
    let mut held_bytes = [0u8; 4096];
    snapshot.read_page(&mut held_bytes);
    assert!(held_bytes.iter().all(|&b| b == 0xa5));
    // Release from the other domain: the original owner's charge must fall,
    // not that of the caller. Keep the competitor live to force exact reuse.
    snapshot.release();
    assert_eq!(shared_frame_stats(), (live, freed + 1));
    assert_eq!(domain_stats(1), before.0);
    assert_eq!(domain_stats(2).0, before.1.0 + 1);
    let next = alloc_frame_charged().unwrap();
    assert_eq!(next.addr(), addr, "fixture must recycle the same physical frame");
    assert_eq!(domain_stats(1), before.0);
    assert_eq!(domain_stats(2).0, before.1.0 + 2);
    verify(&next, 0);
    verify(&competitor, 0x3c);
    crate::kprintln!("cross-domain scrub: all 4096 bytes of the live competitor preserved");
    dealloc_frame(next);
    dealloc_frame(competitor);
    set_current_domain(original);
    assert_eq!((domain_stats(1), domain_stats(2), frame_stats()), before);
    crate::kprintln!("cross-domain same-frame scrub: 4096 bytes and charge refund verified");
    // Exercise the allocator pin ledger only: no actual device mappings.
    set_current_domain(1);
    let dma = alloc_frame_charged().unwrap();
    let addr = dma.addr();
    write_frame(&dma, 0, &[0xdb; 4096]).unwrap();
    verify(&dma, 0xdb);
    assert!(dma_pin(&dma) && dma_pin(&dma));
    dealloc_frame(dma);
    set_current_domain(2);
    assert!(dma_unpin(addr));
    assert!(is_dma_pinned(addr), "first unpin lost peer pin");
    assert_eq!(domain_stats(1).0, before.0.0 + 1, "early DMA refund");
    let other = alloc_frame_charged().unwrap();
    assert_ne!(other.addr(), addr, "pinned frame reused");
    write_frame(&other, 0, &[0x73; 4096]).unwrap();
    assert!(dma_unpin(addr));
    assert!(!is_dma_pinned(addr) && !dma_unpin(addr));
    assert_eq!(domain_stats(1), before.0, "missing final DMA refund");
    assert_eq!(domain_stats(2).0, before.1.0 + 1);
    let recycled = alloc_frame_charged().unwrap();
    assert_eq!(recycled.addr(), addr, "expected exact deferred DMA frame");
    assert!(!dma_unpin(addr), "stale unpin accepted after reassignment");
    assert_eq!(domain_stats(2).0, before.1.0 + 2, "stale unpin refunded new owner");
    verify(&recycled, 0);
    verify(&other, 0x73);
    dealloc_frame(recycled);
    dealloc_frame(other);
    set_current_domain(original);
    assert_eq!((domain_stats(1), domain_stats(2), frame_stats()), before);
    crate::kprintln!("DMA pin scrub: final refund, same-frame zero and live peer verified");
}
''')
PY
unset CARGO_TARGET_DIR; export CARGO_NET_OFFLINE=true
mkdir -p target; tar -cf target/dyn-rootfs.tar --files-from /dev/null
run() { timeout 300 scripts/run-qemu.sh >"$evidence/$1.log" 2>&1; }
printf '%s\n' "$rev" >"$evidence/revision"
run positive || { tail -40 "$evidence/positive.log"; exit 1; }
grep -aF 'uncharged allocation scrub: all 4096 seeded bytes zero on same-frame reuse' "$evidence/positive.log"
grep -aF 'cross-domain same-frame scrub: 4096 bytes and charge refund verified' "$evidence/positive.log"
grep -aF 'DMA pin scrub: final refund, same-frame zero and live peer verified' "$evidence/positive.log"
grep -aF 'cross-domain scrub: all 4096 bytes of the live competitor preserved' "$evidence/positive.log"
grep -aF 'contiguous scrub verified: all 12288 seeded bytes zero before caller use' "$evidence/positive.log"
cp crates/hal/src/mm.rs target/seeded-mm.rs
# Negative control: omit only the final contiguous page.
python3 - <<'PYM'
from pathlib import Path
p = Path('crates/hal/src/mm.rs'); s = p.read_text()
a = 'scrub_before_exposure(issued, count, zero_frame).ok()'
assert s.count(a) == 1
p.write_text(s.replace(a, 'scrub_before_exposure(issued, count.saturating_sub(1), zero_frame).ok()'))
PYM
rc=0; run omitted-page || rc=$?
[[ $rc == 35 ]]
grep -aF 'contiguous scrub mismatch: page 2 byte 0' "$evidence/omitted-page.log"
cp target/seeded-mm.rs crates/hal/src/mm.rs
# Negative control: leave just the last byte dirty on the charged path.
python3 - <<'PY'
from pathlib import Path
p = Path('crates/hal/src/mm.rs'); s = p.read_text()
a = 'scrub_before_exposure(issued, 1, zero_frame)\n}'
assert s.count(a) == 1
p.write_text(s.replace(a, '''scrub_before_exposure(issued, 1, |f| {
        write_frame(f, 0, &[0; 4095]).unwrap();
    })
}'''))
PY
rc=0; run omitted-byte || rc=$?
[[ $rc == 35 ]]
grep -aF 'physical frame scrub mismatch at byte 4095' "$evidence/omitted-byte.log"
# Independent control for ordinary (uncharged) same-frame reuse: both ends
# are cleared correctly, but a byte in the middle is left at its seeded value.
python3 - <<'PY'
from pathlib import Path
s = Path('target/seeded-mm.rs').read_text()
a = 'scrub_before_exposure(issued, 1, zero_frame).ok()'
assert s.count(a) == 1
Path('crates/hal/src/mm.rs').write_text(s.replace(a, '''scrub_before_exposure(issued, 1, |f| {
        write_frame(f, 0, &[0; 2048]).unwrap();
        write_frame(f, 2049, &[0; 2047]).unwrap();
    }).ok()'''))
PY
rc=0; run uncharged-interior-byte || rc=$?
[[ $rc == 35 ]]
grep -aF 'physical frame scrub mismatch at byte 2048' "$evidence/uncharged-interior-byte.log"
# Acknowledging the last pin without completing the deferred free must fail.
python3 - <<'PY'
from pathlib import Path
s = Path('target/seeded-mm.rs').read_text()
a = 'if deferred {\n                    self.try_dealloc_frame(PhysFrame::from_raw(addr));\n                }'
if s.count(a) != 1:
    raise SystemExit('review final DMA unpin anchor')
Path('crates/hal/src/mm.rs').write_text(s.replace(a, '/* omitted deferred free */'))
PY
rc=0; run missing-refund || rc=$?
[[ $rc == 35 ]]
grep -aF 'missing final DMA refund' "$evidence/missing-refund.log"
# Keep the deferred bit but incorrectly proceed to refund the charged owner.
python3 - <<'PY'
from pathlib import Path
s = Path('target/seeded-mm.rs').read_text()
a = '''if crate::dma_pins::defer_free_b(
            &mut self.dma_pins,
            self.pins_hw,
            &self.pin_buckets,
            frame.addr,
        )'''
if s.count(a) != 1:
    raise SystemExit('review DMA deferral anchor')
Path('crates/hal/src/mm.rs').write_text(s.replace(a, a + ' && false'))
PY
rc=0; run early-refund || rc=$?
[[ $rc == 35 ]]
grep -aF 'early DMA refund' "$evidence/early-refund.log"
