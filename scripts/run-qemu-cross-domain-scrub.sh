#!/usr/bin/env bash
# Test real bytes, not the hosted HAL's no-op physical-memory backend.
set -euo pipefail
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/domain-scrub.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
cd "$root"; git archive HEAD | tar -x -C "$tmp"; cd "$tmp"
python3 - <<'PY'
from pathlib import Path
p = Path('crates/kernel/src/lib.rs'); s = p.read_text()
a = '    let (total_frames, heap_pages) = hal::mm::init(boot_info, heap_pages);'
assert s.count(a) == 1
p.write_text(s.replace(a, a + '\n    hal::mm::check_cross_domain_scrub();'))
p = Path('crates/hal/src/mm.rs')
with p.open('a') as f:
    f.write('''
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
    dealloc_frame(next);
    dealloc_frame(competitor);
    set_current_domain(original);
    assert_eq!((domain_stats(1), domain_stats(2), frame_stats()), before);
    crate::kprintln!("cross-domain same-frame scrub: 4096 bytes and charge refund verified");
}
''')
PY
unset CARGO_TARGET_DIR; export CARGO_NET_OFFLINE=true
mkdir -p target; tar -cf target/dyn-rootfs.tar --files-from /dev/null
run() { timeout 300 scripts/run-qemu.sh >target/serial.log 2>&1; }
run || { tail -40 target/serial.log; exit 1; }
grep -aF 'cross-domain same-frame scrub: 4096 bytes and charge refund verified' target/serial.log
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
rc=0; run || rc=$?
[[ $rc == 35 ]]
grep -aF 'physical frame scrub mismatch at byte 4095' target/serial.log
