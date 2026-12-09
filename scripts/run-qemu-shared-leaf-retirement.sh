#!/usr/bin/env bash
# Exercise two actual shared PTE clears, separated by one real shootdown.
set -euo pipefail
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/leaf-retire.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
cd "$root"; git archive HEAD | tar -x -C "$tmp"; cd "$tmp"
python3 - <<'PY'
from pathlib import Path
p = Path('crates/hal/src/paging.rs'); s = p.read_text()
a = '        crate::uaccess::selftest()?;'
assert s.count(a) == 1
p.write_text(s.replace(a, '''        let live = mm::shared_frame_stats();
        let charge = mm::domain_stats(mm::current_domain()).0;
        let make_leaf = || {
            let owner = mm::alloc_frame_charged().unwrap().into_shm().unwrap();
            let addr = owner.addr();
            map_4k_shm(test_vaddr, &owner, PageFlags::KERNEL_RW).unwrap();
            owner.release(); // the PTE now owns the only reference
            assert_eq!(translate(test_vaddr), Some(addr));
            let stale = unmap_4k_stale(test_vaddr).unwrap();
            assert!(translate(test_vaddr).is_none());
            (stale, addr)
        };
        let (first, first_addr) = make_leaf();
        let ack = flush_stale(first.root());
        assert!(ack.acked());
        let (later, later_addr) = make_leaf();
        assert_ne!(first_addr, later_addr);
        assert_eq!(mm::shared_frame_stats(), (live.0 + 2, live.1));
        let _ = retire_stale(later, &ack); // insufficient: must retain last ref
        assert_eq!(mm::shared_frame_stats(), (live.0 + 2, live.1), "older ack retired later leaf");
        let _ = retire_stale(first, &ack);
        assert_eq!(mm::shared_frame_stats(), (live.0 + 1, live.1 + 1));
        assert_eq!(mm::domain_stats(mm::current_domain()).0, charge + 1);
        let reused = mm::alloc_frame_charged().unwrap();
        assert_eq!(reused.addr(), first_addr);
        mm::dealloc_frame(reused);
        crate::kprintln!("shared PTE retirement: covered frame reused, later frame retained and charged");
''' + a))
PY
unset CARGO_TARGET_DIR; export SMP=4 CARGO_NET_OFFLINE=true
mkdir -p target; tar -cf target/dyn-rootfs.tar --files-from /dev/null
timeout 300 scripts/run-qemu.sh >target/serial.log 2>&1 || { tail -45 target/serial.log; exit 1; }
grep -aF '4/4 CPUs online' target/serial.log
grep -aF 'shared PTE retirement: covered frame reused, later frame retained and charged' target/serial.log
