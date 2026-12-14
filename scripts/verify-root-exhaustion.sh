#!/usr/bin/env bash
# Exercise the last boot-wide scheduler epoch without poisoning other tests.
set -euo pipefail
export GIT_NO_REPLACE_OBJECTS=1
cd "$(dirname "$0")/.."
rev=$(git rev-parse --verify --end-of-options "${1:-HEAD}^{commit}")
scratch=${JCODE_SCRATCH_DIR:-$HOME/.cache/rk-tests}
mkdir -p "$scratch"
d=$(mktemp -d "$scratch/root-exhaustion.XXXXXXXX")
echo "Root exhaustion: $rev in $d"
git archive "$rev" | tar -x -C "$d"
python3 -I scripts/check-revision-tree.py "$(git rev-parse "$rev^{tree}")" "$d"
cd "$d"
python3 - <<'PY'
from pathlib import Path
p = Path('crates/kernel/src/linux_abi/tasks.rs')
s = p.read_text()
anchor = 'static NEXT: AtomicU64 = AtomicU64::new(1);'
if s.count(anchor) != 1:
    raise SystemExit('review scheduler epoch initializer')
p.write_text(s.replace(anchor, anchor.replace('new(1)', 'new(u64::MAX - 1)')))
PY
cat >> crates/kernel/src/linux_abi/tasks.rs <<'RS'
#[test]
fn final_epoch_is_sticky() {
    let mut last = reseed_tests::empty_sched();
    assert!(last.life.adopt(7, 1, 0x1000));
    assert_eq!(last.life.lease_epoch, u64::MAX - 1);
    let mut p = ProcessContext::new(10, crate::vfs::CowVfs::new(4096));
    p.task.pml4 = 0x3000;
    p.task.owns_pml4 = true;
    let mut next = reseed_tests::empty_sched();
    for _ in 0..2 {
        assert_eq!(ensure_session(&mut p, &mut next), Err(-EAGAIN));
        assert!(next.life.root.is_none() && next.life.snapshots.is_none());
        assert_eq!(next.life.lease_epoch, 0);
        assert_eq!(p.task.pml4, 0x3000);
        assert!(p.task.owns_pml4);
    }
    assert!(last.life.begin_drain(7).is_some());
}
RS
justrust test -p kernel --lib --no-run >build.log 2>&1 || { tail -30 build.log; exit 1; }
mapfile -t bins < <(sed -n 's/^justrust test executable: //p' build.log)
[[ ${#bins[@]} == 1 && ${bins[0]} == "$d"/target/* ]] || { tail -10 build.log; exit 1; }
name=linux_abi::tasks::final_epoch_is_sticky
"${bins[0]}" --exact "$name" | tee result.log
grep -Fxq "test $name ... ok" result.log
