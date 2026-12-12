#!/usr/bin/env bash
# Standalone host stress, not a weak-memory proof or a kernel FD-table test.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d "${JCODE_SCRATCH_DIR:-${TMPDIR:-/tmp}}/pipe-atomic.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
python3 - > "$tmp/test.rs" <<'PY'
from pathlib import Path
import json, re

base = Path('crates/kernel/src/linux_abi').resolve()
abi = base.with_suffix('.rs').read_text()
live = (base / 'tasks/live_snapshot.rs').read_text()
# Runtime observations on x86 cannot reliably detect weakened orderings.
# Fail closed on wiring changes, compiling the actual matched source below.
def extract(source, pattern):
    hits = re.findall(pattern, source)
    if len(hits) != 1:
        raise SystemExit(f'Review pipe atomic wiring: {pattern}')
    return hits[0]

if abi.count('PIPE_SERIAL') != 2 or live.count('PIPE_SERIAL') != 1:
    raise SystemExit('Unexpected pipe counter references')
print(extract(abi, r'static PIPE_SERIAL:\s*core::sync::atomic::AtomicU64\s*=\s*core::sync::atomic::AtomicU64::new\(1\);'))
issue = extract(abi, r'serial:\s*(PIPE_SERIAL\s*\.fetch_update\(\s*core::sync::atomic::Ordering::AcqRel,\s*core::sync::atomic::Ordering::Relaxed,\s*pipe_serial::advance,?\s*\)\s*\.unwrap_or\(0\)),')
cut = extract(live, r'fresh_pipe_floor:\s*Some\((PIPE_SERIAL\.fetch_add\(0,\s*Ordering::AcqRel\))\),')
print('#[allow(deprecated)] fn issue() -> u64 {', issue, '}')
print('fn freeze() -> u64 {', cut, '}')
for path in [base / 'pipe_serial.rs', base / 'tasks/live_snapshot/pipe_generation.rs']:
    print(f'#[path = {json.dumps(str(path))}] mod {path.stem};')
PY
cat >> "$tmp/test.rs" <<'RS'
use std::sync::{Arc, Barrier, atomic::Ordering, mpsc};
use std::thread;

// Both endpoint handles carry the same immutable pipe identity across send.
type Fd = Arc<u64>;
fn pair() -> (Fd, Fd) {
    let read = Arc::new(issue());
    (read.clone(), read)
}
fn admits(floor: u64, read: &Fd, write: &Fd) -> bool {
    pipe_generation::eligible(floor, **read, **write, Arc::ptr_eq(read, write))
}

fn round(start: u64) {
    const N: usize = 8;
    const RACE: usize = 128;
    let gate = Barrier::new(N + 1);
    let (tx, rx) = mpsc::channel();
    thread::scope(|s| {
        let mut releases = Vec::new();
        for _ in 0..N {
            let (release, wait) = mpsc::channel();
            releases.push(release);
            let (tx, gate) = (tx.clone(), &gate);
            s.spawn(move || {
                tx.send((false, pair())).unwrap();
                gate.wait();
                let racing: Vec<_> = (0..RACE).map(|_| pair()).collect();
                wait.recv().unwrap();
                let fresh = pair();
                tx.send((true, fresh)).unwrap();
                for p in racing {
                    tx.send((false, p)).unwrap();
                }
            });
        }
        drop(tx);
        let old: Vec<_> = rx.iter().take(N).collect();
        gate.wait();
        let floor = freeze();
        assert!((start.saturating_add(N as u64)..=start.saturating_add((N*(RACE+1)) as u64)).contains(&floor));
        for release in releases { release.send(()).unwrap(); }
        let mut ids = Vec::new();
        let later: Vec<_> = rx.iter().collect();
        assert_eq!(later.iter().filter(|(post, _)| *post).count(), N);
        for (_, (r, _)) in &old { assert!(**r < floor); }
        for (post, (r, w)) in old.iter().chain(&later) {
            assert!(Arc::ptr_eq(r, w));
            assert!(!admits(floor, r, w));
            if *post { assert!(**r >= floor || **r == 0); }
            ids.push(**r);
        }
        if start.checked_add((N*(RACE+2)) as u64).is_some() {
            let fresh: Vec<_> = later.iter().filter(|(post, _)| *post).collect();
            let (_, (input, _)) = fresh[0];
            let (_, (_, output)) = fresh[1];
            assert!(admits(floor, input, output));
            for (_, (r, w)) in old.iter().chain(&later) {
                assert_eq!(admits(floor, r, output), **r >= floor && !Arc::ptr_eq(r, output));
                assert_eq!(admits(floor, input, w), **w >= floor && !Arc::ptr_eq(input, w));
            }
        }
        ids.sort_unstable();
        let mut next = start;
        let mut expected = Vec::new();
        for _ in 0..N*(RACE+2) {
            if next == u64::MAX { expected.push(0); }
            else { expected.push(next); next += 1; }
        }
        expected.sort_unstable();
        assert_eq!(ids, expected);
        assert_eq!(freeze(), next);
    });
}
fn main() {
    assert_eq!(freeze(), 1);
    for _ in 0..64 { round(freeze()); }
    // Only reset the fixture between joined rounds, never during issuance.
    PIPE_SERIAL.store(u64::MAX - 512, Ordering::Relaxed);
    round(u64::MAX - 512);
    assert_eq!(issue(), 0);
    assert_eq!(freeze(), u64::MAX);
    println!("pipe atomic stress passed");
}
RS
rustc --edition=2021 -O -D warnings "$tmp/test.rs" -o "$tmp/test"
timeout 30 "$tmp/test"
