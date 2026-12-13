"""Tripwire for the single-writer premise of SessionChain, not a Rust parser."""
from pathlib import Path
import re

ADAPTER = '''fn advance_session(slot: &AtomicU64) -> Option<u64> {
    let mut current = slot.load(Ordering::Acquire);
    loop {
        let next = session_step::next(current)?;
        match slot.compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(next),
            Err(now) => current = now,
        }
    }
}'''
INIT = '''static SESSION: AtomicU64 = AtomicU64::new(BOOT_TENANT);
#[path = "session_step.rs"]
mod session_step;
const _: () = assert!(BOOT_TENANT == 1 && MAX_TENANT == 0xffff_ffff_ffff);'''
ISSUE = '''pub fn try_begin_session() -> Option<u64> {
    advance_session(&SESSION)
}'''
READ = '''pub fn session_tenant() -> u64 {
    SESSION.load(Ordering::Acquire)
}'''
KANI = '#[cfg(kani)]\nmod core_sched_proofs {'


def check(src):
    for site in (INIT, ADAPTER, ISSUE, READ, KANI):
        if src.count(site) != 1:
            raise ValueError('review session site: ' + site.splitlines()[0])
    # The two Kani stores simulate separate owners. Bind both to that module,
    # rather than allowing arbitrary writers anywhere below a cfg marker.
    start = src.index(KANI)
    end = src.index('\n}', start)
    for arg in 'ab':
        store = f'SESSION.store({arg}, Ordering::Release);'
        if src[start:end].count(store) != 1:
            raise ValueError('review Kani session store')
    if len(re.findall(r'\bSESSION\b', src)) != 5:
        raise ValueError('unexpected SESSION reference or alias')


def main():
    src = Path('crates/hal/src/percpu.rs').read_text()
    check(src)
    mutants = [
        ('AtomicU64::new(BOOT_TENANT)', 'AtomicU64::new(0)'),
        ('session_step.rs', 'other.rs'),
        ('return Some(next)', 'return Some(current)'),
        ('Err(now) => current = now', 'Err(now) => return Some(next)'),
        ('advance_session(&SESSION)', 'advance_session(&SESSION).or(Some(1))'),
        ('SESSION.load(Ordering::Acquire)', 'SESSION.load(Ordering::Relaxed)'),
        (KANI, 'mod core_sched_proofs {'),
        (READ, READ + '\nfn reset() { SESSION.store(1, Ordering::Release); }'),
        (READ, READ + '\nfn alias() { let slot = &SESSION; }'),
    ]
    for old, new in mutants:
        if src.count(old) != 1:
            raise SystemExit('ambiguous session mutation: ' + old)
        try:
            check(src.replace(old, new))
        except ValueError:
            continue
        raise SystemExit('survived: ' + new)
    print(f'Session publication sites: rejected {len(mutants)} mutations')


if __name__ == '__main__':
    main()
