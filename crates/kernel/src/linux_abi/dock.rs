//! Process docks (docs/THREAD-SMP.md, step 1).
//!
//! A dock is a `'static` slot holding a process's `ProcessContext`. Each
//! CPU names the dock its current process lives in; [`super::cur_proc`]
//! locks that dock. By default CPU `c` uses its own dock `c`, which matches
//! the old per-CPU `CURRENT_PROCS` exactly. A multi-threaded process gets
//! a shared dock from the extra pool, so satellite threads on other CPUs
//! can attach to the same slot. Their syscalls then serialize on its lock
//! and nothing moves the ~7 KiB context on syscall entry or exit.

use super::ProcessContext;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use hal::mm::SpinLock;
use hal::percpu::MAX_CPUS;

/// Shared docks for multi-threaded processes (one per process with
/// satellites). Static, zero-initialised: one `ProcessContext` each in `.bss`.
pub(super) const EXTRA: usize = 32;
const _: () = assert!(EXTRA <= 64);

pub(super) type Dock = SpinLock<Option<ProcessContext>>;

static DOCKS: [Dock; MAX_CPUS + EXTRA] = [const { SpinLock::new(None) }; MAX_CPUS + EXTRA];

/// Per CPU: the dock its current process lives in; `OWN` is the CPU's own.
const OWN: usize = usize::MAX;
static ATTACHED: [AtomicUsize; MAX_CPUS] = [const { AtomicUsize::new(OWN) }; MAX_CPUS];

/// Bit `i` set: extra dock `MAX_CPUS + i` is in use.
static EXTRA_USED: AtomicU64 = AtomicU64::new(0);

/// Dock index CPU `cpu` uses given its attachment word.
#[inline]
pub(super) fn resolve(cpu: usize, attached: usize) -> usize {
    if attached == OWN { cpu } else { attached }
}

/// The dock CPU `cpu`'s current process lives in.
#[inline]
pub(super) fn current(cpu: usize) -> &'static Dock {
    &DOCKS[resolve(cpu, ATTACHED[cpu].load(Ordering::Acquire))]
}

/// Lowest free bit of `used` within `EXTRA`, and the word with it set.
pub(super) fn take_bit(used: u64) -> Option<(usize, u64)> {
    let free = !used & mask();
    (free != 0).then(|| {
        let i = free.trailing_zeros() as usize;
        (i, used | (1 << i))
    })
}

fn mask() -> u64 {
    if EXTRA == 64 {
        u64::MAX
    } else {
        (1 << EXTRA) - 1
    }
}

/// Reserve a shared dock; `None` when the pool is exhausted (the caller
/// keeps the process on one CPU, as before THREAD-SMP).
#[allow(dead_code)] // Used once satellites land (THREAD-SMP step 1b).
pub(super) fn alloc() -> Option<usize> {
    let mut cur = EXTRA_USED.load(Ordering::Relaxed);
    loop {
        let (i, next) = take_bit(cur)?;
        match EXTRA_USED.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return Some(MAX_CPUS + i),
            Err(now) => cur = now,
        }
    }
}

/// Return shared dock `d` (must be empty and detached everywhere).
#[allow(dead_code)] // Used once satellites land (THREAD-SMP step 1b).
pub(super) fn free(d: usize) {
    debug_assert!(d >= MAX_CPUS && d < MAX_CPUS + EXTRA);
    EXTRA_USED.fetch_and(!(1 << (d - MAX_CPUS)), Ordering::AcqRel);
}

/// Make CPU `cpu`'s current process the one in dock `d` (`None`: its own).
#[allow(dead_code)] // Used once satellites land (THREAD-SMP step 1b).
pub(super) fn attach(cpu: usize, d: Option<usize>) {
    ATTACHED[cpu].store(d.unwrap_or(OWN), Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_dock_is_the_cpu_slot() {
        for c in 0..MAX_CPUS {
            assert_eq!(resolve(c, OWN), c);
            assert_eq!(resolve(c, MAX_CPUS + 3), MAX_CPUS + 3);
        }
    }

    #[test]
    fn take_bit_hands_out_each_extra_dock_once() {
        let mut used = 0;
        let mut seen = alloc::vec::Vec::new();
        while let Some((i, next)) = take_bit(used) {
            assert!(i < EXTRA);
            assert_eq!(used & (1 << i), 0);
            seen.push(i);
            used = next;
        }
        assert_eq!(seen.len(), EXTRA);
        assert_eq!(used, mask());
        // Freeing one makes exactly that one available again.
        assert_eq!(take_bit(used & !(1 << 5)), Some((5, used)));
    }
}
