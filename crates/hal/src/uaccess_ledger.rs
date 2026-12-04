//! K-b1: per-syscall copied-range ledger (each user byte copied at most once
//! per call). Built only with the `uaccess-ledger` feature (QEMU audit
//! builds) and under Kani; release builds compile [`begin`]/[`note`]/[`end`]
//! to nothing.
//!
//! `handle_syscall` calls [`begin`] on entry and [`end`] on exit. Every
//! successful `copy_from_user` / `copy_to_user` calls [`note`] with its range
//! (a failed copy's bytes are discarded: callers return the error or retry
//! the whole range, as `copy_in` does after faulting pages in). A copy-in
//! overlapping an earlier copy-in of the same syscall is a double fetch
//! (TOCTOU: userspace can change the bytes between the two reads) and is
//! counted in [`stats`]; overlapping copy-outs are counted apart
//! (harmless rewrites, reported for the 2x-traffic audit).
//!
//! Kani (`uaccess_proofs.rs`) proves [`Ledger::record`] for all inputs:
//! it reports an overlap iff the new range shares a byte with a recorded one,
//! so a syscall that finishes with zero reported overlaps (and no overflow)
//! copied each user byte at most once per direction.

/// Ranges remembered per direction per syscall; more sets `overflow`
/// (the audit then reports "unchecked", never a false "clean").
pub(crate) const SLOTS: usize = 32;

#[derive(Clone, Copy)]
pub(crate) struct Ledger {
    start: [u64; SLOTS],
    end: [u64; SLOTS],
    pub(crate) n: usize,
    pub(crate) overflow: bool,
}

/// Half-open `[a0, a1)` and `[b0, b1)` share a byte.
#[inline]
pub(crate) const fn overlaps(a0: u64, a1: u64, b0: u64, b1: u64) -> bool {
    a0 < b1 && b0 < a1
}

impl Ledger {
    pub(crate) const fn new() -> Self {
        Self {
            start: [0; SLOTS],
            end: [0; SLOTS],
            n: 0,
            overflow: false,
        }
    }

    pub(crate) fn range(&self, i: usize) -> (u64, u64) {
        (self.start[i], self.end[i])
    }

    /// The caller consumed only the first `keep` bytes of the last copy
    /// (which started at `addr`): a C-string chunk read past its NUL. Bytes
    /// past `keep` were never used, so a later fetch of them is not a
    /// re-fetch. Ignored unless it names the last record and shrinks it.
    pub(crate) fn trim_last(&mut self, addr: u64, keep: usize) {
        if self.n == 0 || self.start[self.n - 1] != addr {
            return;
        }
        let i = self.n - 1;
        if (keep as u64) < self.end[i] - self.start[i] {
            self.end[i] = addr + keep as u64;
        }
    }

    /// Record `[addr, addr + len)`; true iff it overlaps a recorded range.
    /// Empty ranges never overlap (no byte is copied).
    pub(crate) fn record(&mut self, addr: u64, len: usize) -> bool {
        if len == 0 {
            return false;
        }
        let end = addr.saturating_add(len as u64);
        let mut hit = false;
        let mut i = 0;
        while i < self.n {
            if overlaps(addr, end, self.start[i], self.end[i]) {
                hit = true;
            }
            i += 1;
        }
        if self.n < SLOTS {
            self.start[self.n] = addr;
            self.end[self.n] = end;
            self.n += 1;
        } else {
            self.overflow = true;
        }
        hit
    }
}

#[cfg(all(
    feature = "uaccess-ledger",
    target_arch = "x86_64",
    any(target_os = "uefi", target_os = "none")
))]
mod live {
    use super::Ledger;
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicU64, Ordering};

    struct PerCpu(UnsafeCell<[(Ledger, Ledger, bool); crate::percpu_id::MAX_CPUS]>);
    // SAFETY: slot `i` is only touched by CPU `i` (indexed by `cpu_id()`),
    // in syscall context with no usercopy from interrupt handlers, so no two
    // threads ever access the same slot concurrently.
    unsafe impl Sync for PerCpu {}

    static L: PerCpu = PerCpu(UnsafeCell::new(
        [(Ledger::new(), Ledger::new(), false); crate::percpu_id::MAX_CPUS],
    ));
    pub(super) static DOUBLE_IN: AtomicU64 = AtomicU64::new(0);
    pub(super) static DOUBLE_OUT: AtomicU64 = AtomicU64::new(0);
    pub(super) static OVERFLOW: AtomicU64 = AtomicU64::new(0);
    pub(super) static CALLS: AtomicU64 = AtomicU64::new(0);

    fn with<R>(f: impl FnOnce(&mut (Ledger, Ledger, bool)) -> R) -> R {
        let cpu = crate::percpu::cpu_id();
        // SAFETY: see `Sync` above: only this CPU uses slot `cpu`, and the
        // borrow ends before this function returns (no reentry inside `f`).
        f(unsafe { &mut (*L.0.get())[cpu] })
    }

    pub(super) fn begin() {
        with(|s| *s = (Ledger::new(), Ledger::new(), true));
    }

    pub(super) fn note(write: bool, addr: u64, len: usize) {
        with(|s| {
            if !s.2 {
                return; // kernel-internal copy outside a syscall
            }
            let (l, ctr) = if write {
                (&mut s.1, &DOUBLE_OUT)
            } else {
                (&mut s.0, &DOUBLE_IN)
            };
            if l.record(addr, len) {
                ctr.fetch_add(1, Ordering::Relaxed);
            }
        });
    }

    pub(super) fn trim_last(addr: u64, keep: usize) {
        with(|s| {
            if s.2 {
                s.0.trim_last(addr, keep);
            }
        });
    }

    pub(super) fn end(nr: u64) {
        let (din, dout, of, first) = with(|s| {
            s.2 = false;
            let din = double_count(&s.0);
            let dout = double_count(&s.1);
            (din, dout, s.0.overflow || s.1.overflow, first_pair(&s.0))
        });
        CALLS.fetch_add(1, Ordering::Relaxed);
        if of {
            OVERFLOW.fetch_add(1, Ordering::Relaxed);
        }
        if din > 0 {
            let ((a0, a1), (b0, b1)) = first;
            crate::kprintln!(
                "[uaccess-ledger] syscall {} fetched a user byte twice: [{:#x},{:#x}) then [{:#x},{:#x})",
                nr,
                b0,
                b1,
                a0,
                a1
            );
            // Audit builds gate on it: the QEMU suite fails on any re-fetch.
            panic!("K-b1: user bytes fetched twice in one syscall");
        }
        let _ = dout;
    }

    fn first_pair(l: &Ledger) -> ((u64, u64), (u64, u64)) {
        for i in 0..l.n {
            for j in 0..i {
                let (a, b) = (l.range(i), l.range(j));
                if super::overlaps(a.0, a.1, b.0, b.1) {
                    return (a, b);
                }
            }
        }
        ((0, 0), (0, 0))
    }

    fn double_count(l: &Ledger) -> u64 {
        let mut c = 0;
        for i in 0..l.n {
            for j in 0..i {
                let (a0, a1) = l.range(i);
                let (b0, b1) = l.range(j);
                if super::overlaps(a0, a1, b0, b1) {
                    c += 1;
                }
            }
        }
        c
    }
}

/// Start a syscall's ledger (no-op without `uaccess-ledger`).
#[inline(always)]
pub fn begin() {
    #[cfg(all(
        feature = "uaccess-ledger",
        target_arch = "x86_64",
        any(target_os = "uefi", target_os = "none")
    ))]
    live::begin();
}

/// Record one usercopy (no-op without `uaccess-ledger`).
#[inline(always)]
pub(crate) fn note(write: bool, addr: u64, len: usize) {
    #[cfg(all(
        feature = "uaccess-ledger",
        target_arch = "x86_64",
        any(target_os = "uefi", target_os = "none")
    ))]
    live::note(write, addr, len);
    let _ = (write, addr, len);
}

/// The last `copy_from_user` (at `addr`) consumed only `keep` bytes (no-op
/// without the feature). For C-string chunk reads past the NUL.
#[inline(always)]
pub fn consumed_prefix(addr: u64, keep: usize) {
    #[cfg(all(
        feature = "uaccess-ledger",
        target_arch = "x86_64",
        any(target_os = "uefi", target_os = "none")
    ))]
    live::trim_last(addr, keep);
    let _ = (addr, keep);
}

/// Close syscall `nr`'s ledger, logging a double fetch (no-op without the feature).
#[inline(always)]
pub fn end(nr: u64) {
    #[cfg(all(
        feature = "uaccess-ledger",
        target_arch = "x86_64",
        any(target_os = "uefi", target_os = "none")
    ))]
    live::end(nr);
    let _ = nr;
}

/// (syscalls audited, double fetches, double writes, ledgers overflowed).
pub fn stats() -> (u64, u64, u64, u64) {
    #[cfg(all(
        feature = "uaccess-ledger",
        target_arch = "x86_64",
        any(target_os = "uefi", target_os = "none")
    ))]
    {
        use core::sync::atomic::Ordering::Relaxed;
        return (
            live::CALLS.load(Relaxed),
            live::DOUBLE_IN.load(Relaxed),
            live::DOUBLE_OUT.load(Relaxed),
            live::OVERFLOW.load(Relaxed),
        );
    }
    #[allow(unreachable_code)]
    (0, 0, 0, 0)
}
