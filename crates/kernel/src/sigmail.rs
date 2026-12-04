//! Cross-CPU signal mailbox: signals and futex unparks sent to a process
//! while it is current on another CPU.
//!
//! Pure bookkeeping (host-tested, and model-checked across CPUs by
//! `crates/modelcheck/src/kernel_sigmail.rs`, which path-includes this file).
//! The sender holds the scheduler lock and posts here instead of touching
//! the target's state, which lives on its own CPU. The target's CPU takes
//! its mail at its next syscall return ([`may_have_mail`] is the lock-free
//! hint) or when it parks (`tasks::off_cpu`), where normal delivery acts.
//! Invariant: [`PENDING`] equals the number of pids with queued signal bits
//! plus the number of queued unparks, so a zero hint never hides mail
//! that was posted before the hint was read.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

/// Mail items queued (see module invariant).
pub static PENDING: AtomicU64 = AtomicU64::new(0);

/// Lock-free hint: false only if no mail was queued when it was read.
#[inline]
pub fn may_have_mail() -> bool {
    PENDING.load(Ordering::Acquire) != 0
}

/// Mail taken for one process.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Mail {
    /// Signal bitmask (`signal::sigbit`), 0 if none.
    pub sigs: u64,
    /// `(tid, uaddr)` of parked threads to make runnable.
    pub unpark: Vec<(u64, u64)>,
}

pub struct SigMail {
    sig: BTreeMap<i64, u64>,
    unpark: Vec<(i64, u64, u64)>,
}

impl SigMail {
    pub const fn new() -> Self {
        Self {
            sig: BTreeMap::new(),
            unpark: Vec::new(),
        }
    }

    /// Drop all mail (session teardown).
    pub fn clear(&mut self) {
        self.sig.clear();
        self.unpark.clear();
        PENDING.store(0, Ordering::Release);
    }

    /// Queue signal bit `bit` for `pid` (bits coalesce like Linux standard
    /// signals).
    pub fn post_signal(&mut self, pid: i64, bit: u64) {
        let e = self.sig.entry(pid).or_insert_with(|| {
            PENDING.fetch_add(1, Ordering::AcqRel);
            0
        });
        *e |= bit;
    }

    /// Queue a cross-process `FUTEX_WAKE` of thread `tid` parked on `uaddr`.
    pub fn post_unpark(&mut self, pid: i64, tid: u64, uaddr: u64) {
        self.unpark.push((pid, tid, uaddr));
        PENDING.fetch_add(1, Ordering::AcqRel);
    }

    /// Take all of `pid`'s mail.
    pub fn take(&mut self, pid: i64) -> Mail {
        let mut m = Mail::default();
        let mut i = 0;
        while i < self.unpark.len() {
            let (p, tid, uaddr) = self.unpark[i];
            if p != pid {
                i += 1;
                continue;
            }
            self.unpark.swap_remove(i);
            PENDING.fetch_sub(1, Ordering::AcqRel);
            m.unpark.push((tid, uaddr));
        }
        if let Some(bits) = self.sig.remove(&pid) {
            PENDING.fetch_sub(1, Ordering::AcqRel);
            m.sigs = bits;
        }
        m
    }

    /// Items queued (for the [`PENDING`] invariant in tests and models).
    pub fn queued(&self) -> u64 {
        (self.sig.len() + self.unpark.len()) as u64
    }
}

impl Default for SigMail {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mail_roundtrip_keeps_pending_in_sync() {
        let mut m = SigMail::new();
        m.clear();
        m.post_signal(7, 1 << 1);
        m.post_signal(7, 1 << 9);
        m.post_unpark(7, 3, 0x1000);
        m.post_signal(8, 1);
        assert_eq!(PENDING.load(Ordering::Acquire), m.queued());
        let got = m.take(7);
        assert_eq!(got.sigs, (1 << 1) | (1 << 9));
        assert_eq!(got.unpark, [(3, 0x1000)]);
        assert_eq!(m.take(7), Mail::default());
        assert_eq!(PENDING.load(Ordering::Acquire), m.queued());
        assert!(may_have_mail());
        m.take(8);
        assert!(!may_have_mail());
    }
}
