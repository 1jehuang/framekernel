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

/// Host tests share the global `PENDING` counter; serialize them.
#[cfg(test)]
static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mail_roundtrip_keeps_pending_in_sync() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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

/// Tenant isolation of the mailbox (composed in `FormLang/RustIsolation.lean`
/// as the `sigmail` fact, pinned by `scripts/verus_facts_lean.py`):
/// `take(p)` returns exactly the mail posted to `p`, and leaves every other
/// pid's mail as it was. Mutants: `scripts/kani-sigmail-mutants.sh`.
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn count(v: &[(u64, u64)], x: (u64, u64)) -> usize {
        let mut n = 0;
        let mut i = 0;
        while i < v.len() {
            if v[i] == x {
                n += 1;
            }
            i += 1;
        }
        n
    }

    /// Same multiset of unparks (order is not part of the contract).
    fn same_unparks(a: &[(u64, u64)], b: &[(u64, u64)]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut i = 0;
        while i < a.len() {
            if count(a, a[i]) != count(b, a[i]) {
                return false;
            }
            i += 1;
        }
        true
    }

    #[kani::proof]
    #[kani::unwind(5)]
    fn prove_take_only_own_mail() {
        let p: i64 = kani::any();
        let q: i64 = kani::any();
        kani::assume(p != q);
        let ops: [(bool, bool, u8, u8); 3] = kani::any();
        let mut m = SigMail::new();
        let mut want_sigs = 0u64;
        let mut want_unpark: Vec<(u64, u64)> = Vec::new();
        let mut q_sigs = 0u64;
        let mut q_unpark: Vec<(u64, u64)> = Vec::new();
        let mut i = 0;
        while i < ops.len() {
            let (to_p, sig, a, b) = ops[i];
            let pid = if to_p { p } else { q };
            if sig {
                m.post_signal(pid, 1u64 << (a % 64));
                if to_p {
                    want_sigs |= 1u64 << (a % 64);
                } else {
                    q_sigs |= 1u64 << (a % 64);
                }
            } else {
                m.post_unpark(pid, a as u64, b as u64);
                if to_p {
                    want_unpark.push((a as u64, b as u64));
                } else {
                    q_unpark.push((a as u64, b as u64));
                }
            }
            i += 1;
        }
        let got = m.take(p);
        assert!(got.sigs == want_sigs);
        assert!(same_unparks(&got.unpark, &want_unpark));
        // The other pid (another tenant's process) is untouched.
        let other = m.take(q);
        assert!(other.sigs == q_sigs);
        assert!(same_unparks(&other.unpark, &q_unpark));
        assert!(m.queued() == 0);
    }
}

#[cfg(test)]
mod isolation_tests {
    use super::*;

    /// Host mirror of `prove_take_only_own_mail`: interleaved mail for two
    /// pids; taking one never returns or drops the other's.
    #[test]
    fn take_only_own_mail() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut m = SigMail::new();
        m.post_unpark(2, 1, 0x10);
        m.post_unpark(1, 5, 0x20);
        m.post_signal(2, 1 << 3);
        m.post_unpark(2, 2, 0x30);
        m.post_signal(1, 1 << 4);
        m.post_unpark(1, 6, 0x40);
        let a = m.take(1);
        assert_eq!(a.sigs, 1 << 4);
        let mut u = a.unpark.clone();
        u.sort();
        assert_eq!(u, [(5, 0x20), (6, 0x40)]);
        let b = m.take(2);
        assert_eq!(b.sigs, 1 << 3);
        let mut u = b.unpark.clone();
        u.sort();
        assert_eq!(u, [(1, 0x10), (2, 0x30)]);
        assert_eq!(m.queued(), 0);
    }
}
