//! THREAD-SMP step 3: thread leases (docs/THREAD-SMP.md).
//!
//! An idle AP leases a runnable sibling thread of a process running on
//! another CPU and runs it in Ring 3 in parallel, as run-queue task
//! `(pid, tid)` (`pin_ap`, billed by `cpu_acct` on this CPU like any task).
//! The thread's `SavedThread` moves to `ProcessContext::leased`, so signal
//! posting and thread listing still see it. The leasing CPU has no current
//! process (its dock is empty), so it cannot run any process-level kernel
//! path. Every kernel entry of the satellite (syscall, tick, unresolved
//! fault) merges the thread back into `runnable` with its live image, with
//! a syscall rewound to re-issue, and the CPU drops back to `ap_dispatch`.
//! The owner CPU then runs the syscall with the usual serialized semantics.
//!
//! Teardown (step 4): every path that frees an address space or snapshots
//! a process first calls [`reclaim`] with `SCHED` held. It flags each CPU
//! leasing in that space (`WANT` + recall + resched IPI); the leasing CPU
//! deposits its live image under only the `SLOT` lock and leaves the
//! root, and `reclaim` waits until `HELD` shows it gone before returning
//! the images (put back by freeze, dropped by exit/exec/kill).

use super::*;
use super::root_drain::edit_pending;
use crate::lease_handshake::{Lease, Merge};
use core::sync::atomic::{AtomicBool, AtomicUsize};

/// Leasing is on (test/bench opt-in until the full rustc gate passes).
pub(crate) static ENABLED: AtomicBool = AtomicBool::new(cfg!(feature = "thread-leases"));

const NCPU: usize = crate::runq::NCPU;

/// Bounds-safe per-CPU / counter slot: `i % N < N`, and every table here
/// has a nonzero constant length (NCPU, 8), so this never panics.
#[inline]
fn at<T, const N: usize>(a: &[T; N], i: usize) -> &T {
    &a[i % N]
}
/// Per CPU: the reclaim handshake (`crate::lease_handshake`, model-checked
/// by `modelcheck::kernel_lease`): leased pid (0: none), the root this CPU
/// may still be on and its pid, and the reclaimer's `want` flag.
static LEASE: [Lease; NCPU] = [const { Lease::new() }; NCPU];
/// Root adoption owning this CPU's lease. Published under SCHED with the runqueue claim.
static EPOCH: [AtomicU64; NCPU] = [const { AtomicU64::new(0) }; NCPU];
/// Boot-wide assignment serials distinguish repeated runs of the same thread.
/// Only take writes ASSIGN, under SCHED and before publishing the PID.
static ASSIGN: [AtomicU64; NCPU] = [const { AtomicU64::new(0) }; NCPU];
fn reserve(next: &AtomicU64) -> Option<u64> {
    next.fetch_update(
        Ordering::Relaxed,
        Ordering::Relaxed,
        super::root_drain::next_serial,
    )
    .ok()
}
/// Per CPU: tid of the leased thread (published by the lease pid).
static TID: [AtomicU64; NCPU] = [const { AtomicU64::new(0) }; NCPU];
/// Per CPU: the owner wants the lease back at the next tick (a signal).
static RECALL: [AtomicBool; NCPU] = [const { AtomicBool::new(false) }; NCPU];
/// Per CPU: a trap merged the lease; the fatal-fault hook must not kill.
static MERGED_IN_TRAP: [AtomicBool; NCPU] = [const { AtomicBool::new(false) }; NCPU];
/// Per CPU: the leased process's `CLOCK_MONOTONIC` lag (frozen time).
static MONO_LAG: [AtomicU64; NCPU] = [const { AtomicU64::new(0) }; NCPU];
/// Separate from SLOT: a nested trap must never spin on its interrupted
/// merge, including the interval after deposit but before PID clear.
static MERGING: [SpinLock<()>; NCPU] = [const { SpinLock::new(()) }; NCPU];

/// Module-private, move-only handback consumed by restore or discard.
struct Handback {
    cpu: usize,
    serial: u64,
    epoch: u64,
    pid: i64,
    tid: u64,
    regs: Option<UserRegs>,
    sig: u64,
    owner_turn: bool,
}
static SLOT: [SpinLock<Option<Handback>>; NCPU] = [const { SpinLock::new(None) }; NCPU];
/// Test hook: spin this long (ns) in Ring 0 before handing a lease back,
/// so a teardown overlaps a CPU still on the root (kill-during-lease gate).
pub(crate) static MERGE_DELAY_NS: AtomicU64 = AtomicU64::new(0);
/// Leases handed back to a `reclaim` (QEMU gates read this).
pub(crate) static RECLAIMED: AtomicU64 = AtomicU64::new(0);
/// First syscalls that merged a lease (diagnostic).
pub(crate) static NRS: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];
/// Per CPU: the CPU whose dock held the leased thread's process.
static OWNER: [AtomicUsize; NCPU] = [const { AtomicUsize::new(0) }; NCPU];
/// Syscalls a leased CPU served in place (no merge).
/// `take` misses by reason: [no pid, dock busy, other pid, none runnable],
/// then merges by cause: [tick, syscall, in-place copy fault, recall].
pub(crate) static MISS: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];
pub(crate) static IN_PLACE: AtomicU64 = AtomicU64::new(0);
/// Leases taken / merged so far (QEMU gates read these).
pub(crate) static TAKEN: AtomicU64 = AtomicU64::new(0);
pub(crate) static MERGED_FAULT: AtomicU64 = AtomicU64::new(0);

/// True if CPU `cpu` runs a leased thread.
#[inline]
pub(crate) fn active(cpu: usize) -> bool {
    LEASE.get(cpu).is_some_and(|lease| lease.leased() != 0)
}

/// Ask CPU `cpu` (leasing a thread of the caller's process) to hand it back.
pub(crate) fn recall(cpu: usize) {
    if let Some(flag) = RECALL.get(cpu) {
        flag.store(true, Ordering::Release);
    }
}

/// Recheck under the owner's dock and SCHED before removing a thread. An
/// earlier scan of `running` is not authorization during root teardown.
pub(super) fn admitting_domain(s: &Sched) -> Option<u8> {
    s.life
        .root
        .filter(|_| !s.life.draining)
        .map(|_| s.life.root_domain)
}

// A dock lookup drops SCHED. Neither the PID nor the owner CPU identifies
// a lifetime if a drain and adoption intervene before we reacquire SCHED.
fn scan_owner(s: &Sched, cpu: usize) -> Option<i64> {
    at(&s.running, cpu)
        .map(|entry| entry.0)
        .or(if cpu == 0 { s.life.root } else { None })
}

fn revalidate(s: &Sched, cpu: usize, epoch: u64, pid: i64) -> Option<u8> {
    let domain = admitting_domain(s)?;
    if !super::root_drain::scan_valid(s.life.lease_epoch, epoch, scan_owner(s, cpu), pid) {
        return None;
    }
    Some(domain)
}

#[cfg(test)]
#[test]
fn scan_cannot_cross_root_adoption_or_owner_change() {
    let mut s = super::reseed_tests::empty_sched();
    assert!(s.life.adopt(1, 7, 0x1000));
    let old = s.life.lease_epoch;
    assert_eq!(revalidate(&s, 0, old, 1), Some(7));
    s.running[1] = Some((2, 1, false, (0, 2)));
    assert_eq!(revalidate(&s, 1, old, 2), Some(7));
    s.running[1] = None;
    assert_eq!(revalidate(&s, 1, old, 2), None);
    let ticket = s.life.begin_drain(1).unwrap();
    assert_eq!(revalidate(&s, 0, old, 1), None);
    s.finish_root_drain(ticket);
    assert!(s.life.adopt(1, 7, 0x1000));
    assert_eq!(revalidate(&s, 0, old, 1), None);
    assert_eq!(revalidate(&s, 0, s.life.lease_epoch, 1), Some(7));
    // Even a matching owner cannot authorize an idle or exhausted epoch.
    for epoch in [0, u64::MAX] {
        s.life.lease_epoch = epoch;
        assert_eq!(revalidate(&s, 0, epoch, 1), None);
    }
    s.life.lease_epoch = u64::MAX - 1;
    assert_eq!(revalidate(&s, 0, u64::MAX - 1, 1), Some(7));
}

/// `ap_dispatch` found no process for this AP: lease a sibling thread of a
/// process running elsewhere. No lock held on entry. Returns the image to
/// enter and its root.
pub(super) fn take(cpu: usize) -> Option<(UserRegs, u64)> {
    if !ENABLED.load(Ordering::Relaxed) || cpu == 0 || cpu >= NCPU {
        return None;
    }
    // Read one `running` slot at a time: a copy of the whole per-CPU table
    // is kilobytes on the small AP idle stack (#DF).
    for c in 0..hal::percpu::online().min(NCPU) {
        if c == cpu {
            continue;
        }
        let (pid, epoch) = {
            let s = SCHED.lock();
            if s.life.root.is_none() || s.life.draining {
                return None;
            }
            // The session root runs on the BSP without a `running` entry
            // until it first switches; the dock pid check below confirms.
            match scan_owner(&s, c) {
                Some(pid) => (pid, s.life.lease_epoch),
                None => {
                    at(&MISS, 0).fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            }
        };
        // Lock order: dock, then SCHED. `try_lock`: never wait on a CPU
        // that is inside a syscall for this process.
        let Some(mut g) = crate::linux_abi::dock::current(c).try_lock() else {
            at(&MISS, 1).fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let Some(p) = g.as_mut() else { continue };
        if p.pid != pid || p.task.pml4 == 0 {
            at(&MISS, 2).fetch_add(1, Ordering::Relaxed);
            continue;
        }
        // A thread handed back at an unexecuted syscall waits for its
        // owner: leasing it again would rewind it forever (livelock).
        let i = p
            .runnable
            .iter()
            .position(|t| !t.owner_turn);
        let Some(i) = i else {
            at(&MISS, 3).fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let mut s = SCHED.lock();
        let gate = s.life.ap_gate()?;
        let domain = revalidate(&s, c, epoch, pid)?;
        // SCHED excludes concurrent publication and reclaim. A busy SLOT
        // is a retry, never a reason to wait or consume a runnable thread.
        let lease = LEASE.get(cpu)?;
        let occupied = SLOT.get(cpu)?.try_lock()?.is_some();
        if !super::root_drain::available(
            cpu,
            NCPU,
            lease.leased(),
            lease.held.load(Ordering::Acquire),
            lease.want.load(Ordering::Acquire),
            occupied,
        ) {
            return None;
        }
        // The dock and SCHED stay locked through insertion. Check both
        // projections before consuming a serial or removing the runnable.
        // A refused resume never traps back to merge the lease. Leave
        // invalid images on the owner queue before publishing any claim.
        let thread = p.runnable.get(i)?;
        let r = &thread.regs;
        hal::privilege::checked_return_state(r.rcx, r.r11, r.rsp, r.fs_base)?;
        let candidate = thread.tid;
        if !super::root_drain::can_lend(&p.leased, cpu, candidate) {
            return None;
        }
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let serial = reserve(&NEXT)?;
        let t = p.runnable.remove(i)?;
        at(&ASSIGN, cpu).store(serial, Ordering::Relaxed);
        let (tid, regs, pml4) = (t.tid, t.regs, p.task.pml4);
        gate.bind();
        mm::set_current_domain(domain);
        at(&MONO_LAG, cpu).store(p.mono_lag, Ordering::Relaxed);
        at(&OWNER, cpu).store(c, Ordering::Relaxed);
        s.rq.pin_ap((pid, tid));
        s.rq.run_on(cpu, (pid, tid), now_ns());
        at(&EPOCH, cpu).store(s.life.lease_epoch, Ordering::Relaxed);
        super::root_drain::append_record(&mut p.leased.0, cpu, t);
        // Publish before dropping SCHED so a drain cannot miss the claim.
        at(&TID, cpu).store(tid, Ordering::Relaxed);
        at(&LEASE, cpu).publish(pid as u64, pml4);
        TAKEN.fetch_add(1, Ordering::Relaxed);
        return Some((regs, pml4));
    }
    None
}

/// No instruction ran. Preserve the saved image and require an owner
/// turn so a closed AP gate cannot immediately retry the same thread.
pub(super) fn refused_entry(cpu: usize) {
    merge_with(cpu, None, 0, true);
}

/// Hand this CPU's lease back with live image `regs`. False if none.
fn merge(cpu: usize, regs: UserRegs, owner_turn: bool) -> bool {
    merge_with(cpu, Some(regs), 0, owner_turn)
}

/// [`merge`]; `regs: None` keeps the lease-time image, `sig` is made
/// pending for the thread. `PID` stays set until the image is handed back,
/// so a `reclaim` (which holds `SCHED` and maybe the owner's dock) is
/// always answered through `SLOT` instead of waiting on those locks.
fn merge_with(cpu: usize, regs: Option<UserRegs>, sig: u64, owner_turn: bool) -> bool {
    // Fatal hooks also run on CPUs without leases. Never map an out-of-range
    // CPU onto another CPU's merge flag. Re-read PID after acquiring.
    let Some((lease, merging)) = LEASE.get(cpu).zip(MERGING.get(cpu)) else {
        return false;
    };
    if lease.leased() == 0 {
        return false;
    }
    let _merge_guard = merging.try_lock().expect("nested AP lease handback");
    let pid = lease.leased() as i64;
    if pid == 0 {
        return false;
    }
    let serial = at(&ASSIGN, cpu).load(Ordering::Relaxed);
    let epoch = at(&EPOCH, cpu).load(Ordering::Relaxed);
    let tid = at(&TID, cpu).load(Ordering::Relaxed);
    at(&RECALL, cpu).store(false, Ordering::Relaxed);
    let delay = MERGE_DELAY_NS.load(Ordering::Relaxed);
    if delay != 0 {
        let until = now_ns().saturating_add(delay);
        while now_ns() < until {
            hal::tlb::service_pending();
            core::hint::spin_loop();
        }
    }
    // The ordinary hand-back under the owner's locks (`try_lock` only).
    let locked = || -> bool {
        let owner = {
            let Some(mut s) = SCHED.try_lock() else {
                return false;
            };
            if !owns_completion(&s, serial, epoch, cpu, pid, tid) {
                return true;
            }
            // The initial BSP root has no running entry.
            let owner = s
                .running
                .iter()
                .position(|e| e.is_some_and(|e| e.0 == pid))
                .or((s.life.root == Some(pid)).then_some(0));
            let parked = s.parked.contains_key(&pid);
            if parked || owner.is_none() {
                // Parked: hand back here. Gone (exited): the thread died
                // with its process.
                if let Some(p) = s.parked.get_mut(&pid) {
                    put_back(&mut p.proc, pid, cpu, tid, regs, sig, owner_turn);
                }
                finish_return(&mut s.rq, cpu, pid, tid, parked, now_ns());
                return true;
            }
            owner
        };
        let Some(c) = owner else { return false };
        // Lock order: dock, then SCHED (both `try_lock`: never wait).
        let Some(mut g) = crate::linux_abi::dock::current(c).try_lock() else {
            return false;
        };
        let Some(mut s) = SCHED.try_lock() else {
            return false;
        };
        if !owns_completion(&s, serial, epoch, cpu, pid, tid) {
            return true;
        }
        // The owner may have migrated between dropping SCHED and locking
        // its old dock. Retry from the owner lookup without consuming pid
        // or releasing the runqueue claim. Reclaim can still request SLOT.
        use super::root_drain::{Destination, destination};
        let dest = destination(g.as_ref().map(|p| p.pid), pid, s.parked.contains_key(&pid));
        let target = match dest {
            Destination::Dock => g.as_mut(),
            Destination::Parked => s.parked.get_mut(&pid).map(|p| &mut *p.proc),
            Destination::Retry => return false,
        };
        let Some(target) = target else { return false };
        put_back(target, pid, cpu, tid, regs, sig, owner_turn);
        if dest == Destination::Dock {
            s.rq.note_handback(pid);
        }
        finish_return(&mut s.rq, cpu, pid, tid, dest == Destination::Parked, now_ns());
        true
    };
    loop {
        // A reclaim waiting on this CPU gets the image through `SLOT`.
        let deposit = || {
            let image = Handback {
                cpu,
                serial,
                epoch,
                pid,
                tid,
                regs,
                sig,
                owner_turn,
            };
            // Never acknowledge a collision: preserve the first image and
            // stop before merge_step can clear PID or signal departure.
            let accepted = super::root_drain::deposit_once(&mut *at(&SLOT, cpu).lock(), image);
            assert!(accepted, "occupied lease handback slot");
        };
        match at(&LEASE, cpu).merge_step(deposit, &locked) {
            Merge::Retry => {}
            _ => return true,
        }
        // IF may be clear (trap path): answer shootdowns while waiting.
        hal::tlb::service_pending();
        core::hint::spin_loop();
    }
}

/// Under SCHED, use the location at insertion, not the first owner scan.
/// Between scans the owner can block and park with its last runnable sibling
/// still leased. Returning that sibling must make the process runnable again.
fn finish_return(rq: &mut RunQueue, cpu: usize, pid: i64, tid: u64, parked: bool, now: u64) {
    rq.release_on(cpu, now);
    rq.remove((pid, tid));
    if parked && rq.is_blocked((pid, 0)) {
        rq.enqueue((pid, 0));
    }
}

/// This CPU is back on the kernel root after a lease (`ap_dispatch`).
pub(super) fn left(cpu: usize) {
    let Some(lease) = LEASE.get(cpu) else { return };
    assert!(try_depart(lease, hal::tlb::kernel_root, hal::paging::active_pml4), "unsafe lease departure");
}

fn try_depart(lease: &Lease, kernel: impl FnOnce() -> u64, current: impl FnOnce() -> u64) -> bool {
    let held = lease.held.load(Ordering::Acquire);
    let kernel = kernel();
    let current = current();
    if !super::root_drain::departed(lease.leased(), held, kernel, current) {
        return false;
    }
    lease.left();
    true
}

// One serialized dispatch return. The HAL samples are symbolic, not a CR3 proof.
#[cfg(kani)]
#[kani::proof]
fn prove_departure_preserves_refusal() {
    let (pid, held, owner, want, kernel, current): (u64, u64, u64, bool, u64, u64) = kani::any();
    let lease = Lease::new();
    lease.publish(owner, held);
    lease.pid.store(pid, Ordering::Release);
    lease.want.store(want, Ordering::Release);
    let accepted = try_depart(&lease, || kernel, || current);
    let safe = pid == 0 && held != 0 && current != held && kernel != 0 && current == kernel;
    assert_eq!(accepted, safe);
    assert_eq!(lease.held.load(Ordering::Acquire), if safe { 0 } else { held });
    assert_eq!(lease.leased(), pid);
    assert_eq!(lease.held_pid.load(Ordering::Acquire), owner);
    assert_eq!(lease.want.load(Ordering::Acquire), want);
}

/// Take every lease of `pid` in address space `pml4` back from the CPUs
/// running it and wait until each has left the root (`SCHED` held; the
/// caller may also hold the owner's dock). Returns their images: freeze
/// puts them back, teardown drops them. No-op without leases.
fn reclaim(life: &RootLifetime, rq: &mut RunQueue, pml4: u64, pid: i64) -> Vec<Handback> {
    let mut out = Vec::new();
    if pml4 == 0 {
        return out;
    }
    let me = hal::percpu::cpu_id();
    let mut mine = [false; NCPU];
    for c in 0..NCPU {
        if c != me
            && at(&EPOCH, c).load(Ordering::Relaxed) == life.lease_epoch
            && at(&LEASE, c).request(pml4, pid as u64)
        {
            if let Some(m) = mine.get_mut(c) {
                *m = true;
            }
            at(&RECALL, c).store(true, Ordering::Release);
            kick_cpu(c);
        }
    }
    for c in (0..NCPU).filter(|&c| *at(&mine, c)) {
        let t0 = now_ns();
        let mut warned = false;
        while !at(&LEASE, c).settled(pml4) {
            if !warned && now_ns().saturating_sub(t0) > 500_000_000 {
                warned = true;
                hal::kprintln!(
                    "[lease] reclaim stuck: me={me} cpu={c} pid={pid} lease_pid={} want={} recall={} slot={}",
                    at(&LEASE, c).leased(),
                    at(&LEASE, c).want.load(Ordering::Relaxed),
                    at(&RECALL, c).load(Ordering::Relaxed),
                    at(&SLOT, c).lock().is_some()
                );
            }
            hal::tlb::service_pending();
            core::hint::spin_loop();
        }
        at(&LEASE, c).finish();
        if let Some(h) = at(&SLOT, c).lock().take() {
            if h.pid != pid || !retire_handback(life, rq, c, &h) {
                continue;
            }
            RECLAIMED.fetch_add(1, Ordering::Relaxed);
            out.push(h);
        }
    }
    out
}

fn owns_completion(s: &Sched, serial: u64, epoch: u64, cpu: usize, pid: i64, tid: u64) -> bool {
    matches_claim(&s.life, &s.rq, serial, epoch, cpu, pid, tid)
}

fn matches_claim(
    life: &RootLifetime,
    rq: &RunQueue,
    serial: u64,
    epoch: u64,
    cpu: usize,
    pid: i64,
    tid: u64,
) -> bool {
    use super::root_drain::{owns_completion as verdict, paired_words};
    let active = life.lease_epoch;
    let current = rq.current_on(cpu);
    let assigned = at(&ASSIGN, cpu).load(Ordering::Relaxed);
    let fresh = verdict(assigned, serial, current, pid, tid);
    let allowed = verdict(active, epoch, current, pid, tid);
    if let Some((owner, thread)) = current {
        let (root, assignment) = paired_words(active, epoch, assigned, serial, owner, pid, thread, tid);
        hal::form_handback::check_pair(root, allowed, assignment, fresh);
    }
    allowed && fresh
}

fn retire_handback(life: &RootLifetime, rq: &mut RunQueue, cpu: usize, h: &Handback) -> bool {
    if h.cpu != cpu || !matches_claim(life, rq, h.serial, h.epoch, cpu, h.pid, h.tid) {
        return false;
    }
    rq.release_on(cpu, now_ns());
    rq.remove((h.pid, h.tid));
    true
}

#[cfg(test)]
#[test]
fn same_cpu_and_tid_do_not_authorize_a_peer_restore() {
    use super::root_drain::matches_record;
    for pid in [1i64, 7, i64::MAX] {
        assert!(matches_record(pid, 1, 41, pid, 1, 41));
        assert!(!matches_record(pid, 1, 41, pid ^ i64::MIN, 1, 41));
        assert!(!matches_record(pid, 1, 41, pid - 1, 1, 41));
    }
}

#[cfg(test)]
#[test]
fn handback_preserves_all_other_leases() {
    for chosen in 1..=4 {
        let mut p = ProcessContext::new(10, crate::vfs::CowVfs::new(4096));
        for cpu in 1..=4 {
            let tid = 10 + cpu as u64;
            let mut regs = UserRegs::default();
            regs.rax = tid;
            p.leased.0.push((
                cpu,
                SavedThread {
                    owner_turn: false,
                    tid,
                    regs,
                    sig_blocked: 0,
                    sig_pending: tid,
                    wait_deadline: None,
                    child_tidptr: 0,
                    flags: 0,
                },
            ));
        }
        let mut regs = UserRegs::default();
        regs.rax = 99;
        let tid = 10 + chosen as u64;
        let saved = &mut p.leased.0[chosen - 1].1;
        saved.sig_blocked = 0x400;
        edit_pending(&mut saved.sig_pending, 0x480, true);
        edit_pending(&mut saved.sig_pending, 0x80, false);
        let pid = p.pid;
        put_back(&mut p, pid, chosen, tid, Some(regs), 0x100, true);
        assert_eq!(p.runnable.len(), 1);
        let t = p.runnable.front().unwrap();
        assert_eq!((t.tid, t.regs.rax, t.sig_pending), (tid, 99, tid | 0x500));
        assert_eq!(t.sig_blocked, 0x400);
        // Hosted unwind lets us inspect state after the invariant trip. A
        // kernel panic is terminal; this is not a production retry path.
        #[cfg(panic = "unwind")]
        {
            let peer = chosen % 4 + 1;
            let peer_tid = 10 + peer as u64;
            for (owner, cpu, thread) in [
                (pid, chosen, tid), // already restored
                (pid + 1, peer, peer_tid),
                (pid, chosen, peer_tid),
                (pid, peer, tid),
            ] {
                let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    put_back(&mut p, owner, cpu, thread, None, u64::MAX, true);
                })).unwrap_err();
                let message = failure.downcast_ref::<String>().map(String::as_str)
                    .or_else(|| failure.downcast_ref::<&str>().copied());
                assert_eq!(message, Some("missing lease record"));
                assert_eq!((p.leased.len(), p.runnable.len()), (3, 1));
            }
        }
        assert_eq!(p.leased.len(), 3);
        for cpu in (1..=4).filter(|&c| c != chosen) {
            let (_, t) = p.leased.iter().find(|e| e.0 == cpu).unwrap();
            let id = 10 + cpu as u64;
            assert_eq!((t.tid, t.regs.rax, t.sig_pending), (id, id, id));
        }
        // Fault handback without a fresh image keeps the lease-time registers.
        // Return the former tail after it has moved into the selected slot.
        let next = if chosen == 4 { 3 } else { 4 };
        let id = 10 + next as u64;
        put_back(&mut p, pid, next, id, None, 0x200, false);
        assert_eq!((p.leased.len(), p.runnable.len()), (2, 2));
        let first = p.runnable.front().unwrap();
        assert_eq!((first.tid, first.regs.rax, first.sig_pending), (tid, 99, tid | 0x500));
        let last = p.runnable.back().unwrap();
        assert_eq!((last.tid, last.regs.rax, last.sig_pending), (id, id, id | 0x200));
        assert!(p.leased.iter().all(|e| e.0 != chosen && e.0 != next));
    }
}

#[cfg(test)]
#[test]
fn stale_handback_cannot_retire_reused_root_thread() {
    let mut s = super::reseed_tests::empty_sched();
    let (cpu, pid, tid) = (1, 1, 2);
    assert!(s.life.adopt(pid, 7, 0x1000));
    let zero = AtomicU64::new(0);
    assert_eq!(reserve(&zero), None);
    assert_eq!(zero.load(Ordering::Relaxed), 0);
    let next = AtomicU64::new(u64::MAX - 2);
    let serial = reserve(&next).unwrap();
    at(&ASSIGN, cpu).store(serial, Ordering::Relaxed);
    let old = Handback {
        cpu,
        serial,
        epoch: s.life.lease_epoch,
        pid,
        tid,
        regs: None,
        sig: 0,
        owner_turn: false,
    };
    s.rq.run_on(cpu, (pid, tid), 1);
    assert!(!retire_handback(&s.life, &mut s.rq, 0, &old));
    assert!(!owns_completion(
        &s,
        old.serial,
        old.epoch,
        cpu,
        pid,
        tid + 1
    ));
    assert!(!owns_completion(
        &s,
        old.serial,
        old.epoch,
        cpu,
        pid + 1,
        tid
    ));
    assert_eq!(s.rq.current_on(cpu), Some((pid, tid)));
    let ticket = s.life.begin_drain(pid).unwrap();
    assert!(retire_handback(&s.life, &mut s.rq, cpu, &old));
    s.finish_root_drain(ticket);
    assert!(s.life.adopt(pid, 7, 0x1000));
    s.rq.run_on(cpu, (pid, tid), 2);
    assert!(!retire_handback(&s.life, &mut s.rq, cpu, &old));
    assert_eq!(s.rq.current_on(cpu), Some((pid, tid)));
    let new = Handback {
        epoch: s.life.lease_epoch,
        ..old
    };
    assert!(!retire_handback(
        &s.life,
        &mut s.rq,
        cpu,
        &Handback { cpu: 2, ..new }
    ));
    assert_eq!(s.rq.current_on(cpu), Some((pid, tid)));
    assert!(retire_handback(&s.life, &mut s.rq, cpu, &new));
    let serial = reserve(&next).unwrap();
    assert_eq!(reserve(&next), None);
    assert_eq!(reserve(&next), None);
    at(&ASSIGN, cpu).store(serial, Ordering::Relaxed);
    s.rq.run_on(cpu, (pid, tid), 3);
    assert!(!retire_handback(&s.life, &mut s.rq, cpu, &new));
    assert_eq!(s.rq.current_on(cpu), Some((pid, tid)));
    assert!(retire_handback(
        &s.life,
        &mut s.rq,
        cpu,
        &Handback { serial, ..new }
    ));
    assert_eq!(s.rq.current_on(cpu), None);
}

/// Outside this module the owner can inspect entries and edit pending
/// signals, but cannot borrow a mutable record or its CPU/TID key.
pub(in crate::linux_abi) struct Records(Vec<(usize, SavedThread)>);

impl core::ops::Deref for Records {
    type Target = [(usize, SavedThread)];
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Records {
    pub(in crate::linux_abi) fn new() -> Self {
        Self(Vec::new())
    }

    pub(in crate::linux_abi) fn clear_pending(&mut self, bit: u64) {
        for e in self.0.iter_mut() {
            edit_pending(&mut e.1.sig_pending, bit, false);
        }
    }

    pub(in crate::linux_abi) fn post_pending(&mut self, tid: u64, bit: u64) -> Option<usize> {
        let e = self.0.iter_mut().find(|e| e.1.tid == tid)?;
        edit_pending(&mut e.1.sig_pending, bit, true);
        Some(e.0)
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(4)]
fn prove_record_signal_keys() {
    let keys: [(usize, u64); 2] = kani::any();
    kani::assume(keys[0].0 != keys[1].0 && keys[0].1 != keys[1].1);
    let pending: [u64; 2] = kani::any();
    let (target, post, clear): (u64, u64, u64) = kani::any();
    let mut records = Records(Vec::with_capacity(2));
    for i in 0..2 {
        let (cpu, tid) = keys[i];
        super::root_drain::append_record(&mut records.0, cpu, SavedThread {
            tid, owner_turn: false, wait_deadline: None, sig_blocked: !pending[i],
            sig_pending: pending[i], regs: UserRegs::default(), child_tidptr: 0, flags: 0,
        });
    }
    let wake = records.post_pending(target, post);
    assert!(wake.is_none() == (target != keys[0].1 && target != keys[1].1));
    records.clear_pending(clear);
    assert!(records.len() == 2);
    for i in 0..2 {
        let (cpu, t) = &records[i];
        assert!((*cpu, t.tid) == keys[i]);
        assert!(t.sig_blocked == !pending[i]);
        let extra = if target == t.tid {
            assert!(wake == Some(*cpu));
            post
        } else { 0 };
        assert!(t.sig_pending == ((pending[i] | extra) & !clear));
    }
}

pub(super) fn discard_owner(s: &mut Sched, owner: &mut ProcessContext) {
    discard(s, owner.task.pml4, owner.pid);
    owner.leased.0.clear();
}

/// Destructive teardown never returns a restorable image to the caller.
pub(super) fn discard(s: &mut Sched, pml4: u64, pid: i64) {
    drop(reclaim(&s.life, &mut s.rq, pml4, pid));
}

/// Keep the scheduler guard borrowed from capture through the last restore.
/// The caller supplies the exclusively borrowed dock process.
pub(super) fn recall_into(s: &mut SpinLockGuard<'static, Sched>, p: &mut ProcessContext) {
    let Sched { life, rq, .. } = &mut **s;
    restore_owner(life, rq, p);
}

pub(super) fn recall_parked(s: &mut SpinLockGuard<'static, Sched>, pid: i64) -> bool {
    // Hold the same parked entry throughout the wait. Reclaim has no
    // access to the parked map, so it cannot replace or remove the owner.
    let Sched {
        life, rq, parked, ..
    } = &mut **s;
    let Some(p) = parked.get_mut(&pid) else {
        return false;
    };
    if p.proc.pid != pid {
        return false;
    }
    restore_owner(life, rq, &mut p.proc);
    true
}

/// No caller can pair a captured batch with a different process. Reclaim
/// filters by this borrow's PID before retiring each runqueue claim.
fn restore_owner(life: &RootLifetime, rq: &mut RunQueue, p: &mut ProcessContext) {
    for h in reclaim(life, rq, p.task.pml4, p.pid) {
        put_back(p, h.pid, h.cpu, h.tid, h.regs, h.sig, h.owner_turn);
    }
}

fn put_back(p: &mut ProcessContext, pid: i64, cpu: usize, tid: u64, regs: Option<UserRegs>, sig: u64, owner_turn: bool) {
    let mut t = take_saved(&mut p.leased.0, p.pid, pid, cpu, tid)
        .expect("missing lease record");
    apply_return(&mut t, regs, sig, owner_turn);
    p.runnable.push_back(t);
}

#[inline]
fn apply_return(t: &mut SavedThread, regs: Option<UserRegs>, sig: u64, owner_turn: bool) {
    if let Some(r) = regs {
        t.regs = r;
    }
    t.owner_turn = owner_turn;
    edit_pending(&mut t.sig_pending, sig, true);
}

#[cfg(test)]
mod fx_return_tests;

// One matched record. All integer register fields vary independently;
// the opaque FX payload is exercised separately by the hosted regression.
#[cfg(kani)]
#[kani::proof]
fn prove_returned_thread_image() {
    macro_rules! check_regs {
        ($($field:ident),+) => {{
            fn image() -> UserRegs {
                UserRegs { $($field: kani::any(),)+ fx_state: Default::default() }
            }
            let saved = image();
            let live = image();
            let replace: bool = kani::any();
            let expected = if replace { live } else { saved };
            let mut t = SavedThread {
                owner_turn: kani::any(), tid: kani::any(), wait_deadline: kani::any(),
                sig_blocked: kani::any(), sig_pending: kani::any(), regs: saved,
                child_tidptr: kani::any(), flags: kani::any(),
            };
            let before = (t.tid, t.wait_deadline, t.sig_blocked, t.child_tidptr, t.flags);
            let pending = t.sig_pending;
            let sig: u64 = kani::any();
            let turn: bool = kani::any();
            apply_return(&mut t, replace.then_some(live), sig, turn);
            $(assert!(t.regs.$field == expected.$field);)+
            assert!(t.owner_turn == turn && t.sig_pending == (pending | sig));
            assert!((t.tid, t.wait_deadline, t.sig_blocked, t.child_tidptr, t.flags) == before);
        }};
    }
    check_regs!(r15, r14, r13, r12, rbp, rbx, r11, rcx, r9, r8, r10, rdx, rsi, rdi,
                rax, rsp, fs_base, gs_base, user_rcx, user_r11, iret);
}

impl super::root_drain::Record for SavedThread {
    #[inline]
    fn saved_tid(&self) -> u64 {
        self.tid
    }
}

#[inline]
fn take_saved(
    leased: &mut Vec<(usize, SavedThread)>, owner: i64, pid: i64, cpu: usize, tid: u64,
) -> Option<SavedThread> {
    super::root_drain::take_record(leased, owner, pid, cpu, tid)
}

// One serialized owner edit. Distinct records mirror the admission guard.
#[cfg(kani)]
#[kani::proof]
#[kani::unwind(5)]
fn prove_take_saved_projection() {
    let owner: i64 = kani::any();
    let pid: i64 = kani::any();
    let cpu: usize = kani::any();
    let tid: u64 = kani::any();
    let keys: [(usize, u64); 3] = kani::any();
    let mut leased = Vec::with_capacity(3);
    let mut found = None;
    let mut fresh = true;
    for i in 0..3 {
        let (c, t) = keys[i];
        for j in 0..i {
            kani::assume(c != keys[j].0 && t != keys[j].1);
        }
        let mut regs = UserRegs::default();
        regs.rax = i as u64;
        assert!(super::root_drain::can_lend(&leased, c, t));
        super::root_drain::append_record(&mut leased, c, SavedThread {
            owner_turn: false,
            tid: t, regs, sig_blocked: 0, sig_pending: 0, wait_deadline: None,
            child_tidptr: 0, flags: 0,
        });
        fresh &= c != cpu && t != tid;
        if (owner, c, t) == (pid, cpu, tid) {
            found = Some(i);
        }
    }
    assert!(super::root_drain::can_lend(&leased, cpu, tid) == fresh);
    let result = take_saved(&mut leased, owner, pid, cpu, tid);
    assert!(result.is_some() == found.is_some());
    if let Some(t) = result {
        assert!(t.tid == tid && Some(t.regs.rax as usize) == found);
    }
    assert!(leased.len() == 3 - usize::from(found.is_some()));
    for j in 0..leased.len() {
        let src = if found == Some(j) { 2 } else { j };
        let (c, t) = &leased[j];
        assert!((*c, t.tid) == keys[src] && t.regs.rax == src as u64);
    }
}

/// Syscall entry on a leasing CPU: rewind the call so the owner re-issues
/// it and go idle. Runs first in `handle_syscall`, before any side effect;
/// a leasing CPU has no current process, so no syscall path could act for
/// it anyway (asserted).
#[inline]
pub(crate) fn syscall_entry(nr: u64) -> Option<SyscallAction> {
    let cpu = hal::percpu::cpu_id();
    if cpu >= NCPU {
        return None;
    }
    if !active(cpu) {
        if ENABLED.load(Ordering::Relaxed) {
            nudge(cpu);
        }
        return None;
    }
    if let Some(a) = in_place(cpu, nr) {
        return Some(a);
    }
    let k = at(&MISS, 5).fetch_add(1, Ordering::Relaxed) as usize;
    at(&NRS, k % 8).store(nr, Ordering::Relaxed);
    debug_assert!(cur_proc().try_lock().is_none_or(|g| g.is_none()));
    let mut regs = hal::syscall::current_user_regs();
    regs.rcx -= 2;
    regs.rax = nr;
    merge(cpu, regs, true);
    Some(SyscallAction::Exit(AP_IDLE_EXIT))
}

/// Ring 3 tick on a leasing CPU. `None`: not leasing. `Some(None)`: keep
/// running. `Some(Some(_))`: merged; retire this image (the hal fault path
/// then returns to `ap_dispatch`).
pub(super) fn tick(regs: &UserRegs) -> Option<Option<(UserRegs, u64)>> {
    let cpu = hal::percpu::cpu_id();
    if !active(cpu) {
        return None;
    }
    let give_back = at(&RECALL, cpu).load(Ordering::Acquire)
        || SCHED
            .try_lock()
            .is_some_and(|mut s| s.life.draining || s.rq.should_preempt(now_ns()));
    if !give_back {
        return Some(None);
    }
    at(
        &MISS,
        if at(&RECALL, cpu).load(Ordering::Relaxed) {
            7
        } else {
            4
        },
    )
    .fetch_add(1, Ordering::Relaxed);
    merge(cpu, *regs, false);
    at(&MERGED_IN_TRAP, cpu).store(true, Ordering::Release);
    Some(Some((*regs, hal::syscall::PREEMPT_KILL_CURRENT)))
}

/// Unresolved user fault on a leasing CPU with its live image: merge so the
/// owner re-executes the instruction (and resolves or signals the fault
/// with the process context). True if this CPU was leasing.
pub(crate) fn fault(regs: &UserRegs) -> bool {
    let cpu = hal::percpu::cpu_id();
    // Only the owner can resolve this fault; do not lend the image again.
    if !merge(cpu, *regs, true) {
        return false;
    }
    MERGED_FAULT.fetch_add(1, Ordering::Relaxed);
    at(&MERGED_IN_TRAP, cpu).store(true, Ordering::Release);
    true
}

// A trap on an untracked CPU must not consume another CPU's one-shot
// acknowledgement. Unlike diagnostic counters, these slots cannot wrap.
fn consume_trap_merge(flags: &[AtomicBool], cpu: usize) -> bool {
    flags.get(cpu).is_some_and(|flag| flag.swap(false, Ordering::AcqRel))
}

/// Two independent slots, arbitrary index and initial state. No intervening
/// publication: a second observation cannot consume the same acknowledgement.
#[cfg(kani)]
#[kani::proof]
fn prove_trap_merge_consumes_only_own_slot() {
    let (a, b, cpu): (bool, bool, usize) = kani::any();
    let flags = [AtomicBool::new(a), AtomicBool::new(b)];
    let first = consume_trap_merge(&flags, cpu);
    assert_eq!(first, (cpu == 0 && a) || (cpu == 1 && b));
    assert!(!consume_trap_merge(&flags, cpu));
    assert_eq!(flags[0].load(Ordering::Acquire), a && cpu != 0);
    assert_eq!(flags[1].load(Ordering::Acquire), b && cpu != 1);
}

#[cfg(test)]
#[test]
fn untracked_cpu_cannot_consume_a_peer_trap_merge() {
    let flags = [AtomicBool::new(true), AtomicBool::new(true)];
    for cpu in [2, 3, usize::MAX] {
        assert!(!consume_trap_merge(&flags, cpu));
    }
    for cpu in [1, 0] {
        assert!(consume_trap_merge(&flags, cpu));
        assert!(!consume_trap_merge(&flags, cpu));
    }
}

/// Fatal-fault hook on this CPU: true if a lease was merged by the trap
/// (do not kill anything; the CPU goes back to `ap_dispatch`).
pub(crate) fn fatal_hook_merged() -> bool {
    let cpu = hal::percpu::cpu_id();
    if consume_trap_merge(&MERGED_IN_TRAP, cpu) {
        return true;
    }
    // A fatal trap that brought no live image (no signal hook ran): the
    // thread cannot resume. Hand it back at its lease-time image with a
    // thread-directed SIGSEGV, which the owner delivers (fatal by default).
    merge_with(cpu, None, crate::signal::sigbit(11), true)
}

/// Active CPU of process `pid` so far (`CLOCK_PROCESS_CPUTIME_ID`): every
/// task key of the pid, owner and leased threads, charged up to now.
pub(crate) fn process_cpu_ns(pid: i64) -> u64 {
    let mut s = SCHED.lock();
    // No session yet: the process runs alone on this CPU, uncharged.
    // Without leases the clock stays wall time (the old behavior) until
    // the charge clock is gated on its own.
    if s.life.root.is_none() || !ENABLED.load(Ordering::Relaxed) {
        return crate::linux_abi::mono_ns();
    }
    s.rq.charge(now_ns());
    s.rq.pid_cpu_ns(pid)
}

/// Syscalls a leased thread serves on its own CPU. The mask path tries
/// the owner's dock; the other paths need no owner process lock. A
/// user-copy fault returns `None` (merge and let the owner fault it in);
/// a partial write is harmless since the owner re-executes the call.
fn in_place(cpu: usize, nr: u64) -> Option<SyscallAction> {
    const SYS_RT_SIGPROCMASK: u64 = 14;
    const SYS_CLOCK_GETTIME: u64 = 228;
    if nr == SYS_RT_SIGPROCMASK {
        return sigprocmask(cpu);
    }
    // Accepted without effect by the owner path too (`dispatch`).
    if nr == SYS_SET_ROBUST_LIST || nr == SYS_RSEQ {
        IN_PLACE.fetch_add(1, Ordering::Relaxed);
        return Some(SyscallAction::Return(0));
    }
    if nr != SYS_CLOCK_GETTIME {
        return None;
    }
    let regs = hal::syscall::current_user_regs();
    let (clk, tp) = (regs.rdi, regs.rsi);
    let ns = match crate::clock::base_of(clk)? {
        crate::clock::Base::Real => crate::linux_abi::realtime_ns(),
        crate::clock::Base::Mono
            if matches!(
                clk,
                crate::clock::CLOCK_BOOTTIME | crate::clock::CLOCK_BOOTTIME_ALARM
            ) =>
        {
            crate::linux_abi::mono_ns()
        }
        crate::clock::Base::Mono => {
            crate::linux_abi::mono_ns().wrapping_sub(at(&MONO_LAG, cpu).load(Ordering::Relaxed))
        }
        // `try_lock`: a `reclaim` may hold `SCHED` while waiting for us.
        crate::clock::Base::Cpu => {
            let mut s = SCHED.try_lock()?;
            s.rq.charge(now_ns());
            s.rq.pid_cpu_ns(at(&LEASE, cpu).leased() as i64)
        }
    };
    if hal::uaccess::copy_to_user(tp, &crate::clock::timespec(ns)).is_err() {
        at(&MISS, 6).fetch_add(1, Ordering::Relaxed);
        return None;
    }
    IN_PLACE.fetch_add(1, Ordering::Relaxed);
    Some(SyscallAction::Return(0))
}

/// The mark follows the saved image through queue moves. Unlike a global
/// PID/TID/RIP cache, unrelated returns cannot evict it or inherit it.
pub(super) fn waiting_rewound(p: &ProcessContext) -> Option<usize> {
    p.runnable.iter().position(|t| t.owner_turn)
}

/// Use the handback lookup under the same dock guard as the mask commit.
/// A CPU slot alone is not a thread identity.
fn mask_target(p: &mut ProcessContext, pid: i64, cpu: usize, tid: u64) -> Option<&mut SavedThread> {
    let i = super::root_drain::record_index(&p.leased, p.pid, pid, cpu, tid)?;
    Some(&mut p.leased.0.get_mut(i)?.1)
}

/// `rt_sigprocmask` for a leased thread: its mask lives in its `leased`
/// entry, updated under the owner's dock lock (`try_lock`: never wait).
/// Falls back (merge, owner re-executes) on a busy dock, a bad argument,
/// or a pending signal the new mask would unblock. The only side effect
/// before the commit is writing `oset`, which re-execution repeats.
fn sigprocmask(cpu: usize) -> Option<SyscallAction> {
    let regs = hal::syscall::current_user_regs();
    let (how, set, oset, size) = (regs.rdi, regs.rsi, regs.rdx, regs.r10);
    if size != 8 || how > 2 {
        return None;
    }
    let s = if set != 0 {
        let mut raw = [0u8; 8];
        hal::uaccess::copy_from_user(set, &mut raw).ok()?;
        Some(u64::from_le_bytes(raw))
    } else {
        None
    };
    let pid = at(&LEASE, cpu).leased() as i64;
    let tid = at(&TID, cpu).load(Ordering::Relaxed);
    let Some(mut g) =
        crate::linux_abi::dock::current(at(&OWNER, cpu).load(Ordering::Relaxed)).try_lock()
    else {
        at(&MISS, 4).fetch_add(1 << 16, Ordering::Relaxed);
        return None;
    };
    let p = g.as_mut()?;
    let pending = p.sig_pending;
    let t = mask_target(p, pid, cpu, tid)?;
    let old = t.sig_blocked;
    let Some(new) = super::root_drain::leased_mask(
        old, how, s, pending, t.sig_pending, crate::signal::UNBLOCKABLE,
    ) else {
        at(&MISS, 4).fetch_add(1 << 32, Ordering::Relaxed);
        return None;
    };
    if oset != 0 {
        hal::uaccess::copy_to_user(oset, &old.to_le_bytes()).ok()?;
    }
    t.sig_blocked = new;
    IN_PLACE.fetch_add(1, Ordering::Relaxed);
    Some(SyscallAction::Return(0))
}

/// Owner-side syscall entry: sibling threads become runnable inside a
/// process without an rq enqueue, so no IPI wakes a parked AP. Kick one
/// idle AP when this process has a leasable thread.
pub(super) fn nudge(cpu: usize) {
    let has = cur_proc()
        .try_lock()
        .is_some_and(|g| g.as_ref().is_some_and(|p| !p.runnable.is_empty()));
    if !has {
        return;
    }
    let idle = {
        let Some(s) = SCHED.try_lock() else { return };
        if s.life.root.is_none() || s.life.draining {
            return;
        }
        (1..hal::percpu::online().min(NCPU))
            .find(|&c| c != cpu && at(&s.running, c).is_none() && !active(c))
    };
    if let Some(c) = idle {
        kick_cpu(c);
    }
}

#[cfg(test)]
#[test]
fn moved_dock_preserves_lease_until_reclaim() {
    use super::root_drain::{Destination, destination};
    let lease = Lease::new();
    lease.publish(7, 0x1000);
    for dock in [None, Some(8), None] {
        assert_eq!(
            lease.merge_step(
                || panic!(),
                || { destination(dock, 7, false) != Destination::Retry }
            ),
            Merge::Retry
        );
        assert_eq!(lease.leased(), 7);
    }
    assert_eq!(destination(Some(8), 7, true), Destination::Parked);
    assert_eq!(destination(Some(7), 7, false), Destination::Dock);
    assert!(lease.request(0x1000, 7));
    let mut deposits = 0;
    assert_eq!(lease.merge_step(|| deposits += 1, || panic!()), Merge::Slot);
    assert_eq!(lease.merge_step(|| deposits += 1, || panic!()), Merge::None);
    assert_eq!(deposits, 1);
    assert!(!lease.settled(0x1000));
    lease.left();
    assert!(lease.settled(0x1000));
    lease.finish();
}

#[cfg(test)]
#[test]
fn private_wait_without_recovered_sibling_cannot_claim_wake() {
    let mut p = ProcessContext::new(10, crate::vfs::CowVfs::new(4096));
    // No active hardware lease: reclaim cannot provide an image. A stale
    // process-side record is not evidence that FUTEX_WAKE occurred.
    p.task.pml4 = 0;
    p.leased.0.push((
        1,
        SavedThread {
            owner_turn: false,
            tid: 11,
            sig_blocked: 0,
            sig_pending: 0,
            wait_deadline: None,
            regs: UserRegs::default(),
            child_tidptr: 0,
            flags: 0,
        },
    ));
    let args = SyscallArgs {
        nr: SYS_FUTEX,
        a1: 0x5000,
        a2: 128,
        a3: 0,
        a4: 0,
        a5: 0,
        a6: 0,
    };
    assert!(
        matches!(futex_wait(&mut p, &args), FutexWait::Act(SyscallAction::Return(e)) if e == -EAGAIN)
    );
    assert_eq!(p.leased.len(), 1);
}

#[cfg(test)]
#[test]
fn nested_merge_cannot_enter_until_guard_drops() {
    let gate = SpinLock::new(());
    let outer = gate.try_lock().unwrap();
    assert!(gate.try_lock().is_none());
    assert!(gate.try_lock().is_none());
    drop(outer);
    assert!(gate.try_lock().is_some());
}

#[cfg(test)]
#[test]
fn handback_after_owner_parks_wakes_only_that_owner() {
    use super::root_drain::{Destination, destination};
    use crate::runq::WaitOn;
    let mut rq = RunQueue::new();
    rq.run_on(1, (7, 11), 0);
    assert_eq!(destination(Some(7), 7, false), Destination::Dock);
    for pid in [7, 8] {
        rq.block((pid, 0), &[WaitOn::PipeReadable(42)], None);
    }
    let dest = destination(Some(8), 7, true);
    finish_return(&mut rq, 1, 7, 11, dest == Destination::Parked, 10);
    assert_eq!(rq.current_on(1), None);
    assert_eq!(rq.pick_next_on(0, 11), Some((7, 0)));
    assert!(rq.is_blocked((8, 0)));
    assert_eq!(rq.wake(WaitOn::PipeReadable(42)), 1);
}

#[cfg(test)]
#[test]
fn freeze_requires_exact_parked_owner() {
    // Match the static scheduler guard lifetime without touching global SCHED.
    let lock = Box::leak(Box::new(SpinLock::new(super::reseed_tests::empty_sched())));
    let mut s = lock.lock();
    assert!(!recall_parked(&mut s, 7));
    let mut parked = super::take_spare(&mut s);
    let mut p = ProcessContext::new(8, crate::vfs::CowVfs::new(4096));
    p.pid = 8;
    p.task.pml4 = 0;
    parked.proc.0 = Some(p);
    s.parked.insert(7, parked);
    assert!(!recall_parked(&mut s, 7));
    let parked = s.parked.remove(&7).unwrap();
    s.parked.insert(8, parked);
    assert!(recall_parked(&mut s, 8));
    s.parked.clear();
}

// Sequential protocol trace under caller serialization, not a weak-memory proof.
// Tags stand for distinct live images even if both root and PID are reused.
#[cfg(kani)]
#[kani::proof]
fn prove_two_round_lease_slot() {
    use super::root_drain::deposit_once;

    fn round(lease: &Lease, slot: &mut Option<u8>, tag: u8) {
        let (root, pid, early, late): (u64, u64, bool, bool) = kani::any();
        kani::assume(root != 0 && pid != 0);
        lease.publish(pid, root);
        let check_live = || {
            assert!(lease.leased() == pid && lease.held.load(Ordering::Acquire) == root);
            assert!(lease.held_pid.load(Ordering::Relaxed) == pid);
        };
        let retry = lease.merge_step(|| unreachable!(), || {
            check_live();
            // The reclaimer can publish WANT after the lessee chose TryLocked.
            if early {
                assert!(lease.request(root, pid));
            }
            false
        });
        assert!(retry == Merge::Retry);
        assert!(lease.leased() == pid && !lease.settled(root));
        assert!(lease.held_pid.load(Ordering::Relaxed) == pid && slot.is_none());
        let mut ordinary = None;
        let result = lease.merge_step(
            || {
                check_live();
                assert!(deposit_once(slot, tag));
            },
            || {
                check_live();
                ordinary = Some(tag);
                // Model the interval after releasing the owner's locks but
                // before merge_step acknowledges the ordinary handback.
                if late {
                    assert!(lease.request(root, pid));
                }
                true
            },
        );
        assert!(lease.leased() == 0 && !lease.settled(root));
        assert!(lease.merge_step(|| unreachable!(), || unreachable!()) == Merge::None);
        lease.left();
        assert!(lease.settled(root));
        assert!(!lease.request(root, pid));
        assert!(lease.want.load(Ordering::Acquire) == (early || late));
        if early || late {
            lease.finish();
        }
        if early {
            assert!(result == Merge::Slot && ordinary.is_none());
            assert!(slot.take() == Some(tag));
        } else {
            assert!(result == Merge::Locked && ordinary == Some(tag));
        }
        assert!(slot.take().is_none());
        assert!(lease.held.load(Ordering::Acquire) == 0);
        assert!(!lease.want.load(Ordering::Acquire));
    }

    let lease = Lease::new();
    let mut slot = None;
    round(&lease, &mut slot, 1);
    round(&lease, &mut slot, 2);
}

#[cfg(test)]
#[test]
fn leased_mask_rejects_invalid_modes_even_on_query() {
    use super::root_drain::leased_mask;
    use crate::signal::UNBLOCKABLE;

    for how in [3, 4, 1 << 32, u64::MAX] {
        for set in [None, Some(0), Some(u64::MAX)] {
            assert_eq!(leased_mask(0, how, set, 0, 0, UNBLOCKABLE), None);
        }
    }
}

#[cfg(test)]
#[test]
fn leased_mask_checks_both_pending_sources_after_sanitizing() {
    use super::root_drain::leased_mask;
    use crate::signal::UNBLOCKABLE;

    for i in 0..64 {
        let bit = 1u64 << i;
        let other = if i == 0 { 2 } else { 1 };
        for (how, old, set, expected) in [
            (0, other, Some(bit), other | bit),
            (0, other, Some(0), other),
            (1, other | bit, Some(bit), other),
            (1, other | bit, Some(0), other | bit),
            (2, other, Some(bit), bit),
            (2, bit, Some(other), other),
            (0, other | bit, None, other | bit),
            (1, other | bit, None, other | bit),
            (2, other | bit, None, other | bit),
        ] {
            let mask = expected & !UNBLOCKABLE;
            let check = |process, thread| leased_mask(old, how, set, process, thread, UNBLOCKABLE);
            assert_eq!(check(0, 0), Some(mask));
            assert_eq!(check(mask, mask), Some(mask));
            let allowed = (mask & bit != 0).then_some(mask);
            for (process, thread) in [(bit, 0), (0, bit), (mask | bit, mask), (mask, mask | bit)] {
                assert_eq!(check(process, thread), allowed, "bit {i}, how {how}, {set:?}");
            }
            if set.is_none() {
                assert_eq!(leased_mask(other, how, None, bit, 0, UNBLOCKABLE), None);
                assert_eq!(leased_mask(other, how, None, 0, bit, UNBLOCKABLE), None);
            }
        }
    }
}

#[cfg(test)]
#[test]
fn mask_target_requires_exact_owner_cpu_and_tid() {
    let mut p = ProcessContext::new(10, crate::vfs::CowVfs::new(4096));
    for (cpu, tid) in [(1, 11), (2, 12), (3, 13)] {
        p.leased.0.push((
            cpu,
            SavedThread {
                owner_turn: false,
                tid,
                regs: UserRegs::default(),
                sig_blocked: 1 << cpu,
                sig_pending: 0x10 << cpu,
                wait_deadline: None,
                child_tidptr: 0,
                flags: 0,
            },
        ));
    }
    let pid = p.pid;
    assert!(mask_target(&mut p, pid + 1, 2, 12).is_none());
    assert!(mask_target(&mut p, pid, 1, 12).is_none());
    assert!(mask_target(&mut p, pid, 2, 13).is_none());

    let target = mask_target(&mut p, pid, 2, 12).unwrap();
    assert_eq!(target.sig_blocked, 4);
    target.sig_blocked = 0x400;
    assert_eq!(p.leased.len(), 3);
    for (cpu, tid, mask) in [(1, 11, 2), (2, 12, 0x400), (3, 13, 8)] {
        let (saved_cpu, thread) = &p.leased[cpu - 1];
        assert_eq!((*saved_cpu, thread.tid), (cpu, tid));
        assert_eq!(thread.sig_blocked, mask);
        assert_eq!(thread.sig_pending, 0x10 << cpu);
    }
}

#[cfg(test)]
#[test]
fn owner_turns_survive_more_than_sixteen_returns() {
    let mut p = ProcessContext::new(10, crate::vfs::CowVfs::new(4096));
    let pid = p.pid;
    // Reuse a single AP, with identical instruction pointers. A timer return
    // stays eligible for the AP even when surrounded by owner-only images.
    for tid in 11..=44 {
        let mut regs = UserRegs::default();
        regs.rax = tid;
        p.leased.0.push((1, SavedThread {
            owner_turn: false,
            tid,
            regs,
            sig_blocked: 0,
            sig_pending: 0,
            wait_deadline: None,
            child_tidptr: 0,
            flags: 0,
        }));
        put_back(&mut p, pid, 1, tid, Some(regs), 0, tid != 30);
    }
    assert!(p.runnable.iter().filter(|t| !t.owner_turn).map(|t| t.tid).eq([30]));
    for tid in (11..=44).filter(|tid| *tid != 30) {
        let i = waiting_rewound(&p).unwrap();
        let image = super::swap_thread(&mut p, i, UserRegs::default()).unwrap();
        assert_eq!((p.active_tid, image.rax), (tid, tid));
    }
    assert_eq!(waiting_rewound(&p), None);
    assert_eq!(p.runnable.len(), 34);
}

#[cfg(test)]
#[test]
fn reclaim_all_four_record_permutations() {
    // Enumerate reply orders by selecting a rank from the remaining keys.
    for mut rank in 0..24 {
        let mut p = ProcessContext::new(7, crate::vfs::CowVfs::new(4096));
        let pid = p.pid;
        let mut keys = Vec::new();
        for cpu in 1..=4 {
            let tid = 20 + cpu as u64;
            keys.push((cpu, tid));
            super::root_drain::append_record(&mut p.leased.0, cpu, SavedThread {
                tid, owner_turn: false, wait_deadline: None, sig_blocked: tid,
                sig_pending: 0x800, regs: UserRegs { rax: tid, ..Default::default() },
                child_tidptr: 0, flags: 0,
            });
        }
        while !keys.is_empty() {
            let n = keys.len();
            let (cpu, tid) = keys.remove(rank % n);
            rank /= n;
            assert_eq!(p.leased.post_pending(tid, 0x100), Some(cpu));
            p.leased.clear_pending(0x800);
            put_back(&mut p, pid, cpu, tid, None, 0x200, false);
            let t = p.runnable.back().unwrap();
            assert_eq!((t.tid, t.regs.rax, t.sig_blocked, t.sig_pending), (tid, tid, tid, 0x300));
            assert_eq!((p.leased.len(), p.runnable.len()), (n - 1, 5 - n));
        }
    }
}
