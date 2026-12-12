//! Per-tenant attribution of non-memory resources (mount entries, DMA
//! grants), with tenant destruction releasing all of them at once.
//!
//! Strictly `#![forbid(unsafe_code)]` (crate-wide). Frames are attributed by
//! the HAL charge-domain ledger (`hal::charge_domain`, Verus); this ledger
//! uses the same tenant ids (`1..TENANTS`) for everything else.
//!
//! Each `(tenant, kind)` cell is ONE `AtomicU64` packing `used` (low 32
//! bits) and `max` (high 32 bits), and every operation is a single
//! compare-and-swap of that word computed by a pure step function. So a
//! limit change concurrent with a charge is linearizable: a charge admitted
//! against a stale limit fails its CAS and retries against the new one.
//! Proved (Verus, `tenant_cell`, VerusSync, any number of CPUs and any
//! interleaving of charge / release / set_max / destroy / forced): the word
//! is always the sequential run of the committed ops, usage never exceeds
//! `max(limit, usage when that limit was set)` (only forced adoption raises
//! it further), and a charge commits only within the limit in force.
//! Proved (Kani, `kani_tenant_ledger`):
//! - `prove_steps_keep_usage_le_limit`: from any word with
//!   `used <= max`, every charge / release / destroy keeps it, a lowered
//!   limit never raises usage and blocks charges until usage drops below it,
//!   and no step changes any other cell;
//! - `prove_cas_race_with_set_max`: a charge racing a concurrent limit
//!   change (any interleaving of its load and CAS) never commits
//!   `used > max` with the limit in force at commit time;
//! - `prove_destroy_zeroes_only_that_tenant`: `destroy(t)` leaves `t` at
//!   zero in every kind and every other tenant untouched, from any state
//!   and after any op history; cancel, OOM kill and crash teardown all
//!   call this same `destroy`.

use core::sync::atomic::Ordering;

/// Tenant ids, shared with the HAL memory charge domains (`0` = none).
pub const TENANTS: usize = hal::mm::CHARGE_DOMAINS;

/// Charge domain `0` is "none" and `DEFAULT_DOMAIN` (1) is the kernel/boot
/// domain (kernel page tables, boot self-test address spaces, and sessions
/// started without a tenant binding). Only `2..TENANTS` are tenant domains:
/// the per-tenant frame audit covers exactly these.
pub const fn is_tenant_domain(d: u8) -> bool {
    d > hal::mm::DEFAULT_DOMAIN && (d as usize) < TENANTS
}

/// The charge domain the boot's launch tenant runs in (the control plane
/// binds it before any Ring 3 code runs). Kept clear of the fixed ids memcg
/// fixtures use for peers (2).
pub const LAUNCH_TENANT: u8 = 3;

// Both audit iterators use a u8 exclusive end. A wider HAL ledger must
// not silently truncate the audit or leave a launch domain unaccounted.
const _: () = assert!(TENANTS <= u8::MAX as usize && is_tenant_domain(LAUNCH_TENANT));

/// What a process context / scheduler session may run.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SessionKind {
    /// Untrusted tenant code: must be bound to a tenant domain.
    Tenant,
    /// Explicitly marked kernel/boot self-test: may use the kernel domain.
    KernelSelfTest,
}

/// Whether a session of `kind` may run charged to domain `d`. A tenant
/// session in the kernel domain would be invisible to the per-tenant
/// teardown audit, so it is refused.
pub const fn session_domain_ok(d: u8, kind: SessionKind) -> bool {
    match kind {
        SessionKind::Tenant => is_tenant_domain(d),
        SessionKind::KernelSelfTest => d == hal::mm::DEFAULT_DOMAIN || is_tenant_domain(d),
    }
}

/// Structural gate at every session start: a `kind` session may only start
/// on a CPU charging a domain [`session_domain_ok`] admits. Checked on the
/// bare-metal kernel; host tests run with the HAL's default domain.
#[inline]
pub fn check_session_domain(kind: SessionKind) {
    #[cfg(all(not(kani), any(target_os = "none", target_os = "uefi")))]
    {
        let d = hal::mm::current_domain();
        assert!(
            session_domain_ok(d, kind),
            "{kind:?} session would run in charge domain {d}"
        );
    }
    #[cfg(not(all(not(kani), any(target_os = "none", target_os = "uefi"))))]
    let _ = kind;
}

/// Per CPU: the process context installed there is a marked kernel
/// self-test (set only by `set_current_process_kind`).
static SELF_TEST_CPU: [core::sync::atomic::AtomicBool; 256] =
    [const { core::sync::atomic::AtomicBool::new(false) }; 256];

/// Record the kind of the session installed on this CPU.
pub fn set_cpu_session_kind(kind: SessionKind) {
    if let Some(f) = SELF_TEST_CPU.get(cpu()) {
        f.store(kind == SessionKind::KernelSelfTest, Ordering::Relaxed);
    }
}

/// The kind of the session installed on this CPU (`Tenant` by default).
pub fn cpu_session_kind() -> SessionKind {
    match SELF_TEST_CPU.get(cpu()) {
        Some(f) if f.load(Ordering::Relaxed) => SessionKind::KernelSelfTest,
        _ => SessionKind::Tenant,
    }
}

fn cpu() -> usize {
    #[cfg(kani)]
    return 0;
    #[cfg(not(kani))]
    hal::percpu::cpu_id()
}

/// Every tenant domain, for the teardown audit.
pub fn tenant_domains() -> impl Iterator<Item = u8> {
    (0..TENANTS as u8).filter(|&d| is_tenant_domain(d))
}

/// Kinds, their row cells and the destruction order (Verus-verified:
/// `plan()` lists every kind once, `first_residue` is `None` iff a row is
/// all zero).
#[path = "destroy_plan.rs"]
pub mod destroy_plan;
pub use destroy_plan::{KINDS, Kind};

pub use tenant_cell::{
    CellOp, charge_step, destroy_step, forced_step, pack, release_step, set_max_step, unpack,
};

/// Atomics for the path-included lock-free cell (Verus swaps these).
mod ledger_sync {
    pub use core::sync::atomic::{AtomicU64, Ordering};

    /// `const fn` in production (see `hal::sync`).
    macro_rules! shim_const_fn {
        ($(#[$m:meta])* $v:vis fn $($rest:tt)*) => { $(#[$m])* $v const fn $($rest)* };
    }
    pub(crate) use shim_const_fn;

    /// The real atomic with the stated orderings; the ghost block is for
    /// the Verus world (`hal/src/sync_verus.rs`).
    macro_rules! atomic_op {
        ($a:expr => $op:ident($($arg:expr),*) @ $($ord:ident),+ ; $($ghost:tt)*) => {
            $a.$op($($arg,)* $(::core::sync::atomic::Ordering::$ord),+)
        };
    }
    pub(crate) use atomic_op;
}

/// One `(tenant, kind)` cell: packed word, CAS-committed steps (Verus).
#[path = "tenant_cell.rs"]
mod tenant_cell;
use tenant_cell::Cell;

/// Ledger rows: every tenant id. Under Kani only ids `0..4` get a row (out
/// of range ids already read as invalid through `cell`), so the 64-row array
/// initialization does not exceed the harness unwind bounds.
#[cfg(not(kani))]
const ROWS: usize = TENANTS;
#[cfg(kani)]
const ROWS: usize = 4;

pub struct TenantLedger {
    cells: [[Cell; KINDS]; ROWS],
}

impl TenantLedger {
    /// Every tenant starts unlimited (`u32::MAX`) in every kind.
    pub const fn new() -> Self {
        Self {
            cells: [const { [const { Cell::new(pack(0, u32::MAX)) }; KINDS] }; ROWS],
        }
    }

    /// Every tenant starts with limit `max` per kind.
    pub fn with_max(max: u32) -> Self {
        Self {
            cells: core::array::from_fn(|_| core::array::from_fn(|_| Cell::new(pack(0, max)))),
        }
    }

    fn cell(&self, t: u8, k: Kind) -> Option<&Cell> {
        if t == 0 {
            return None;
        }
        self.cells
            .get(t as usize)
            .map(|c| &c[destroy_plan::index(k)])
    }

    fn commit(&self, t: u8, k: Kind, op: CellOp) -> bool {
        self.cell(t, k).is_some_and(|c| c.commit(op).is_ok())
    }

    /// Charge `n` of `k` to tenant `t`. Fails closed (`false`) for an
    /// invalid tenant or when it would exceed the tenant's limit.
    pub fn try_charge(&self, t: u8, k: Kind, n: u32) -> bool {
        self.commit(t, k, CellOp::Charge(n))
    }

    /// Release `n` previously charged; `false` on an accounting bug.
    pub fn release(&self, t: u8, k: Kind, n: u32) -> bool {
        self.commit(t, k, CellOp::Release(n))
    }

    /// Charge without the limit check (adopting existing objects);
    /// saturates rather than wrapping.
    pub fn add_forced(&self, t: u8, k: Kind, n: u32) {
        self.commit(t, k, CellOp::Forced(n));
    }

    pub fn set_max(&self, t: u8, k: Kind, max: u32) {
        self.commit(t, k, CellOp::SetMax(max));
    }

    /// `(used, max)` of `k` for tenant `t` (`(0, 0)` for an invalid id).
    pub fn stats(&self, t: u8, k: Kind) -> (u32, u32) {
        self.cell(t, k).map_or((0, 0), |c| unpack(c.load()))
    }

    /// Destroy tenant `t`: release every kind, returning what was held.
    /// The single teardown entry for exit, cancel, OOM kill and crash.
    pub fn destroy(&self, t: u8) -> [u32; KINDS] {
        let mut out = [0; KINDS];
        for k in destroy_plan::plan() {
            if let Some(c) = self.cell(t, k) {
                let old = c.commit(CellOp::Destroy).unwrap_or(0);
                out[destroy_plan::index(k)] = unpack(old).0;
            }
        }
        out
    }

    /// Tenants still holding any non-memory resource (for the QEMU audit).
    pub fn residue(&self) -> impl Iterator<Item = (u8, [u32; KINDS])> + '_ {
        (1..TENANTS as u8).filter_map(|t| {
            let mut r = [0; KINDS];
            for k in destroy_plan::plan() {
                r[destroy_plan::index(k)] = self.stats(t, k).0;
            }
            destroy_plan::first_residue(&r).map(|_| (t, r))
        })
    }
}

/// A mount table's charge: its entry count, attributed to the tenant
/// (memory charge domain) that created it, released on drop. Charges are
/// forced (a table copy or a new mount never fails on attribution: the
/// mount syscalls enforce their own limits); the point is that a destroyed
/// tenant provably holds none (`TENANTS_LEDGER.residue()` QEMU audit).
#[derive(Debug)]
pub struct MountCharge {
    tenant: u8,
    n: u32,
}

impl MountCharge {
    /// Charged to the current CPU's tenant (`0` = kernel: not tracked).
    pub fn new(n: usize) -> Self {
        let mut c = Self {
            tenant: owner(),
            n: 0,
        };
        c.sync(n);
        c
    }

    /// Re-attribute to `n` entries.
    pub fn sync(&mut self, n: usize) {
        let n = u32::try_from(n).unwrap_or(u32::MAX);
        if n > self.n {
            TENANTS_LEDGER.add_forced(self.tenant, Kind::Mounts, n - self.n);
        } else if n < self.n {
            TENANTS_LEDGER.release(self.tenant, Kind::Mounts, self.n - n);
        }
        self.n = n;
    }
}

impl Clone for MountCharge {
    fn clone(&self) -> Self {
        let mut c = Self {
            tenant: owner(),
            n: 0,
        };
        c.sync(self.n as usize);
        c
    }
}

/// Attribution is bookkeeping, not table content.
impl PartialEq for MountCharge {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}
impl Eq for MountCharge {}

impl Drop for MountCharge {
    fn drop(&mut self) {
        TENANTS_LEDGER.release(self.tenant, Kind::Mounts, self.n);
    }
}

/// Tenant of the running CPU. Kani harnesses of mount tables run as the
/// kernel (untracked) so they need no per-CPU HAL state.
fn owner() -> u8 {
    #[cfg(all(test, not(kani)))]
    if let Some(t) = tests::TEST_MOUNT_OWNER.get() {
        return t;
    }
    #[cfg(kani)]
    return 0;
    #[cfg(not(kani))]
    hal::mm::current_domain()
}

/// The host-wide ledger.
pub static TENANTS_LEDGER: TenantLedger = TenantLedger::new();

#[cfg(test)]
mod tests {
    use super::*;

    // Parallel host tests share the emulated CPU. Isolate the mount lifetime
    // regression without changing that CPU's domain for the other threads.
    #[cfg(not(kani))]
    std::thread_local! {
        pub(super) static TEST_MOUNT_OWNER: core::cell::Cell<Option<u8>> = const { core::cell::Cell::new(None) };
    }

    #[test]
    fn admission_and_residue_cover_every_domain_id() {
        let ledger = TenantLedger::with_max(1024);
        let mut audit = tenant_domains();
        for id in 0..=u8::MAX {
            let valid = id != 0 && (id as usize) < TENANTS;
            let tenant = valid && id != 1;
            assert_eq!(session_domain_ok(id, SessionKind::Tenant), tenant);
            assert_eq!(session_domain_ok(id, SessionKind::KernelSelfTest), valid);
            if tenant {
                assert_eq!(audit.next(), Some(id));
            }
            assert_eq!(ledger.try_charge(id, Kind::Mounts, id as u32), valid);
            assert_eq!(
                ledger.try_charge(id, Kind::DmaGrants, 256 + id as u32),
                valid
            );
        }
        assert_eq!(audit.next(), None);
        // Domain 1 is excluded from tenant launch but not from object accounting.
        for id in 1..TENANTS as u8 {
            assert!(
                ledger
                    .residue()
                    .eq((id..TENANTS as u8).map(|d| (d, [d as u32, 256 + d as u32])))
            );
            assert_eq!(ledger.destroy(id), [id as u32, 256 + id as u32]);
            assert_eq!(ledger.destroy(id), [0; KINDS]);
        }
        assert_eq!(ledger.residue().next(), None);
    }

    #[test]
    fn charge_limit_destroy() {
        let l = TenantLedger::with_max(3);
        assert!(l.try_charge(1, Kind::Mounts, 2));
        assert!(!l.try_charge(1, Kind::Mounts, 2));
        assert!(l.try_charge(2, Kind::DmaGrants, 3));
        assert!(!l.try_charge(0, Kind::Mounts, 1));
        assert!(!l.try_charge(TENANTS as u8, Kind::Mounts, 1));
        l.set_max(1, Kind::Mounts, 1);
        assert!(!l.try_charge(1, Kind::Mounts, 0 + 1));
        assert!(l.release(1, Kind::Mounts, 1));
        assert!(!l.try_charge(1, Kind::Mounts, 1));
        assert!(!l.release(1, Kind::Mounts, 2));
        assert_eq!(l.destroy(1), [1, 0]);
        assert_eq!(l.stats(1, Kind::Mounts), (0, 1));
        assert_eq!(l.stats(2, Kind::DmaGrants), (3, 3));
        assert_eq!(l.residue().count(), 1);
        assert_eq!(l.destroy(2), [0, 3]);
        assert_eq!(l.residue().count(), 0);
    }

    #[test]
    fn tenant_domains_exclude_kernel_domain() {
        assert!(!session_domain_ok(
            hal::mm::DEFAULT_DOMAIN,
            SessionKind::Tenant
        ));
        assert!(!session_domain_ok(0, SessionKind::Tenant));
        assert!(session_domain_ok(LAUNCH_TENANT, SessionKind::Tenant));
        assert!(session_domain_ok(1, SessionKind::KernelSelfTest));
        assert!(!is_tenant_domain(0));
        assert!(!is_tenant_domain(hal::mm::DEFAULT_DOMAIN));
        assert!(is_tenant_domain(hal::mm::DEFAULT_DOMAIN + 1));
        assert!(!is_tenant_domain(TENANTS as u8));
        // The audit visits every id that can carry a tenant.
        assert_eq!(tenant_domains().count(), TENANTS - 2);
        assert_eq!(tenant_domains().next(), Some(2));
        assert_eq!(tenant_domains().last(), Some(TENANTS as u8 - 1));
    }

    /// Exit, cancel (explicit drop), crash (panic unwind) and OOM kill all
    /// drop the process's mount table; each path returns the charge, and a
    /// drop after `destroy` (teardown raced the drop) never underflows.
    #[test]
    fn every_exit_path_releases_mount_charge() {
        #[cfg(not(kani))]
        TEST_MOUNT_OWNER.set(Some((TENANTS - 1) as u8));
        let t = owner();
        let base = TENANTS_LEDGER.stats(t, Kind::Mounts).0;
        let c = MountCharge::new(3);
        #[cfg(not(kani))]
        assert_eq!(TENANTS_LEDGER.stats(t, Kind::Mounts).0, base + 3);
        drop(c); // cancel
        assert_eq!(TENANTS_LEDGER.stats(t, Kind::Mounts).0, base);
        let r = std::panic::catch_unwind(|| {
            let _c = MountCharge::new(2);
            panic!("crash");
        });
        assert!(r.is_err());
        assert_eq!(TENANTS_LEDGER.stats(t, Kind::Mounts).0, base);
        let mut c = MountCharge::new(4);
        let k = c.clone();
        c.sync(1);
        #[cfg(not(kani))]
        assert_eq!(TENANTS_LEDGER.stats(t, Kind::Mounts).0, base + 5);
        drop((c, k));
        #[cfg(not(kani))]
        TEST_MOUNT_OWNER.set(None);
        assert_eq!(TENANTS_LEDGER.stats(t, Kind::Mounts).0, base);
        // Teardown first, then the late drop: no wrap.
        let l = TenantLedger::new();
        assert!(l.try_charge(3, Kind::Mounts, 2));
        assert_eq!(l.destroy(3), [2, 0]);
        assert!(!l.release(3, Kind::Mounts, 2));
        assert_eq!(l.stats(3, Kind::Mounts).0, 0);
    }

    /// Chargers race a limit change: no admitted charge exceeds the limit
    /// in force when it was admitted, so usage <= the final (lower) limit
    /// plus nothing once chargers observe it.
    #[test]
    fn concurrent_limit_change_keeps_usage_le_limit() {
        let l = std::sync::Arc::new(TenantLedger::with_max(1000));
        let hs: std::vec::Vec<_> = (0..4)
            .map(|_| {
                let l = l.clone();
                std::thread::spawn(move || {
                    for _ in 0..1000 {
                        let _ = l.try_charge(5, Kind::Mounts, 1);
                        let (u, m) = l.stats(5, Kind::Mounts);
                        // Charges admitted before the lowering may exceed the new
                        // limit (cgroup semantics); never the old one.
                        assert!(u <= 1000 && m <= 1000);
                    }
                })
            })
            .collect();
        l.set_max(5, Kind::Mounts, 10);
        for h in hs {
            h.join().unwrap();
        }
        let (u, m) = l.stats(5, Kind::Mounts);
        assert_eq!(m, 10);
        while l.release(5, Kind::Mounts, 1) {}
        for _ in 0..20 {
            let _ = l.try_charge(5, Kind::Mounts, 1);
        }
        assert_eq!(l.stats(5, Kind::Mounts).0, 10, "after {u}");
    }
}

#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod kani_tenant_ledger {
    use super::*;

    /// A tenant session is never admitted in the kernel domain (or the
    /// "none" domain 0), so the audit's skip cannot hide one.
    #[kani::proof]
    fn prove_tenant_session_never_kernel_domain() {
        let d: u8 = kani::any();
        if session_domain_ok(d, SessionKind::Tenant) {
            assert!(d >= 2 && (d as usize) < TENANTS);
        }
        assert!(session_domain_ok(LAUNCH_TENANT, SessionKind::Tenant));
        assert!(session_domain_ok(
            hal::mm::DEFAULT_DOMAIN,
            SessionKind::KernelSelfTest
        ));
    }

    /// The audit's skip of the kernel domain can never hide a tenant:
    /// tenant ids are exactly `2..TENANTS`.
    #[kani::proof]
    fn prove_tenant_domain_excludes_kernel() {
        let d: u8 = kani::any();
        assert_eq!(is_tenant_domain(d), d >= 2 && (d as usize) < TENANTS);
    }

    fn any_ok_word() -> u64 {
        let w: u64 = kani::any();
        let (u, m) = unpack(w);
        kani::assume(u <= m);
        w
    }

    #[kani::proof]
    fn prove_steps_keep_usage_le_limit() {
        let w = any_ok_word();
        let (u0, m0) = unpack(w);
        let n: u32 = kani::any();
        if let Some(v) = charge_step(w, n) {
            let (u, m) = unpack(v);
            assert!(u <= m && m == m0 && u as u64 == u0 as u64 + n as u64);
        }
        if let Some(v) = release_step(w, n) {
            let (u, m) = unpack(v);
            assert!(u <= m && m == m0 && u == u0 - n);
        }
        assert_eq!(unpack(destroy_step(w)), (0, m0));
        // A lowered limit never raises usage and blocks every charge
        // while usage is at or above it.
        let lo: u32 = kani::any();
        let v = set_max_step(w, lo);
        assert_eq!(unpack(v), (u0, lo));
        if u0 >= lo {
            assert!(n == 0 || charge_step(v, n).is_none());
        }
        // Releases from an over-limit word only move usage down.
        if let Some(r) = release_step(v, n) {
            assert!(unpack(r).0 <= u0);
        }
    }

    /// A charge loads `w0`, then a concurrent `set_max` (or charge,
    /// release, destroy) may commit before its CAS. The CAS succeeds only
    /// if the word is unchanged; otherwise it retries from the new word.
    /// Whatever wins, the committed word satisfies its own limit.
    #[kani::proof]
    fn prove_cas_race_with_set_max() {
        let w0 = any_ok_word();
        let n: u32 = kani::any();
        let new_max: u32 = kani::any();
        let k: u32 = kani::any();
        let cur = match kani::any::<u8>() % 5 {
            0 => w0,
            1 => set_max_step(w0, new_max),
            2 => charge_step(w0, k).unwrap_or(w0),
            3 => release_step(w0, k).unwrap_or(w0),
            _ => destroy_step(w0),
        };
        let (cu, cm) = unpack(cur);
        let proposed = charge_step(w0, n);
        let committed = match proposed {
            Some(p) if cur == w0 => p,
            _ => match charge_step(cur, n) {
                Some(p) => p,
                None => cur,
            },
        };
        let (u, m) = unpack(committed);
        assert_eq!(m, cm);
        // usage <= limit after the race unless it was already over the
        // (lowered) limit, in which case the charge added nothing.
        if cu <= cm {
            assert!(u <= m);
        } else {
            assert_eq!(u, cu);
        }
    }

    #[kani::proof]
    #[kani::unwind(20)]
    fn prove_destroy_zeroes_only_that_tenant() {
        // `set_max` steps in the history cover arbitrary limits.
        let l = TenantLedger::new();
        // Arbitrary history on tenants 1..=3.
        for _ in 0..3 {
            let t: u8 = kani::any();
            kani::assume((1..=3).contains(&t));
            let k = if kani::any() {
                Kind::Mounts
            } else {
                Kind::DmaGrants
            };
            let n: u32 = kani::any();
            match kani::any::<u8>() % 3 {
                0 => {
                    l.try_charge(t, k, n);
                }
                1 => {
                    l.release(t, k, n);
                }
                _ => l.set_max(t, k, kani::any()),
            }
        }
        let victim: u8 = kani::any();
        kani::assume((1..=3).contains(&victim));
        let other: u8 = kani::any();
        kani::assume((1..=3).contains(&other) && other != victim);
        let before = [
            l.stats(victim, Kind::Mounts),
            l.stats(victim, Kind::DmaGrants),
        ];
        let o_before = [
            l.stats(other, Kind::Mounts),
            l.stats(other, Kind::DmaGrants),
        ];
        let got = l.destroy(victim);
        assert_eq!(got, [before[0].0, before[1].0]);
        assert_eq!(l.stats(victim, Kind::Mounts), (0, before[0].1));
        assert_eq!(l.stats(victim, Kind::DmaGrants), (0, before[1].1));
        assert_eq!(
            [
                l.stats(other, Kind::Mounts),
                l.stats(other, Kind::DmaGrants)
            ],
            o_before
        );
    }
}
