//! Side door: the cost-complete, tenant-scoped extension of the Linux ABI.
//!
//! Linux-only programs pay the HAL price list and see only Linux behaviour.
//! Programs that opt in ("aware" threads) get a side door exposing the
//! knobs Linux hides: O(1) snapshot/fork, zero-copy mapping of public CAS
//! content, batched mapping, and deferred (tenant-scoped) TLB flush. The
//! design, the price list, and which claims are proved are in
//! `docs/COST_COMPLETENESS.md`. Contract names match the Lean hypotheses of
//! `~/form-lang` (`linux_zero_cost`, `cap_tenant_scoped`, ...).
//!
//! This module is pure logic over a [`Mapper`]: the production mapper is the
//! HAL page-table code (cost rows H1-H7 of `docs/PROOF-COVERAGE.md`), the
//! proofs use [`CountingMapper`], a ghost meter charging exactly those prices.
//! It is not yet reachable from userspace (no `/dev` node or ioctl wired);
//! that gap is listed in the doc.

use crate::rng::{FrozenRng, SandboxRng};
use crate::sched::TenantId;

pub const EPERM: i64 = 1;
pub const ENOENT: i64 = 2;
pub const EINVAL: i64 = 22;
pub const EDQUOT: i64 = 122;

/// Ghost cost vector: the HAL effects that dominate each primitive.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cost {
    pub pt_reads: u64,
    pub pt_writes: u64,
    pub allocs: u64,
    pub tlb_flushes: u64,
    pub bytes_copied: u64,
    pub frames_zeroed: u64,
}

impl Cost {
    pub const ZERO: Cost = Cost {
        pt_reads: 0,
        pt_writes: 0,
        allocs: 0,
        tlb_flushes: 0,
        bytes_copied: 0,
        frames_zeroed: 0,
    };
    pub const fn add(self, o: Cost) -> Cost {
        Cost {
            pt_reads: self.pt_reads + o.pt_reads,
            pt_writes: self.pt_writes + o.pt_writes,
            allocs: self.allocs + o.allocs,
            tlb_flushes: self.tlb_flushes + o.tlb_flushes,
            bytes_copied: self.bytes_copied + o.bytes_copied,
            frames_zeroed: self.frames_zeroed + o.frames_zeroed,
        }
    }
    pub const fn scale(self, n: u64) -> Cost {
        Cost {
            pt_reads: self.pt_reads * n,
            pt_writes: self.pt_writes * n,
            allocs: self.allocs * n,
            tlb_flushes: self.tlb_flushes * n,
            bytes_copied: self.bytes_copied * n,
            frames_zeroed: self.frames_zeroed * n,
        }
    }
    /// Componentwise `<=` (the Lean `Cost` order).
    pub const fn le(self, o: Cost) -> bool {
        self.pt_reads <= o.pt_reads
            && self.pt_writes <= o.pt_writes
            && self.allocs <= o.allocs
            && self.tlb_flushes <= o.tlb_flushes
            && self.bytes_copied <= o.bytes_copied
            && self.frames_zeroed <= o.frames_zeroed
    }
}

/// HAL price list: worst-case per-call costs proved in `crates/hal`
/// (`paging_cost_proofs`, `uaccess_proofs`, rows H1-H7).
pub mod price {
    use super::Cost;
    const fn c(r: u64, w: u64, a: u64, f: u64, b: u64, z: u64) -> Cost {
        Cost {
            pt_reads: r,
            pt_writes: w,
            allocs: a,
            tlb_flushes: f,
            bytes_copied: b,
            frames_zeroed: z,
        }
    }
    /// H1 `cost_map_4k_exact`: reads<=4, writes<=4, allocs<=3 (each table
    /// alloc is a zeroed frame).
    pub const MAP_4K: Cost = c(4, 4, 3, 0, 0, 3);
    /// H2 `cost_remap_populated_is_one_write`.
    pub const REMAP_4K: Cost = c(4, 1, 0, 0, 0, 0);
    /// H3 `cost_unmap_4k_exact` (reads/writes: private path). Since O(1)
    /// fork (K-b3) the walk may first unshare up to 3 lazily shared
    /// page-table levels (`make_path_private`), each one zeroed table
    /// frame: allocs<=3, zeroed<=3 (Lean `RustHalLink.alloc_free_sound`).
    pub const UNMAP_4K: Cost = c(4, 1, 3, 0, 0, 3);
    /// H5 `cost_protect_page_one_walk`, plus the same K-b3 unshare bound.
    pub const PROTECT_4K: Cost = c(4, 1, 3, 0, 0, 3);
    /// H6 `cost_fresh_frame_zeroed_exactly_once`: one alloc, one zeroing.
    pub const FRESH_FRAME: Cost = c(0, 0, 1, 0, 0, 1);
    /// One TLB shootdown round (local flush or IPI broadcast).
    pub const FLUSH: Cost = c(0, 0, 0, 1, 0, 0);
    /// H7 usercopy: each byte crosses once.
    pub const COPY_BYTE: Cost = c(0, 0, 0, 0, 1, 0);
    /// Snapshot root switch (Lean `Snapshot.lean`: 1 pt write, 1 flush).
    pub const SNAPSHOT_ROOT: Cost = c(0, 1, 0, 1, 0, 0);
}

/// The HAL operations the side door and the Linux paths call.
pub trait Mapper {
    fn map_4k(&mut self, page: u64, frame: u64, writable: bool) -> Result<(), i64>;
    fn unmap_4k(&mut self, page: u64);
    fn protect_4k(&mut self, page: u64, writable: bool);
    fn fresh_frame(&mut self) -> Result<u64, i64>;
    fn flush(&mut self);
    fn copy_bytes(&mut self, n: u64);
    fn switch_root(&mut self);
}

/// Ghost meter: charges every call its HAL list price, nothing else.
#[derive(Default)]
pub struct CountingMapper {
    pub spent: Cost,
    pub calls: u64,
    pub fail_alloc: bool,
    next: u64,
    /// Mapped writable bits by page (bounded model, last 8 pages).
    pub last_map_writable: Option<bool>,
}

impl CountingMapper {
    pub fn new() -> Self {
        Self::default()
    }
    fn charge(&mut self, c: Cost) {
        self.spent = self.spent.add(c);
        self.calls += 1;
    }
}

impl Mapper for CountingMapper {
    fn map_4k(&mut self, _page: u64, _frame: u64, writable: bool) -> Result<(), i64> {
        self.charge(price::MAP_4K);
        self.last_map_writable = Some(writable);
        Ok(())
    }
    fn unmap_4k(&mut self, _page: u64) {
        self.charge(price::UNMAP_4K)
    }
    fn protect_4k(&mut self, _page: u64, _w: bool) {
        self.charge(price::PROTECT_4K)
    }
    fn fresh_frame(&mut self) -> Result<u64, i64> {
        if self.fail_alloc {
            return Err(-12);
        }
        self.charge(price::FRESH_FRAME);
        self.next += 1;
        Ok(self.next << 12)
    }
    fn flush(&mut self) {
        self.charge(price::FLUSH)
    }
    fn copy_bytes(&mut self, n: u64) {
        self.charge(price::COPY_BYTE.scale(n))
    }
    fn switch_root(&mut self) {
        self.charge(price::SNAPSHOT_ROOT)
    }
}

// ---------------------------------------------------------------------------
// (1) linux_zero_cost: Linux syscalls pay exactly the HAL list price.
// ---------------------------------------------------------------------------

/// A Linux memory/IO syscall, abstracted to the work it requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinuxOp {
    /// `mmap(MAP_ANONYMOUS|MAP_POPULATE)` of `pages` pages.
    MmapPopulate { pages: u64 },
    /// `munmap` of `pages` mapped pages (one shootdown, Linux semantics:
    /// the range is invalid in every thread when munmap returns).
    Munmap { pages: u64 },
    /// `mprotect` of `pages` pages (one shootdown).
    Mprotect { pages: u64 },
    /// `read`/`write` of `len` bytes through the page cache.
    Rw { len: u64 },
}

/// The declared price of a Linux op: a sum of HAL prices, no glue term.
pub const fn linux_price(op: LinuxOp) -> Cost {
    match op {
        LinuxOp::MmapPopulate { pages } => price::FRESH_FRAME.add(price::MAP_4K).scale(pages),
        LinuxOp::Munmap { pages } => price::UNMAP_4K.scale(pages).add(price::FLUSH),
        LinuxOp::Mprotect { pages } => price::PROTECT_4K.scale(pages).add(price::FLUSH),
        LinuxOp::Rw { len } => price::COPY_BYTE.scale(len),
    }
}

/// Linux path: what the kernel does for each op, written only in HAL calls.
/// Every Linux-visible effect is complete on return (flush is never deferred).
pub fn linux_run(m: &mut impl Mapper, op: LinuxOp, base: u64) -> Result<(), i64> {
    match op {
        LinuxOp::MmapPopulate { pages } => {
            let mut i = 0;
            while i < pages {
                let f = m.fresh_frame()?;
                m.map_4k(base + i * 4096, f, true)?;
                i += 1;
            }
        }
        LinuxOp::Munmap { pages } => {
            let mut i = 0;
            while i < pages {
                m.unmap_4k(base + i * 4096);
                i += 1;
            }
            m.flush();
        }
        LinuxOp::Mprotect { pages } => {
            let mut i = 0;
            while i < pages {
                m.protect_4k(base + i * 4096, false);
                i += 1;
            }
            m.flush();
        }
        LinuxOp::Rw { len } => m.copy_bytes(len),
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// (2)+(3) Side door: capabilities, domains, snapshots.
// ---------------------------------------------------------------------------

/// Side-door rights.
pub const R_SNAPSHOT: u8 = 1;
pub const R_RESTORE: u8 = 2;
pub const R_CAS_MAP: u8 = 4;
pub const R_BATCH_MAP: u8 = 8;
pub const R_DEFER_FLUSH: u8 = 16;
pub const R_ALL: u8 = 31;

/// Unforgeable side-door capability. Fields are private: the only
/// constructor is [`Kernel::mint`], so a cap names exactly one tenant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SideCap {
    tenant: TenantId,
    rights: u8,
    mint_no: u64,
}

impl SideCap {
    pub fn tenant(&self) -> TenantId {
        self.tenant
    }
    /// Attenuate: a derived cap can only lose rights, never change tenant.
    pub fn restrict(self, keep: u8) -> SideCap {
        SideCap {
            rights: self.rights & keep,
            ..self
        }
    }
}

/// CAS blob visibility: the production label of `cas::SharedCasCache`.
pub use crate::cas::Label as Visibility;

/// An address space (one `mm`): owner tenant, thread census, pending flushes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Domain {
    pub tenant: TenantId,
    pub aware_threads: u32,
    pub unaware_threads: u32,
    /// Unmapped/protected pages whose TLB flush is deferred.
    pub pending: u64,
    /// Set when the mm maps a frame another tenant can also map (CAS) and a
    /// downgrade of it was deferred: never allowed, kept for the proof.
    pub cross_pending: bool,
}

impl Domain {
    pub fn new(tenant: TenantId) -> Self {
        Domain {
            tenant,
            aware_threads: 0,
            unaware_threads: 1,
            pending: 0,
            cross_pending: false,
        }
    }
    /// unaware_linux_only: deferral is only legal while no unaware thread
    /// can observe this mm.
    pub fn may_defer(&self) -> bool {
        self.unaware_threads == 0
    }
}

/// Frozen O(1) snapshot handle. Restore is owner-only.
pub struct SnapToken {
    owner: TenantId,
    pub root_gen: u64,
    /// Frozen generator: produces output only after a reseeding `thaw`.
    rng: FrozenRng,
}

impl SnapToken {
    pub fn owner(&self) -> TenantId {
        self.owner
    }
}

/// Per-tenant side-door state: quota on work forced on other tenants.
#[derive(Clone, Copy, Debug)]
pub struct TenantBudget {
    pub tenant: TenantId,
    /// Interference units charged (frames pinned in the shared CAS cache +
    /// shootdowns issued to CPUs running other tenants).
    pub used: u64,
    pub max: u64,
}

impl TenantBudget {
    fn charge(&mut self, n: u64) -> Result<(), i64> {
        match self.used.checked_add(n) {
            Some(u) if u <= self.max => {
                self.used = u;
                Ok(())
            }
            _ => Err(-EDQUOT),
        }
    }
}

/// Side-door kernel: mints caps and checks every op.
pub struct Kernel {
    next_mint: u64,
    revoked_below: u64,
    root_gen: u64,
}

impl Default for Kernel {
    fn default() -> Self {
        Self::new()
    }
}

impl Kernel {
    pub const fn new() -> Self {
        Kernel {
            next_mint: 1,
            revoked_below: 1,
            root_gen: 0,
        }
    }

    /// Mint a cap for `tenant` (control plane only; never from a tenant).
    pub fn mint(&mut self, tenant: TenantId, rights: u8) -> SideCap {
        let g = self.next_mint;
        self.next_mint += 1;
        SideCap {
            tenant,
            rights: rights & R_ALL,
            mint_no: g,
        }
    }

    /// Revoke every cap minted so far (tenant teardown / snapshot restore).
    pub fn revoke_all(&mut self) {
        self.revoked_below = self.next_mint;
    }

    /// cap_tenant_scoped: a cap authorizes `right` on `owner`'s objects only.
    ///
    /// spec_barrier_after_check: a granted check returns `Fenced`, which only
    /// `hal::nospec::barrier` (lfence) constructs, so no op body runs
    /// speculatively past a refused check (Spectre v1, TenancySpec).
    pub fn check(
        &self,
        cap: &SideCap,
        owner: TenantId,
        right: u8,
    ) -> Result<hal::nospec::Fenced, i64> {
        if cap.mint_no < self.revoked_below || cap.tenant != owner || cap.rights & right != right {
            return Err(-EPERM);
        }
        Ok(hal::nospec::barrier())
    }

    /// sidedoor_snapshot_O1: freeze `d` in one root switch, independent of
    /// workspace size (the VFS half is `CowVfs::snapshot`, an Arc layer push).
    pub fn snapshot(
        &mut self,
        m: &mut impl Mapper,
        cap: &SideCap,
        d: &mut Domain,
        rng: &SandboxRng,
    ) -> Result<SnapToken, i64> {
        self.check(cap, d.tenant, R_SNAPSHOT)?;
        // A snapshot is a Linux-visible point: drain deferred flushes first.
        drain(m, d);
        m.switch_root();
        self.root_gen += 1;
        Ok(SnapToken {
            owner: d.tenant,
            root_gen: self.root_gen,
            rng: rng.freeze(),
        })
    }

    /// restore_owner_only + fork_reseeds: only the owner may restore or fork
    /// a snapshot; the returned generator is always reseeded.
    pub fn restore(
        &mut self,
        m: &mut impl Mapper,
        cap: &SideCap,
        tok: &SnapToken,
        d: &mut Domain,
    ) -> Result<SandboxRng, i64> {
        self.check(cap, tok.owner, R_RESTORE)?;
        if d.tenant != tok.owner {
            return Err(-EPERM);
        }
        drain(m, d);
        m.switch_root();
        Ok(tok.rng.thaw())
    }

    /// sidedoor_cas_map_zero_copy + share_public_only: map `pages` frames of
    /// a CAS blob read-only into `d`. No copy, no zeroing. Cross-tenant only
    /// for `Public` blobs; pins are charged to the caller's budget.
    #[allow(clippy::too_many_arguments)]
    pub fn cas_map(
        &mut self,
        m: &mut impl Mapper,
        cap: &SideCap,
        d: &Domain,
        b: &mut TenantBudget,
        vis: Visibility,
        frames: &[u64],
        base: u64,
    ) -> Result<(), i64> {
        self.check(cap, d.tenant, R_CAS_MAP)?;
        if b.tenant != d.tenant {
            return Err(-EPERM);
        }
        match vis {
            Visibility::Public => {}
            Visibility::Private(t) if t == d.tenant => {}
            Visibility::Private(_) => return Err(-EPERM),
        }
        b.charge(frames.len() as u64)?;
        let mut i = 0;
        while i < frames.len() {
            m.map_4k(base + (i as u64) * 4096, frames[i], false)?;
            i += 1;
        }
        Ok(())
    }

    /// sidedoor_batch_map_exact: populate `pages` fresh pages and pay exactly
    /// `pages * (FRESH_FRAME + MAP_4K)`: no per-call glue, no flush (fresh
    /// mappings never need one).
    pub fn batch_map(
        &mut self,
        m: &mut impl Mapper,
        cap: &SideCap,
        d: &Domain,
        pages: u64,
        base: u64,
    ) -> Result<(), i64> {
        self.check(cap, d.tenant, R_BATCH_MAP)?;
        linux_run(m, LinuxOp::MmapPopulate { pages }, base)
    }

    /// sidedoor_flush_scoped: unmap with the flush deferred, legal only when
    /// every thread on `d` is aware and the pages are tenant-private.
    /// Otherwise it degrades to the Linux path (flush now): the side door
    /// can only remove work, never Linux-visible semantics.
    #[allow(clippy::too_many_arguments)]
    pub fn unmap_deferred(
        &mut self,
        m: &mut impl Mapper,
        cap: &SideCap,
        d: &mut Domain,
        shared_cross_tenant: bool,
        pages: u64,
        base: u64,
    ) -> Result<bool, i64> {
        self.check(cap, d.tenant, R_DEFER_FLUSH)?;
        let mut i = 0;
        while i < pages {
            m.unmap_4k(base + i * 4096);
            i += 1;
        }
        // cross_tenant_flush_unskippable: shared frames flush immediately.
        if shared_cross_tenant || !d.may_defer() {
            m.flush();
            return Ok(false);
        }
        d.pending += pages;
        Ok(true)
    }
}

/// Complete every deferred flush of `d` (one shootdown).
pub fn drain(m: &mut impl Mapper, d: &mut Domain) {
    if d.pending != 0 || d.cross_pending {
        m.flush();
        d.pending = 0;
        d.cross_pending = false;
    }
}

/// Scheduler hook: before a thread of `d` returns to user mode on a CPU.
/// An unaware thread, or a CPU that last ran another tenant, never sees a
/// deferred flush.
pub fn on_enter_user(m: &mut impl Mapper, d: &mut Domain, thread_aware: bool) {
    if !thread_aware {
        drain(m, d);
    }
}

/// Scheduler hook: switching a CPU from `from` to another tenant.
pub fn on_tenant_switch(m: &mut impl Mapper, from: &mut Domain) {
    drain(m, from);
}

/// A new thread joins `d` (clone(CLONE_VM)); unaware joiners drain first.
pub fn add_thread(m: &mut impl Mapper, d: &mut Domain, aware: bool) {
    if aware {
        d.aware_threads += 1;
    } else {
        drain(m, d);
        d.unaware_threads += 1;
    }
}

/// A thread opts in (side-door open): it becomes aware.
pub fn become_aware(d: &mut Domain) {
    if d.unaware_threads > 0 {
        d.unaware_threads -= 1;
        d.aware_threads += 1;
    }
}

/// Kani contracts. Harness names are the Lean hypothesis names
/// (docs/COST_COMPLETENESS.md maps each to its theorem).
#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod proofs {
    use super::*;

    fn any_tenant() -> TenantId {
        TenantId(kani::any::<u8>() as u64)
    }
    fn any_op() -> LinuxOp {
        let pages: u64 = kani::any();
        kani::assume(pages <= 3);
        let len: u64 = kani::any();
        kani::assume(len <= 1 << 40);
        match kani::any::<u8>() % 4 {
            0 => LinuxOp::MmapPopulate { pages },
            1 => LinuxOp::Munmap { pages },
            2 => LinuxOp::Mprotect { pages },
            _ => LinuxOp::Rw { len },
        }
    }
    fn any_domain(t: TenantId) -> Domain {
        let d = Domain {
            tenant: t,
            aware_threads: kani::any(),
            unaware_threads: kani::any(),
            pending: kani::any(),
            cross_pending: false,
        };
        kani::assume(d.aware_threads < 1000 && d.unaware_threads < 1000);
        kani::assume(d.pending < 1 << 40);
        d
    }

    /// linux_zero_cost: every Linux op pays exactly its HAL list price
    /// (sum of H1-H7 primitives, zero glue), and a shootdown-requiring op
    /// completes its flush before returning.
    #[kani::proof]
    #[kani::unwind(5)]
    fn linux_zero_cost() {
        let op = any_op();
        let mut m = CountingMapper::new();
        assert!(linux_run(&mut m, op, 0).is_ok());
        assert_eq!(m.spent, linux_price(op));
        if let LinuxOp::Munmap { .. } | LinuxOp::Mprotect { .. } = op {
            assert_eq!(m.spent.tlb_flushes, 1);
        }
    }

    /// cap_tenant_scoped: a cap for tenant t authorizes nothing on any
    /// other tenant, attenuation never adds rights, revocation is total.
    #[kani::proof]
    fn cap_tenant_scoped() {
        let mut k = Kernel::new();
        let t = any_tenant();
        let u = any_tenant();
        let cap = k.mint(t, kani::any());
        let right: u8 = kani::any();
        kani::assume(right != 0);
        if k.check(&cap, u, right).is_ok() {
            assert_eq!(u, t);
            assert_eq!(cap.rights & right, right);
        }
        let weak = cap.restrict(kani::any());
        assert_eq!(weak.tenant(), t);
        assert_eq!(weak.rights & !cap.rights, 0);
        k.revoke_all();
        assert!(k.check(&cap, t, right).is_err());
    }

    /// share_public_only + sidedoor_cas_map_zero_copy + quota_bounds_aware
    /// (CAS half): a successful map is of public or own content, read-only,
    /// copies no bytes, and keeps the pin budget within quota. A refused map
    /// spends nothing.
    #[kani::proof]
    #[kani::unwind(4)]
    fn share_public_only() {
        let mut k = Kernel::new();
        let t = any_tenant();
        let cap = k.mint(any_tenant(), kani::any());
        let d = Domain::new(t);
        let max: u64 = kani::any();
        let used: u64 = kani::any();
        kani::assume(used <= max);
        let mut b = TenantBudget {
            tenant: t,
            used,
            max,
        };
        let vis = if kani::any() {
            Visibility::Public
        } else {
            Visibility::Private(any_tenant())
        };
        let n: usize = kani::any();
        kani::assume(n <= 3);
        let frames = [0x1000u64, 0x2000, 0x3000];
        let mut m = CountingMapper::new();
        let r = k.cas_map(&mut m, &cap, &d, &mut b, vis, &frames[..n], 0);
        assert!(b.used <= b.max);
        match r {
            Ok(()) => {
                assert_eq!(cap.tenant(), t);
                assert!(vis == Visibility::Public || vis == Visibility::Private(t));
                assert_eq!(m.spent.bytes_copied, 0);
                assert_eq!(m.spent, price::MAP_4K.scale(n as u64));
                assert_eq!(b.used, used + n as u64);
                if n > 0 {
                    assert_eq!(m.last_map_writable, Some(false));
                }
            }
            Err(_) => {
                assert_eq!(m.spent, Cost::ZERO);
                assert_eq!(b.used, used);
            }
        }
    }

    /// quota_bounds_aware: over any sequence of side-door CAS maps, the
    /// work an aware tenant forces on the shared cache (pinned frames) is
    /// exactly what its budget recorded, and never exceeds the quota.
    #[kani::proof]
    #[kani::unwind(5)]
    fn quota_bounds_aware() {
        let mut k = Kernel::new();
        let t = TenantId(7);
        let cap = k.mint(t, R_ALL);
        let d = Domain::new(t);
        let max: u64 = kani::any();
        kani::assume(max <= 8);
        let mut b = TenantBudget {
            tenant: t,
            used: 0,
            max,
        };
        let mut m = CountingMapper::new();
        let frames = [1u64, 2, 3];
        let mut pinned = 0u64;
        let mut i = 0;
        while i < 4 {
            let n: usize = kani::any();
            kani::assume(n <= 3);
            if k.cas_map(
                &mut m,
                &cap,
                &d,
                &mut b,
                Visibility::Public,
                &frames[..n],
                0,
            )
            .is_ok()
            {
                pinned += n as u64;
            }
            assert!(b.used <= max);
            i += 1;
        }
        assert_eq!(pinned, b.used);
    }

    /// sidedoor_batch_map_exact: an authorized batch costs exactly the Linux
    /// list price (batching removes syscall glue, adds nothing); refused
    /// batches cost nothing.
    #[kani::proof]
    #[kani::unwind(5)]
    fn sidedoor_batch_map_exact() {
        let mut k = Kernel::new();
        let cap = k.mint(any_tenant(), kani::any());
        let d = Domain::new(any_tenant());
        let pages: u64 = kani::any();
        kani::assume(pages <= 3);
        let mut m = CountingMapper::new();
        match k.batch_map(&mut m, &cap, &d, pages, 0) {
            Ok(()) => assert_eq!(m.spent, linux_price(LinuxOp::MmapPopulate { pages })),
            Err(e) => {
                assert_eq!(e, -EPERM);
                assert_eq!(m.spent, Cost::ZERO);
            }
        }
    }

    /// sidedoor_snapshot_O1 + fork_reseeds + restore_owner_only: snapshot
    /// and restore each cost at most one root switch plus one drain flush,
    /// whatever the workspace or pending size; only the owner restores and
    /// the restored generator is reseeded.
    #[kani::proof]
    #[kani::unwind(6)]
    fn sidedoor_snapshot_o1() {
        let mut k = Kernel::new();
        let t = any_tenant();
        let owner_cap = k.mint(t, R_ALL);
        let mut d = any_domain(t);
        let rng = SandboxRng::from_hardware();
        let mut m = CountingMapper::new();
        let tok = k.snapshot(&mut m, &owner_cap, &mut d, &rng).unwrap();
        assert!(m.spent.le(price::SNAPSHOT_ROOT.add(price::FLUSH)));
        assert_eq!(d.pending, 0);
        assert_eq!(tok.owner(), t);

        let other = k.mint(any_tenant(), kani::any());
        let mut d2 = any_domain(any_tenant());
        let before = m.spent;
        let r = k.restore(&mut m, &other, &tok, &mut d2);
        match r {
            Ok(g) => {
                assert_eq!(other.tenant(), t);
                assert_eq!(d2.tenant, t);
                assert_eq!(g.fork_epoch(), rng.fork_epoch().wrapping_add(1));
                let spent = Cost {
                    pt_reads: m.spent.pt_reads - before.pt_reads,
                    pt_writes: m.spent.pt_writes - before.pt_writes,
                    allocs: m.spent.allocs - before.allocs,
                    tlb_flushes: m.spent.tlb_flushes - before.tlb_flushes,
                    bytes_copied: m.spent.bytes_copied - before.bytes_copied,
                    frames_zeroed: m.spent.frames_zeroed - before.frames_zeroed,
                };
                assert!(spent.le(price::SNAPSHOT_ROOT.add(price::FLUSH)));
            }
            Err(e) => {
                assert_eq!(e, -EPERM);
                assert_eq!(m.spent, before);
            }
        }
    }

    /// cross_tenant_flush_unskippable: unmapping pages another tenant can
    /// map always flushes before returning, regardless of caps or census.
    #[kani::proof]
    #[kani::unwind(5)]
    fn cross_tenant_flush_unskippable() {
        let mut k = Kernel::new();
        let t = any_tenant();
        let cap = k.mint(t, R_ALL);
        let mut d = any_domain(t);
        let pending0 = d.pending;
        let pages: u64 = kani::any();
        kani::assume(pages <= 3);
        let mut m = CountingMapper::new();
        assert_eq!(
            k.unmap_deferred(&mut m, &cap, &mut d, true, pages, 0),
            Ok(false)
        );
        assert_eq!(m.spent.tlb_flushes, 1);
        assert_eq!(d.pending, pending0);
        // A CPU leaving this tenant always drains.
        on_tenant_switch(&mut m, &mut d);
        assert_eq!(d.pending, 0);
    }

    /// sidedoor_flush_scoped + unaware_linux_only: the inductive invariant
    /// `unaware_threads > 0 => pending == 0` holds across every side-door
    /// and scheduler step, so no thread that did not opt in can ever run on
    /// an mm with a deferred flush; an unaware thread entering user mode
    /// always sees pending == 0. A deferral never costs a flush.
    #[kani::proof]
    #[kani::unwind(5)]
    fn unaware_linux_only() {
        let mut k = Kernel::new();
        let t = any_tenant();
        let cap = k.mint(t, kani::any());
        let mut d = any_domain(t);
        kani::assume(d.unaware_threads == 0 || d.pending == 0);
        let mut m = CountingMapper::new();
        match kani::any::<u8>() % 6 {
            0 => {
                let pages: u64 = kani::any();
                kani::assume(pages <= 3);
                let f0 = m.spent.tlb_flushes;
                if let Ok(true) = k.unmap_deferred(&mut m, &cap, &mut d, kani::any(), pages, 0) {
                    assert_eq!(m.spent.tlb_flushes, f0);
                }
            }
            1 => add_thread(&mut m, &mut d, kani::any()),
            2 => become_aware(&mut d),
            3 => {
                let aware: bool = kani::any();
                on_enter_user(&mut m, &mut d, aware);
                if !aware {
                    assert_eq!(d.pending, 0);
                }
            }
            4 => on_tenant_switch(&mut m, &mut d),
            _ => {
                let rng = SandboxRng::from_hardware();
                let _ = k.snapshot(&mut m, &cap, &mut d, &rng);
            }
        }
        assert!(d.unaware_threads == 0 || d.pending == 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: TenantId = TenantId(1);
    const B: TenantId = TenantId(2);

    #[test]
    fn linux_ops_pay_exactly_list_price() {
        for op in [
            LinuxOp::MmapPopulate { pages: 7 },
            LinuxOp::Munmap { pages: 5 },
            LinuxOp::Mprotect { pages: 3 },
            LinuxOp::Rw { len: 9000 },
        ] {
            let mut m = CountingMapper::new();
            linux_run(&mut m, op, 0x40_0000).unwrap();
            assert_eq!(m.spent, linux_price(op), "{op:?}");
        }
    }

    #[test]
    fn caps_are_tenant_scoped_and_revocable() {
        let mut k = Kernel::new();
        let ca = k.mint(A, R_ALL);
        assert!(k.check(&ca, A, R_SNAPSHOT).is_ok());
        assert_eq!(k.check(&ca, B, R_SNAPSHOT), Err(-EPERM));
        let weak = ca.restrict(R_CAS_MAP);
        assert_eq!(k.check(&weak, A, R_SNAPSHOT), Err(-EPERM));
        k.revoke_all();
        assert_eq!(k.check(&ca, A, R_SNAPSHOT), Err(-EPERM));
    }

    /// spec_barrier_after_check: a granted check executes the lfence, and
    /// every side-door op starts with `self.check(..)?` (source scan), so no
    /// op body is reachable, even speculatively, past a refused check.
    #[test]
    fn every_op_fences_after_its_check() {
        let k = Kernel::new();
        let mut k2 = Kernel::new();
        let ca = k2.mint(A, R_ALL);
        let before = hal::nospec::barrier_count();
        let fenced = k2.check(&ca, A, R_SNAPSHOT);
        assert!(fenced.is_ok());
        assert!(hal::nospec::barrier_count() > before);
        assert_eq!(k.check(&ca, B, R_SNAPSHOT), Err(-EPERM));
        let src = include_str!("sidedoor.rs");
        let body = &src[src.find("impl Kernel {").unwrap()..src.find("\npub fn drain").unwrap()];
        let mut ops = 0;
        for op in [
            "snapshot",
            "restore",
            "cas_map",
            "batch_map",
            "unmap_deferred",
        ] {
            let at = body.find(&format!("pub fn {op}(")).unwrap();
            let rest = &body[at..];
            let open = rest.find(") -> Result<").unwrap();
            let first = rest[open..].find('{').unwrap() + open + 1;
            let stmt = rest[first..].trim_start();
            assert!(stmt.starts_with("self.check(cap,"), "{op} must check first");
            ops += 1;
        }
        assert_eq!(ops, 5);
    }

    #[test]
    fn snapshot_constant_cost_and_owner_only_restore_reseeds() {
        let mut k = Kernel::new();
        let ca = k.mint(A, R_ALL);
        let cb = k.mint(B, R_ALL);
        let mut da = Domain::new(A);
        let mut db = Domain::new(B);
        let rng = SandboxRng::from_hardware();
        let mut m = CountingMapper::new();
        let tok = k.snapshot(&mut m, &ca, &mut da, &rng).unwrap();
        assert_eq!(m.spent, price::SNAPSHOT_ROOT);
        assert_eq!(k.restore(&mut m, &cb, &tok, &mut db).err(), Some(-EPERM));
        assert_eq!(k.restore(&mut m, &cb, &tok, &mut da).err(), Some(-EPERM));
        let r = k.restore(&mut m, &ca, &tok, &mut da).unwrap();
        assert_eq!(r.fork_epoch(), rng.fork_epoch() + 1);
    }

    #[test]
    fn cas_private_blobs_never_cross_tenants_and_map_is_zero_copy() {
        let mut k = Kernel::new();
        let cb = k.mint(B, R_ALL);
        let db = Domain::new(B);
        let mut bb = TenantBudget {
            tenant: B,
            used: 0,
            max: 4,
        };
        let mut m = CountingMapper::new();
        let fr = [0x1000, 0x2000];
        assert_eq!(
            k.cas_map(&mut m, &cb, &db, &mut bb, Visibility::Private(A), &fr, 0),
            Err(-EPERM)
        );
        assert_eq!(m.spent, Cost::ZERO);
        k.cas_map(&mut m, &cb, &db, &mut bb, Visibility::Public, &fr, 0)
            .unwrap();
        assert_eq!(m.spent, price::MAP_4K.scale(2));
        assert_eq!(m.last_map_writable, Some(false));
        assert_eq!(
            k.cas_map(&mut m, &cb, &db, &mut bb, Visibility::Public, &[1, 2, 3], 0),
            Err(-EDQUOT)
        );
    }

    #[test]
    fn deferred_flush_never_reaches_unaware_threads() {
        let mut k = Kernel::new();
        let ca = k.mint(A, R_ALL);
        let mut d = Domain::new(A);
        let mut m = CountingMapper::new();
        // One unaware thread: deferral degrades to an immediate flush.
        assert_eq!(
            k.unmap_deferred(&mut m, &ca, &mut d, false, 4, 0),
            Ok(false)
        );
        assert_eq!(d.pending, 0);
        become_aware(&mut d);
        assert_eq!(k.unmap_deferred(&mut m, &ca, &mut d, false, 4, 0), Ok(true));
        // Cross-tenant shared pages flush now even for aware-only mms.
        assert_eq!(k.unmap_deferred(&mut m, &ca, &mut d, true, 1, 0), Ok(false));
        assert_eq!(d.pending, 4);
        add_thread(&mut m, &mut d, false);
        assert_eq!(d.pending, 0);
    }
}
