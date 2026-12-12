//! PCID reuse protocol: a PCID handed to a new root is never loaded with
//! CR3 NOFLUSH on a CPU that may still cache entries of its previous owner.
//!
//! This exact file is compiled by rustc into `hal` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/pcid_reuse.rs`).
//!
//! Protocol (production: `paging::pcid`):
//! - `release(p)` (root destroyed) first sets bit `p` in EVERY CPU's pending
//!   bitmap, then frees the slot. `assign` can hand `p` out only after that.
//! - `switch_pml4` on CPU `c` loading PCID `p`: if bit `p` is pending on `c`,
//!   clear it and invalidate PCID `p` and its KPTI partner on `c` BEFORE the
//!   CR3 load.
//! - A CPU caches entries of PCID `p` (or its partner) only while `p` is loaded.
//!
//! Invariant (`inv`): every entry a CPU caches for PCID `p` belongs to the
//! current owner epoch of `p`, or `p` is pending on that CPU. So when `p` is
//! loaded (pending cleared by a flush), every cached `p` entry is the current
//! owner's (`lemma_loaded_entries_current`). This holds whatever the TLB root
//! set does, so PCID reuse no longer depends on the scoped destroy shootdown.
//!
//! Whole system (`Sys`, `lemma_every_execution`,
//! `lemma_no_cross_address_space_hit`): any number of CPUs, any interleaving
//! of TLB fill/evict, release, CR3 load (migration = a load on another CPU),
//! KPTI kernel/user flip and nested restore. No TLB hit ever returns a
//! translation of a root other than the one loaded. The CR3 values are the
//! production `cr3_value`/`switch_cr3`/`cr3_pair` (posts = the spec fns), so
//! NOFLUSH is set only on a tagged PCID; the shared untagged KPTI partner
//! 0x800 is always loaded flushing (bug fixed here). Not modelled: run-queue
//! leases (a lease handoff is just a load on the new CPU). Trusted: the PCID
//! table lookup is correct, a root stays alive across a nested restore, and
//! `invpcid_single_ctx` invalidates that PCID (hardware). `write_cr3` issues
//! exactly the ops `reuse_flush` returns (it calls it).
//! Boot gate: `pcid-recycle ok` (kernel `pcid_recycle_probe`).

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Kernel PCIDs (bit 11 is the KPTI user partner bit).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PCIDS: usize = 2048;
/// Pending-bitmap words per CPU.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const WORDS: usize = PCIDS / 64;

/// Word index and bit mask of PCID `p` (kernel PCID, partner bit cleared).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.0 < WORDS,
        r.0 == (p as usize % PCIDS) / 64,
        r.1 == 1u64 << ((p as usize % PCIDS) % 64) as u64,
))]
#[inline]
pub fn bit(p: u16) -> (usize, u64) {
    let k = p as usize % PCIDS;
    (k / 64, 1u64 << (k % 64) as u64)
}

/// Highest kernel PCID (bit 11 is the KPTI user partner bit).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_KPCID: u16 = 0x7ff;
/// KPTI user partner bit (== `tlb_plan::KPTI_USER_PCID_BIT`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const USER_BIT: u16 = 0x800;
/// CR3 NOFLUSH bit (only legal with CR4.PCIDE=1).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const CR3_NOFLUSH: u64 = 0x8000_0000_0000_0000;
/// Physical address bits of a CR3 root.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const ROOT_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// CR3 value loading `root` (4 KiB-aligned) with PCID `p`: NOFLUSH exactly
/// when the root is PCID-tagged (PCID 0 is shared, so always flushed).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (if !pcide || p == 0 { root } else { root | p as u64 | CR3_NOFLUSH })
))]
#[inline]
pub fn cr3_value(root: u64, p: u16, pcide: bool) -> u64 {
    if !pcide || p == 0 {
        root
    } else {
        root | p as u64 | CR3_NOFLUSH
    }
}

/// The single CR3 value `switch_pml4` loads for `pml4_phys`, given the
/// root's PCID table lookup (only consulted with PCIDE) and CR4.PCIDE,
/// plus the kernel PCID it runs under (cost contract H9).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == switch_cr3_spec(pml4_phys, lookup, pcide)
))]
#[inline]
pub fn switch_cr3(pml4_phys: u64, lookup: Option<u16>, pcide: bool) -> (u64, u16) {
    let root = pml4_phys & ROOT_MASK;
    let p = match lookup {
        Some(q) => {
            if pcide && q <= MAX_KPCID {
                q
            } else {
                0
            }
        }
        None => 0,
    };
    (cr3_value(root, p, pcide), p)
}

/// (kernel, user) CR3 the KPTI entry/exit stubs switch between for `root`
/// (PCID `p` from [`switch_cr3`]) and its shadow; (0, 0) = no switch. The
/// user CR3 runs under the partner PCID `p | USER_BIT`; bit 11 tags every
/// user CR3 (also without PCIDE, where the MMU ignores it). A root without
/// a PCID (`p` == 0) gets partner 0x800 *without* NOFLUSH: every untagged
/// root shares 0x800, so keeping its entries would hand one tenant's
/// shadow translations to the next.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == pair_spec(root, shadow, p, pcide)
))]
pub fn cr3_pair(root: u64, shadow: u64, p: u16, pcide: bool) -> (u64, u64) {
    if shadow == 0 {
        (0, 0)
    } else {
        let user = if pcide && p != 0 {
            shadow | (p | USER_BIT) as u64 | CR3_NOFLUSH
        } else {
            shadow
        };
        (cr3_value(root, p, pcide), user | USER_BIT as u64)
    }
}

/// Hardware PCIDs to invalidate before loading a recycled kernel PCID `p`:
/// `p` and its KPTI user partner.
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == reuse_flush_spec(p)))]
#[inline]
pub fn reuse_flush(p: u16) -> (u16, u16) {
    (p, p | USER_BIT)
}

#[cfg(verus_keep_ghost)]
verus! {

/// Abstract machine. `tlb` holds (cpu, pcid, owner epoch) of cached entries
/// (a PCID and its KPTI partner share one kernel PCID here: they are
/// loaded, flushed and owned together).
pub struct St {
    pub epoch: Map<int, nat>,
    pub pending: spec_fn(int, int) -> bool,
    pub loaded: Map<int, int>,
    pub tlb: Set<(int, int, nat)>,
}

pub open spec fn wf(s: St, cpus: int, pcids: int) -> bool {
    &&& forall|p: int| 0 <= p < pcids ==> s.epoch.contains_key(p)
    &&& forall|c: int| 0 <= c < cpus ==> s.loaded.contains_key(c)
    &&& forall|c: int| 0 <= c < cpus ==> 0 <= #[trigger] s.loaded[c] < pcids
    &&& forall|e: (int, int, nat)| s.tlb.contains(e) ==> 0 <= e.0 < cpus && 0 <= e.1 < pcids
}

pub open spec fn inv(s: St) -> bool {
    forall|e: (int, int, nat)| #[trigger] s.tlb.contains(e) ==>
        e.2 == s.epoch[e.1] || (s.pending)(e.0, e.1)
}

/// `release(p)`: pending on every CPU, then a new owner epoch.
pub open spec fn release(s: St, cpus: int, p: int) -> St {
    St {
        epoch: s.epoch.insert(p, s.epoch[p] + 1),
        pending: |c: int, q: int| (s.pending)(c, q) || (0 <= c < cpus && q == p),
        loaded: s.loaded,
        tlb: s.tlb,
    }
}

/// `switch_pml4` on `c` to PCID `p`: flush `p` first if pending.
pub open spec fn load(s: St, c: int, p: int) -> St {
    if (s.pending)(c, p) {
        St {
            epoch: s.epoch,
            pending: |d: int, q: int| (s.pending)(d, q) && !(d == c && q == p),
            loaded: s.loaded.insert(c, p),
            tlb: s.tlb.filter(|e: (int, int, nat)| !(e.0 == c && e.1 == p)),
        }
    } else {
        St { loaded: s.loaded.insert(c, p), ..s }
    }
}

/// Mutant (no pending check): what NOFLUSH did before this protocol.
pub open spec fn load_noflush(s: St, c: int, p: int) -> St {
    St { loaded: s.loaded.insert(c, p), ..s }
}

/// The MMU on `c` caches an entry for the loaded PCID.
pub open spec fn fill(s: St, c: int) -> St {
    St { tlb: s.tlb.insert((c, s.loaded[c], s.epoch[s.loaded[c]])), ..s }
}

pub proof fn lemma_release(s: St, cpus: int, pcids: int, p: int)
    requires wf(s, cpus, pcids), inv(s), 0 <= p < pcids,
    ensures wf(release(s, cpus, p), cpus, pcids), inv(release(s, cpus, p)),
{
    let t = release(s, cpus, p);
    assert forall|e: (int, int, nat)| #[trigger] t.tlb.contains(e) implies
        e.2 == t.epoch[e.1] || (t.pending)(e.0, e.1) by {
        assert(s.tlb.contains(e));
    }
}

pub proof fn lemma_load(s: St, cpus: int, pcids: int, c: int, p: int)
    requires wf(s, cpus, pcids), inv(s), 0 <= c < cpus, 0 <= p < pcids,
    ensures
        wf(load(s, c, p), cpus, pcids),
        inv(load(s, c, p)),
        !(load(s, c, p).pending)(c, p),
{
    let t = load(s, c, p);
    assert forall|e: (int, int, nat)| #[trigger] t.tlb.contains(e) implies
        e.2 == t.epoch[e.1] || (t.pending)(e.0, e.1) by {
        assert(s.tlb.contains(e));
        if (s.pending)(e.0, e.1) {
            assert(!(e.0 == c && e.1 == p));
            assert((t.pending)(e.0, e.1));
        }
    }
}

pub proof fn lemma_fill(s: St, cpus: int, pcids: int, c: int)
    requires wf(s, cpus, pcids), inv(s), 0 <= c < cpus,
    ensures wf(fill(s, c), cpus, pcids), inv(fill(s, c)),
{
}

/// The guarantee: while `c` runs PCID `p` with nothing pending, every entry
/// it caches for `p` is the current owner's.
pub proof fn lemma_loaded_entries_current(s: St, c: int, p: int, e: (int, int, nat))
    requires inv(s), !(s.pending)(c, p), s.tlb.contains(e), e.0 == c, e.1 == p,
    ensures e.2 == s.epoch[p],
{
}

/// Without the pending check the guarantee fails: a CPU that cached `p` for
/// epoch 0, then `p` is released and reloaded with NOFLUSH, still holds the
/// old owner's entry while running the new owner.
pub proof fn lemma_noflush_is_unsound()
{
    let s0 = St {
        epoch: Map::empty().insert(0int, 0nat),
        pending: |c: int, q: int| false,
        loaded: Map::empty().insert(0int, 0int),
        tlb: Set::empty(),
    };
    let s1 = fill(s0, 0);
    let s2 = release(s1, 1, 0);
    let s3 = load_noflush(s2, 0, 0);
    assert(s3.tlb.contains((0int, 0int, 0nat)));
    assert(s3.epoch[0] == 1);
    // Running `p` = 0 with an entry of epoch 0: only `pending` (which
    // `load_noflush` ignores) excuses it, and `load` would have flushed it.
    assert((s3.pending)(0int, 0int));
    assert(!load(s2, 0, 0).tlb.contains((0int, 0int, 0nat)));
}

// ---------------------------------------------------------------------------
// Whole system on hardware PCIDs: every CPU, every CR3 write the kernel and
// the KPTI stubs can make, built from the production value fns above.
// ---------------------------------------------------------------------------

/// Hardware PCID a CR3 value `v` runs under (0 without CR4.PCIDE).
pub open spec fn tag_of(v: u64, pcide: bool) -> int {
    if pcide { (v & 0xfffu64) as int } else { 0 }
}

/// SDM: a CR3 write keeps the new PCID's cached entries iff NOFLUSH (bit 63)
/// with CR4.PCIDE=1; otherwise it drops that PCID's non-global entries.
pub open spec fn keeps(v: u64, pcide: bool) -> bool {
    pcide && v & CR3_NOFLUSH != 0
}

/// Ghost key of a hardware PCID: its kernel PCID (partner bit dropped),
/// except the untagged partner 0x800, which is its own (never-kept) key.
pub open spec fn key(h: int) -> int {
    if h == 0x800 { 0x800 } else { h % 2048 }
}

/// A CR3 value for kernel PCID `p`: tagged `p` or its partner, and the
/// shared PCID 0 is never kept.
pub open spec fn valid_cr3(v: u64, p: int, pcide: bool) -> bool {
    &&& 0 <= p <= 0x7ff
    &&& pcide ==> (if p == 0 {
        (tag_of(v, pcide) == 0 || tag_of(v, pcide) == 0x800) && !keeps(v, pcide)
    } else {
        tag_of(v, pcide) == p || tag_of(v, pcide) == p + 0x800
    })
}

/// System state. Address spaces are abstract ids (`run`, `owner`, entry
/// owner); a tenant runs only its own address spaces, so an entry of the
/// running address space is an entry of the running tenant.
pub struct Sys {
    /// Address space currently holding kernel PCID k (1..=MAX_KPCID).
    pub owner: spec_fn(int) -> int,
    /// (cpu, k): k released since this CPU last flushed it (`PENDING`).
    pub pending: spec_fn(int, int) -> bool,
    /// Ghost: (cpu, k) -> the address space this CPU's entries tagged k or
    /// k|USER_BIT may belong to.
    pub seen: spec_fn(int, int) -> int,
    /// cpu -> hardware PCID of its live CR3.
    pub tag: spec_fn(int) -> int,
    /// cpu -> kernel PCID of its live CR3.
    pub cur: spec_fn(int) -> int,
    /// cpu -> address space of its live CR3.
    pub run: spec_fn(int) -> int,
    /// Cached entries (cpu, hardware PCID, address space).
    pub tlb: Set<(int, int, int)>,
}

/// CPU `c`'s live CR3 is well formed and its PCID's entries are the
/// running address space's.
pub open spec fn cpu_ok(s: Sys, pcide: bool, c: int) -> bool {
    let h = (s.tag)(c);
    &&& 0 <= h < 4096 && (!pcide ==> h == 0)
    &&& (s.cur)(c) == h % 2048 && 0 <= (s.cur)(c) <= 0x7ff
    &&& (s.seen)(c, key(h)) == (s.run)(c)
}

pub open spec fn sinv(s: Sys, pcide: bool) -> bool {
    &&& forall|e: (int, int, int)| #[trigger] s.tlb.contains(e) ==>
        0 <= e.1 < 4096 && (!pcide ==> e.1 == 0)
            && e.2 == (s.seen)(e.0, key(e.1))
    &&& forall|c: int, k: int| 1 <= k <= 0x7ff && !(s.pending)(c, k) ==>
        #[trigger] (s.seen)(c, k) == (s.owner)(k)
    &&& forall|c: int| #[trigger] cpu_ok(s, pcide, c)
}

/// The guarantee: whatever a CPU can hit under its live PCID belongs to the
/// address space (so the tenant) it is running.
pub proof fn lemma_hit_is_running(s: Sys, pcide: bool, e: (int, int, int))
    requires sinv(s, pcide), s.tlb.contains(e), e.1 == (s.tag)(e.0),
    ensures e.2 == (s.run)(e.0),
{
    assert(cpu_ok(s, pcide, e.0));
}

/// Boot: no user entries cached, every CPU on the kernel root (PCID 0).
pub open spec fn boot(owner: spec_fn(int) -> int, krun: int) -> Sys {
    Sys {
        owner,
        pending: |c: int, k: int| false,
        seen: |c: int, k: int| if k == 0 { krun } else { owner(k) },
        tag: |c: int| 0,
        cur: |c: int| 0,
        run: |c: int| krun,
        tlb: Set::empty(),
    }
}

pub proof fn lemma_boot(owner: spec_fn(int) -> int, krun: int, pcide: bool)
    ensures sinv(boot(owner, krun), pcide),
{
}

/// Hardware CR3 write of `v` (kernel PCID `p`, address space `a`) on `c`.
pub open spec fn write(s: Sys, c: int, v: u64, p: int, a: int, pcide: bool) -> Sys {
    let h = tag_of(v, pcide);
    Sys {
        seen: |d: int, k: int| if d == c && k == key(h) { a } else { (s.seen)(d, k) },
        tag: |d: int| if d == c { h } else { (s.tag)(d) },
        cur: |d: int| if d == c { p } else { (s.cur)(d) },
        run: |d: int| if d == c { a } else { (s.run)(d) },
        tlb: if keeps(v, pcide) { s.tlb } else { s.tlb.filter(|e: (int, int, int)| !(e.0 == c && e.1 == h)) },
        ..s
    }
}

proof fn lemma_key(h: int)
    requires 0 <= h < 4096,
    ensures key(h) == 0 ==> h == 0, key(h) == h || key(h) == h - 2048,
        1 <= key(h) <= 0x7ff ==> h == key(h) || h == key(h) + 2048,
{
}

/// `sinv` except at the CPU being switched (`c`, kernel PCID `p`): its live
/// CR3 is about to be replaced, and `(c, p)` may have just been flushed.
pub open spec fn sinv_w(s: Sys, pcide: bool, c: int, p: int) -> bool {
    &&& forall|e: (int, int, int)| #[trigger] s.tlb.contains(e) ==>
        0 <= e.1 < 4096 && (!pcide ==> e.1 == 0)
            && e.2 == (s.seen)(e.0, key(e.1))
    &&& forall|d: int, k: int| 1 <= k <= 0x7ff && !(s.pending)(d, k) && !(d == c && k == p) ==>
        #[trigger] (s.seen)(d, k) == (s.owner)(k)
    &&& forall|d: int| d != c ==> #[trigger] cpu_ok(s, pcide, d)
}

proof fn lemma_weaken(s: Sys, pcide: bool, c: int, p: int)
    requires sinv(s, pcide),
    ensures sinv_w(s, pcide, c, p),
{
    assert forall|d: int| d != c implies #[trigger] cpu_ok(s, pcide, d) by {
        assert(cpu_ok(s, pcide, d));
    }
    assert forall|d: int, k: int| 1 <= k <= 0x7ff && !(s.pending)(d, k) && !(d == c && k == p) implies
        #[trigger] (s.seen)(d, k) == (s.owner)(k) by {
    }
}

/// Any CR3 write of a valid value keeps the invariant if, for a tagged
/// PCID, the CPU's cached entries for it already belong to the address
/// space loaded (or there are none), and it is that PCID's owner unless a
/// flush is still pending.
pub proof fn lemma_write(s: Sys, c: int, v: u64, p: int, a: int, pcide: bool)
    requires
        sinv_w(s, pcide, c, p), valid_cr3(v, p, pcide),
        !pcide ==> p == 0,
        pcide && p != 0 ==> (s.seen)(c, p) == a
            || forall|e: (int, int, int)| #[trigger] s.tlb.contains(e) ==> !(e.0 == c && key(e.1) == p),
        p != 0 && !(s.pending)(c, p) ==> (s.owner)(p) == a,
    ensures sinv(write(s, c, v, p, a, pcide), pcide),
{
    let t = write(s, c, v, p, a, pcide);
    let h = tag_of(v, pcide);
    assert(0 <= (v & 0xfffu64) < 4096) by (bit_vector);
    assert(p != 0 ==> key(h) == p);
    assert(h % 2048 == p);
    assert forall|e: (int, int, int)| #[trigger] t.tlb.contains(e) implies
        0 <= e.1 < 4096 && (!pcide ==> e.1 == 0)
            && e.2 == (t.seen)(e.0, key(e.1)) by {
        assert(s.tlb.contains(e));
        if e.0 == c && key(e.1) == key(h) {
            lemma_key(e.1);
            if pcide && p != 0 {
                assert(e.2 == (s.seen)(c, p));
            } else {
                assert(e.1 == h);
                assert(!keeps(v, pcide));
            }
        }
    }
    assert forall|d: int, k: int| 1 <= k <= 0x7ff && !(t.pending)(d, k) implies
        #[trigger] (t.seen)(d, k) == (t.owner)(k) by {
    }
    assert forall|d: int| #[trigger] cpu_ok(t, pcide, d) by {
        if d != c {
            let g = (s.tag)(d);
            assert(cpu_ok(s, pcide, d));
            assert((s.tag)(d) == (t.tag)(d));
            assert(0 <= g < 4096 && (!pcide ==> g == 0));
            assert((t.seen)(d, key(g)) == (s.seen)(d, key(g)));
        } else {
            assert((t.tag)(d) == h);
            assert((t.cur)(d) == p);
            assert((t.seen)(c, key(h)) == a);
        }
    }
}

/// The MMU on `c` caches an entry under its live PCID.
pub open spec fn sys_fill(s2: Sys, c: int) -> Sys {
    Sys { tlb: s2.tlb.insert((c, (s2.tag)(c), (s2.run)(c))), ..s2 }
}

/// `release(k)` then `assign(k)` to address space `a`: `k` pending on every
/// CPU (production `mark_released` loop over `PENDING`) before the slot is
/// freed and handed out.
pub open spec fn sys_release(s: Sys, k: int, a: int) -> Sys {
    Sys {
        owner: |q: int| if q == k { a } else { (s.owner)(q) },
        pending: |d: int, q: int| (s.pending)(d, q) || q == k,
        ..s
    }
}

/// Production `write_cr3` + `switch_pml4` on `c` for a root of address
/// space `a` whose table lookup is `lookup`: `take_pending` (never for
/// PCID 0), then `invpcid_single_ctx` of both `reuse_flush` PCIDs (each
/// `tlb_plan::plan_ctx`, whose proved post is `ops`), then the CR3 write of
/// `switch_cr3`.
pub open spec fn flushed(s: Sys, c: int, p: int, caps: crate::tlb_plan::FlushCaps,
    op1: crate::tlb_plan::FlushOp, op2: crate::tlb_plan::FlushOp) -> Set<(int, int, int)> {
    let cur = (s.tag)(c) as u16;
    s.tlb.filter(|e: (int, int, int)| !(e.0 == c && (
        crate::tlb_plan::hits(op1, caps, cur, e.1 as u16, 0, false)
        || crate::tlb_plan::hits(op2, caps, cur, e.1 as u16, 0, false))))
}

pub open spec fn sys_load(s: Sys, c: int, pml4: u64, lookup: Option<u16>, a: int,
    caps: crate::tlb_plan::FlushCaps, op1: crate::tlb_plan::FlushOp,
    op2: crate::tlb_plan::FlushOp) -> Sys {
    let r = switch_cr3_spec(pml4, lookup, caps.pcide);
    let p = r.1 as int;
    let s1 = if p != 0 && (s.pending)(c, p) { load_flush(s, c, p, caps, op1, op2) } else { s };
    write(s1, c, r.0, p, a, caps.pcide)
}

/// `take_pending` + the two `invpcid_single_ctx` flushes on `c`.
pub open spec fn load_flush(s: Sys, c: int, p: int, caps: crate::tlb_plan::FlushCaps,
    op1: crate::tlb_plan::FlushOp, op2: crate::tlb_plan::FlushOp) -> Sys {
    Sys {
        pending: |d: int, q: int| (s.pending)(d, q) && !(d == c && q == p),
        tlb: flushed(s, c, p, caps, op1, op2),
        ..s
    }
}

pub open spec fn switch_cr3_spec(pml4: u64, lookup: Option<u16>, pcide: bool) -> (u64, u16) {
    let p = match lookup { Some(q) => if pcide && q <= MAX_KPCID { q } else { 0u16 }, None => 0u16 };
    (if !pcide || p == 0 { pml4 & ROOT_MASK } else { (pml4 & ROOT_MASK) | p as u64 | CR3_NOFLUSH }, p)
}

pub open spec fn pair_spec(root: u64, shadow: u64, p: u16, pcide: bool) -> (u64, u64) {
    if shadow == 0 { (0u64, 0u64) } else {
        (if !pcide || p == 0 { root } else { root | p as u64 | CR3_NOFLUSH },
         (if pcide && p != 0 { shadow | (p | USER_BIT) as u64 | CR3_NOFLUSH } else { shadow }) | USER_BIT as u64)
    }
}

/// Lookup correctness (table slot `q` holds the root): a tagged lookup
/// names a PCID owned by the address space being loaded.
pub open spec fn lookup_ok(s: Sys, lookup: Option<u16>, a: int) -> bool {
    match lookup { Some(q) => q >= 1 && (q <= MAX_KPCID ==> (s.owner)(q as int) == a), None => true }
}

pub proof fn lemma_cr3_bits(root: u64, p: u16)
    requires root & 0xfffu64 == 0, root & CR3_NOFLUSH == 0, 1 <= p <= MAX_KPCID,
    ensures
        (root | p as u64 | CR3_NOFLUSH) & 0xfffu64 == p as u64,
        (root | p as u64 | CR3_NOFLUSH) & CR3_NOFLUSH != 0,
        ((root | (p | USER_BIT) as u64 | CR3_NOFLUSH) | USER_BIT as u64) & 0xfffu64 == p as u64 + 0x800,
        ((root | (p | USER_BIT) as u64 | CR3_NOFLUSH) | USER_BIT as u64) & CR3_NOFLUSH != 0,
        (p | USER_BIT) == p + 0x800,
{
    assert((p | 0x800u16) == p + 0x800u16) by (bit_vector) requires 1 <= p <= 0x7ff;
    let q = p as u64;
    assert(q <= 0x7ff);
    assert((root | q | 0x8000_0000_0000_0000u64) & 0xfffu64 == q) by (bit_vector)
        requires root & 0xfffu64 == 0, q <= 0x7ff;
    assert((root | q | 0x8000_0000_0000_0000u64) & 0x8000_0000_0000_0000u64 != 0) by (bit_vector);
    let u = (p | USER_BIT) as u64;
    assert(u == q + 0x800);
    assert(u & 0x800u64 == 0x800u64) by (bit_vector) requires u == q + 0x800, q <= 0x7ff;
    assert(((root | u | 0x8000_0000_0000_0000u64) | 0x800u64) & 0xfffu64 == u) by (bit_vector)
        requires root & 0xfffu64 == 0, u <= 0xfff, u & 0x800u64 == 0x800u64;
    assert(((root | u | 0x8000_0000_0000_0000u64) | 0x800u64) & 0x8000_0000_0000_0000u64 != 0) by (bit_vector);
}

pub proof fn lemma_root_bits(root: u64)
    requires root & 0xfffu64 == 0, root & CR3_NOFLUSH == 0,
    ensures root & 0xfffu64 == 0, (root & !CR3_NOFLUSH) & 0xfffu64 == 0,
{
    assert((root & !0x8000_0000_0000_0000u64) & 0xfffu64 == 0) by (bit_vector) requires root & 0xfffu64 == 0;
}

pub open spec fn aligned(r: u64) -> bool {
    r & 0xfffu64 == 0 && r & CR3_NOFLUSH == 0
}

proof fn lemma_mask_aligned(pml4: u64)
    ensures aligned(pml4 & ROOT_MASK),
{
    assert((pml4 & 0x000F_FFFF_FFFF_F000u64) & 0xfffu64 == 0) by (bit_vector);
    assert((pml4 & 0x000F_FFFF_FFFF_F000u64) & 0x8000_0000_0000_0000u64 == 0) by (bit_vector);
}

/// Every pair value is a valid CR3 for kernel PCID `p`.
pub proof fn lemma_pair_valid(root: u64, shadow: u64, p: u16, pcide: bool, user: bool)
    requires aligned(root), aligned(shadow), p <= MAX_KPCID, pair_spec(root, shadow, p, pcide).0 != 0,
    ensures valid_cr3(if user { pair_spec(root, shadow, p, pcide).1 } else { pair_spec(root, shadow, p, pcide).0 }, p as int, pcide),
{
    if pcide {
        if p != 0 {
            lemma_cr3_bits(root, p);
            lemma_cr3_bits(shadow, p);
        } else {
            assert((shadow | 0x800u64) & 0xfffu64 == 0x800u64) by (bit_vector) requires shadow & 0xfffu64 == 0;
            assert((shadow | 0x800u64) & 0x8000_0000_0000_0000u64 == 0) by (bit_vector)
                requires shadow & 0x8000_0000_0000_0000u64 == 0;
        }
    }
}

/// The KPTI stubs on `c` switch to its published kernel/user CR3 (same
/// address space, same kernel PCID `cur`).
pub open spec fn sys_flip(s: Sys, c: int, root: u64, shadow: u64, user: bool, pcide: bool) -> Sys {
    let pr = pair_spec(root, shadow, (s.cur)(c) as u16, pcide);
    write(s, c, if user { pr.1 } else { pr.0 }, (s.cur)(c), (s.run)(c), pcide)
}

/// Paranoid NMI/#DF exit or nested trap return on `c`: reload a pair value
/// of kernel PCID `p` (address space `a`) live earlier on this CPU, with
/// or without NOFLUSH. Trusted precondition (root lifetime): a root still
/// referenced by an interrupted context on `c` is not released, so a
/// tagged `p` is still `a`'s and was flushed by `c` when `a` was loaded.
pub open spec fn restore_ok(s: Sys, c: int, p: u16, a: int) -> bool {
    p != 0 ==> (s.owner)(p as int) == a && !(s.pending)(c, p as int)
}

pub open spec fn sys_restore(s: Sys, c: int, root: u64, shadow: u64, p: u16, a: int,
    user: bool, clear63: bool, pcide: bool) -> Sys {
    let pr = pair_spec(root, shadow, p, pcide);
    let v0 = if user { pr.1 } else { pr.0 };
    let v = if clear63 { v0 & !CR3_NOFLUSH } else { v0 };
    write(s, c, v, p as int, a, pcide)
}

pub enum Act {
    Fill(int),
    Evict(Set<(int, int, int)>),
    Release(int, int),
    Load(int, u64, Option<u16>, int, crate::tlb_plan::FlushOp, crate::tlb_plan::FlushOp),
    Flip(int, u64, u64, bool),
    Restore(int, u64, u64, u16, int, bool, bool),
}

/// One step's environment premises: the production fns' proved posts
/// (`plan_ctx` for the flush ops) and the hardware/table facts above.
pub open spec fn enabled(s: Sys, act: Act, caps: crate::tlb_plan::FlushCaps) -> bool {
    match act {
        Act::Fill(c) => true,
        Act::Evict(keep) => keep.subset_of(s.tlb),
        Act::Release(k, a) => 1 <= k <= 0x7ff,
        Act::Load(c, pml4, lookup, a, op1, op2) => {
            let p = switch_cr3_spec(pml4, lookup, caps.pcide).1;
            let cur = (s.tag)(c) as u16;
            &&& lookup_ok(s, lookup, a)
            &&& forall|va: u64| #[trigger] crate::tlb_plan::hits(op1, caps, cur, reuse_flush_spec(p).0, va, false)
            &&& forall|va: u64| #[trigger] crate::tlb_plan::hits(op2, caps, cur, reuse_flush_spec(p).1, va, false)
        }
        Act::Flip(c, root, shadow, user) =>
            aligned(root) && aligned(shadow)
            && pair_spec(root, shadow, (s.cur)(c) as u16, caps.pcide).0 != 0,
        Act::Restore(c, root, shadow, p, a, user, clear63) =>
            aligned(root) && aligned(shadow) && p <= MAX_KPCID
            && (!caps.pcide ==> p == 0)
            && pair_spec(root, shadow, p, caps.pcide).0 != 0 && restore_ok(s, c, p, a),
    }
}

pub open spec fn reuse_flush_spec(p: u16) -> (u16, u16) {
    (p, (p | USER_BIT))
}

pub open spec fn sys_step(s: Sys, act: Act, caps: crate::tlb_plan::FlushCaps) -> Sys {
    match act {
        Act::Fill(c) => sys_fill(s, c),
        Act::Evict(keep) => Sys { tlb: keep, ..s },
        Act::Release(k, a) => sys_release(s, k, a),
        Act::Load(c, pml4, lookup, a, op1, op2) => sys_load(s, c, pml4, lookup, a, caps, op1, op2),
        Act::Flip(c, root, shadow, user) => sys_flip(s, c, root, shadow, user, caps.pcide),
        Act::Restore(c, root, shadow, p, a, user, clear63) =>
            sys_restore(s, c, root, shadow, p, a, user, clear63, caps.pcide),
    }
}

/// Exact reuse bookkeeping, even for dormant tags with no cached entries.
/// `sinv` alone permits spurious pending bits or a flush that never retires
/// its bit. Only release changes ownership, and only a matching tagged load
/// on this CPU consumes the obligation (not a flip or nested restore).
pub proof fn lemma_reuse_transition(s: Sys, act: Act, caps: crate::tlb_plan::FlushCaps,
    cpu: int, k: int)
    requires 1 <= k <= MAX_KPCID,
    ensures
        (sys_step(s, act, caps).owner)(k) == match act {
            Act::Release(q, a) if q == k => a,
            _ => (s.owner)(k),
        },
        (sys_step(s, act, caps).pending)(cpu, k) == match act {
            Act::Release(q, _) => q == k || (s.pending)(cpu, k),
            Act::Load(c, _, lookup, _, _, _) => (s.pending)(cpu, k)
                && !(cpu == c && caps.pcide && lookup == Some(k as u16)),
            _ => (s.pending)(cpu, k),
        },
{
    match act {
        Act::Load(_, pml4, lookup, _, _, _) => {
            assert((switch_cr3_spec(pml4, lookup, caps.pcide).1 as int == k)
                == (caps.pcide && lookup == Some(k as u16)));
        },
        _ => {},
    }
}

pub proof fn lemma_sys_step(s: Sys, act: Act, caps: crate::tlb_plan::FlushCaps)
    requires sinv(s, caps.pcide), enabled(s, act, caps),
    ensures sinv(sys_step(s, act, caps), caps.pcide),
{
    let pcide = caps.pcide;
    match act {
        Act::Fill(c) => {
            let t = sys_fill(s, c);
            assert(cpu_ok(s, pcide, c));
            assert forall|e: (int, int, int)| #[trigger] t.tlb.contains(e) implies
                0 <= e.1 < 4096 && (!pcide ==> e.1 == 0)
                    && e.2 == (t.seen)(e.0, key(e.1)) by {
                if !s.tlb.contains(e) {
                    let h = (s.tag)(c);
                }
            }
            assert forall|d: int| #[trigger] cpu_ok(t, pcide, d) by {
                assert(cpu_ok(s, pcide, d));
            }
            assert(sinv(t, pcide));
        }
        Act::Evict(keep) => {
            assert forall|e: (int, int, int)| #[trigger] keep.contains(e) implies
                0 <= e.1 < 4096 && (!pcide ==> e.1 == 0)
                    && e.2 == (s.seen)(e.0, key(e.1)) by {
                assert(s.tlb.contains(e));
            }
            assert forall|d: int| #[trigger] cpu_ok(sys_step(s, act, caps), pcide, d) by {
                assert(cpu_ok(s, pcide, d));
            }
        }
        Act::Release(k, a) => {
            let t = sys_release(s, k, a);
            assert forall|d: int, q: int| 1 <= q <= 0x7ff && !(t.pending)(d, q) implies
                #[trigger] (t.seen)(d, q) == (t.owner)(q) by {
                assert(!(s.pending)(d, q));
            }
            assert forall|d: int| #[trigger] cpu_ok(t, pcide, d) by {
                assert(cpu_ok(s, pcide, d));
            }
            assert forall|e: (int, int, int)| #[trigger] t.tlb.contains(e) implies
                0 <= e.1 < 4096 && (!pcide ==> e.1 == 0)
                    && e.2 == (t.seen)(e.0, key(e.1)) by {
                assert(s.tlb.contains(e));
            }
            assert(sinv(t, pcide));
        }
        Act::Load(c, pml4, lookup, a, op1, op2) => {
            let r = switch_cr3_spec(pml4, lookup, pcide);
            let p = r.1;
            lemma_mask_aligned(pml4);
            let root = pml4 & ROOT_MASK;
            if pcide && p != 0 {
                lemma_cr3_bits(root, p);
            }
            assert(valid_cr3(r.0, p as int, pcide));
            if p != 0 && (s.pending)(c, p as int) {
                let s1 = load_flush(s, c, p as int, caps, op1, op2);
                let cur = (s.tag)(c) as u16;
                assert(pcide);
                lemma_cr3_bits(root, p);
                lemma_weaken(s, pcide, c, p as int);
                assert forall|e: (int, int, int)| #[trigger] s1.tlb.contains(e) implies
                    !(e.0 == c && key(e.1) == p as int) by {
                    assert(s.tlb.contains(e));
                    if e.0 == c && key(e.1) == p as int {
                        lemma_key(e.1);
                        if e.1 == p as int {
                            assert(e.1 as u16 == reuse_flush_spec(p).0);
                            assert(crate::tlb_plan::hits(op1, caps, cur, reuse_flush_spec(p).0, 0, false));
                        } else {
                            assert(e.1 as u16 == reuse_flush_spec(p).1);
                            assert(crate::tlb_plan::hits(op2, caps, cur, reuse_flush_spec(p).1, 0, false));
                        }
                    }
                }
                assert forall|e: (int, int, int)| #[trigger] s1.tlb.contains(e) implies
                    0 <= e.1 < 4096 && (!pcide ==> e.1 == 0)
                        && e.2 == (s1.seen)(e.0, key(e.1)) by {
                    assert(s.tlb.contains(e));
                }
                assert forall|d: int| d != c implies #[trigger] cpu_ok(s1, pcide, d) by {
                    assert(cpu_ok(s, pcide, d));
                }
                assert(sinv_w(s1, pcide, c, p as int));
                assert(lookup == Some(p));
                lemma_write(s1, c, r.0, p as int, a, pcide);
            } else {
                if p != 0 {
                    assert(lookup == Some(p));
                    assert((s.owner)(p as int) == a);
                }
                lemma_weaken(s, pcide, c, p as int);
                lemma_write(s, c, r.0, p as int, a, pcide);
            }
        }
        Act::Flip(c, root, shadow, user) => {
            let p = (s.cur)(c);
            assert(cpu_ok(s, pcide, c));
            lemma_pair_valid(root, shadow, p as u16, pcide, user);
            lemma_weaken(s, pcide, c, p);
            lemma_write(s, c, if user { pair_spec(root, shadow, p as u16, pcide).1 } else { pair_spec(root, shadow, p as u16, pcide).0 }, p, (s.run)(c), pcide);
        }
        Act::Restore(c, root, shadow, p, a, user, clear63) => {
            lemma_pair_valid(root, shadow, p, pcide, user);
            let pr = pair_spec(root, shadow, p, pcide);
            let v0 = if user { pr.1 } else { pr.0 };
            let v = if clear63 { v0 & !CR3_NOFLUSH } else { v0 };
            assert((v0 & !0x8000_0000_0000_0000u64) & 0xfffu64 == v0 & 0xfffu64) by (bit_vector);
            assert((v0 & !0x8000_0000_0000_0000u64) & 0x8000_0000_0000_0000u64 == 0) by (bit_vector);
            assert(valid_cr3(v, p as int, pcide));
            lemma_weaken(s, pcide, c, p as int);
            lemma_write(s, c, v, p as int, a, pcide);
        }
    }
}

/// Any execution from boot: every CPU only ever hits entries of the address
/// space it is running.
pub open spec fn run_from(s: Sys, acts: Seq<Act>, caps: crate::tlb_plan::FlushCaps) -> Sys
    decreases acts.len(),
{
    if acts.len() == 0 { s } else { run_from(sys_step(s, acts[0], caps), acts.drop_first(), caps) }
}

pub open spec fn all_enabled(s: Sys, acts: Seq<Act>, caps: crate::tlb_plan::FlushCaps) -> bool
    decreases acts.len(),
{
    acts.len() == 0 || (enabled(s, acts[0], caps) && all_enabled(sys_step(s, acts[0], caps), acts.drop_first(), caps))
}

pub proof fn lemma_every_execution(s: Sys, acts: Seq<Act>, caps: crate::tlb_plan::FlushCaps)
    requires sinv(s, caps.pcide), all_enabled(s, acts, caps),
    ensures sinv(run_from(s, acts, caps), caps.pcide),
    decreases acts.len(),
{
    if acts.len() > 0 {
        lemma_sys_step(s, acts[0], caps);
        lemma_every_execution(sys_step(s, acts[0], caps), acts.drop_first(), caps);
    }
}

pub proof fn lemma_no_cross_address_space_hit(owner: spec_fn(int) -> int, krun: int,
    acts: Seq<Act>, caps: crate::tlb_plan::FlushCaps, e: (int, int, int))
    requires
        all_enabled(boot(owner, krun), acts, caps),
        run_from(boot(owner, krun), acts, caps).tlb.contains(e),
        e.1 == (run_from(boot(owner, krun), acts, caps).tag)(e.0),
    ensures e.2 == (run_from(boot(owner, krun), acts, caps).run)(e.0),
{
    lemma_boot(owner, krun, caps.pcide);
    lemma_every_execution(boot(owner, krun), acts, caps);
    lemma_hit_is_running(run_from(boot(owner, krun), acts, caps), caps.pcide, e);
}

} // verus!

/// Static dispatch to one acquire load of a candidate root. The ghost count
/// measures requests, not latency, and assumes nothing about concurrent values.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) trait CandidateRoots {
    #[cfg(verus_keep_ghost)]
    verus! { uninterp spec fn loads(&self) -> nat; }

    #[cfg_attr(verus_keep_ghost, verus_spec(requires 0 < slot < PCIDS,
        ensures final(self).loads() == old(self).loads() + 1))]
    fn load(&mut self, slot: usize) -> u64;
}

#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires 0 < home < PCIDS,
    ensures final(tab).loads() >= old(tab).loads(),
        final(tab).loads() - old(tab).loads() <= PCIDS - 1,
        root == 0 ==> final(tab).loads() == old(tab).loads() && r.is_none(),
        root != 0 && r.is_none() ==> final(tab).loads() - old(tab).loads() == PCIDS - 1,
        r.is_some() ==> 0 < r.unwrap() < PCIDS && final(tab).loads() > old(tab).loads(),
))]
pub(crate) fn cost_root_pcid_lookup<T: CandidateRoots>(
    tab: &mut T,
    root: u64,
    home: usize,
) -> Option<u16> {
    if root == 0 {
        return None;
    }
    let mut slot = home;
    let mut n = 0usize;
    #[cfg_attr(verus_keep_ghost, verus_spec(invariant
        root != 0, 0 < slot < PCIDS, n <= PCIDS - 1,
        tab.loads() == old(tab).loads() + n,
        decreases PCIDS - 1 - n,
    ))]
    while n < PCIDS - 1 {
        if tab.load(slot) == root {
            return Some(slot as u16);
        }
        slot = if slot + 1 == PCIDS { 1 } else { slot + 1 };
        n += 1;
    }
    None
}
