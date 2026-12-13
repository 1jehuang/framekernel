//! Verus refinement proof for one CPU's root-set publication
//! (`tlb_protocol::rootset::{note, prune}` driven by `paging::write_cr3`,
//! `tlb::prune_roots` and the raw CR3 loads in `tlb::hw`), the K-c gap
//! "atomic publication and raw CR3 loads".
//!
//! Event model of a single CPU, for any trace length (unbounded, by
//! induction), with any number of full-flush prunes interrupting `note`
//! between any two of its shared-memory steps:
//! - `Begin(r)`: `note` stores `last = r` (its first write);
//! - `Found(j)`: a scan load sees `r` in slot `j` (prunes may run between
//!   loads, so only the single load is assumed, not a coherent snapshot);
//! - `Cas(j)`: `cas_free(j, r)`, which fails (rescan) unless slot `j` is 0;
//! - `Full`: every load saw another root, `set_ovf(true)`;
//! - `Load`: the `mov cr3` in `write_cr3` after `note` returned;
//! - `RawLoad(r)`: a Rust-level CR3 write that bypasses `note`:
//!   `tlb::hw::adopt_kernel_root` (the kernel root), and the live-CR3
//!   rewrites `Cr3Reload`, `paging::cr3_noflush_cycles` and the two in
//!   `cost_profile`. Precondition `r == kernel || r == cur`; that each site
//!   meets it is audited, not machine-checked;
//! - `Publish`: `publish_cr3_pair` (via `switch_pml4` after its `write_cr3`,
//!   or `sync_cr3_pair` after a raw load) stores the live root's KPTI
//!   (kernel, user) pair in `EntryCpu.kcr3/ucr3` and the TSS slot block;
//! - `Entry`: a KPTI partner switch in the `trap.rs`/`syscall.rs` entry or
//!   exit assembly. `scripts/verify-entry-asm.py` proves (on the built
//!   binary) that every such `mov cr3` loads one of those two published
//!   slots, so it loads a half of `pair`. Enabled only at a Ring 3
//!   transition: with no `note` in flight and the pair published since the
//!   last root load (a Ring 0 interrupt or NMI inside `switch_pml4` keeps
//!   or restores the entry CR3, also proved there). Both halves map the same
//!   user tables, so their translations are attributed to `pair`;
//! - AP trampoline (`smp.rs` boot page): an AP starts with `cur == boot`,
//!   the mailbox CR3 (`init_ap`). `boot` is the BSP's root at bring-up (the
//!   kernel root or the firmware bootstrap root, which `adopt_kernel_root`
//!   later replaces). Only its trampoline load is exempt from advertisement
//!   (it is not a tenant root, so no root-scoped shootdown targets it); a
//!   later `note` of the same root is advertised like any other;
//! - `Prune`: a full flush of every PCID, then any slot writes and overflow
//!   clear satisfying exactly the Verus-proved postcondition of
//!   `rootset_plan::prune_plan` on the current slots, `cur` and `last`.
//!
//! Proved: every root that this CPU may cache (loaded since its last full
//! flush, except 0 and the kernel root) is advertised: the overflow flag is
//! set or some slot holds it. A remote `may_hold` over a stable slot or the
//! flag therefore targets this CPU (`rootset_plan::may_hold`). A negative
//! torn scan of an initially cached root requires a retiring prune before
//! the missed slot read (`lemma_negative_scan_retirement`).
//! `lemma_split_scan` also allows each slot read inside a different prune.
//! For an overlapping retirement the original slot must already have been
//! processed. The overflow read may itself fall inside a prune
//! (`lemma_mid_prune_overflow`); after its final store use the boundary case.
//!
//! Also proved: the root an entry stub can load is the live root, so it is
//! advertised whenever it is tracked (`lemma_entry_root_advertised`).
//!
//! Not covered: the claim that a full flush empties every PCID (hardware), sequential
//! consistency of the atomics, and the per-site raw-load audit above.
#![cfg(verus_keep_ghost)]
#![allow(unused)]

use crate::rootset_plan::{applied, contains, keep, SLOTS};
use vstd::prelude::*;

verus! {

pub enum Pc { Idle, Begun(u64), Done(u64) }

pub struct Cpu {
    pub slots: Seq<u64>,
    pub ovf: bool,
    pub last: u64,
    pub cur: u64,
    /// Roots whose translations this CPU may cache.
    pub cached: Set<u64>,
    pub pc: Pc,
    /// Root whose KPTI pair the entry stubs load (0: none published).
    pub pair: u64,
    /// `pair` was published since the last root load.
    pub published: bool,
    /// The AP trampoline's mailbox root (kernel or firmware bootstrap root).
    pub boot: u64,
}

pub open spec fn adv(s: Cpu, r: u64) -> bool {
    s.ovf || exists|i: int| 0 <= i < SLOTS && s.slots[i] == r
}

pub open spec fn tracked(r: u64, kernel: u64) -> bool { r != 0 && r != kernel }

pub open spec fn inv(s: Cpu, kernel: u64) -> bool {
    &&& s.slots.len() == SLOTS
    &&& s.cached.contains(s.cur)
    &&& forall|r: u64| #[trigger] s.cached.contains(r) && tracked(r, kernel) && r != s.boot
            ==> adv(s, r)
    &&& s.published ==> s.pair == s.cur
    &&& match s.pc {
        Pc::Idle => true,
        Pc::Begun(r) => s.last == r && tracked(r, kernel),
        Pc::Done(r) => s.last == r && tracked(r, kernel) && adv(s, r),
    }
}

pub enum Ev {
    Begin(u64),
    Found(int),
    Cas(int),
    Full,
    Load,
    RawLoad(u64),
    Prune { snap: [u64; SLOTS], plan: [Option<u64>; SLOTS], clear: bool },
    Publish,
    Entry,
}

/// `prune_plan`'s proved postcondition, taken as the only knowledge of the
/// writes a prune performs.
pub open spec fn plan_ok(snap: [u64; SLOTS], plan: [Option<u64>; SLOTS], clear: bool,
    cur: u64, last: u64, kernel: u64) -> bool
{
    &&& forall|i: int| 0 <= i < SLOTS && keep(snap@[i], cur, last, kernel) ==> plan@[i].is_none()
    &&& forall|i: int| 0 <= i < SLOTS ==> applied(snap, plan, i) == 0
            || keep(#[trigger] applied(snap, plan, i), cur, last, kernel)
    &&& clear && keep(cur, cur, last, kernel) ==> contains(snap, plan, cur)
    &&& clear && keep(last, cur, last, kernel) ==> contains(snap, plan, last)
}

/// Event is permitted in state `s` (production control flow).
pub open spec fn enabled(s: Cpu, e: Ev, kernel: u64) -> bool {
    match e {
        // `write_cr3` of a tenant root; `note(0)` returns at once and the
        // kernel root is never loaded through it after boot handoff.
        Ev::Begin(r) => s.pc == Pc::Idle && tracked(r, kernel),
        Ev::Found(j) => s.pc is Begun && 0 <= j < SLOTS && s.slots[j] == s.pc->Begun_0,
        Ev::Cas(j) => s.pc is Begun && 0 <= j < SLOTS,
        Ev::Full => s.pc is Begun,
        Ev::Load => s.pc is Done,
        Ev::RawLoad(r) => r == kernel || r == s.cur,
        Ev::Prune { snap, plan, clear } =>
            snap@ == s.slots && plan_ok(snap, plan, clear, s.cur, s.last, kernel),
        Ev::Publish => s.pc == Pc::Idle,
        Ev::Entry => s.pc == Pc::Idle && s.published,
    }
}

pub open spec fn step(s: Cpu, e: Ev) -> Cpu {
    match e {
        Ev::Begin(r) => Cpu { last: r, pc: Pc::Begun(r), ..s },
        Ev::Found(j) => Cpu { pc: Pc::Done(s.last), ..s },
        Ev::Cas(j) => if s.slots[j] == 0 {
            Cpu { slots: s.slots.update(j, s.last), pc: Pc::Done(s.last), ..s }
        } else { s },
        Ev::Full => Cpu { ovf: true, pc: Pc::Done(s.last), ..s },
        Ev::Load => {
            let r = s.pc->Done_0;
            Cpu { cur: r, cached: s.cached.insert(r), pc: Pc::Idle, published: false, ..s }
        },
        Ev::RawLoad(r) => Cpu {
            cur: r, cached: s.cached.insert(r), published: s.published && r == s.cur, ..s
        },
        Ev::Prune { snap, plan, clear } => Cpu {
            slots: Seq::new(SLOTS as nat, |i: int| applied(snap, plan, i)),
            ovf: if clear { false } else { s.ovf },
            cached: Set::empty().insert(s.cur),
            ..s
        },
        Ev::Publish => Cpu { pair: s.cur, published: true, ..s },
        Ev::Entry => if s.pair == 0 { s } else { Cpu { cached: s.cached.insert(s.pair), ..s } },
    }
}

/// After the full flush, count loop iterations (None stutters), then one
/// final conditional overflow clear. No other writer runs during the prune.
pub open spec fn prune_prefix(s: Cpu, plan: [Option<u64>; SLOTS], clear: bool, n: nat) -> Cpu
    decreases n
{
    if n == 0 {
        Cpu { cached: Set::empty().insert(s.cur), ..s }
    } else {
        let p = prune_prefix(s, plan, clear, (n - 1) as nat);
        if n <= SLOTS {
            match plan@[n - 1] {
                Some(v) => Cpu { slots: p.slots.update(n - 1, v), ..p },
                None => p,
            }
        } else if clear { Cpu { ovf: false, ..p } } else { p }
    }
}

pub proof fn lemma_prune_prefix(s: Cpu, snap: [u64; SLOTS], plan: [Option<u64>; SLOTS],
    clear: bool, kernel: u64, n: nat)
    requires enabled(s, Ev::Prune { snap, plan, clear }, kernel), n <= SLOTS + 1,
    ensures ({
        let t = prune_prefix(s, plan, clear, n);
        &&& t == Cpu { slots: t.slots, ovf: n <= SLOTS && s.ovf || !clear && s.ovf,
                       cached: Set::empty().insert(s.cur), ..s }
        &&& t.slots.len() == SLOTS
        &&& forall|i: int| 0 <= i < SLOTS ==> #[trigger] t.slots[i] ==
                (if i < n { applied(snap, plan, i) } else { s.slots[i] })
        &&& forall|i: int| 0 <= i < SLOTS && keep(s.slots[i], s.cur, s.last, kernel)
                ==> #[trigger] t.slots[i] == s.slots[i]
        &&& forall|r: u64| keep(r, s.cur, s.last, kernel) && adv(s, r) ==> #[trigger] adv(t, r)
        &&& n == SLOTS + 1 ==> t == step(s, Ev::Prune { snap, plan, clear })
    }),
    decreases n
{
    let t = prune_prefix(s, plan, clear, n);
    if n > 0 {
        lemma_prune_prefix(s, snap, plan, clear, kernel, (n - 1) as nat);
    }
    assert forall|i: int| 0 <= i < SLOTS implies #[trigger] t.slots[i] ==
        (if i < n { applied(snap, plan, i) } else { s.slots[i] }) by {
        if i == n - 1 { assert(snap@[i] == s.slots[i]); }
    }
    assert forall|i: int| 0 <= i < SLOTS && keep(s.slots[i], s.cur, s.last, kernel)
        implies #[trigger] t.slots[i] == s.slots[i] by {
        assert(snap@[i] == s.slots[i]);
        assert(plan@[i].is_none());
    }
    if n == SLOTS + 1 {
        assert(t.slots =~= step(s, Ev::Prune { snap, plan, clear }).slots);
    }
    assert forall|r: u64| keep(r, s.cur, s.last, kernel) && adv(s, r)
        implies #[trigger] adv(t, r) by {
        if n == SLOTS + 1 {
            lemma_prune_keeps(s, snap, plan, clear, kernel, r);
        } else if !s.ovf {
            let i = choose|i: int| 0 <= i < SLOTS && s.slots[i] == r;
            assert(t.slots[i] == r);
        }
    }
}

/// Prune keeps every kept root advertised.
proof fn lemma_prune_keeps(s: Cpu, snap: [u64; SLOTS], plan: [Option<u64>; SLOTS], clear: bool,
    kernel: u64, r: u64)
    requires
        s.slots.len() == SLOTS, snap@ == s.slots,
        plan_ok(snap, plan, clear, s.cur, s.last, kernel),
        keep(r, s.cur, s.last, kernel), adv(s, r),
    ensures adv(step(s, Ev::Prune { snap, plan, clear }), r),
{
    let t = step(s, Ev::Prune { snap, plan, clear });
    if clear {
        let i = choose|i: int| 0 <= i < SLOTS && applied(snap, plan, i) == r;
        assert(t.slots[i] == r);
    } else if !s.ovf {
        let i = choose|i: int| 0 <= i < SLOTS && s.slots[i] == r;
        assert(snap@[i] == r);
        assert(plan@[i].is_none());
        assert(t.slots[i] == r);
    }
}

pub proof fn lemma_step(s: Cpu, e: Ev, kernel: u64)
    requires inv(s, kernel), enabled(s, e, kernel),
    ensures inv(step(s, e), kernel),
{
    let t = step(s, e);
    match e {
        Ev::Begin(r) => {}
        Ev::Found(j) => {
            assert(t.slots[j] == s.last);
        }
        Ev::Cas(j) => {
            if s.slots[j] == 0 {
                assert(t.slots[j] == s.last);
                assert forall|r: u64| #[trigger] t.cached.contains(r) && tracked(r, kernel)
                    && r != t.boot implies adv(t, r) by {
                    if !s.ovf {
                        let i = choose|i: int| 0 <= i < SLOTS && s.slots[i] == r;
                        assert(i != j);
                        assert(t.slots[i] == r);
                    }
                }
            }
        }
        Ev::Full => {}
        Ev::Load => {}
        Ev::RawLoad(r) => {}
        Ev::Prune { snap, plan, clear } => {
            assert forall|r: u64| #[trigger] t.cached.contains(r) && tracked(r, kernel)
                && r != t.boot implies adv(t, r) by {
                assert(r == s.cur);
                lemma_prune_keeps(s, snap, plan, clear, kernel, r);
            }
            match s.pc {
                Pc::Idle => {}
                Pc::Begun(r) => {}
                Pc::Done(r) => { lemma_prune_keeps(s, snap, plan, clear, kernel, r); }
            }
        }
        Ev::Publish => {}
        Ev::Entry => {}
    }
}

/// AP trampoline: the AP runs on the mailbox root `boot`, empty set, no
/// pair published yet (the BSP is `init_ap(kernel, kernel)`).
pub open spec fn init_ap(kernel: u64, boot: u64) -> Cpu {
    Cpu {
        slots: Seq::new(SLOTS as nat, |i: int| 0u64), ovf: false, last: 0,
        cur: boot, cached: Set::empty().insert(boot), pc: Pc::Idle,
        pair: 0, published: false, boot,
    }
}

/// Boot: CPU running on the kernel root, empty set.
pub open spec fn init(kernel: u64) -> Cpu { init_ap(kernel, kernel) }

pub open spec fn valid(s: Cpu, evs: Seq<Ev>, kernel: u64) -> bool
    decreases evs.len(),
{
    evs.len() == 0 || (valid(s, evs.drop_last(), kernel)
        && enabled(run(s, evs.drop_last()), evs.last(), kernel))
}

pub open spec fn run(s: Cpu, evs: Seq<Ev>) -> Cpu
    decreases evs.len(),
{
    if evs.len() == 0 { s } else { step(run(s, evs.drop_last()), evs.last()) }
}

/// K-c publication refinement: on every permitted trace from any CPU's
/// start (BSP, or an AP out of the trampoline on mailbox root `boot`), every
/// tenant root this CPU may cache is advertised to remote shootdown
/// initiators.
pub proof fn lemma_cached_roots_advertised(kernel: u64, boot: u64, evs: Seq<Ev>)
    requires valid(init_ap(kernel, boot), evs, kernel),
    ensures
        inv(run(init_ap(kernel, boot), evs), kernel),
        run(init_ap(kernel, boot), evs).boot == boot,
        forall|r: u64| #[trigger] run(init_ap(kernel, boot), evs).cached.contains(r)
            && tracked(r, kernel) && r != boot ==> adv(run(init_ap(kernel, boot), evs), r),
    decreases evs.len(),
{
    if evs.len() > 0 {
        lemma_cached_roots_advertised(kernel, boot, evs.drop_last());
        lemma_step(run(init_ap(kernel, boot), evs.drop_last()), evs.last(), kernel);
    }
}

/// KPTI partner switches: whenever an entry/exit stub may run (Ring 3
/// transition), the root whose pair it loads is the live root and, if it
/// is a tenant root, advertised; the switch caches no new root.
pub proof fn lemma_entry_root_advertised(kernel: u64, boot: u64, evs: Seq<Ev>)
    requires
        valid(init_ap(kernel, boot), evs, kernel),
        enabled(run(init_ap(kernel, boot), evs), Ev::Entry, kernel),
    ensures ({
        let s = run(init_ap(kernel, boot), evs);
        &&& s.pair == s.cur
        &&& tracked(s.pair, kernel) && s.pair != boot ==> adv(s, s.pair)
        &&& step(s, Ev::Entry).cached == s.cached
    }),
{
    lemma_cached_roots_advertised(kernel, boot, evs);
    let s = run(init_ap(kernel, boot), evs);
    assert(s.cached.insert(s.pair) =~= s.cached);
}

/// A nonzero advertised slot survives arbitrary intervening owner steps,
/// unless a full flush prunes a root that is neither current nor pending.
proof fn lemma_slot_or_flush(s: Cpu, evs: Seq<Ev>, kernel: u64, j: int, r: u64)
    requires inv(s, kernel), valid(s, evs, kernel), tracked(r, kernel),
        0 <= j < SLOTS, s.slots[j] == r,
    ensures run(s, evs).slots[j] == r || exists|k: int| 0 <= k < evs.len()
        && #[trigger] evs[k] is Prune
        && !keep(r, run(s, evs.take(k)).cur, run(s, evs.take(k)).last, kernel),
    decreases evs.len(),
{
    if evs.len() == 0 { return; }
    let pre = evs.drop_last();
    lemma_slot_or_flush(s, pre, kernel, j, r);
    let t = run(s, pre);
    if t.slots[j] != r {
        let k = choose|k: int| 0 <= k < pre.len() && #[trigger] pre[k] is Prune
            && !keep(r, run(s, pre.take(k)).cur, run(s, pre.take(k)).last, kernel);
        assert(pre.take(k) =~= evs.take(k));
        assert(evs[k] == pre[k]);
        return;
    }
    match evs.last() {
        Ev::Prune { snap, plan, clear } => {
            if keep(r, t.cur, t.last, kernel) {
                assert(snap@[j] == r);
                assert(plan@[j].is_none());
                assert(applied(snap, plan, j) == r);
            } else {
                let k = evs.len() - 1;
                assert(evs.take(k) =~= pre);
                assert(evs[k] is Prune);
            }
        },
        _ => {},
    }
}

/// Overflow is sampled first, then each slot at its own cut in the
/// continuation. No simultaneous snapshot or bound on intervening steps.
/// A negative scan of an initially cached tenant root witnesses retirement
/// before one of the reads. Later refills are outside this claim.
pub proof fn lemma_negative_scan_retirement(kernel: u64, boot: u64, before: Seq<Ev>,
    during: Seq<Ev>, cut: spec_fn(int) -> int, r: u64)
    requires
        valid(init_ap(kernel, boot), before, kernel), tracked(r, kernel), r != boot,
        run(init_ap(kernel, boot), before).cached.contains(r),
        !run(init_ap(kernel, boot), before).ovf,
        forall|i: int| 0 <= i < SLOTS ==> {
            let n = #[trigger] cut(i);
            let s = run(init_ap(kernel, boot), before);
            &&& 0 <= n <= during.len()
            &&& valid(s, during.take(n), kernel)
            &&& run(s, during.take(n)).slots[i] != r
        },
    ensures ({
        let s = run(init_ap(kernel, boot), before);
        exists|j: int, k: int| 0 <= j < SLOTS && s.slots[j] == r && 0 <= k < #[trigger] cut(j)
            && #[trigger] during[k] is Prune
            && run(s, during.take(k)).cur != r && run(s, during.take(k)).last != r
    }),
{
    lemma_cached_roots_advertised(kernel, boot, before);
    let s = run(init_ap(kernel, boot), before);
    assert(adv(s, r));
    let j = choose|j: int| 0 <= j < SLOTS && s.slots[j] == r;
    let obs = during.take(cut(j));
    lemma_slot_or_flush(s, obs, kernel, j, r);
    let k = choose|k: int| 0 <= k < obs.len() && #[trigger] obs[k] is Prune
        && !keep(r, run(s, obs.take(k)).cur, run(s, obs.take(k)).last, kernel);
    assert(obs.take(k) =~= during.take(k));
    assert(during[k] == obs[k]);
}

/// A slot read may land inside the next prune, after the hardware flush
/// and exactly `writes` loop iterations. None denotes an event boundary.
pub open spec fn observed_miss(s: Cpu, events: Seq<Ev>, n: int, writes: Option<nat>,
    j: int, r: u64, kernel: u64) -> bool {
    let t = run(s, events.take(n));
    match writes {
        None => t.slots[j] != r,
        Some(m) => n < events.len() && m <= SLOTS + 1 && enabled(t, events[n], kernel)
            && match events[n] {
                Ev::Prune { snap, plan, clear } => prune_prefix(t, plan, clear, m).slots[j] != r,
                _ => false,
            },
    }
}

/// The advertised slot can disappear during the observed prune only if
/// its own write has already executed. No credit for a future flush.
pub proof fn lemma_split_scan(kernel: u64, boot: u64, before: Seq<Ev>, events: Seq<Ev>,
    cut: spec_fn(int) -> int, writes: spec_fn(int) -> Option<nat>, r: u64)
    requires
        valid(init_ap(kernel, boot), before, kernel), tracked(r, kernel), r != boot,
        run(init_ap(kernel, boot), before).cached.contains(r),
        run(init_ap(kernel, boot), before).ovf == false,
        forall|i: int| 0 <= i < SLOTS ==> {
            let n = #[trigger] cut(i);
            let s = run(init_ap(kernel, boot), before);
            &&& 0 <= n <= events.len()
            &&& valid(s, events.take(n), kernel)
            &&& observed_miss(s, events, n, writes(i), i, r, kernel)
        },
    ensures ({
        let s = run(init_ap(kernel, boot), before);
        exists|j: int, k: int| 0 <= j < SLOTS && s.slots[j] == r && 0 <= k < events.len()
            && (k < #[trigger] cut(j) || (k == cut(j) && writes(j) is Some && j < writes(j)->Some_0))
            && #[trigger] events[k] is Prune
            && run(s, events.take(k)).cur != r && run(s, events.take(k)).last != r
    }),
{
    lemma_cached_roots_advertised(kernel, boot, before);
    let s = run(init_ap(kernel, boot), before);
    assert(adv(s, r));
    let j = choose|j: int| 0 <= j < SLOTS && s.slots[j] == r;
    let n = cut(j);
    let obs = events.take(n);
    let t = run(s, obs);
    assert(observed_miss(s, events, n, writes(j), j, r, kernel));
    if t.slots[j] != r {
        lemma_slot_or_flush(s, obs, kernel, j, r);
        let k = choose|k: int| 0 <= k < obs.len() && #[trigger] obs[k] is Prune
            && !keep(r, run(s, obs.take(k)).cur, run(s, obs.take(k)).last, kernel);
        assert(obs.take(k) =~= events.take(k));
        assert(events[k] == obs[k]);
    } else {
        assert(writes(j) is Some);
        let m = writes(j)->Some_0;
        match events[n] {
            Ev::Prune { snap, plan, clear } => {
                lemma_prune_prefix(t, snap, plan, clear, kernel, m);
                assert(prune_prefix(t, plan, clear, m).slots[j] != r);
                assert(j < m);
                assert(!keep(r, t.cur, t.last, kernel));
            },
            _ => {},
        }
    }
}

/// A change of the active root needs an actual load, not just a note.
proof fn lemma_departure(s: Cpu, events: Seq<Ev>, r: u64)
    requires s.cur == r, run(s, events).cur != r,
    ensures exists|d: int| 0 <= d < events.len() && (#[trigger] events[d] is Load
        || events[d] is RawLoad) && run(s, events.take(d)).cur == r
        && step(run(s, events.take(d)), events[d]).cur != r,
    decreases events.len(),
{
    if events.len() == 0 { return; }
    let pre = events.drop_last();
    if run(s, pre).cur == r {
        let d = events.len() - 1;
        assert(events.take(d) =~= pre);
        assert(events[d] is Load || events[d] is RawLoad);
    } else {
        lemma_departure(s, pre, r);
        let d = choose|d: int| 0 <= d < pre.len() && (#[trigger] pre[d] is Load
            || pre[d] is RawLoad) && run(s, pre.take(d)).cur == r
            && step(run(s, pre.take(d)), pre[d]).cur != r;
        assert(events.take(d) =~= pre.take(d));
        assert(events[d] == pre[d]);
    }
}

/// Overflow sampled after the local full flush, possibly between any two
/// slot writes. After the final overflow store the ordinary boundary case
/// applies. The ongoing prune cannot itself justify a negative scan of a
/// root still cached at the overflow read: a *later* prune must retire it.
pub proof fn lemma_mid_prune_overflow(kernel: u64, boot: u64, before: Seq<Ev>,
    events: Seq<Ev>, cut: spec_fn(int) -> int, writes: spec_fn(int) -> Option<nat>,
    r: u64, snap: [u64; SLOTS], plan: [Option<u64>; SLOTS], clear: bool, n: nat)
    requires
        valid(init_ap(kernel, boot), before, kernel), tracked(r, kernel), r != boot,
        events.len() > 0, events[0] == (Ev::Prune { snap, plan, clear }), n <= SLOTS,
        ({
            let s = run(init_ap(kernel, boot), before);
            let p = prune_prefix(s, plan, clear, n);
            &&& enabled(s, events[0], kernel)
            &&& p.cached.contains(r)
            &&& !p.ovf
        }),
        forall|i: int| 0 <= i < SLOTS ==> {
            let k = #[trigger] cut(i);
            let s = run(init_ap(kernel, boot), before);
            &&& 0 <= k <= events.len()
            &&& k == 0 ==> writes(i) is Some && n <= writes(i)->Some_0
            &&& valid(s, events.take(k), kernel)
            &&& observed_miss(s, events, k, writes(i), i, r, kernel)
        },
    ensures ({
        let s = run(init_ap(kernel, boot), before);
        exists|j: int, k: int| 0 <= j < SLOTS && s.slots[j] == r && 1 < k < events.len()
            && (k < #[trigger] cut(j) || (k == cut(j) && writes(j) is Some && j < writes(j)->Some_0))
            && #[trigger] events[k] is Prune
            && run(s, events.take(k)).cur != r && run(s, events.take(k)).last != r
            && exists|d: int| 0 < d < k && (#[trigger] events[d] is Load || events[d] is RawLoad)
                && run(s, events.take(d)).cur == r && step(run(s, events.take(d)), events[d]).cur != r
    }),
{
    let s = run(init_ap(kernel, boot), before);
    lemma_cached_roots_advertised(kernel, boot, before);
    lemma_prune_prefix(s, snap, plan, clear, kernel, n);
    assert(s.cur == r);
    assert(!s.ovf);
    lemma_split_scan(kernel, boot, before, events, cut, writes, r);
    let (j,k) = choose|j: int, k: int| 0 <= j < SLOTS && s.slots[j] == r && 0 <= k < events.len()
        && (k < #[trigger] cut(j) || (k == cut(j) && writes(j) is Some && j < writes(j)->Some_0))
        && #[trigger] events[k] is Prune
        && run(s, events.take(k)).cur != r && run(s, events.take(k)).last != r;
    let pre = events.take(k);
    lemma_departure(s, pre, r);
    let d = choose|d: int| 0 <= d < pre.len() && (#[trigger] pre[d] is Load || pre[d] is RawLoad)
        && run(s, pre.take(d)).cur == r && step(run(s, pre.take(d)), pre[d]).cur != r;
    assert(events[d] == pre[d]);
    assert(d > 0);
    assert(events.take(d) =~= pre.take(d));
}

/// Follow the first re-entry after retirement. A note alone is not a
/// refill, and neither a KPTI partner switch nor a raw kernel load can
/// reintroduce a missing tenant. The witness is advertised *before* Load.
proof fn lemma_refill_origin(s: Cpu, xs: Seq<Ev>, kernel: u64, r: u64)
    requires inv(s, kernel), valid(s, xs, kernel), tracked(r, kernel),
        !s.cached.contains(r), s.last != r,
    ensures
        inv(run(s, xs), kernel),
        run(s, xs).last == r ==> exists|b: int| 0 <= b < xs.len() && #[trigger] xs[b] == Ev::Begin(r),
        run(s, xs).cached.contains(r) ==> exists|b: int, l: int| 0 <= b < l < xs.len()
            && #[trigger] xs[b] == Ev::Begin(r) && #[trigger] xs[l] is Load
            && run(s, xs.take(l)).pc == Pc::Done(r) && adv(run(s, xs.take(l)), r)
            && !run(s, xs.take(l)).cached.contains(r),
    decreases xs.len(),
{
    if xs.len() == 0 { return; }
    let pre = xs.drop_last();
    let t = run(s, pre);
    let e = xs.last();
    let i = xs.len() - 1;
    lemma_refill_origin(s, pre, kernel, r);
    lemma_step(t, e, kernel);
    assert(xs.take(i) =~= pre);
    assert(xs[i] == e);
    if t.last == r {
        let b = choose|b: int| 0 <= b < pre.len() && #[trigger] pre[b] == Ev::Begin(r);
        assert(xs[b] == Ev::Begin(r));
    } else if step(t, e).last == r {
        assert(xs[i] == Ev::Begin(r));
    }
    if t.cached.contains(r) {
        let (b,l) = choose|b: int, l: int| 0 <= b < l < pre.len()
            && #[trigger] pre[b] == Ev::Begin(r) && #[trigger] pre[l] is Load
            && run(s, pre.take(l)).pc == Pc::Done(r) && adv(run(s, pre.take(l)), r)
            && !run(s, pre.take(l)).cached.contains(r);
        assert(xs[b] == pre[b] && xs[l] == pre[l]);
        assert(xs.take(l) =~= pre.take(l));
    } else if step(t, e).cached.contains(r) {
        assert(e is Load);
        assert(t.pc == Pc::Done(r));
        assert(adv(t, r));
        let b = choose|b: int| 0 <= b < pre.len() && #[trigger] pre[b] == Ev::Begin(r);
        assert(xs[b] == Ev::Begin(r));
    }
}

pub proof fn lemma_recache_after_prune(s: Cpu, e: Ev, xs: Seq<Ev>, kernel: u64, r: u64)
    requires inv(s, kernel), tracked(r, kernel), e is Prune, enabled(s, e, kernel),
        s.cur != r, s.last != r, valid(step(s, e), xs, kernel),
    ensures ({
        let t = step(s, e);
        !t.cached.contains(r) && (run(t, xs).cached.contains(r) ==>
            exists|b: int, l: int| 0 <= b < l < xs.len()
                && #[trigger] xs[b] == Ev::Begin(r) && #[trigger] xs[l] is Load
                && run(t, xs.take(l)).pc == Pc::Done(r) && adv(run(t, xs.take(l)), r)
                && !run(t, xs.take(l)).cached.contains(r))
    }),
{
    lemma_step(s, e, kernel);
    lemma_refill_origin(step(s, e), xs, kernel, r);
}

/// Split at the retirement event itself, without a separately supplied
/// suffix or an assumed invariant at the cut.
proof fn lemma_trace_cut(s: Cpu, xs: Seq<Ev>, k: int, kernel: u64)
    requires inv(s, kernel), valid(s, xs, kernel), 0 <= k < xs.len(),
    ensures ({
        let t = run(s, xs.take(k));
        let u = step(t, xs[k]);
        &&& valid(s, xs.take(k), kernel)
        &&& inv(t, kernel)
        &&& enabled(t, xs[k], kernel)
        &&& valid(u, xs.skip(k+1), kernel)
        &&& run(u, xs.skip(k+1)) == run(s, xs)
    }),
    decreases xs.len(),
{
    let pre = xs.drop_last();
    if k == pre.len() {
        assert(xs.take(k) =~= pre);
        let tail = xs.skip(k+1);
        assert(tail.len() == 0);
        lemma_run_invariant(s, pre, kernel);
    } else {
        lemma_trace_cut(s, pre, k, kernel);
        assert(xs.take(k) =~= pre.take(k));
        assert(xs.skip(k+1).drop_last() =~= pre.skip(k+1));
        assert(xs.skip(k+1).last() == xs.last());
    }
}

proof fn lemma_run_invariant(s: Cpu, xs: Seq<Ev>, kernel: u64)
    requires inv(s, kernel), valid(s, xs, kernel),
    ensures inv(run(s, xs), kernel),
    decreases xs.len(),
{
    if xs.len() > 0 {
        lemma_run_invariant(s, xs.drop_last(), kernel);
        lemma_step(run(s, xs.drop_last()), xs.last(), kernel);
    }
}

/// Apply at any retirement witness from a negative scan. If the root is
/// cached at the end, a new note and load follow that very retirement.
pub proof fn lemma_recache_in_trace(s: Cpu, xs: Seq<Ev>, k: int, kernel: u64, r: u64)
    requires inv(s, kernel), valid(s, xs, kernel), tracked(r, kernel),
        0 <= k < xs.len(), xs[k] is Prune,
        run(s, xs.take(k)).cur != r, run(s, xs.take(k)).last != r,
        run(s, xs).cached.contains(r),
    ensures exists|b: int, l: int| k < b < l < xs.len()
        && #[trigger] xs[b] == Ev::Begin(r) && #[trigger] xs[l] is Load
        && run(s, xs.take(l)).pc == Pc::Done(r) && adv(run(s, xs.take(l)), r)
        && !run(s, xs.take(l)).cached.contains(r),
{
    lemma_trace_cut(s, xs, k, kernel);
    let t = run(s, xs.take(k));
    let u = step(t, xs[k]);
    let tail = xs.skip(k+1);
    lemma_recache_after_prune(t, xs[k], tail, kernel, r);
    let (b,l) = choose|b: int, l: int| 0 <= b < l < tail.len()
        && #[trigger] tail[b] == Ev::Begin(r) && #[trigger] tail[l] is Load
        && run(u, tail.take(l)).pc == Pc::Done(r) && adv(run(u, tail.take(l)), r)
        && !run(u, tail.take(l)).cached.contains(r);
    let j = k + 1 + l;
    assert(xs[k+1+b] == Ev::Begin(r));
    assert(xs[j] is Load);
    lemma_trace_cut(s, xs, j, kernel);
    assert(xs.take(j).take(k) =~= xs.take(k));
    assert(xs.take(j).skip(k+1) =~= tail.take(l));
    lemma_trace_cut(s, xs.take(j), k, kernel);
    assert(run(s, xs.take(j)) == run(u, tail.take(l)));
}

/// If the target was cached both at overflow sampling and at the end of
/// a negative scan history, it did not survive continuously. A retiring
/// prune precedes a fresh note and load on the same owner timeline.
pub proof fn lemma_scan_reentry(kernel: u64, boot: u64, before: Seq<Ev>, xs: Seq<Ev>,
    cut: spec_fn(int) -> int, writes: spec_fn(int) -> Option<nat>, r: u64)
    requires
        valid(init_ap(kernel, boot), before, kernel), tracked(r, kernel), r != boot,
        ({
            let s = run(init_ap(kernel, boot), before);
            &&& s.cached.contains(r) && !s.ovf
            &&& valid(s, xs, kernel) && run(s, xs).cached.contains(r)
            &&& forall|i: int| 0 <= i < SLOTS ==> {
                let n = #[trigger] cut(i);
                &&& 0 <= n <= xs.len()
                &&& observed_miss(s, xs, n, writes(i), i, r, kernel)
            }
        }),
    ensures ({
        let s = run(init_ap(kernel, boot), before);
        exists|j: int, k: int, b: int, l: int| 0 <= j < SLOTS && s.slots[j] == r
            && 0 <= k < b < l < xs.len() && k <= #[trigger] cut(j)
            && #[trigger] xs[k] is Prune && #[trigger] xs[b] == Ev::Begin(r) && #[trigger] xs[l] is Load
            && adv(run(s, xs.take(l)), r) && !run(s, xs.take(l)).cached.contains(r)
    }),
{
    lemma_cached_roots_advertised(kernel, boot, before);
    let s = run(init_ap(kernel, boot), before);
    assert forall|i: int| 0 <= i < SLOTS implies valid(s, xs.take(#[trigger] cut(i)), kernel) by {
        if cut(i) < xs.len() { lemma_trace_cut(s, xs, cut(i), kernel); }
        else { assert(xs.take(cut(i)) =~= xs); }
    }
    lemma_split_scan(kernel, boot, before, xs, cut, writes, r);
    let (j,k) = choose|j: int, k: int| 0 <= j < SLOTS && s.slots[j] == r && 0 <= k < xs.len()
        && (k < #[trigger] cut(j) || (k == cut(j) && writes(j) is Some && j < writes(j)->Some_0))
        && #[trigger] xs[k] is Prune
        && run(s, xs.take(k)).cur != r && run(s, xs.take(k)).last != r;
    lemma_recache_in_trace(s, xs, k, kernel, r);
}

} // verus!
