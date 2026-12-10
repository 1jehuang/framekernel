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
//!   meets it is audited, not machine-checked. The KPTI kernel/user partner
//!   switches in `trap.rs`/`syscall.rs` entry assembly and the AP trampoline
//!   in `smp.rs` are NOT modeled;
//! - `Prune`: a full flush of every PCID, then any slot writes and overflow
//!   clear satisfying exactly the Verus-proved postcondition of
//!   `rootset_plan::prune_plan` on the current slots, `cur` and `last`.
//!
//! Proved: every root that this CPU may cache (loaded since its last full
//! flush, except 0 and the kernel root) is advertised: the overflow flag is
//! set or some slot holds it. A remote `may_hold` over a stable slot or the
//! flag therefore targets this CPU (`rootset_plan::may_hold`), and the Kani
//! torn-scan harness covers a scan concurrent with a prune.
//!
//! Not covered: the entry-assembly and trampoline CR3 writes above, the
//! claim that a full flush empties every PCID (hardware), sequential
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
}

pub open spec fn adv(s: Cpu, r: u64) -> bool {
    s.ovf || exists|i: int| 0 <= i < SLOTS && s.slots[i] == r
}

pub open spec fn tracked(r: u64, kernel: u64) -> bool { r != 0 && r != kernel }

pub open spec fn inv(s: Cpu, kernel: u64) -> bool {
    &&& s.slots.len() == SLOTS
    &&& s.cached.contains(s.cur)
    &&& forall|r: u64| #[trigger] s.cached.contains(r) && tracked(r, kernel) ==> adv(s, r)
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
            Cpu { cur: r, cached: s.cached.insert(r), pc: Pc::Idle, ..s }
        },
        Ev::RawLoad(r) => Cpu { cur: r, cached: s.cached.insert(r), ..s },
        Ev::Prune { snap, plan, clear } => Cpu {
            slots: Seq::new(SLOTS as nat, |i: int| applied(snap, plan, i)),
            ovf: if clear { false } else { s.ovf },
            cached: Set::empty().insert(s.cur),
            ..s
        },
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
                    implies adv(t, r) by {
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
                implies adv(t, r) by {
                assert(r == s.cur);
                lemma_prune_keeps(s, snap, plan, clear, kernel, r);
            }
            match s.pc {
                Pc::Idle => {}
                Pc::Begun(r) => {}
                Pc::Done(r) => { lemma_prune_keeps(s, snap, plan, clear, kernel, r); }
            }
        }
    }
}

/// Boot: CPU running on the kernel root, empty set.
pub open spec fn init(kernel: u64) -> Cpu {
    Cpu {
        slots: Seq::new(SLOTS as nat, |i: int| 0u64), ovf: false, last: 0,
        cur: kernel, cached: Set::empty().insert(kernel), pc: Pc::Idle,
    }
}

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

/// K-c publication refinement: on every permitted trace, every root this
/// CPU may cache is advertised to remote shootdown initiators.
pub proof fn lemma_cached_roots_advertised(kernel: u64, evs: Seq<Ev>)
    requires valid(init(kernel), evs, kernel),
    ensures
        inv(run(init(kernel), evs), kernel),
        forall|r: u64| #[trigger] run(init(kernel), evs).cached.contains(r) && tracked(r, kernel)
            ==> adv(run(init(kernel), evs), r),
    decreases evs.len(),
{
    if evs.len() > 0 {
        lemma_cached_roots_advertised(kernel, evs.drop_last());
        lemma_step(run(init(kernel), evs.drop_last()), evs.last(), kernel);
    }
}

} // verus!
