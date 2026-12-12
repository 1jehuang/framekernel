//! Verus composition proof: GS/KERNEL_GS_BASE, CR3 and privilege level are
//! restored exactly on every exit, under **arbitrary nesting** of interrupts
//! (maskable IRQs/exceptions through `kpti_enter`/`kpti_iretq` and NMIs
//! through the paranoid `isr_nmi` stub) landing at **any instruction
//! boundary** of the syscall and interrupt entry/exit stubs.
//!
//! `scripts/verify-entry-asm.py` checks each linked stub against its own
//! entry/exit contract in isolation (39 contracts, 665 symbolic paths). It
//! does not compose them: an NMI between `syscall` and `swapgs`, or between
//! the exit `mov cr3` and `sysretq`, sees a half-switched CPU, and a nested
//! handler could leave GS swapped for the outer one. This file proves the
//! composition, by structural induction over a tree of nested events:
//!
//! - Model state `Cpu`: `gs` (IA32_GS_BASE), `kgs` (IA32_KERNEL_GS_BASE),
//!   `cr3`, `ring3`. `Cfg`: the entry-slot range `[lo, lo + bytes)`, this
//!   CPU's slot, the kernel/user roots, and whether KPTI is on.
//! - Step functions mirror the asm in instruction order: `syscall_point(k)`
//!   for each boundary of `syscall_entry` (k = 0 after `syscall`, 1 after
//!   `swapgs`, 2 after `mov cr3` = body, 3 after exit `mov cr3`, 4 after
//!   exit `swapgs`), `irq_enter`/`irq_exit` for `kpti_enter` + CS-gated
//!   `swapgs` and their reverse, and `nmi_enter`/`nmi_exit` for
//!   `kpti_paranoid_enter` + the MSR-decided `swapgs` via the production
//!   `privilege::paranoid_needs_swapgs`.
//! - A maskable interrupt is delivered only where IF = 1: Ring 3 and handler
//!   or syscall bodies. The stub windows run with IF = 0 (IDT interrupt
//!   gates, SYSCALL_FMASK; checked by verify-entry-asm), so an `Irq` event
//!   there is not delivered (the hardware holds it pending). An NMI may land
//!   at every point, including inside other handlers' stub windows.
//!
//! Proved (`lemma_run_transparent`, `lemma_syscall_any_nesting`): from any
//! coherent state (exactly one of GS/KERNEL_GS is this CPU's slot, the other
//! an admitted user GS; CR3 is the kernel or user root), any event tree
//! leaves (gs, kgs, cr3, ring3) exactly as it found it, never takes the
//! KPTI fatal path, and every handler body starts with GS = this CPU's slot,
//! CR3 = kernel root and Ring 0. A whole syscall with any event tree at each
//! of its five boundaries returns to the same user state.
//!
//! Trusted: x86 `swapgs`/`syscall`/`sysret`/`iretq` and IDT gate semantics;
//! the stubs' instruction order (bound by host tests and verify-entry-asm,
//! not by this file); NMIs being blocked until the NMI's own `iretq` (no
//! exception inside `isr_nmi`, which touches no user memory); that handler
//! bodies themselves do not write GS/CR3 except through these stubs.
#![cfg(verus_keep_ghost)]
#![allow(unused)]

use crate::privilege::{is_user_gs_base, paranoid_needs_swapgs};
use crate::uaccess::USER_MAX;
use vstd::prelude::*;

verus! {

/// CR3 bit 11: set on every KPTI user root (`kpti_enter`'s test).
pub const USER_ROOT_BIT: u64 = 0x800;

#[derive(PartialEq, Eq, Clone, Copy)]
pub struct Cpu {
    pub gs: u64,
    pub kgs: u64,
    pub cr3: u64,
    pub ring3: bool,
}

pub struct Cfg {
    pub lo: u64,
    pub bytes: u64,
    /// This CPU's entry slot: its kernel GS.base.
    pub slot: u64,
    pub kcr3: u64,
    pub ucr3: u64,
    pub kpti: bool,
}

pub open spec fn cfg_ok(c: Cfg) -> bool {
    &&& c.lo + c.bytes <= u64::MAX
    &&& c.lo <= c.slot < c.lo + c.bytes
    &&& c.kcr3 & USER_ROOT_BIT == 0
    &&& c.kcr3 != 0
    &&& if c.kpti { c.ucr3 & USER_ROOT_BIT != 0 } else { c.ucr3 == c.kcr3 }
}

/// Value the stubs read from the slot block for the kernel root (0 = no
/// KPTI: skip the write).
pub open spec fn kslot(c: Cfg) -> u64 {
    if c.kpti { c.kcr3 } else { 0 }
}

pub open spec fn uslot(c: Cfg) -> u64 {
    if c.kpti { c.ucr3 } else { 0 }
}

/// `privilege::paranoid_needs_swapgs`'s verified result (bound below by
/// `nmi_swap_decision`, which calls the production function).
pub open spec fn needs_swap(c: Cfg, gs: u64) -> bool {
    !(c.lo <= gs && gs < c.lo + c.bytes)
}

/// `privilege::is_user_gs_base`'s verified result (bound below by
/// `admit_user_gs`): what `arch_prctl(ARCH_SET_GS)` admits.
pub open spec fn user_gs(c: Cfg, v: u64) -> bool {
    v < USER_MAX && needs_swap(c, v)
}

/// The exact production decision `isr_nmi` mirrors.
pub fn nmi_swap_decision(gs: u64, lo: u64, bytes: u64) -> (r: bool)
    requires lo + bytes <= u64::MAX,
    ensures forall|c: Cfg| c.lo == lo && c.bytes == bytes ==> r == needs_swap(c, gs),
{
    paranoid_needs_swapgs(gs, lo, bytes)
}

/// The exact production admission of a user GS base.
pub fn admit_user_gs(v: u64, lo: u64, bytes: u64) -> (r: bool)
    requires lo + bytes <= u64::MAX,
    ensures forall|c: Cfg| c.lo == lo && c.bytes == bytes ==> r == user_gs(c, v),
{
    is_user_gs_base(v, lo, bytes)
}

/// Exactly one of GS/KERNEL_GS is this CPU's slot, the other an admitted
/// user GS; CR3 is one of this task's two roots.
pub open spec fn coherent(c: Cfg, s: Cpu) -> bool {
    &&& ((s.gs == c.slot && user_gs(c, s.kgs)) || (s.kgs == c.slot && user_gs(c, s.gs)))
    &&& (s.cr3 == c.kcr3 || s.cr3 == c.ucr3)
}

pub open spec fn user_mode(c: Cfg, s: Cpu) -> bool {
    s.ring3 && s.kgs == c.slot && user_gs(c, s.gs) && s.cr3 == c.ucr3
}

pub open spec fn kernel_mode(c: Cfg, s: Cpu) -> bool {
    !s.ring3 && s.gs == c.slot && user_gs(c, s.kgs) && s.cr3 == c.kcr3
}

/// IF = 1 exactly at user mode and at kernel bodies.
pub open spec fn irq_open(c: Cfg, s: Cpu) -> bool {
    user_mode(c, s) || kernel_mode(c, s)
}

pub open spec fn swapgs(s: Cpu) -> Cpu {
    Cpu { gs: s.kgs, kgs: s.gs, ..s }
}

pub open spec fn write_cr3_if(s: Cpu, v: u64) -> Cpu {
    if v != 0 { Cpu { cr3: v, ..s } } else { s }
}

/// `kpti_enter` then `test [rsp+cs],3; jz; swapgs` (normal IDT stub).
/// `None`: `rk_kpti_ring0_fatal` (Ring 0 with a user root live).
pub open spec fn irq_enter(c: Cfg, s: Cpu) -> Option<Cpu> {
    let h = Cpu { ring3: false, ..s };
    if s.ring3 {
        Some(swapgs(write_cr3_if(h, kslot(c))))
    } else if s.cr3 & USER_ROOT_BIT != 0 {
        None
    } else {
        Some(h)
    }
}

/// CS-gated `swapgs`, then `kpti_iretq` (CR3 from the slot iff to Ring 3).
pub open spec fn irq_exit(c: Cfg, b: Cpu, from_ring3: bool) -> Cpu {
    if from_ring3 {
        Cpu { ring3: true, ..write_cr3_if(swapgs(b), uslot(c)) }
    } else {
        Cpu { ring3: false, ..b }
    }
}

/// What `kpti_paranoid_enter` + `isr_nmi` keep in the IST frame.
pub struct Saved {
    pub swapped: bool,
    pub restore_cr3: u64,
    pub ring3: bool,
}

/// `kpti_paranoid_enter` (CR3 has bit 11: must equal the published user
/// root, else fatal; then switch to the kernel root and record the user
/// root), then `rdmsr GS_BASE` and `swapgs` iff outside the slot range.
pub open spec fn nmi_enter(c: Cfg, s: Cpu) -> Option<(Cpu, Saved)> {
    if s.cr3 & USER_ROOT_BIT != 0 && s.cr3 != uslot(c) {
        None
    } else {
        let restore = if s.cr3 & USER_ROOT_BIT != 0 { uslot(c) } else { 0 };
        let s1 = if s.cr3 & USER_ROOT_BIT != 0 {
            Cpu { ring3: false, ..write_cr3_if(s, kslot(c)) }
        } else {
            Cpu { ring3: false, ..s }
        };
        let sw = needs_swap(c, s1.gs);
        let s2 = if sw { swapgs(s1) } else { s1 };
        Some((s2, Saved { swapped: sw, restore_cr3: restore, ring3: s.ring3 }))
    }
}

/// `test ebx,ebx; jz; swapgs`, then `kpti_paranoid_iretq`.
pub open spec fn nmi_exit(b: Cpu, sv: Saved) -> Cpu {
    let s1 = if sv.swapped { swapgs(b) } else { b };
    Cpu { ring3: sv.ring3, ..write_cr3_if(s1, sv.restore_cr3) }
}

/// Nested events at one instruction boundary: each interrupt has a handler
/// body (itself any event tree, run at the body's boundary) and the events
/// that follow it at the same boundary.
pub enum Ev {
    Done,
    Irq { body: Box<Ev>, then: Box<Ev> },
    Nmi { body: Box<Ev>, then: Box<Ev> },
}

/// Run an event tree from `s`. `None`: the fatal path was taken, or a
/// handler body would have started outside kernel mode (failure).
pub open spec fn run(c: Cfg, s: Cpu, e: Ev) -> Option<Cpu>
    decreases e,
{
    match e {
        Ev::Done => Some(s),
        Ev::Irq { body, then } => {
            if !irq_open(c, s) {
                run(c, s, *then)  // IF = 0: not delivered here
            } else {
                match irq_enter(c, s) {
                    None => None,
                    Some(b) => if !kernel_mode(c, b) {
                        None
                    } else {
                        match run(c, b, *body) {
                            None => None,
                            Some(b2) => run(c, irq_exit(c, b2, s.ring3), *then),
                        }
                    },
                }
            }
        },
        Ev::Nmi { body, then } => {
            match nmi_enter(c, s) {
                None => None,
                Some((b, sv)) => if !kernel_mode(c, b) {
                    None
                } else {
                    match run(c, b, *body) {
                        None => None,
                        Some(b2) => run(c, nmi_exit(b2, sv), *then),
                    }
                },
            }
        },
    }
}

proof fn lemma_bits(c: Cfg)
    requires cfg_ok(c),
    ensures
        c.kcr3 & USER_ROOT_BIT == 0,
        c.ucr3 & USER_ROOT_BIT != 0 <==> c.kpti,
        c.ucr3 != 0,
{
    let u = c.ucr3;
    assert(u & 0x800u64 != 0 ==> u != 0) by (bit_vector);
}

/// A user GS never lies in the slot range, and the slot always does.
proof fn lemma_gs_classes(c: Cfg, v: u64)
    requires cfg_ok(c),
    ensures
        user_gs(c, v) ==> needs_swap(c, v),
        !needs_swap(c, c.slot),
{
}

/// A stale or foreign tagged root must fail before any NMI body runs.
/// Unlike transparency, this cannot assume coherence: the interrupted CR3
/// may belong to another task, even in a Ring 0 stub window.
pub proof fn lemma_nmi_rejects_foreign_root(c: Cfg, s: Cpu, body: Ev, then: Ev)
    requires
        cfg_ok(c),
        s.cr3 & USER_ROOT_BIT != 0,
        s.cr3 != c.ucr3,
    ensures
        nmi_enter(c, s).is_none(),
        run(c, s, Ev::Nmi { body: Box::new(body), then: Box::new(then) }).is_none(),
{
    let root = s.cr3;
    assert(root & 0x800u64 != 0 ==> root != 0) by (bit_vector);
}

/// One NMI at any coherent point: its body starts in kernel mode, and a
/// body that preserves the state is undone exactly by the exit.
pub proof fn lemma_nmi_transparent(c: Cfg, s: Cpu)
    requires cfg_ok(c), coherent(c, s),
    ensures
        nmi_enter(c, s).is_some(),
        kernel_mode(c, nmi_enter(c, s).unwrap().0),
        nmi_exit(nmi_enter(c, s).unwrap().0, nmi_enter(c, s).unwrap().1) == s,
{
    lemma_bits(c);
    lemma_gs_classes(c, s.gs);
    lemma_gs_classes(c, s.kgs);
}

/// One maskable interrupt where IF = 1: same, with the CS-gated stub.
pub proof fn lemma_irq_transparent(c: Cfg, s: Cpu)
    requires cfg_ok(c), irq_open(c, s),
    ensures
        irq_enter(c, s).is_some(),
        kernel_mode(c, irq_enter(c, s).unwrap()),
        irq_exit(c, irq_enter(c, s).unwrap(), s.ring3) == s,
{
    lemma_bits(c);
    let r = irq_exit(c, irq_enter(c, s).unwrap(), s.ring3);
    assert(r.gs == s.gs);
    assert(r.kgs == s.kgs);
    assert(r.cr3 == s.cr3);
    assert(r.ring3 == s.ring3);
}

pub proof fn lemma_open_coherent(c: Cfg, s: Cpu)
    requires irq_open(c, s),
    ensures coherent(c, s),
{
}

/// Any event tree from any coherent point: no fatal path, every body in
/// kernel mode, and the state is restored exactly.
pub proof fn lemma_run_transparent(c: Cfg, s: Cpu, e: Ev)
    requires cfg_ok(c), coherent(c, s),
    ensures run(c, s, e) == Some(s),
    decreases e,
{
    match e {
        Ev::Done => {},
        Ev::Irq { body, then } => {
            if irq_open(c, s) {
                lemma_irq_transparent(c, s);
                let b = irq_enter(c, s).unwrap();
                lemma_run_transparent(c, b, *body);
            }
            lemma_run_transparent(c, s, *then);
        },
        Ev::Nmi { body, then } => {
            lemma_nmi_transparent(c, s);
            let b = nmi_enter(c, s).unwrap().0;
            lemma_run_transparent(c, b, *body);
            lemma_run_transparent(c, s, *then);
        },
    }
}

/// `syscall_entry` boundaries from user state `u` (k = 0..4); k = 2 is the
/// body (IF re-enabled by the dispatcher where it allows it).
pub open spec fn syscall_point(c: Cfg, u: Cpu, k: int) -> Cpu {
    let s0 = Cpu { ring3: false, ..u };
    if k == 0 { s0 }
    else if k == 1 { swapgs(s0) }
    else if k == 2 { write_cr3_if(swapgs(s0), kslot(c)) }
    else if k == 3 { write_cr3_if(write_cr3_if(swapgs(s0), kslot(c)), uslot(c)) }
    else { swapgs(write_cr3_if(write_cr3_if(swapgs(s0), kslot(c)), uslot(c))) }
}

/// Every boundary of the syscall path is coherent (so an NMI may land at
/// each), the body is kernel mode, and `sysretq` after point 4 is `u`.
pub proof fn lemma_syscall_points(c: Cfg, u: Cpu, k: int)
    requires cfg_ok(c), user_mode(c, u), 0 <= k <= 4,
    ensures
        coherent(c, syscall_point(c, u, k)),
        kernel_mode(c, syscall_point(c, u, 2)),
        (Cpu { ring3: true, ..syscall_point(c, u, 4) }) == u,
{
    lemma_bits(c);
}

/// A whole syscall with an arbitrary nested event tree at each of its five
/// boundaries returns to exactly the user state it came from.
pub proof fn lemma_syscall_any_nesting(c: Cfg, u: Cpu, evs: Seq<Ev>)
    requires cfg_ok(c), user_mode(c, u), evs.len() == 5,
    ensures
        forall|k: int| 0 <= k < 5 ==> run(c, syscall_point(c, u, k), #[trigger] evs[k])
            == Some(syscall_point(c, u, k)),
        (Cpu { ring3: true, ..syscall_point(c, u, 4) }) == u,
{
    assert forall|k: int| 0 <= k < 5 implies run(c, syscall_point(c, u, k), #[trigger] evs[k])
        == Some(syscall_point(c, u, k)) by {
        lemma_syscall_points(c, u, k);
        lemma_run_transparent(c, syscall_point(c, u, k), evs[k]);
    }
    lemma_syscall_points(c, u, 4);
}

/// Ring 3 itself: any event tree (IRQs, NMIs, nested) returns to `u`.
pub proof fn lemma_user_any_nesting(c: Cfg, u: Cpu, e: Ev)
    requires cfg_ok(c), user_mode(c, u),
    ensures run(c, u, e) == Some(u),
{
    lemma_run_transparent(c, u, e);
}

} // verus!
