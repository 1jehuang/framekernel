//! Core-scheduling ownership word: the pure transitions behind
//! [`crate::percpu::ring3_gate`] / [`crate::percpu::ring3_exit`].
//!
//! This exact file is compiled by rustc into `hal` (included from
//! `percpu.rs`) and verified by Verus (`scripts/verify-verus.sh`, crate root
//! `crates/hal/verus/coresched.rs`). Specs and proofs are attached with
//! `cfg_attr(verus_keep_ghost, ...)` and `verus!` blocks under
//! `cfg(verus_keep_ghost)`; a normal build sees plain Rust.
//!
//! One word per physical core: `owner * HOLDERS + holders`. Every CPU running
//! Ring 3 (or kernel work on its behalf) holds one claim naming its tenant.
//! The word changes only by CAS through [`core_claim`] / [`core_release`], so
//! any concurrent execution is some sequence of these atomic transitions.
//!
//! Proved (Verus, unbounded): `inv(word, held)` (holder count equals the
//! number of claim-holding CPUs, and every holder's tenant is the word's
//! owner) is established by the free word and preserved by every claim and
//! release by any CPU, for any number of CPUs and any number of steps
//! (`lemma_claim_preserves`, `lemma_release_preserves`). Hence
//! `lemma_no_two_tenants`: two CPUs of one core never hold claims for
//! different tenants at the same time.
//!
//! Whole system (Verus, unbounded, `lemma_no_cross_tenant_smt`): any finite
//! number of CPUs on any SMT topology (`core_slot` map), each running the
//! dispatch machine `Kern -> Rel -> Claim (spin) -> Fence -> Ready -> User`
//! with `Trap` (syscall, fault, timer preemption, IPI, NMI) and `Exit`
//! (outermost `ring3_exit`: task exit, idle, thread lease end), every step of
//! every CPU interleaved with every other. Each CPU gates for its own tenant,
//! so any number of tenants run concurrently on different cores. The word
//! and fence steps are the specs of the exec fns `percpu::gate_for` /
//! `ring3_exit` actually call (`gate_begin`, `gate_word_step` per CAS,
//! `gate_fenced`, `gate_ready`, built on `gate_plan`, `core_claim`,
//! `core_release`, `mitigation_policy::switch_actions`), so the step order
//! is proved, not trusted. From boot, in every
//! reachable state: two SMT siblings both in Ring 3 run the same tenant, a
//! CPU in Ring 3 holds its core for and was fenced for that tenant, and
//! every Ring 3 entry starts with the boot policy's IBPB/VERW/L1D-covered
//! structures holding only the entering tenant's residue
//! (`lemma_enter_fenced`).
//!
//! Invariant every dispatch path (incl. thread leases) must keep: Ring 3 is
//! entered only with a `Gated` token minted by `gate_for` on that CPU since
//! it last left Ring 3; `HELD`/`CORE_WORD` change only inside `gate_for` /
//! `ring3_exit`; the gate runs with IRQs off (its steps never nest on one
//! CPU); a CPU that stops running a tenant's user context for good (idle,
//! lease end) calls the outermost `ring3_exit`; the scheduler names the
//! dispatched task's tenant (`percpu::set_cpu_tenant`) before the gate.
//! Trusted, not proved: the CAS is atomic, `verify-ring3-gate.py`
//! (structural) for "every entry is gated" and "the token is minted only
//! after `gate_fenced` reached Ready", and dispatch calling `set_cpu_tenant`.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Holder-count radix of an ownership word.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const HOLDERS: u64 = 0x1_0000;
/// Largest tenant id a word can name (`owner * HOLDERS` must fit).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_TENANT: u64 = 0xffff_ffff_ffff;
/// No tenant (kernel-only / idle); never admitted to a core.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const NO_TENANT: u64 = 0;

#[cfg(verus_keep_ghost)]
verus! {

pub open spec fn holders(w: u64) -> int { (w % HOLDERS) as int }

/// Spec of [`core_claim`] (the exec fn ensures it returns exactly this).
pub open spec fn claim_spec(w: u64, t: u64) -> Option<u64> {
    if t == NO_TENANT || t > MAX_TENANT { None }
    else if w % HOLDERS == 0 { Some((t * HOLDERS + 1) as u64) }
    else if w / HOLDERS == t && w % HOLDERS < HOLDERS - 1 { Some((w + 1) as u64) }
    else { None }
}

/// Spec of [`core_release`].
pub open spec fn release_spec(w: u64) -> u64 {
    if w % HOLDERS <= 1 { 0 } else { (w - 1) as u64 }
}
pub open spec fn owner_of(w: u64) -> u64 { (w / HOLDERS) as u64 }

/// The protocol invariant over one core: `held` maps each claim-holding CPU
/// to the tenant it holds the core for (finite: CPUs are finite).
pub open spec fn inv(w: u64, held: Map<int, u64>) -> bool {
    &&& held.dom().finite()
    &&& holders(w) == held.dom().len()
    &&& forall|c: int| #[trigger] held.contains_key(c) ==> held[c] == owner_of(w) && held[c] != NO_TENANT
    &&& owner_of(w) <= MAX_TENANT
}

pub proof fn lemma_free_word()
    ensures inv(0, Map::<int, u64>::empty()),
{
}

/// A CPU that holds no claim claims for `t`: if admitted, the invariant holds
/// with that CPU added.
pub proof fn lemma_claim_preserves(w: u64, held: Map<int, u64>, c: int, t: u64)
    requires inv(w, held), !held.contains_key(c),
    ensures
        claim_spec(w, t) matches Some(w2) ==> inv(w2, held.insert(c, t)),
{
    if let Some(w2) = claim_spec(w, t) {
        assert(t != NO_TENANT && t <= MAX_TENANT);
        if w % HOLDERS == 0 {
            assert(held.dom().len() == 0);
            assert(held.dom() =~= Set::empty());
                        assert(((t * 65536 + 1) as u64) % 65536 == 1 && ((t * 65536 + 1) as u64) / 65536 == t
                && t * 65536 + 1 <= 0xffff_ffff_ffff_ffffu64) by (bit_vector)
                requires t <= 0xffff_ffff_ffffu64;
            assert(held.insert(c, t).dom() =~= set![c]);
        } else {
            assert(w / HOLDERS == t);
            assert(((w + 1) as u64) % 65536 == w % 65536 + 1 && ((w + 1) as u64) / 65536 == w / 65536
                && w < 0xffff_ffff_ffff_ffffu64) by (bit_vector)
                requires w % 65536 < 65535;
            assert(held.insert(c, t).dom() =~= held.dom().insert(c));
        }
    }
}

/// A CPU holding a claim releases it: the invariant holds with it removed.
pub proof fn lemma_release_preserves(w: u64, held: Map<int, u64>, c: int)
    requires inv(w, held), held.contains_key(c),
    ensures inv(release_spec(w), held.remove(c)),
{
    assert(held.remove(c).dom() =~= held.dom().remove(c));
    if w % HOLDERS <= 1 {
        assert(held.dom().len() == 1);
        assert(held.remove(c).dom().len() == 0);
    } else {
        assert(((w - 1) as u64) % 65536 == w % 65536 - 1 && ((w - 1) as u64) / 65536 == w / 65536) by (bit_vector)
            requires w % 65536 >= 2;
    }
}

/// The core-scheduling guarantee, in any reachable state.
pub proof fn lemma_no_two_tenants(w: u64, held: Map<int, u64>, a: int, b: int)
    requires inv(w, held), held.contains_key(a), held.contains_key(b),
    ensures held[a] == held[b],
{
}

/// Any finite execution (sequence of claims and releases by any CPUs, each
/// step allowed only as the production gate allows it) keeps `inv`.
pub enum Step { Claim(int, u64), Release(int) }

pub open spec fn step(s: (u64, Map<int, u64>), st: Step) -> (u64, Map<int, u64>) {
    match st {
        Step::Claim(c, t) => if s.1.contains_key(c) { s } else {
            match claim_spec(s.0, t) { Some(w2) => (w2, s.1.insert(c, t)), None => s }
        },
        Step::Release(c) => if s.1.contains_key(c) { (release_spec(s.0), s.1.remove(c)) } else { s },
    }
}

pub open spec fn run(s: (u64, Map<int, u64>), steps: Seq<Step>) -> (u64, Map<int, u64>)
    decreases steps.len(),
{
    if steps.len() == 0 { s } else { run(step(s, steps[0]), steps.drop_first()) }
}

pub proof fn lemma_every_execution(steps: Seq<Step>, s: (u64, Map<int, u64>))
    requires inv(s.0, s.1),
    ensures inv(run(s, steps).0, run(s, steps).1),
    decreases steps.len(),
{
    if steps.len() > 0 {
        match steps[0] {
            Step::Claim(c, t) => if !s.1.contains_key(c) { lemma_claim_preserves(s.0, s.1, c, t); },
            Step::Release(c) => if s.1.contains_key(c) { lemma_release_preserves(s.0, s.1, c); },
        }
        lemma_every_execution(steps.drop_first(), step(s, steps[0]));
    }
}

/// One CPU of the dispatch state machine around Ring 3 (`percpu.rs`):
/// `held` = tenant of its core claim (`HELD`), `fenced` = tenant the
/// barriers last fenced for (`mitigation::enter_tenant`), `user` = tenant
/// whose code runs in Ring 3 on it (or `NO_TENANT`).
pub struct Cpu { pub held: u64, pub fenced: u64, pub user: u64 }

/// Every dispatch event. Ring 3 is reachable only by `Enter`/`Return`,
/// which in production consume a `percpu::Gated` token: only `ring3_gate`
/// constructs one and the token is not `Clone`/`Copy`, so rustc rejects any
/// entry or user-root CR3 load that did not pass the gate on that path.
pub enum Ev {
    /// `ring3_gate()` for session tenant `t` (claim admitted, see `gate_plan`).
    Gate(u64),
    /// Trampoline / iret / sysret into user code of `t` with a token from a
    /// `Gate(t)` on this path.
    Enter(u64),
    /// Trap/syscall back into the kernel.
    Leave,
    /// `ring3_exit` at the outermost level.
    Exit,
}

pub open spec fn cpu_step(c: Cpu, e: Ev, token: Option<u64>) -> Cpu {
    match e {
        Ev::Gate(t) => {
            let p = gate_plan_spec(c.held, t);
            Cpu { held: if p.claim { t } else { c.held }, fenced: t, user: c.user }
        },
        Ev::Enter(t) => if token == Some(t) { Cpu { user: t, ..c } } else { c },
        Ev::Leave => Cpu { user: NO_TENANT, ..c },
        Ev::Exit => Cpu { held: NO_TENANT, ..c },
    }
}

pub open spec fn gate_plan_spec(held: u64, want: u64) -> GatePlan {
    GatePlan { release: held != want && held != NO_TENANT, claim: held != want }
}

/// Dispatch invariant: user code of a tenant runs only on a CPU that holds
/// its core for that tenant and was fenced for it.
pub open spec fn cpu_ok(c: Cpu) -> bool {
    c.user == NO_TENANT || (c.held == c.user && c.fenced == c.user)
}

/// `Gate(t)` leaves the CPU holding and fenced for `t`; the token it hands
/// out names `t`. Leaving user mode before a gate (`Leave`) is what the
/// production paths do: a syscall/trap runs in the kernel (`user` drops) and
/// returns only through `Enter` with a fresh token.
pub proof fn lemma_gate_then_enter(c: Cpu, t: u64)
    requires t != NO_TENANT,
    ensures ({
        let g = cpu_step(c, Ev::Gate(t), None);
        let u = cpu_step(g, Ev::Enter(t), Some(t));
        g.held == t && g.fenced == t && u.user == t && cpu_ok(u)
    }),
{
}

/// Any event sequence (any length) keeps `cpu_ok`, given that `Enter` only
/// carries the token of the immediately preceding `Gate` (the type-level
/// discipline) and gating is followed by entering, not by `Exit`.
pub open spec fn tokens_ok(evs: Seq<Ev>) -> bool {
    forall|i: int| 0 <= i < evs.len() ==> match #[trigger] evs[i] {
        Ev::Enter(t) => i > 0 && evs[i - 1] == Ev::Gate(t) && t != NO_TENANT,
        Ev::Exit => i == 0 || !(evs[i - 1] is Enter),
        Ev::Gate(t) => i == 0 || evs[i - 1] == Ev::Leave || evs[i - 1] is Exit || evs[i - 1] is Gate,
        _ => true,
    }
}

pub open spec fn tok(evs: Seq<Ev>, i: int) -> Option<u64> {
    if 0 < i < evs.len() { match evs[i - 1] { Ev::Gate(t) => Some(t), _ => None } } else { None }
}

pub open spec fn cpu_run(c: Cpu, evs: Seq<Ev>, i: nat) -> Cpu
    decreases i,
{
    if i == 0 || i > evs.len() { c } else {
        let p = cpu_run(c, evs, (i - 1) as nat);
        cpu_step(p, evs[i - 1], tok(evs, i - 1))
    }
}

pub proof fn lemma_dispatch_every_path(c: Cpu, evs: Seq<Ev>, i: nat)
    requires c.user == NO_TENANT, tokens_ok(evs), i <= evs.len(),
    ensures cpu_ok(cpu_run(c, evs, i)),
        i > 0 && (evs[i - 1] is Gate) ==> cpu_run(c, evs, i).user == NO_TENANT,
        i > 0 && (evs[i - 1] is Leave || evs[i - 1] is Exit) ==> cpu_run(c, evs, i).user == NO_TENANT,
    decreases i,
{
    if i > 0 {
        lemma_dispatch_every_path(c, evs, (i - 1) as nat);
        let k = (i - 1) as int;
        match evs[k] {
            Ev::Enter(t) => {
                assert(k > 0 && evs[k - 1] == Ev::Gate(t));
                lemma_dispatch_every_path(c, evs, (i - 1) as nat);
            },
            Ev::Gate(t) => {
                if k > 0 { assert(evs[k - 1] == Ev::Leave || evs[k - 1] is Exit || evs[k - 1] is Gate); }
            },
            Ev::Exit => {
                if k > 0 { assert(!(evs[k - 1] is Enter)); }
            },
            _ => {},
        }
    }
}

} // verus!

/// What `ring3_gate` does with this CPU's claim (`held`) to run `want`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct GatePlan {
    /// Drop the claim for the previous tenant first.
    pub release: bool,
    /// Claim the core for `want` (spin until admitted).
    pub claim: bool,
}

/// Decision of `percpu::ring3_gate` (barriers always follow, via
/// `mitigation::enter_tenant(want)`).
#[cfg_attr(verus_keep_ghost, verus_spec(p => ensures p == gate_plan_spec(held, want)))]
#[inline]
pub fn gate_plan(held: u64, want: u64) -> GatePlan {
    let claim = held != want;
    GatePlan {
        release: claim && held != NO_TENANT,
        claim,
    }
}

/// Claim `word` for `tenant`: admitted iff the core is free or already owned
/// by `tenant`. `None` = another tenant holds the core on a sibling.
#[cfg_attr(verus_keep_ghost, verus_spec(res =>
    ensures res == claim_spec(word, tenant),
))]
#[inline]
pub fn core_claim(word: u64, tenant: u64) -> Option<u64> {
    let n = word % HOLDERS;
    if tenant == NO_TENANT || tenant > MAX_TENANT {
        None
    } else if n == 0 {
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(tenant * 65536 + 1 <= 0xffff_ffff_ffff_ffffu64) by (bit_vector)
                requires tenant <= 0xffff_ffff_ffffu64;
        }
        Some(tenant * HOLDERS + 1)
    } else if word / HOLDERS == tenant && n < HOLDERS - 1 {
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(word < 0xffff_ffff_ffff_ffffu64) by (bit_vector)
                requires word % 65536 < 65535;
        }
        Some(word + 1)
    } else {
        None
    }
}

/// Drop one claim (the word is 0, i.e. free, once the last holder leaves).
#[cfg_attr(verus_keep_ghost, verus_spec(res =>
    ensures res == release_spec(word),
))]
#[inline]
pub fn core_release(word: u64) -> u64 {
    if word % HOLDERS <= 1 { 0 } else { word - 1 }
}

/// Owner tenant of a word (`NO_TENANT` if free).
#[inline]
pub fn core_owner(word: u64) -> u64 {
    if word % HOLDERS == 0 {
        NO_TENANT
    } else {
        word / HOLDERS
    }
}

/// Where a CPU is in `percpu::gate_for` / Ring 3 (IRQs are off inside the
/// gate, so its steps never nest on one CPU; other CPUs interleave freely).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Ph {
    /// Kernel mode, outside the gate (syscall/trap handler, idle loop,
    /// scheduler, IPI handler, between thread leases).
    Kern,
    /// `gate_for` entered for `want`: next is the `gate_plan` release CAS.
    Rel,
    /// Spinning on the `core_claim` CAS for `want`.
    Claim,
    /// Claim admitted: next is `mitigation::enter_tenant(want)`.
    Fence,
    /// `Gated` token issued for `want`: next is sysret/iret to Ring 3.
    Ready,
    /// Ring 3 code of `want` runs.
    User,
}

/// One CPU's side of the gate as `percpu::gate_for` / `ring3_exit` run it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct GateCpu {
    /// Tenant this CPU's claim is counted for (`NO_TENANT` = none).
    pub held: u64,
    /// Tenant being gated in.
    pub want: u64,
    pub ph: Ph,
}

/// `gate_for(want)` starts: CPU in the kernel holding `held`.
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == (GateCpu { held, want, ph: Ph::Rel })))]
#[inline]
pub fn gate_begin(held: u64, want: u64) -> GateCpu {
    GateCpu {
        held,
        want,
        ph: Ph::Rel,
    }
}

/// One atomic core-word step of this CPU, given the word value `word` the
/// CAS read: the next CPU state, and the word to CAS in (`None` = no write).
/// `Rel`: drop a claim for another tenant (`gate_plan`). `Claim`: try
/// `core_claim` (no change while another tenant owns the core: spin).
/// `Kern`: outermost `ring3_exit`, release any claim. The whole-system
/// proof (`sys_step`) uses exactly this function's spec.
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == word_step_spec(g, word)))]
#[inline]
pub fn gate_word_step(g: GateCpu, word: u64) -> (GateCpu, Option<u64>) {
    match g.ph {
        Ph::Rel => {
            let plan = gate_plan(g.held, g.want);
            let ph = if plan.claim { Ph::Claim } else { Ph::Fence };
            if plan.release {
                (
                    GateCpu {
                        held: NO_TENANT,
                        want: g.want,
                        ph,
                    },
                    Some(core_release(word)),
                )
            } else {
                (
                    GateCpu {
                        held: g.held,
                        want: g.want,
                        ph,
                    },
                    None,
                )
            }
        }
        Ph::Claim => match core_claim(word, g.want) {
            Some(w2) => (
                GateCpu {
                    held: g.want,
                    want: g.want,
                    ph: Ph::Fence,
                },
                Some(w2),
            ),
            None => (g, None),
        },
        Ph::Kern => {
            if g.held != NO_TENANT {
                (
                    GateCpu {
                        held: NO_TENANT,
                        want: g.want,
                        ph: Ph::Kern,
                    },
                    Some(core_release(word)),
                )
            } else {
                (g, None)
            }
        }
        _ => (g, None),
    }
}

/// `mitigation::enter_tenant(want)` has run: the gate may mint `Gated`.
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == fence_spec(g)))]
#[inline]
pub fn gate_fenced(g: GateCpu) -> GateCpu {
    match g.ph {
        Ph::Fence => GateCpu {
            held: g.held,
            want: g.want,
            ph: Ph::Ready,
        },
        _ => g,
    }
}

/// The gate may hand out its `Gated` token (claim held for `want`, fenced).
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == (g.ph == Ph::Ready)))]
#[inline]
pub fn gate_ready(g: GateCpu) -> bool {
    matches!(g.ph, Ph::Ready)
}

// ---------------------------------------------------------------------------
// Whole-system model: any number of CPUs on any SMT topology, every CPU's
// dispatch (gate, fence, Ring 3 entry, trap, exit) interleaved arbitrarily
// with every other CPU's, the gate split into its separate atomic steps.
// ---------------------------------------------------------------------------
#[cfg(verus_keep_ghost)]
verus! {

use crate::mitigation_policy::{SwitchPolicy, actions, after, covered_clean};

pub open spec fn word_step_spec(g: GateCpu, word: u64) -> (GateCpu, Option<u64>) {
    match g.ph {
        Ph::Rel => {
            let plan = gate_plan_spec(g.held, g.want);
            let ph = if plan.claim { Ph::Claim } else { Ph::Fence };
            if plan.release { (GateCpu { held: NO_TENANT, want: g.want, ph }, Some(release_spec(word))) }
            else { (GateCpu { held: g.held, want: g.want, ph }, None) }
        },
        Ph::Claim => match claim_spec(word, g.want) {
            Some(w2) => (GateCpu { held: g.want, want: g.want, ph: Ph::Fence }, Some(w2)),
            None => (g, None),
        },
        Ph::Kern => if g.held != NO_TENANT {
            (GateCpu { held: NO_TENANT, want: g.want, ph: Ph::Kern }, Some(release_spec(word)))
        } else { (g, None) },
        _ => (g, None),
    }
}

pub open spec fn fence_spec(g: GateCpu) -> GateCpu {
    match g.ph { Ph::Fence => GateCpu { ph: Ph::Ready, ..g }, _ => g }
}

pub open spec fn gc(h: Hw) -> GateCpu { GateCpu { held: h.held, want: h.want, ph: h.ph } }

/// A core-word step of CPU `c` (state `h`, slot `k`), through the spec of
/// the production `gate_word_step`.
pub open spec fn word_move(s: Sys, c: int, h: Hw, k: int) -> Sys {
    let r = word_step_spec(gc(h), s.word[k]);
    Sys {
        word: match r.1 { Some(x) => s.word.insert(k, x), None => s.word },
        cpu: s.cpu.insert(c, Hw { held: r.0.held, ph: r.0.ph, ..h }),
        ..s
    }
}

/// One CPU: `held` = its claim (`HELD`; ghost-exact, i.e. dropped at the
/// release CAS, where the production `HELD` store lags harmlessly because
/// only this CPU reads it), `cur` = `percpu::current_tenant` (the `prev` of
/// `enter_tenant`), `res` = last party whose state is in (BTB, CPU buffers,
/// L1D), `user` = tenant in Ring 3 (`NO_TENANT` = kernel mode).
pub struct Hw { pub held: u64, pub cur: u64, pub res: (u64, u64, u64), pub user: u64, pub ph: Ph, pub want: u64 }

/// Every dispatch action. Preemption, IPIs, NMIs, faults and syscalls are
/// all `Trap` (Ring 3 -> kernel); their return paths are `Gate` (the
/// syscall/preempt `ring3_gate`, `ring3_resume`, a nested `ring3_exit`
/// re-gating the outer level, `ring3_enter` at a thread lease start).
/// `Exit` is the outermost `ring3_exit` (task exit, idle, lease end).
pub enum Act { Gate(u64), Rel, Try, Fence, Enter, Trap, Exit }

/// `core` maps each CPU to its physical-core slot (`percpu::core_slot`, any
/// topology); `word` holds each slot's `CORE_WORD`; `p` the boot policy.
pub struct Sys { pub core: Map<int, int>, pub word: Map<int, u64>, pub cpu: Map<int, Hw>, pub p: SwitchPolicy }

/// Claims currently counted in core slot `k`'s word.
pub open spec fn claims(s: Sys, k: int) -> Map<int, u64> {
    Map::new(
        s.cpu.dom().filter(|c: int| s.core[c] == k && s.cpu[c].held != NO_TENANT),
        |c: int| s.cpu[c].held,
    )
}

pub open spec fn cur3(h: Hw) -> bool { h.res == (h.cur, h.cur, h.cur) }

pub open spec fn hw_ok(h: Hw, p: SwitchPolicy) -> bool {
    match h.ph {
        Ph::Kern => h.user == NO_TENANT && cur3(h),
        Ph::Rel => h.user == NO_TENANT && cur3(h) && h.want != NO_TENANT,
        Ph::Claim => h.user == NO_TENANT && cur3(h) && h.want != NO_TENANT && h.held == NO_TENANT,
        Ph::Fence => h.user == NO_TENANT && cur3(h) && h.want != NO_TENANT && h.held == h.want,
        Ph::Ready => h.user == NO_TENANT && h.want != NO_TENANT && h.held == h.want && h.cur == h.want
            && covered_clean(p, h.res, h.want),
        Ph::User => h.user == h.want && h.want != NO_TENANT && h.held == h.want && h.cur == h.want
            && h.res == (h.want, h.want, h.want),
    }
}

pub open spec fn sys_inv(s: Sys) -> bool {
    &&& forall|c: int| #[trigger] s.cpu.contains_key(c) ==>
        s.core.contains_key(c) && s.word.contains_key(s.core[c]) && hw_ok(s.cpu[c], s.p)
    &&& forall|k: int| #[trigger] s.word.contains_key(k) ==> inv(s.word[k], claims(s, k))
}

/// Boot: every CPU in the kernel, no claims, every word free.
pub open spec fn boot(s: Sys) -> bool {
    &&& forall|c: int| #[trigger] s.cpu.contains_key(c) ==> s.core.contains_key(c) && s.word.contains_key(s.core[c])
        && s.cpu[c] == (Hw { held: NO_TENANT, cur: NO_TENANT, res: (0, 0, 0), user: NO_TENANT, ph: Ph::Kern, want: NO_TENANT })
    &&& forall|k: int| #[trigger] s.word.contains_key(k) ==> s.word[k] == 0
}

pub open spec fn upd(s: Sys, c: int, h: Hw) -> Sys { Sys { cpu: s.cpu.insert(c, h), ..s } }

/// One atomic step of CPU `c` (a step not enabled in its phase is a no-op).
pub open spec fn sys_step(s: Sys, c: int, a: Act) -> Sys {
    if !s.cpu.contains_key(c) { s } else {
        let h = s.cpu[c];
        let k = s.core[c];
        let w = s.word[k];
        match (a, h.ph) {
            (Act::Gate(t), Ph::Kern) => if t != NO_TENANT { upd(s, c, Hw { ph: Ph::Rel, want: t, ..h }) } else { s },
            (Act::Rel, Ph::Rel) => word_move(s, c, h, k),
            (Act::Try, Ph::Claim) => word_move(s, c, h, k),
            (Act::Fence, Ph::Fence) => upd(s, c, Hw {
                res: after(h.res, h.want, actions(h.cur, h.want, s.p)), cur: h.want, ph: fence_spec(gc(h)).ph, ..h }),
            (Act::Enter, Ph::Ready) => upd(s, c, Hw { user: h.want, res: (h.want, h.want, h.want), ph: Ph::User, ..h }),
            (Act::Trap, Ph::User) => upd(s, c, Hw { user: NO_TENANT, ph: Ph::Kern, ..h }),
            (Act::Exit, Ph::Kern) => word_move(s, c, h, k),
            _ => s,
        }
    }
}

pub proof fn lemma_boot(s: Sys)
    requires boot(s),
    ensures sys_inv(s),
{
    assert forall|k: int| #[trigger] s.word.contains_key(k) implies inv(s.word[k], claims(s, k)) by {
        assert(claims(s, k).dom() =~= Set::empty());
    }
}

/// A step that leaves every claim alone keeps every word's claim set.
proof fn lemma_claims_same(s: Sys, s2: Sys, k: int)
    requires s2.core == s.core,
        forall|c: int| #[trigger] s2.cpu.contains_key(c) == s.cpu.contains_key(c),
        forall|c: int| s.cpu.contains_key(c) && s.core[c] == k ==> #[trigger] s2.cpu[c].held == s.cpu[c].held,
    ensures claims(s2, k) == claims(s, k),
{
    assert(claims(s2, k) =~= claims(s, k));
}

pub proof fn lemma_step(s: Sys, c: int, a: Act)
    requires sys_inv(s),
    ensures sys_inv(sys_step(s, c, a)),
{
    if s.cpu.contains_key(c) {
        let s2 = sys_step(s, c, a);
        let h = s.cpu[c];
        let k = s.core[c];
        let w = s.word[k];
        assert(s.word.contains_key(k));
        assert(inv(w, claims(s, k)));
        // Which claim (if any) the step changes in slot k.
        let rel = match (a, h.ph) {
            (Act::Rel, Ph::Rel) => gate_plan_spec(h.held, h.want).release,
            (Act::Exit, Ph::Kern) => h.held != NO_TENANT,
            _ => false,
        };
        let clm = match (a, h.ph) {
            (Act::Try, Ph::Claim) => claim_spec(w, h.want) is Some,
            _ => false,
        };
        assert forall|c2: int| #[trigger] s2.cpu.contains_key(c2) implies
            s2.core.contains_key(c2) && s2.word.contains_key(s2.core[c2]) && hw_ok(s2.cpu[c2], s2.p) by {
            if c2 == c {
                if a is Fence && h.ph is Fence {
                    crate::mitigation_policy::lemma_entry(s.p, h.cur, h.res, h.want);
                }
            }
        }
        assert forall|k2: int| #[trigger] s2.word.contains_key(k2) implies inv(s2.word[k2], claims(s2, k2)) by {
            if k2 != k || (!rel && !clm) {
                lemma_claims_same(s, s2, k2);
                assert(s2.word[k2] == s.word[k2]);
            } else if rel {
                assert(claims(s, k).contains_key(c));
                lemma_release_preserves(w, claims(s, k), c);
                assert(claims(s2, k) =~= claims(s, k).remove(c));
            } else {
                assert(!claims(s, k).contains_key(c));
                lemma_claim_preserves(w, claims(s, k), c, h.want);
                assert(claims(s2, k) =~= claims(s, k).insert(c, h.want));
            }
        }
    }
}

pub open spec fn sys_run(s: Sys, acts: Seq<(int, Act)>) -> Sys
    decreases acts.len(),
{
    if acts.len() == 0 { s } else { sys_run(sys_step(s, acts[0].0, acts[0].1), acts.drop_first()) }
}

/// Any interleaving of any length by any CPUs keeps the invariant.
pub proof fn lemma_sys_every_execution(s: Sys, acts: Seq<(int, Act)>)
    requires sys_inv(s),
    ensures sys_inv(sys_run(s, acts)),
    decreases acts.len(),
{
    if acts.len() > 0 {
        lemma_step(s, acts[0].0, acts[0].1);
        lemma_sys_every_execution(sys_step(s, acts[0].0, acts[0].1), acts.drop_first());
    }
}

/// Core scheduling: in every reachable state, two CPUs of one physical core
/// that are both in Ring 3 run the same tenant; and a CPU in Ring 3 holds a
/// claim for and was fenced for exactly the tenant it runs.
pub proof fn lemma_no_cross_tenant_smt(s: Sys, acts: Seq<(int, Act)>, a: int, b: int)
    requires boot(s),
    ensures ({
        let r = sys_run(s, acts);
        &&& r.cpu.contains_key(a) && r.cpu.contains_key(b) && r.core[a] == r.core[b]
            && r.cpu[a].user != NO_TENANT && r.cpu[b].user != NO_TENANT
            ==> r.cpu[a].user == r.cpu[b].user
        &&& r.cpu.contains_key(a) && r.cpu[a].user != NO_TENANT ==>
            r.cpu[a].held == r.cpu[a].user && r.cpu[a].cur == r.cpu[a].user
    }),
{
    lemma_boot(s);
    lemma_sys_every_execution(s, acts);
    let r = sys_run(s, acts);
    if r.cpu.contains_key(a) && r.cpu.contains_key(b) && r.core[a] == r.core[b]
        && r.cpu[a].user != NO_TENANT && r.cpu[b].user != NO_TENANT {
        let k = r.core[a];
        assert(r.word.contains_key(k));
        assert(claims(r, k).contains_key(a) && claims(r, k).contains_key(b));
        lemma_no_two_tenants(r.word[k], claims(r, k), a, b);
    }
}

/// Barrier choice: every Ring 3 entry (`Enter`) starts with every structure
/// the boot policy covers holding only the entering tenant's residue.
pub proof fn lemma_enter_fenced(s: Sys, acts: Seq<(int, Act)>, c: int)
    requires boot(s),
    ensures ({
        let r = sys_run(s, acts);
        r.cpu.contains_key(c) && r.cpu[c].ph is Ready ==> covered_clean(r.p, r.cpu[c].res, r.cpu[c].want)
    }),
{
    lemma_boot(s);
    lemma_sys_every_execution(s, acts);
}

} // verus!
