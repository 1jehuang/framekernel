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
