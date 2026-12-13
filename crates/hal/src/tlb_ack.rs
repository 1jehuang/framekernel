//! Acknowledgement logic of the TLB shootdown ([`crate::tlb`] protocol
//! `shootdown`/`all_acked`/`respond`), for any number of CPUs.
//!
//! This exact file is compiled by rustc into `hal` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/tlb_ack.rs`).
//!
//! In place: [`blocks`] is the per-CPU test `all_acked` applies and
//! [`after_publish`] the generation an acknowledgement carries; both are
//! called by the production protocol (`tlb_protocol.rs`, shared verbatim with
//! the Loom/Shuttle models).
//!
//! Protocol theorem (`lemma_trace_acked_implies_flushed`, any CPU count, any
//! interleaving, any number of in-flight and nested responder instances):
//! the initiator changes the PTE, then publishes generation `g`; a responder
//! reads the generation, flushes its whole TLB, then stores the value it read
//! as its acknowledgement. If every target CPU other than the initiator has
//! `ack >= g` (what [`blocks`] scanning all CPUs establishes), then every one
//! of them completed a full flush after `g` was published, so none caches a
//! translation from before the PTE change. Trusted: the hooks provide
//! sequentially consistent publish/read and release/acquire ack (Loom checks
//! that for the production orderings, `tests/loom_tlb.rs`) and `flush_all`
//! really invalidates every PCID (hardware).

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Never reuse a generation: stale ACK cells can survive indefinitely.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures match r {
        Some(g) => g as int == old_gen as int + 1,
        None => old_gen == u64::MAX,
    },
))]
#[inline]
pub fn next_generation(old_gen: u64) -> Option<u64> {
    if old_gen == u64::MAX {
        None // exhausted
    } else {
        Some(old_gen + 1)
    }
}

/// H10/K-c target rule: a CPU gets a shootdown IPI iff it is online, may run
/// user code (when user-scoped) and, for a root-scoped flush, may cache the
/// root (`rootset::holds`). Kani `prove_ipi_count_equals_root_holders`: the
/// production `shootdown` sends exactly one IPI to each such CPU other than
/// the initiator and none to any other CPU.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(send =>
    requires user.requires(()), holds.requires(()),
    ensures
        send ==> online && (!user_only || user.ensures((), true))
            && (root == 0 || holds.ensures((), true)),
        !send && online ==> (user_only && user.ensures((), false))
            || (root != 0 && holds.ensures((), false)),
        !user_only && root == 0 ==> send == online,
))]
pub(crate) fn wants_ipi<U: Fn() -> bool, H: Fn() -> bool>(
    online: bool,
    user_only: bool,
    user: U,
    root: u64,
    holds: H,
) -> bool {
    online && (!user_only || user()) && (root == 0 || holds())
}

/// CPU `c` still holds up generation `g`: it is a target other than the
/// initiator `me` and has not acknowledged `g`.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (c != me && target && acked < g),
))]
#[inline]
pub fn blocks(c: usize, me: usize, target: bool, acked: u64, g: u64) -> bool {
    c != me && target && acked < g
}

/// The acknowledgement a responder stores: exactly the generation it read
/// *before* its flush (never a later one, which it might not have covered).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == read_before_flush,
))]
#[inline]
pub fn after_publish(read_before_flush: u64) -> u64 {
    read_before_flush
}

#[cfg(verus_keep_ghost)]
verus! {
/// What the initiator did, in order (its own actions only).
pub enum Ev { Flush(u64), Publish(u64), Ipi(usize) }
} // verus!

#[cfg(verus_keep_ghost)]
verus! {
pub enum Response { Sample(u64), Flush, Ack(usize, u64) }
}

#[cfg(verus_keep_ghost)]
verus! {
pub enum Join { Extend(usize), Online(usize), Flush(usize) }
}

/// Per-enrollment actions, not an atomic transition across CPUs.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) trait Enrollment {
    #[cfg(verus_keep_ghost)]
    verus! {
        uninterp spec fn history(&self) -> Seq<Join>;
    }
    #[cfg_attr(verus_keep_ghost, verus_spec(ensures
        final(self).history() == old(self).history().push(Join::Extend(index)),
    ))]
    fn extend_scan(&mut self, index: usize);
    #[cfg_attr(verus_keep_ghost, verus_spec(ensures
        final(self).history() == old(self).history().push(Join::Online(index)),
    ))]
    fn mark_online(&mut self, index: usize);
    #[cfg_attr(verus_keep_ghost, verus_spec(ensures
        final(self).history() == old(self).history().push(Join::Flush(index)),
    ))]
    fn flush_joiner(&mut self, index: usize);
}

/// A scan skipping this joiner cannot follow its enrollment flush under SC.
#[inline(always)]
#[cfg_attr(verus_keep_ghost, verus_spec(ensures
    final(e).history() == old(e).history().push(Join::Extend(index))
        .push(Join::Online(index)).push(Join::Flush(index)),
))]
pub(crate) fn enroll<E: Enrollment>(e: &mut E, index: usize) {
    e.extend_scan(index);
    e.mark_online(index);
    e.flush_joiner(index);
}

/// Actions of this responder instance only. Other instances can interleave;
/// a hook records its own action, not a stable global generation.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub trait Responder {
    #[cfg(verus_keep_ghost)]
    verus! {
        uninterp spec fn actions(&self) -> Seq<Response>;
    }
    #[cfg_attr(verus_keep_ghost, verus_spec(g => ensures
        final(self).actions() == old(self).actions().push(Response::Sample(g)),
    ))]
    fn read_gen(&mut self) -> u64;
    #[cfg_attr(verus_keep_ghost, verus_spec(ensures
        final(self).actions() == old(self).actions().push(Response::Flush),
    ))]
    fn flush_all(&mut self);
    #[cfg_attr(verus_keep_ghost, verus_spec(ensures
        final(self).actions() == old(self).actions().push(Response::Ack(cpu, generation)),
    ))]
    fn ack(&mut self, cpu: usize, generation: u64);
}

/// Both polling and IPI paths must acknowledge precisely the pre-flush sample.
#[cfg_attr(verus_keep_ghost, verus_spec(ensures
    exists|g: u64| final(r).actions() == old(r).actions().push(Response::Sample(g))
        .push(Response::Flush).push(Response::Ack(cpu, g)),
))]
pub fn respond<R: Responder>(r: &mut R, cpu: usize) {
    let g = r.read_gen();
    r.flush_all();
    r.ack(cpu, after_publish(g));
    #[cfg(verus_keep_ghost)]
    proof! { assert(r.actions().last() == Response::Ack(cpu, g)); }
}

/// Initiator-side platform hooks. Production: `tlb::X86`. Kani, Loom and
/// Shuttle: CPU/TLB models. Specs: the initiator's own actions append to a
/// ghost log; `acked(c)` returns a value `ACK[c]` held at some instant after
/// every logged action (`read_ok(c, v, t)`, `t` = log length at the read).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub trait Initiator {
    #[cfg(verus_keep_ghost)]
    verus! {
        uninterp spec fn log(&self) -> Seq<Ev>;
        uninterp spec fn n(&self) -> nat;
        uninterp spec fn me(&self) -> nat;
        uninterp spec fn tgt(&self) -> spec_fn(int) -> bool;
        uninterp spec fn read_ok(c: int, v: u64, t: nat) -> bool;
    }
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r as nat == self.n()))]
    fn cpus(&self) -> usize;
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r as nat == self.me()))]
    fn self_index(&self) -> usize;
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == (self.tgt())(cpu as int)))]
    fn is_target(&self, cpu: usize) -> bool;
    #[cfg_attr(verus_keep_ghost, verus_spec(ensures
        final(self).log() == old(self).log().push(Ev::Flush(va)),
        final(self).n() == old(self).n(), final(self).me() == old(self).me(),
        final(self).tgt() == old(self).tgt(),
    ))]
    fn local_flush(&mut self, va: u64);
    #[cfg_attr(verus_keep_ghost, verus_spec(ensures
        final(self).log() == old(self).log().push(Ev::Publish(generation)),
        final(self).n() == old(self).n(), final(self).me() == old(self).me(),
        final(self).tgt() == old(self).tgt(),
    ))]
    fn publish(&mut self, generation: u64);
    #[cfg_attr(verus_keep_ghost, verus_spec(ensures
        final(self).log() == old(self).log().push(Ev::Ipi(cpu)),
        final(self).n() == old(self).n(), final(self).me() == old(self).me(),
        final(self).tgt() == old(self).tgt(),
    ))]
    fn send_ipi(&mut self, cpu: usize);
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures Self::read_ok(cpu as int, r, self.log().len())))]
    fn acked(&self, cpu: usize) -> u64;
    /// Spin hint while waiting (lets other CPUs run in the model).
    #[cfg_attr(verus_keep_ghost, verus_spec(ensures
        final(self).log() == old(self).log(),
        final(self).n() == old(self).n(), final(self).me() == old(self).me(),
        final(self).tgt() == old(self).tgt(),
    ))]
    fn relax(&mut self);
}

#[cfg(verus_keep_ghost)]
verus! {
/// Every target other than `me` was seen with an ack `>= g` at log time `t`.
pub open spec fn scanned<A: Initiator>(n: nat, me: nat, tgt: spec_fn(int) -> bool, g: u64, t: nat) -> bool {
    forall|c: int| 0 <= c < n && c != me && #[trigger] tgt(c)
        ==> exists|v: u64| v >= g && A::read_ok(c, v, t)
}

/// Every target other than `me` got an IPI at a log index in `(from, log.len())`.
pub open spec fn ipi_after(log: Seq<Ev>, from: int, n: nat, me: nat, tgt: spec_fn(int) -> bool) -> bool {
    forall|c: int| 0 <= c < n && c != me && #[trigger] tgt(c)
        ==> exists|j: int| from < j < log.len() && #[trigger] log[j] == Ev::Ipi(c as usize)
}

/// One certified round ending the log: local flush of `va` at `p - 1`, then
/// publish of `g` at `p`, then an IPI to every remote target, then reads
/// (at the final log length) seeing every remote target's ack `>= g`.
pub open spec fn certified<A: Initiator>(log: Seq<Ev>, p: int, va: u64, g: u64,
    n: nat, me: nat, tgt: spec_fn(int) -> bool) -> bool {
    &&& 1 <= p < log.len()
    &&& log[p - 1] == Ev::Flush(va)
    &&& log[p] == Ev::Publish(g)
    &&& ipi_after(log, p, n, me, tgt)
    &&& scanned::<A>(n, me, tgt, g, log.len())
}

/// Some CPU other than `me` is a target.
pub open spec fn remote(n: nat, me: nat, tgt: spec_fn(int) -> bool) -> bool {
    exists|c: int| 0 <= c < n && c != me && #[trigger] tgt(c)
}
} // verus!

/// No CPU [`blocks`] `g` (one read of each CPU's ack).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires a.me() == me as nat,
    ensures r ==> scanned::<A>(a.n(), a.me(), a.tgt(), g, a.log().len()),
))]
pub(crate) fn scan_acked<A: Initiator>(a: &A, me: usize, g: u64) -> bool {
    let mut c = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(invariant
        a.me() == me as nat,
        forall|d: int| 0 <= d < c && d != me && #[trigger] (a.tgt())(d)
            ==> exists|v: u64| v >= g && A::read_ok(d, v, a.log().len()),
        decreases a.n() - c,
    ))]
    while c < a.cpus() {
        // Verus (`lemma_trace_acked_implies_flushed`): with `after_publish`
        // acks, no CPU blocking `g` means every target flushed after `g` was
        // published, any CPU count.
        let t = a.is_target(c);
        let v = a.acked(c);
        if blocks(c, me, t, v, g) {
            return false;
        }
        c += 1;
    }
    true
}

/// Invalidate `va` on every CPU. `generation` is the initiator-serialized
/// request counter (the caller holds the shootdown lock). Returns `true`
/// only if no other CPU is a target, or the local flush, then the publish
/// of the fresh generation `g = generation + 1`, came before reads that saw
/// every other target's ack `>= g` (so, by `lemma_scan_implies_flushed`,
/// each of them fully flushed after `g` was published).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        final(a).n() == old(a).n(), final(a).me() == old(a).me(),
        final(a).tgt() == old(a).tgt(),
        final(a).log().len() > old(a).log().len(),
        final(a).log()[old(a).log().len() as int] == Ev::Flush(va),
        !remote(old(a).n(), old(a).me(), old(a).tgt()) ==>
            r && *final(generation) == *old(generation)
                && final(a).log() == old(a).log().push(Ev::Flush(va)),
        remote(old(a).n(), old(a).me(), old(a).tgt()) && *old(generation) == u64::MAX ==>
            !r && *final(generation) == u64::MAX
                && final(a).log() == old(a).log().push(Ev::Flush(va)),
        remote(old(a).n(), old(a).me(), old(a).tgt()) && *old(generation) < u64::MAX ==>
            *final(generation) == *old(generation) + 1,
        *final(generation) >= *old(generation),
        r ==> !remote(old(a).n(), old(a).me(), old(a).tgt()) || ({
            let p = old(a).log().len() + 1;
            &&& *old(generation) < u64::MAX
            &&& *final(generation) == *old(generation) + 1
            &&& final(a).log()[p as int] == Ev::Publish(*final(generation))
            &&& scanned::<A>(old(a).n(), old(a).me(), old(a).tgt(), *final(generation), final(a).log().len())
            &&& final(a).log().len() > p
            &&& ipi_after(final(a).log(), p as int, old(a).n(), old(a).me(), old(a).tgt())
        }),
))]
pub fn shootdown<A: Initiator>(generation: &mut u64, a: &mut A, va: u64, spins: u32) -> bool {
    a.local_flush(va);
    #[cfg(verus_keep_ghost)]
    proof_decl! { let ghost l0 = old(a).log().len(); }
    let me = a.self_index();
    let mut any = false;
    let mut c = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(invariant
        a.me() == me as nat, a.log() == old(a).log().push(Ev::Flush(va)),
        a.n() == old(a).n(), a.tgt() == old(a).tgt(), a.me() == old(a).me(),
        c <= a.n(),
        any == exists|d: int| 0 <= d < c && d != me && #[trigger] (a.tgt())(d),
        decreases a.n() - c,
    ))]
    while c < a.cpus() {
        let t = a.is_target(c);
        any = any || (c != me && t);
        c += 1;
    }
    if !any {
        return true;
    }
    let Some(g) = next_generation(*generation) else {
        // No fresh generation means no remote flush can be certified.
        return false;
    };
    *generation = g;
    a.publish(g);
    let mut c = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(invariant
        a.me() == me as nat, a.n() == old(a).n(), a.tgt() == old(a).tgt(),
        a.me() == old(a).me(), *generation == g, g == *old(generation) + 1,
        remote(a.n(), a.me(), a.tgt()),
        a.log().len() >= l0 + 2, l0 == old(a).log().len(),
        a.log()[l0 as int] == Ev::Flush(va),
        a.log()[(l0 + 1) as int] == Ev::Publish(g),
        forall|d: int| 0 <= d < c && d != me && #[trigger] (a.tgt())(d)
            ==> exists|j: int| l0 + 1 < j < a.log().len() && #[trigger] a.log()[j] == Ev::Ipi(d as usize),
        decreases a.n() - c,
    ))]
    while c < a.cpus() {
        #[cfg(verus_keep_ghost)]
        proof_decl! { let ghost before = a.log(); }
        if c != me && a.is_target(c) {
            a.send_ipi(c);
            #[cfg(verus_keep_ghost)]
            proof_decl! { assert(a.log()[before.len() as int] == Ev::Ipi(c)); }
        }
        #[cfg(verus_keep_ghost)]
        proof_decl! {
            assert forall|d: int| 0 <= d < c && d != me && #[trigger] (a.tgt())(d)
                implies exists|j: int| l0 + 1 < j < a.log().len() && #[trigger] a.log()[j] == Ev::Ipi(d as usize) by {
                let j = choose|j: int| l0 + 1 < j < before.len() && #[trigger] before[j] == Ev::Ipi(d as usize);
                assert(a.log()[j] == before[j]);
            }
        }
        c += 1;
    }
    #[cfg(verus_keep_ghost)]
    proof_decl! { let ghost l1 = a.log(); }
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(invariant
        a.me() == me as nat, a.n() == old(a).n(), a.tgt() == old(a).tgt(),
        a.me() == old(a).me(), *generation == g, g == *old(generation) + 1,
        remote(a.n(), a.me(), a.tgt()),
        a.log().len() >= l0 + 2, l0 == old(a).log().len(),
        a.log()[l0 as int] == Ev::Flush(va),
        a.log()[(l0 + 1) as int] == Ev::Publish(g), a.log() == l1,
        forall|d: int| 0 <= d < a.n() && d != me && #[trigger] (a.tgt())(d)
            ==> exists|j: int| l0 + 1 < j < a.log().len() && #[trigger] a.log()[j] == Ev::Ipi(d as usize),
        decreases spins - i,
    ))]
    while i < spins {
        if scan_acked(a, me, g) {
            return true;
        }
        a.relax();
        i += 1;
    }
    scan_acked(a, me, g)
}

/// The production retry glue of `tlb::flush_page_targets`: up to
/// `1 + retries` [`shootdown`] rounds under one held generation counter,
/// stopping at the first certified one. `true` only if no CPU other than the
/// initiator is a target, or the log ends in a [`certified`] round of a
/// generation fresh for this call (a late round never inherits an earlier
/// round's acks: each publishes a new generation).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        final(a).n() == old(a).n(), final(a).me() == old(a).me(),
        final(a).tgt() == old(a).tgt(),
        final(a).log().len() > old(a).log().len(),
        *old(generation) <= *final(generation) <= *old(generation) + retries + 1,
        !remote(old(a).n(), old(a).me(), old(a).tgt()) ==>
            r && *final(generation) == *old(generation)
                && final(a).log() == old(a).log().push(Ev::Flush(va)),
        *old(generation) == u64::MAX && remote(old(a).n(), old(a).me(), old(a).tgt()) ==>
            !r && *final(generation) == u64::MAX,
        r ==> !remote(old(a).n(), old(a).me(), old(a).tgt()) || ({
            &&& *old(generation) < *final(generation)
            &&& exists|p: int| old(a).log().len() < p && #[trigger] certified::<A>(final(a).log(), p,
                    va, *final(generation), old(a).n(), old(a).me(), old(a).tgt())
        }),
))]
pub fn shootdown_rounds<A: Initiator>(
    generation: &mut u64,
    a: &mut A,
    va: u64,
    spins: u32,
    retries: u32,
) -> bool {
    #[cfg(verus_keep_ghost)]
    proof_decl! { let ghost l0 = old(a).log().len(); let ghost g0 = *old(generation); }
    let mut round = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(invariant
        a.n() == old(a).n(), a.me() == old(a).me(), a.tgt() == old(a).tgt(),
        a.log().len() >= l0, l0 == old(a).log().len(), g0 == *old(generation), *generation >= g0,
        round <= retries, *generation <= g0 + round,
        !remote(a.n(), a.me(), a.tgt()) ==> a.log() == old(a).log() && *generation == g0,
        decreases retries - round,
    ))]
    while round < retries {
        #[cfg(verus_keep_ghost)]
        proof_decl! { let ghost lb = a.log().len(); }
        if shootdown(generation, a, va, spins) {
            #[cfg(verus_keep_ghost)]
            proof_decl! {
                if remote(a.n(), a.me(), a.tgt()) {
                    assert(certified::<A>(a.log(), (lb + 1) as int, va, *generation, a.n(), a.me(), a.tgt()));
                }
            }
            return true;
        }
        round += 1;
    }
    #[cfg(verus_keep_ghost)]
    proof_decl! { let ghost lb = a.log().len(); }
    let ok = shootdown(generation, a, va, spins);
    #[cfg(verus_keep_ghost)]
    proof_decl! {
        if ok && remote(a.n(), a.me(), a.tgt()) {
            assert(certified::<A>(a.log(), (lb + 1) as int, va, *generation, a.n(), a.me(), a.tgt()));
        }
    }
    ok
}

#[cfg(verus_keep_ghost)]
verus! {

/// Compose the actual issuer, responder stamp, and scan predicate. Even a
/// delayed responder that completes after publication cannot certify this
/// request with a generation read before publication. No generation wraps.
fn check_delayed_responder(previous: u64, sampled: u64, remote: usize, me: usize)
    requires sampled <= previous, remote != me,
{
    if let Some(request) = next_generation(previous) {
        let stamp = after_publish(sampled);
        let waiting = blocks(remote, me, true, stamp, request);
        assert(waiting);
    } else {
        assert(previous == u64::MAX);
    }
}

/// One responder instance (an IPI handler run, possibly nested in another
/// on the same CPU, or a lock waiter answering): CPU, the generation it read,
/// and whether its full flush has completed.
pub struct Inst { pub cpu: int, pub v: int, pub flushed: bool }

pub struct St {
    /// Published request generation (`REQ_GEN`).
    pub gen: int,
    /// Per-CPU acknowledgement (`ACK[c]`).
    pub ack: Map<int, int>,
    /// Ghost: the largest generation `G` such that CPU `c` completed a full
    /// flush after `G` was published (so it caches nothing older).
    pub fresh: Map<int, int>,
    /// In-flight responder instances.
    pub inst: Map<int, Inst>,
}

pub open spec fn cpu_ok(s: St, n: int, c: int) -> bool {
    0 <= c < n ==> s.ack.contains_key(c) && s.fresh.contains_key(c)
        && s.ack[c] <= s.fresh[c] && s.fresh[c] <= s.gen
}

pub open spec fn inv(s: St, n: int) -> bool {
    &&& 0 <= s.gen
    &&& forall|c: int| #[trigger] cpu_ok(s, n, c)
    &&& forall|i: int| #[trigger] s.inst.contains_key(i) ==> {
        let x = s.inst[i];
        &&& 0 <= x.cpu < n
        &&& x.v <= s.gen
        &&& x.flushed ==> x.v <= s.fresh[x.cpu]
    }
}

pub open spec fn init(s: St, n: int) -> bool {
    &&& s.gen == 0
    &&& s.inst.is_empty()
    &&& forall|c: int| 0 <= c < n ==> s.ack.contains_key(c) && s.fresh.contains_key(c)
        && #[trigger] s.ack[c] == 0 && s.fresh[c] == 0
}

/// Initiator: the PTE was changed, then `publish(gen + 1)`.
pub open spec fn publish(s: St, t: St) -> bool {
    t == St { gen: s.gen + 1, ..s }
}

/// Responder `i` on CPU `c` starts: `read_gen()`.
pub open spec fn read(s: St, t: St, n: int, i: int, c: int) -> bool {
    &&& 0 <= c < n
    &&& !s.inst.contains_key(i)
    &&& t == St { inst: s.inst.insert(i, Inst { cpu: c, v: s.gen, flushed: false }), ..s }
}

/// Responder `i`: `flush_all()` (every PCID) completes.
pub open spec fn flush(s: St, t: St, i: int) -> bool {
    &&& s.inst.contains_key(i)
    &&& !s.inst[i].flushed
    &&& t == St {
        inst: s.inst.insert(i, Inst { flushed: true, ..s.inst[i] }),
        fresh: s.fresh.insert(s.inst[i].cpu, s.gen),
        ..s
    }
}

/// Responder `i`: `ack(cpu, after_publish(v))` (only once flushed: `respond`
/// is straight-line read, flush, ack).
pub open spec fn ack(s: St, t: St, i: int) -> bool {
    &&& s.inst.contains_key(i)
    &&& s.inst[i].flushed
    &&& t == St {
        ack: s.ack.insert(s.inst[i].cpu, s.inst[i].v),
        inst: s.inst.remove(i),
        ..s
    }
}

pub open spec fn step(s: St, t: St, n: int) -> bool {
    ||| publish(s, t)
    ||| exists|i: int, c: int| read(s, t, n, i, c)
    ||| exists|i: int| flush(s, t, i)
    ||| exists|i: int| ack(s, t, i)
}

pub proof fn lemma_init_inv(s: St, n: int)
    requires init(s, n),
    ensures inv(s, n),
{
    assert forall|c: int| #[trigger] cpu_ok(s, n, c) by {
        if 0 <= c < n { assert(s.ack[c] == 0 && s.fresh[c] == 0); }
    }
}

pub proof fn lemma_step_inv(s: St, t: St, n: int)
    requires inv(s, n), step(s, t, n),
    ensures inv(t, n),
{
    if publish(s, t) {
        assert forall|c: int| #[trigger] cpu_ok(t, n, c) by { assert(cpu_ok(s, n, c)); }
        assert forall|i: int| #[trigger] t.inst.contains_key(i) implies {
            let x = t.inst[i];
            &&& 0 <= x.cpu < n &&& x.v <= t.gen &&& x.flushed ==> x.v <= t.fresh[x.cpu]
        } by { assert(s.inst.contains_key(i)); }
    } else if exists|i: int, c: int| read(s, t, n, i, c) {
        let (i, c) = choose|i: int, c: int| read(s, t, n, i, c);
        assert forall|c2: int| #[trigger] cpu_ok(t, n, c2) by { assert(cpu_ok(s, n, c2)); }
        assert forall|j: int| #[trigger] t.inst.contains_key(j) implies {
            let x = t.inst[j];
            &&& 0 <= x.cpu < n &&& x.v <= t.gen &&& x.flushed ==> x.v <= t.fresh[x.cpu]
        } by { if j != i { assert(s.inst.contains_key(j)); } }
    } else if exists|i: int| flush(s, t, i) {
        let i = choose|i: int| flush(s, t, i);
        let c = s.inst[i].cpu;
        assert forall|c2: int| #[trigger] cpu_ok(t, n, c2) by {
            assert(cpu_ok(s, n, c2));
            assert(cpu_ok(s, n, c));
        }
        assert forall|j: int| #[trigger] t.inst.contains_key(j) implies {
            let x = t.inst[j];
            &&& 0 <= x.cpu < n &&& x.v <= t.gen &&& x.flushed ==> x.v <= t.fresh[x.cpu]
        } by {
            assert(s.inst.contains_key(j));
            assert(cpu_ok(s, n, s.inst[j].cpu));
            assert(cpu_ok(s, n, c));
        }
    } else {
        let i = choose|i: int| ack(s, t, i);
        let c = s.inst[i].cpu;
        assert forall|c2: int| #[trigger] cpu_ok(t, n, c2) by {
            assert(cpu_ok(s, n, c2));
            assert(cpu_ok(s, n, c));
        }
        assert forall|j: int| #[trigger] t.inst.contains_key(j) implies {
            let x = t.inst[j];
            &&& 0 <= x.cpu < n &&& x.v <= t.gen &&& x.flushed ==> x.v <= t.fresh[x.cpu]
        } by { assert(s.inst.contains_key(j)); }
    }
}

/// What `all_acked` returning true means: no CPU [`blocks`] `g`.
pub open spec fn all_acked(s: St, n: int, me: int, target: spec_fn(int) -> bool, g: int) -> bool {
    forall|c: int| 0 <= c < n && c != me && #[trigger] target(c) ==> s.ack[c] >= g
}

/// Every target other than the initiator flushed after `g` was published.
pub open spec fn all_flushed(s: St, n: int, me: int, target: spec_fn(int) -> bool, g: int) -> bool {
    forall|c: int| 0 <= c < n && c != me && #[trigger] target(c) ==> s.fresh[c] >= g
}

pub proof fn lemma_acked_implies_flushed(s: St, n: int, me: int, target: spec_fn(int) -> bool, g: int)
    requires inv(s, n), all_acked(s, n, me, target, g),
    ensures all_flushed(s, n, me, target, g),
{
    assert forall|c: int| 0 <= c < n && c != me && #[trigger] target(c) implies s.fresh[c] >= g by {
        assert(cpu_ok(s, n, c));
    }
}

/// Any execution from the initial state, any CPU count `n`.
pub proof fn lemma_trace_inv(tr: Seq<St>, n: int, k: int)
    requires
        tr.len() > 0, init(tr[0], n), 0 <= k < tr.len(),
        forall|j: int| 0 <= j < tr.len() - 1 ==> step(#[trigger] tr[j], tr[j + 1], n),
    ensures inv(tr[k], n),
    decreases k,
{
    if k == 0 {
        lemma_init_inv(tr[0], n);
    } else {
        lemma_trace_inv(tr, n, k - 1);
        lemma_step_inv(tr[k - 1], tr[k], n);
    }
}

/// The shootdown theorem: on any execution, once `all_acked` holds for
/// generation `g`, every target CPU flushed after `g` was published.
pub proof fn lemma_trace_acked_implies_flushed(
    tr: Seq<St>, n: int, k: int, me: int, target: spec_fn(int) -> bool, g: int,
)
    requires
        tr.len() > 0, init(tr[0], n), 0 <= k < tr.len(),
        forall|j: int| 0 <= j < tr.len() - 1 ==> step(#[trigger] tr[j], tr[j + 1], n),
        all_acked(tr[k], n, me, target, g),
    ensures all_flushed(tr[k], n, me, target, g),
{
    lemma_trace_inv(tr, n, k);
    lemma_acked_implies_flushed(tr[k], n, me, target, g);
}

/// The production scan reads each target at a different instant. A nested
/// responder may subsequently overwrite an ack with an older generation, so
/// a successful scan need not imply a simultaneous all_acked snapshot.
/// Completed flushes, unlike ack slots, cannot go backwards.
pub proof fn lemma_fresh_persists(tr: Seq<St>, n: int, c: int, a: int, b: int)
    requires
        0 <= c < n, 0 <= a <= b < tr.len(), init(tr[0], n),
        forall|j: int| 0 <= j < tr.len() - 1 ==> step(#[trigger] tr[j], tr[j + 1], n),
    ensures tr[a].fresh[c] <= tr[b].fresh[c],
    decreases b - a,
{
    if a < b {
        lemma_fresh_persists(tr, n, c, a, b - 1);
        let s = tr[b - 1];
        let t = tr[b];
        lemma_trace_inv(tr, n, b - 1);
        assert(cpu_ok(s, n, c));
        assert(step(s, t, n));
        if exists|i: int| flush(s, t, i) {
            let i = choose|i: int| flush(s, t, i);
        }
    }
}

pub proof fn lemma_scan_implies_flushed(tr: Seq<St>, n: int, end: int, me: int,
    target: spec_fn(int) -> bool, observed: spec_fn(int) -> int, g: int)
    requires
        0 <= end < tr.len(), init(tr[0], n),
        forall|j: int| 0 <= j < tr.len() - 1 ==> step(#[trigger] tr[j], tr[j + 1], n),
        forall|c: int| 0 <= c < n && c != me && #[trigger] target(c) ==>
            0 <= observed(c) <= end && tr[observed(c)].ack[c] >= g,
    ensures all_flushed(tr[end], n, me, target, g),
{
    assert forall|c: int| 0 <= c < n && c != me && #[trigger] target(c) implies tr[end].fresh[c] >= g by {
        lemma_trace_inv(tr, n, observed(c));
        assert(cpu_ok(tr[observed(c)], n, c));
        lemma_fresh_persists(tr, n, c, observed(c), end);
    }
}

/// A high observed ACK must come from a completed instance, not merely
/// from a high ghost freshness watermark. Trace that instance backwards
/// through nested responders, allowing ID reuse after retirement.
pub open spec fn credited(s: St, c: int, g: int) -> bool {
    s.ack[c] >= g || exists|i: int| #[trigger] s.inst.contains_key(i)
        && s.inst[i].cpu == c && s.inst[i].v >= g && s.inst[i].flushed
}

pub open spec fn witnessed(tr: Seq<St>, start: int, end: int, c: int, g: int) -> bool {
    exists|j: int, i: int| start < j < end && #[trigger] flush(tr[j], tr[j+1], i)
        && tr[j].inst[i].cpu == c && tr[j].inst[i].v >= g
}

pub proof fn lemma_credit_witness(tr: Seq<St>, n: int, start: int, end: int, c: int, g: int)
    requires
        0 <= c < n, 0 <= start <= end < tr.len(), init(tr[0], n), tr[start].gen < g,
        forall|j: int| 0 <= j < tr.len() - 1 ==> step(#[trigger] tr[j], tr[j + 1], n),
        credited(tr[end], c, g),
    ensures witnessed(tr, start, end, c, g),
    decreases end - start,
{
    let t = tr[end];
    if end == start {
        lemma_trace_inv(tr, n, end);
        assert(cpu_ok(t, n, c));
        return;
    }
    let j = end - 1;
    let s = tr[j];
    assert(step(s, t, n));
    if credited(s, c, g) {
        lemma_credit_witness(tr, n, start, j, c, g);
        return;
    }
    if exists|i: int| ack(s, t, i) {
        let i = choose|i: int| ack(s, t, i);
        assert(s.inst.contains_key(i));
    } else if exists|i: int, d: int| read(s, t, n, i, d) {
        let (i, d) = choose|i: int, d: int| read(s, t, n, i, d);
    } else if exists|i: int| flush(s, t, i) {
        let i = choose|i: int| flush(s, t, i);
        lemma_trace_inv(tr, n, j);
        assert(s.inst.contains_key(i));
        assert(s.inst[i].cpu == c && s.inst[i].v >= g);
        assert(start < j);
        assert(flush(tr[j], tr[j+1], i));
    }
}

/// Each target has its own post-publication flush before its scan read.
/// Later ACK regressions cannot remove this event. No atomic scan assumed.
pub proof fn lemma_scan_witnesses(tr: Seq<St>, n: int, start: int, end: int, me: int,
    target: spec_fn(int) -> bool, observed: spec_fn(int) -> int, g: int)
    requires
        0 <= start < end < tr.len(), init(tr[0], n),
        publish(tr[start], tr[start+1]), tr[start+1].gen == g,
        forall|j: int| 0 <= j < tr.len() - 1 ==> step(#[trigger] tr[j], tr[j + 1], n),
        forall|c: int| 0 <= c < n && c != me && #[trigger] target(c) ==>
            start < observed(c) <= end && tr[observed(c)].ack[c] >= g,
    ensures forall|c: int| 0 <= c < n && c != me && #[trigger] target(c) ==>
        witnessed(tr, start, observed(c), c, g),
{
    assert forall|c: int| 0 <= c < n && c != me && #[trigger] target(c) implies
        witnessed(tr, start, observed(c), c, g) by {
        lemma_credit_witness(tr, n, start, observed(c), c, g);
    }
}

} // verus!
