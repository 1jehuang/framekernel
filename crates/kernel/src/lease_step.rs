//! THREAD-SMP step 4: decisions of the lease reclaim handshake
//! (`lease_handshake.rs` calls these) and a Verus proof (root
//! `crates/kernel/verus/lease_step.rs`) that the handshake never frees an
//! address space a CPU is still on.
//!
//! The model ([`St`], [`Step`]) has any number of lessee CPUs and one
//! reclaimer, and interleaves their atomic actions arbitrarily (Verus
//! atomics are sequentially consistent; x86-TSO keeps each CPU's stores in
//! order, which is all the argument uses). Each action is one production
//! access of `Lease` or the CR3 switch around it:
//!
//! * lessee (`lease::take` under `SCHED`): `publish` sets `held_pid`,
//!   `held`, `pid`; then loads the leased root into CR3; `merge_step`
//!   ([`merge_plan`]): deposit if `want`, else the `try_lock` hand-back
//!   (only while the reclaimer does not hold `SCHED`); `pid = 0`; switch CR3
//!   back to the kernel root; `left` clears `held`.
//! * reclaimer (`lease::reclaim`, `SCHED` held throughout, then
//!   `destroy_user_pml4`): `request` each CPU ([`request_hits`]), wait for
//!   each flagged CPU until [`is_settled`] and `finish`, free the root,
//!   release `SCHED`.
//!
//! Proved for every trace (`lemma_trace_safe`): when the reclaimer frees
//! root `r`, no CPU has `r` loaded. And (`lemma_waited_cpu_progresses`) a
//! CPU the reclaimer waits on always has a step that needs no lock and
//! moves it toward `held != r`, so the wait cannot deadlock on `SCHED`.
//!
//! `lemma_deposit_target` also rules out stale requests routing a live
//! image to a different root or pid in the modeled handshake.
//!
//! Assumptions (stated, not proved here): a root is leased only by its one
//! owning pid (`own`; CLONE_VM sharers free the root only at the last
//! `mm_put`); `publish` happens under `SCHED` before the CR3 load and
//! `left` after the switch back (call-site order in `lease.rs`); all CPUs
//! share the reclaimer's lease epoch; `request`/`settled` read each field
//! atomically.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// What one `merge_step` does.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Plan {
    /// No lease on this CPU.
    Nothing,
    /// A reclaimer waits: hand the image to the slot (no lock).
    Deposit,
    /// Try the ordinary hand-back under the owner's locks (`try_lock`).
    TryLocked,
}

#[cfg(verus_keep_ghost)]
verus! {

pub open spec fn request_spec(held: u64, held_pid: u64, pml4: u64, pid: u64) -> bool {
    held == pml4 && held_pid == pid
}

pub open spec fn settled_spec(held: u64, pml4: u64) -> bool {
    held != pml4
}

pub open spec fn plan_spec(pid: u64, want: bool) -> Plan {
    if pid == 0 { Plan::Nothing } else if want { Plan::Deposit } else { Plan::TryLocked }
}

} // verus!

/// Reclaimer: must it wait for a CPU whose lease fields read `held`,
/// `held_pid`, to leave root `pml4` of `pid`?
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == request_spec(held, held_pid, pml4, pid)))]
#[inline]
pub fn request_hits(held: u64, held_pid: u64, pml4: u64, pid: u64) -> bool {
    held == pml4 && held_pid == pid
}

/// Reclaimer: has the CPU left `pml4`?
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == settled_spec(held, pml4)))]
#[inline]
pub fn is_settled(held: u64, pml4: u64) -> bool {
    held != pml4
}

/// Lessee: the hand-back of one `merge_step` for lease `pid` and `want`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == plan_spec(pid, want)))]
#[inline]
pub fn merge_plan(pid: u64, want: bool) -> Plan {
    if pid == 0 {
        Plan::Nothing
    } else if want {
        Plan::Deposit
    } else {
        Plan::TryLocked
    }
}

#[cfg(verus_keep_ghost)]
verus! {

/// Lessee program counter.
pub enum Pc {
    Idle,
    /// Lease published, CR3 not yet loaded.
    Published,
    /// On the leased root (Ring 3 or a kernel entry before the hand-back).
    Running,
    /// Locked hand-back done, `pid = 0` not yet stored.
    Handed,
    /// Handed back, still on the leased root.
    Leaving,
    /// Back on the kernel root, `left` not yet called.
    Off,
}

pub struct Cpu {
    pub pc: Pc,
    pub pid: u64,
    pub held: u64,
    pub held_pid: u64,
    pub want: bool,
    /// Ghost: the user root loaded in CR3 (0: kernel root).
    pub on: u64,
    /// Ghost counts at the deposit and matching wait linearization points.
    pub posted: nat,
    pub consumed: nat,
    pub occupied: bool,
}

/// Reclaimer phase.
pub enum Rp {
    Free,
    Req(nat),
    Wait(nat),
    /// `destroy_user_pml4(r)` runs.
    Freed,
}

pub struct St {
    pub cpus: Seq<Cpu>,
    pub mine: Seq<bool>,
    /// The reclaimer holds `SCHED`.
    pub rl: bool,
    pub rp: Rp,
    pub r: u64,
    pub p: u64,
}

pub enum Step {
    Take(int, u64),
    Load(int),
    Merge(int),
    Handed(int),
    Leave(int),
    Left(int),
    Begin(u64),
    Request,
    RequestDone,
    Wait,
    Free,
    Release,
}

pub open spec fn upd(s: St, c: int, x: Cpu) -> St {
    St { cpus: s.cpus.update(c, x), ..s }
}

pub open spec fn enabled(s: St, st: Step, own: spec_fn(u64) -> u64) -> bool {
    let n = s.cpus.len() as int;
    match st {
        Step::Take(c, root) => 0 <= c < n && s.cpus[c].pc == Pc::Idle && !s.rl && root != 0
            && own(root) != 0,
        Step::Load(c) => 0 <= c < n && s.cpus[c].pc == Pc::Published,
        Step::Merge(c) => 0 <= c < n && s.cpus[c].pc == Pc::Running,
        Step::Handed(c) => 0 <= c < n && s.cpus[c].pc == Pc::Handed,
        Step::Leave(c) => 0 <= c < n && s.cpus[c].pc == Pc::Leaving,
        Step::Left(c) => 0 <= c < n && s.cpus[c].pc == Pc::Off,
        Step::Begin(r) => s.rp == Rp::Free && !s.rl && r != 0,
        Step::Request => s.rp matches Rp::Req(k) && k < n,
        Step::RequestDone => s.rp == Rp::Req(n as nat),
        Step::Wait => s.rp matches Rp::Wait(k) && k < n && (!s.mine[k as int]
            || settled_spec(s.cpus[k as int].held, s.r)),
        Step::Free => s.rp == Rp::Wait(n as nat),
        Step::Release => s.rp == Rp::Freed,
    }
}

pub open spec fn apply(s: St, st: Step, own: spec_fn(u64) -> u64) -> St {
    let n = s.cpus.len() as int;
    match st {
        Step::Take(c, root) => upd(s, c, Cpu { pc: Pc::Published, pid: own(root), held: root,
            held_pid: own(root), ..s.cpus[c] }),
        Step::Load(c) => upd(s, c, Cpu { pc: Pc::Running, on: s.cpus[c].held, ..s.cpus[c] }),
        Step::Merge(c) => match plan_spec(s.cpus[c].pid, s.cpus[c].want) {
            Plan::Deposit => upd(s, c, Cpu { pc: Pc::Leaving, pid: 0,
                occupied: true, posted: s.cpus[c].posted + 1, ..s.cpus[c] }),
            Plan::TryLocked => if !s.rl { upd(s, c, Cpu { pc: Pc::Handed, ..s.cpus[c] }) } else { s },
            Plan::Nothing => s,
        },
        Step::Handed(c) => upd(s, c, Cpu { pc: Pc::Leaving, pid: 0, ..s.cpus[c] }),
        Step::Leave(c) => upd(s, c, Cpu { pc: Pc::Off, on: 0, ..s.cpus[c] }),
        Step::Left(c) => upd(s, c, Cpu { pc: Pc::Idle, held: 0, ..s.cpus[c] }),
        Step::Begin(r) => St { rl: true, rp: Rp::Req(0), r, p: own(r),
            mine: Seq::new(n as nat, |i: int| false), ..s },
        Step::Request => match s.rp {
            Rp::Req(k) => {
                let x = s.cpus[k as int];
                let hit = request_spec(x.held, x.held_pid, s.r, s.p);
                let s1 = if hit { upd(s, k as int, Cpu { want: true, ..x }) } else { s };
                St { mine: s.mine.update(k as int, hit), rp: Rp::Req(k + 1), ..s1 }
            },
            _ => s,
        },
        Step::RequestDone => St { rp: Rp::Wait(0), ..s },
        Step::Wait => match s.rp {
            Rp::Wait(k) => {
                let x = s.cpus[k as int];
                let s1 = if s.mine[k as int] { upd(s, k as int, Cpu {
                    want: false, occupied: false,
                    consumed: if x.occupied { x.consumed + 1 } else { x.consumed }, ..x }) } else { s };
                St { rp: Rp::Wait(k + 1), ..s1 }
            },
            _ => s,
        },
        Step::Free => St { rp: Rp::Freed, ..s },
        Step::Release => St { rp: Rp::Free, rl: false, ..s },
    }
}

pub open spec fn cpu_ok(x: Cpu, own: spec_fn(u64) -> u64) -> bool {
    &&& x.posted == x.consumed + (if x.occupied { 1nat } else { 0nat })
    &&& x.occupied ==> x.want && x.pid == 0
    &&& x.pc == Pc::Idle ==> x.on == 0 && x.held == 0
    &&& (x.pc == Pc::Published || x.pc == Pc::Off) ==> x.on == 0
    &&& x.pc == Pc::Published ==> x.held != 0
    &&& (x.pc == Pc::Running || x.pc == Pc::Handed || x.pc == Pc::Leaving)
        ==> x.on == x.held && x.held != 0
    &&& (x.pc == Pc::Leaving || x.pc == Pc::Off) ==> x.pid == 0
    &&& x.pid != 0 ==> x.held != 0 && x.pid == x.held_pid
    &&& x.held != 0 ==> x.held_pid == own(x.held)
    &&& (x.pc == Pc::Published || x.pc == Pc::Running || x.pc == Pc::Handed) ==> x.pid != 0
}

pub open spec fn inv(s: St, own: spec_fn(u64) -> u64) -> bool {
    let n = s.cpus.len() as int;
    &&& s.mine.len() == s.cpus.len()
    &&& s.rl <==> s.rp != Rp::Free
    &&& forall|c: int| 0 <= c < n ==> cpu_ok(#[trigger] s.cpus[c], own)
    // A request can outlive `left`, but not the matching `finish`.
    &&& forall|c: int| 0 <= c < n && #[trigger] s.cpus[c].want ==> {
        &&& s.mine[c]
        &&& s.cpus[c].held == 0 || s.cpus[c].held == s.r
        &&& match s.rp {
            Rp::Req(k) => c < k,
            Rp::Wait(k) => k <= c,
            _ => false,
        }
    }
    &&& s.rp != Rp::Free ==> s.r != 0 && s.p == own(s.r)
    &&& match s.rp {
        Rp::Free => true,
        Rp::Req(k) => k <= n
            && (forall|c: int| 0 <= c < k ==> (#[trigger] s.mine[c] ==> s.cpus[c].want)
                && (!s.mine[c] ==> s.cpus[c].held != s.r))
            && (forall|c: int| k <= c < n ==> !#[trigger] s.mine[c]),
        Rp::Wait(k) => k <= n
            && (forall|c: int| 0 <= c < k ==> #[trigger] s.cpus[c].held != s.r)
            && (forall|c: int| k <= c < n ==> (#[trigger] s.mine[c] ==> s.cpus[c].want)
                && (!s.mine[c] ==> s.cpus[c].held != s.r)),
        Rp::Freed => forall|c: int| 0 <= c < n ==> #[trigger] s.cpus[c].held != s.r,
    }
}

pub open spec fn init(s: St) -> bool {
    &&& s.mine.len() == s.cpus.len()
    &&& !s.rl && s.rp == Rp::Free
    &&& forall|c: int| 0 <= c < s.cpus.len() ==> #[trigger] s.cpus[c] == (Cpu {
        pc: Pc::Idle, pid: 0, held: 0, held_pid: 0, want: false, on: 0, posted: 0, consumed: 0, occupied: false })
}

/// A deposit belongs to this reclaim operation, even across lease reuse.
pub proof fn lemma_deposit_target(s: St, c: int, own: spec_fn(u64) -> u64)
    requires
        inv(s, own),
        0 <= c < s.cpus.len(),
        plan_spec(s.cpus[c].pid, s.cpus[c].want) == Plan::Deposit,
    ensures
        s.rl && s.mine[c],
        !s.cpus[c].occupied,
        s.cpus[c].held == s.r,
        s.cpus[c].pid == s.p,
{
    assert(cpu_ok(s.cpus[c], own));
}

/// Across all completed rounds the per-CPU deposit and take counts agree.
/// This is a safety result, not a bound on when a pending wait finishes.
pub proof fn lemma_slot_balance(s: St, c: int, own: spec_fn(u64) -> u64)
    requires inv(s, own), 0 <= c < s.cpus.len(),
    ensures
        s.cpus[c].consumed <= s.cpus[c].posted <= s.cpus[c].consumed + 1,
        s.cpus[c].occupied <==> s.cpus[c].posted > s.cpus[c].consumed,
        s.cpus[c].occupied ==> s.rl && s.mine[c] && s.cpus[c].want,
        (s.rp == Rp::Free || s.rp == Rp::Freed) ==> s.cpus[c].posted == s.cpus[c].consumed,
{
    assert(cpu_ok(s.cpus[c], own));
}

/// Balance alone would also hold if both the slot and its counters were
/// omitted. Specify both event counts independently for each CPU.
pub proof fn lemma_slot_events(s: St, st: Step, c: int, own: spec_fn(u64) -> u64)
    requires inv(s, own), enabled(s, st, own), 0 <= c < s.cpus.len(),
    ensures
        apply(s, st, own).cpus[c].posted == s.cpus[c].posted +
            (if st == Step::Merge(c) && s.cpus[c].want { 1nat } else { 0nat }),
        apply(s, st, own).cpus[c].consumed == s.cpus[c].consumed +
            (if st == Step::Wait && s.rp == Rp::Wait(c as nat) && s.cpus[c].occupied
                { 1nat } else { 0nat }),
{
    assert(cpu_ok(s.cpus[c], own));
    match st {
        Step::Merge(i) => { assert(cpu_ok(s.cpus[i], own)); },
        Step::Wait => {},
        _ => {},
    }
}

/// While the root is being freed, no CPU has it loaded.
pub open spec fn safe(s: St) -> bool {
    s.rp == Rp::Freed ==> forall|c: int| 0 <= c < s.cpus.len() ==> #[trigger] s.cpus[c].on != s.r
}

pub proof fn lemma_init(s: St, own: spec_fn(u64) -> u64)
    requires init(s),
    ensures inv(s, own),
{
    assert forall|c: int| 0 <= c < s.cpus.len() implies cpu_ok(#[trigger] s.cpus[c], own) by {}
}

pub proof fn lemma_inv_safe(s: St, own: spec_fn(u64) -> u64)
    requires inv(s, own),
    ensures safe(s),
{
    if s.rp == Rp::Freed {
        assert forall|c: int| 0 <= c < s.cpus.len() implies #[trigger] s.cpus[c].on != s.r by {
            assert(cpu_ok(s.cpus[c], own));
        }
    }
}

pub proof fn lemma_step(s: St, st: Step, own: spec_fn(u64) -> u64)
    requires inv(s, own), enabled(s, st, own),
    ensures inv(apply(s, st, own), own),
{
    let s2 = apply(s, st, own);
    let n = s.cpus.len() as int;
    assert(s2.cpus.len() == n);
    match st {
        Step::Begin(r) => {
            assert forall|c: int| 0 <= c < n implies cpu_ok(#[trigger] s2.cpus[c], own) by {
                assert(s2.cpus[c] == s.cpus[c]);
            }
        },
        Step::Request => {
            if let Rp::Req(k) = s.rp {
                let x = s.cpus[k as int];
                assert(cpu_ok(x, own));
                assert forall|c: int| 0 <= c < n implies cpu_ok(#[trigger] s2.cpus[c], own) by {
                    assert(cpu_ok(s.cpus[c], own));
                }
            }
        },
        Step::Wait => {
            if let Rp::Wait(k) = s.rp {
                assert forall|c: int| 0 <= c < n implies cpu_ok(#[trigger] s2.cpus[c], own) by {
                    assert(cpu_ok(s.cpus[c], own));
                }
            }
        },
        Step::Take(c0, _) | Step::Load(c0) | Step::Merge(c0) | Step::Handed(c0)
        | Step::Leave(c0) | Step::Left(c0) => {
            assert(cpu_ok(s.cpus[c0], own));
            assert(cpu_ok(s2.cpus[c0], own)) by {
                match st {
                    Step::Merge(_) => {
                        assert(s.cpus[c0].pid != 0);
                    },
                    _ => {},
                }
            }
            assert forall|c: int| 0 <= c < n implies cpu_ok(#[trigger] s2.cpus[c], own) by {
                if c != c0 {
                    assert(s2.cpus[c] == s.cpus[c]);
                    assert(cpu_ok(s.cpus[c], own));
                }
            }
        },
        _ => {},
    }
}

/// Any trace from an initial state keeps the invariant, so every state on
/// it is safe.
pub proof fn lemma_trace_safe(s0: St, steps: Seq<Step>, own: spec_fn(u64) -> u64) -> (s: St)
    requires
        init(s0),
        forall|i: int| 0 <= i < steps.len() ==> enabled(
            run(s0, steps.take(i), own), #[trigger] steps[i], own),
    ensures s == run(s0, steps, own), inv(s, own), safe(s),
    decreases steps.len(),
{
    if steps.len() == 0 {
        lemma_init(s0, own);
        lemma_inv_safe(s0, own);
        s0
    } else {
        let m = (steps.len() - 1) as int;
        let pre = steps.take(m);
        assert forall|i: int| 0 <= i < pre.len() implies enabled(
            run(s0, pre.take(i), own), #[trigger] pre[i], own) by {
            assert(pre.take(i) =~= steps.take(i));
            assert(pre[i] == steps[i]);
        }
        let s1 = lemma_trace_safe(s0, pre, own);
        assert(steps.take(m) =~= pre);
        assert(enabled(s1, steps[m], own));
        lemma_step(s1, steps[m], own);
        assert(steps.drop_last() =~= pre);
        let s = apply(s1, steps[m], own);
        lemma_inv_safe(s, own);
        s
    }
}

pub open spec fn run(s0: St, steps: Seq<Step>, own: spec_fn(u64) -> u64) -> St
    decreases steps.len(),
{
    if steps.len() == 0 { s0 } else { apply(run(s0, steps.drop_last(), own), steps.last(), own) }
}

/// Lock-free distance of a lessee from `left`.
pub open spec fn rank(x: Cpu) -> nat {
    match x.pc {
        Pc::Idle => 0,
        Pc::Off => 1,
        Pc::Leaving => 2,
        Pc::Handed => 3,
        Pc::Running => 4,
        Pc::Published => 5,
    }
}

/// The lessee step of CPU `c` that `lemma_waited_cpu_progresses` takes.
pub open spec fn lessee_step(x: Cpu, c: int) -> Step {
    match x.pc {
        Pc::Published => Step::Load(c),
        Pc::Running => Step::Merge(c),
        Pc::Handed => Step::Handed(c),
        Pc::Leaving => Step::Leave(c),
        _ => Step::Left(c),
    }
}

/// No deadlock on `SCHED`: while the reclaimer (holding it) waits on CPU
/// `k`, that CPU has an enabled step that moves it strictly closer to
/// `left`, or it has already settled.
pub proof fn lemma_waited_cpu_progresses(s: St, own: spec_fn(u64) -> u64)
    requires
        inv(s, own),
        s.rp matches Rp::Wait(k) && k < s.cpus.len() && s.mine[k as int],
        !enabled(s, Step::Wait, own),
    ensures ({
        let k = match s.rp { Rp::Wait(k) => k as int, _ => 0 };
        let st = lessee_step(s.cpus[k], k);
        &&& enabled(s, st, own)
        &&& s.rl
        &&& rank(apply(s, st, own).cpus[k]) < rank(s.cpus[k])
    }),
{
    let k = match s.rp { Rp::Wait(k) => k as int, _ => 0 };
    assert(cpu_ok(s.cpus[k], own));
    assert(s.mine[k]);
}

} // verus!
