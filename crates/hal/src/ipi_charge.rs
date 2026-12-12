//! Pure core of the per-tenant IPI rate quota (K-e): a token bucket over
//! the TSC. Every IPI a tenant causes (user-scoped TLB shootdown rounds in
//! `tlb::X86::send_ipi`, scheduler kicks/kills in
//! `percpu::send_resched_ipi_charged`) must first take a token through
//! [`take`] (`ipi_bucket`, Loom-checked atomics); with none left the send
//! still goes out and books debt that the charging CPU alone pays, waiting
//! for [`refill`] to mint tokens from the TSC, at its next lock-free point
//! (`ipi_quota::pay_debt`). IPIs are never dropped or delayed at the send.
//!
//! This exact file is compiled by rustc into `hal` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/ipi_charge.rs`).
//!
//! Proved (unbounded): [`refill`] mints whole tokens only for whole elapsed
//! periods, advances `last` by exactly that many periods (never past `now`)
//! and never exceeds `burst`; [`take`] grants `n` tokens only if present.
//! Over any history of refills and takes, the IPIs granted plus the tokens
//! left never exceed the starting tokens plus the periods elapsed
//! (`lemma_history_bounded`): at most `burst + (T - last0) / period` IPIs by
//! time `T`.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Claim the whole `period`s elapsed since `*last` (the remainder carries):
/// `*last` advances by `k * period`, never past `now`; returns `k`.
#[cfg_attr(verus_keep_ghost, verus_spec(k =>
    requires
        period > 0,
    ensures
        now <= *old(last) ==> k == 0 && *final(last) == *old(last),
        now > *old(last) ==> k == (now - *old(last)) / (period as int)
            && *final(last) == *old(last) + k * period
            && *final(last) <= now,
))]
pub fn mint(last: &mut u64, now: u64, period: u64) -> u64 {
    if now <= *last {
        return 0;
    }
    let d = now - *last;
    let k = d / period;
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(k * period <= d) by (nonlinear_arith)
            requires k == d / period, period > 0;
    }
    *last += k * period;
    k
}

/// Credit `k` minted tokens, capped at `burst`.
#[cfg_attr(verus_keep_ghost, verus_spec(
    requires
        *old(tokens) <= burst,
    ensures
        *final(tokens) == if *old(tokens) + k >= burst { burst as int } else { *old(tokens) + k },
))]
pub fn credit(tokens: &mut u64, k: u64, burst: u64) {
    *tokens = if k >= burst - *tokens {
        burst
    } else {
        *tokens + k
    };
}

/// Sequential refill: [`mint`] then [`credit`] (the runtime does the two
/// steps with separate atomics; each period is minted once by the CAS on
/// `last`, so concurrent refills never mint more than this).
#[cfg_attr(verus_keep_ghost, verus_spec(
    requires
        period > 0,
        *old(tokens) <= burst,
    ensures
        *final(tokens) <= burst,
        forall |s: St| s.t == *old(tokens) && s.last == *old(last) ==> {
            let e = #[trigger] step(s, burst as nat, period as nat, Step::Refill(now as nat));
            &&& e.t == *final(tokens)
            &&& e.last == *final(last)
            &&& e.granted == s.granted
            &&& e.minted == s.minted + (if now > s.last { (now - s.last) / (period as int) } else { 0int })
        },
        now <= *old(last) ==> *final(last) == *old(last) && *final(tokens) == *old(tokens),
        now > *old(last) ==> ({
            let k = (now - *old(last)) / (period as int);
            &&& *final(last) == *old(last) + k * period
            &&& *final(last) <= now
            &&& *final(tokens) == if *old(tokens) + k >= burst { burst as int } else { *old(tokens) + k }
        }),
))]
pub fn refill(tokens: &mut u64, last: &mut u64, now: u64, burst: u64, period: u64) {
    let k = mint(last, now, period);
    credit(tokens, k, burst);
}

/// Take `n` tokens: `true` (tokens reduced by `n`) iff `*tokens >= n`.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == (*old(tokens) >= n),
        forall |s: St, b: nat, p: nat| s.t == *old(tokens) ==> {
            let e = #[trigger] step(s, b, p, Step::Take(n as nat));
            &&& e.t == *final(tokens)
            &&& e.last == s.last
            &&& e.minted == s.minted
            &&& e.granted == s.granted + (if r { n as nat } else { 0nat })
        },
        r ==> *final(tokens) == *old(tokens) - n,
        !r ==> *final(tokens) == *old(tokens),
))]
pub fn take(tokens: &mut u64, n: u64) -> bool {
    if *tokens < n {
        return false;
    }
    *tokens -= n;
    true
}

#[cfg(verus_keep_ghost)]
verus! {

/// One step of a quota history: a refill at time `now` or a take of `n`.
pub enum Step {
    Refill(nat),
    Take(nat),
}

/// Bucket state: tokens, last refill time, periods minted, IPIs granted.
pub struct St {
    pub t: nat,
    pub last: nat,
    pub minted: nat,
    pub granted: nat,
}

pub open spec fn step(s: St, burst: nat, period: nat, x: Step) -> St {
    match x {
        Step::Refill(now) => if now <= s.last { s } else {
            let k = ((now - s.last) as nat) / period;
            St {
                t: if s.t + k >= burst { burst } else { s.t + k },
                last: s.last + k * period,
                minted: s.minted + k,
                granted: s.granted,
            }
        },
        Step::Take(n) => if s.t >= n {
            St { t: (s.t - n) as nat, last: s.last, minted: s.minted, granted: s.granted + n }
        } else { s },
    }
}

pub open spec fn run(s: St, burst: nat, period: nat, h: Seq<Step>) -> St
    decreases h.len(),
{
    if h.len() == 0 { s } else { run(step(s, burst, period, h[0]), burst, period, h.drop_first()) }
}

/// Any history: granted + left <= start + minted, and `last` moved by
/// exactly `minted` whole periods. With `minted == (last - last0) / period`
/// this is at most `burst + (T - last0) / period` IPIs by time `T`.
pub proof fn lemma_history_bounded(s: St, burst: nat, period: nat, h: Seq<Step>)
    requires
        period > 0,
        s.t <= burst,
    ensures
        ({
            let e = run(s, burst, period, h);
            &&& e.t <= burst
            &&& e.granted + e.t <= s.granted + s.t + (e.minted - s.minted)
            &&& e.minted >= s.minted
            &&& e.last == s.last + (e.minted - s.minted) * period
        }),
    decreases h.len(),
{
    if h.len() > 0 {
        let s2 = step(s, burst, period, h[0]);
        match h[0] {
            Step::Refill(now) => {
                if now > s.last {
                    let k = ((now - s.last) as nat) / period;
                    assert(s2.minted - s.minted == k);
                    assert(s2.last == s.last + (s2.minted - s.minted) * period);
                } else {
                    assert(s2.minted - s.minted == 0);
                    assert(s2.last == s.last + (s2.minted - s.minted) * period) by (nonlinear_arith)
                        requires s2.last == s.last, s2.minted - s.minted == 0;
                }
            },
            Step::Take(n) => {
                assert(s2.minted - s.minted == 0);
                assert(s2.last == s.last + (s2.minted - s.minted) * period) by (nonlinear_arith)
                    requires s2.last == s.last, s2.minted - s.minted == 0;
            },
        }
        lemma_history_bounded(s2, burst, period, h.drop_first());
        let e = run(s2, burst, period, h.drop_first());
        assert(e.last == s.last + (e.minted - s.minted) * period) by (nonlinear_arith)
            requires
                e.last == s2.last + (e.minted - s2.minted) * period,
                s2.last == s.last + (s2.minted - s.minted) * period,
                e.minted >= s2.minted,
                s2.minted >= s.minted;
    }
}

} // verus!
