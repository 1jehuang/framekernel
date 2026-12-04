//! Per-process `CLOCK_MONOTONIC` across snapshot freeze/thaw/fork. Verus
//! (`crates/kernel/verus/clock_resync.rs`) proves, over all u64 inputs and
//! for freeze/thaw chains of ANY length: a thawed clone resumes at exactly
//! its value at freeze (never backward, never forward), then advances with
//! the host clock with zero drift.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

/// Wrapping u64 arithmetic as integers mod 2^64.
pub open spec fn wsub(a: u64, b: u64) -> u64 {
    ((a as int - b as int) % 0x1_0000_0000_0000_0000) as u64
}

pub open spec fn wadd(a: u64, b: u64) -> u64 {
    ((a as int + b as int) % 0x1_0000_0000_0000_0000) as u64
}

/// One freeze/thaw step `(frozen_ns, now_ns)`.
pub open spec fn chain(lag: u64, steps: Seq<(u64, u64)>) -> u64
    decreases steps.len(),
{
    if steps.len() == 0 {
        lag
    } else {
        let l = chain(lag, steps.drop_last());
        let (f, n) = steps.last();
        wadd(l, wsub(n, f))
    }
}

/// Thaw resumes exactly at the frozen value, then advances by exactly `dt`
/// with no drift while the result fits in u64.
pub proof fn lemma_thaw_exact(lag: u64, frozen: u64, now: u64, dt: u64)
    ensures
        wsub(now, wadd(lag, wsub(now, frozen))) == wsub(frozen, lag),
        wsub(frozen, lag) as int + dt as int <= u64::MAX ==>
            wsub(wadd(now, dt), wadd(lag, wsub(now, frozen))) == wsub(frozen, lag) + dt,
{
}

/// Any chain of freeze/thaw steps: after the last thaw the clock reads
/// exactly what it read at the last freeze.
pub proof fn lemma_chain_resumes(lag: u64, steps: Seq<(u64, u64)>)
    requires steps.len() > 0,
    ensures ({
        let (f, n) = steps.last();
        wsub(n, chain(lag, steps)) == wsub(f, chain(lag, steps.drop_last()))
    }),
{
    let (f, n) = steps.last();
    lemma_thaw_exact(chain(lag, steps.drop_last()), f, n, 0);
}

} // verus!

/// A process's `CLOCK_MONOTONIC` at host monotonic time `host_ns`, given its
/// lag behind the shared timeline (`ProcessContext::mono_lag`, wrapping).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == wsub(host_ns, mono_lag),
))]
pub const fn guest_mono(host_ns: u64, mono_lag: u64) -> u64 {
    host_ns.wrapping_sub(mono_lag)
}

/// `mono_lag` of a clone thawed at host time `now_ns` from a process frozen
/// at host time `frozen_ns` with lag `src_lag`: the frozen interval is
/// excluded (Linux suspend semantics), so the clone resumes at exactly the
/// `CLOCK_MONOTONIC` value it had at freeze on every path, including a thaw
/// whose host clock is behind the freeze clock (cross-boot import).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == wadd(src_lag, wsub(now_ns, frozen_ns)),
))]
pub const fn thaw_mono_lag(src_lag: u64, frozen_ns: u64, now_ns: u64) -> u64 {
    src_lag.wrapping_add(now_ns.wrapping_sub(frozen_ns))
}
