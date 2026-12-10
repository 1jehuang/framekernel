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

/// Image import then thaw: a clone imported at host time `mono_ns` with the
/// exported CLOCK_MONOTONIC `guest` (the snapshot's frozen time becomes
/// `mono_ns`), thawed at any later or earlier host time `now`, resumes at
/// exactly `guest`.
pub proof fn lemma_import_then_thaw(mono_ns: u64, guest: u64, now: u64)
    ensures
        wsub(mono_ns, wsub(mono_ns, guest)) == guest,
        wsub(now, wadd(wsub(mono_ns, guest), wsub(now, mono_ns))) == guest,
{
    lemma_thaw_exact(wsub(mono_ns, guest), mono_ns, now, 0);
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

/// `mono_lag` of a process imported from an image at host time `mono_ns`
/// (the snapshot's new frozen time) whose exported CLOCK_MONOTONIC is
/// `guest`: it reads exactly `guest` at `mono_ns`, so a later thaw
/// (`thaw_mono_lag`) resumes at `guest` (`lemma_import_then_thaw`).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == wsub(mono_ns, guest), wsub(mono_ns, r) == guest,
))]
pub const fn import_mono_lag(mono_ns: u64, guest: u64) -> u64 {
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_import_then_thaw(mono_ns, guest, mono_ns);
    }
    mono_ns.wrapping_sub(guest)
}

/// A process's `CLOCK_BOOTTIME` at host time `host_ns`. Locally it is the
/// host clock (it includes frozen time, like Linux suspend). A clone imported
/// onto a younger boot leads the host (`mono_lag` wraps negative); BOOTTIME
/// then follows its MONOTONIC so it never reads below it and never jumps
/// back to the young host's clock (`prove_boottime_ge_mono_and_monotone`).
#[inline]
pub const fn guest_boot(host_ns: u64, mono_lag: u64) -> u64 {
    if (mono_lag as i64) < 0 {
        guest_mono(host_ns, mono_lag)
    } else {
        host_ns
    }
}

#[cfg(kani)]
mod boot_proofs {
    use super::*;

    /// For any lag with |lag| < 2^63 and host times that do not wrap:
    /// BOOTTIME >= MONOTONIC, BOOTTIME advances exactly with the host
    /// (zero drift), and a live thaw (lag grows by the frozen interval)
    /// never moves BOOTTIME backward.
    #[kani::proof]
    fn prove_boottime_ge_mono_and_monotone() {
        let (h, d, lag): (u64, u64, u64) = (kani::any(), kani::any(), kani::any());
        // Guest clocks stay in [0, 2^63): no process has run for 292 years.
        let g = guest_mono(h, lag);
        kani::assume(g < 1 << 63 && h < 1 << 63 && d < 1 << 62);
        kani::assume(h.checked_add(d).is_some_and(|x| x < 1 << 63));
        let b = guest_boot(h, lag);
        assert!(b >= g);
        assert!(guest_boot(h + d, lag) == b + d);
        // Live thaw on the same host, frozen for `d`: no backward step.
        let thawed = thaw_mono_lag(lag, h, h + d);
        assert!(guest_boot(h + d, thawed) >= b);
    }
}
