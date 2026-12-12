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

/// Moving both endpoints preserves their modular difference.
pub proof fn lemma_shift(a: u64, b: u64, d: u64)
    ensures wsub(wadd(a, d), wadd(b, d)) == wsub(a, b),
            wsub(wadd(a, d), b) == wadd(wsub(a, b), d),
{
}

/// Thaw resumes exactly at the frozen value, then advances by exactly `dt`
/// with no drift while the result fits in u64.
pub proof fn lemma_thaw_exact(lag: u64, frozen: u64, now: u64, dt: u64)
    ensures
        wsub(now, wadd(lag, wsub(now, frozen))) == wsub(frozen, lag),
        wsub(frozen, lag) as int + dt as int <= u64::MAX ==>
            wsub(wadd(now, dt), wadd(lag, wsub(now, frozen))) == wsub(frozen, lag) + dt,
{
    let pause = wsub(now, frozen);
    assert(wadd(frozen, pause) == now);
    lemma_shift(frozen, lag, pause);
    lemma_shift(now, wadd(lag, pause), dt);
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

/// Least suspend-inclusive value satisfying all three import floors.
pub open spec fn boot_start(host: u64, guest: u64, src: Option<u64>) -> u64 {
    let base = if guest > host { guest } else { host };
    match src {
        Some(b) => if b > base { b } else { base },
        None => base,
    }
}

pub proof fn lemma_elapsed(t: u64, lag: u64, d: u64)
    requires t as int + d <= u64::MAX, wsub(t, lag) as int + d <= u64::MAX,
    ensures wadd(t, d) == t as int + d,
            wsub(wadd(t, d), lag) == wsub(t, lag) as int + d,
{
    lemma_shift(t, lag, d);
}

/// Import, wait `frozen` before thaw, then run for `active`. Unlike
/// MONOTONIC, BOOTTIME includes the wait. Only the final BOOTTIME must fit:
/// this also bounds the host and guest timelines, even on a new host.
pub proof fn lemma_import_clock_pair(host: u64, guest: u64, src: Option<u64>,
    frozen: u64, active: u64)
    requires boot_start(host, guest, src) as int + frozen + active <= u64::MAX,
    ensures ({
        let start = boot_start(host, guest, src);
        let thaw = wadd(host, frozen);
        let now = wadd(thaw, active);
        let boot = wsub(now, wsub(host, start));
        let mono = wsub(now, wadd(wsub(host, guest), wsub(thaw, host)));
        boot == start as int + frozen + active && mono == guest as int + active
            && boot >= mono && boot >= now && (src.is_some() ==> boot >= src.unwrap())
    }),
{
    let start = boot_start(host, guest, src);
    assert(start >= host && start >= guest);
    let lag = wsub(host, start);
    assert(wsub(host, lag) == start);
    lemma_elapsed(host, lag, frozen);
    assert(wsub(wadd(host, frozen), lag) == start as int + frozen);
    lemma_elapsed(wadd(host, frozen), lag, active);
    assert(wsub(host, wsub(host, guest)) == guest);
    lemma_import_then_thaw(host, guest, wadd(host, frozen));
    lemma_thaw_exact(wsub(host, guest), host, wadd(host, frozen), active);
}

/// Non-overlapping live suspensions between import and observation.
pub open spec fn ordered(host: u64, steps: Seq<(u64, u64)>, now: u64) -> bool
    decreases steps.len(),
{
    if steps.len() == 0 {
        host <= now
    } else {
        let (f, n) = steps.last();
        f <= n && n <= now && ordered(host, steps.drop_last(), f)
    }
}

/// Independent, unbounded accounting, not a sum of wrapping clock offsets.
#[verifier::opaque]
pub open spec fn paused(steps: Seq<(u64, u64)>) -> int
    decreases steps.len(),
{
    if steps.len() == 0 {
        0
    } else {
        let (f, n) = steps.last();
        paused(steps.drop_last()) + (n as int - f)
    }
}

pub proof fn lemma_pause_budget(host: u64, steps: Seq<(u64, u64)>, now: u64)
    requires ordered(host, steps, now),
    ensures 0 <= paused(steps) <= now as int - host,
        steps.len() == 0 ==> paused(steps) == 0,
        steps.len() > 0 ==> paused(steps) == paused(steps.drop_last())
            + steps.last().1 - steps.last().0,
    decreases steps.len(),
{
    reveal(paused);
    if steps.len() > 0 {
        lemma_pause_budget(host, steps.drop_last(), steps.last().0);
    }
}

/// Across arbitrarily many suspensions after import, the BOOTTIME lead
/// grows by exactly the total paused time. No active interval is lost and
/// neither displayed clock wraps if the final BOOTTIME fits.
#[verifier::spinoff_prover]
pub proof fn lemma_import_chain(host: u64, guest: u64, src: Option<u64>,
    steps: Seq<(u64, u64)>, now: u64)
    requires ordered(host, steps, now),
        boot_start(host, guest, src) as int + now - host <= u64::MAX,
    ensures ({
        let start = boot_start(host, guest, src);
        let boot = wsub(now, wsub(host, start));
        let mono = wsub(now, chain(wsub(host, guest), steps));
        mono >= guest && boot >= mono
            && boot == start as int + now - host
            && mono == guest as int + now - host - paused(steps)
            && boot as int - mono == start as int - guest + paused(steps)
    }),
    decreases steps.len(),
{
    lemma_pause_budget(host, steps, now);
    let elapsed = (now - host) as u64;
    assert(wadd(host, elapsed) == now);
    lemma_import_clock_pair(host, guest, src, 0, elapsed);
    assert(wsub(now, wsub(host, guest)) == guest as int + now - host);
    if steps.len() > 0 {
        let (f, n) = steps.last();
        let prefix = steps.drop_last();
        lemma_pause_budget(host, prefix, f);
        lemma_import_chain(host, guest, src, prefix, f);
        let lag = chain(wsub(host, guest), prefix);
        let dt = (now - n) as u64;
        assert(wadd(n, dt) == now);
        assert(wsub(f, lag) as int + dt <= u64::MAX);
        lemma_thaw_exact(lag, f, n, dt);
    } else {
        assert(chain(wsub(host, guest), steps) == wsub(host, guest));
    }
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

/// A process's `CLOCK_BOOTTIME` at host time `host_ns`, given its BOOTTIME
/// offset `boot_lag` (`ProcessContext::boot_lag`, wrapping; 0 locally, where
/// BOOTTIME is the host clock and includes frozen time like Linux suspend).
/// A live thaw leaves `boot_lag` alone; only an import changes it
/// (`import_boot_lag`).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == wsub(host_ns, boot_lag)))]
pub const fn guest_boot(host_ns: u64, boot_lag: u64) -> u64 {
    host_ns.wrapping_sub(boot_lag)
}

/// `boot_lag` of a process imported at host time `mono_ns` whose image
/// records MONOTONIC `guest` and (newer images) BOOTTIME `src_boot`, the
/// source's suspend-inclusive value at freeze. BOOTTIME resumes at
/// `max(src_boot, guest)` when that leads the host, else follows the host,
/// so it never reads below the source's last BOOTTIME nor below the clone's
/// MONOTONIC (`prove_import_boottime_never_regresses`). Legacy images
/// (`None`) fall back to the MONOTONIC floor.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    r == wsub(mono_ns, boot_start(mono_ns, guest, src_boot)),
    wsub(mono_ns, r) == boot_start(mono_ns, guest, src_boot),
))]
pub const fn import_boot_lag(mono_ns: u64, guest: u64, src_boot: Option<u64>) -> u64 {
    let floor = match src_boot {
        Some(b) if b > guest => b,
        _ => guest,
    };
    if floor > mono_ns {
        mono_ns.wrapping_sub(floor)
    } else {
        0
    }
}

#[cfg(kani)]
mod boot_proofs {
    use super::*;

    /// Guest clocks stay in [0, 2^62) and host time does not wrap: an
    /// imported clone's BOOTTIME starts at or above both the source's last
    /// BOOTTIME and its own MONOTONIC, advances exactly with the host (zero
    /// drift), stays >= MONOTONIC at every later host time, and a later live
    /// thaw (MONOTONIC lag grows by the frozen interval, BOOTTIME untouched)
    /// keeps BOOTTIME >= MONOTONIC and never steps it backward.
    #[kani::proof]
    fn prove_import_boottime_never_regresses() {
        let (h, guest, src_boot): (u64, u64, u64) = (kani::any(), kani::any(), kani::any());
        let (d, f): (u64, u64) = (kani::any(), kani::any());
        let has_boot: bool = kani::any();
        kani::assume(h < 1 << 62 && guest < 1 << 62 && src_boot < 1 << 62);
        kani::assume(d < 1 << 61 && f < 1 << 61);
        let sb = if has_boot { Some(src_boot) } else { None };
        let mono_lag = import_mono_lag(h, guest);
        let boot_lag = import_boot_lag(h, guest, sb);
        let b0 = guest_boot(h, boot_lag);
        assert!(b0 >= guest_mono(h, mono_lag));
        if has_boot {
            assert!(b0 >= src_boot);
        }
        assert!(b0 >= h);
        // Zero drift and BOOTTIME >= MONOTONIC later on.
        let b1 = guest_boot(h + d, boot_lag);
        assert!(b1 == b0 + d);
        assert!(b1 >= guest_mono(h + d, mono_lag));
        // Freeze at h + d, thaw at h + d + f on the same host.
        let thawed = thaw_mono_lag(mono_lag, h + d, h + d + f);
        let b2 = guest_boot(h + d + f, boot_lag);
        assert!(b2 >= b1);
        assert!(b2 >= guest_mono(h + d + f, thawed));
    }
}
