//! Production seed request loop and decisions. The capability and draw
//! primitives are trusted; neither entropy quality nor clock calibration is proved.
//!
//! Verus (root `crates/hal/verus/rng_plan.rs`), for all inputs: RDRAND is
//! attempted only when CPUID advertised it (else #UD) and at most
//! `RDRAND_TRIES` times; a draw is accepted iff the CPU flagged it valid
//! (CF = 1), so a CF = 0 value never reaches the seed; an accepted draw is
//! the value XOR the TSC rotated left by 17; the fallback is the TSC hash.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Framekernel's maximum RDRAND attempts per entropy request.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RDRAND_TRIES: u32 = 8;

/// May the `tries + 1`-th RDRAND execute? Only if supported and in bound.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (supported && tries < RDRAND_TRIES),
))]
#[inline]
pub const fn may_rdrand(supported: bool, tries: u32) -> bool {
    supported && tries < RDRAND_TRIES
}

/// `tsc` rotated left by 17 (`u64::rotate_left(17)`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (tsc << 17u64) | (tsc >> 47u64),
))]
#[inline]
pub const fn tsc_mix(tsc: u64) -> u64 {
    (tsc << 17) | (tsc >> 47)
}

/// Seed from one RDRAND draw: only a CF = 1 (valid) value is used.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        ok ==> r == Some(val ^ ((tsc << 17u64) | (tsc >> 47u64))),
        !ok ==> r.is_none(),
))]
#[inline]
pub const fn accept(ok: bool, val: u64, tsc: u64) -> Option<u64> {
    if ok { Some(val ^ tsc_mix(tsc)) } else { None }
}

/// No valid RDRAND draw: hash the TSC. The inverse modulo 2^64 proves
/// distinct timestamps cannot collide on this path. Equal timestamps can
/// repeat, and invertibility is not a claim of unpredictability.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == tsc.wrapping_mul(0x9E37_79B9_7F4A_7C15u64),
        r.wrapping_mul(0xF1DE_83E1_9937_733Du64) == tsc,
))]
#[inline]
pub const fn fallback(tsc: u64) -> u64 {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(tsc.wrapping_mul(0x9E37_79B9_7F4A_7C15u64)
            .wrapping_mul(0xF1DE_83E1_9937_733Du64) == tsc) by (bit_vector);
    }
    tsc.wrapping_mul(0x9E37_79B9_7F4A_7C15)
}

/// Ghost counters and an arbitrary stream describe requests at the CPU boundary.
/// No distribution or eventual success is assumed of that stream.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) trait EntropySource {
    #[cfg(verus_keep_ghost)]
    verus! {
        uninterp spec fn supported(&self) -> bool;
        uninterp spec fn probes(&self) -> nat;
        uninterp spec fn calls(&self) -> nat;
        uninterp spec fn stream(&self) -> spec_fn(int) -> (bool,u64);
    }
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
        r == old(self).supported(), final(self).supported() == r,
        final(self).probes() == old(self).probes() + 1,
        final(self).calls() == old(self).calls(), final(self).stream() == old(self).stream(),
    ))]
    fn has_rdrand(&mut self) -> bool;
    #[cfg_attr(verus_keep_ghost, verus_spec(r => requires old(self).supported(), ensures
        final(self).supported(), final(self).probes() == old(self).probes(),
        final(self).calls() == old(self).calls() + 1, final(self).stream() == old(self).stream(),
        r == (old(self).stream())(old(self).calls() as int),
    ))]
    fn rdrand(&mut self) -> (bool, u64);
}

/// Strict seed acquisition. No clock or synthetic fallback is permitted here.
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    final(e).probes() == old(e).probes() + 1,
    old(e).calls() <= final(e).calls() <= old(e).calls() + 8,
    !old(e).supported() ==> final(e).calls() == old(e).calls(),
    forall|i:int| old(e).calls() <= i < final(e).calls()-1 ==> !#[trigger] (old(e).stream())(i).0,
    if final(e).calls() > old(e).calls() && (old(e).stream())(final(e).calls()-1).0 {
        r == Some((old(e).stream())(final(e).calls()-1).1)
    } else {
        final(e).calls() == old(e).calls() + (if old(e).supported() { 8int } else { 0int })
        && r.is_none()
    },
))]
pub(crate) fn try_draw<E: EntropySource>(e: &mut E) -> Option<u64> {
    let supported = e.has_rdrand();
    let mut tries = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(invariant
        tries <= 8, !supported ==> tries == 0,
        supported == old(e).supported(), supported == e.supported(),
        e.calls() == old(e).calls() + tries, e.probes() == old(e).probes()+1,
        e.stream() == old(e).stream(),
        forall|i:int| old(e).calls() <= i < e.calls() ==> !#[trigger] (old(e).stream())(i).0,
        decreases 8 - tries,
    ))]
    while may_rdrand(supported, tries) {
        tries += 1;
        let (ok, val) = e.rdrand();
        if ok {
            return Some(val);
        }
    }
    None
}

/// Legacy non-strict consumers only.
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    final(e).probes() == old(e).probes() + 1,
    old(e).calls() <= final(e).calls() <= old(e).calls() + 8,
    !old(e).supported() ==> final(e).calls() == old(e).calls(),
    forall|i:int| old(e).calls() <= i < final(e).calls()-1 ==> !#[trigger] (old(e).stream())(i).0,
    if final(e).calls() > old(e).calls() && (old(e).stream())(final(e).calls()-1).0 {
        r == ((old(e).stream())(final(e).calls()-1).1 ^ ((tsc << 17u64) | (tsc >> 47u64)))
    } else {
        final(e).calls() == old(e).calls() + (if old(e).supported() { 8int } else { 0int })
        && r == tsc.wrapping_mul(0x9E37_79B9_7F4A_7C15u64)
        && r.wrapping_mul(0xF1DE_83E1_9937_733Du64) == tsc
    },
))]
pub(crate) fn mix_entropy<E: EntropySource>(e: &mut E, tsc: u64) -> u64 {
    if let Some(val) = try_draw(e) {
        if let Some(seed) = accept(true, val, tsc) {
            return seed;
        }
    }
    fallback(tsc)
}

/// Unknown cache bytes require a fresh leaf-1 probe. A cached answer assumes
/// the RDRAND feature is uniform across CPUs using the cache.
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    r == (if byte == 1 { Some(false) } else if byte == 2 { Some(true) } else { None }),
))]
pub fn cached_rdrand(byte: u8) -> Option<bool> {
    match byte {
        1 => Some(false),
        2 => Some(true),
        _ => None,
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    r.0 == (ecx & 0x4000_0000u32 != 0), r.1 == (if r.0 { 2u8 } else { 1u8 }),
))]
pub fn rdrand_feature(ecx: u32) -> (bool, u8) {
    let yes = ecx & 0x4000_0000 != 0;
    (yes, if yes { 2 } else { 1 })
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    if den == 0 || num == 0 || crystal == 0 { r.is_none() }
    else { r.is_some() && r.unwrap() as int == crystal as int * num as int / den as int },
))]
pub fn ratio_hz(den: u32, num: u32, crystal: u32) -> Option<u64> {
    if den == 0 || num == 0 || crystal == 0 {
        return None;
    }
    #[cfg(verus_keep_ghost)]
    proof! { assert(crystal as int * num as int <= u64::MAX as int) by (nonlinear_arith)
    requires 0 <= crystal as int <= 0xffff_ffff, 0 <= num as int <= 0xffff_ffff; }
    Some(crystal as u64 * num as u64 / den as u64)
}

/// Zero means the scaled measurement did not fit. The counter difference is
/// modular, not an assumption about monotonicity or calibration accuracy.
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures ({
    let hz = end.wrapping_sub(start) as int * 1193182 / 11932;
    r as int == if hz <= u64::MAX as int { hz } else { 0int }
}),))]
pub fn measured_hz(start: u64, end: u64) -> u64 {
    let hz = end.wrapping_sub(start) as u128 * 1_193_182 / 11_932;
    if hz <= u64::MAX as u128 { hz as u64 } else { 0 }
}

/// Protocol monitor at the I/O boundary. Phases: save gate, enable, command,
/// low count, high count, start stamp, poll, end stamp, restore, finished.
/// Ghost state describes ordered requests only, not the device's behavior.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) trait Pit {
    #[cfg(verus_keep_ghost)]
    verus! {
        uninterp spec fn phase(&self) -> u8;
        uninterp spec fn start_stamp(&self) -> u64;
        uninterp spec fn end_stamp(&self) -> u64;
        uninterp spec fn gate(&self) -> u8;
        uninterp spec fn polls(&self) -> nat;
    }
    #[cfg_attr(verus_keep_ghost, verus_spec(r => requires old(self).phase() == 0, ensures
        final(self).start_stamp() == old(self).start_stamp(), final(self).end_stamp() == old(self).end_stamp(),
        final(self).phase() == 1, final(self).gate() == r, final(self).polls() == 0,
    ))]
    fn save(&mut self) -> u8;
    #[cfg_attr(verus_keep_ghost, verus_spec(requires
        match old(self).phase() {
            1 => port == 0x61 && value == (old(self).gate() & 0xfd_u8) | 1u8,
            2 => port == 0x43 && value == 0xb0,
            3 => port == 0x42 && value == 0x9c,
            4 => port == 0x42 && value == 0x2e,
            6 | 8 => port == 0x61 && value == old(self).gate(),
            _ => false,
        }, ensures final(self).start_stamp() == old(self).start_stamp(), final(self).end_stamp() == old(self).end_stamp(),
        final(self).gate() == old(self).gate(), final(self).polls() == old(self).polls(),
        final(self).phase() == if old(self).phase() == 6 { 10int } else { old(self).phase()+1 },
    ))]
    fn write(&mut self, port: u16, value: u8);
    #[cfg_attr(verus_keep_ghost, verus_spec(r => requires old(self).phase() == 5 || old(self).phase() == 7,
        ensures final(self).start_stamp() == old(self).start_stamp(), final(self).end_stamp() == old(self).end_stamp(),
        r == (if old(self).phase() == 5 { old(self).start_stamp() } else { old(self).end_stamp() }),
        final(self).phase() == old(self).phase()+1, final(self).gate() == old(self).gate(),
        final(self).polls() == old(self).polls(),
    ))]
    fn stamp(&mut self) -> u64;
    #[cfg_attr(verus_keep_ghost, verus_spec(r => requires old(self).phase() == 6,
        ensures final(self).start_stamp() == old(self).start_stamp(), final(self).end_stamp() == old(self).end_stamp(),
        final(self).phase() == if r & 0x20u8 != 0 { 7int } else { 6int },
        final(self).gate() == old(self).gate(), final(self).polls() == old(self).polls()+1,
    ))]
    fn status(&mut self) -> u8;
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => requires old(p).phase() == 0,
    ensures final(p).polls() <= budget as int,
    if final(p).phase() == 9 { final(p).polls() > 0 && ({
        let hz = old(p).end_stamp().wrapping_sub(old(p).start_stamp()) as int * 1193182 / 11932;
        r as int == if hz <= u64::MAX as int { hz } else { 0int }
    }) } else { final(p).phase() == 10 && final(p).polls() == budget as int && r == 0 },
))]
pub(crate) fn calibrate<P: Pit>(p: &mut P, budget: u32) -> u64 {
    let gate = p.save();
    p.write(0x61, (gate & 0xfd) | 1);
    p.write(0x43, 0xb0);
    p.write(0x42, (11_932u16 % 256) as u8);
    p.write(0x42, (11_932u16 / 256) as u8);
    let start = p.stamp();
    let mut n = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(invariant
        p.end_stamp() == old(p).end_stamp(), start == old(p).start_stamp(), n <= budget, p.phase() == 6, p.polls() == n as int, p.gate() == gate,
        decreases budget - n,
    ))]
    while n < budget {
        n += 1;
        if p.status() & 0x20 != 0 {
            let end = p.stamp();
            p.write(0x61, gate);
            return measured_hz(start, end);
        }
    }
    p.write(0x61, gate);
    0
}

/// The initial byte is an observation, not a claim about concurrent loads.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) trait FeatureProbe {
    #[cfg(verus_keep_ghost)]
    verus! {
        uninterp spec fn stage(&self) -> u8;
        uninterp spec fn leaf(&self) -> u32;
    }
    #[cfg_attr(verus_keep_ghost, verus_spec(r => requires old(self).stage() == 0,
        ensures final(self).stage() == 1, r == old(self).leaf(), final(self).leaf() == r,
    ))]
    fn leaf1_ecx(&mut self) -> u32;
    #[cfg_attr(verus_keep_ghost, verus_spec(requires old(self).stage() == 1,
        byte == if old(self).leaf() & 0x4000_0000u32 != 0 { 2u8 } else { 1u8 },
        ensures final(self).stage() == 2,
    ))]
    fn publish(&mut self, byte: u8);
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => requires old(p).stage() == 0, ensures
    if byte == 1 || byte == 2 { final(p).stage() == 0 && r == (byte == 2) }
    else { final(p).stage() == 2 && r == (old(p).leaf() & 0x4000_0000u32 != 0) },
))]
pub(crate) fn probe_rdrand<P: FeatureProbe>(p: &mut P, byte: u8) -> bool {
    if let Some(yes) = cached_rdrand(byte) {
        return yes;
    }
    let (yes, next) = rdrand_feature(p.leaf1_ecx());
    p.publish(next);
    yes
}

/// Arbitrary CPUID/PIT observations for one frequency query. The proof
/// verifies the requests and selection, not the reported hardware values.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) trait ClockProbe {
    #[cfg(verus_keep_ghost)]
    verus! {
        uninterp spec fn queried(&self) -> bool;
        uninterp spec fn max_leaf(&self) -> u32;
        uninterp spec fn ratio(&self) -> (u32,u32,u32);
        uninterp spec fn pit_sample(&self) -> u64;
        uninterp spec fn timed(&self) -> bool;
    }
    #[cfg_attr(verus_keep_ghost, verus_spec(r => requires !old(self).queried(), !old(self).timed(), old(self).max_leaf() >= 0x15,
        ensures final(self).queried(), !final(self).timed(), r == old(self).ratio(), final(self).pit_sample() == old(self).pit_sample(),
    ))]
    fn leaf15(&mut self) -> (u32, u32, u32);
    #[cfg_attr(verus_keep_ghost, verus_spec(r => requires !old(self).timed(), ensures final(self).timed(),
        final(self).queried() == old(self).queried(), r == old(self).pit_sample(),
    ))]
    fn pit(&mut self) -> u64;
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => requires !old(p).queried(), !old(p).timed(), max_leaf == old(p).max_leaf(),
    ensures final(p).queried() == (max_leaf >= 0x15), ({
        let (d,n,c) = old(p).ratio();
        if max_leaf >= 0x15 && d != 0 && n != 0 && c != 0 {
            !final(p).timed() && r.1 && r.0 as int == c as int * n as int / d as int
        } else { final(p).timed() && !r.1 && r.0 == old(p).pit_sample() }
    }),
))]
pub(crate) fn clock_frequency<P: ClockProbe>(p: &mut P, max_leaf: u32) -> (u64, bool) {
    if max_leaf >= 0x15 {
        let (d, n, c) = p.leaf15();
        if let Some(hz) = ratio_hz(d, n, c) {
            return (hz, true);
        }
    }
    (p.pit(), false)
}

/// Serialize callers on the singleton legacy channel. The atomic primitive is
/// trusted. On contention, return unavailable rather than wait or touch I/O.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) trait SharedPit: Pit {
    #[cfg(verus_keep_ghost)]
    verus! {
        uninterp spec fn released(&self) -> bool;
        uninterp spec fn granted(&self) -> bool;
    }
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == old(self).granted(), !final(self).released(),
        final(self).start_stamp() == old(self).start_stamp(), final(self).end_stamp() == old(self).end_stamp(),
        if r { final(self).phase() == 0 } else { final(self).phase() == 11 },
    ))]
    fn acquire(&mut self) -> bool;
    #[cfg_attr(verus_keep_ghost, verus_spec(requires old(self).phase() == 9 || old(self).phase() == 10,
        ensures final(self).released(), final(self).phase() == old(self).phase(), final(self).polls() == old(self).polls(),
    ))]
    fn release(&mut self);
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures final(p).released() == old(p).granted(),
    if !old(p).granted() { final(p).phase() == 11 && r == 0 } else {
        final(p).polls() <= budget as int && (if final(p).phase() == 9 {
            let hz = old(p).end_stamp().wrapping_sub(old(p).start_stamp()) as int * 1193182 / 11932;
            final(p).polls() > 0 && r as int == if hz <= u64::MAX as int { hz } else { 0int }
        } else { final(p).phase() == 10 && final(p).polls() == budget as int && r == 0 })
    },))]
pub(crate) fn shared_calibrate<P: SharedPit>(p: &mut P, budget: u32) -> u64 {
    if !p.acquire() {
        return 0;
    }
    let hz = calibrate(p, budget);
    p.release();
    hz
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == ((hi as u64) << 32u64) | (lo as u64),))]
pub fn tsc_words(lo: u32, hi: u32) -> u64 {
    ((hi as u64) << 32) | (lo as u64)
}

/// Deterministic host-only seed from the observed fetch-add return value.
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == count.wrapping_mul(0xBF58_476D_1CE4_E5B9u64),))]
pub fn host_seed(count: u64) -> u64 {
    count.wrapping_mul(0xBF58_476D_1CE4_E5B9)
}
