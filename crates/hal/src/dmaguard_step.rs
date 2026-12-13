//! Pure core of the DMA/user frame exclusivity tags ([`crate::dmaguard`]):
//! the word each claim CAS writes, the clear mask, and the frame -> (word,
//! shift) location.
//!
//! This exact file is compiled by rustc into `hal` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/dmaguard_step.rs`).
//!
//! Proved for every word value, frame and tag (unbounded; Kani covered 4
//! steps on one word):
//! - [`claim_step`] refuses exactly when the frame holds the forbidden tag;
//!   otherwise the frame's tag becomes exactly `want` (never USER|DMA, so a
//!   frame is never both user-mapped and DMA-granted) and the other 31
//!   frames of the word are untouched.
//! - [`clear_mask`] zeroes exactly this frame's tag.
//! - [`slot_of`] gives an in-bounds word and an even shift <= 62.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Tag bit: mapped into a user address space (must equal `dmaguard::USER`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const USER: u64 = 0b01;
/// Tag bit: granted to a device for DMA (must equal `dmaguard::DMA`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const DMA: u64 = 0b10;
/// Frames per tag word.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PER_WORD: u64 = 32;
/// Frame size.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PAGE: u64 = 4096;

#[cfg(verus_keep_ghost)]
verus! {

/// Tag of the frame at `shift` in `w`.
pub open spec fn tag(w: u64, shift: u64) -> u64 {
    (w >> shift) & 3u64
}

/// `w` and `v` agree on every bit outside this frame's two tag bits.
pub open spec fn others_same(w: u64, v: u64, shift: u64) -> bool {
    w & !(3u64 << shift) == v & !(3u64 << shift)
}

/// One of the two legal claim directions.
pub open spec fn legal(want: u64, forbid: u64) -> bool {
    (want == USER && forbid == DMA) || (want == DMA && forbid == USER)
}

} // verus!

/// New word for a claim of tag `want` on the frame at `shift` (forbidding
/// `forbid`): `None` = conflict, `Some(cur)` = already held (no write),
/// otherwise the word to CAS in.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires shift <= 62, shift % 2 == 0, legal(want, forbid),
    ensures
        tag(cur, shift) == DMA && want == USER ==> r == None,
        forall|p: u64| r is Some ==> guard_write(cur, r->Some_0, shift, p),
        match r {
            None => tag(cur, shift) & forbid != 0,
            Some(n) => tag(cur, shift) & forbid == 0 && tag(n, shift) == want
                && others_same(cur, n, shift),
        },
))]
pub fn claim_step(cur: u64, shift: u64, want: u64, forbid: u64) -> Option<u64> {
    let t = (cur >> shift) & 0b11;
    #[cfg(verus_keep_ghost)]
    proof! { assert(2u64 & 2u64 != 0) by (bit_vector); }
    if t & forbid != 0 {
        return None;
    }
    let n = cur | (want << shift);
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(tag(n, shift) == want && others_same(cur, n, shift)) by (bit_vector)
            requires
                shift <= 62, t == (cur >> shift) & 3u64, t & forbid == 0u64,
                n == cur | (want << shift),
                (want == 1u64 && forbid == 2u64) || (want == 2u64 && forbid == 1u64);
        assert(exists|x: u64, y: u64| legal(x, y)
            && tag(cur, shift) & y == 0 && tag(n, shift) == x) by {
            assert(legal(want, forbid));
        }
    }
    Some(n)
}

/// `fetch_and` mask that clears the frame at `shift`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(m =>
    requires shift <= 62,
    ensures
        forall|w: u64| #[trigger] tag(w & m, shift) == 0 && others_same(w, w & m, shift),
        forall|w: u64, p: u64| p != shift && shift % 2 == 0 ==> guard_write(w, w & m, shift, p),
))]
pub fn clear_mask(shift: u64) -> u64 {
    let m = !(0b11u64 << shift);
    #[cfg(verus_keep_ghost)]
    proof! {
        assert forall|w: u64| #[trigger] tag(w & m, shift) == 0 && others_same(w, w & m, shift) by {
            assert(((w & m) >> shift) & 3u64 == 0u64
                && w & !(3u64 << shift) == (w & m) & !(3u64 << shift)) by (bit_vector)
                requires shift <= 62, m == !(3u64 << shift);
        }
        assert forall|w: u64, p: u64| p != shift && shift % 2 == 0 implies
            guard_write(w, w & m, shift, p) by {
            assert(tag(w & m, shift) == 0);
        }
    }
    m
}

/// (word index, shift) of frame `addr` in a table of `words` words from `base`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        match r {
            None => addr % 4096 != 0 || base % 4096 != 0 || addr < base || (addr - base) as int / PAGE as int / PER_WORD as int >= words as int,
            Some((i, s)) => base <= addr && i < words && s <= 62 && s % 2 == 0
                && i as int == (addr - base) as int / PAGE as int / PER_WORD as int
                && s as int == ((addr - base) as int / PAGE as int) % PER_WORD as int * 2
                && base % 4096 == 0 && addr % 4096 == 0 &&
                    addr as int == base as int + (32 * i as int + s as int / 2) * 4096,
        },
))]
pub fn slot_of(addr: u64, base: u64, words: usize) -> Option<(usize, u64)> {
    if addr % PAGE != 0 || base % PAGE != 0 || addr < base {
        return None;
    }
    let idx = (addr - base) / PAGE;
    let w = idx / PER_WORD;
    if w >= words as u64 {
        return None;
    }
    Some((w as usize, (idx % PER_WORD) * 2))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps() {
        assert_eq!(claim_step(0, 4, USER, DMA), Some(USER << 4));
        assert_eq!(claim_step(DMA << 4, 4, USER, DMA), None);
        assert_eq!(claim_step(USER << 4, 4, USER, DMA), Some(USER << 4));
        assert_eq!(0b1111_0000 & clear_mask(4), 0b1100_0000);
        assert_eq!(slot_of(0x2000 + 33 * 4096, 0x2000, 2), Some((1, 2)));
        assert_eq!(slot_of(0x2000 + 64 * 4096, 0x2000, 2), None);
        assert_eq!(slot_of(0x1000, 0x2000, 2), None);
        assert_eq!(slot_of(0x2001, 0x2000, 2), None);
        assert_eq!(slot_of(0x3000, 0x2001, 2), None);
        assert_eq!(slot_of(0x2000, 0x2000, 0), None);
    }
}

#[cfg(verus_keep_ghost)]
verus! {
// A successful claim CAS or a clear on another frame in the same word.
// Failed CAS attempts and read-only refusals do not modify the word.
// Assume one atomic modification order and no free of the protected frame.
pub open spec fn guard_write(w: u64, n: u64, at: u64, protected: u64) -> bool {
    &&& at <= 62 && at % 2 == 0
    &&& others_same(w, n, at)
    &&& (at != protected || (exists|want: u64, forbid: u64| legal(want, forbid)
        && tag(w, at) & forbid == 0 && tag(n, at) == want))
}

proof fn peer_bits(w: u64, n: u64, a: u64, b: u64)
    requires a <= 62, b <= 62, a % 2 == 0, b % 2 == 0, a != b, others_same(w, n, a),
    ensures tag(w, b) == tag(n, b),
{
    assert(((w >> b) & 3u64) == ((n >> b) & 3u64)) by (bit_vector)
        requires a <= 62, b <= 62, a % 2 == 0, b % 2 == 0, a != b,
            w & !(3u64 << a) == n & !(3u64 << a);
}

/// Every finite prefix preserves either exclusive claim until the frame is cleared.
pub proof fn claim_sticky(words: Seq<u64>, shifts: Seq<u64>, p: u64, held: u64)
    requires
        held == USER || held == DMA,
        p <= 62, p % 2 == 0, words.len() == shifts.len() + 1, tag(words[0], p) == held,
        forall|i: int| 0 <= i < shifts.len() ==> guard_write(words[i], words[i+1], shifts[i], p),
    ensures tag(words.last(), p) == held,
    decreases shifts.len(),
{
    if shifts.len() > 0 {
        let a = shifts[0];
        assert(guard_write(words[0], words[1], a, p));
        if a != p {
            peer_bits(words[0], words[1], a, p);
        } else {
            let (want, forbid) = choose|want: u64, forbid: u64| legal(want, forbid)
                && tag(words[0], a) & forbid == 0 && tag(words[1], a) == want;
            assert(2u64 & 2u64 != 0) by (bit_vector);
            assert(1u64 & 1u64 != 0) by (bit_vector);
            assert(want == held);
        }
        assert forall|i: int| 0 <= i < shifts.drop_first().len() implies
            guard_write(words.drop_first()[i], words.drop_first()[i+1], shifts.drop_first()[i], p) by {
            assert(guard_write(words[i+1], words[i+2], shifts[i+1], p));
        }
        claim_sticky(words.drop_first(), shifts.drop_first(), p, held);
        assert(words.last() == words.drop_first().last());
    }
}

/// Every finite prefix of a draining frame's word history still forbids USER.
pub proof fn dma_sticky(words: Seq<u64>, shifts: Seq<u64>, p: u64)
    requires
        p <= 62, p % 2 == 0, words.len() == shifts.len() + 1, tag(words[0], p) == DMA,
        forall|i: int| 0 <= i < shifts.len() ==> guard_write(words[i], words[i+1], shifts[i], p),
    ensures tag(words.last(), p) == DMA,
{
    claim_sticky(words, shifts, p, DMA);
}
}
