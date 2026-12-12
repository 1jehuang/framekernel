//! Preserve missing entropy and encode successful DRBG draws least significant byte first.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.is_none() <==> draw.is_none(),
        match (draw, r) {
            (Some(word), Some(bytes)) => {
                &&& bytes[0] == word as u8
                &&& bytes[1] == (word >> 8) as u8
                &&& bytes[2] == (word >> 16) as u8
                &&& bytes[3] == (word >> 24) as u8
                &&& bytes[4] == (word >> 32) as u8
                &&& bytes[5] == (word >> 40) as u8
                &&& bytes[6] == (word >> 48) as u8
                &&& bytes[7] == (word >> 56) as u8
            },
            _ => true,
        },
))]
pub(crate) fn encode(draw: Option<u64>) -> Option<[u8; 8]> {
    match draw {
        None => None,
        Some(x) => Some([
            x as u8,
            (x >> 8) as u8,
            (x >> 16) as u8,
            (x >> 24) as u8,
            (x >> 32) as u8,
            (x >> 40) as u8,
            (x >> 48) as u8,
            (x >> 56) as u8,
        ]),
    }
}

#[cfg(test)]
mod tests {
    use super::encode;

    #[test]
    fn missing_draw_is_distinct_from_zero() {
        assert_eq!(encode(None), None);
        for word in [0, 0x0123_4567_89ab_cdef, u64::MAX] {
            assert_eq!(encode(Some(word)), Some(word.to_le_bytes()));
        }
    }
}
