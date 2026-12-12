//! Byte layout of a sealed snapshot image (`snapshot_seal`):
//! `body || tenant (u64 LE) || HMAC tag (32)`.
//!
//! Verus proves the seal/open framing is an exact inverse: `open` hands the
//! tenant back precisely the bytes `seal` was given as body (never trailer or
//! anything past it), the owner field and the tag are disjoint and cover the
//! rest of the image, and the tag is the only key-dependent region. Together
//! with `verify-secret-flow.py` (the key only reaches the HMAC constructor),
//! this pins that no tenant-visible byte of a sealed image is raw key material.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const OWNER: usize = 8;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const TAG: usize = 32;

/// Length of the sealed image for a `body` of `body_len` bytes, or `None`
/// if it would exceed `limit` or overflow.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    r.is_some() == (body_len + 40 <= limit),
    r.is_some() ==> r.unwrap() == body_len + 40,
))]
pub fn sealed_len(body_len: usize, limit: usize) -> Option<usize> {
    match body_len.checked_add(OWNER + TAG) {
        Some(n) if n <= limit => Some(n),
        _ => None,
    }
}

/// Split a sealed image of `len` bytes into `(body_end, tag_start)`:
/// body `[0, body_end)`, owner `[body_end, tag_start)`, tag `[tag_start, len)`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    r.is_some() == (len >= 40),
    r.is_some() ==> r.unwrap().0 + 8 == r.unwrap().1 && r.unwrap().1 + 32 == len,
))]
pub fn split(len: usize) -> Option<(usize, usize)> {
    if len < OWNER + TAG {
        return None;
    }
    let tag_start = len - TAG;
    Some((tag_start - OWNER, tag_start))
}

/// Who determines each byte of a sealed image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Origin {
    /// Copied from the body the kernel serialized for this tenant.
    Body,
    /// The tenant id (public).
    Owner,
    /// HMAC output: key-dependent, but a PRF value, never key bytes.
    Tag,
}

/// Origin of byte `i` of a sealed image whose body is `body_len` bytes.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    (r == Origin::Body) == (i < body_len),
    (r == Origin::Owner) == (body_len <= i < body_len + 8),
    (r == Origin::Tag) == (body_len + 8 <= i),
))]
pub fn origin(body_len: usize, i: usize) -> Origin {
    if i < body_len {
        Origin::Body
    } else if i - body_len < OWNER {
        Origin::Owner
    } else {
        Origin::Tag
    }
}

/// Seal then open, composed from the two production framing functions: when
/// sealing succeeds, `open` splits the image so its returned body is exactly
/// the sealed body (`[0, body_len)`, all `Body` origin) and the owner field
/// lands exactly where `seal` wrote the tenant id.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    r.is_some() == (body_len + 40 <= limit),
    r.is_some() ==> r.unwrap() == (body_len, (body_len + 8) as usize),
))]
pub fn roundtrip(body_len: usize, limit: usize) -> Option<(usize, usize)> {
    match sealed_len(body_len, limit) {
        Some(n) => split(n),
        None => None,
    }
}

// Start from an untrusted image rather than a successful seal. Every
// structurally valid image can be reframed at its exact length, and each
// in-bounds byte belongs to exactly the slice expected by `open`. This
// checks framing only, not MAC validity or tenant authorization.
#[cfg(verus_keep_ghost)]
verus! {
    fn open_reframe(len: usize, i: usize) {
        if let Some((body_end, tag_start)) = split(len) {
            let exact = sealed_len(body_end, len);
            assert(exact == Some(len));
            let smaller = sealed_len(body_end, len - 1);
            assert(smaller.is_none());
            if i < len {
                let source = origin(body_end, i);
                assert((source == Origin::Body) == (i < body_end));
                assert((source == Origin::Owner) == (body_end <= i < tag_start));
                assert((source == Origin::Tag) == (tag_start <= i < len));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip_and_origins() {
        for b in [0usize, 1, 9, 4096] {
            let n = sealed_len(b, usize::MAX).unwrap();
            assert_eq!(split(n), Some((b, b + 8)));
            assert_eq!(roundtrip(b, n), Some((b, b + 8)));
            for i in 0..n {
                let want = if i < b {
                    Origin::Body
                } else if i < b + 8 {
                    Origin::Owner
                } else {
                    Origin::Tag
                };
                assert_eq!(origin(b, i), want);
            }
        }
        assert_eq!(sealed_len(1, 40), None);
        assert_eq!(sealed_len(usize::MAX - 39, usize::MAX), None);
        assert_eq!(split(39), None);
    }
}
