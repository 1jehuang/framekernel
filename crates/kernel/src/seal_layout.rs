//! Sealed snapshot image layout and open verdict (ARCHITECTURE §5.4), used in
//! place by `snapshot_seal::{seal_owned, open}`.
//!
//! Layout: `body || owner (u64 LE, 8) || tag (HMAC, 32)`.
//!
//! Verus (`crates/kernel/verus/seal_layout.rs`) proves, over an abstract
//! HMAC (an uninterpreted function of key and message with 32-byte output):
//! - round trip: opening a seal for its tenant yields exactly the body;
//! - tenant binding: opening it for any other tenant is `WrongTenant`;
//! - truncated trailers and invalid tags yield `BadMac` for every tenant;
//! - authenticity: whatever `open` accepts for `(key, tenant)` is exactly
//!   `seal(key, tenant, body)` of the body it returns (no unsealed bytes);
//! - key confinement (no secret in tenant): the sealed bytes depend on the
//!   key only through `hmac(key, owner || body)`, and an accepted `open`
//!   returns a prefix of its (tenant-supplied) input, never key-derived bytes.
//!   With the PRF assumption on HMAC, nothing a tenant observes from export
//!   or import reveals the host or tenant sealing key.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const OWNER: usize = 8;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const TAG: usize = 32;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const TRAILER: usize = OWNER + TAG;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum SealError {
    /// Too short, or the tag does not verify.
    BadMac,
    /// Authentic, but sealed for another tenant.
    WrongTenant,
}

#[cfg(verus_keep_ghost)]
verus! {

pub open spec fn body_len_spec(len: usize) -> Option<usize> {
    if len >= TRAILER { Some((len - TRAILER) as usize) } else { None }
}

pub open spec fn verdict_spec(tag_ok: bool, owner: u64, tenant: u64) -> Result<(), SealError> {
    if !tag_ok { Err(SealError::BadMac) }
    else if owner != tenant { Err(SealError::WrongTenant) }
    else { Ok(()) }
}

/// HMAC-SHA256 as an opaque function: the only thing the proofs know is
/// that it is deterministic with a 32-byte output.
pub uninterp spec fn hmac(key: Seq<u8>, msg: Seq<u8>) -> Seq<u8>;
pub uninterp spec fn le8(t: u64) -> Seq<u8>;
pub uninterp spec fn from_le8(s: Seq<u8>) -> u64;

#[verifier::external_body]
pub proof fn axiom_hmac_len(key: Seq<u8>, msg: Seq<u8>)
    ensures hmac(key, msg).len() == TAG,
{}

/// `u64::to_le_bytes` / `from_le_bytes` (std) are an 8-byte bijection.
#[verifier::external_body]
pub proof fn axiom_le8(t: u64)
    ensures le8(t).len() == OWNER, from_le8(le8(t)) == t,
{}

pub open spec fn seal_spec(key: Seq<u8>, t: u64, body: Seq<u8>) -> Seq<u8> {
    body + le8(t) + hmac(key, le8(t) + body)
}

pub enum Opened { Ok(Seq<u8>), Err(SealError) }

/// What `snapshot_seal::open` computes, built from the exec decisions'
/// specs so a change in either exec function changes this model.
pub open spec fn open_spec(key: Seq<u8>, t: u64, s: Seq<u8>) -> Opened {
    match body_len_spec(s.len() as usize) {
        None => Opened::Err(SealError::BadMac),
        Some(n) => {
            let body = s.subrange(0, n as int);
            let owner = s.subrange(n as int, n + OWNER);
            let tag = s.subrange(n + OWNER, s.len() as int);
            match verdict_spec(tag == hmac(key, owner + body), from_le8(owner), t) {
                Ok(()) => Opened::Ok(body),
                Err(e) => Opened::Err(e),
            }
        }
    }
}

pub proof fn lemma_seal_split(key: Seq<u8>, t: u64, body: Seq<u8>)
    requires body.len() + TRAILER <= usize::MAX,
    ensures ({
        let s = seal_spec(key, t, body);
        let n = body.len();
        s.len() == n + TRAILER
            && s.subrange(0, n as int) == body
            && s.subrange(n as int, n + OWNER) == le8(t)
            && s.subrange(n + OWNER, s.len() as int) == hmac(key, le8(t) + body)
    }),
{
    axiom_hmac_len(key, le8(t) + body);
    axiom_le8(t);
    let s = seal_spec(key, t, body);
    let n = body.len() as int;
    assert(s.subrange(0, n) =~= body);
    assert(s.subrange(n, n + OWNER) =~= le8(t));
    assert(s.subrange(n + OWNER, s.len() as int) =~= hmac(key, le8(t) + body));
}

/// Round trip and tenant binding.
pub proof fn lemma_open_seal(key: Seq<u8>, t: u64, u: u64, body: Seq<u8>)
    requires body.len() + TRAILER <= usize::MAX,
    ensures
        open_spec(key, t, seal_spec(key, t, body)) == Opened::Ok(body),
        u != t ==> open_spec(key, u, seal_spec(key, t, body)) == Opened::Err(SealError::WrongTenant),
{
    lemma_seal_split(key, t, body);
    axiom_le8(t);
}

/// Even for arbitrary input, the BadMac verdict cannot reveal an owner
/// match: its exact condition is independent of the requesting tenant.
pub proof fn lemma_open_bad_mac(key: Seq<u8>, t: u64, s: Seq<u8>)
    requires s.len() <= usize::MAX,
    ensures (open_spec(key, t, s) == Opened::Err(SealError::BadMac)) <==> ({
        let n = s.len() - TRAILER;
        s.len() < TRAILER || s.subrange(n + OWNER, s.len() as int)
            != hmac(key, s.subrange(n, n + OWNER) + s.subrange(0, n))
    }),
{}

/// Authenticity: an accepted image is exactly the seal of what it returns.
pub proof fn lemma_open_authentic(key: Seq<u8>, t: u64, s: Seq<u8>)
    requires s.len() <= usize::MAX,
    ensures open_spec(key, t, s) matches Opened::Ok(b) ==> ({
        &&& s == seal_spec(key, t, b)
        &&& b == s.subrange(0, b.len() as int)
    }),
{
    if let Opened::Ok(b) = open_spec(key, t, s) {
        let n = (s.len() - TRAILER) as int;
        let owner = s.subrange(n, n + OWNER);
        assert(from_le8(owner) == t);
        // The trailer's owner field is the canonical encoding of `t`: the
        // decoder is injective on 8-byte strings (std `from_le_bytes`).
        axiom_le8_inj(owner);
        assert(owner == le8(t));
        assert(s =~= b + owner + s.subrange(n + OWNER, s.len() as int));
    }
}

#[verifier::external_body]
pub proof fn axiom_le8_inj(s: Seq<u8>)
    requires s.len() == OWNER,
    ensures le8(from_le8(s)) == s,
{}

/// Key confinement: sealed bytes depend on the key only through the HMAC
/// tag, and keys agreeing on that tag produce identical images.
pub proof fn lemma_seal_key_only_via_hmac(k1: Seq<u8>, k2: Seq<u8>, t: u64, body: Seq<u8>)
    requires hmac(k1, le8(t) + body) == hmac(k2, le8(t) + body),
    ensures seal_spec(k1, t, body) == seal_spec(k2, t, body),
{}

/// Key confinement on open: the result is a function of the input bytes and
/// one bit (does the tag verify); no key-derived bytes are ever returned.
pub proof fn lemma_open_key_only_via_check(k1: Seq<u8>, k2: Seq<u8>, t: u64, s: Seq<u8>)
    requires
        TRAILER <= s.len() <= usize::MAX,
        ({
            let n = s.len() - TRAILER;
            let m = s.subrange(n as int, n + OWNER) + s.subrange(0, n as int);
            (s.subrange(n + OWNER, s.len() as int) == hmac(k1, m))
                == (s.subrange(n + OWNER, s.len() as int) == hmac(k2, m))
        }),
    ensures open_spec(k1, t, s) == open_spec(k2, t, s),
{
    assert(body_len_spec(s.len() as usize) == Some((s.len() - TRAILER) as usize));
}

} // verus!

/// Body length of a sealed image, or `None` if it cannot hold the trailer.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == body_len_spec(len)))]
pub fn body_len(len: usize) -> Option<usize> {
    if len < TRAILER {
        None
    } else {
        Some(len - TRAILER)
    }
}

/// Sealed length of a `len`-byte body, if it fits within `limit`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    r == (if len + TRAILER <= limit { Some((len + TRAILER) as usize) } else { None::<usize> })))]
pub fn sealed_len(len: usize, limit: usize) -> Option<usize> {
    if len > limit || limit - len < TRAILER {
        None
    } else {
        Some(len + TRAILER)
    }
}

/// Accept only an authentic tag for the expected tenant. The tag is checked
/// first so a forged image never reveals whose trailer it carries.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == verdict_spec(tag_ok, owner, tenant)))]
pub fn verdict(tag_ok: bool, owner: u64, tenant: u64) -> Result<(), SealError> {
    if !tag_ok {
        Err(SealError::BadMac)
    } else if owner != tenant {
        Err(SealError::WrongTenant)
    } else {
        Ok(())
    }
}
