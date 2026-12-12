//! Authenticated snapshot images (ARCHITECTURE §5.4, phase 3).
//!
//! An exported image lives in a tenant-writable file, so `IMPORT` must not
//! trust it. The kernel seals every image with HMAC-SHA256 under a key that
//! never leaves kernel memory (no tenant mapping, no VFS path), binding the
//! exporting tenant's id: a forged, altered, or other tenant's image is
//! rejected before any field is parsed. `linux_abi` additionally re-validates
//! every field as if it came straight from userspace (defense in depth).
//!
//! Sealed layout: `body || tenant (u64 LE) || HMAC(key, tenant || body)`.

use alloc::vec::Vec;
use hmac::{Hmac, Mac};

type HmacSha256 = Hmac<sha2::Sha256>;

pub const TAG: usize = crate::seal_frame::TAG;

#[derive(Debug, PartialEq, Eq)]
pub enum SealError {
    /// Too short, or the tag does not verify.
    BadMac,
    /// Authentic, but sealed for another tenant.
    WrongTenant,
}

/// Control-plane sealing key material (the launch root or a per-tenant key).
///
/// This is the compile-time no-export marker for AGENTS.md invariant 4
/// ("secrets out of tenants"). The bytes sit in a private field and the only
/// functions that read them are [`seal_owned`], [`open`] and
/// [`SealKey::tenant`], each of which feeds them straight into the HMAC
/// constructor. The type deliberately has no `Clone`, `Copy`, `Debug`,
/// `Display`, `Deref`, `AsRef`, `Borrow` or `Into` bytes, so no syscall
/// reply, user copy, VFS write, log line or snapshot body can be built from
/// it without editing this module; [`NO_EXPORT`] fails the build if any of
/// those impls appears. `Drop` wipes the bytes. Construction is
/// `pub(crate)`, so nothing outside the kernel can mint one either.
///
/// The private field cannot be read from outside this module:
/// ```compile_fail
/// fn leak(k: &kernel::snapshot_seal::SealKey) -> [u8; 32] { k.0 }
/// ```
/// Nor can it be cloned, formatted or viewed as bytes:
/// ```compile_fail
/// fn leak(k: &kernel::snapshot_seal::SealKey) -> kernel::snapshot_seal::SealKey { k.clone() }
/// ```
/// ```compile_fail
/// fn leak(k: &kernel::snapshot_seal::SealKey) { let _ = format!("{k:?}"); }
/// ```
/// ```compile_fail
/// fn leak(k: &kernel::snapshot_seal::SealKey) -> &[u8] { k.as_ref() }
/// ```
/// Control (must compile, so the failures above are not path errors):
/// ```
/// fn ok(k: &kernel::snapshot_seal::SealKey, s: &[u8]) -> bool {
///     kernel::snapshot_seal::open(k, 1, s).is_ok()
/// }
/// ```
pub struct SealKey([u8; 32]);

impl SealKey {
    /// Launch root from the firmware host key: domain-separated HMAC, then
    /// the raw host key is wiped in place.
    pub(crate) fn from_host(host: &mut [u8; 32]) -> Self {
        let k = Self(hmac_sha256(host, &[b"rk-snap-launch-v1"]));
        host.fill(0);
        core::hint::black_box(&host);
        k
    }

    /// Per-boot root from hardware entropy (no provisioned host key).
    /// Stop at the first missing word. Drop wipes any partial key.
    pub(crate) fn try_from_entropy(mut next: impl FnMut() -> Option<u64>) -> Option<Self> {
        let mut key = Self([0; 32]);
        for chunk in key.0.chunks_mut(8) {
            chunk.copy_from_slice(&next()?.to_le_bytes());
        }
        Some(key)
    }

    /// Per-tenant sealing key: HMAC(root, "rk-snap-tenant" || tenant_le).
    /// The caller must supply a trusted tenant identity. This primitive does
    /// not establish one. Portable import/export obtain it from the active
    /// kernel process, not from the image trailer.
    pub(crate) fn tenant(&self, tenant: u64) -> Self {
        Self(hmac_sha256(
            &self.0,
            &[b"rk-snap-tenant", &tenant.to_le_bytes()],
        ))
    }

    #[cfg(any(test, kani))]
    pub(crate) fn from_bytes(k: [u8; 32]) -> Self {
        Self(k)
    }

    #[cfg(test)]
    fn bytes(&self) -> [u8; 32] {
        self.0
    }
}

impl Drop for SealKey {
    fn drop(&mut self) {
        self.0.fill(0);
        core::hint::black_box(&self.0);
    }
}

/// Build-time no-export check: each line is ambiguous (a compile error) if
/// `SealKey` gains the named impl.
#[allow(dead_code)]
pub const NO_EXPORT: () = {
    trait AmbiguousIfImpl<A> {
        fn some_item() {}
    }
    impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
    macro_rules! deny {
        ($($marker:ident: $bound:path;)+) => {$({
            #[allow(dead_code)]
            struct $marker;
            impl<T: ?Sized + $bound> AmbiguousIfImpl<$marker> for T {}
            let _ = <SealKey as AmbiguousIfImpl<_>>::some_item;
        })+};
    }
    deny! {
        NoClone: Clone;
        NoDebug: core::fmt::Debug;
        NoDisplay: core::fmt::Display;
        NoDeref: core::ops::Deref;
        NoAsRefSlice: AsRef<[u8]>;
        NoAsRefArray: AsRef<[u8; 32]>;
        NoBorrowSlice: core::borrow::Borrow<[u8]>;
        NoBorrowArray: core::borrow::Borrow<[u8; 32]>;
        NoIntoArray: Into<[u8; 32]>;
        NoIntoVec: Into<Vec<u8>>;
    }
};

#[cfg(test)]
pub fn seal(key: &SealKey, tenant: u64, body: &[u8]) -> Vec<u8> {
    seal_owned(key, tenant, body.to_vec(), usize::MAX).unwrap()
}

/// Append the authenticated trailer, retaining the body allocation if it fits.
pub(crate) fn seal_owned(
    key: &SealKey,
    tenant: u64,
    mut body: Vec<u8>,
    limit: usize,
) -> Option<Vec<u8>> {
    crate::seal_frame::sealed_len(body.len(), limit)?;
    body.try_reserve_exact(8 + TAG).ok()?;
    let owner = tenant.to_le_bytes();
    let tag = hmac_sha256(&key.0, &[&owner, &body]);
    body.extend_from_slice(&owner);
    body.extend_from_slice(&tag);
    Some(body)
}

/// Verify a sealed image and return its body if it is authentic and was
/// sealed for `tenant`.
pub fn open<'a>(key: &SealKey, tenant: u64, sealed: &'a [u8]) -> Result<&'a [u8], SealError> {
    let (body_end, tag_start) = crate::seal_frame::split(sealed.len()).ok_or(SealError::BadMac)?;
    let (body, t, tag) = (
        &sealed[..body_end],
        &sealed[body_end..tag_start],
        &sealed[tag_start..],
    );
    let owner = t.try_into().map_or(0, u64::from_le_bytes);
    // Constant-time tag compare (`subtle` inside `verify_slice`).
    mac(&key.0, &[t, body])
        .verify_slice(tag)
        .map_err(|_| SealError::BadMac)?;
    if owner != tenant {
        return Err(SealError::WrongTenant);
    }
    Ok(body)
}

/// HMAC-SHA256 (RFC 2104) of the concatenation of `parts`, via the audited
/// RustCrypto `hmac` + `sha2` crates.
pub fn hmac_sha256(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    mac(key, parts).finalize().into_bytes().into()
}

fn mac(key: &[u8; 32], parts: &[&[u8]]) -> HmacSha256 {
    let mut m = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    for p in parts {
        m.update(p);
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(b: [u8; 32]) -> SealKey {
        SealKey::from_bytes(b)
    }

    fn tenant_key(root: &[u8; 32], t: u64) -> SealKey {
        k(*root).tenant(t)
    }

    #[test]
    fn entropy_stops_at_each_missing_word() {
        for missing in 0..4 {
            let mut draws = 0;
            let key = SealKey::try_from_entropy(|| {
                draws += 1;
                (draws != missing + 1).then_some(42)
            });
            assert!(key.is_none());
            assert_eq!(draws, missing + 1);
        }
    }

    #[test]
    fn entropy_consumes_four_little_endian_words() {
        let mut words = [0x0706050403020100, 1, 2, 3, 4].into_iter();
        let key = SealKey::try_from_entropy(|| words.next()).unwrap();
        assert_eq!(words.next(), Some(4));
        assert_eq!(
            key.bytes(),
            [
                0, 1, 2, 3, 4, 5, 6, 7, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0,
                0, 0, 0, 0
            ]
        );
    }

    #[test]
    fn owned_seal_exact_limit_and_spare_capacity() {
        let mut body = Vec::with_capacity(41);
        body.push(9);
        let ptr = body.as_ptr();
        assert!(seal_owned(&k([0; 32]), 7, body.clone(), 40).is_none());
        let sealed = seal_owned(&k([0; 32]), 7, body, 41).unwrap();
        assert_eq!(sealed.as_ptr(), ptr);
        assert_eq!(open(&k([0; 32]), 7, &sealed), Ok(&[9][..]));
    }

    #[test]
    fn tenant_key_known_answer() {
        // Independent HMAC-SHA256 over the literal label and 08 07 ... 01.
        // Round-trips alone also pass when both endpoints change byte order.
        let root = core::array::from_fn(|i| i as u8);
        assert_eq!(
            hex(&tenant_key(&root, 0x0102_0304_0506_0708).bytes()),
            "88a93d25ae019d51ec1ef7d487a9defc6c2e51bdb49181e43a0ff0fa0a937ffc"
        );
    }

    #[test]
    fn tenant_keys_are_separated() {
        let host = [7u8; 32];
        let (a, b) = (tenant_key(&host, 1), tenant_key(&host, 2));
        assert_ne!(a.bytes(), b.bytes());
        assert_ne!(a.bytes(), host);
        assert_eq!(a.bytes(), tenant_key(&host, 1).bytes());
        let img = seal(&a, 1, b"body");
        assert_eq!(open(&a, 1, &img), Ok(&b"body"[..]));
        assert!(open(&b, 2, &img).is_err());
        assert!(open(&tenant_key(&[8u8; 32], 1), 1, &img).is_err());
    }

    fn hex(b: &[u8]) -> alloc::string::String {
        b.iter().map(|x| alloc::format!("{x:02x}")).collect()
    }

    #[test]
    fn sha256_known_answers() {
        use sha2::{Digest, Sha256};
        let one = |d: &[u8]| hex(&Sha256::digest(d));
        assert_eq!(
            one(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            one(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            one(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // Streaming in odd pieces equals one shot.
        let data: alloc::vec::Vec<u8> = (0..1000u32).map(|i| i as u8).collect();
        let mut h = Sha256::new();
        for c in data.chunks(37) {
            h.update(c);
        }
        assert_eq!(hex(&h.finalize()), one(&data));
    }

    #[test]
    fn drop_wipes_and_host_root_wipes_input() {
        let mut host = [5u8; 32];
        let root = SealKey::from_host(&mut host);
        assert_eq!(host, [0; 32]);
        assert_eq!(
            root.bytes(),
            hmac_sha256(&[5u8; 32], &[b"rk-snap-launch-v1"])
        );
    }

    #[test]
    fn hmac_rfc4231_case2_style_key() {
        // RFC 4231 test case 2 uses key "Jefe" (4 bytes); our keys are 32
        // bytes, zero-padded exactly as HMAC pads short keys.
        let mut key = [0u8; 32];
        key[..4].copy_from_slice(b"Jefe");
        assert_eq!(
            hex(&hmac_sha256(&key, &[b"what do ya want ", b"for nothing?"])),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn hmac_rfc4231_case1_and_format_stable() {
        // RFC 4231 case 1: key = 20 x 0x0b, zero-padded to our 32-byte key.
        let mut key = [0u8; 32];
        key[..20].fill(0x0b);
        assert_eq!(
            hex(&hmac_sha256(&key, &[b"Hi There"])),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // Golden sealed bytes: the wire format is unchanged by the crypto swap.
        let s = seal(&k([7u8; 32]), 42, b"image body");
        assert_eq!(&s[..10], b"image body");
        assert_eq!(&s[10..18], &42u64.to_le_bytes());
        assert_eq!(
            &s[18..],
            &hmac_sha256(&[7u8; 32], &[&42u64.to_le_bytes(), b"image body"])
        );
    }

    #[test]
    fn seal_rejects_tamper_and_other_tenants() {
        let key = k([7u8; 32]);
        let s = seal(&key, 42, b"image body");
        assert_eq!(open(&key, 42, &s), Ok(&b"image body"[..]));
        assert_eq!(open(&key, 43, &s), Err(SealError::WrongTenant));
        assert_eq!(open(&k([8u8; 32]), 42, &s), Err(SealError::BadMac));
        for i in 0..s.len() {
            let mut t = s.clone();
            t[i] ^= 1;
            assert!(open(&key, 42, &t).is_err(), "flip {i}");
        }
        for n in 0..s.len() {
            assert!(open(&key, 42, &s[..n]).is_err());
        }
    }
}
