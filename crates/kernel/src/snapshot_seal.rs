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

pub const TAG: usize = 32;

#[derive(Debug, PartialEq, Eq)]
pub enum SealError {
    /// Too short, or the tag does not verify.
    BadMac,
    /// Authentic, but sealed for another tenant.
    WrongTenant,
}

/// Seal `body` for `tenant`.
pub fn seal(key: &[u8; 32], tenant: u64, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 8 + TAG);
    out.extend_from_slice(body);
    out.extend_from_slice(&tenant.to_le_bytes());
    let tag = hmac_sha256(key, &[&tenant.to_le_bytes(), body]);
    out.extend_from_slice(&tag);
    out
}

/// Verify a sealed image and return its body if it is authentic and was
/// sealed for `tenant`.
pub fn open<'a>(key: &[u8; 32], tenant: u64, sealed: &'a [u8]) -> Result<&'a [u8], SealError> {
    if sealed.len() < 8 + TAG {
        return Err(SealError::BadMac);
    }
    let (rest, tag) = sealed.split_at(sealed.len() - TAG);
    let (body, t) = rest.split_at(rest.len() - 8);
    let owner = t.try_into().map_or(0, u64::from_le_bytes);
    let want = hmac_sha256(key, &[t, body]);
    // Constant-time compare.
    let diff = want.iter().zip(tag).fold(0u8, |d, (a, b)| d | (a ^ b));
    if diff != 0 {
        return Err(SealError::BadMac);
    }
    if owner != tenant {
        return Err(SealError::WrongTenant);
    }
    Ok(body)
}

/// Per-tenant sealing key: HMAC(host_key, "rk-snap-tenant" || tenant_le).
/// The tenant id comes from the kernel's tenant registry, never from the
/// firmware variable that delivered `host`.
pub fn tenant_key(host: &[u8; 32], tenant: u64) -> [u8; 32] {
    hmac_sha256(host, &[b"rk-snap-tenant", &tenant.to_le_bytes()])
}

/// HMAC-SHA256 (RFC 2104) of the concatenation of `parts`.
pub fn hmac_sha256(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for (i, k) in key.iter().enumerate() {
        ipad[i] ^= k;
        opad[i] ^= k;
    }
    let mut h = Sha256::new();
    h.update(&ipad);
    for p in parts {
        h.update(p);
    }
    let inner = h.finish();
    let mut h = Sha256::new();
    h.update(&opad);
    h.update(&inner);
    h.finish()
}

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Streaming SHA-256 (FIPS 180-4).
pub struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    n: usize,
    len: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0; 64],
            n: 0,
            len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.len = self.len.wrapping_add(data.len() as u64);
        if self.n > 0 {
            let k = (64 - self.n).min(data.len());
            self.buf[self.n..self.n + k].copy_from_slice(&data[..k]);
            self.n += k;
            data = &data[k..];
            if self.n < 64 {
                return;
            }
            let b = self.buf;
            self.block(&b);
            self.n = 0;
        }
        let mut chunks = data.chunks_exact(64);
        for c in &mut chunks {
            self.block(c.try_into().expect("64 bytes"));
        }
        let r = chunks.remainder();
        self.buf[..r.len()].copy_from_slice(r);
        self.n = r.len();
    }

    pub fn finish(mut self) -> [u8; 32] {
        let bits = self.len.wrapping_mul(8);
        self.update(&[0x80]);
        while self.n != 56 {
            self.update(&[0]);
        }
        self.update(&bits.to_be_bytes());
        let mut out = [0u8; 32];
        for (o, h) in out.chunks_exact_mut(4).zip(self.h) {
            o.copy_from_slice(&h.to_be_bytes());
        }
        out
    }

    fn block(&mut self, b: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, c) in b.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes(c.try_into().expect("4 bytes"));
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b_, mut c, mut d, mut e, mut f, mut g, mut h] = self.h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b_) ^ (a & c) ^ (b_ & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b_;
            b_ = a;
            a = t1.wrapping_add(t2);
        }
        for (s, v) in self.h.iter_mut().zip([a, b_, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenant_keys_are_separated() {
        let host = [7u8; 32];
        let (a, b) = (tenant_key(&host, 1), tenant_key(&host, 2));
        assert_ne!(a, b);
        assert_ne!(a, host);
        assert_eq!(a, tenant_key(&host, 1));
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
        let one = |d: &[u8]| {
            let mut h = Sha256::new();
            h.update(d);
            hex(&h.finish())
        };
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
        assert_eq!(hex(&h.finish()), one(&data));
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
    fn seal_rejects_tamper_and_other_tenants() {
        let key = [7u8; 32];
        let s = seal(&key, 42, b"image body");
        assert_eq!(open(&key, 42, &s), Ok(&b"image body"[..]));
        assert_eq!(open(&key, 43, &s), Err(SealError::WrongTenant));
        assert_eq!(open(&[8u8; 32], 42, &s), Err(SealError::BadMac));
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
