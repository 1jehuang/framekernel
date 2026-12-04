//! Shared read-only Content-Addressed Storage (CAS) page cache across all tenants.
//!
//! Strictly `#![forbid(unsafe_code)]`. Deduplicates immutable toolchain/library blobs
//! (e.g. `jr-rustc`, `libstd.rlib`, container base layers) into a single physical copy
//! shared zero-copy via `Arc<[u8]>` across every tenant on the host.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::sched::TenantId;

/// Who may read a CAS blob. `share_public_only`: a blob reaches another
/// tenant only if it is `Public` (toolchains, base layers, published
/// content) or that tenant interned the same bytes itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Label {
    Public,
    Private(TenantId),
}

/// Who is reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reader {
    /// Host control plane (export/import, cross-host sync).
    ControlPlane,
    Tenant(TenantId),
}

/// Readers of one blob: public, or the tenants that interned it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Acl {
    public: bool,
    owners: Vec<TenantId>,
}

impl Acl {
    pub fn of(label: Label) -> Self {
        match label {
            Label::Public => Acl {
                public: true,
                owners: Vec::new(),
            },
            Label::Private(t) => Acl {
                public: false,
                owners: alloc::vec![t],
            },
        }
    }
    /// Another intern of the same bytes widens access only to its labeller
    /// (it demonstrably has the bytes) or to everyone if it is public.
    pub fn add(&mut self, label: Label) {
        match label {
            Label::Public => {
                self.public = true;
                self.owners.clear();
            }
            Label::Private(t) => {
                if !self.public && !self.owners.contains(&t) {
                    self.owners.push(t);
                }
            }
        }
    }
    pub fn readable_by(&self, r: Reader) -> bool {
        match r {
            Reader::ControlPlane => true,
            Reader::Tenant(t) => self.public || self.owners.contains(&t),
        }
    }
}

/// 256-bit content digest (FNV-1a/SipHash-style 4x64-bit mixing for `no_std` speed;
/// swap in hardware SHA-256 NI in M5 without changing the API).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasDigest(pub [u64; 4]);

impl CasDigest {
    /// Fast 4-lane 64-bit word-at-a-time content digest (32 bytes/iter, `#![forbid(unsafe_code)]`).
    pub fn of(data: &[u8]) -> Self {
        Self::of_chunks(core::iter::once(data))
    }

    /// Digest of the concatenation of `chunks`, identical to `of` on the
    /// joined bytes. Every chunk except the last must be a multiple of 32
    /// bytes long (page-sized file chunks qualify).
    pub fn of_chunks<'a>(chunks: impl IntoIterator<Item = &'a [u8]>) -> Self {
        const P0: u64 = 0x9e37_79b9_7f4a_7c15;
        const P1: u64 = 0xbf58_476d_1ce4_e5b9;
        let mut h0: u64 = 0xcbf2_9ce4_8422_2325;
        let mut h1: u64 = 0x8422_2325_cbf2_9ce4;
        let mut h2: u64 = 0x1000_0000_01b3_a5c7;
        let mut h3: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut len = 0u64;
        let mut tail: &[u8] = &[];
        for data in chunks {
            debug_assert!(tail.is_empty(), "only the last chunk may be unaligned");
            len += data.len() as u64;
            let mut words = data.chunks_exact(32);
            for chunk in &mut words {
                let w0 = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
                let w1 = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
                let w2 = u64::from_le_bytes(chunk[16..24].try_into().unwrap());
                let w3 = u64::from_le_bytes(chunk[24..32].try_into().unwrap());
                h0 = (h0 ^ w0).wrapping_mul(P0).rotate_left(27);
                h1 = (h1 ^ w1).wrapping_mul(P1).rotate_left(31);
                h2 = (h2 ^ w2).wrapping_mul(P0).rotate_left(29);
                h3 = (h3 ^ w3).wrapping_mul(P1).rotate_left(33);
            }
            tail = words.remainder();
        }
        let mut h = [h0, h1, h2, h3];
        for (i, &b) in tail.iter().enumerate() {
            let lane = i & 3;
            h[lane] = (h[lane] ^ (b as u64)).wrapping_mul(P0).rotate_left(13);
        }
        for (lane, val) in h.iter_mut().enumerate() {
            *val ^= len.wrapping_add(lane as u64);
            *val = val.wrapping_mul(P0);
            *val ^= *val >> 31;
        }
        Self(h)
    }
}

/// Host-wide deduplicated read-only CAS page cache.
pub struct SharedCasCache {
    blobs: BTreeMap<CasDigest, (Arc<[u8]>, Acl)>,
    total_bytes: usize,
    max_bytes: usize,
    hits: u64,
    misses: u64,
}

impl SharedCasCache {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            blobs: BTreeMap::new(),
            total_bytes: 0,
            max_bytes,
            hits: 0,
            misses: 0,
        }
    }

    /// Insert or deduplicate an immutable blob under `label`, returning its
    /// digest and a shared zero-copy handle. Returns `None` if inserting a new
    /// blob would exceed `max_bytes`. Deduplication is physical only: a
    /// private blob stays unreadable to other tenants.
    pub fn intern(&mut self, data: &[u8], label: Label) -> Option<(CasDigest, Arc<[u8]>)> {
        let digest = CasDigest::of(data);
        if let Some((existing, acl)) = self.blobs.get_mut(&digest) {
            self.hits += 1;
            acl.add(label);
            return Some((digest, Arc::clone(existing)));
        }
        if self.total_bytes.saturating_add(data.len()) > self.max_bytes {
            return None;
        }
        let arc: Arc<[u8]> = Arc::from(data);
        self.total_bytes += data.len();
        self.blobs
            .insert(digest, (Arc::clone(&arc), Acl::of(label)));
        self.misses += 1;
        Some((digest, arc))
    }

    /// Look up a blob by digest for `reader` (zero-copy `Arc` clone). A blob
    /// the reader may not see is indistinguishable from a missing one, so
    /// the lookup is no presence oracle for other tenants' content.
    pub fn get(&mut self, digest: &CasDigest, reader: Reader) -> Option<Arc<[u8]>> {
        match self.blobs.get(digest) {
            Some((b, acl)) if acl.readable_by(reader) => {
                self.hits += 1;
                Some(Arc::clone(b))
            }
            _ => {
                self.misses += 1;
                None
            }
        }
    }

    pub fn unique_blobs(&self) -> usize {
        self.blobs.len()
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn stats(&self) -> (u64, u64) {
        (self.hits, self.misses)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deduplicates_identical_blobs_zero_copy_across_tenants() {
        let mut cas = SharedCasCache::new(1024);
        let (d1, b1) = cas.intern(b"libstd-rlib-bytes", Label::Public).unwrap();
        let (d2, b2) = cas.intern(b"libstd-rlib-bytes", Label::Public).unwrap();
        assert_eq!(d1, d2);
        assert!(Arc::ptr_eq(&b1, &b2), "must share single physical copy");
        assert_eq!(cas.unique_blobs(), 1);
        assert_eq!(cas.total_bytes(), b"libstd-rlib-bytes".len());
        assert_eq!(cas.stats(), (1, 1));
    }

    #[test]
    fn enforces_max_cache_bytes() {
        let mut cas = SharedCasCache::new(16);
        assert!(cas.intern(&[1u8; 10], Label::Public).is_some());
        assert!(cas.intern(&[2u8; 10], Label::Public).is_none());
        // Re-interning an already-cached blob still succeeds.
        assert!(cas.intern(&[1u8; 10], Label::Public).is_some());
    }

    #[test]
    fn private_blobs_never_reach_other_tenants() {
        let (a, b) = (TenantId(1), TenantId(2));
        let mut cas = SharedCasCache::new(1024);
        let (d, _) = cas.intern(b"secret", Label::Private(a)).unwrap();
        assert!(cas.get(&d, Reader::Tenant(a)).is_some());
        assert!(cas.get(&d, Reader::Tenant(b)).is_none());
        assert!(cas.get(&d, Reader::ControlPlane).is_some());
        // B interning the same bytes proves B has them: B may now read, and
        // it shares the one physical copy.
        let (_, pb) = cas.intern(b"secret", Label::Private(b)).unwrap();
        let pa = cas.get(&d, Reader::Tenant(a)).unwrap();
        assert!(Arc::ptr_eq(&pa, &pb));
        assert!(cas.get(&d, Reader::Tenant(TenantId(3))).is_none());
        cas.intern(b"secret", Label::Public).unwrap();
        assert!(cas.get(&d, Reader::Tenant(TenantId(3))).is_some());
    }
}

#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod proofs {
    use super::*;

    fn any_label() -> Label {
        if kani::any() {
            Label::Public
        } else {
            Label::Private(TenantId(kani::any::<u8>() as u64))
        }
    }

    /// share_public_only (production `Acl`): after any two interns of the
    /// same bytes, a tenant can read the blob iff some intern was `Public`
    /// or was labelled with that tenant.
    #[kani::proof]
    #[kani::unwind(4)]
    fn share_public_only_cas_acl() {
        let l1 = any_label();
        let l2 = any_label();
        let mut acl = Acl::of(l1);
        acl.add(l2);
        let t = TenantId(kani::any::<u8>() as u64);
        let allowed = |l: Label| l == Label::Public || l == Label::Private(t);
        assert_eq!(
            acl.readable_by(Reader::Tenant(t)),
            allowed(l1) || allowed(l2)
        );
    }
}
