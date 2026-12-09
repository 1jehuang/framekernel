//! Shared read-only Content-Addressed Storage (CAS) page cache across all tenants.
//!
//! Strictly `#![forbid(unsafe_code)]`. Deduplicates immutable toolchain/library blobs
//! (e.g. `jr-rustc`, `libstd.rlib`, container base layers) into a single physical copy
//! shared zero-copy via `Arc<[u8]>` across every tenant on the host.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::cas_admit::Admit;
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

use crate::cas_acl::{Slot, pool, probe, visible};

fn owner(label: Label) -> Option<u64> {
    match label {
        Label::Public => None,
        Label::Private(t) => Some(t.0),
    }
}

/// 256-bit content digest: SHA-256 of the bytes (software, safe code).
///
/// It used to be a fast 4-lane multiply/rotate mix whose per-block lane
/// step is a bijection, so colliding inputs were trivial to build (see the
/// `legacy_digest_collides` regression test). Correctness of every dedup
/// decision no longer depends on hash strength anyway: `SharedCasCache`
/// (via `cas_admit::admit`), `vfs::diff_since` and the snapshot image body
/// table compare the bytes on every digest hit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasDigest(pub [u64; 4]);

impl CasDigest {
    pub fn of(data: &[u8]) -> Self {
        Self::of_chunks(core::iter::once(data))
    }

    /// Digest of the concatenation of `chunks`, identical to `of` on the
    /// joined bytes (any chunk sizes).
    pub fn of_chunks<'a>(chunks: impl IntoIterator<Item = &'a [u8]>) -> Self {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        for c in chunks {
            h.update(c);
        }
        let out: [u8; 32] = h.finalize().into();
        let mut w = [0u64; 4];
        for (i, x) in w.iter_mut().enumerate() {
            *x = u64::from_le_bytes(out[i * 8..i * 8 + 8].try_into().unwrap());
        }
        Self(w)
    }

    /// Fast NON-collision-resistant key (~0.3 us per 4 KiB page vs ~14 us
    /// for software SHA-256): the old 4-lane multiply/rotate mix. Only for
    /// snapshot-image page body tables, where every key hit is
    /// byte-compared (`snapshot_image::put_body`) and all bodies belong to
    /// the one exported workload, so a crafted collision can only fail that
    /// workload's own export (EIO), never alias bytes. Never use it where a
    /// digest alone selects content (`SharedCasCache::get`, file identity).
    pub fn image_key(data: &[u8]) -> Self {
        const P0: u64 = 0x9e37_79b9_7f4a_7c15;
        const P1: u64 = 0xbf58_476d_1ce4_e5b9;
        let mut h: [u64; 4] = [
            0xcbf2_9ce4_8422_2325,
            0x8422_2325_cbf2_9ce4,
            0x1000_0000_01b3_a5c7,
            0x9e37_79b9_7f4a_7c15,
        ];
        let mut words = data.chunks_exact(32);
        for c in &mut words {
            let w = |i: usize| u64::from_le_bytes(c[i * 8..i * 8 + 8].try_into().unwrap());
            h[0] = (h[0] ^ w(0)).wrapping_mul(P0).rotate_left(27);
            h[1] = (h[1] ^ w(1)).wrapping_mul(P1).rotate_left(31);
            h[2] = (h[2] ^ w(2)).wrapping_mul(P0).rotate_left(29);
            h[3] = (h[3] ^ w(3)).wrapping_mul(P1).rotate_left(33);
        }
        for (i, &b) in words.remainder().iter().enumerate() {
            h[i & 3] = (h[i & 3] ^ b as u64).wrapping_mul(P0).rotate_left(13);
        }
        for (lane, v) in h.iter_mut().enumerate() {
            *v ^= (data.len() as u64).wrapping_add(lane as u64);
            *v = v.wrapping_mul(P0);
            *v ^= *v >> 31;
        }
        Self(h)
    }
}

/// Host-wide deduplicated read-only CAS page cache.
///
/// Public blobs are one physical copy for every tenant. Private blobs are
/// deduplicated only within their tenant (`cas_acl`, Verus): what an intern
/// or lookup by tenant `t` returns depends only on public blobs and `t`'s
/// own, never on what other tenants hold. There is no eviction: blobs are
/// `Arc`-held by every mapping and the cache only grows to its budgets.
///
/// Bytes are charged to the pool of the slot they land in
/// (`cas_acl::pool`): public content to the reserved public pool, a
/// tenant's private content to that tenant's own `quota::Counter`. So an
/// intern's `Full` depends only on the interner's own pool (and the public
/// one), never on how much other tenants stored.
pub struct SharedCasCache {
    blobs: BTreeMap<(CasDigest, Slot), Arc<[u8]>>,
    total_bytes: usize,
    /// Byte budget per pool (`Slot::Public`: the reserved public pool;
    /// `Slot::Tenant(t)`: tenant t's private CAS bytes).
    pools: BTreeMap<Slot, crate::quota::Counter>,
    /// Budget of a tenant pool not configured by `set_tenant_budget`.
    tenant_default: u64,
    hits: u64,
    misses: u64,
    collisions: u64,
}

impl SharedCasCache {
    /// A cache whose public pool and every tenant's private pool may each
    /// hold `max_bytes`.
    pub fn new(max_bytes: usize) -> Self {
        let mut pools = BTreeMap::new();
        pools.insert(Slot::Public, crate::quota::Counter::new(max_bytes as u64));
        Self {
            blobs: BTreeMap::new(),
            total_bytes: 0,
            pools,
            tenant_default: max_bytes as u64,
            hits: 0,
            misses: 0,
            collisions: 0,
        }
    }

    /// Set tenant `t`'s private CAS byte budget (lowering below usage is
    /// allowed: further private interns fail with `Full`).
    pub fn set_tenant_budget(&mut self, t: TenantId, max_bytes: u64) {
        self.pool_mut(Slot::Tenant(t.0)).set_max(max_bytes);
    }

    /// Bytes charged to tenant `t`'s private pool.
    pub fn tenant_bytes(&self, t: TenantId) -> u64 {
        self.pools.get(&Slot::Tenant(t.0)).map_or(0, |c| c.used())
    }

    fn pool_mut(&mut self, s: Slot) -> &mut crate::quota::Counter {
        let d = self.tenant_default;
        self.pools
            .entry(s)
            .or_insert_with(|| crate::quota::Counter::new(d))
    }

    /// Insert or deduplicate an immutable blob under `label`, returning its
    /// digest and a shared zero-copy handle. Returns `None` if inserting a new
    /// blob would exceed its pool's budget (the labeller's own pool).
    pub fn intern(&mut self, data: &[u8], label: Label) -> Option<(CasDigest, Arc<[u8]>)> {
        self.intern_at(CasDigest::of(data), data, label)
    }

    /// `intern` under a given digest. Probes only the public slot and the
    /// labeller's own (`cas_acl::probe`); whether to share is decided by
    /// `cas_admit::admit` (Verus-proved): only onto identical bytes.
    fn intern_at(
        &mut self,
        digest: CasDigest,
        data: &[u8],
        label: Label,
    ) -> Option<(CasDigest, Arc<[u8]>)> {
        let (public, home) = probe(owner(label));
        let existing = self.blobs.get(&(digest, home)).map(|b| &b[..]);
        // Lookup prefers home. Do not return a public handle if looking up
        // that same digest would resolve to different private bytes.
        if home != public
            && existing.is_none()
            && let Some(p) = self.blobs.get(&(digest, public))
            && crate::cas_admit::same_bytes(p, data)
        {
            self.hits += 1;
            return Some((digest, Arc::clone(p)));
        }
        // Only the interner's own pool decides `Full` (cas_acl::pool).
        let budget = self
            .pools
            .get(&pool(home))
            .copied()
            .unwrap_or(crate::quota::Counter::new(self.tenant_default));
        let (used, max) = (budget.used() as usize, budget.max() as usize);
        match crate::cas_admit::admit(existing, data, used, max) {
            Admit::Hit => {
                let existing = self.blobs.get(&(digest, home))?;
                self.hits += 1;
                Some((digest, Arc::clone(existing)))
            }
            Admit::Collision => {
                self.collisions += 1;
                None
            }
            Admit::Full => None,
            Admit::Insert => {
                self.pool_mut(pool(home))
                    .try_charge(data.len() as u64)
                    .ok()?;
                let arc: Arc<[u8]> = Arc::from(data);
                self.total_bytes += data.len();
                self.blobs.insert((digest, home), Arc::clone(&arc));
                self.misses += 1;
                Some((digest, arc))
            }
        }
    }

    /// Digest collisions refused (distinct bytes never aliased).
    pub fn collisions(&self) -> u64 {
        self.collisions
    }

    /// Look up a blob by digest for `reader` (zero-copy `Arc` clone). A
    /// tenant sees only public blobs and its own: another tenant's blob is
    /// indistinguishable from a missing one (no presence oracle).
    pub fn get(&mut self, digest: &CasDigest, reader: Reader) -> Option<Arc<[u8]>> {
        let found = match reader {
            Reader::Tenant(t) => {
                let (public, home) = probe(Some(t.0));
                // Own copy first: under a (forced) digest collision a
                // tenant still gets the bytes it interned.
                [home, public]
                    .into_iter()
                    .filter(|s| visible(*s, t.0))
                    .find_map(|s| self.blobs.get(&(*digest, s)))
            }
            // Host control plane: any copy (export, cross-host sync).
            Reader::ControlPlane => self
                .blobs
                .range((*digest, Slot::Public)..)
                .next()
                .filter(|((d, _), _)| d == digest)
                .map(|(_, b)| b),
        }
        .cloned();
        match found {
            Some(b) => {
                self.hits += 1;
                Some(b)
            }
            None => {
                self.misses += 1;
                None
            }
        }
    }

    /// Physical copies held (one per public blob, one per tenant per
    /// private blob).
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
pub(crate) mod tests {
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
        // B interning the same bytes gets its own copy: nothing B observes
        // (hit/miss, bytes charged) reveals that A holds them.
        let before = (cas.stats(), cas.total_bytes());
        let (_, pb) = cas.intern(b"secret", Label::Private(b)).unwrap();
        assert_eq!(cas.stats().1, before.0.1 + 1, "B's intern is a miss");
        assert_eq!(cas.total_bytes(), before.1 + 6);
        let pa = cas.get(&d, Reader::Tenant(a)).unwrap();
        assert!(!Arc::ptr_eq(&pa, &pb));
        assert!(cas.get(&d, Reader::Tenant(TenantId(3))).is_none());
        cas.intern(b"secret", Label::Public).unwrap();
        assert!(cas.get(&d, Reader::Tenant(TenantId(3))).is_some());
    }

    /// Residual closed: B's `Full` depends only on B's own budget, not on
    /// how many bytes A stored.
    #[test]
    fn full_depends_only_on_own_pool() {
        let (a, b) = (TenantId(1), TenantId(2));
        let mut cas = SharedCasCache::new(16);
        assert!(cas.intern(&[1u8; 16], Label::Private(a)).is_some());
        assert!(cas.intern(&[2u8; 1], Label::Private(a)).is_none(), "A full");
        assert!(
            cas.intern(&[3u8; 16], Label::Private(b)).is_some(),
            "B unaffected"
        );
        assert!(
            cas.intern(&[4u8; 16], Label::Public).is_some(),
            "public pool reserved"
        );
        assert_eq!((cas.tenant_bytes(a), cas.tenant_bytes(b)), (16, 16));
        cas.set_tenant_budget(b, 20);
        assert!(cas.intern(&[5u8; 4], Label::Private(b)).is_some());
        assert!(cas.intern(&[6u8; 1], Label::Private(b)).is_none());
    }

    /// Noninterference: tenant B's observable results (each intern's
    /// outcome and handle bytes, each lookup) are identical whether or not
    /// tenant A interned anything private, for random histories.
    #[test]
    fn private_interns_are_unobservable_across_tenants() {
        let (a, b) = (TenantId(1), TenantId(2));
        for seed in 1..=100u64 {
            let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
            let mut rnd = |n: u64| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x % n
            };
            let blobs: alloc::vec::Vec<alloc::vec::Vec<u8>> =
                (0..6u8).map(|i| alloc::vec![i; 4 + i as usize]).collect();
            // Small budgets so `Full` is reached and compared too.
            let mut with_a = SharedCasCache::new(24);
            let mut without = SharedCasCache::new(24);
            for _ in 0..60 {
                let blob = &blobs[rnd(6) as usize];
                match rnd(4) {
                    0 => {
                        with_a.intern(blob, Label::Private(a));
                    }
                    1 => {
                        let l = Label::Public;
                        let r1 = with_a.intern(blob, l).map(|(d, v)| (d, v.to_vec()));
                        let r2 = without.intern(blob, l).map(|(d, v)| (d, v.to_vec()));
                        assert_eq!(r1, r2);
                    }
                    2 => {
                        let h0 = (with_a.stats(), without.stats());
                        let r1 = with_a
                            .intern(blob, Label::Private(b))
                            .map(|(d, v)| (d, v.to_vec()));
                        let r2 = without
                            .intern(blob, Label::Private(b))
                            .map(|(d, v)| (d, v.to_vec()));
                        assert_eq!(r1, r2);
                        let hit = |s: (u64, u64), s0: (u64, u64)| s.0 > s0.0;
                        assert_eq!(
                            hit(with_a.stats(), h0.0),
                            hit(without.stats(), h0.1),
                            "seed {seed}: B's hit/miss leaks A"
                        );
                    }
                    _ => {
                        let d = CasDigest::of(blob);
                        let r1 = with_a.get(&d, Reader::Tenant(b)).map(|v| v.to_vec());
                        let r2 = without.get(&d, Reader::Tenant(b)).map(|v| v.to_vec());
                        assert_eq!(r1, r2, "seed {seed}: B's lookup sees A");
                    }
                }
            }
        }
    }

    fn legacy_digest(data: &[u8]) -> [u64; 4] {
        CasDigest::image_key(data).0
    }

    /// Two distinct 64-byte inputs with equal legacy digests: block two
    /// cancels block one's lane state (`b' = b ^ s(a) ^ s(a')`).
    pub(crate) fn legacy_collision() -> ([u8; 64], [u8; 64]) {
        let one_block = |a: &[u8]| {
            // State after the first block = legacy digest internals; redo it.
            const P0: u64 = 0x9e37_79b9_7f4a_7c15;
            const P1: u64 = 0xbf58_476d_1ce4_e5b9;
            let init = [
                0xcbf2_9ce4_8422_2325u64,
                0x8422_2325_cbf2_9ce4,
                0x1000_0000_01b3_a5c7,
                0x9e37_79b9_7f4a_7c15,
            ];
            let (rot, p) = ([27, 31, 29, 33], [P0, P1, P0, P1]);
            let mut s = [0u64; 4];
            for l in 0..4 {
                let w = u64::from_le_bytes(a[l * 8..l * 8 + 8].try_into().unwrap());
                s[l] = (init[l] ^ w).wrapping_mul(p[l]).rotate_left(rot[l]);
            }
            s
        };
        let mut x = [0x41u8; 64]; // tenant B's bytes
        let mut y = [0x42u8; 64]; // attacker's bytes
        x[32..].fill(0);
        let (sx, sy) = (one_block(&x[..32]), one_block(&y[..32]));
        for l in 0..4 {
            let bx = u64::from_le_bytes(x[32 + l * 8..40 + l * 8].try_into().unwrap());
            y[32 + l * 8..40 + l * 8].copy_from_slice(&(bx ^ sx[l] ^ sy[l]).to_le_bytes());
        }
        (x, y)
    }

    /// Regression: the legacy digest collided on attacker-built input, and
    /// `intern` deduplicated by digest alone, so tenant B interning its
    /// bytes got back (and the ACL widened to) the attacker's blob.
    #[test]
    fn legacy_digest_collides_and_cas_never_aliases_distinct_bytes() {
        let (x, y) = legacy_collision();
        assert_ne!(x, y);
        assert_eq!(legacy_digest(&x), legacy_digest(&y), "pinned collision");
        // The production digest separates them.
        assert_ne!(CasDigest::of(&x), CasDigest::of(&y));
        // Even under a forced digest collision, intern never aliases.
        let (atk, vic) = (TenantId(1), TenantId(2));
        let mut cas = SharedCasCache::new(1024);
        let d = CasDigest(legacy_digest(&y));
        let (_, a) = cas.intern_at(d, &y, Label::Private(atk)).unwrap();
        assert_eq!(&a[..], &y[..]);
        // Another tenant's private blob is invisible: the victim's intern of
        // different bytes under the same digest is unaffected (no planted
        // collision refuses it) and gets its own bytes.
        let (_, v) = cas.intern_at(d, &x, Label::Private(vic)).unwrap();
        assert_eq!(&v[..], &x[..]);
        assert_eq!(cas.collisions(), 0);
        // Within one slot a collision is refused, never aliased.
        assert!(cas.intern_at(d, &x, Label::Private(atk)).is_none());
        assert!(cas.intern_at(d, &y, Label::Private(vic)).is_none());
        assert_eq!(cas.collisions(), 2);
        // A public intern of x is shared but never replaces y for the
        // attacker; the attacker's blob stays private and unchanged.
        assert_eq!(&cas.intern_at(d, &x, Label::Public).unwrap().1[..], &x[..]);
        assert!(cas.intern_at(d, &x, Label::Private(atk)).is_none());
        assert_eq!(cas.collisions(), 3);
        assert_eq!(&cas.get(&d, Reader::Tenant(vic)).unwrap()[..], &x[..]);
        assert_eq!(&cas.get(&d, Reader::Tenant(atk)).unwrap()[..], &y[..]);
        assert_eq!(
            &cas.get(&d, Reader::Tenant(TenantId(3))).unwrap()[..],
            &x[..]
        );
    }

    #[test]
    fn digest_is_sha256_and_chunking_agrees() {
        // SHA-256("abc") = ba7816bf 8f01cfea ...
        assert_eq!(
            CasDigest::of(b"abc").0[0],
            u64::from_le_bytes([0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea])
        );
        let v: alloc::vec::Vec<u8> = (0..5000u32).map(|i| i as u8).collect();
        assert_eq!(
            CasDigest::of(&v),
            CasDigest::of_chunks([&v[..7], &v[7..4096], &v[4096..]])
        );
    }
}
