//! Kani formal verification proofs for `crates/kernel` multi-tenant isolation invariants.
//!
//! Run with `justrust verify -p kernel` (or `cargo kani -p kernel`).
//!
//! Every harness here calls production kernel code. Copied-arithmetic and
//! tautological harnesses were removed on 2026-12-01; see
//! `docs/P0-VERIFICATION.md` for what remains unproved.

#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod kani_proofs {
    /// Proof: Every syscall in `DENIED_SYSCALLS` is classified as `DeniedSecurityPolicy`
    /// and can never slip through as `Allowed`.
    #[kani::proof]
    #[kani::unwind(24)]
    fn prove_denied_syscalls_always_blocked() {
        let idx: usize = kani::any();
        kani::assume(idx < crate::syscall_policy::DENIED_SYSCALLS.len());
        let nr = crate::syscall_policy::DENIED_SYSCALLS[idx];
        assert_eq!(
            crate::syscall_policy::classify(nr),
            crate::syscall_policy::SyscallClass::DeniedSecurityPolicy
        );
    }

    /// Proof: `SandboxRng::reseed_on_fork()` always advances `fork_epoch` and produces
    /// a strictly distinct state from the parent CSPRNG before returning to userspace.
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_fork_rng_reseed_advances_epoch_and_diverges() {
        let mut parent = crate::rng::SandboxRng::from_hardware();
        let mut child = parent.clone();
        let before_epoch = child.fork_epoch();
        child.reseed_on_fork();
        assert_eq!(child.fork_epoch(), before_epoch.wrapping_add(1));
        assert_ne!(parent.next_u64(), child.next_u64());
    }

    /// Proof: `SnapImage::decode` never panics on arbitrary (tenant-file) bytes
    /// up to 40 long, and every allocation it makes is bounded by the input:
    /// a decoded image never has more processes, VMAs or pages than input bytes.
    /// (Page bodies need >= 4128 bytes, so the body loop is excluded at this
    /// size; its bounds are the same `count`/`take` primitives exercised here.)
    fn snapshot_decode_check(magic: &[u8; 8]) {
        use crate::snapshot_image::SnapImage;
        let mut b: [u8; 40] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= b.len());
        // Fix the magic so CBMC explores the body parser (BadMagic is
        // covered by the bad-magic host test).
        b[..8].copy_from_slice(magic);
        if let Ok(img) = SnapImage::decode(&b[..len]) {
            assert!(img.procs.len() <= len);
            for p in &img.procs {
                assert!(p.vmas.len() <= len && p.pages.len() <= len && p.blobs.len() <= len);
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(42)]
    fn prove_snapshot_decode_v3_panic_free_and_bounded() {
        snapshot_decode_check(b"RKSNAP\0\x03");
    }

    #[kani::proof]
    #[kani::unwind(42)]
    fn prove_snapshot_decode_v2_panic_free_and_bounded() {
        snapshot_decode_check(b"RKSNAP\0\x02");
    }

    /// Proof: `snapshot_seal::open` rejects every input too short to hold a
    /// tenant id and tag (0..39 bytes) with `BadMac`, without panicking. Tenant binding through HMAC-SHA256 is too
    /// large for CBMC and is covered by host tests (crypto is a trust
    /// assumption, see P0-VERIFICATION).
    #[kani::proof]
    #[kani::unwind(50)]
    fn prove_snapshot_seal_open_rejects_short() {
        use crate::snapshot_seal::{SealError, TAG, open};
        let key: [u8; 32] = [7; 32];
        let short: [u8; 8 + TAG] = kani::any();
        let n: usize = kani::any();
        kani::assume(n < 8 + TAG);
        assert_eq!(open(&key, kani::any(), &short[..n]), Err(SealError::BadMac));
    }
}
