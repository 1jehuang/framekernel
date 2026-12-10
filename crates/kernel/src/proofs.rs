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
        let mut child = parent.fork();
        assert_eq!(child.fork_epoch(), parent.fork_epoch().wrapping_add(1));
        assert_ne!(parent.next_u64(), child.next_u64());
    }

    /// Proof: both production copy paths of a generator (`fork`, and
    /// `freeze` + `thaw` used by snapshot restore/fork) reseed: the copy's
    /// epoch is the source's + 1. `SandboxRng` has no `Clone`, so these are
    /// the only copies userspace can ever be handed.
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_rng_fork_and_thaw_reseed() {
        let parent = crate::rng::SandboxRng::from_hardware();
        let e = parent.fork_epoch();
        assert_eq!(parent.fork().fork_epoch(), e.wrapping_add(1));
        let frozen = parent.freeze();
        assert_eq!(frozen.fork_epoch(), e);
        let a = frozen.thaw();
        assert_eq!(a.fork_epoch(), e.wrapping_add(1));
        assert_eq!(a.fork().fork_epoch(), e.wrapping_add(2));
    }

    /// Proof: `SnapImage::decode` never panics on arbitrary (tenant-file) bytes
    /// up to 40 long, and every allocation it makes is bounded by the input:
    /// a decoded image never has more processes, VMAs or pages than input bytes.
    /// (Page bodies need >= 4128 bytes, so the body loop is excluded at this
    /// size; its bounds are the same `count`/`take` primitives exercised here.)
    #[cfg(rk_kani_long)]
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

    // Superseded by the step harnesses below (>100 min / OOM at 64 GiB);
    // run only with RUSTFLAGS="--cfg rk_kani_long".
    #[cfg(rk_kani_long)]
    #[kani::proof]
    #[kani::unwind(42)]
    fn prove_snapshot_decode_v3_panic_free_and_bounded() {
        snapshot_decode_check(b"RKSNAP\0\x03");
    }

    // Superseded by the step harnesses below (>100 min / OOM at 64 GiB);
    // run only with RUSTFLAGS="--cfg rk_kani_long".
    #[cfg(rk_kani_long)]
    #[kani::proof]
    #[kani::unwind(42)]
    fn prove_snapshot_decode_v2_panic_free_and_bounded() {
        snapshot_decode_check(b"RKSNAP\0\x02");
    }

    // Per-iteration induction for `SnapImage::decode` (P0-VERIFICATION,
    // "Snapshot decode by induction"). Each harness runs the production
    // loop-body fn on an arbitrary reader of up to 40 bytes: no panic, and
    // on Ok it consumed at least one byte. With `count` <= remaining bytes,
    // every section yields <= len records for any input length.
    use crate::snapshot_image::{self as si, Reader};

    /// Sound over-approximation of `snapshot_image::utf8` for the properties
    /// proved here (no panic, bytes consumed): may fail on any input, and on
    /// success returns a str that starts with '/' iff the input does.
    fn utf8_stub(b: &[u8]) -> Result<&str, crate::snapshot_image::ImageError> {
        if kani::any() {
            Err(crate::snapshot_image::ImageError::BadUtf8)
        } else if b.first() == Some(&b'/') {
            Ok("/")
        } else {
            Ok("")
        }
    }

    fn any_reader_bytes() -> ([u8; 40], usize) {
        let b: [u8; 40] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= b.len());
        (b, len)
    }

    #[kani::proof]
    #[kani::unwind(10)]
    fn prove_snapshot_count_le_remaining() {
        let (b, len) = any_reader_bytes();
        let max: usize = kani::any();
        let mut r = Reader { b: &b[..len] };
        if let Ok(n) = r.count(max) {
            assert!(n <= max && n <= r.b.len() && r.b.len() + 8 == len);
        }
    }

    fn file_entry_step_check() {
        let (b, len) = any_reader_bytes();
        let mut r = Reader { b: &b[..len] };
        if si::decode_file_entry(&mut r).is_ok() {
            assert!(r.b.len() < len);
        }
    }

    #[kani::proof]
    #[kani::unwind(42)]
    #[kani::stub(crate::snapshot_image::utf8, utf8_stub)]
    fn prove_snapshot_file_entry_step() {
        file_entry_step_check();
    }

    /// Same as above with libcore's real UTF-8 validator (hours of CBMC).
    #[cfg(rk_kani_long)]
    #[kani::proof]
    #[kani::unwind(42)]
    fn prove_snapshot_file_entry_step_unstubbed() {
        file_entry_step_check();
    }

    #[kani::proof]
    #[kani::unwind(42)]
    fn prove_snapshot_blob_step() {
        let (b, len) = any_reader_bytes();
        let mut r = Reader { b: &b[..len] };
        if let Ok(v) = si::decode_blob(&mut r) {
            assert!(r.b.len() < len && v.len() < len);
        }
    }

    fn vma_step_check() {
        let (b, len) = any_reader_bytes();
        let mut r = Reader { b: &b[..len] };
        if si::decode_vma(&mut r).is_ok() {
            assert!(r.b.len() < len);
        }
    }

    #[kani::proof]
    #[kani::unwind(42)]
    #[kani::stub(crate::snapshot_image::utf8, utf8_stub)]
    fn prove_snapshot_vma_step() {
        vma_step_check();
    }

    /// Same as above with libcore's real UTF-8 validator (hours of CBMC).
    #[cfg(rk_kani_long)]
    #[kani::proof]
    #[kani::unwind(42)]
    fn prove_snapshot_vma_step_unstubbed() {
        vma_step_check();
    }

    #[kani::proof]
    #[kani::unwind(10)]
    fn prove_snapshot_page_step() {
        let (b, len) = any_reader_bytes();
        let mut r = Reader { b: &b[..len] };
        let prev: Option<u64> = kani::any();
        let mut last = prev;
        let nfiles: usize = kani::any();
        let bodies = alloc::collections::BTreeMap::new();
        if let Ok((va, _)) = si::decode_page(&mut r, &mut last, &bodies, nfiles) {
            assert!(r.b.len() < len && last == Some(va));
            assert!(prev.is_none_or(|p| va > p));
        }
    }

    #[kani::proof]
    fn prove_snapshot_file_span_exact() {
        let off: u64 = kani::any();
        let len: u64 = kani::any();
        assert_eq!(
            si::file_span_fits(off, len),
            off % si::PAGE as u64 == 0 && (off as u128 + len as u128) <= u64::MAX as u128
        );
    }

    #[kani::proof]
    fn prove_snapshot_proc_table_fits() {
        let count: usize = kani::any();
        let remaining: usize = kani::any();
        // On x86_64 this multiplication cannot wrap, even for usize::MAX.
        let needed = (count as u128) * 40;
        assert_eq!(
            si::proc_table_fits(count, remaining),
            needed <= remaining as u128
        );
    }

    #[kani::proof]
    #[kani::unwind(10)]
    fn prove_snapshot_proc_header_step() {
        let (b, len) = any_reader_bytes();
        let i: usize = kani::any();
        let mut r = Reader { b: &b[..len] };
        if let Ok((parent, _)) = si::decode_proc_header(&mut r, i) {
            assert!(r.b.len() < len);
            assert!(parent.is_none() == (i == 0));
            assert!(parent.is_none_or(|p| (p as usize) < i));
        }
    }

    /// Proof: `snapshot_seal::open` rejects every input too short to hold a
    /// tenant id and tag (0..39 bytes) with `BadMac`, without panicking. Tenant binding through HMAC-SHA256 is too
    /// large for CBMC and is covered by host tests (crypto is a trust
    /// assumption, see P0-VERIFICATION).
    #[kani::proof]
    #[kani::unwind(50)]
    fn prove_snapshot_seal_open_rejects_short() {
        use crate::snapshot_seal::{SealError, SealKey, TAG, open};
        let key = SealKey::from_bytes([7; 32]);
        let short: [u8; 8 + TAG] = kani::any();
        let n: usize = kani::any();
        kani::assume(n < 8 + TAG);
        assert_eq!(open(&key, kani::any(), &short[..n]), Err(SealError::BadMac));
    }
}
