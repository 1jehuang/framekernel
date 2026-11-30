//! Formal verification proof harnesses for `crates/hal` security invariants.
//!
//! Run with `cargo kani -p hal` (when Kani is installed) and also exercised by
//! deterministic property tests under `justrust test -p hal --lib`.

#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod kani_proofs {
    use crate::paging::PageFlags;
    use crate::uaccess;

    /// Proof: `uaccess::is_valid_user_range(addr, len)` NEVER allows overflow or
    /// any address at or above the canonical user/kernel boundary (`0x0000_8000_0000_0000`).
    #[kani::proof]
    fn prove_uaccess_never_crosses_kernel_boundary() {
        let addr: u64 = kani::any();
        let len: usize = kani::any();
        if uaccess::is_valid_user_range(addr, len) {
            let end = addr.checked_add(len as u64);
            assert!(end.is_some(), "valid user range must never overflow u64");
            assert!(
                end.unwrap() <= 0x0000_8000_0000_0000,
                "valid user range must remain strictly in lower canonical half"
            );
        }
    }

    /// Proof: Standard `PageFlags` presets strictly enforce W^X (never both writable and executable).
    #[kani::proof]
    fn prove_page_flags_wx_invariant() {
        let presets = [
            PageFlags::KERNEL_RW,
            PageFlags::USER_RO,
            PageFlags::USER_RW,
            PageFlags::USER_RX,
        ];
        let idx: usize = kani::any();
        kani::assume(idx < presets.len());
        let bits = presets[idx].0;
        let writable = (bits & (1 << 1)) != 0;
        let no_exec = (bits & (1 << 63)) != 0;
        assert!(
            !(writable && !no_exec),
            "W^X violated: page cannot be both writable and executable"
        );
    }
}

#[cfg(test)]
mod tests {
    use crate::paging::PageFlags;
    use crate::uaccess;

    #[test]
    fn property_uaccess_rejects_kernel_and_overflow_ranges() {
        let cases = [
            (0x0000_7fff_ffff_f000u64, 0x2000usize, false),
            (0xffff_8000_0000_0000u64, 16usize, false),
            (u64::MAX - 4, 16usize, false),
            (0x0000_0080_0000_0000u64, 4096usize, true),
        ];
        for (addr, len, expected) in cases {
            assert_eq!(uaccess::is_valid_user_range(addr, len), expected);
        }
    }

    #[test]
    fn property_page_flags_wx_presets() {
        for f in [
            PageFlags::KERNEL_RW,
            PageFlags::USER_RO,
            PageFlags::USER_RW,
            PageFlags::USER_RX,
        ] {
            let bits = f.0;
            let writable = (bits & (1 << 1)) != 0;
            let no_exec = (bits & (1 << 63)) != 0;
            assert!(!(writable && !no_exec), "W^X violated for flags {bits:#x}");
        }
    }
}
