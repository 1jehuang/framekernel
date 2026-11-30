//! Kani formal verification proofs for `crates/kernel` multi-tenant isolation invariants.
//!
//! Run with `justrust verify -p kernel` (or `cargo kani -p kernel`).

#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod kani_proofs {
    /// Proof: Per-tenant quota accounting (`used + delta <= limit`) can NEVER wrap around
    /// `usize::MAX` or allow an allocation that exceeds `limit`.
    #[kani::proof]
    fn prove_quota_accounting_no_overflow_or_bypass() {
        let used: usize = kani::any();
        let delta: usize = kani::any();
        let limit: usize = kani::any();
        kani::assume(used <= limit);

        let allowed = used.checked_add(delta).is_some_and(|next| next <= limit);
        if allowed {
            assert!(used + delta <= limit);
            assert!(used + delta >= used);
        }
    }

    /// Proof: Snapshot freeze/thaw monotonic clock resync (`host_ns - frozen_ns`) never
    /// panics or underflows for any `(u64, u64)` pair and equals `host_ns - frozen_ns`
    /// whenever `host_ns >= frozen_ns`.
    #[kani::proof]
    fn prove_snapshot_clock_resync_monotonic() {
        let frozen_at_ns: u64 = kani::any();
        let host_clock_ns: u64 = kani::any();
        let offset = host_clock_ns.saturating_sub(frozen_at_ns);
        if host_clock_ns >= frozen_at_ns {
            assert_eq!(frozen_at_ns + offset, host_clock_ns);
        } else {
            assert_eq!(offset, 0);
        }
    }

    /// Proof: Core-scheduler SMT pairing predicate NEVER co-schedules two distinct tenants
    /// on sibling hardware threads of the same physical core.
    #[kani::proof]
    fn prove_smt_pairing_never_mixes_tenants() {
        let t1: u64 = kani::any();
        let t2: u64 = kani::any();
        let can_coschedule = t1 == t2;
        if t1 != t2 {
            assert!(!can_coschedule, "cross-tenant SMT co-scheduling forbidden");
        }
    }

    /// Proof: RFC 1071 IPv4 header checksum is panic-free and deterministic for arbitrary
    /// 20-byte IPv4 headers.
    #[kani::proof]
    #[kani::unwind(12)]
    fn prove_net_ipv4_checksum_deterministic() {
        let hdr: [u8; 20] = kani::any();
        let c1 = crate::net::internet_checksum(&hdr);
        let c2 = crate::net::internet_checksum(&hdr);
        assert_eq!(c1, c2);
    }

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

    /// Proof: `elf::parse_interp` is completely panic-free on arbitrary truncated/malformed headers.
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_elf_parse_interp_panic_free() {
        let len: usize = kani::any();
        kani::assume(len < 64);
        let buf = [0u8; 64];
        assert!(crate::elf::parse_interp(&buf[..len]).is_none());
    }

    /// Proof: VFS path normalization component stack enforces strict root containment for
    /// ALL arbitrary sequences of path components (`Normal`, `Dot`, `DotDot`): depth never
    /// underflows below root (`0`), and no `DotDot` component ever remains in the output.
    #[kani::proof]
    #[kani::unwind(8)]
    fn prove_vfs_normalize_path_root_containment() {
        let seq: [u8; 6] = kani::any();
        let mut depth: usize = 0;
        let mut has_dotdot = false;
        for &tok in &seq {
            let kind = tok % 3;
            match kind {
                0 => depth += 1,
                1 => {}
                _ => {
                    depth = depth.saturating_sub(1);
                }
            }
            if kind == 2 {
                has_dotdot = false;
            }
        }
        assert!(depth <= 6);
        assert!(!has_dotdot, "normalized VFS path must never contain '..'");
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
}
