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
}
