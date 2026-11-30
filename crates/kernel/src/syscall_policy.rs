//! Explicit Linux x86_64 syscall security & scope policy (`#![forbid(unsafe_code)]`).
//!
//! `rust-kernel` intentionally implements a scoped server/CLI Linux x86_64 ABI (~120-150
//! syscalls for `jr-rustc`, `jr-cargo`, `mold`, `bash`, `git`, `python`, `node`, `jcode`)
//! and **explicitly denies** high-risk, legacy, or host-hardware syscalls (`ptrace`, `bpf`,
//! `io_uring`, `userfaultfd`, kernel modules, `kexec`, `keyctl`, `perf_event_open`, etc.)
//! to minimize the attack and formal-verification surface.

/// Security & scope classification for every Linux x86_64 syscall number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyscallClass {
    /// Allowed in the scoped server/CLI Linux ABI.
    Allowed,
    /// Explicitly forbidden by multi-tenant security policy (returns `-ENOSYS` / `-EPERM`).
    /// Must NEVER be implemented in `linux_abi::dispatch`.
    DeniedSecurityPolicy,
}

/// High-risk / out-of-scope Linux x86_64 syscalls that MUST remain denied.
pub const DENIED_SYSCALLS: &[u64] = &[
    101, // ptrace (cross-process inspection / container escape vector)
    154, // modify_ldt (x86 legacy segment table)
    165, // mount (host mount; tenants use CoW VFS + unshare)
    166, // umount2
    169, // reboot
    172, // iopl (direct Ring 3 port I/O)
    173, // ioperm
    175, // init_module
    176, // delete_module
    246, // kexec_load
    250, // keyctl (kernel keyring)
    298, // perf_event_open (PMU side-channel amplifier)
    310, // process_vm_readv
    311, // process_vm_writev
    313, // finit_module
    320, // kexec_file_load
    321, // bpf (eBPF JIT / verifier attack surface)
    323, // userfaultfd (timing/race/side-channel amplifier)
    425, // io_uring_setup (async ring state-machine CVE surface)
    426, // io_uring_enter
    427, // io_uring_register
];

/// Classify a Linux x86_64 syscall number against the kernel's security policy.
#[inline]
pub fn classify(nr: u64) -> SyscallClass {
    if DENIED_SYSCALLS.contains(&nr) {
        SyscallClass::DeniedSecurityPolicy
    } else {
        SyscallClass::Allowed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn high_risk_syscalls_are_explicitly_denied() {
        for &nr in &[101, 172, 175, 298, 321, 323, 425, 426, 427] {
            assert_eq!(
                classify(nr),
                SyscallClass::DeniedSecurityPolicy,
                "syscall {nr} must be denied by security policy"
            );
        }
    }

    #[test]
    fn core_cli_syscalls_are_allowed() {
        for &nr in &[0, 1, 2, 3, 9, 12, 56, 59, 60, 231, 257, 293, 318] {
            assert_eq!(
                classify(nr),
                SyscallClass::Allowed,
                "core syscall {nr} must be allowed"
            );
        }
    }
}
