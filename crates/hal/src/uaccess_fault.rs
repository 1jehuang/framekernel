//! Instruction-scoped usercopy fault classification. No mutable recovery slot is
//! shared across CPUs or nested calls. A trusted assembly site identifies the
//! only instruction whose ordinary user-address data faults may be recovered.
use super::{USER_MAX, USER_MIN};

#[derive(Clone, Copy)]
pub(super) struct FaultSite {
    pub fault_ip: u64,
    pub recovery_ip: u64,
    pub write: bool,
}

/// Only ordinary not-present/protection *data* faults from the exact kernel copy
/// instruction qualify. Reserved-bit, instruction-fetch, PK, shadow-stack and
/// other extended faults remain bugs for the normal exception path to handle.
/// Site addresses are trusted linker-derived metadata, not userspace input.
pub(super) fn recovery_target(
    site: FaultSite,
    rip: u64,
    cs: u64,
    error: u64,
    fault_addr: u64,
) -> Option<u64> {
    if site.fault_ip == 0
        || site.recovery_ip == 0
        || site.fault_ip == site.recovery_ip
        || rip != site.fault_ip
        || cs & 3 != 0
        || error & !3 != 0
        || (error & 2 != 0) != site.write
        || !(USER_MIN..USER_MAX).contains(&fault_addr)
    {
        return None;
    }
    Some(site.recovery_ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_matching_kernel_copy_data_faults_are_recovered() {
        for write in [false, true] {
            let site = FaultSite {
                fault_ip: 0x1000,
                recovery_ip: 0x2000,
                write,
            };
            for error in 0..256 {
                let expected = error <= 3 && (error & 2 != 0) == write;
                assert_eq!(
                    recovery_target(site, 0x1000, 8, error, USER_MIN).is_some(),
                    expected
                );
            }
            assert_eq!(
                recovery_target(site, 0x1001, 8, u64::from(write) * 2, USER_MIN),
                None
            );
            assert_eq!(
                recovery_target(site, 0x1000, 0x23, u64::from(write) * 2, USER_MIN),
                None
            );
            for addr in [0, USER_MIN - 1, USER_MAX, u64::MAX] {
                assert_eq!(
                    recovery_target(site, 0x1000, 8, u64::from(write) * 2, addr),
                    None
                );
            }
        }
    }

    #[test]
    fn invalid_fixup_metadata_never_redirects() {
        for (fault_ip, recovery_ip) in [(0, 0x2000), (0x1000, 0), (0x1000, 0x1000)] {
            let site = FaultSite {
                fault_ip,
                recovery_ip,
                write: false,
            };
            assert_eq!(recovery_target(site, fault_ip, 8, 0, USER_MIN), None);
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    fn fixup_decision_exact_contract() {
        let site = FaultSite {
            fault_ip: kani::any(),
            recovery_ip: kani::any(),
            write: kani::any(),
        };
        let rip: u64 = kani::any();
        let cs: u64 = kani::any();
        let error: u64 = kani::any();
        let addr: u64 = kani::any();
        let permitted = site.fault_ip != 0
            && site.recovery_ip != 0
            && site.fault_ip != site.recovery_ip
            && rip == site.fault_ip
            && cs % 4 == 0
            && (error == u64::from(site.write) * 2 || error == u64::from(site.write) * 2 + 1)
            && addr >= USER_MIN
            && addr < USER_MAX;
        assert_eq!(
            recovery_target(site, rip, cs, error, addr),
            if permitted {
                Some(site.recovery_ip)
            } else {
                None
            }
        );
    }

    #[kani::proof]
    fn fixup_cannot_redirect_other_faults_or_choose_user_target() {
        let rip: u64 = kani::any();
        let cs: u64 = kani::any();
        let error: u64 = kani::any();
        let addr: u64 = kani::any();
        // Actual site metadata points into kernel text. This harness establishes
        // classification only; linker correctness and iretq/assembly are trusted.
        let site = FaultSite {
            fault_ip: 0x1000,
            recovery_ip: 0x2000,
            write: kani::any(),
        };
        if let Some(target) = recovery_target(site, rip, cs, error, addr) {
            assert_eq!(rip, 0x1000);
            assert_eq!(cs & 3, 0);
            assert_eq!(error & !3, 0);
            assert_eq!(error & 2 != 0, site.write);
            assert!(addr >= USER_MIN && addr < USER_MAX);
            assert_eq!(target, 0x2000);
            assert!(target < USER_MIN);
        }
    }
}
