//! `prctl(2)` option decoding (Linux `kernel/sys.c`), kept pure so the
//! per-option errno rules are host-testable. User memory is touched by the
//! caller according to the returned [`Op`].

const EINVAL: i64 = 22;
const EPERM: i64 = 1;
/// CAP_LAST_CAP (CAP_CHECKPOINT_RESTORE).
const CAP_LAST_CAP: u64 = 40;

pub const PR_SET_PDEATHSIG: u64 = 1;
pub const PR_GET_PDEATHSIG: u64 = 2;
pub const PR_GET_DUMPABLE: u64 = 3;
pub const PR_SET_DUMPABLE: u64 = 4;
pub const PR_GET_KEEPCAPS: u64 = 7;
pub const PR_SET_KEEPCAPS: u64 = 8;
pub const PR_SET_NAME: u64 = 15;
pub const PR_GET_NAME: u64 = 16;
pub const PR_GET_SECCOMP: u64 = 21;
pub const PR_SET_SECCOMP: u64 = 22;
pub const PR_CAPBSET_READ: u64 = 23;
pub const PR_CAPBSET_DROP: u64 = 24;
pub const PR_GET_TIMERSLACK: u64 = 30;
pub const PR_SET_TIMERSLACK: u64 = 29;
pub const PR_SET_CHILD_SUBREAPER: u64 = 36;
pub const PR_GET_CHILD_SUBREAPER: u64 = 37;
pub const PR_SET_NO_NEW_PRIVS: u64 = 38;
pub const PR_GET_NO_NEW_PRIVS: u64 = 39;
pub const PR_SET_THP_DISABLE: u64 = 41;
pub const PR_GET_THP_DISABLE: u64 = 42;
pub const PR_CAP_AMBIENT: u64 = 47;
pub const PR_SET_VMA: u64 = 0x5356_4d41;
pub const PR_GET_TIMING: u64 = 13;
pub const PR_SET_TIMING: u64 = 14;
pub const PR_GET_TSC: u64 = 25;
pub const PR_TASK_PERF_EVENTS_DISABLE: u64 = 31;
pub const PR_TASK_PERF_EVENTS_ENABLE: u64 = 32;

/// Per-process prctl state. `comm` is the 16-byte TASK_COMM_LEN name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrctlState {
    pub comm: [u8; 16],
    pub pdeathsig: u8,
    pub no_new_privs: bool,
    pub dumpable: bool,
    pub keepcaps: bool,
    pub subreaper: bool,
    pub thp_disable: bool,
    /// SECCOMP_MODE_* last installed (0 disabled, 1 strict, 2 filter).
    pub seccomp: u8,
}

impl PrctlState {
    pub const fn new() -> Self {
        Self {
            comm: [0; 16],
            pdeathsig: 0,
            no_new_privs: false,
            dumpable: true,
            keepcaps: false,
            subreaper: false,
            thp_disable: false,
            seccomp: 0,
        }
    }

    /// Set `comm` like `__set_task_comm`: truncated to 15 bytes + NUL.
    pub fn set_comm(&mut self, name: &[u8]) {
        self.comm = [0; 16];
        let n = name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(name.len())
            .min(15);
        self.comm[..n].copy_from_slice(&name[..n]);
    }

    /// State a `fork` child starts with: everything inherited except the
    /// parent-death signal (cleared in `copy_process`).
    pub const fn for_child(&self) -> Self {
        Self {
            pdeathsig: 0,
            ..*self
        }
    }
}

impl Default for PrctlState {
    fn default() -> Self {
        Self::new()
    }
}

/// What the syscall layer must do to finish the call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// Return this value (>= 0 success, < 0 -errno).
    Ret(i64),
    /// PR_SET_NAME: read up to 16 bytes from this user pointer into `comm`.
    ReadName(u64),
    /// PR_GET_NAME: write `comm` (16 bytes) to this user pointer.
    WriteName(u64),
    /// Write this `int` to the user pointer, then return 0.
    WriteInt(u64, i32),
    /// PR_SET_VMA_ANON_NAME: name pointer (0 clears; else read, EFAULT),
    /// then `start` must be page aligned (EINVAL). Naming is advisory.
    SetVmaName { start: u64, name: u64 },
}

/// Decode and apply `prctl(option, a2, a3, a4, a5)` to `st`.
pub fn prctl(st: &mut PrctlState, option: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> Op {
    let rest_zero = a3 == 0 && a4 == 0 && a5 == 0;
    match option {
        PR_SET_PDEATHSIG => {
            // valid_signal(): 0..=_NSIG (64).
            if a2 > 64 {
                return Op::Ret(-EINVAL);
            }
            st.pdeathsig = a2 as u8;
            Op::Ret(0)
        }
        PR_GET_PDEATHSIG => Op::WriteInt(a2, i32::from(st.pdeathsig)),
        PR_GET_DUMPABLE => Op::Ret(i64::from(st.dumpable)),
        PR_SET_DUMPABLE => {
            // SUID_DUMP_DISABLE (0) / SUID_DUMP_USER (1) only.
            if a2 > 1 {
                return Op::Ret(-EINVAL);
            }
            st.dumpable = a2 == 1;
            Op::Ret(0)
        }
        PR_GET_KEEPCAPS => Op::Ret(i64::from(st.keepcaps)),
        PR_SET_KEEPCAPS => {
            if a2 > 1 {
                return Op::Ret(-EINVAL);
            }
            st.keepcaps = a2 == 1;
            Op::Ret(0)
        }
        PR_SET_NAME => Op::ReadName(a2),
        PR_GET_NAME => Op::WriteName(a2),
        PR_GET_SECCOMP => Op::Ret(i64::from(st.seccomp)),
        // Seccomp filters are not modelled; strict/filter installs are
        // accepted so sandbox launchers proceed (policy lives elsewhere).
        // Linux: only SECCOMP_MODE_STRICT (1) and SECCOMP_MODE_FILTER (2).
        PR_SET_SECCOMP => {
            if !matches!(a2, 1 | 2) {
                return Op::Ret(-EINVAL);
            }
            st.seccomp = a2 as u8;
            Op::Ret(0)
        }
        // A full bounding set (CAP_LAST_CAP 40): read 1 for valid caps.
        PR_CAPBSET_READ => Op::Ret(if a2 <= CAP_LAST_CAP { 1 } else { -EINVAL }),
        PR_CAPBSET_DROP => Op::Ret(if a2 <= CAP_LAST_CAP { 0 } else { -EINVAL }),
        PR_SET_TIMERSLACK => Op::Ret(0),
        PR_GET_TIMERSLACK => Op::Ret(50_000),
        PR_SET_CHILD_SUBREAPER => {
            st.subreaper = a2 != 0;
            Op::Ret(0)
        }
        PR_GET_CHILD_SUBREAPER => Op::WriteInt(a2, i32::from(st.subreaper)),
        PR_SET_NO_NEW_PRIVS => {
            // Only 1 may be set, and it can never be cleared.
            if a2 != 1 || !rest_zero {
                return Op::Ret(-EINVAL);
            }
            st.no_new_privs = true;
            Op::Ret(0)
        }
        PR_GET_NO_NEW_PRIVS => {
            if a2 != 0 || !rest_zero {
                return Op::Ret(-EINVAL);
            }
            Op::Ret(i64::from(st.no_new_privs))
        }
        PR_SET_THP_DISABLE => {
            if !rest_zero {
                return Op::Ret(-EINVAL);
            }
            st.thp_disable = a2 != 0;
            Op::Ret(0)
        }
        PR_GET_THP_DISABLE => {
            if a2 != 0 || !rest_zero {
                return Op::Ret(-EINVAL);
            }
            Op::Ret(i64::from(st.thp_disable))
        }
        // Ambient set is always empty (no cap is both permitted and
        // inheritable for a tenant). Argument checks follow kernel/sys.c
        // + cap_task_prctl: CLEAR_ALL needs a3..a5 == 0; the others need
        // a valid cap in a3 and a4 == a5 == 0; RAISE is EPERM.
        PR_CAP_AMBIENT => Op::Ret(cap_ambient(a2, a3, a4, a5)),
        // Anonymous VMA naming is advisory (glibc ignores failure), but the
        // argument checks match prctl_set_vma: only PR_SET_VMA_ANON_NAME (0).
        PR_SET_VMA if a2 != 0 => Op::Ret(-EINVAL),
        PR_SET_VMA => Op::SetVmaName {
            start: a3,
            name: a5,
        },
        // Linux only supports statistical timing (PR_TIMING_STATISTICAL).
        PR_GET_TIMING => Op::Ret(0),
        PR_SET_TIMING => Op::Ret(if a2 == 0 { 0 } else { -EINVAL }),
        // RDTSC is always enabled (PR_TSC_ENABLE).
        PR_GET_TSC => Op::WriteInt(a2, 1),
        // No perf events exist, so there are none to toggle.
        PR_TASK_PERF_EVENTS_DISABLE | PR_TASK_PERF_EVENTS_ENABLE => Op::Ret(0),
        _ => Op::Ret(-EINVAL),
    }
}

/// `PR_CAP_AMBIENT` sub-operations on an always-empty ambient set.
const fn cap_ambient(op: u64, a3: u64, a4: u64, a5: u64) -> i64 {
    const IS_SET: u64 = 1;
    const RAISE: u64 = 2;
    const LOWER: u64 = 3;
    const CLEAR_ALL: u64 = 4;
    if op == CLEAR_ALL {
        return if a3 != 0 || a4 != 0 || a5 != 0 {
            -EINVAL
        } else {
            0
        };
    }
    if a3 > CAP_LAST_CAP || a4 != 0 || a5 != 0 {
        return -EINVAL;
    }
    match op {
        IS_SET | LOWER => 0,
        RAISE => -EPERM,
        _ => -EINVAL,
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Any option and arguments from any reachable state: no panic, the
    /// errno is EINVAL or EPERM, no_new_privs is sticky, pdeathsig stays a
    /// valid signal, and only the set options mutate state.
    #[kani::proof]
    fn prove_prctl_total_and_sticky() {
        let mut st = PrctlState::new();
        st.no_new_privs = kani::any();
        st.pdeathsig = kani::any();
        kani::assume(st.pdeathsig <= 64);
        st.seccomp = kani::any();
        kani::assume(st.seccomp <= 2);
        let before = st;
        let (o, a2, a3, a4, a5) = (
            kani::any(),
            kani::any(),
            kani::any(),
            kani::any(),
            kani::any(),
        );
        let op = prctl(&mut st, o, a2, a3, a4, a5);
        if let Op::Ret(r) = op {
            assert!(r >= -EINVAL);
            if r < 0 {
                assert!(r == -EINVAL || r == -EPERM);
                assert!(st == before);
            }
        }
        assert!(!before.no_new_privs || st.no_new_privs);
        assert!(st.pdeathsig <= 64 && st.seccomp <= 2 && st.comm == before.comm);
        if !matches!(
            o,
            PR_SET_PDEATHSIG
                | PR_SET_DUMPABLE
                | PR_SET_KEEPCAPS
                | PR_SET_SECCOMP
                | PR_SET_CHILD_SUBREAPER
                | PR_SET_NO_NEW_PRIVS
                | PR_SET_THP_DISABLE
        ) {
            assert!(st == before);
        }
        if o == PR_CAP_AMBIENT {
            assert!(op != Op::Ret(0) || a2 != 2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_seccomp_rejects_unknown_modes() {
        let mut st = PrctlState::new();
        assert_eq!(prctl(&mut st, PR_SET_SECCOMP, 0, 0, 0, 0), Op::Ret(-EINVAL));
        assert_eq!(prctl(&mut st, PR_SET_SECCOMP, 3, 0, 0, 0), Op::Ret(-EINVAL));
        assert_eq!(prctl(&mut st, PR_SET_SECCOMP, 2, 0, 0, 0), Op::Ret(0));
    }

    #[test]
    fn cap_ambient_matches_cap_task_prctl() {
        let mut st = PrctlState::new();
        let mut amb = |a2, a3, a4, a5| prctl(&mut st, PR_CAP_AMBIENT, a2, a3, a4, a5);
        // bwrap / capsh: CLEAR_ALL, IS_SET probes, LOWER.
        assert_eq!(amb(4, 0, 0, 0), Op::Ret(0));
        assert_eq!(amb(4, 1, 0, 0), Op::Ret(-EINVAL));
        assert_eq!(amb(1, 21, 0, 0), Op::Ret(0));
        assert_eq!(amb(1, 41, 0, 0), Op::Ret(-EINVAL));
        assert_eq!(amb(3, 0, 0, 0), Op::Ret(0));
        assert_eq!(amb(2, 12, 0, 0), Op::Ret(-EPERM));
        assert_eq!(amb(2, 12, 1, 0), Op::Ret(-EINVAL));
        assert_eq!(amb(9, 0, 0, 0), Op::Ret(-EINVAL));
    }

    #[test]
    fn seccomp_mode_is_reported_after_install() {
        let mut st = PrctlState::new();
        assert_eq!(prctl(&mut st, PR_GET_SECCOMP, 0, 0, 0, 0), Op::Ret(0));
        assert_eq!(prctl(&mut st, PR_SET_SECCOMP, 2, 0, 0, 0), Op::Ret(0));
        assert_eq!(prctl(&mut st, PR_GET_SECCOMP, 0, 0, 0, 0), Op::Ret(2));
        assert_eq!(st.for_child().seccomp, 2);
    }

    #[test]
    fn name_round_trip_truncates_to_15() {
        let mut st = PrctlState::new();
        assert_eq!(
            prctl(&mut st, PR_SET_NAME, 0x1000, 0, 0, 0),
            Op::ReadName(0x1000)
        );
        st.set_comm(b"a-very-long-thread-name\0");
        assert_eq!(&st.comm, b"a-very-long-thr\0");
        st.set_comm(b"ltp-name\0junk");
        assert_eq!(&st.comm[..9], b"ltp-name\0");
        assert_eq!(
            prctl(&mut st, PR_GET_NAME, 0x2000, 0, 0, 0),
            Op::WriteName(0x2000)
        );
    }

    #[test]
    fn pdeathsig_validates_and_is_cleared_for_children() {
        let mut st = PrctlState::new();
        assert_eq!(prctl(&mut st, PR_SET_PDEATHSIG, 15, 0, 0, 0), Op::Ret(0));
        assert_eq!(
            prctl(&mut st, PR_GET_PDEATHSIG, 0x10, 0, 0, 0),
            Op::WriteInt(0x10, 15)
        );
        assert_eq!(
            prctl(&mut st, PR_SET_PDEATHSIG, 999, 0, 0, 0),
            Op::Ret(-EINVAL)
        );
        assert_eq!(st.for_child().pdeathsig, 0);
    }

    #[test]
    fn no_new_privs_is_sticky_and_strict() {
        let mut st = PrctlState::new();
        assert_eq!(prctl(&mut st, PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0), Op::Ret(0));
        assert_eq!(
            prctl(&mut st, PR_SET_NO_NEW_PRIVS, 0, 0, 0, 0),
            Op::Ret(-EINVAL)
        );
        assert_eq!(
            prctl(&mut st, PR_SET_NO_NEW_PRIVS, 1, 1, 0, 0),
            Op::Ret(-EINVAL)
        );
        assert_eq!(prctl(&mut st, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), Op::Ret(0));
        assert_eq!(prctl(&mut st, PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0), Op::Ret(1));
        assert!(st.for_child().no_new_privs);
    }

    #[test]
    fn dumpable_and_unknown_options() {
        let mut st = PrctlState::new();
        assert_eq!(prctl(&mut st, PR_GET_DUMPABLE, 0, 0, 0, 0), Op::Ret(1));
        assert_eq!(
            prctl(&mut st, PR_SET_DUMPABLE, 2, 0, 0, 0),
            Op::Ret(-EINVAL)
        );
        assert_eq!(prctl(&mut st, PR_SET_DUMPABLE, 0, 0, 0, 0), Op::Ret(0));
        assert_eq!(prctl(&mut st, PR_GET_DUMPABLE, 0, 0, 0, 0), Op::Ret(0));
        assert_eq!(prctl(&mut st, 0x7f_ffff, 0, 0, 0, 0), Op::Ret(-EINVAL));
        assert_eq!(
            prctl(&mut st, PR_SET_VMA, 0, 0x1000, 0, 0),
            Op::SetVmaName {
                start: 0x1000,
                name: 0
            }
        );
        assert_eq!(prctl(&mut st, PR_SET_VMA, 2, 0, 0, 0), Op::Ret(-EINVAL));
        assert_eq!(prctl(&mut st, PR_GET_TIMING, 9, 1, 2, 3), Op::Ret(0));
        assert_eq!(prctl(&mut st, PR_SET_TIMING, 1, 0, 0, 0), Op::Ret(-EINVAL));
        assert_eq!(
            prctl(&mut st, PR_GET_TSC, 0x10, 0, 0, 0),
            Op::WriteInt(0x10, 1)
        );
        assert_eq!(
            prctl(&mut st, PR_TASK_PERF_EVENTS_DISABLE, 5, 0, 0, 0),
            Op::Ret(0)
        );
    }
}
