//! Linux capability sets (`capget`/`capset`, `prctl` cap ops, exec
//! transform). Pure logic, so it is host-tested and Kani-checked.
//!
//! File capabilities do not exist here, so exec uses the Linux rules for a
//! file with no capability xattr: root gets `inh | bset`, others ambient.

/// `CAP_LAST_CAP` on Linux 6.x is 40 (`CAP_CHECKPOINT_RESTORE`).
pub const CAP_LAST_CAP: u32 = 40;
pub const CAP_FULL: u64 = (1u64 << (CAP_LAST_CAP + 1)) - 1;
pub const CAP_SETPCAP: u32 = 8;

const EPERM: i64 = 1;
const EINVAL: i64 = 22;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    pub eff: u64,
    pub prm: u64,
    pub inh: u64,
    pub bset: u64,
    pub amb: u64,
    pub keep: bool,
    pub no_new_privs: bool,
}

impl Caps {
    /// Apply the current restorer’s authority ceiling before publishing a task.
    pub(crate) fn limit_on_thaw(&mut self, limit: Self) {
        self.eff &= limit.eff;
        self.prm &= limit.prm;
        self.inh &= limit.inh;
        self.amb &= limit.amb;
        self.bset &= limit.bset;
        self.keep &= limit.keep;
        self.no_new_privs |= limit.no_new_privs;
    }

    /// Initial credentials: root holds every capability, others none.
    pub const fn for_root(root: bool) -> Self {
        let s = if root { CAP_FULL } else { 0 };
        Self {
            eff: s,
            prm: s,
            inh: 0,
            bset: CAP_FULL,
            amb: 0,
            keep: false,
            no_new_privs: false,
        }
    }

    /// `unshare(CLONE_NEWUSER)` / `clone(CLONE_NEWUSER)`: full caps in the
    /// new namespace (Linux `set_cred_user_ns`).
    pub fn enter_new_userns(&mut self) {
        self.eff = CAP_FULL;
        self.prm = CAP_FULL;
        self.bset = CAP_FULL;
        self.inh = 0;
        self.amb = 0;
    }

    fn has(&self, cap: u32) -> bool {
        self.eff & (1 << cap) != 0
    }

    /// `capset`: Linux `cap_capset` subset rules, else EPERM.
    pub fn capset(&mut self, eff: u64, prm: u64, inh: u64) -> Result<(), i64> {
        if (eff | prm | inh) & !CAP_FULL != 0 {
            return Err(-EPERM);
        }
        let inh_limit = if self.has(CAP_SETPCAP) {
            self.inh | self.bset
        } else {
            self.inh | self.prm
        };
        if inh & !inh_limit != 0
            || inh & !(self.inh | self.bset) != 0
            || prm & !self.prm != 0
            || eff & !prm != 0
        {
            return Err(-EPERM);
        }
        self.eff = eff;
        self.prm = prm;
        self.inh = inh;
        self.amb &= prm & inh;
        Ok(())
    }

    /// `prctl(PR_CAPBSET_READ, cap)`.
    pub fn bset_read(&self, cap: u64) -> Result<i64, i64> {
        if cap > CAP_LAST_CAP as u64 {
            return Err(-EINVAL);
        }
        Ok(((self.bset >> cap) & 1) as i64)
    }

    /// `prctl(PR_CAPBSET_DROP, cap)`.
    pub fn bset_drop(&mut self, cap: u64) -> Result<i64, i64> {
        if cap > CAP_LAST_CAP as u64 {
            return Err(-EINVAL);
        }
        if !self.has(CAP_SETPCAP) {
            return Err(-EPERM);
        }
        self.bset &= !(1 << cap);
        Ok(0)
    }

    /// `prctl(PR_CAP_AMBIENT, op, cap, 0, 0)`.
    pub fn ambient(&mut self, op: u64, cap: u64, a4: u64, a5: u64) -> Result<i64, i64> {
        const IS_SET: u64 = 1;
        const RAISE: u64 = 2;
        const LOWER: u64 = 3;
        const CLEAR_ALL: u64 = 4;
        if a4 != 0 || a5 != 0 {
            return Err(-EINVAL);
        }
        if op == CLEAR_ALL {
            if cap != 0 {
                return Err(-EINVAL);
            }
            self.amb = 0;
            return Ok(0);
        }
        if cap > CAP_LAST_CAP as u64 {
            return Err(-EINVAL);
        }
        let bit = 1u64 << cap;
        match op {
            IS_SET => Ok(((self.amb & bit) != 0) as i64),
            LOWER => {
                self.amb &= !bit;
                Ok(0)
            }
            RAISE => {
                if self.prm & bit == 0 || self.inh & bit == 0 || self.no_new_privs {
                    return Err(-EPERM);
                }
                self.amb |= bit;
                Ok(0)
            }
            _ => Err(-EINVAL),
        }
    }

    /// `execve` of a file without capability xattrs (Linux `cap_bprm_creds_from_file`).
    pub fn on_exec(&mut self, root: bool) {
        if root {
            self.prm = (self.inh | self.bset) & CAP_FULL;
            self.amb = 0;
        } else {
            self.prm = self.amb;
        }
        self.eff = self.prm;
        self.keep = false;
    }
}

/// `__user_cap_header_struct.version` values.
pub const V1: u32 = 0x1998_0330;
pub const V2: u32 = 0x2007_1026;
pub const V3: u32 = 0x2008_0522;

/// Number of `__user_cap_data_struct`s for `version`, or None if unknown.
pub fn data_words(version: u32) -> Option<usize> {
    match version {
        V1 => Some(1),
        V2 | V3 => Some(2),
        _ => None,
    }
}

/// Encode `(eff, prm, inh)` as `n` `{effective, permitted, inheritable}` u32 triples.
pub fn encode(c: &Caps, n: usize) -> [u8; 24] {
    let mut out = [0u8; 24];
    for i in 0..n {
        let sh = 32 * i;
        let base = 12 * i;
        out[base..base + 4].copy_from_slice(&((c.eff >> sh) as u32).to_le_bytes());
        out[base + 4..base + 8].copy_from_slice(&((c.prm >> sh) as u32).to_le_bytes());
        out[base + 8..base + 12].copy_from_slice(&((c.inh >> sh) as u32).to_le_bytes());
    }
    out
}

/// Decode `n` triples into `(eff, prm, inh)`.
pub fn decode(b: &[u8], n: usize) -> (u64, u64, u64) {
    let w = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) as u64;
    let (mut e, mut p, mut i) = (0, 0, 0);
    for k in 0..n {
        let sh = 32 * k;
        e |= w(12 * k) << sh;
        p |= w(12 * k + 4) << sh;
        i |= w(12 * k + 8) << sh;
    }
    (e, p, i)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_full_user_none() {
        assert_eq!(Caps::for_root(true).eff, CAP_FULL);
        assert_eq!(Caps::for_root(false).prm, 0);
    }

    #[test]
    fn capset_cannot_raise() {
        let mut c = Caps::for_root(false);
        assert_eq!(c.capset(1, 1, 0), Err(-EPERM));
        let mut r = Caps::for_root(true);
        assert_eq!(r.capset(0, 0, 0), Ok(()));
        assert_eq!(r.capset(1, 1, 0), Err(-EPERM));
    }

    #[test]
    fn bset_drop_needs_setpcap_and_userns_restores() {
        let mut c = Caps::for_root(true);
        assert_eq!(c.bset_drop(5), Ok(0));
        assert_eq!(c.bset_read(5), Ok(0));
        assert_eq!(c.bset_read(41), Err(-EINVAL));
        c.capset(0, c.prm, 0).unwrap();
        assert_eq!(c.bset_drop(6), Err(-EPERM));
        c.enter_new_userns();
        assert_eq!(c.bset_read(5), Ok(1));
    }

    #[test]
    fn exec_root_regains_bset_minus_dropped() {
        let mut c = Caps::for_root(true);
        c.bset_drop(3).unwrap();
        c.capset(0, 0, 0).unwrap();
        c.on_exec(true);
        assert_eq!(c.prm, CAP_FULL & !(1 << 3));
        c.on_exec(false);
        assert_eq!(c.eff, 0);
    }

    #[test]
    fn encode_decode_roundtrip() {
        let c = Caps::for_root(true);
        let b = encode(&c, 2);
        assert_eq!(decode(&b, 2), (c.eff, c.prm, c.inh));
        assert_eq!(decode(&encode(&c, 1), 1).0, c.eff & 0xffff_ffff);
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    fn prove_thaw_capability_ceiling() {
        let arbitrary = || Caps {
            eff: kani::any(),
            prm: kani::any(),
            inh: kani::any(),
            bset: kani::any(),
            amb: kani::any(),
            keep: kani::any(),
            no_new_privs: kani::any(),
        };
        let (template, restorer) = (arbitrary(), arbitrary());
        let mut child = template;
        child.limit_on_thaw(restorer);
        // Pointwise specification independent of the production mask operations.
        let bit = 1u64 << (kani::any::<u8>() % 64);
        for (c, t, r) in [
            (child.eff, template.eff, restorer.eff),
            (child.prm, template.prm, restorer.prm),
            (child.inh, template.inh, restorer.inh),
            (child.bset, template.bset, restorer.bset),
            (child.amb, template.amb, restorer.amb),
        ] {
            assert_eq!(c & bit != 0, t & bit != 0 && r & bit != 0);
        }
        assert_eq!(child.keep, template.keep && restorer.keep);
        assert_eq!(
            child.no_new_privs,
            template.no_new_privs || restorer.no_new_privs
        );
    }

    /// capset never grants a capability not already permitted, and keeps eff ⊆ prm.
    #[kani::proof]
    fn prove_capset_never_escalates() {
        let mut c = Caps {
            eff: kani::any(),
            prm: kani::any(),
            inh: kani::any(),
            bset: kani::any(),
            amb: kani::any(),
            keep: false,
            no_new_privs: false,
        };
        let old = c;
        let (e, p, i): (u64, u64, u64) = (kani::any(), kani::any(), kani::any());
        if c.capset(e, p, i).is_ok() {
            assert!(c.prm & !old.prm == 0);
            assert!(c.eff & !c.prm == 0);
            assert!(c.inh & !(old.inh | old.bset) == 0);
            assert!(c.amb & !(c.prm & c.inh) == 0);
        } else {
            assert!(c == old);
        }
    }
}
