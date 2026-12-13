//! Linux x86_64 `rt_sigframe` layout: build on delivery, parse on `rt_sigreturn`.
//!
//! Pure byte-level code (host-testable). Matches Linux `get_sigframe` /
//! `setup_rt_frame` / `restore_sigcontext`:
//!
//! ```text
//! sp  = rsp - 128 (red zone)
//! fp  = round_down(sp - fpstate_size, 64)        _fpstate (XSAVE + MAGIC2)
//! frm = round_down(fp - sizeof(rt_sigframe), 16) - 8
//! frm: pretcode | ucontext (flags, link, stack, sigcontext, sigmask) | siginfo
//! ```

use hal::syscall::UserRegs;

pub const SA_RESTART: u64 = 0x1000_0000;
pub const SA_RESTORER: u64 = 0x0400_0000;
pub const SA_NODEFER: u64 = 0x4000_0000;
pub const SA_RESETHAND: u64 = 0x8000_0000;
pub const SIG_DFL: u64 = 0;
pub const SIG_IGN: u64 = 1;

/// `struct ucontext` offset inside `rt_sigframe` (after `pretcode`).
pub const UC_OFF: u64 = 8;
/// `sizeof(struct ucontext)` (kernel): flags, link, stack_t, sigcontext, sigset.
pub const UC_SIZE: usize = 304;
const MCTX: usize = 40;
const SIGMASK: usize = MCTX + 256;
/// `siginfo_t` offset inside `rt_sigframe`.
pub const INFO_OFF: u64 = UC_OFF + UC_SIZE as u64;
/// `sizeof(struct rt_sigframe)`.
pub const FRAME_SIZE: u64 = INFO_OFF + 128;

const UC_FP_XSTATE: u64 = 1;
const UC_SIGCONTEXT_SS: u64 = 2;
const UC_STRICT_RESTORE_SS: u64 = 4;
const SS_DISABLE: u32 = 2;
const USER_CS: u16 = 0x33;
const USER_DS: u16 = 0x2b;

/// `sigset_t` bit for signal `sig` (1-based).
pub const fn sigbit(sig: u64) -> u64 {
    1 << (sig - 1)
}

/// Number of signal dispositions (`_NSIG` on x86_64).
pub const NSIG: usize = 64;

/// Table slot of signal `sig`: `sig - 1` for every valid signal `1..=64`,
/// and in `0..NSIG` for every `u64` (total, never panics).
/// Kani `prove_sig_slot_total_and_exact`.
#[inline]
pub const fn sig_slot(sig: u64) -> usize {
    (sig.wrapping_sub(1) % NSIG as u64) as usize
}

/// `rt_sigaction` dispositions of one process, one per signal `1..=64`.
/// Every accessor is total: the index is [`sig_slot`], so no syscall
/// argument can make a disposition lookup panic. Callers range-check `sig`
/// first (EINVAL); [`SigTable::try_get`] keeps the out-of-range answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigTable([SigAction; NSIG]);

impl Default for SigTable {
    fn default() -> Self {
        Self([SigAction::default(); NSIG])
    }
}

impl SigTable {
    /// Disposition of `sig` (valid signals `1..=64`).
    #[inline]
    pub fn get(&self, sig: u64) -> SigAction {
        self.0[sig_slot(sig)]
    }
    /// Disposition of `sig`, `None` outside `1..=64`.
    #[inline]
    pub fn try_get(&self, sig: u64) -> Option<SigAction> {
        if (1..=NSIG as u64).contains(&sig) {
            Some(self.get(sig))
        } else {
            None
        }
    }
    #[inline]
    pub fn get_mut(&mut self, sig: u64) -> &mut SigAction {
        &mut self.0[sig_slot(sig)]
    }
    #[inline]
    pub fn set(&mut self, sig: u64, act: SigAction) {
        *self.get_mut(sig) = act;
    }
    #[allow(clippy::len_without_is_empty)]
    pub const fn len(&self) -> usize {
        NSIG
    }
    pub fn iter(&self) -> core::slice::Iter<'_, SigAction> {
        self.0.iter()
    }
    pub fn iter_mut(&mut self) -> core::slice::IterMut<'_, SigAction> {
        self.0.iter_mut()
    }
}

/// Ordinary delivery chooses the lowest unblocked number across both
/// sources, unlike signalfd. The caller prefers the thread only on ties.
#[inline]
pub(crate) fn next_delivery(thread: u64, process: u64, blocked: u64) -> Option<(u64, u64)> {
    let ready = (process | thread) & !blocked;
    if ready == 0 {
        return None;
    }
    let sig = u64::from(ready.trailing_zeros()) + 1;
    Some((sig, sigbit(sig)))
}

#[cfg(kani)]
#[kani::proof]
fn prove_next_delivery_exact() {
    let (t, p, blocked): (u64, u64, u64) = kani::any();
    match next_delivery(t, p, blocked) {
        None => assert!(t & !blocked == 0 && p & !blocked == 0),
        Some((sig, bit)) => {
            assert!(sig >= 1 && sig <= 64 && bit == 1u64 << (sig - 1));
            assert!(bit & blocked == 0 && (bit & t != 0 || bit & p != 0));
            let lower = (bit - 1) & !blocked;
            assert!(lower & t == 0 && lower & p == 0);
        }
    }
}

/// Thread-directed signals take precedence; select the lowest eligible
/// number within that source. Leave the other source intact even on ties.
#[inline]
pub(crate) fn take_pending(thread: &mut u64, process: &mut u64, mask: u64) -> Option<u64> {
    for set in [thread, process] {
        let hit = *set & mask;
        if hit != 0 {
            let bit = hit & hit.wrapping_neg();
            *set &= !bit;
            return Some(u64::from(bit.trailing_zeros()) + 1);
        }
    }
    None
}

#[cfg(test)]
#[test]
fn pending_priority_and_ties() {
    let mut thread = (1u64 << 63) | 2;
    let mut process = thread | 1;
    assert_eq!(next_delivery(thread, process, 2), Some((1, 1)));
    assert_eq!(next_delivery(thread, process, !0), None);
    assert_eq!(take_pending(&mut thread, &mut process, !2), Some(64));
    assert_eq!(take_pending(&mut thread, &mut process, 0), None);
    for sig in [2, 1, 2, 64] {
        assert_eq!(take_pending(&mut thread, &mut process, !0), Some(sig));
    }
    assert_eq!((thread, process), (0, 0));
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(4)]
fn prove_pending_dequeue_exact() {
    let (t, p, mask): (u64, u64, u64) = kani::any();
    let (mut thread, mut process) = (t, p);
    let result = take_pending(&mut thread, &mut process, mask);
    let local = t & mask != 0;
    let eligible = (if local { t } else { p }) & mask;
    if let Some(sig) = result {
        assert!(sig >= 1 && sig <= 64);
        let selected = 1u64 << (sig - 1);
        assert!(eligible & selected != 0);
        assert!(eligible & (selected - 1) == 0);
        assert!(thread == if local { t ^ selected } else { t });
        assert!(process == if local { p } else { p ^ selected });
    } else {
        assert!(eligible == 0 && thread == t && process == p);
    }
}

#[cfg(kani)]
mod sig_slot_proofs {
    use super::*;

    /// P3.1: the disposition index is total and exact. For every `u64`
    /// signal number the slot is in bounds; on `1..=64` it is `sig - 1`
    /// (so distinct valid signals never share a disposition).
    #[kani::proof]
    fn prove_sig_slot_total_and_exact() {
        let sig: u64 = kani::any();
        let i = sig_slot(sig);
        assert!(i < NSIG);
        if (1..=64).contains(&sig) {
            assert_eq!(i as u64, sig - 1);
        }
        let t = SigTable::default();
        let _ = t.get(sig);
        assert_eq!(t.try_get(sig).is_some(), (1..=64).contains(&sig));
    }
}

/// SIGKILL and SIGSTOP can never be blocked or caught.
pub const UNBLOCKABLE: u64 = sigbit(9) | sigbit(19);

/// Kernel `struct sigaction` (x86_64 `rt_sigaction` ABI).
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct SigAction {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: u64,
}

impl SigAction {
    pub fn from_bytes(b: &[u8; 32]) -> Self {
        let w = |i: usize| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
        Self {
            handler: w(0),
            flags: w(1),
            restorer: w(2),
            mask: w(3),
        }
    }

    pub fn to_bytes(self) -> [u8; 32] {
        let mut b = [0u8; 32];
        for (i, v) in [self.handler, self.flags, self.restorer, self.mask]
            .into_iter()
            .enumerate()
        {
            b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
        }
        b
    }
}

/// Signals whose default action is to ignore (SIGCHLD, SIGCONT, SIGURG, SIGWINCH).
pub const fn default_ignored(sig: u64) -> bool {
    matches!(sig, 17 | 18 | 23 | 28)
}

/// `siginfo_t` for a `kill`-family signal: `si_code` SI_USER (0) or SI_TKILL (-6).
pub fn kill_siginfo(sig: u64, code: i32, pid: i64) -> [u8; 128] {
    let mut si = [0u8; 128];
    si[0..4].copy_from_slice(&(sig as i32).to_le_bytes());
    si[8..12].copy_from_slice(&code.to_le_bytes());
    si[16..20].copy_from_slice(&(pid as i32).to_le_bytes());
    si
}

/// `siginfo_t` for a synchronous fault (`force_sig_fault`): si_signo,
/// si_errno = 0, si_code, si_addr.
pub fn fault_siginfo(f: &hal::syscall::UserFault) -> [u8; 128] {
    let mut si = [0u8; 128];
    si[0..4].copy_from_slice(&f.sig.to_le_bytes());
    si[8..12].copy_from_slice(&f.code.to_le_bytes());
    si[16..24].copy_from_slice(&f.addr.to_le_bytes());
    si
}

/// Record the trap in the frame's `sigcontext` (err, trapno, cr2), as Linux
/// `setup_sigcontext` does from `current->thread`.
pub fn set_fault_context(frame: &mut [u8; FRAME_SIZE as usize], f: &hal::syscall::UserFault) {
    let m = UC_OFF as usize + MCTX;
    frame[m + 152..m + 160].copy_from_slice(&f.err.to_le_bytes());
    frame[m + 160..m + 168].copy_from_slice(&f.trapno.to_le_bytes());
    frame[m + 176..m + 184].copy_from_slice(&f.cr2.to_le_bytes());
}

/// Linux `force_sig_fault` disposition: deliver to the handler only when
/// one is installed and the signal is not blocked; a blocked or ignored
/// synchronous fault is reset to SIG_DFL (and unblocked) and kills.
pub const fn fault_uses_handler(handler: u64, blocked: u64, sig: u64) -> bool {
    handler != SIG_DFL && handler != SIG_IGN && blocked & sigbit(sig) == 0
}

/// Addresses chosen for a frame interrupting user stack pointer `rsp`.
pub const fn frame_layout(rsp: u64, fp_len: u64) -> (u64, u64) {
    let sp = rsp.wrapping_sub(128);
    let fp = sp.wrapping_sub(fp_len) & !63;
    let frame = (fp.wrapping_sub(FRAME_SIZE) & !15).wrapping_sub(8);
    (frame, fp)
}

/// The `rt_sigframe` bytes (pretcode, ucontext, siginfo) for `regs`.
pub fn build_frame(
    regs: &UserRegs,
    restorer: u64,
    fpstate: u64,
    xsave: bool,
    old_mask: u64,
    info: &[u8; 128],
) -> [u8; FRAME_SIZE as usize] {
    let mut f = [0u8; FRAME_SIZE as usize];
    f[0..8].copy_from_slice(&restorer.to_le_bytes());
    let uc = UC_OFF as usize;
    let flags = UC_SIGCONTEXT_SS | UC_STRICT_RESTORE_SS | if xsave { UC_FP_XSTATE } else { 0 };
    f[uc..uc + 8].copy_from_slice(&flags.to_le_bytes());
    // uc_stack: no sigaltstack configured.
    f[uc + 24..uc + 28].copy_from_slice(&SS_DISABLE.to_le_bytes());
    let m = uc + MCTX;
    // `rcx`/`r11` mean RIP/RFLAGS; an interrupted (`iret`) image also has
    // live RCX/R11 values, which Linux saves in their own sigcontext slots.
    let (rcx, r11) = if regs.iret {
        (regs.user_rcx, regs.user_r11)
    } else {
        (regs.rcx, regs.r11)
    };
    let gprs = [
        regs.r8, regs.r9, regs.r10, r11, regs.r12, regs.r13, regs.r14, regs.r15, regs.rdi,
        regs.rsi, regs.rbp, regs.rbx, regs.rdx, regs.rax, rcx, regs.rsp, regs.rcx, regs.r11,
    ];
    for (i, v) in gprs.into_iter().enumerate() {
        f[m + i * 8..m + i * 8 + 8].copy_from_slice(&v.to_le_bytes());
    }
    f[m + 144..m + 146].copy_from_slice(&USER_CS.to_le_bytes());
    f[m + 150..m + 152].copy_from_slice(&USER_DS.to_le_bytes());
    f[m + 168..m + 176].copy_from_slice(&old_mask.to_le_bytes());
    f[m + 184..m + 192].copy_from_slice(&fpstate.to_le_bytes());
    let sm = uc + SIGMASK;
    f[sm..sm + 8].copy_from_slice(&old_mask.to_le_bytes());
    f[INFO_OFF as usize..].copy_from_slice(info);
    f
}

/// State recovered from a user `ucontext` by `rt_sigreturn`.
pub struct Restored {
    pub regs: UserRegs,
    pub fpstate: u64,
    pub mask: u64,
}

/// Parse a user `ucontext`: GPRs, RIP (into `rcx`), RFLAGS (into `r11`), sigmask.
/// `base` supplies FS.base; the caller validates RIP/RSP and the FP image.
pub fn parse_ucontext(uc: &[u8; UC_SIZE], base: &UserRegs) -> Restored {
    let w = |o: usize| u64::from_le_bytes(uc[o..o + 8].try_into().unwrap());
    let g = |i: usize| w(MCTX + i * 8);
    let mut r = *base;
    r.r8 = g(0);
    r.r9 = g(1);
    r.r10 = g(2);
    r.r12 = g(4);
    r.r13 = g(5);
    r.r14 = g(6);
    r.r15 = g(7);
    r.rdi = g(8);
    r.rsi = g(9);
    r.rbp = g(10);
    r.rbx = g(11);
    r.rdx = g(12);
    r.rax = g(13);
    r.rsp = g(15);
    r.rcx = g(16); // RIP
    r.r11 = g(17); // RFLAGS (sanitized by the HAL before return)
    // Restore every GPR, including RCX/R11, like Linux `restore_sigcontext`
    // (a fault handler may return into code that still uses them).
    r.user_rcx = g(14);
    r.user_r11 = g(3);
    r.iret = true;
    Restored {
        regs: r,
        fpstate: w(MCTX + 184),
        mask: w(SIGMASK) & !UNBLOCKABLE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fault_frame_carries_siginfo_trap_context_and_live_rcx_r11() {
        let regs = UserRegs {
            rcx: 0x40_1234,     // RIP
            r11: 0x10246,       // RFLAGS
            user_rcx: 0xc0ffee, // live RCX
            user_r11: 0x5a5a,   // live R11
            rsp: 0x7fff_f000,
            iret: true,
            ..UserRegs::default()
        };
        let f = hal::syscall::UserFault {
            sig: 8,
            code: 1,
            addr: 0x40_1234,
            trapno: 0,
            err: 0,
            cr2: 0,
        };
        let info = fault_siginfo(&f);
        let mut fr = build_frame(&regs, 0x40_2000, 0, false, 0, &info);
        set_fault_context(
            &mut fr,
            &hal::syscall::UserFault {
                trapno: 14,
                err: 6,
                cr2: 0xdead,
                ..f
            },
        );
        let i = INFO_OFF as usize;
        assert_eq!(&fr[i..i + 4], &8i32.to_le_bytes());
        assert_eq!(&fr[i + 8..i + 12], &1i32.to_le_bytes());
        assert_eq!(&fr[i + 16..i + 24], &0x40_1234u64.to_le_bytes());
        let m = UC_OFF as usize + MCTX;
        let w = |o: usize| u64::from_le_bytes(fr[m + o..m + o + 8].try_into().unwrap());
        assert_eq!((w(152), w(160), w(176)), (6, 14, 0xdead));
        let uc: [u8; UC_SIZE] = fr[8..8 + UC_SIZE].try_into().unwrap();
        let r = parse_ucontext(&uc, &UserRegs::default());
        assert!(r.regs.iret);
        assert_eq!(
            (r.regs.rcx, r.regs.r11, r.regs.user_rcx, r.regs.user_r11),
            (0x40_1234, 0x10246, 0xc0ffee, 0x5a5a)
        );
    }

    #[test]
    fn force_sig_fault_disposition() {
        assert!(fault_uses_handler(0x40_1000, 0, 11));
        assert!(!fault_uses_handler(SIG_DFL, 0, 11));
        assert!(!fault_uses_handler(SIG_IGN, 0, 11));
        assert!(!fault_uses_handler(0x40_1000, sigbit(11), 11));
        assert!(fault_uses_handler(0x40_1000, sigbit(10), 11));
    }

    #[test]
    fn layout_matches_linux() {
        assert_eq!(FRAME_SIZE, 440);
        let (frame, fp) = frame_layout(0x7fff_0000, 836);
        assert_eq!(fp % 64, 0);
        assert!(fp + 836 <= 0x7fff_0000 - 128);
        assert_eq!((frame + 8) % 16, 0);
        assert!(frame + FRAME_SIZE <= fp);
    }

    #[test]
    fn frame_roundtrips_registers() {
        let regs = UserRegs {
            r8: 8,
            r9: 9,
            r10: 10,
            r11: 0x246,
            r12: 12,
            r13: 13,
            r14: 14,
            r15: 15,
            rdi: 0xd1,
            rsi: 0x51,
            rbp: 0xbb,
            rbx: 0xb0,
            rdx: 0xd0,
            rax: 0,
            rcx: 0x40_1000,
            rsp: 0x7fff_f000,
            fs_base: 0x1234,
            ..UserRegs::default()
        };
        let info = kill_siginfo(10, -6, 42);
        let f = build_frame(&regs, 0x40_2000, 0x7ffe_0000, true, sigbit(2), &info);
        assert_eq!(&f[0..8], &0x40_2000u64.to_le_bytes());
        let uc: [u8; UC_SIZE] = f[8..8 + UC_SIZE].try_into().unwrap();
        let base = UserRegs {
            fs_base: 0x1234,
            ..UserRegs::default()
        };
        let r = parse_ucontext(&uc, &base);
        assert_eq!(r.fpstate, 0x7ffe_0000);
        assert_eq!(r.mask, sigbit(2));
        assert_eq!(
            (r.regs.rcx, r.regs.r11, r.regs.rsp),
            (0x40_1000, 0x246, 0x7fff_f000)
        );
        assert_eq!(
            (r.regs.rdi, r.regs.rbx, r.regs.r15, r.regs.fs_base),
            (0xd1, 0xb0, 15, 0x1234)
        );
        assert_eq!(
            &f[INFO_OFF as usize..INFO_OFF as usize + 4],
            &10i32.to_le_bytes()
        );
        // Unblockable signals never come back from a forged mask.
        let mut uc2 = uc;
        uc2[SIGMASK..SIGMASK + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(parse_ucontext(&uc2, &base).mask, !UNBLOCKABLE);
    }
}
