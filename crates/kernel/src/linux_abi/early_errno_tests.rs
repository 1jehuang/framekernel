//! Argument checks `handle_syscall_inner` applies before routing a syscall
//! (`early_errno`, `clone_flags_valid`), against Linux x86_64 errnos via
//! `libc`. QEMU coverage: `ltp_conform` worker_* cases.
use super::*;

fn a(nr: u64, a1: u64, a2: u64, a3: u64, a5: u64, a6: u64) -> SyscallArgs {
    SyscallArgs {
        nr,
        a1,
        a2,
        a3,
        a4: 0,
        a5,
        a6,
    }
}
const EINV: Option<i64> = Some(-(libc::EINVAL as i64));

#[test]
fn tgkill_tkill_reject_nonpositive_ids_and_bad_signals() {
    let m1 = -1i64 as u64;
    assert_eq!(early_errno(&a(SYS_TGKILL, m1, 5, 10, 0, 0)), EINV);
    assert_eq!(early_errno(&a(SYS_TGKILL, 0, 5, 10, 0, 0)), EINV);
    assert_eq!(early_errno(&a(SYS_TGKILL, 5, 0, 10, 0, 0)), EINV);
    assert_eq!(early_errno(&a(SYS_TGKILL, 5, 5, 65, 0, 0)), EINV);
    assert_eq!(early_errno(&a(SYS_TGKILL, 5, 5, 64, 0, 0)), None);
    assert_eq!(early_errno(&a(SYS_TGKILL, 5, 5, 0, 0, 0)), None, "probe");
    assert_eq!(early_errno(&a(SYS_TKILL, 0, 10, 0, 0, 0)), EINV);
    assert_eq!(early_errno(&a(SYS_TKILL, 3, 65, 0, 0, 0)), EINV);
    assert_eq!(early_errno(&a(SYS_TKILL, 3, 10, 0, 0, 0)), None);
}

#[test]
fn futex_bitset_and_requeue_argument_errnos() {
    let (wait_bs, wake_bs) = (
        libc::FUTEX_WAIT_BITSET as u64,
        libc::FUTEX_WAKE_BITSET as u64,
    );
    let priv_ = libc::FUTEX_PRIVATE_FLAG as u64;
    assert_eq!(
        early_errno(&a(SYS_FUTEX, 0x1000, wait_bs | priv_, 1, 0, 0)),
        EINV
    );
    assert_eq!(early_errno(&a(SYS_FUTEX, 0x1000, wake_bs, 1, 0, 0)), EINV);
    assert_eq!(
        early_errno(&a(SYS_FUTEX, 0x1000, wake_bs, 1, 0, u32::MAX as u64)),
        None
    );
    let cmp = libc::FUTEX_CMP_REQUEUE as u64;
    assert_eq!(early_errno(&a(SYS_FUTEX, 0x1000, cmp, 1, 0x2002, 0)), EINV);
    assert_eq!(early_errno(&a(SYS_FUTEX, 0x1000, cmp, 1, 0x2000, 0)), None);
    // Plain WAIT ignores val3.
    assert_eq!(early_errno(&a(SYS_FUTEX, 0x1000, 0, 1, 0, 0)), None);
}

#[test]
fn clone_newuser_with_thread_is_einval() {
    let (vm, sighand, thread, newuser) = (
        libc::CLONE_VM as u64,
        libc::CLONE_SIGHAND as u64,
        libc::CLONE_THREAD as u64,
        libc::CLONE_NEWUSER as u64,
    );
    assert_eq!(
        clone_flags_valid(vm | sighand | thread | newuser),
        Err(-(libc::EINVAL as i64))
    );
    assert_eq!(clone_flags_valid(vm | sighand | thread), Ok(()));
    assert_eq!(clone_flags_valid(newuser | 17), Ok(()));
}
