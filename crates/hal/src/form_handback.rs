//! Shadow the scheduler's present-slot verdict. Rust remains authoritative.
#[cfg(form_leaf_linked)]
core::arch::global_asm!(include_str!("form_handback.S"));

#[cfg(form_leaf_linked)]
unsafe extern "sysv64" {
    fn rk_form_handback(active: u64, epoch: u64, owner: u64, pid: u64, thread: u64, tid: u64) -> u64;
}

#[inline]
pub fn check_pair(root: [u64; 6], allowed: bool, assignment: [u64; 6], fresh: bool) {
    compare(root, allowed);
    compare(assignment, fresh);
    #[cfg(form_leaf_linked)]
    if allowed && fresh {
        use core::sync::atomic::{AtomicBool, Ordering};
        static REPORTED: AtomicBool = AtomicBool::new(false);
        if !REPORTED.load(Ordering::Relaxed) && !REPORTED.swap(true, Ordering::Relaxed) {
            crate::serial_write_str("Form handback: live AP verdict matched\n");
        }
    }
}

// Keep the array-to-register boundary independently inspectable in EFI.
// A SysV reference arrives in RDI; the linked gate checks the six loads
// and tail transfer to the exact Form emission, not just its presence.
#[cfg(form_leaf_linked)]
#[inline(never)]
extern "sysv64" fn invoke(words: &[u64; 6]) -> u64 {
    let [active, epoch, owner, pid, thread, tid] = *words;
    // SAFETY: six scalar SysV arguments, no caller memory arguments. The
    // emitted leaf uses only its own stack saves and returns in RAX.
    unsafe { rk_form_handback(active, epoch, owner, pid, thread, tid) }
}

#[inline]
fn compare(words: [u64; 6], expected: bool) {
    #[cfg(form_leaf_linked)]
    {
        let got = invoke(&words);
        assert_eq!(got, u64::from(expected), "Form handback mismatch");
    }
    #[cfg(not(form_leaf_linked))]
    let _ = (words, expected);
}

#[cfg(form_leaf_linked)]
pub(crate) fn probe() {
    let valid = [3, 3, u64::MAX, u64::MAX, 7, 7];
    compare(valid, true);
    compare([0; 6], false);
    for i in 0..6 {
        let mut changed = valid;
        changed[i] ^= 1;
        compare(changed, false);
    }
    crate::serial_write_str("Form handback: SysV probe passed\n");
}
