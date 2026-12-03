//! Guarded kernel stacks that are not static syscall/IST stacks: the BSP boot
//! stack (kmain runs on it instead of the firmware's unguarded UEFI stack) and
//! the per-AP stacks. Each has one unmapped 4 KiB guard page directly below
//! it, installed by `paging::init`, so an overflow faults (#DF on IST1) rather
//! than silently corrupting adjacent memory.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// Usable bytes of the BSP boot stack (above its guard page).
pub const BOOT_STACK_BYTES: usize = 512 * 1024;
const PAGE: usize = 4096;

/// Guard pages below AP stacks, recorded by `smp::start_aps` (which runs
/// before `paging::init` installs them).
/// Capacity: per AP one kernel-stack guard plus up to 7 syscall-stack
/// depth-slice guards (`syscall::MAX_ENTRY_DEPTH` is 6).
pub(crate) const GUARD_CAP: usize = crate::acpi::MAX_CPUS * 8;
static AP_GUARDS: [AtomicU64; GUARD_CAP] = [const { AtomicU64::new(0) }; GUARD_CAP];
static AP_GUARD_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Record the guard page (lowest page) of a freshly allocated AP stack.
pub(crate) fn register_ap_guard(page: u64) {
    let i = AP_GUARD_COUNT.fetch_add(1, Ordering::AcqRel);
    if i < AP_GUARDS.len() {
        AP_GUARDS[i].store(page, Ordering::Release);
    }
}

/// Every guard page owned by this module (boot stack + recorded AP stacks).
pub(crate) fn for_each_guard(mut f: impl FnMut(u64)) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    f(imp::boot_guard());
    let n = AP_GUARD_COUNT.load(Ordering::Acquire).min(AP_GUARDS.len());
    for g in &AP_GUARDS[..n] {
        let g = g.load(Ordering::Acquire);
        if g != 0 {
            f(g);
        }
    }
}

/// Whether `rsp` lies in (or just above) one of this module's guard pages.
pub(crate) fn in_guard(rsp: u64) -> bool {
    let mut hit = false;
    for_each_guard(|g| hit |= rsp >= g && rsp < g + PAGE as u64 + 64);
    hit
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
mod imp {
    use super::{BOOT_STACK_BYTES, PAGE};
    use core::arch::asm;

    #[repr(C, align(4096))]
    struct BootStack([u8; PAGE + BOOT_STACK_BYTES]);
    static mut BOOT_STACK: BootStack = BootStack([0; PAGE + BOOT_STACK_BYTES]);

    pub(super) fn boot_guard() -> u64 {
        &raw const BOOT_STACK as u64
    }

    /// Switch the BSP onto the guarded boot stack and call `f(arg)`; never
    /// returns. The firmware stack is abandoned.
    pub fn run_on_boot_stack(f: extern "sysv64" fn(usize) -> !, arg: usize) -> ! {
        static ENTERED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
        assert!(
            !ENTERED.swap(true, core::sync::atomic::Ordering::AcqRel),
            "boot stack entered twice"
        );
        let top = (&raw const BOOT_STACK as u64) + (PAGE + BOOT_STACK_BYTES) as u64;
        // SAFETY: `top` is the 4 KiB-aligned end of a static stack nothing else
        // uses; only the BSP calls this, once, before any other code runs on
        // it (the ENTERED flag enforces once). RSP is 16-byte aligned at the `call`, as the SysV ABI requires,
        // and `f` never returns, so the abandoned firmware stack is not reused.
        unsafe {
            asm!(
                "mov rsp, {top}",
                "xor ebp, ebp",
                "call {f}",
                "ud2",
                top = in(reg) top,
                f = in(reg) f,
                in("rdi") arg,
                options(noreturn),
            )
        }
    }
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub use imp::run_on_boot_stack;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ap_guards_are_recorded_and_matched() {
        register_ap_guard(0x40_0000);
        let mut seen = false;
        for_each_guard(|g| seen |= g == 0x40_0000);
        assert!(seen);
        assert!(in_guard(0x40_0ff8));
        assert!(!in_guard(0x3f_fff8));
    }
}
