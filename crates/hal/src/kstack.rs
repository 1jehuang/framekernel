//! Guarded kernel stacks that are not static syscall/IST stacks: the BSP boot
//! stack (kmain runs on it instead of the firmware's unguarded UEFI stack) and
//! the per-AP stacks. Each has one unmapped 4 KiB guard page directly below
//! it, installed by `paging::init`, so an overflow faults (#DF on IST1) rather
//! than silently corrupting adjacent memory.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Usable bytes of the BSP boot stack (above its guard page).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const BOOT_STACK_BYTES: usize = 512 * 1024;
#[cfg_attr(verus_keep_ghost, verus_verify)]
const PAGE: usize = 4096;
/// Bytes above a guard page still attributed to it (a push that faulted
/// just past the guard).
#[cfg_attr(verus_keep_ghost, verus_verify)]
const GUARD_SLACK: u64 = 64;

/// Guard pages below AP stacks, recorded by `smp::start_aps` (which runs
/// before `paging::init` installs them).
/// Guards registered per AP: one kernel stack (`smp::start_aps`), one per
/// syscall depth slice (`syscall::MAX_ENTRY_DEPTH` = 6) and three IST stacks
/// (#DF, RSP0, NMI, `trap::ap_prepare_trap_stacks`). The old capacity
/// (8 per AP) forgot the IST stacks: with more than ~205 APs the last
/// registrations were silently dropped and those stacks ran unguarded.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) const GUARDS_PER_AP: usize = 1 + 6 + 3;
/// `acpi::MAX_CPUS`, restated so the Verus root needs no other module.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) const MAX_CPUS: usize = 256;
#[cfg(not(verus_keep_ghost))]
const _: () = assert!(MAX_CPUS == crate::acpi::MAX_CPUS);
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) const GUARD_CAP: usize = MAX_CPUS * GUARDS_PER_AP;
static AP_GUARDS: [AtomicU64; GUARD_CAP] = [const { AtomicU64::new(0) }; GUARD_CAP];
static AP_GUARD_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Table slot for the `i`-th registration: in bounds, or `None` when full.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (if i < cap { Some(i) } else { None::<usize> })
))]
fn guard_slot(i: usize, cap: usize) -> Option<usize> {
    if i < cap { Some(i) } else { None }
}

#[cfg(verus_keep_ghost)]
verus! {
// An AP can append one kernel, six entry and three IST guards. Keep this
// demand independent of GUARDS_PER_AP so under-sizing the table fails.
// `before` may be smaller than the worst case if earlier allocations failed.
// Proves slot isolation, not atomic publication or the caller's append count.
fn ap_guard_append_is_fresh(ap: usize, before: usize, kind: usize, prior: usize)
    requires
        ap < MAX_CPUS - 1,
        before <= ap * 10,
        kind < 1 + 6 + 3,
        prior <= before + kind,
{
    let next = before + kind;
    let slot = guard_slot(next, GUARD_CAP);
    assert(slot == Some(next));
    if prior < next {
        let old = guard_slot(prior, GUARD_CAP);
        assert(old == Some(prior) && old != slot);
    }
}
} // verus!

/// Record the guard page (lowest page) of a freshly allocated AP stack.
/// A full table is a kernel bug (capacity is sized for `MAX_CPUS`): refuse
/// loudly at boot rather than leave a stack unguarded.
pub(crate) fn register_ap_guard(page: u64) {
    let i = AP_GUARD_COUNT.fetch_add(1, Ordering::AcqRel);
    match guard_slot(i, AP_GUARDS.len()) {
        Some(i) => AP_GUARDS[i].store(page, Ordering::Release),
        None => panic!("kstack: AP guard table full ({GUARD_CAP}); stack would run unguarded"),
    }
}

/// Whether `rsp` lies in the guard page at `g` or in the slack just above
/// it. Verus (root `crates/hal/verus/kstack.rs`, every input): exactly the
/// mathematical window `g <= rsp < g + 4096 + 64`, with no wraparound for a
/// guard near the top of the address space (the old `g + PAGE + 64` could
/// overflow).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (g as int <= rsp as int && (rsp as int) < g as int + 4096 + 64)
))]
fn guard_hit(rsp: u64, g: u64) -> bool {
    rsp >= g && rsp - g < PAGE as u64 + GUARD_SLACK
}

#[cfg(kani)]
mod ap_guard_proofs {
    use super::*;

    /// Two disjoint stack allocations, each at least a guard and one usable
    /// page. Registration ordinals are BSP boot order, not hardware APIC IDs.
    #[kani::proof]
    fn ap_guard_registration_and_hit_are_distinct() {
        let ap: usize = kani::any();
        let before: usize = kani::any();
        let earlier_group: usize = kani::any();
        let kind: usize = kani::any();
        let other_kind: usize = kani::any();
        kani::assume(ap < MAX_CPUS - 1);
        // `before` is the actual append cursor, not ap * GUARDS_PER_AP:
        // a failed optional stack allocation appends no entries.
        kani::assume(before <= ap * GUARDS_PER_AP);
        kani::assume(earlier_group >= 1 && earlier_group <= GUARDS_PER_AP);
        kani::assume(kind < earlier_group && other_kind < GUARDS_PER_AP);
        let index = before + kind;
        let other_index = before + earlier_group + other_kind;
        assert_eq!(guard_slot(index, GUARD_CAP), Some(index));
        assert_eq!(guard_slot(other_index, GUARD_CAP), Some(other_index));
        assert_ne!(index, other_index);

        let g: u64 = kani::any();
        let h: u64 = kani::any();
        let rsp: u64 = kani::any();
        kani::assume(g.abs_diff(h) >= 2 * PAGE as u64);
        kani::assume(rsp >= g && rsp - g < 4096 + 64);
        assert!(guard_hit(rsp, g));
        assert!(!guard_hit(rsp, h));
    }
}

/// Initial RSP for `run_on_boot_stack`: the end of the `[guard | stack]`
/// static at `base`. Verus (every input): `None` unless `base` is page
/// aligned and the stack fits below the top of the address space; otherwise
/// exactly `base + PAGE + BOOT_STACK_BYTES`, 16-byte aligned (SysV ABI at the
/// `call`), with all `BOOT_STACK_BYTES` lying above the guard page, so the
/// first push lands in the stack and the deepest overflow hits the guard.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.is_some() == (base % 4096 == 0 && base as int + 4096 + 512 * 1024 <= u64::MAX as int),
        r.is_some() ==> (r.unwrap() as int == base as int + 4096 + 512 * 1024
            && r.unwrap() % 16 == 0
            && r.unwrap() as int - 512 * 1024 == base as int + 4096),
))]
#[cfg_attr(
    not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))),
    allow(dead_code)
)]
fn boot_stack_top(base: u64) -> Option<u64> {
    if base % PAGE as u64 != 0 {
        return None;
    }
    base.checked_add((PAGE + BOOT_STACK_BYTES) as u64)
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
    for_each_guard(|g| hit |= guard_hit(crate::phys::v2p(rsp), crate::phys::v2p(g)));
    hit
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
mod imp {
    use super::{BOOT_STACK_BYTES, PAGE};
    use core::arch::asm;

    // The SysV ABI needs RSP 16-byte aligned at the `call`: the stack top is
    // the 4 KiB-aligned base plus this size.
    const _: () = assert!((PAGE + BOOT_STACK_BYTES) % 4096 == 0);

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
        let top = match super::boot_stack_top(&raw const BOOT_STACK as u64) {
            Some(t) => t,
            None => panic!("boot stack misplaced"),
        };
        // SAFETY: `top` is the end of a static stack nothing else
        // uses; only the BSP calls this, once, before any other code runs on
        // it (the ENTERED flag enforces once). RSP is 16-byte aligned at the `call`
        // (Verus `boot_stack_top`), as the SysV ABI requires,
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
        assert!(in_guard(crate::phys::DIRECT_MAP_BASE + 0x40_0ff8));
        assert_eq!(boot_stack_top(0x1000), Some(0x1000 + 4096 + 512 * 1024));
        assert_eq!(boot_stack_top(0x1008), None);
        assert_eq!(boot_stack_top(u64::MAX & !0xfff), None);
        assert!(!in_guard(0x3f_fff8));
    }

    #[test]
    fn guard_window_does_not_wrap() {
        let g = u64::MAX & !0xfff; // top page of the address space
        assert!(guard_hit(g, g));
        assert!(guard_hit(u64::MAX, g));
        assert!(!guard_hit(0, g)); // old `g + PAGE + 64` wrapped (overflow panic in debug)
        assert!(!guard_hit(0x1000 + 4096 + 64, 0x1000));
        assert!(guard_hit(0x1000 + 4096 + 63, 0x1000));
    }

    #[test]
    fn capacity_covers_every_ap_registration() {
        // Every AP registers 1 kernel + 6 syscall + 3 IST guards.
        assert!(GUARD_CAP >= (crate::acpi::MAX_CPUS - 1) * (1 + 6 + 3));
        assert_eq!(guard_slot(GUARD_CAP - 1, GUARD_CAP), Some(GUARD_CAP - 1));
        assert_eq!(guard_slot(GUARD_CAP, GUARD_CAP), None);
    }
}
