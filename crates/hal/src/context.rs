//! Private x86_64 cooperative context-switch machinery.
//!
//! Only the fixed, non-reentrant live selftest is exposed to safe callers. This
//! is not a scheduler API: stack lifetime, exclusive execution and saved-state
//! validity must be established before any raw switch can be sound.
//!
//! ```compile_fail
//! let _ = hal::context::CpuContext::default();
//! ```
//! ```compile_fail
//! hal::context::switch_context(core::ptr::null_mut(), core::ptr::null());
//! ```

use core::sync::atomic::{AtomicBool, Ordering};

/// Assembly layout, intentionally neither public nor clonable.
#[repr(C)]
#[derive(Debug, Default)]
struct CpuContext {
    rsp: u64,
    rbp: u64,
    rbx: u64,
    r12: u64,
    r13: u64,
    r14: u64,
    r15: u64,
}

// Fail compilation if the concrete layout ever drifts from the assembly.
const _: () = {
    assert!(core::mem::size_of::<CpuContext>() == 56);
    assert!(core::mem::align_of::<CpuContext>() == 8);
    assert!(core::mem::offset_of!(CpuContext, rsp) == 0);
    assert!(core::mem::offset_of!(CpuContext, rbp) == 8);
    assert!(core::mem::offset_of!(CpuContext, rbx) == 16);
    assert!(core::mem::offset_of!(CpuContext, r12) == 24);
    assert!(core::mem::offset_of!(CpuContext, r13) == 32);
    assert!(core::mem::offset_of!(CpuContext, r14) == 40);
    assert!(core::mem::offset_of!(CpuContext, r15) == 48);
};

/// Offset of the synthetic return slot used by the actual preparation path.
/// `ret` consumes eight bytes, leaving RSP % 16 == 8 at SysV function entry.
fn return_slot_offset(base: usize, len: usize) -> Option<usize> {
    let top = base.checked_add(len)? & !15;
    let slot = top.checked_sub(16)?;
    let offset = slot.checked_sub(base)?;
    if offset.checked_add(8)? <= len {
        Some(offset)
    } else {
        None
    }
}

impl CpuContext {
    /// Prepare the actual return slot and saved register image.
    ///
    /// # Safety
    /// If resumed, the backing stack must remain writable, exclusively owned, and
    /// unmoved for the lifetime of the context. It must have sufficient space for
    /// `entry`, including its red zone. `entry` must never return. No live Rust
    /// references to this storage may cross a switch that uses the stack.
    unsafe fn new_with_stack(stack: &mut [u8], entry: extern "sysv64" fn() -> !) -> Option<Self> {
        let base = stack.as_mut_ptr() as usize;
        let offset = return_slot_offset(base, stack.len())?;
        stack[offset..offset + 8].copy_from_slice(&(entry as *const () as u64).to_ne_bytes());
        Some(Self {
            rsp: (base + offset) as u64,
            ..Self::default()
        })
    }
}

/// # Safety
/// `old` must be writable saved-state storage, disjoint from `new` and both
/// active stacks. `new` must contain a valid suspended or freshly prepared
/// context. All stack/state storage must outlive suspension and remain pinned.
/// No Rust references to these images may be held across the switch. A context
/// must only execute on one CPU at a time, with no concurrent image access.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "sysv64" fn switch_context_raw(_old: *mut CpuContext, _new: *const CpuContext) {
    core::arch::naked_asm!(
        "mov [rdi + 0x00], rsp",
        "mov [rdi + 0x08], rbp",
        "mov [rdi + 0x10], rbx",
        "mov [rdi + 0x18], r12",
        "mov [rdi + 0x20], r13",
        "mov [rdi + 0x28], r14",
        "mov [rdi + 0x30], r15",
        "mov rsp, [rsi + 0x00]",
        "mov rbp, [rsi + 0x08]",
        "mov rbx, [rsi + 0x10]",
        "mov r12, [rsi + 0x18]",
        "mov r13, [rsi + 0x20]",
        "mov r14, [rsi + 0x28]",
        "mov r15, [rsi + 0x30]",
        "ret",
    );
}

/// Nonblocking exclusion also rejects same-CPU interrupt/reentrant invocations.
struct SelftestGuard;
static SELFTEST_BUSY: AtomicBool = AtomicBool::new(false);

impl SelftestGuard {
    fn acquire() -> Option<Self> {
        SELFTEST_BUSY
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| Self)
    }
}

impl Drop for SelftestGuard {
    fn drop(&mut self) {
        SELFTEST_BUSY.store(false, Ordering::Release);
    }
}

/// Switch from the current stack to a private task stack and back.
/// Returns false if another invocation is running (including interrupt reentry).
#[cfg(target_arch = "x86_64")]
pub fn selftest() -> bool {
    let Some(_guard) = SelftestGuard::acquire() else {
        return false;
    };
    static mut MAIN_CTX: CpuContext = CpuContext {
        rsp: 0,
        rbp: 0,
        rbx: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    };
    static mut WORKER_CTX: CpuContext = CpuContext {
        rsp: 0,
        rbp: 0,
        rbx: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    };
    static mut WORKER_STACK: [u8; 16384] = [0; 16384];
    static RAN: AtomicBool = AtomicBool::new(false);

    extern "sysv64" fn worker_entry() -> ! {
        RAN.store(true, Ordering::Release);
        // SAFETY: The outer invocation retains SELFTEST_BUSY until main resumes.
        // These disjoint static images and stacks remain pinned, with no Rust
        // references held across either switch. MAIN_CTX was saved by assembly.
        unsafe {
            switch_context_raw(&raw mut WORKER_CTX, &raw const MAIN_CTX);
        }
        // The worker context is never resumed: each selftest prepares it anew.
        loop {
            core::hint::spin_loop();
        }
    }

    RAN.store(false, Ordering::Relaxed);
    // SAFETY: The guard excludes every other invocation without spinning on
    // reentry. The dedicated static 16 KiB stack is writable and never moved.
    // The preparation borrow ends before switching. Raw pointers, not Rust
    // references, cross suspension. Both contexts and stacks are disjoint.
    unsafe {
        let stack_ptr = &raw mut WORKER_STACK;
        let stack = &mut *stack_ptr;
        let Some(context) = CpuContext::new_with_stack(stack, worker_entry) else {
            return false;
        };
        (&raw mut WORKER_CTX).write(context);
        switch_context_raw(&raw mut MAIN_CTX, &raw const WORKER_CTX);
    }
    RAN.load(Ordering::Acquire)
}

#[cfg(not(target_arch = "x86_64"))]
pub fn selftest() -> bool {
    false
}

#[cfg(kani)]
mod proofs {
    //! Production-connected return-slot preparation and concrete register layout.
    //! These harnesses do not verify naked assembly, switching, interrupt state,
    //! stack capacity, or scheduler/context lifetime correctness.
    use super::*;

    #[kani::proof]
    fn prove_context_register_layout_matches_assembly() {
        assert_eq!(core::mem::size_of::<CpuContext>(), 56);
        assert_eq!(core::mem::align_of::<CpuContext>(), 8);
        assert_eq!(core::mem::offset_of!(CpuContext, rsp), 0);
        assert_eq!(core::mem::offset_of!(CpuContext, rbp), 8);
        assert_eq!(core::mem::offset_of!(CpuContext, rbx), 16);
        assert_eq!(core::mem::offset_of!(CpuContext, r12), 24);
        assert_eq!(core::mem::offset_of!(CpuContext, r13), 32);
        assert_eq!(core::mem::offset_of!(CpuContext, r14), 40);
        assert_eq!(core::mem::offset_of!(CpuContext, r15), 48);
    }

    #[kani::proof]
    fn prove_production_return_slot_bounds_and_alignment() {
        let base: usize = kani::any();
        let len: usize = kani::any();
        let expected_top = (base as u128 + len as u128) & !15;
        let expected_valid =
            base as u128 + len as u128 <= usize::MAX as u128 && expected_top >= base as u128 + 16;
        let slot = return_slot_offset(base, len);
        assert_eq!(slot.is_some(), expected_valid);
        if let Some(offset) = slot {
            assert!(offset <= len);
            assert!(offset + 8 <= len);
            assert_eq!((base + offset) % 16, 0);
            assert_eq!((base + offset + 8) % 16, 8);
            assert_eq!((base + offset + 16) as u128, expected_top);
        }
    }

    extern "sysv64" fn never_entered() -> ! {
        loop {
            core::hint::spin_loop();
        }
    }

    #[kani::proof]
    #[kani::unwind(10)]
    fn prove_actual_stack_frame_preparation() {
        let fill: u8 = kani::any();
        let shift: usize = kani::any();
        let index: usize = kani::any();
        kani::assume(shift < 16);
        kani::assume(index < 160);
        let mut backing = [fill; 160];
        let stack = &mut backing[shift..shift + 128];
        let base = stack.as_mut_ptr() as usize;
        // SAFETY: The prepared image is inspected only and is never resumed.
        let ctx = unsafe { CpuContext::new_with_stack(stack, never_entered) }.unwrap();
        let offset = ctx.rsp as usize - base;
        assert_eq!(ctx.rsp % 16, 0);
        assert_eq!((ctx.rsp + 8) % 16, 8);
        assert_eq!(ctx.rsp as usize + 16, (base + 128) & !15);
        let entry_bytes = (never_entered as *const () as u64).to_ne_bytes();
        if index >= shift + offset && index < shift + offset + 8 {
            assert_eq!(backing[index], entry_bytes[index - shift - offset]);
        } else {
            assert_eq!(backing[index], fill);
        }
        assert_eq!(ctx.rbp, 0);
        assert_eq!(ctx.rbx, 0);
        assert_eq!(ctx.r12, 0);
        assert_eq!(ctx.r13, 0);
        assert_eq!(ctx.r14, 0);
        assert_eq!(ctx.r15, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    extern "sysv64" fn never_entered() -> ! {
        loop {
            core::hint::spin_loop();
        }
    }

    #[test]
    fn preparation_writes_only_return_slot_for_every_stack_alignment() {
        for shift in 0..16 {
            let mut backing = [0xA5; 160];
            let stack = &mut backing[shift..shift + 128];
            let base = stack.as_mut_ptr() as usize;
            // SAFETY: Only inspect preparation, never execute this test stack.
            let context = unsafe { CpuContext::new_with_stack(stack, never_entered) }.unwrap();
            let offset = context.rsp as usize - base;
            assert_eq!((context.rsp + 8) % 16, 8);
            assert_eq!(context.rsp as usize + 16, (base + 128) & !15);
            assert_eq!(
                context.rbp | context.rbx | context.r12 | context.r13 | context.r14 | context.r15,
                0
            );
            let expected = (never_entered as *const () as u64).to_ne_bytes();
            for (index, byte) in backing.iter().enumerate() {
                let expected_byte = if (shift + offset..shift + offset + 8).contains(&index) {
                    expected[index - shift - offset]
                } else {
                    0xA5
                };
                assert_eq!(*byte, expected_byte);
            }
        }
    }

    #[test]
    fn slot_rejects_underflow_and_overflow() {
        assert_eq!(return_slot_offset(0, 0), None);
        assert_eq!(return_slot_offset(0, 15), None);
        assert_eq!(return_slot_offset(usize::MAX - 7, 16), None);
        assert_eq!(return_slot_offset(0, 16), Some(0));
        assert_eq!(return_slot_offset(1, 30), None);
        assert_eq!(return_slot_offset(1, 31), Some(15));
    }

    #[test]
    fn guard_rejects_reentry_and_releases() {
        let guard = SelftestGuard::acquire().unwrap();
        assert!(!selftest());
        assert!(SelftestGuard::acquire().is_none());
        drop(guard);
        assert!(selftest());
        assert!(selftest());
    }

    #[test]
    fn register_layout_matches_assembly_offsets() {
        assert_eq!(core::mem::size_of::<CpuContext>(), 56);
        assert_eq!(core::mem::align_of::<CpuContext>(), 8);
        assert_eq!(core::mem::offset_of!(CpuContext, rsp), 0);
        assert_eq!(core::mem::offset_of!(CpuContext, rbp), 8);
        assert_eq!(core::mem::offset_of!(CpuContext, rbx), 16);
        assert_eq!(core::mem::offset_of!(CpuContext, r12), 24);
        assert_eq!(core::mem::offset_of!(CpuContext, r13), 32);
        assert_eq!(core::mem::offset_of!(CpuContext, r14), 40);
        assert_eq!(core::mem::offset_of!(CpuContext, r15), 48);
    }
}
