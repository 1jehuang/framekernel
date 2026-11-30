//! Zero-cost x86_64 callee-saved kernel context switch (`crates/hal`).
//!
//! Saves and restores System V AMD64 callee-saved registers (`rsp`, `rbp`, `rbx`,
//! `r12`, `r13`, `r14`, `r15`) in ~14 instructions.

/// Saved kernel-thread register state for cooperative/preemptive context switching.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct CpuContext {
    pub rsp: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
}

impl CpuContext {
    /// Prepare a fresh `CpuContext` whose stack top has `entry` as its return address,
    /// so the first `switch_context` into it jumps directly to `entry`.
    pub fn new_with_stack(stack_top: u64, entry: extern "C" fn() -> !) -> Self {
        let sp = (stack_top & !0xF) - 8;
        // SAFETY: Caller provides a valid, writable kernel stack with at least 16 bytes below `stack_top`.
        unsafe {
            core::ptr::write(sp as *mut u64, entry as *const () as u64);
        }
        Self {
            rsp: sp,
            ..Self::default()
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
extern "sysv64" fn switch_context_raw(_old: *mut CpuContext, _new: *const CpuContext) {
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

/// Switch execution from `old` context to `new` context.
///
/// # Safety
/// `new` must point to a valid `CpuContext` initialized by `new_with_stack` or a prior `switch_context`.
#[inline]
pub fn switch_context(old: &mut CpuContext, new: &CpuContext) {
    // SAFETY: Both pointers are valid; `switch_context_raw` preserves System V ABI callee-saved state.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        switch_context_raw(old as *mut CpuContext, new as *const CpuContext);
    }
}

/// Live self-test: switch from current stack to a fresh task stack and switch back.
pub fn selftest() -> bool {
    use core::sync::atomic::{AtomicBool, Ordering};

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
    static mut WORKER_STACK: [u8; 4096] = [0; 4096];
    static RAN: AtomicBool = AtomicBool::new(false);

    extern "C" fn worker_entry() -> ! {
        RAN.store(true, Ordering::Release);
        // SAFETY: Single-threaded selftest switching back to `MAIN_CTX`.
        unsafe {
            switch_context(&mut *(&raw mut WORKER_CTX), &*(&raw const MAIN_CTX));
        }
        unreachable!()
    }

    // SAFETY: Single-threaded selftest with dedicated 4 KiB static stack.
    unsafe {
        let stack_top = (&raw const WORKER_STACK as u64) + 4096;
        *(&raw mut WORKER_CTX) = CpuContext::new_with_stack(stack_top, worker_entry);
        switch_context(&mut *(&raw mut MAIN_CTX), &*(&raw const WORKER_CTX));
    }
    RAN.load(Ordering::Acquire)
}
