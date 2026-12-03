//! x86_64 GDT, TSS (with IST1 for Double Fault), and IDT exception handling.

#[cfg(any(
    test,
    all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))
))]
const PAGE_FAULT_GPR_BYTES: usize = 10 * 8;

#[cfg(any(
    test,
    all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))
))]
const PAGE_FAULT_FX_BYTES: usize = core::mem::size_of::<crate::syscall::FxState>();

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
mod x86_64 {
    use core::arch::{asm, naked_asm};
    use core::sync::atomic::{AtomicU64, Ordering};

    use crate::{exit_qemu, kprintln};

    use crate::privilege::{KERNEL_CS, KERNEL_DS, TSS_SEL};
    const DOUBLE_FAULT_IST_INDEX: u8 = 1;
    const LAPIC_TIMER_VECTOR: u8 = 0x20;
    const LAPIC_SPURIOUS_VECTOR: u8 = 0xFF;

    static BREAKPOINT_COUNT: AtomicU64 = AtomicU64::new(0);
    static TIMER_TICKS: AtomicU64 = AtomicU64::new(0);
    static LAPIC_BASE: AtomicU64 = AtomicU64::new(0xFEE0_0000);

    #[repr(C, packed)]
    struct DescriptorTablePointer {
        limit: u16,
        base: u64,
    }

    #[repr(C, packed)]
    struct Tss64 {
        _reserved0: u32,
        rsp: [u64; 3],
        _reserved1: u64,
        ist: [u64; 7],
        _reserved2: u64,
        _reserved3: u16,
        iomap_base: u16,
    }

    impl Tss64 {
        const fn new() -> Self {
            Self {
                _reserved0: 0,
                rsp: [0; 3],
                _reserved1: 0,
                ist: [0; 7],
                _reserved2: 0,
                _reserved3: 0,
                iomap_base: core::mem::size_of::<Self>() as u16,
            }
        }
    }

    #[repr(align(16))]
    struct IstStack([u8; 16 * 1024]);

    static mut DOUBLE_FAULT_STACK: IstStack = IstStack([0; 16 * 1024]);
    static mut RING0_TRAP_STACK: IstStack = IstStack([0; 16 * 1024]);
    static mut TSS: Tss64 = Tss64::new();

    /// 7 u64 entries: null, kcode, kdata, udata, ucode, tss_low, tss_high.
    #[repr(align(16))]
    struct Gdt([u64; 7]);

    static mut GDT: Gdt = Gdt(crate::privilege::GDT_TEMPLATE);

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct IdtEntry {
        offset_low: u16,
        selector: u16,
        ist: u8,
        type_attr: u8,
        offset_mid: u16,
        offset_high: u32,
        _reserved: u32,
    }

    impl IdtEntry {
        const MISSING: Self = Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_high: 0,
            _reserved: 0,
        };

        fn interrupt_gate(handler: usize, ist: u8) -> Self {
            Self {
                offset_low: handler as u16,
                selector: KERNEL_CS,
                ist: ist & 0x7,
                type_attr: 0x8E, // Present, DPL=0, 64-bit interrupt gate
                offset_mid: (handler >> 16) as u16,
                offset_high: (handler >> 32) as u32,
                _reserved: 0,
            }
        }
    }

    #[repr(align(16))]
    struct Idt([IdtEntry; 256]);

    static mut IDT: Idt = Idt([IdtEntry::MISSING; 256]);

    #[repr(C)]
    struct InterruptFrame {
        rip: u64,
        cs: u64,
        rflags: u64,
        rsp: u64,
        ss: u64,
    }

    #[unsafe(naked)]
    unsafe extern "sysv64" fn isr_breakpoint() {
        // Save caller-saved registers, call Rust handler, restore, iretq.
        naked_asm!(
            "push rax",
            "push rcx",
            "push rdx",
            "push rsi",
            "push rdi",
            "push r8",
            "push r9",
            "push r10",
            "push r11",
            "lea rdi, [rsp + 9*8]",
            "call {handler}",
            "pop r11",
            "pop r10",
            "pop r9",
            "pop r8",
            "pop rdi",
            "pop rsi",
            "pop rdx",
            "pop rcx",
            "pop rax",
            "iretq",
            handler = sym handle_breakpoint,
        );
    }

    extern "sysv64" fn handle_breakpoint(frame: &InterruptFrame) {
        let count = BREAKPOINT_COUNT.fetch_add(1, Ordering::SeqCst) + 1;
        kprintln!(
            "[rust-kernel] caught #BP (count={count}) at rip={:#x}",
            frame.rip
        );
    }

    #[unsafe(naked)]
    unsafe extern "sysv64" fn isr_lapic_timer() {
        naked_asm!(
            "push rax",
            "push rcx",
            "push rdx",
            "push rsi",
            "push rdi",
            "push r8",
            "push r9",
            "push r10",
            "push r11",
            "call {handler}",
            "pop r11",
            "pop r10",
            "pop r9",
            "pop r8",
            "pop rdi",
            "pop rsi",
            "pop rdx",
            "pop rcx",
            "pop rax",
            "iretq",
            handler = sym handle_lapic_timer,
        );
    }

    extern "sysv64" fn handle_lapic_timer() {
        TIMER_TICKS.fetch_add(1, Ordering::SeqCst);
        let base = LAPIC_BASE.load(Ordering::Relaxed);
        // Writing 0 to the EOI register (0xB0 / x2APIC MSR 0x80B) acks the IRQ.
        crate::lapic::write(base, 0xB0, 0);
    }

    #[unsafe(naked)]
    unsafe extern "sysv64" fn isr_tlb_shootdown() {
        naked_asm!(
            "push rax",
            "push rcx",
            "push rdx",
            "push rsi",
            "push rdi",
            "push r8",
            "push r9",
            "push r10",
            "push r11",
            "call {handler}",
            "pop r11",
            "pop r10",
            "pop r9",
            "pop r8",
            "pop rdi",
            "pop rsi",
            "pop rdx",
            "pop rcx",
            "pop rax",
            "iretq",
            handler = sym crate::tlb::handle_ipi,
        );
    }

    /// Load the BSP's GDT and IDT on an AP (no TSS: APs never leave ring 0
    /// and the IPI gates use no IST).
    pub fn ap_load_tables() {
        // SAFETY: GDT and IDT are fully initialized by `init` on the BSP before
        // any AP starts and are never modified afterwards; this only loads them
        // and reloads CS/data selectors that exist in that GDT.
        unsafe {
            let gdt_ptr = DescriptorTablePointer {
                limit: (core::mem::size_of::<Gdt>() - 1) as u16,
                base: &raw const GDT as u64,
            };
            let idt_ptr = DescriptorTablePointer {
                limit: (core::mem::size_of::<Idt>() - 1) as u16,
                base: &raw const IDT as u64,
            };
            asm!(
                "lgdt [{gp}]",
                "push {cs}",
                "lea rax, [rip + 2f]",
                "push rax",
                "retfq",
                "2:",
                "mov ds, {ds:x}",
                "mov es, {ds:x}",
                "mov ss, {ds:x}",
                "lidt [{ip}]",
                gp = in(reg) &gdt_ptr,
                ip = in(reg) &idt_ptr,
                cs = const KERNEL_CS as u64,
                ds = in(reg) KERNEL_DS,
                out("rax") _,
            );
        }
    }

    #[unsafe(naked)]
    unsafe extern "C" fn isr_spurious() {
        naked_asm!("iretq");
    }

    #[unsafe(naked)]
    unsafe extern "sysv64" fn isr_double_fault() {
        naked_asm!(
            "pop rdi", // error code (always 0)
            "mov rsi, rsp",
            "call {handler}",
            handler = sym handle_double_fault,
        );
    }

    extern "sysv64" fn handle_double_fault(err: u64, frame: &InterruptFrame) -> ! {
        kprintln!(
            "[rust-kernel] FATAL #DF err={err:#x} rip={:#x} rsp={:#x}",
            frame.rip,
            frame.rsp
        );
        exit_qemu(0x11)
    }

    #[unsafe(naked)]
    unsafe extern "sysv64" fn isr_general_protection() {
        naked_asm!(
            "pop rdi", // error code
            "mov rsi, rsp",
            "call {handler}",
            handler = sym handle_general_protection,
        );
    }

    extern "sysv64" fn handle_general_protection(err: u64, frame: &InterruptFrame) -> ! {
        let code = USER_FAULT_EXIT_CODE.load(core::sync::atomic::Ordering::Acquire);
        if frame.cs & 3 == 3 && code != 0 {
            kprintln!(
                "[rust-kernel] user #GP err={err:#x} rip={:#x}: SIGSEGV",
                frame.rip
            );
            crate::syscall::x86_64::terminate_user_from_trap(code);
        }
        kprintln!(
            "[rust-kernel] FATAL #GP err={err:#x} rip={:#x} rsp={:#x}",
            frame.rip,
            frame.rsp
        );
        exit_qemu(0x11)
    }

    static PAGE_FAULT_HANDLER: core::sync::atomic::AtomicUsize =
        core::sync::atomic::AtomicUsize::new(0);

    static PAGE_FAULT_FX_RESET: crate::syscall::FxState = crate::syscall::FxState::new();

    pub fn set_page_fault_handler(handler: fn(u64, u64) -> bool) {
        PAGE_FAULT_HANDLER.store(handler as usize, core::sync::atomic::Ordering::Release);
    }

    #[unsafe(naked)]
    unsafe extern "sysv64" fn isr_page_fault() {
        // SAFETY: The interrupt gate supplies a writable kernel stack. Save all
        // caller-clobbered GPRs plus RBX before using RBX as the original stack
        // anchor. SysV preserves RBX across Rust dispatch. Align dynamically so
        // both user and kernel faults get aligned FXSAVE storage and call sites.
        // Each nested fault owns its own stack image, never a shared FP buffer.
        // This preserves legacy x87/SSE only, NOT AVX upper/extended state.
        naked_asm!(
            "push rax",
            "push rcx",
            "push rdx",
            "push rsi",
            "push rdi",
            "push r8",
            "push r9",
            "push r10",
            "push r11",
            "push rbx",
            "mov rbx, rsp",
            "mov rdi, [rbx + {gpr_bytes}]", // hardware error code
            "lea rsi, [rbx + {gpr_bytes} + 8]", // &InterruptFrame
            "and rsp, -16",
            "sub rsp, {fx_bytes}",
            "fxsave64 [rsp]",
            // Do not run Rust with interrupted userspace FP exception masks.
            "fxrstor64 [rip + {fx_reset}]",
            "cld",
            "call {handler}",
            "fxrstor64 [rsp]",
            "mov rsp, rbx",
            "pop rbx",
            "pop r11",
            "pop r10",
            "pop r9",
            "pop r8",
            "pop rdi",
            "pop rsi",
            "pop rdx",
            "pop rcx",
            "pop rax",
            "add rsp, 8",          // discard hardware error code
            "iretq",
            handler = sym handle_page_fault,
            gpr_bytes = const super::PAGE_FAULT_GPR_BYTES,
            fx_bytes = const super::PAGE_FAULT_FX_BYTES,
            fx_reset = sym PAGE_FAULT_FX_RESET,
        );
    }

    extern "sysv64" fn handle_page_fault(err: u64, frame: &mut InterruptFrame) {
        let cr2: u64;
        // SAFETY: Reading CR2 in ring 0 during a page fault is always valid.
        unsafe {
            asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags));
        }
        if let Some(target) = crate::uaccess::fault_recovery_target(frame.rip, frame.cs, err, cr2) {
            frame.rip = target;
            return;
        }
        let h_ptr = PAGE_FAULT_HANDLER.load(core::sync::atomic::Ordering::Acquire);
        if h_ptr != 0 {
            // SAFETY: `h_ptr` was stored from a valid `fn(u64, u64) -> bool` pointer.
            let handler: fn(u64, u64) -> bool = unsafe { core::mem::transmute(h_ptr) };
            if handler(cr2, err) {
                return;
            }
        }
        let code = USER_FAULT_EXIT_CODE.load(core::sync::atomic::Ordering::Acquire);
        if frame.cs & 3 == 3 && code != 0 {
            kprintln!(
                "[rust-kernel] user #PF addr={cr2:#x} err={err:#x} rip={:#x}: SIGSEGV",
                frame.rip
            );
            crate::syscall::x86_64::terminate_user_from_trap(code);
        }
        kprintln!(
            "[rust-kernel] FATAL #PF addr={cr2:#x} err={err:#x} rip={:#x}",
            frame.rip
        );
        exit_qemu(0x11)
    }

    pub(super) static USER_FAULT_EXIT_CODE: core::sync::atomic::AtomicI32 =
        core::sync::atomic::AtomicI32::new(0);

    pub fn init() {
        // SAFETY: Single-threaded early boot; initializing static GDT, TSS, and IDT once.
        unsafe {
            let ist1_top =
                (&raw const DOUBLE_FAULT_STACK.0 as usize) + core::mem::size_of::<IstStack>();
            TSS.ist[0] = ist1_top as u64;
            let ring0_top =
                (&raw const RING0_TRAP_STACK.0 as usize) + core::mem::size_of::<IstStack>();
            TSS.rsp[0] = ring0_top as u64;

            let tss_addr = &raw const TSS as u64;
            let tss_limit = (core::mem::size_of::<Tss64>() - 1) as u64;
            let tss_low = (tss_limit & 0xFFFF)
                | ((tss_addr & 0x00FF_FFFF) << 16)
                | (0x89u64 << 40) // Present, 64-bit available TSS
                | (((tss_limit >> 16) & 0xF) << 48)
                | (((tss_addr >> 24) & 0xFF) << 56);
            let tss_high = tss_addr >> 32;
            GDT.0[5] = tss_low;
            GDT.0[6] = tss_high;

            let gdt_ptr = DescriptorTablePointer {
                limit: (core::mem::size_of::<Gdt>() - 1) as u16,
                base: &raw const GDT as u64,
            };
            asm!(
                "lgdt [{ptr}]",
                // Reload CS via far return
                "push {cs}",
                "lea rax, [rip + 2f]",
                "push rax",
                "retfq",
                "2:",
                "mov ds, {ds:x}",
                "mov es, {ds:x}",
                "mov ss, {ds:x}",
                "xor eax, eax",
                "mov fs, ax",
                "mov gs, ax",
                "ltr {tss:x}",
                ptr = in(reg) &gdt_ptr,
                cs = const KERNEL_CS as u64,
                ds = in(reg) KERNEL_DS,
                tss = in(reg) TSS_SEL,
                out("rax") _,
            );

            IDT.0[3] = IdtEntry::interrupt_gate(isr_breakpoint as *const () as usize, 0);
            IDT.0[8] = IdtEntry::interrupt_gate(
                isr_double_fault as *const () as usize,
                DOUBLE_FAULT_IST_INDEX,
            );
            IDT.0[13] = IdtEntry::interrupt_gate(isr_general_protection as *const () as usize, 0);
            IDT.0[14] = IdtEntry::interrupt_gate(isr_page_fault as *const () as usize, 0);
            IDT.0[LAPIC_TIMER_VECTOR as usize] =
                IdtEntry::interrupt_gate(isr_lapic_timer as *const () as usize, 0);
            IDT.0[LAPIC_SPURIOUS_VECTOR as usize] =
                IdtEntry::interrupt_gate(isr_spurious as *const () as usize, 0);
            IDT.0[crate::tlb::TLB_VECTOR as usize] =
                IdtEntry::interrupt_gate(isr_tlb_shootdown as *const () as usize, 0);

            let idt_ptr = DescriptorTablePointer {
                limit: (core::mem::size_of::<Idt>() - 1) as u16,
                base: &raw const IDT as u64,
            };
            asm!("lidt [{}]", in(reg) &idt_ptr, options(readonly, nostack, preserves_flags));
        }
    }

    pub fn trigger_breakpoint_selftest() -> u64 {
        // SAFETY: IDT vector 3 (#BP) is installed and returns cleanly via iretq.
        unsafe {
            asm!("int3", options(nomem, nostack));
        }
        BREAKPOINT_COUNT.load(Ordering::SeqCst)
    }

    pub fn lapic_timer_selftest(lapic_addr: u64, target_ticks: u64) -> u64 {
        LAPIC_BASE.store(lapic_addr, Ordering::Relaxed);
        crate::lapic::detect();
        TIMER_TICKS.store(0, Ordering::SeqCst);

        // SAFETY: Under UEFI identity mapping, `lapic_addr` is the Local APIC MMIO page.
        // We mask legacy 8259 PIC IRQs, enable the LAPIC SVR, configure the periodic timer,
        // wait for `target_ticks` interrupts, then mask the timer and disable interrupts.
        unsafe {
            // Mask all legacy 8259 PIC IRQs so only LAPIC interrupts fire.
            asm!("out 0x21, al", in("al") 0xFFu8, options(nomem, nostack, preserves_flags));
            asm!("out 0xA1, al", in("al") 0xFFu8, options(nomem, nostack, preserves_flags));

            use crate::lapic;
            // Enable LAPIC + set spurious vector 0xFF.
            lapic::write(lapic_addr, 0xF0, 0x100 | (LAPIC_SPURIOUS_VECTOR as u32));
            // Divide by 16.
            lapic::write(lapic_addr, 0x3E0, 0x3);
            // Periodic mode (bit 17) on vector 0x20.
            lapic::write(lapic_addr, 0x320, (1 << 17) | (LAPIC_TIMER_VECTOR as u32));
            // Initial count (fast enough for ~ms ticks in QEMU).
            lapic::write(lapic_addr, 0x380, 0x1_0000);

            asm!("sti", options(nomem, nostack, preserves_flags));
            while TIMER_TICKS.load(Ordering::SeqCst) < target_ticks {
                asm!("hlt", options(nomem, nostack, preserves_flags));
            }
            asm!("cli", options(nomem, nostack, preserves_flags));

            // Mask timer (bit 16) and zero initial count.
            lapic::write(lapic_addr, 0x320, 1 << 16);
            lapic::write(lapic_addr, 0x380, 0);
        }

        TIMER_TICKS.load(Ordering::SeqCst)
    }
}

/// Register a safe kernel page-fault handler (`fn(cr2, err_code) -> handled`).
pub fn set_page_fault_handler(handler: fn(u64, u64) -> bool) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    x86_64::set_page_fault_handler(handler);
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    let _ = handler;
}

/// Set the `enter_user_mode` status returned when a Ring 3 `#PF`/`#GP` is not
/// resolved by the page-fault handler (the kernel's "killed by SIGSEGV").
/// Zero (the default) keeps the fatal halt.
pub fn set_user_fault_exit_code(code: i32) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    x86_64::USER_FAULT_EXIT_CODE.store(code, core::sync::atomic::Ordering::Release);
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    let _ = code;
}

/// Load the shared GDT/IDT on an application processor.
pub fn ap_load_tables() {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    x86_64::ap_load_tables();
}

/// Initialize CPU descriptor tables (GDT, TSS with IST1, IDT).
pub fn init() {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    x86_64::init();
}

/// Trigger a controlled `#BP` (`int3`) exception and return the total count handled.
pub fn trigger_breakpoint_selftest() -> u64 {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::trigger_breakpoint_selftest()
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        0
    }
}

/// Enable the Local APIC periodic timer, wait for `target_ticks` interrupts, and return total ticks.
pub fn lapic_timer_selftest(lapic_addr: u64, target_ticks: u64) -> u64 {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::lapic_timer_selftest(lapic_addr, target_ticks)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = (lapic_addr, target_ticks);
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_fault_fx_storage_and_call_are_aligned_for_every_entry_rsp() {
        assert_eq!(PAGE_FAULT_FX_BYTES, 512);
        assert_eq!(PAGE_FAULT_GPR_BYTES, 80);
        for residue in 0..16 {
            let hardware_error_rsp = 0x10000 + residue;
            let saved_gpr_rsp = hardware_error_rsp - PAGE_FAULT_GPR_BYTES;
            let fx_rsp = (saved_gpr_rsp & !15) - PAGE_FAULT_FX_BYTES;
            assert_eq!(fx_rsp % 16, 0);
            assert!(fx_rsp + PAGE_FAULT_FX_BYTES <= saved_gpr_rsp);
            assert!(saved_gpr_rsp - (fx_rsp + PAGE_FAULT_FX_BYTES) < 16);
            // RBX anchors the GPR stack, independent of the alignment padding.
            assert_eq!(saved_gpr_rsp + PAGE_FAULT_GPR_BYTES, hardware_error_rsp);
            assert_eq!(
                saved_gpr_rsp + PAGE_FAULT_GPR_BYTES + 8,
                hardware_error_rsp + 8
            );
        }
    }
}
