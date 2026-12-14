//! Hosted hardware rejection regression. A doctest links HAL as a dependency,
//! without `cfg(test)`, just as hosted kernel tests do.
//!
//! ```
//! # #[cfg(not(any(target_os = "uefi", target_os = "none")))] {
//! use hal::{mm, paging, uaccess};
//! let mut dst = [0xa5];
//! assert_eq!(uaccess::copy_from_user(uaccess::USER_MIN, &mut dst), Err(-14));
//! assert_eq!(dst, [0xa5]);
//! assert_eq!(uaccess::copy_to_user(uaccess::USER_MIN, &[1]), Err(-14));
//! assert_eq!(uaccess::copy_from_user(0, &mut []), Ok(()));
//! assert_eq!(uaccess::copy_to_user(u64::MAX, &[]), Ok(()));
//! // Frames are unforgeable outside `hal`; the hosted allocator issues none.
//! assert!(mm::alloc_frame().is_none());
//! assert_eq!(paging::translate(uaccess::USER_MIN), None);
//! assert_eq!(paging::unmap_4k(uaccess::USER_MIN), None);
//! assert_eq!(paging::create_user_pml4(), None);
//! assert_eq!(paging::clone_user_pml4(4096), None);
//! assert_eq!(paging::active_pml4(), 0);
//! paging::switch_pml4(4096);
//! hal::mitigation::cross_tenant_barrier(hal::mitigation::CpuMitigationCaps {
//!     ibpb: true, md_clear: true, pcid: true, l1d_flush: true, arch_caps: 0,
//! });
//! assert_eq!(hal::smp::start_aps(0xfee0_0000, &[0, 1]), 1);
//! hal::init();
//! hal::serial_write_str("hosted logging must not access I/O ports\n");
//! # }
//! ```
#![cfg_attr(not(test), no_std)]

pub mod acpi;
pub mod boot;
pub mod boottime;
pub(crate) mod charge_domain;
pub mod context;
pub mod coresched;
pub mod cost;
pub mod cost_profile;
#[cfg(any(kani, test))]
mod cow_fork_race;
pub mod cowref;
pub mod cowref_step;
pub mod debugreg;
pub mod dev_retire;
pub mod dma_isolation;
pub(crate) mod dma_pins;
pub mod dma_ledger;
pub mod dmaguard;
pub mod dmaguard_step;
pub mod dmar;
pub mod e1000;
pub mod ena;
pub mod form_handback;
pub mod form_leaf;
pub(crate) mod frame_bitmap;
pub(crate) mod frame_bump;
pub(crate) mod frame_charge;
pub(crate) mod frame_scrub;
pub(crate) mod frame_stack;
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
mod heap_guard_selftest;
pub mod highhalf;
pub mod hwcap;
pub mod idle_timer;
#[cfg_attr(
    not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))),
    allow(dead_code)
)]
pub mod iommu;
pub mod ipi_bucket;
pub mod ipi_charge;
pub mod ipi_quota;
pub mod ivrs;
pub(crate) mod kpti_plan;
#[cfg_attr(
    not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))),
    allow(dead_code)
)]
pub mod kstack;
pub mod lapic;
pub mod memtype;
pub mod mitigation;
pub mod mitigation_policy;
pub mod mm;
pub mod mm_plan;
pub mod nospec;
pub mod nvme;
#[cfg(any(target_os = "none", target_os = "uefi"))]
mod nvme_claim;
pub mod pagebuf;
pub mod pagebuf_view;
pub mod paging;
#[cfg_attr(
    not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))),
    allow(dead_code)
)]
pub mod pci;
pub mod pcid_reuse;
pub mod percpu;
pub mod percpu_id;
pub mod phys;
pub mod privilege;
pub mod proofs;
pub mod pt_share;
pub mod pte_leaf;
pub mod ring3_root;
#[cfg_attr(
    not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))),
    allow(dead_code)
)]
pub mod rng;
pub mod rng_plan;
pub mod rootset_plan;
pub mod rtc;
pub mod serial;
#[cfg_attr(
    not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))),
    allow(dead_code)
)]
mod shared_refs;
#[cfg_attr(
    not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))),
    allow(dead_code)
)]
pub mod smp;
pub mod spinlock;
pub mod sync;
pub mod syscall;
pub mod syscall_msr;
pub mod tlb;
pub mod tlb_ack;
pub mod tlb_pin;
pub mod tlb_plan;
pub(crate) mod tlb_retire;
#[cfg_attr(
    not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))),
    allow(dead_code)
)]
pub mod trap;
pub mod uaccess;
pub mod uaccess_walk;
pub mod uart_tx;
/// SMAP/result model of the usercopy wrappers; Verus root and asm-text tests only.
#[cfg(test)]
mod usercopy_ac;
pub mod xstate;
pub mod xstate_plan;

pub use boot::{BootInfo, MAX_MEMORY_REGIONS, MemoryRegion, PAGE_SIZE};
use core::fmt;

/// Architecture-specific low-level hardware operations.
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
mod arch {
    use core::arch::asm;

    const COM1: u16 = 0x3F8;
    const QEMU_DEBUG_EXIT: u16 = 0xF4;

    #[inline]
    unsafe fn outb(port: u16, val: u8) {
        // SAFETY: Caller guarantees `port` is a valid x86_64 I/O port for this device.
        unsafe {
            asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
        }
    }

    #[inline]
    unsafe fn inb(port: u16) -> u8 {
        let val: u8;
        // SAFETY: Caller guarantees `port` is a valid x86_64 I/O port for this device.
        unsafe {
            asm!("in al, dx", out("al") val, in("dx") port, options(nomem, nostack, preserves_flags));
        }
        val
    }

    pub fn init_serial() {
        // SAFETY: Standard PC/QEMU COM1 UART 16550 register ports (0x3F8..=0x3FC).
        unsafe {
            outb(COM1 + 1, 0x00); // Disable interrupts
            outb(COM1 + 3, 0x80); // Enable DLAB
            outb(COM1 + 0, 0x03); // 38400 baud (divisor = 3)
            outb(COM1 + 1, 0x00);
            outb(COM1 + 3, 0x03); // 8 bits, no parity, one stop bit
            outb(COM1 + 2, 0xC7); // Enable FIFO, clear them, 14-byte threshold
            outb(COM1 + 4, 0x0B); // IRQs enabled, RTS/DSR set
        }
    }

    pub fn write_serial_byte(byte: u8) {
        // SAFETY: COM1 line status (0x3FD) and transmit holding register (0x3F8) are standard 16550 ports.
        unsafe {
            while (inb(COM1 + 5) & 0x20) == 0 {
                core::hint::spin_loop();
            }
            outb(COM1, byte);
        }
    }

    /// Write `bytes` (with `\n` -> `\r\n`), polling LSR.THRE once per FIFO
    /// fill instead of once per byte: THRE set means the TX FIFO is empty,
    /// so 16 bytes fit. Halves the port I/O (each a VM exit under KVM).
    /// Caller must be the only COM1 transmitter (see `serial_write_str`).
    pub fn write_serial_batched(bytes: &[u8]) {
        struct Com1;
        impl crate::uart_tx::Sink for Com1 {
            #[inline]
            fn put(&mut self, poll: bool, byte: u8) {
                // SAFETY: early COM1 uses the standard 16550 LSR and THR ports.
                unsafe {
                    if poll {
                        while (inb(COM1 + 5) & 0x20) == 0 {
                            core::hint::spin_loop();
                        }
                    }
                    outb(COM1, byte);
                }
            }
        }
        crate::uart_tx::send(&mut Com1, bytes);
    }

    pub fn exit_qemu(code: u8) -> ! {
        crate::boottime::report();
        // SAFETY: Port 0xF4 is QEMU's `isa-debug-exit` port when configured with iobase=0xf4.
        unsafe {
            outb(QEMU_DEBUG_EXIT, code);
        }
        hlt_loop()
    }

    pub fn hlt_loop() -> ! {
        loop {
            // SAFETY: Executing `hlt` in ring 0 safely idles the CPU until the next interrupt.
            unsafe {
                asm!("hlt", options(nomem, nostack, preserves_flags));
            }
        }
    }
}

// Hosted builds cannot access I/O ports or halt the CPU. Keep logging inert.
#[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
mod arch {
    pub fn init_serial() {}
    pub fn write_serial_byte(_byte: u8) {}
    pub fn write_serial_batched(_bytes: &[u8]) {}
    pub fn exit_qemu(_code: u8) -> ! {
        panic!("QEMU exit is unavailable on hosted targets")
    }
    pub fn hlt_loop() -> ! {
        panic!("CPU halt is unavailable on hosted targets")
    }
}

/// Initialize early hardware (serial console).
pub fn init() {
    arch::init_serial();
    #[cfg(form_leaf_linked)]
    form_handback::probe();
}

static SERIAL_TX: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Write a string to the early serial console.
pub fn serial_write_str(s: &str) {
    // Exclusive COM1 transmitter: the FIFO-batched path may only count on
    // 16 free slots if nobody else writes THR meanwhile. Bounded wait so a
    // panic/NMI that interrupted a holder still prints (per-byte, polled).
    let mut owned = false;
    for _ in 0..(1u32 << 22) {
        if SERIAL_TX
            .compare_exchange_weak(
                false,
                true,
                core::sync::atomic::Ordering::Acquire,
                core::sync::atomic::Ordering::Relaxed,
            )
            .is_ok()
        {
            owned = true;
            break;
        }
        core::hint::spin_loop();
    }
    if owned {
        arch::write_serial_batched(s.as_bytes());
        SERIAL_TX.store(false, core::sync::atomic::Ordering::Release);
    } else {
        for b in s.bytes() {
            if b == b'\n' {
                arch::write_serial_byte(b'\r');
            }
            arch::write_serial_byte(b);
        }
    }
    for b in s.bytes() {
        if b == b'\n' {
            serial::mirror_byte(b'\r');
        }
        serial::mirror_byte(b);
    }
}

/// Exit QEMU via `isa-debug-exit` (QEMU exits with `(code << 1) | 1`).
pub fn exit_qemu(code: u8) -> ! {
    arch::exit_qemu(code)
}

/// Halt the CPU forever.
pub fn hlt_loop() -> ! {
    arch::hlt_loop()
}

pub struct SerialWriter;

impl fmt::Write for SerialWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        serial_write_str(s);
        Ok(())
    }
}

#[macro_export]
macro_rules! kprintln {
    () => ($crate::serial_write_str("\n"));
    ($($arg:tt)*) => {{
        use core::fmt::Write as _;
        let _ = core::writeln!($crate::SerialWriter, $($arg)*);
    }};
}
