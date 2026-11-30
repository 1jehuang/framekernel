#![cfg_attr(not(test), no_std)]

pub mod acpi;
pub mod boot;
pub mod context;
pub mod ena;
pub mod mitigation;
pub mod mm;
pub mod nvme;
pub mod paging;
pub mod pci;
pub mod proofs;
pub mod rng;
pub mod smp;
pub mod syscall;
pub mod trap;
pub mod uaccess;

pub use boot::{BootInfo, MAX_MEMORY_REGIONS, MemoryRegion, PAGE_SIZE};
use core::fmt;

/// Architecture-specific low-level hardware operations.
#[cfg(target_arch = "x86_64")]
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

    pub fn exit_qemu(code: u8) -> ! {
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

/// Initialize early hardware (serial console).
pub fn init() {
    arch::init_serial();
}

/// Write a string to the early serial console.
pub fn serial_write_str(s: &str) {
    for b in s.bytes() {
        if b == b'\n' {
            arch::write_serial_byte(b'\r');
        }
        arch::write_serial_byte(b);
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
