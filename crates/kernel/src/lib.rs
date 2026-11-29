#![no_std]
#![forbid(unsafe_code)]

use hal::kprintln;

/// Main entry point for the safe Rust core kernel.
pub fn kmain() -> ! {
    hal::init();
    kprintln!("[rust-kernel] boot ok (framekernel, safe core)");
    kprintln!("[rust-kernel] milestone M0: UEFI -> HAL -> safe kernel -> COM1 serial");
    kprintln!("[rust-kernel] exiting QEMU cleanly");
    hal::exit_qemu(0x10)
}
