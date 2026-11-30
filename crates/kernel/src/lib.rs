#![no_std]
#![forbid(unsafe_code)]

use hal::{BootInfo, kprintln};

/// Main entry point for the safe Rust core kernel.
pub fn kmain(boot_info: &BootInfo) -> ! {
    kprintln!("[rust-kernel] boot ok (framekernel, safe core)");
    kprintln!(
        "[rust-kernel] UEFI ExitBootServices ok: {} usable regions, {} MiB usable RAM",
        boot_info.usable_region_count,
        boot_info.total_usable_bytes / (1024 * 1024),
    );
    match boot_info.rsdp_addr {
        Some(addr) => kprintln!("[rust-kernel] ACPI RSDP @ {addr:#x}"),
        None => kprintln!("[rust-kernel] ACPI RSDP: not found"),
    }

    assert!(
        boot_info.usable_region_count > 0,
        "expected usable RAM regions"
    );
    assert!(
        boot_info.total_usable_bytes >= 64 * 1024 * 1024,
        "expected >= 64 MiB usable RAM"
    );
    assert!(
        boot_info.rsdp_addr.is_some(),
        "expected ACPI RSDP from UEFI"
    );

    hal::trap::init();
    let bp_count = hal::trap::trigger_breakpoint_selftest();
    assert_eq!(bp_count, 1, "expected #BP handler to run once");

    kprintln!("[rust-kernel] M1a+M1b self-tests passed; exiting QEMU cleanly");
    hal::exit_qemu(0x10)
}
