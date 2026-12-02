#![no_std]
#![no_main]

mod uefi;

use core::ffi::c_void;
use core::panic::PanicInfo;
use hal::kprintln;

#[unsafe(no_mangle)]
pub extern "efiapi" fn efi_main(image_handle: *mut c_void, system_table: *mut c_void) -> usize {
    hal::init();

    // SAFETY: Called once at UEFI entry with firmware-provided handles while boot services are live.
    let boot_info =
        match unsafe { uefi::exit_boot_services_and_collect_info(image_handle, system_table) } {
            Ok(info) => info,
            Err(msg) => {
                kprintln!("[rust-kernel] UEFI handoff failed: {msg}");
                hal::exit_qemu(0x11)
            }
        };

    hal::iommu::set_rsdp(boot_info.rsdp_addr.unwrap_or(0));
    if let Some(u) = hal::serial::probe_console(boot_info.rsdp_addr) {
        kprintln!(
            "[rust-kernel] MMIO console uart at {:#x} stride {}",
            u.base,
            u.stride
        );
    }
    kernel::kmain(&boot_info)
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    kprintln!("[rust-kernel] PANIC: {info}");
    hal::exit_qemu(0x11)
}
