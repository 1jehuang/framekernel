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
    // Leave the firmware's unguarded stack: kmain runs on a static stack
    // with an unmapped guard page below it.
    let boot_info = park_boot_info(boot_info);
    hal::kstack::run_on_boot_stack(kmain_on_boot_stack, boot_info as *const _ as usize)
}

/// `BootInfo` must outlive the abandoned firmware stack frame.
fn park_boot_info(info: hal::boot::BootInfo) -> &'static hal::boot::BootInfo {
    static mut SLOT: core::mem::MaybeUninit<hal::boot::BootInfo> = core::mem::MaybeUninit::uninit();
    // SAFETY: called once on the BSP before any other code reads SLOT.
    unsafe { (*(&raw mut SLOT)).write(info) }
}

extern "sysv64" fn kmain_on_boot_stack(info: usize) -> ! {
    // SAFETY: `info` is the &'static BootInfo passed by efi_main above.
    kernel::kmain(unsafe { &*(info as *const hal::boot::BootInfo) })
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    kprintln!("[rust-kernel] PANIC: {info}");
    hal::exit_qemu(0x11)
}
