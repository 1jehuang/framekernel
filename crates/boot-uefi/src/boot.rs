#[path = "uefi.rs"]
mod uefi;

use core::ffi::c_void;
use core::panic::PanicInfo;
use hal::kprintln;

// The linked handoff checker validates a full 4096-byte window at RDI.
const _: () = assert!(core::mem::size_of::<hal::boot::BootInfo>() <= 4096);
const _: () = assert!(core::mem::align_of::<hal::boot::BootInfo>() <= 8);

#[unsafe(no_mangle)]
pub extern "efiapi" fn efi_main(image_handle: *mut c_void, system_table: *mut c_void) -> usize {
    // SAFETY: first code to run; no static has been written, the firmware
    // identity map covers the image and stack, and no AP is running.
    unsafe { hal::highhalf::enter(efi_main_high, image_handle as usize, system_table as usize) }
}

/// `efi_main`, continued on the kernel-half alias of the image and stack.
extern "sysv64" fn efi_main_high(image_handle: usize, system_table: usize) -> ! {
    hal::boottime::handoff();
    let (image_handle, system_table) = (image_handle as *mut c_void, system_table as *mut c_void);
    hal::init();
    hal::boottime::mark(hal::boottime::Phase::HalInit);
    let (base, size) = hal::highhalf::image();
    if !hal::highhalf::running_high() || base < hal::phys::DIRECT_MAP_BASE {
        kprintln!("[rust-kernel] FATAL: kernel not running from its kernel-half alias");
        hal::exit_qemu(0x11)
    }
    kprintln!("[rust-kernel] high half: image at {base:#x} ({size:#x} bytes)");

    // SAFETY: Called once at UEFI entry with firmware-provided handles while boot services are live.
    let boot_info =
        match unsafe { uefi::exit_boot_services_and_collect_info(image_handle, system_table) } {
            Ok(info) => info,
            Err(msg) => {
                kprintln!("[rust-kernel] UEFI handoff failed: {msg}");
                hal::exit_qemu(0x11)
            }
        };
    hal::boottime::mark(hal::boottime::Phase::ExitBootServices);
    kprintln!("[rust-kernel] snapshot host key: {:?}", boot_info.host_key);
    kprintln!(
        "[rust-kernel] tenant memory quota: {:?}",
        boot_info.mem_quota
    );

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
