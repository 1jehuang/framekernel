#![no_std]
#![no_main]

use core::ffi::c_void;
use core::panic::PanicInfo;
use hal::kprintln;

#[unsafe(no_mangle)]
pub extern "efiapi" fn efi_main(_image_handle: *mut c_void, _system_table: *mut c_void) -> usize {
    kernel::kmain()
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    kprintln!("[rust-kernel] PANIC: {info}");
    hal::exit_qemu(0x11)
}
