//! Legacy BIOS boot path: GRUB (i386-pc, MBR) loads this ELF via Multiboot2,
//! a 32-bit trampoline enters long mode with an identity map in PML4 slot 0
//! (matching the UEFI firmware identity-map contract), and `bios_main`
//! normalizes the Multiboot2 info into `hal::BootInfo` before `kernel::kmain`.
#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

// The boot image only exists for the bare-metal target. On the host this
// is an empty binary, so `cargo check --workspace` works.
#[cfg(target_os = "none")]
mod boot;

#[cfg(not(target_os = "none"))]
fn main() {}
