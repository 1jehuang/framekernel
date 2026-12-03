#![cfg_attr(target_os = "uefi", no_std)]
#![cfg_attr(target_os = "uefi", no_main)]

// The boot image only exists for the bare-metal target. On the host this
// is an empty binary, so `cargo check --workspace` works.
#[cfg(target_os = "uefi")]
mod boot;

#[cfg(not(target_os = "uefi"))]
fn main() {}
