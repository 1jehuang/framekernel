//! Verus crate root for `crates/hal/src/acpi_root.rs` (production RSDP/RSDT/XSDT
//! parser, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/acpi_root.rs"]
pub mod acpi_root;

fn main() {}
