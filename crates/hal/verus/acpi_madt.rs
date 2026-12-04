//! Verus crate root for `crates/hal/src/acpi_madt.rs` (production MADT
//! parser, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/acpi_madt.rs"]
pub mod acpi_madt;

fn main() {}
