//! Verus crate root for `crates/hal/src/usercopy_remap.rs` (included by path). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/usercopy_remap.rs"]
pub mod usercopy_remap;
#[path = "../src/tlb_pin.rs"]
pub mod tlb_pin;

fn main() {}
