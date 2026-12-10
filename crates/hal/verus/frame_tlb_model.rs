//! Verus crate root for `crates/hal/src/frame_tlb_model.rs` (included by path). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/tlb_retire.rs"]
pub mod tlb_retire;

#[path = "../src/frame_tlb_model.rs"]
pub mod frame_tlb_model;

fn main() {}
