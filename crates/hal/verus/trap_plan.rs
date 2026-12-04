//! Verus crate root for `crates/hal/src/trap_plan.rs` (production IDT gate and TSS
//! descriptor encodings, included by path, never copied).
//! Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/trap_plan.rs"]
pub mod trap_plan;

fn main() {}
