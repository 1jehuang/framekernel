//! Verus crate root for `crates/hal/src/tlb_plan.rs` (production local TLB
//! flush selection, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/tlb_plan.rs"]
pub mod tlb_plan;

fn main() {}
