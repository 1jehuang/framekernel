//! Verus crate root for `crates/hal/src/lapic_plan.rs` (production LAPIC access
//! decisions, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/lapic_plan.rs"]
pub mod lapic_plan;

fn main() {}
