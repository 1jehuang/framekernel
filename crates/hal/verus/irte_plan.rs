//! Verus crate root for `crates/hal/src/irte_plan.rs` (production interrupt
//! remapping isolation plan, included by path, never copied).
//! Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/irte_plan.rs"]
pub mod irte_plan;

fn main() {}
