//! Verus crate root for `crates/hal/src/highhalf_plan.rs` (production high-half
//! relocation arithmetic, included by path, never copied).
//! Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/highhalf_plan.rs"]
pub mod highhalf_plan;

fn main() {}
