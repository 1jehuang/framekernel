//! Verus crate root for `crates/hal/src/rng_plan.rs` (production RDRAND
//! retry/accept decisions, included by path, never copied).
//! Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/rng_plan.rs"]
pub mod rng_plan;

fn main() {}
