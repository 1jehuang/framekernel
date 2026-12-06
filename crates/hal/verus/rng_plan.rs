//! Verus crate root for `crates/hal/src/rng_plan.rs` (production RDRAND
//! request loop, counted source effects and retry/accept decisions, included by path).
//! Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/rng_plan.rs"]
pub mod rng_plan;

fn main() {}
