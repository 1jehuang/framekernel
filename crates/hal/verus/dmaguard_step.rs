//! Verus crate root for `crates/hal/src/dmaguard_step.rs` (production DMA/user
//! exclusivity tag steps, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/dmaguard_step.rs"]
pub mod dmaguard_step;

fn main() {}
