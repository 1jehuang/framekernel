//! Verus crate root for `crates/hal/src/fork_plan.rs` (production fork CoW
//! and teardown decisions, included by path). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/fork_plan.rs"]
pub mod fork_plan;

fn main() {}
