//! Verus crate root for `crates/hal/src/protect_plan.rs` (the production
//! mprotect leaf decision) with the production `pt_core` it builds on, both
//! included by path, never copied. Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/pt_core.rs"]
pub mod pt_core;
#[path = "../src/protect_plan.rs"]
pub mod protect_plan;

fn main() {}
