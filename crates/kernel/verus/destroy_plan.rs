//! Verus crate root for `crates/kernel/src/destroy_plan.rs` (the production
//! module, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/destroy_plan.rs"]
pub mod destroy_plan;

fn main() {}
