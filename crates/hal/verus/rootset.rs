//! Verus crate root for `crates/hal/src/rootset_plan.rs` (the production
//! module, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/rootset_plan.rs"]
pub mod rootset_plan;

fn main() {}
