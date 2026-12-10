//! Verus crate root for `crates/kernel/src/lease_step.rs` (the production
//! module, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/lease_step.rs"]
pub mod lease_step;

fn main() {}
