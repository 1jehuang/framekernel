//! Verus crate root for `crates/kernel/src/link_charge.rs` (the production
//! module, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/link_charge.rs"]
pub mod link_charge;

fn main() {}
