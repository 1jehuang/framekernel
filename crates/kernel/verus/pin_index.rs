//! Verus crate root for `crates/kernel/src/pin_index.rs` (the production
//! module, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]
extern crate alloc;

#[path = "../src/pin_index.rs"]
pub mod pin_index;

fn main() {}
