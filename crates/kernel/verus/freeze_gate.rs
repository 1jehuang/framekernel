//! Verus crate root for `crates/kernel/src/freeze_gate.rs` (the production
//! module, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

extern crate alloc;

#[path = "../src/freeze_gate.rs"]
pub mod freeze_gate;

fn main() {}
