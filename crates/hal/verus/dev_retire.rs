//! Verus crate root for `crates/hal/src/dev_retire.rs` (production device
//! retirement state machine, included by path, never copied).
//! Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/dev_retire.rs"]
pub mod dev_retire;

fn main() {}
