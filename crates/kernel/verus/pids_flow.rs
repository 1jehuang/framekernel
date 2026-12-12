//! Verus crate root for `crates/kernel/src/pids_flow.rs` (the production
//! module, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/pids_flow.rs"]
pub mod pids_flow;

fn main() {}
