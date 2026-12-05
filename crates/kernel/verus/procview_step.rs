//! Verus crate root for `crates/kernel/src/procview_step.rs` (the production
//! module, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/procview_step.rs"]
pub mod procview_step;

fn main() {}
