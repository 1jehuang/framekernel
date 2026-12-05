//! Verus crate root for `crates/kernel/src/overlay_move.rs` (the production
//! module, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/overlay_move.rs"]
pub mod overlay_move;

fn main() {}
