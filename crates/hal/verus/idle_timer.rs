//! Verus crate root for `crates/hal/src/idle_timer.rs` (production tickless idle plan,
//! included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/idle_timer.rs"]
pub mod idle_timer;

fn main() {}
