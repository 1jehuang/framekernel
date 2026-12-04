//! Verus crate root for `crates/hal/src/context_slot.rs` (production context
//! return-slot placement, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/context_slot.rs"]
pub mod context_slot;

fn main() {}
