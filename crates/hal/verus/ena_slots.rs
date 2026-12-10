//! Verus crate root for `crates/hal/src/ena_slots.rs` (production ENA ring and
//! doorbell geometry, included by path, never copied).
//! Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/dev_retire.rs"]
pub mod dev_retire;
#[path = "../src/ena_slots.rs"]
pub mod ena_slots;

fn main() {}
