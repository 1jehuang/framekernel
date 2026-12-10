//! Verus crate root for `crates/hal/src/rootset_note.rs` (with the production
//! `rootset_plan.rs`, both included by path). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/rootset_plan.rs"]
pub mod rootset_plan;
#[path = "../src/rootset_note.rs"]
pub mod rootset_note;

fn main() {}
