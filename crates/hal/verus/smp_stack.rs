//! Verus crate root for `crates/hal/src/smp_stack.rs` (production AP stack-top
//! arithmetic, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/smp_stack.rs"]
pub mod smp_stack;

fn main() {}
