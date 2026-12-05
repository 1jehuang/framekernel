//! Verus crate root for `crates/hal/src/spinlock_plan.rs` (production
//! SpinLock protocol, included by path, never copied).
//! Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/spinlock_plan.rs"]
pub mod spinlock_plan;

fn main() {}
