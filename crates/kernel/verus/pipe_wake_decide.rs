//! Verus crate root for `crates/kernel/src/linux_abi/pipe_wake/decide.rs`
//! with the production `wake_ring` specs it composes with (both included by
//! path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

extern crate alloc;

#[path = "../src/linux_abi/pipe_wake/decide.rs"]
pub mod decide;
#[path = "../src/wake_ring.rs"]
pub mod wake_ring;

fn main() {}
