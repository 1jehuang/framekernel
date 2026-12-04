//! Verus crate root for `crates/hal/src/syscall_msr.rs` (production SYSCALL MSR spec,
//! included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/syscall_msr.rs"]
pub mod syscall_msr;

fn main() {}
