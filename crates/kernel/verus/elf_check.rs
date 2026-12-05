//! Verus crate root for `crates/kernel/src/elf_check.rs` (the production
//! module, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/elf_check.rs"]
pub mod elf_check;

fn main() {}
