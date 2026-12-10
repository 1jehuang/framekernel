//! Verus crate root for `crates/kernel/src/ino_names.rs` (with its
//! dependency `by_path.rs`; production modules included by path, never
//! copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]
extern crate alloc;

#[path = "../src/by_path.rs"]
pub mod by_path;
#[path = "../src/ino_names.rs"]
pub mod ino_names;

fn main() {}
