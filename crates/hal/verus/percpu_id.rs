//! Verus crate root for `crates/hal/src/percpu_id.rs` (production CPU-identity logic,
//! included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/percpu_id.rs"]
pub mod percpu_id;

fn main() {}
