//! Verus crate root for `crates/hal/src/ipi_bucket.rs` (VerusSync, included by path) against the Verus world of `sync`. Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/sync_verus.rs"]
pub mod sync;
#[path = "../src/ipi_charge.rs"]
pub mod ipi_charge;
#[path = "../src/ipi_bucket.rs"]
pub mod ipi_bucket;

fn main() {}
