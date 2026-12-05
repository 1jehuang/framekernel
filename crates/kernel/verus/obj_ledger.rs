//! Verus crate root for `crates/kernel/src/obj_ledger.rs` (VerusSync, included by path) against the Verus world of `hal::sync`. Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../../hal/src/sync_verus.rs"]
pub mod ledger_sync;
#[path = "../src/quota_step.rs"]
pub mod quota_step;
#[path = "../src/obj_ledger.rs"]
pub mod obj_ledger;

fn main() {}
