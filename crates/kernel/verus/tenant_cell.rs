//! Verus crate root for `crates/kernel/src/tenant_cell.rs` (VerusSync, included by path) against the Verus world of `hal::sync`. Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../../hal/src/sync_verus.rs"]
pub mod ledger_sync;
#[path = "../src/tenant_cell.rs"]
pub mod tenant_cell;

fn main() {}
