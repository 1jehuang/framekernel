//! Verus crate root for `crates/hal/src/cow_ledger_model.rs` (fork CoW
//! reference ledger and teardown walker over the production decisions of
//! `fork_plan`, `cowref_step` and `pt_share`, all included by path).
//! Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/cow_ledger_model.rs"]
pub mod cow_ledger_model;
#[path = "../src/cowref_step.rs"]
pub mod cowref_step;
#[path = "../src/fork_plan.rs"]
pub mod fork_plan;
#[path = "../src/pt_share.rs"]
pub mod pt_share;

fn main() {}
