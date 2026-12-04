//! Verus crate root for `crates/hal/src/mitigation_policy.rs` (production
//! cross-tenant barrier policy, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/mitigation_policy.rs"]
pub mod mitigation_policy;

fn main() {}
