//! Verus crate root for `crates/hal/src/switch_fence.rs` (production
//! cross-tenant barrier issue glue, included by path with the policy it
//! issues, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/mitigation_policy.rs"]
pub mod mitigation_policy;
#[path = "../src/switch_fence.rs"]
pub mod switch_fence;

fn main() {}
