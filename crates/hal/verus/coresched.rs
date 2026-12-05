//! Verus crate root for `crates/hal/src/coresched.rs` (included by path),
//! with the production barrier policy it composes with. Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/coresched.rs"]
pub mod coresched;
#[path = "../src/mitigation_policy.rs"]
pub mod mitigation_policy;

fn main() {}
