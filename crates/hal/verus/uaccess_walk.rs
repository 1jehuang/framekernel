//! Verus crate root for `crates/hal/src/uaccess_walk.rs` (production usercopy
//! permission-walk level, included by path with the `pt_share` link
//! predicate it calls, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/pt_share.rs"]
pub mod pt_share;
#[path = "../src/uaccess_walk.rs"]
pub mod uaccess_walk;

fn main() {}
