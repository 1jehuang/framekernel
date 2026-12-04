//! Verus crate root for `crates/kernel/src/cgroup_members.rs` (the
//! production module, included by path, never copied). Run:
//! scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/cgroup_members.rs"]
pub mod cgroup_members;

fn main() {}
