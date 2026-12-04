//! Verus crate root for `crates/hal/src/privilege.rs` (production Ring 3
//! privilege-transition policy, included by path, never copied). `uaccess`
//! is bound to `pt_core.rs`, the production file that defines the
//! `USER_MAX` that `uaccess` re-exports. Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/privilege.rs"]
pub mod privilege;
#[path = "../src/pt_core.rs"]
pub mod uaccess;

fn main() {}
