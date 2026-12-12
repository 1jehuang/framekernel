//! Verus crate root for `crates/kernel/src/cpu_acct.rs` (the production
//! module, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/cpu_acct.rs"]
pub mod cpu_acct;

fn main() {}

use vstd::prelude::*;

verus! {
// A delayed usage sample cannot redistribute time between user and system,
// even if its independently sampled system counter is newer.
fn stale_read_preserves_split(
    last: &mut [(u64, u64)], d: usize, usage: u64, sys: u64, stale: u64, other_sys: u64,
)
    requires stale <= usage,
{
    let first = cpu_acct::stat_step_at(last, d, usage, sys);
    let ghost after_first = last@;
    let second = cpu_acct::stat_step_at(last, d, stale, other_sys);
    assert(second == first);
    assert(last@ =~= after_first);
}
} // verus!
