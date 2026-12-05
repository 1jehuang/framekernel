//! Ring 3 return-root invariant for kernel handlers (closes the `tasks.rs`
//! gap of the "Ring 3 dispatch through `ring3_gate`" row).
//!
//! Kernel handlers (`tasks.rs` scheduler, fork, exec, teardown, shm zap,
//! futex) switch CR3 with raw `paging::switch_pml4` while in Ring 0. Ring 3
//! is then re-entered by the HAL in one of two ways:
//! - a `SwitchTask`/`Exit` action: the HAL loads the new root only through a
//!   `percpu::Gated` token (`ring3_gate`), or unwinds; or
//! - a plain `Return`/`SwitchThread`: `sysretq`/`iretq` on whatever CR3 is
//!   active, with no gate.
//!
//! The second case is only isolation-safe if the active root is exactly the
//! root the CPU entered the kernel on (that root was loaded behind the gate
//! for this tenant). The kernel's `handle_syscall` and `handle_page_fault`
//! sample the root on entry and apply [`fix_root`] on exit; the HAL's timer
//! preemption path (`syscall::preempt_user`) does the same around the
//! kernel preempt hook (a declined preemption, or a kill that falls back to
//! the trap frame, `iretq`s with no gate). So no raw switch inside any
//! handler or hook can leak into Ring 3. Verus (`crates/hal/verus/ring3_root.rs`)
//! proves, for all roots and any sequence of raw in-handler switches: after
//! the fix, a plain return resumes on the entry root, and a gated action is
//! left to the gate.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

/// CR3 after a sequence of raw in-handler switches (0 = none happened).
pub open spec fn after(entry: u64, switches: Seq<u64>) -> u64
    decreases switches.len(),
{
    if switches.len() == 0 { entry } else { switches.last() }
}

/// The root Ring 3 resumes on: the gate's root for a gated action, else
/// the active root after the fix.
pub open spec fn resumed_on(active: u64, fix: Option<u64>) -> u64 {
    match fix { Some(r) => r, None => active }
}

/// Any number of raw switches inside a handler, any roots: a plain return
/// resumes Ring 3 on exactly the entry root.
pub proof fn lemma_plain_return_on_entry_root(entry: u64, switches: Seq<u64>)
    ensures
        resumed_on(after(entry, switches), fix_root_spec(entry, after(entry, switches), false))
            == entry,
{
}

pub open spec fn fix_root_spec(entry: u64, active: u64, gated: bool) -> Option<u64> {
    if !gated && active != entry { Some(entry) } else { None }
}

} // verus!

/// Root to reload before returning to Ring 3, if any. `entry`: CR3 when the
/// handler was entered; `active`: CR3 now; `gated`: the action hands a root
/// to the HAL gate (`SwitchTask`) or never returns (`Exit`).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == fix_root_spec(entry, active, gated),
        !gated ==> resumed_on(active, r) == entry,
        gated ==> r.is_none(),
))]
pub const fn fix_root(entry: u64, active: u64, gated: bool) -> Option<u64> {
    if active != entry && !gated {
        Some(entry)
    } else {
        None
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;
    use core::sync::atomic::Ordering::Relaxed;

    /// Cost contract: O(1) pure decision on the ungated return path. Any
    /// roots: no barrier, no table/CR3 effect (the caller's single reload is
    /// `paging::switch_pml4`'s own contract), and a reload is requested only
    /// when a raw in-handler switch actually happened.
    #[kani::proof]
    fn cost_fix_root_pure_o1() {
        let (e, a, g): (u64, u64, bool) = (kani::any(), kani::any(), kani::any());
        let f0 = crate::mitigation::GHOST_BARRIERS.load(Relaxed);
        let r = fix_root(e, a, g);
        assert_eq!(crate::mitigation::GHOST_BARRIERS.load(Relaxed), f0);
        assert_eq!(r.is_some(), !g && a != e);
        if let Some(root) = r {
            assert_eq!(root, e);
        }
    }
}
