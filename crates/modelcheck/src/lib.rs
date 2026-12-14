//! Host-only model checking of production `hal` concurrency code.
//!
//! Each "world" module defines a `sync` shim (the checker's atomics) and
//! path-includes the production source files, which name their atomics only
//! through `super::sync`. Nothing here is a copy of kernel code.
//!
//! * [`loom_world`]: exhaustive (bounded-preemption) C11 weak-memory checking
//!   with Loom. Used for small state spaces: `SpinLock`, the TLB
//!   publish/ack handshake, the per-CPU root set.
//! * [`shuttle_world`]: randomized/PCT schedule exploration with Shuttle for
//!   larger state spaces: multi-initiator shootdowns with the initiator lock.

/// `runq.rs` calls `crate::cpu_acct::charge_step` (Verus items are cfg-gated).
#[path = "../../kernel/src/cpu_acct.rs"]
pub mod cpu_acct;
pub mod kernel_freeze;
pub mod kernel_futex;
pub mod kernel_idle_kick;
pub mod kernel_lease;
#[cfg(test)]
mod kernel_lease_signals;
#[cfg(test)]
mod kernel_tick_kill;
#[cfg(test)]
#[allow(dead_code, unexpected_cfgs)]
#[path = "../../kernel/src/linux_abi/tasks/root_drain.rs"]
mod root_drain;
pub mod kernel_objledger;
pub mod kernel_poll_keyed;
pub mod kernel_runq;
pub mod kernel_sigmail;
pub mod loom_world;
/// `obj_ledger.rs` commits `crate::quota_step::charge_step` per CAS.
#[path = "../../kernel/src/quota_step.rs"]
pub mod quota_step;
pub mod shuttle_world;
/// `runq.rs` embeds the Verus-proved wake ring.
#[path = "../../kernel/src/wake_ring.rs"]
pub mod wake_ring;

extern crate alloc;

/// `ipi_bucket` names the Verus-proved token arithmetic as `crate::ipi_charge`.
pub use hal::ipi_charge;
/// `tlb_protocol` names the Verus-proved prune plan as `crate::rootset_plan`.
pub use hal::rootset_plan;
/// ... and the Verus-proved ack predicate as `crate::tlb_ack`.
pub use hal::tlb_ack;

/// One process-wide lock for every Shuttle model. Shuttle's panic handling
/// is process-global, so a model run concurrently with a mutant test (which
/// panics on purpose) can be reported as failed; the production statics the
/// models share (`runq::WAKE_SEQ`) need it too. Take it for the whole check.
pub fn shuttle_serial() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// Schedule budget for the host verification binaries. A configuration error
/// must fail the binary, not satisfy a mutation test marked `should_panic`.
pub fn shuttle_iterations() -> usize {
    let value = match std::env::var("MODELCHECK_ITERS") {
        Err(std::env::VarError::NotPresent) => return 2000,
        Ok(raw) => raw.parse::<std::num::NonZeroUsize>().ok(),
        Err(_) => None,
    };
    value
        .unwrap_or_else(|| {
            eprintln!("MODELCHECK_ITERS must be a positive schedule count");
            std::process::exit(2)
        })
        .get()
}

#[cfg(test)]
mod schedule_budget_tests {
    #[test]
    fn budget_in_child_process() {
        if let Ok(want) = std::env::var("RK_TEST_EXPECT_SCHEDULE_COUNT") {
            assert_eq!(super::shuttle_iterations(), want.parse::<usize>().unwrap());
            return;
        }
        for (input, want, rc) in [
            (None, 2000, 0),
            (Some("7"), 7, 0),
            (Some("0"), 0, 2),
            (Some("many"), 0, 2),
            (Some(""), 0, 2),
        ] {
            let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
            cmd.args(["--exact", "schedule_budget_tests::budget_in_child_process"])
                .env_remove("MODELCHECK_ITERS")
                .env("RK_TEST_EXPECT_SCHEDULE_COUNT", want.to_string());
            if let Some(v) = input {
                cmd.env("MODELCHECK_ITERS", v);
            }
            assert_eq!(cmd.output().unwrap().status.code(), Some(rc), "{input:?}");
        }
    }
}
