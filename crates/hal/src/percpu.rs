//! CPU-local state for SMP user execution (P0.5).
//!
//! Interface agreed with the scheduler (guppy): the kernel never handles raw
//! stack addresses or GS bases; it sees CPU indices, a need-resched flag, the
//! tenant currently loaded on each CPU, a resched IPI, and an AP idle hook.
//!
//! CPU identity comes from IA32_TSC_AUX (RDTSCP), programmed to the CPU index
//! at bring-up, falling back to an APIC-id lookup. TSC_AUX is Ring 3 readable
//! by design (Linux `getcpu` uses it); it holds only the index.
//!
//! Ring 3 entry on APs is gated by `allow_ap_entry`. Closed (boot default),
//! APs keep SYSCALL off and `enter_user_mode` refuses them. Once opened, each
//! AP arms its SYSCALL MSRs on its next wakeup (per-CPU stack, GS slot, TSS
//! and IST were set up at bring-up), then runs the scheduler idle hook.

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

pub use crate::tlb::MAX_CPUS;

/// Resched IPI vector (after the TLB 0xF2 and device 0xF3 vectors).
pub const RESCHED_VECTOR: u8 = 0xF4;

/// No tenant loaded (kernel-only / idle).
pub const NO_TENANT: u64 = 0;

static NEED_RESCHED: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];
static TENANT: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(NO_TENANT) }; MAX_CPUS];
static RESCHED_IPIS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// Index each CPU reported for itself after programming its identity.
static SELF_ID: [AtomicUsize; MAX_CPUS] = [const { AtomicUsize::new(usize::MAX) }; MAX_CPUS];
static AP_ENTRY_ALLOWED: AtomicBool = AtomicBool::new(false);
static AP_IDLE_HOOK: AtomicUsize = AtomicUsize::new(0);
static RDTSCP: AtomicBool = AtomicBool::new(false);

/// Index of the calling CPU (BSP = 0), always `< MAX_CPUS`.
#[inline]
pub fn cpu_id() -> usize {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    if RDTSCP.load(Ordering::Relaxed) {
        let aux: u32;
        // SAFETY: RDTSCP is supported (checked at init); it only reads the TSC
        // and IA32_TSC_AUX into registers.
        unsafe {
            core::arch::asm!("rdtscp", out("eax") _, out("edx") _, out("ecx") aux,
                options(nomem, nostack, preserves_flags));
        }
        return (aux as usize).min(MAX_CPUS - 1);
    }
    crate::tlb::current_index().min(MAX_CPUS - 1)
}

/// CPUs online (BSP + started APs).
pub fn online() -> usize {
    crate::smp::online_cpu_count() as usize
}

/// Program the calling CPU's identity. Call once per CPU at bring-up.
pub fn init_cpu(index: usize, bsp: bool) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        if bsp {
            // CPUID 0x8000_0001 EDX bit 27: RDTSCP / IA32_TSC_AUX.
            let ext = core::arch::x86_64::__cpuid(0x8000_0001);
            RDTSCP.store(ext.edx & (1 << 27) != 0, Ordering::Release);
        }
        if RDTSCP.load(Ordering::Acquire) {
            // SAFETY: Ring 0; IA32_TSC_AUX exists when RDTSCP is supported and
            // accepts any 32-bit value.
            unsafe {
                core::arch::asm!("wrmsr", in("ecx") 0xC000_0103u32, in("eax") index as u32,
                    in("edx") 0u32, options(nomem, nostack, preserves_flags));
            }
        }
    }
    let _ = bsp;
    if index < MAX_CPUS {
        SELF_ID[index].store(cpu_id(), Ordering::Release);
    }
}

/// True iff every online CPU reported its own index from `cpu_id()`.
pub fn identities_consistent() -> bool {
    (0..online().min(MAX_CPUS)).all(|c| SELF_ID[c].load(Ordering::Acquire) == c)
}

/// Request a reschedule on `cpu` (local flag only; see `send_resched_ipi`).
pub fn need_resched_set(cpu: usize) {
    if cpu < MAX_CPUS {
        NEED_RESCHED[cpu].store(true, Ordering::Release);
    }
}

/// Consume the calling CPU's need-resched flag.
pub fn need_resched_take() -> bool {
    NEED_RESCHED[cpu_id()].swap(false, Ordering::AcqRel)
}

/// Tenant whose state is loaded on `cpu` (for core scheduling / IBPB).
pub fn current_tenant(cpu: usize) -> u64 {
    TENANT
        .get(cpu)
        .map_or(NO_TENANT, |t| t.load(Ordering::Acquire))
}

/// Record the tenant now loaded on the calling CPU; returns the previous one
/// so the return path can issue a barrier when it changes.
pub fn set_current_tenant(id: u64) -> u64 {
    TENANT[cpu_id()].swap(id, Ordering::AcqRel)
}

/// Resched IPIs handled by `cpu`.
pub fn resched_ipis(cpu: usize) -> u64 {
    RESCHED_IPIS
        .get(cpu)
        .map_or(0, |n| n.load(Ordering::Acquire))
}

/// Resched IPI body (runs on the target CPU, interrupts off): set the flag
/// and EOI. Never switches context itself.
pub(crate) extern "sysv64" fn handle_resched_ipi() {
    let me = cpu_id();
    NEED_RESCHED[me].store(true, Ordering::Release);
    RESCHED_IPIS[me].fetch_add(1, Ordering::AcqRel);
    crate::lapic::eoi();
}

/// Send the resched IPI to `cpu` (no-op for an offline or out-of-range CPU).
pub fn send_resched_ipi(cpu: usize) {
    if cpu < online() {
        crate::tlb::send_vector(cpu, RESCHED_VECTOR);
    }
}

/// Scheduler hook an AP runs after each wakeup once AP entry is allowed.
pub fn set_ap_idle_hook(hook: fn()) {
    AP_IDLE_HOOK.store(hook as usize, Ordering::Release);
}

/// Lift the BSP-only Ring 3 entry gate and kick every AP so it arms
/// SYSCALL. Returns whether the gate is open (false on a host build).
pub fn allow_ap_entry() -> bool {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        AP_ENTRY_ALLOWED.store(true, Ordering::Release);
        for c in 1..online() {
            send_resched_ipi(c);
        }
        true
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    false
}

/// Whether APs may run Ring 3 (see `allow_ap_entry`).
pub fn ap_entry_allowed() -> bool {
    AP_ENTRY_ALLOWED.load(Ordering::Acquire)
}

/// AP idle step: run the scheduler hook if entry is allowed and one is set.
pub(crate) fn ap_idle_step() {
    if !ap_entry_allowed() {
        return;
    }
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    crate::paging::ap_enable_pcid();
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    if !crate::syscall::ap_enable_syscall() {
        return;
    }
    let h = AP_IDLE_HOOK.load(Ordering::Acquire);
    if h != 0 {
        // SAFETY: stored from a valid `fn()` by `set_ap_idle_hook`.
        let f: fn() = unsafe { core::mem::transmute(h) };
        f();
    }
}

/// BSP selftest: IPI every AP and wait for each to record it. Returns the
/// number of APs that acknowledged.
pub fn resched_selftest() -> usize {
    let n = online();
    for c in 1..n {
        send_resched_ipi(c);
    }
    let mut ok = 0;
    for c in 1..n {
        let mut spins = 0u64;
        while resched_ipis(c) == 0 && spins < 50_000_000 {
            core::hint::spin_loop();
            spins += 1;
        }
        if resched_ipis(c) > 0 && NEED_RESCHED[c].swap(false, Ordering::AcqRel) {
            ok += 1;
        }
    }
    ok
}
