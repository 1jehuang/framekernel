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

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

pub use crate::tlb::MAX_CPUS;

/// Resched IPI vector (after the TLB 0xF2 and device 0xF3 vectors).
pub const RESCHED_VECTOR: u8 = 0xF4;

/// No tenant loaded (kernel-only / idle).
pub use crate::coresched::NO_TENANT;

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
        return crate::cpu_ident::aux_decode(aux);
    }
    crate::tlb::current_index().min(MAX_CPUS - 1)
}

/// CPUs online (BSP + started APs).
pub fn online() -> usize {
    crate::smp::online_cpu_count() as usize
}

const _: () = assert!(crate::cpu_ident::MAX_CPUS == MAX_CPUS);

/// Program the calling CPU's identity. Call once per CPU at bring-up.
/// `false`: `index` has no per-CPU slot (no identity was programmed); the
/// caller must park the CPU before it touches any per-CPU state.
#[must_use]
pub fn init_cpu(index: usize, bsp: bool) -> bool {
    let Some(aux) = crate::cpu_ident::aux_encode(index) else {
        return false;
    };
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
                core::arch::asm!("wrmsr", in("ecx") 0xC000_0103u32, in("eax") aux,
                    in("edx") 0u32, options(nomem, nostack, preserves_flags));
            }
        }
    }
    let _ = (bsp, aux);
    SELF_ID[index].store(cpu_id(), Ordering::Release);
    CORE_KEY[index].store(physical_core_key(), Ordering::Release);
    true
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

// ---------------------------------------------------------------------------
// Core scheduling (P1.4): no two tenants ever run on SMT siblings of one
// physical core at the same time.
//
// Every CPU that runs Ring 3 holds a claim on its physical core's ownership
// word for the whole time it is inside `syscall::run_user` (user code plus
// the kernel work done on that code's behalf). A claim names one tenant; the
// word admits a second claim only for the same tenant, so a sibling of a
// core owned by tenant A spins until A's last claim is dropped. The tenant
// is the HAL's session tenant (`begin_session`), not a kernel argument, so no
// Ring 3 entry can name a stale one. `ring3_gate` is also run on every
// in-kernel switch to another address space (syscall and preemption return
// paths), so a session change is observed there too, and it is the only
// caller of `mitigation::enter_tenant` on those paths: IBPB/L1D/VERW are
// issued exactly when the CPU's loaded tenant changes.
//
// Proofs: `core_claim`/`core_release` are the production transitions of the
// ownership word; `proofs::prove_core_sched_no_cross_tenant_siblings`
// (Kani, bounded) and the Verus proofs in `coresched.rs` (unbounded: any
// number of CPUs and steps) check that for any interleaving of claim/release/switch steps by
// two SMT siblings, every held claim on a core names the same tenant.
// `scripts/verify-ring3-gate.py` checks structurally that every Ring 3 entry
// and CR3 switch on the return paths goes through these functions.

pub use crate::coresched::{HOLDERS, MAX_TENANT, core_claim, core_owner, core_release};
#[cfg(kani)]
const HOLDER_MASK: u64 = HOLDERS - 1;
/// Tenant of kernel boot selftests (before any `begin_session`).
pub const BOOT_TENANT: u64 = 1;

/// Per physical core (indexed by `core_slot`) ownership word.
static CORE_WORD: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// Physical core key (APIC id with the SMT bits dropped) of each CPU.
static CORE_KEY: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];
/// Tenant this CPU currently holds a core claim for (NO_TENANT = none).
static HELD: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(NO_TENANT) }; MAX_CPUS];
/// `run_user` nesting depth on this CPU (claims are per CPU, not per level).
static GATE_DEPTH: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];
/// Nesting levels whose tenant is remembered (`syscall::MAX_ENTRY_DEPTH`).
const GATE_LEVELS: usize = 8;
/// Tenant each `run_user` level of a CPU was gated for.
static GATE_STACK: [[AtomicU64; GATE_LEVELS]; MAX_CPUS] =
    [const { [const { AtomicU64::new(NO_TENANT) }; GATE_LEVELS] }; MAX_CPUS];
static SESSION: AtomicU64 = AtomicU64::new(BOOT_TENANT);
static NEXT_SESSION: AtomicU64 = AtomicU64::new(BOOT_TENANT + 1);
static CORE_WAITS: AtomicU64 = AtomicU64::new(0);

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
fn physical_core_key() -> u32 {
    use core::arch::x86_64::{__cpuid, __cpuid_count};
    // CPUID.0B.0: EAX[4:0] = APIC-id bits naming the SMT thread. Without
    // the leaf assume the worst: every CPU is a sibling of every other.
    let shift = if __cpuid(0).eax >= 0xB {
        let l = __cpuid_count(0xB, 0);
        if l.ebx & 0xFFFF == 0 {
            32
        } else {
            l.eax & 0x1F
        }
    } else {
        32
    };
    let id = __cpuid_count(0xB, 0).edx; // x2APIC id (leaf present when used)
    let id = if shift == 32 { 0 } else { id };
    id.checked_shr(shift).unwrap_or(0)
}

#[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
fn physical_core_key() -> u32 {
    0
}

/// Ownership-word slot of `cpu`'s physical core. Distinct cores may share a
/// slot (only ever stricter); SMT siblings always do.
pub fn core_slot(cpu: usize) -> usize {
    CORE_KEY[cpu.min(MAX_CPUS - 1)].load(Ordering::Acquire) as usize % MAX_CPUS
}

/// CPUs that share a physical core with `cpu` (including itself).
pub fn smt_siblings(cpu: usize) -> usize {
    (0..online().min(MAX_CPUS))
        .filter(|&c| core_slot(c) == core_slot(cpu))
        .count()
}

/// Start a new tenant session: every later Ring 3 entry and address-space
/// switch runs as this tenant (fenced from all others). Returns its id.
pub fn begin_session() -> u64 {
    let id = NEXT_SESSION.fetch_add(1, Ordering::AcqRel);
    assert!(id <= MAX_TENANT, "tenant ids exhausted");
    SESSION.store(id, Ordering::Release);
    id
}

/// The current session tenant.
pub fn session_tenant() -> u64 {
    SESSION.load(Ordering::Acquire)
}

/// Owner of `cpu`'s core right now (`NO_TENANT` if no claim is held).
pub fn core_owner_of(cpu: usize) -> u64 {
    core_owner(CORE_WORD[core_slot(cpu)].load(Ordering::Acquire))
}

/// Times a CPU had to wait for a sibling of another tenant to leave.
pub fn core_waits() -> u64 {
    CORE_WAITS.load(Ordering::Relaxed)
}

/// Atomically apply `f` to `w`; false (unchanged) if `f` refuses.
fn word_update(w: &AtomicU64, f: impl Fn(u64) -> Option<u64>) -> bool {
    let mut cur = w.load(Ordering::Acquire);
    loop {
        let Some(next) = f(cur) else { return false };
        match w.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(x) => cur = x,
        }
    }
}

/// Proof that the current path passed [`ring3_gate`]: only `ring3_gate`
/// constructs one (private field) and it is neither `Clone` nor `Copy`, so
/// every Ring 3 entry and user-root CR3 load in `syscall.rs` (which require
/// one) is type-checked to sit behind the gate on its own path. The dispatch
/// state machine this enforces is proved in `coresched.rs` (Verus).
///
/// Unforgeable outside `gate_for` (these must stay compile errors):
///
/// ```compile_fail,E0451
/// let g = hal::percpu::Gated { tenant: 1 };
/// ```
///
/// ```compile_fail,E0599
/// use hal::percpu::Gated;
/// fn dup(g: Gated) -> (Gated, Gated) { (g.clone(), g) }
/// ```
///
/// A Ring 3 CR3 load without a token does not type-check:
///
/// ```compile_fail,E0061
/// hal::percpu::Gated::switch_pml4(0x1000);
/// ```
///
/// The happy path (token from the gate) does:
///
/// ```no_run
/// fn enter(root: u64) { let g = hal::percpu::ring3_enter(); g.switch_pml4(root); }
/// ```
#[must_use]
pub struct Gated {
    tenant: u64,
}

impl Gated {
    /// Tenant the core was claimed and fenced for.
    pub fn tenant(&self) -> u64 {
        self.tenant
    }

    /// Load a user root on the way back to Ring 3 (behind the gate).
    #[inline]
    pub fn switch_pml4(&self, root: u64) {
        crate::paging::switch_pml4(root);
    }
}

/// Make the calling CPU hold its core for the session tenant and fence it
/// from whatever ran here before (return-path CR3 switch to another task).
pub fn ring3_gate() -> Gated {
    let cpu = cpu_id();
    let want = session_tenant();
    let d = GATE_DEPTH[cpu].load(Ordering::Acquire) as usize;
    if (1..=GATE_LEVELS).contains(&d) {
        GATE_STACK[cpu][d - 1].store(want, Ordering::Release);
    }
    gate_for(cpu, want)
}

/// Token for resuming the user context this CPU is already gated for
/// (return without a CR3 switch): re-fences for the held tenant, which a
/// nested level restored in `ring3_exit`. Same event as `ring3_gate` with
/// `want == held` (no claim change), see `coresched::gate_plan`.
pub fn ring3_resume() -> Gated {
    let cpu = cpu_id();
    let held = HELD[cpu].load(Ordering::Acquire);
    let want = if held == NO_TENANT {
        session_tenant()
    } else {
        held
    };
    gate_for(cpu, want)
}

/// Claim this CPU's core for `want` (dropping an older claim first, then
/// spinning until no sibling runs another tenant) and fence.
fn gate_for(cpu: usize, want: u64) -> Gated {
    let held = HELD[cpu].load(Ordering::Acquire);
    let plan = crate::coresched::gate_plan(held, want);
    let w = &CORE_WORD[core_slot(cpu)];
    if plan.release {
        word_update(w, |x| Some(core_release(x)));
    }
    if plan.claim {
        let mut waited = false;
        while !word_update(w, |x| core_claim(x, want)) {
            waited = true;
            // Often IF=0 here, and the sibling holding the core may be a
            // shootdown initiator waiting on this CPU's ack: answer it, or it
            // gives up and this CPU keeps a stale translation.
            crate::tlb::service_pending();
            core::hint::spin_loop();
        }
        if waited {
            CORE_WAITS.fetch_add(1, Ordering::Relaxed);
        }
        HELD[cpu].store(want, Ordering::Release);
    }
    // Barriers iff the tenant loaded on this CPU changes (proved decision).
    crate::mitigation::enter_tenant(want);
    Gated { tenant: want }
}

/// `run_user` prologue: claim the core and fence (see `ring3_gate`).
pub fn ring3_enter() -> Gated {
    let cpu = cpu_id();
    let want = session_tenant();
    let d = GATE_DEPTH[cpu].fetch_add(1, Ordering::AcqRel) as usize;
    if d < GATE_LEVELS {
        GATE_STACK[cpu][d].store(want, Ordering::Release);
    }
    gate_for(cpu, want)
}

/// `run_user` epilogue: the outermost level drops this CPU's core claim; a
/// nested level re-gates for the tenant of the level it returns to, so the
/// outer user context never resumes under an inner tenant's claim/fence.
pub fn ring3_exit() {
    let cpu = cpu_id();
    let d = GATE_DEPTH[cpu].fetch_sub(1, Ordering::AcqRel) as usize;
    if d == 1 {
        let held = HELD[cpu].swap(NO_TENANT, Ordering::AcqRel);
        if held != NO_TENANT {
            word_update(&CORE_WORD[core_slot(cpu)], |x| Some(core_release(x)));
        }
    } else if (2..=GATE_LEVELS + 1).contains(&d) {
        let outer = GATE_STACK[cpu][d - 2].load(Ordering::Acquire);
        let _restored = gate_for(cpu, outer);
    }
}

#[cfg(kani)]
mod core_sched_proofs {
    use super::*;

    /// Two SMT siblings run any interleaving of atomic steps through the
    /// production word transitions exactly as `ring3_gate`/`ring3_exit`
    /// do (release own claim, then claim for the new tenant; a refused
    /// claim leaves the CPU spinning with no claim). Invariant after every
    /// step: every CPU holding a claim names the word's owner, so the two
    /// siblings never hold claims for different tenants.
    #[kani::proof]
    #[kani::unwind(9)]
    fn prove_core_sched_no_cross_tenant_siblings() {
        let mut word: u64 = 0;
        let mut held = [NO_TENANT; 2];
        for _ in 0..8 {
            let cpu: usize = if kani::any() { 1 } else { 0 };
            let op: u8 = kani::any();
            if op % 2 == 0 {
                // ring3_gate toward `want`.
                let want: u64 = kani::any();
                kani::assume(want != NO_TENANT && want <= 3);
                if held[cpu] != want {
                    if held[cpu] != NO_TENANT {
                        word = core_release(word);
                        held[cpu] = NO_TENANT;
                    }
                    if let Some(w) = core_claim(word, want) {
                        word = w;
                        held[cpu] = want;
                    }
                }
            } else if held[cpu] != NO_TENANT {
                // ring3_exit.
                word = core_release(word);
                held[cpu] = NO_TENANT;
            }
            let holders = (held[0] != NO_TENANT) as u64 + (held[1] != NO_TENANT) as u64;
            assert!(word & HOLDER_MASK == holders);
            for h in held {
                assert!(h == NO_TENANT || h == core_owner(word));
            }
            assert!(held[0] == NO_TENANT || held[1] == NO_TENANT || held[0] == held[1]);
        }
    }

    /// `core_claim` never admits a tenant other than the owner of a held word.
    #[kani::proof]
    fn prove_core_claim_admits_only_owner() {
        let word: u64 = kani::any();
        let t: u64 = kani::any();
        if let Some(w) = core_claim(word, t) {
            assert!(core_owner(w) == t);
            assert!(core_owner(word) == NO_TENANT || core_owner(word) == t);
            assert!(w & HOLDER_MASK == (word & HOLDER_MASK) + 1);
        }
    }
}

#[cfg(test)]
mod core_sched_tests {
    use super::*;

    #[test]
    fn siblings_of_one_core_admit_one_tenant() {
        let w = core_claim(0, 5).unwrap();
        assert_eq!(core_claim(w, 6), None);
        let w2 = core_claim(w, 5).unwrap();
        assert_eq!(core_owner(w2), 5);
        let w1 = core_release(w2);
        assert_eq!(core_claim(w1, 6), None);
        let free = core_release(w1);
        assert_eq!(free, 0);
        assert_eq!(core_owner(core_claim(free, 6).unwrap()), 6);
        assert_eq!(core_claim(0, NO_TENANT), None);
    }
}

/// PC-1 asm contract: the parts of the per-CPU identity Verus cannot see
/// (`cpu_ident` proves the encode/decode logic).
#[cfg(test)]
mod ident_tests {
    fn src(p: &str) -> String {
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/").to_owned() + p)
            .unwrap()
    }

    /// Every hal source file, with its name relative to `src/`.
    fn all() -> Vec<(String, String)> {
        let mut out = Vec::new();
        let mut dirs = vec![std::path::PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src"
        ))];
        while let Some(d) = dirs.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    dirs.push(p);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    let name = p
                        .strip_prefix(concat!(env!("CARGO_MANIFEST_DIR"), "/src/"))
                        .unwrap();
                    out.push((
                        name.display().to_string(),
                        std::fs::read_to_string(&p).unwrap(),
                    ));
                }
            }
        }
        out
    }

    /// Body of the first `fn name(` item in `s` (brace matched).
    fn body<'a>(s: &'a str, name: &str) -> &'a str {
        let at = s
            .find(&format!("fn {name}("))
            .unwrap_or_else(|| panic!("no fn {name}"));
        let open = at + s[at..].find('{').unwrap();
        let mut depth = 0;
        for (i, c) in s[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return &s[open..open + i + 1];
                    }
                }
                _ => {}
            }
        }
        panic!("unbalanced fn {name}")
    }

    /// Code only: drop `//` comments so prose cannot satisfy or trip a check.
    fn code(s: &str) -> String {
        s.lines()
            .map(|l| l.split("//").next().unwrap())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn identity_asm_contract() {
        let lower = |s: &str| code(s).to_ascii_lowercase();
        // RDTSCP / RDPID (both read TSC_AUX) and IA32_TSC_AUX writes appear
        // only in percpu.rs.
        for (name, s) in all() {
            if name == "percpu.rs" {
                continue;
            }
            let c = lower(&s);
            for bad in ["\"rdtscp", "rdpid", "0xc000_0103", "0xc0000103"] {
                assert!(
                    !c.contains(bad),
                    "{name}: TSC_AUX access `{bad}` outside percpu.rs"
                );
            }
        }
        let full = src("percpu.rs");
        // Production code only (this test module names the patterns too).
        let p = full[..full.find("mod ident_tests").unwrap()].to_owned();
        let c = lower(&p);
        assert_eq!(c.matches("\"rdtscp\"").count(), 1, "exactly one RDTSCP");
        assert_eq!(
            c.matches("0xc000_0103").count(),
            1,
            "exactly one TSC_AUX write"
        );
        assert!(!c.contains("rdpid"));
        // RDTSCP sits in cpu_id and is decoded only by the proved aux_decode.
        let id = code(body(&p, "cpu_id"));
        assert!(id.contains("\"rdtscp\""), "RDTSCP moved out of cpu_id");
        assert!(
            id.contains("return crate::cpu_ident::aux_decode(aux);"),
            "cpu_id must decode via aux_decode"
        );
        assert_eq!(
            id.matches("aux").count(),
            4,
            "aux used other than decl + out(ecx) + aux_decode(aux)"
        );
        // The WRMSR sits in init_cpu, writes the aux_encode value, and only
        // after aux_encode accepted the index (refusal returns first).
        let init = code(body(&p, "init_cpu"));
        let enc = init
            .find("let Some(aux) = crate::cpu_ident::aux_encode(index) else {")
            .expect("encode");
        let refuse = init.find("return false;").expect("refusal");
        let wr = init.find("\"wrmsr\"").expect("wrmsr in init_cpu");
        assert!(enc < refuse && refuse < wr, "WRMSR before the slot check");
        assert!(
            init[wr..].contains("in(\"eax\") aux,") && init[wr..].contains("in(\"edx\") 0u32"),
            "TSC_AUX must be written with exactly the encoded index"
        );
        assert_eq!(init.matches("SELF_ID[index]").count(), 1);
        // Index assignment: one unique fetch_add per AP, refused APs park
        // before any per-CPU state, the BSP takes 0, nobody else calls init_cpu.
        let smp = code(&src("smp.rs"));
        let ap = body(&smp, "ap_entry64");
        let claim = ap
            .find("let index = NEXT_INDEX.fetch_add(1, Ordering::AcqRel) as usize;")
            .expect("unique claim");
        let park = ap
            .find("if index >= crate::percpu::MAX_CPUS {")
            .expect("bound check");
        let reg = ap
            .find("crate::tlb::register_cpu(index, base);")
            .expect("register");
        let ini = ap
            .find("crate::percpu::init_cpu(index, false)")
            .expect("init");
        assert!(claim < park && park < reg && reg < ini);
        assert!(
            !ap.contains("ONLINE_CPUS.load"),
            "index must not come from a racy load"
        );
        assert_eq!(
            smp.matches("NEXT_INDEX.").count(),
            1,
            "NEXT_INDEX only claimed, never reset"
        );
        let calls: Vec<_> = all()
            .into_iter()
            .flat_map(|(n, s)| {
                let s = s.split("mod ident_tests").next().unwrap().to_owned();
                code(&s)
                    .matches("percpu::init_cpu(")
                    .map(move |_| n.clone())
                    .collect::<Vec<_>>()
            })
            .collect();
        assert_eq!(
            calls,
            ["smp.rs", "smp.rs"],
            "init_cpu callers: AP + BSP only"
        );
        assert!(smp.contains("crate::percpu::init_cpu(0, true)"));
    }
}
