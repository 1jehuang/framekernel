//! Cross-CPU TLB shootdown with acknowledgement, and the usercopy pin.
//!
//! Ordering protocol (proved for this exact code by Kani, see `proofs`):
//!
//! 1. The initiator changes the PTE (unmap / permission downgrade), flushes its
//!    own TLB, then publishes a new request generation `g` (Release) and sends
//!    a fixed IPI to every other registered CPU.
//! 2. Each responder reads `g` (Acquire), flushes *all* of its TLB (every PCID,
//!    global pages included), and only then stores `ack[cpu] = g` (Release).
//! 3. The initiator returns `true` only once every target acknowledged `>= g`.
//!    Paging releases the old frame to the allocator only after `true`; on a
//!    timeout the frame is leaked, never reissued.
//!
//! Usercopy pin: [`pinned_usercopy`] runs the page walk and the copy with
//! interrupts disabled, so a CPU inside a usercopy cannot acknowledge a
//! shootdown. A completed shootdown is therefore also a grace period: no CPU is
//! still copying through the old translation or walking a freed table.
//!
//! Target scope: a CPU that never loaded a root other than the kernel root
//! cannot cache translations of a user root, because user roots share only
//! PML4 slot 0 with the kernel root. A CPU sets its sticky `USER_CPU` bit
//! (SeqCst) *before* it first loads any other root. A change to a user-half
//! VA (slots 1..256) under a user root therefore only needs to reach CPUs
//! whose bit is set: a CPU whose bit the initiator read as clear loads the
//! root after the PTE change and walks fresh tables. Kernel-root and slot 0
//! changes still reach every online CPU.
//!
//! CPU registration: a CPU sets its online bit and then flushes its whole TLB
//! before enabling interrupts, so a PTE change that missed it in the target
//! mask happened before that flush.

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};

pub const MAX_CPUS: usize = 256;
/// IDT vector for the shootdown IPI.
pub const TLB_VECTOR: u8 = 0xF2;
/// Initiator spin budget before declaring a CPU unresponsive.
const SPINS: u32 = 50_000_000;

#[path = "tlb_protocol.rs"]
mod protocol;
use crate::sync;
pub use protocol::*;

// ---------------------------------------------------------------------------
// Production state (shared across CPUs).
// ---------------------------------------------------------------------------

static REQ_GEN: AtomicU64 = AtomicU64::new(0);
static ACK: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static ONLINE: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];
static APIC_ID: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(u32::MAX) }; MAX_CPUS];
static NCPUS: AtomicU32 = AtomicU32::new(0);
static LAPIC: AtomicU64 = AtomicU64::new(0xFEE0_0000);
static SHOOTDOWNS: AtomicU64 = AtomicU64::new(0);
static FAILED: AtomicU64 = AtomicU64::new(0);
/// Per-CPU pinned-usercopy depth.
static PINNED: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];
static LOCK: crate::mm::SpinLock<u64> = crate::mm::SpinLock::new(0);
/// Sticky: this CPU has loaded a CR3 other than `KERNEL_ROOT`.
static USER_CPU: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];
/// The kernel's own PML4 (0 until paging init; then every root but this one is a user root).
/// The request generation and acknowledgement cells (production orderings
/// live in [`GenCells`]).
const GEN: GenCells<'static> = GenCells {
    req: &REQ_GEN,
    ack: &ACK,
};

static KERNEL_ROOT: AtomicU64 = AtomicU64::new(0);
static BOOTSTRAP_ROOT: AtomicU64 = AtomicU64::new(0);

/// Record the kernel root. Until called, every change targets all CPUs.
pub(crate) fn set_kernel_root(root: u64, bootstrap: u64) {
    BOOTSTRAP_ROOT.store(bootstrap, Ordering::SeqCst);
    KERNEL_ROOT.store(root, Ordering::SeqCst);
    // Ring 0 entries that find a KPTI user root live escape to this root.
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    crate::trap::x86_64::KPTI_FATAL_CR3.store(root, Ordering::SeqCst);
}

#[cfg(any(test, target_os = "uefi", target_os = "none"))]
use crate::tlb_plan::needs_bootstrap_handoff;

#[test]
fn handoff_only_replaces_bootstrap_root() {
    for tag in 0..4096 {
        assert!(needs_bootstrap_handoff(0x1000 | tag, 0x1000, 0x2000));
        assert!(!needs_bootstrap_handoff(0x2000 | tag, 0x1000, 0x2000));
        assert!(!needs_bootstrap_handoff(0x3000 | tag, 0x1000, 0x2000));
    }
    assert!(!needs_bootstrap_handoff(0, 0, 0x2000));
    assert!(!needs_bootstrap_handoff(0x1000, 0x1000, 0));
    assert!(!needs_bootstrap_handoff(0x1007, 0x1000, 0x2007));
}

/// The registered kernel root (0 if paging is not initialized).
pub fn kernel_root() -> u64 {
    KERNEL_ROOT.load(Ordering::SeqCst)
}

/// Call on the loading CPU *before* writing `root` into CR3.
pub fn note_cr3(root: u64) {
    let k = KERNEL_ROOT.load(Ordering::SeqCst);
    if k == 0 || root != k {
        let me = self_index();
        if me < MAX_CPUS && !USER_CPU[me].load(Ordering::Relaxed) {
            USER_CPU[me].store(true, Ordering::SeqCst);
        }
        if me < MAX_CPUS {
            rootset::note(&mut CpuRoots(me), root);
        }
    }
}

/// Root each CPU recorded before its latest CR3 load (kernel root included):
/// `destroy_user_pml4` refuses a root any CPU still records
/// (`tlb_retire::root_unloaded`).
static LOADED: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// Record `root` as this CPU's loaded root. Call with IF=0, in the same
/// IF=0 section as (and before) the CR3 write that loads it.
pub(crate) fn note_loaded(root: u64) {
    let me = self_index();
    if me < MAX_CPUS {
        LOADED[me].store(root, Ordering::SeqCst);
    }
}

/// Whether no CPU records `root` as loaded (see [`note_loaded`]).
pub(crate) fn root_unloaded_everywhere(root: u64) -> bool {
    let mut snap = [0u64; MAX_CPUS];
    for (s, l) in snap.iter_mut().zip(LOADED.iter()) {
        *s = l.load(Ordering::SeqCst);
    }
    crate::tlb_retire::root_unloaded(root, &snap)
}

static SELFTEST_REFUSALS: AtomicU64 = AtomicU64::new(0);

/// Refusals caused deliberately by [`destroy_loaded_selftest`].
pub fn destroy_selftest_refusals() -> u64 {
    SELFTEST_REFUSALS.load(Ordering::Acquire)
}

/// Boot selftest of the cross-CPU destroy refusal: a fresh user root that
/// the (never online) last CPU slot records as loaded must not be destroyed;
/// once that slot forgets it, it is. Returns (refused, then destroyed).
pub fn destroy_loaded_selftest() -> (bool, bool) {
    let last = MAX_CPUS - 1;
    if (NCPUS.load(Ordering::Acquire) as usize) > last {
        return (false, false);
    }
    let Some(root) = crate::paging::create_user_pml4() else {
        return (false, false);
    };
    LOADED[last].store(root, Ordering::SeqCst);
    let refused = crate::paging::destroy_user_pml4(root).is_err();
    if refused {
        SELFTEST_REFUSALS.fetch_add(1, Ordering::AcqRel);
    }
    LOADED[last].store(0, Ordering::SeqCst);
    let destroyed = crate::paging::destroy_user_pml4(root).is_ok();
    (refused, destroyed)
}

// ---------------------------------------------------------------------------
// Per-root target scope (CoW fork downgrade / CoW break of one address space).
// ---------------------------------------------------------------------------

static ROOTS: [[AtomicU64; ROOT_SLOTS]; MAX_CPUS] =
    [const { [const { AtomicU64::new(0) }; ROOT_SLOTS] }; MAX_CPUS];
/// Sticky until the next full flush: a root did not fit in `ROOTS`, so this
/// CPU may hold anything (always targeted).
static ROOTS_OVF: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];
/// Last root `note_cr3` recorded on this CPU (possibly not loaded yet).
static LAST_NOTED: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

#[allow(non_snake_case)]
fn CpuRoots(cpu: usize) -> RootCells<'static> {
    RootCells {
        slots: &ROOTS[cpu],
        ovf: &ROOTS_OVF[cpu],
        last: &LAST_NOTED[cpu],
    }
}

/// Right after a full flush of the calling CPU's TLB (every PCID).
fn prune_roots(me: usize) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    if me < MAX_CPUS {
        rootset::prune(
            &mut CpuRoots(me),
            hw::current_root(),
            KERNEL_ROOT.load(Ordering::SeqCst),
        );
    }
    let _ = me;
}

/// Remote shootdowns completed / failed so far.
pub fn stats() -> (u64, u64) {
    (
        SHOOTDOWNS.load(Ordering::Relaxed),
        FAILED.load(Ordering::Relaxed),
    )
}

/// Number of CPUs that take shootdown IPIs.
pub fn registered_cpus() -> usize {
    (0..NCPUS.load(Ordering::Acquire) as usize)
        .filter(|&c| ONLINE[c].load(Ordering::Acquire))
        .count()
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
mod hw {
    use super::*;
    use core::arch::asm;

    pub(super) fn current_apic_id() -> u32 {
        if crate::lapic::is_x2apic() {
            crate::lapic::read(LAPIC.load(Ordering::Relaxed), 0x20)
        } else {
            crate::lapic::read(LAPIC.load(Ordering::Relaxed), 0x20) >> 24
        }
    }

    pub(super) fn flush_all() {
        exec(super::plan_all(caps()));
    }

    /// Toggle CR4.PGE: invalidates every TLB entry on this CPU.
    fn cr4_pge_toggle() {
        // SAFETY: Toggling CR4.PGE invalidates every TLB entry on this CPU,
        // including global pages and all PCIDs (SDM 4.10.4.1); it has no
        // other architectural effect when PGE is restored.
        unsafe {
            let cr4: u64;
            asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
            asm!("mov cr4, {}", in(reg) cr4 ^ (1 << 7), options(nostack, preserves_flags));
            asm!("mov cr4, {}", in(reg) cr4, options(nostack, preserves_flags));
        }
    }

    /// An AP may have returned to its bootstrap root after an early user
    /// probe. Never displace a live tenant root based on CPU history.
    pub(super) fn adopt_kernel_root(k: u64, bootstrap: u64) {
        let cr3: u64;
        // SAFETY: reading CR3 has no side effects.
        unsafe { asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags)) };
        if super::needs_bootstrap_handoff(cr3, bootstrap, k) {
            super::note_loaded(k);
            // SAFETY: `k` is the kernel root registered by `paging::init`. It
            // is a superset of the firmware identity map (same slot-0 tables
            // apart from unmapped stack guards, which no running code uses),
            // so this AP's code, stack and IDT stay mapped.
            unsafe { asm!("mov cr3, {}", in(reg) k, options(nostack, preserves_flags)) };
        }
    }

    pub(super) fn invlpg(va: u64) {
        // SAFETY: `invlpg` only invalidates a TLB entry.
        unsafe { asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags)) };
    }

    fn cpuid7_ebx() -> u32 {
        let (max, ebx): (u32, u64);
        // SAFETY: CPUID is unprivileged and side-effect free; RBX is saved
        // and restored around it because LLVM may reserve it.
        unsafe {
            asm!("xchg rbx, {t:r}", "cpuid", "xchg rbx, {t:r}", t = out(reg) _,
                inout("eax") 0u32 => max, inout("ecx") 0u32 => _, lateout("edx") _,
                options(nomem, nostack));
        }
        if max < 7 {
            return 0;
        }
        // SAFETY: as above; leaf 7 exists (max >= 7).
        unsafe {
            asm!("xchg rbx, {t:r}", "cpuid", "xchg rbx, {t:r}", t = out(reg) ebx,
                inout("eax") 7u32 => _, inout("ecx") 0u32 => _, lateout("edx") _,
                options(nomem, nostack));
        }
        ebx as u32
    }

    /// 0 = not probed, else 1 | (invpcid << 1).
    static INVPCID_CAP: AtomicU32 = AtomicU32::new(0);

    /// INVPCID support (cached CPUID.07H:EBX[10]) and live CR4.PCIDE.
    pub(super) fn caps() -> super::FlushCaps {
        let mut c = INVPCID_CAP.load(Ordering::Relaxed);
        if c == 0 {
            c = 1 | (((cpuid7_ebx() >> 10) & 1) << 1);
            INVPCID_CAP.store(c, Ordering::Relaxed);
        }
        let cr4: u64;
        // SAFETY: reading CR4 has no side effects.
        unsafe { asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags)) };
        super::FlushCaps {
            invpcid: c & 2 != 0,
            pcide: cr4 & (1 << 17) != 0,
        }
    }

    /// The PML4 physical address in CR3 (PCID and NOFLUSH bits masked).
    pub(super) fn current_root() -> u64 {
        let cr3: u64;
        // SAFETY: reading CR3 has no side effects.
        unsafe { asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags)) };
        cr3 & 0x000f_ffff_ffff_f000
    }

    /// The PCID in CR3[11:0] (0 when PCIDE is off).
    pub(super) fn current_pcid() -> u16 {
        let cr3: u64;
        // SAFETY: reading CR3 has no side effects.
        unsafe { asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags)) };
        (cr3 & 0xfff) as u16
    }

    fn invpcid(kind: u64, pcid: u16, va: u64) {
        let desc: [u64; 2] = [pcid as u64, va];
        // SAFETY: only reached for plans from `plan_*`, which emit INVPCID
        // only when CPUID reports it, with PCID <= 0xfff, a canonical VA for
        // type 0, and PCIDE=1 for types 0/1 (proved in `pcid_proofs`), so no
        // #GP. INVPCID only invalidates TLB/paging-structure caches.
        unsafe {
            asm!("invpcid {}, [{}]", in(reg) kind, in(reg) desc.as_ptr(),
                options(nostack, preserves_flags, readonly));
        }
    }

    pub(super) fn exec(op: super::FlushOp) {
        use super::FlushOp::*;
        crate::cost::add(
            if matches!(op, Invlpg(_) | InvpcidAddr { .. }) {
                crate::cost::Cost::TlbLocalPage
            } else {
                crate::cost::Cost::TlbLocalFull
            },
            1,
        );
        match op {
            Invlpg(va) => invlpg(va),
            InvpcidAddr { pcid, va } => invpcid(0, pcid, va),
            InvpcidCtx(pcid) => invpcid(1, pcid, 0),
            InvpcidAll => invpcid(2, 0, 0),
            InvpcidAllNonGlobal => invpcid(3, 0, 0),
            Cr3Reload => {
                // SAFETY: rewriting CR3 with its own value (bit 63 clear)
                // keeps the same root and PCID and only drops non-global
                // translations of the current PCID.
                unsafe {
                    asm!("mov {t}, cr3", "mov cr3, {t}", t = out(reg) _,
                        options(nostack, preserves_flags));
                }
            }
            Cr4PgeToggle => cr4_pge_toggle(),
        }
    }

    /// Run `f` with interrupts disabled, restoring the previous IF.
    pub(super) fn irq_off<R>(f: impl FnOnce() -> R) -> R {
        let flags: u64;
        // SAFETY: Reading RFLAGS and `cli` in ring 0 only masks maskable
        // interrupts; exceptions (usercopy fault fixups) still run.
        unsafe {
            asm!("pushfq", "pop {}", "cli", out(reg) flags, options(nomem, preserves_flags));
        }
        let r = f();
        if flags & (1 << 9) != 0 {
            // SAFETY: Restores the interrupt flag the caller had.
            unsafe { asm!("sti", options(nomem, nostack, preserves_flags)) };
        }
        r
    }
}

/// Production initiator on x86 LAPIC.
pub struct X86 {
    me: usize,
    /// Only CPUs that ever loaded a user root (see module docs).
    user_only: bool,
    /// Nonzero: only CPUs that may cache this root ([`rootset::holds`]).
    root: u64,
}

#[cfg(test)]
#[test]
fn recipient_scope_and_lazy_reads() {
    for mask in 0..32 {
        let online = mask & 1 != 0;
        let scoped = mask & 2 != 0;
        let user = mask & 4 != 0;
        let specific = mask & 8 != 0;
        let held = mask & 16 != 0;
        let reads = core::cell::Cell::new(0);
        let send = wants_ipi(
            online,
            scoped,
            || {
                reads.set(reads.get() * 10 + 1);
                user
            },
            if specific { u64::MAX } else { 0 },
            || {
                reads.set(reads.get() * 10 + 2);
                held
            },
        );
        let eligible = online && (!scoped || user);
        assert_eq!(send, eligible && (!specific || held));
        let expected = match (online && scoped, eligible && specific) {
            (false, false) => 0,
            (true, false) => 1,
            (false, true) => 2,
            (true, true) => 12,
        };
        assert_eq!(reads.get(), expected, "mask={mask}");
    }
}

use crate::tlb_ack::wants_ipi;

impl Initiator for X86 {
    fn cpus(&self) -> usize {
        NCPUS.load(Ordering::SeqCst) as usize
    }
    fn self_index(&self) -> usize {
        self.me
    }
    fn is_target(&self, cpu: usize) -> bool {
        wants_ipi(
            ONLINE[cpu].load(Ordering::SeqCst),
            self.user_only,
            || USER_CPU[cpu].load(Ordering::SeqCst),
            self.root,
            || rootset::holds(&CpuRoots(cpu), self.root),
        )
    }
    fn local_flush(&mut self, va: u64) {
        // KPTI: `invlpg` only reaches the current PCID, so also flush the
        // partner (kernel <-> user) PCID's entry for `va`.
        #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
        for &op in plan_local(hw::caps(), va, hw::current_pcid()).ops() {
            hw::exec(op);
        }
        let _ = va;
    }
    fn publish(&mut self, generation: u64) {
        GEN.publish(generation);
    }
    fn send_ipi(&mut self, cpu: usize) {
        // K-e: a user-scoped shootdown is tenant-caused; each IPI takes a
        // token from the tenant's rate quota first (waits, never drops).
        if self.user_only || self.root != 0 {
            crate::ipi_quota::charge();
        }
        // Fixed delivery, physical destination, level assert.
        crate::lapic::send_ipi(
            LAPIC.load(Ordering::Relaxed),
            APIC_ID[cpu].load(Ordering::Acquire),
            0x4000 | TLB_VECTOR as u32,
        );
    }
    fn acked(&self, cpu: usize) -> u64 {
        GEN.acked(cpu)
    }
    fn relax(&mut self) {
        core::hint::spin_loop();
    }
}

struct X86Responder;

impl Responder for X86Responder {
    fn read_gen(&mut self) -> u64 {
        GEN.read()
    }
    fn flush_all(&mut self) {
        // Polling and lock-wait responders can beat the IPI. Sample the
        // published root after read_gen, and switch before flushing and
        // acknowledging, regardless of which path noticed the request.
        #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
        hw::irq_off(|| {
            let k = KERNEL_ROOT.load(Ordering::SeqCst);
            if k != 0 {
                hw::adopt_kernel_root(k, BOOTSTRAP_ROOT.load(Ordering::Acquire));
            }
            hw::flush_all();
            // Keep the owner snapshot and all prune writes in this IF=0
            // interval, even when a polling responder entered with IF=1.
            prune_roots(self_index());
        });
    }
    fn ack(&mut self, cpu: usize, generation: u64) {
        GEN.ack(cpu, generation);
    }
}

/// Run `f` with maskable interrupts off (previous IF restored), so it stays
/// on one CPU: `paging::write_cr3` records the root in this CPU's root set
/// and loads it on the same CPU (no migration or nested switch in between).
#[inline]
pub(crate) fn pinned_irq_off<R>(f: impl FnOnce() -> R) -> R {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        hw::irq_off(f)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    f()
}

/// This CPU's slot in per-CPU tables (`< MAX_CPUS`).
pub(crate) fn cpu_slot() -> usize {
    self_index().min(MAX_CPUS - 1)
}

/// Reverse map APIC id -> CPU index + 1 (0 = not registered here), for
/// APIC ids below [`SLOT_OF_APIC_LEN`]. Makes [`self_index`] one load on the
/// hot path (every CR3 switch calls it twice) instead of an `O(ncpus)` scan of
/// [`APIC_ID`]. Written once per CPU in [`register_cpu`].
const SLOT_OF_APIC_LEN: usize = 1024;
static SLOT_OF_APIC: [AtomicU32; SLOT_OF_APIC_LEN] =
    [const { AtomicU32::new(0) }; SLOT_OF_APIC_LEN];

/// Index of the CPU whose APIC id is `id`: one reverse-map load when `id` is
/// small and registered, else `scan(id)` (x2APIC ids beyond the table, or
/// before registration). Agrees with the scan because [`register_cpu`]
/// writes both maps for the same (index, id).
#[inline]
fn index_of_apic(id: u32, rev: &[AtomicU32], scan: impl FnOnce(u32) -> usize) -> usize {
    match rev.get(id as usize).map(|e| e.load(Ordering::Acquire)) {
        Some(v) if v != 0 => v as usize - 1,
        _ => scan(id),
    }
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
#[cold]
fn scan_apic(id: u32) -> usize {
    let n = NCPUS.load(Ordering::Acquire) as usize;
    (0..n)
        .find(|&c| APIC_ID[c].load(Ordering::Acquire) == id)
        .unwrap_or(0)
}

fn self_index() -> usize {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        index_of_apic(hw::current_apic_id(), &SLOT_OF_APIC, scan_apic)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    0
}

/// Index of the calling CPU by APIC-id lookup (0 if unknown).
pub fn current_index() -> usize {
    self_index()
}

/// Send a fixed-delivery IPI with `vector` to registered CPU `cpu`.
pub fn send_vector(cpu: usize, vector: u8) {
    if cpu >= MAX_CPUS || !ONLINE[cpu].load(Ordering::Acquire) {
        return;
    }
    crate::lapic::send_ipi(
        LAPIC.load(Ordering::Relaxed),
        APIC_ID[cpu].load(Ordering::Acquire),
        0x4000 | vector as u32,
    );
}

/// Send an NMI (ICR delivery mode 100b, vector ignored) to online CPU `cpu`.
pub fn send_nmi(cpu: usize) {
    if cpu >= MAX_CPUS || !ONLINE[cpu].load(Ordering::Acquire) {
        return;
    }
    crate::lapic::send_ipi(
        LAPIC.load(Ordering::Relaxed),
        APIC_ID[cpu].load(Ordering::Acquire),
        0x4000 | 0x400,
    );
}

struct X86Join;

impl crate::tlb_ack::Enrollment for X86Join {
    fn extend_scan(&mut self, index: usize) {
        NCPUS.fetch_max(index as u32 + 1, Ordering::SeqCst);
    }

    fn mark_online(&mut self, index: usize) {
        ONLINE[index].store(true, Ordering::SeqCst);
    }

    fn flush_joiner(&mut self, index: usize) {
        #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
        hw::irq_off(|| {
            hw::flush_all();
            prune_roots(index);
        });
    }
}

#[cfg(test)]
#[path = "tlb_enrollment_tests.rs"]
mod enrollment_tests;

/// Register the calling CPU as `index` (BSP = 0) with LAPIC `base`. Sets the
/// online bit, then flushes the whole local TLB (see module docs).
pub fn register_cpu(index: usize, base: u64) {
    // Returning permits SMP check-in and subsequent tenant walks. A CPU
    // outside the shootdown arrays must never reach that point.
    assert!(index < MAX_CPUS, "CPU outside shootdown coverage");
    LAPIC.store(base, Ordering::Relaxed);
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        let id = hw::current_apic_id();
        APIC_ID[index].store(id, Ordering::Release);
        if let Some(e) = SLOT_OF_APIC.get(id as usize) {
            e.store(index as u32 + 1, Ordering::Release);
        }
    }
    crate::tlb_ack::enroll(&mut X86Join, index);
}

/// Invalidate `va` on this CPU only, in both KPTI PCIDs. For permission
/// upgrades (a CoW leaf made writable in place): other CPUs holding the old,
/// stricter translation just refault and find the new entry.
pub fn flush_page_local(va: u64) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    for &op in plan_local(hw::caps(), va, hw::current_pcid()).ops() {
        hw::exec(op);
    }
    let _ = va;
}

/// Invalidate `va` on this CPU and every registered CPU. `true` iff all
/// acknowledged; callers must not free the old frame otherwise.
pub fn flush_page(va: u64) -> bool {
    flush_page_scoped(va, false)
}

/// As [`flush_page`]; with `user_only` (a user-half VA under a user root, see
/// module docs) only CPUs that ever loaded a user root are interrupted.
pub fn flush_page_scoped(va: u64, user_only: bool) -> bool {
    flush_page_targets(va, user_only, 0, Kind::Page)
}

/// As [`flush_page_scoped`] for a user-half `va` of `root`: only CPUs that
/// may cache `root` (see [`rootset`]) are interrupted.
pub fn flush_page_root(va: u64, root: u64) -> bool {
    flush_page_targets(va, root_request_user_only(root), root, Kind::PageRoot)
}

/// Every CPU that may cache `root` drops all its translations (a whole
/// address space was downgraded, e.g. CoW fork). `true` iff all acknowledged.
pub fn flush_root_cpus(root: u64) -> bool {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    hw::flush_all();
    flush_page_targets(0, root_request_user_only(root), root, Kind::RootFull)
}

fn root_request_user_only(root: u64) -> bool {
    crate::tlb_plan::root_request_is_user_only(root, kernel_root())
}

/// Shootdown kinds for the per-round cycle accounting ([`cycle_stats`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// One VA, every (user) CPU.
    Page = 0,
    /// One VA, CPUs that may cache one root.
    PageRoot = 1,
    /// Several VAs in one round (ranged flush).
    Range = 2,
    /// Whole TLB, every (user) CPU.
    Full = 3,
    /// Whole TLB, CPUs that may cache one root.
    RootFull = 4,
}
/// Number of [`Kind`]s.
pub const KINDS: usize = 5;
/// `[acct]` names, indexed by `Kind as usize`.
pub const KIND_NAMES: [&str; KINDS] = ["page", "page_root", "range", "full", "root_full"];
/// Per kind: remote rounds and initiator cycles (lock wait + local flush +
/// IPI + ack spin). Only rounds that interrupted another CPU count.
static KIND_N: [AtomicU64; KINDS] = [const { AtomicU64::new(0) }; KINDS];
static KIND_CYC: [AtomicU64; KINDS] = [const { AtomicU64::new(0) }; KINDS];
/// Responder side: answered requests and cycles spent flushing + acking.
static RESP_N: AtomicU64 = AtomicU64::new(0);
static RESP_CYC: AtomicU64 = AtomicU64::new(0);

/// Per-kind `(rounds, initiator_cycles)` and responder `(answers, cycles)`.
/// Monotonic; callers diff two snapshots.
pub fn cycle_stats() -> ([(u64, u64); KINDS], (u64, u64)) {
    let mut k = [(0, 0); KINDS];
    for (i, s) in k.iter_mut().enumerate() {
        *s = (
            KIND_N[i].load(Ordering::Relaxed),
            KIND_CYC[i].load(Ordering::Relaxed),
        );
    }
    (
        k,
        (
            RESP_N.load(Ordering::Relaxed),
            RESP_CYC.load(Ordering::Relaxed),
        ),
    )
}

/// `respond` plus responder cycle accounting.
#[inline]
fn respond_timed(me: usize) {
    let t0 = crate::rng::rdtsc();
    respond(&mut X86Responder, me);
    RESP_CYC.fetch_add(crate::rng::rdtsc().wrapping_sub(t0), Ordering::Relaxed);
    RESP_N.fetch_add(1, Ordering::Relaxed);
}

/// Root filter for a shootdown: 0 (no filter) for the kernel root, whose
/// translations no root set tracks. Before paging init (`kernel == 0`) no
/// user root exists, so `root` is kept.
/// Per-root shootdown scoping on/off. ON (H10/K-c): a root-scoped flush
/// (`flush_page_root`, `flush_root_cpus`) IPIs only CPUs whose root set may
/// hold the root. Re-enabled 2026-12-05 once the three holes behind the SMP3b
/// fault were closed: every CR3 write goes through `paging::write_cr3`
/// (`note_cr3` first, raw KPTI stub loads only the noted pair: C5), the
/// note/flush/load runs with IF=0 on one CPU (`pinned_irq_off`), and a
/// reused PCID is flushed before its first load (`pcid_reuse`, Verus).
/// Skip soundness: Kani `prove_root_scope_skip_is_sound`; precision:
/// `prove_ipi_count_equals_root_holders`.
pub const ROOT_SCOPE: bool = true;

/// The root filter actually used (0 = every user CPU) under [`ROOT_SCOPE`].
fn effective_root(root: u64, kernel: u64) -> u64 {
    crate::tlb_plan::root_filter(ROOT_SCOPE, root, kernel)
}

fn flush_page_targets(va: u64, user_only: bool, root: u64, kind: Kind) -> bool {
    let t0 = crate::rng::rdtsc();
    // A kernel-root request includes parked kernel-only CPUs. A user-only
    // broadcast (root zero) still needs no per-root membership filter.
    let root = if user_only {
        effective_root(root, kernel_root())
    } else {
        0
    };
    let me = self_index();
    // Liveness: a would-be initiator (possibly with interrupts off) keeps
    // answering the current holder's request while it waits for the lock, so
    // two initiators can never wait on each other.
    let mut w = X86Waiter { me, guard: None };
    loop {
        match acquire_step(&mut w) {
            Wait::Acquired => break,
            Wait::Retry => core::hint::spin_loop(),
            Wait::GiveUp => {
                TIMEOUT_TAINT.record_flush_failure();
                FAILED.fetch_add(1, Ordering::Relaxed);
                return false;
            }
        }
    }
    let Some(mut generation) = w.guard else {
        TIMEOUT_TAINT.record_flush_failure();
        return false;
    };
    // The caller's initial local flush may predate a failure while we
    // waited for LOCK. Cover that interval before publishing recovery.
    let recovering = kind == Kind::Full && !user_only && TIMEOUT_TAINT.begin_flush_recovery();
    if recovering {
        #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
        hw::flush_all();
    }
    let mut a = X86 {
        me,
        user_only,
        root,
    };
    let remote = (0..a.cpus()).any(|c| c != me && a.is_target(c));
    // Escalate, never give up on the first timeout: a responder that is
    // slow (long interrupts-off section, pinned usercopy) gets the request
    // re-sent. A shootdown that still fails leaves stale translations behind,
    // recorded in `TIMEOUT_TAINT` so CoW breaks re-flush before copying.
    // Verus `shootdown_rounds` assumes stable membership: a local-only
    // success needs no publish, a remote success needs a certified round.
    // X86 re-reads membership. Sound omission during migration additionally
    // depends on the root publication and pruning protocol.
    let ok = crate::tlb_ack::shootdown_rounds(&mut generation, &mut a, va, SPINS, TIMEOUT_RETRIES);
    if !ok {
        TIMEOUT_TAINT.record_flush_failure();
    } else if recovering {
        TIMEOUT_TAINT.commit_flush_recovery();
    }
    if remote {
        KIND_CYC[kind as usize].fetch_add(crate::rng::rdtsc().wrapping_sub(t0), Ordering::Relaxed);
        KIND_N[kind as usize].fetch_add(1, Ordering::Relaxed);
        crate::cost::add(
            if matches!(kind, Kind::Full | Kind::RootFull) {
                crate::cost::Cost::TlbRemoteFull
            } else {
                crate::cost::Cost::TlbRemotePage
            },
            1,
        );
        if ok {
            SHOOTDOWNS.fetch_add(1, Ordering::Relaxed);
        } else if FAILED.fetch_add(1, Ordering::Relaxed) == 0 {
            crate::kprintln!(
                "[rust-kernel] TLB shootdown: CPU did not acknowledge; old frame leaked, never reused"
            );
        }
    }
    ok
}

/// Extra request rounds after a shootdown timed out before reporting failure.
const TIMEOUT_RETRIES: u32 = 2;

/// Sticky: some shootdown was never acknowledged, so a CPU may still hold a
/// stale (possibly writable) translation of any frame changed since. Cleared
/// only by an acknowledged full flush of every CPU.
static TIMEOUT_TAINT: Recovery = Recovery(AtomicU8::new(Recovery::CLEAN));

// LOCK serializes begin/commit pairs, but a pinned waiter may fail without
// LOCK. Its store cancels any outstanding commit, even if already tainted.
struct Recovery(AtomicU8);

impl Recovery {
    const CLEAN: u8 = 0;
    const DIRTY: u8 = 1;
    const RECOVERING: u8 = 2;

    fn record_flush_failure(&self) {
        self.0.store(Self::DIRTY, Ordering::SeqCst);
    }

    fn begin_flush_recovery(&self) -> bool {
        self.0
            .compare_exchange(Self::DIRTY, Self::RECOVERING, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    fn commit_flush_recovery(&self) {
        let _ = self.0.compare_exchange(
            Self::RECOVERING, Self::CLEAN, Ordering::SeqCst, Ordering::SeqCst,
        );
    }

    fn flush_tainted(&self) -> bool {
        self.0.load(Ordering::SeqCst) != Self::CLEAN
    }
}

/// A CPU may cache a stale translation from an unacknowledged shootdown.
/// CoW break must then complete a full flush before copying the old frame:
/// writes through a stale writable entry would otherwise land in the old
/// frame after the copy and be lost (docs/tla cfg tlb_timeout).
pub fn stale_possible() -> bool {
    TIMEOUT_TAINT.flush_tainted()
}

struct X86Waiter {
    me: usize,
    guard: Option<crate::mm::SpinLockGuard<'static, u64>>,
}

impl Waiter for X86Waiter {
    fn try_acquire(&mut self) -> bool {
        self.guard = LOCK.try_lock();
        self.guard.is_some()
    }
    fn pinned(&self) -> bool {
        // Verus (`tlb_pin::pinned_at`): exact complement of `may_answer`.
        self.me < MAX_CPUS
            && crate::tlb_pin::pinned_at(self.me, MAX_CPUS, PINNED[self.me].load(Ordering::Acquire))
    }
    fn pending(&self) -> bool {
        self.me < MAX_CPUS && ONLINE[self.me].load(Ordering::Acquire) && GEN.pending(self.me)
    }
    fn answer(&mut self) {
        respond_timed(self.me);
    }
}

/// Flush every CPU's whole TLB (for page-table teardown: the local CPU has
/// already switched away from the root). `true` iff all acknowledged.
pub fn flush_all_cpus() -> bool {
    flush_all_cpus_scoped(false)
}

/// As [`flush_all_cpus`]; `user_only` when every changed entry belongs to a
/// user root's user half (see module docs).
pub fn flush_all_cpus_scoped(user_only: bool) -> bool {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    hw::flush_all();
    // Responders always flush everything; the VA is irrelevant.
    flush_page_targets(0, user_only, 0, Kind::Full)
}

/// Answer a pending shootdown addressed to the calling CPU, if any. For a
/// CPU that busy-waits on another CPU with interrupts off (e.g. the BSP
/// waiting for an AP's Ring 3 job), so the AP's shootdowns still complete.
pub fn service_pending() {
    let me = self_index();
    let w = X86Waiter { me, guard: None };
    if w.pending() && !w.pinned() {
        respond_timed(me);
    }
}

/// IPI handler entry (called from the `TLB_VECTOR` interrupt stub).
pub extern "sysv64" fn handle_ipi() {
    let me = self_index();
    // Verus (`tlb_pin::may_answer`): never answers while this CPU is pinned.
    if me < MAX_CPUS && crate::tlb_pin::may_answer(me, MAX_CPUS, PINNED[me].load(Ordering::Acquire))
    {
        respond_timed(me);
    }
    crate::lapic::write(LAPIC.load(Ordering::Relaxed), 0xB0, 0);
}

/// Usercopy pin: run the user page walk + copy so that no shootdown can
/// complete while it runs (interrupts disabled on this CPU).
#[inline(always)]
pub fn pinned_usercopy<R>(f: impl FnOnce() -> R) -> R {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    return hw::irq_off(|| {
        // Inside the interrupts-off window, so `me` cannot change under us.
        // Verus (`tlb_pin::pin_slot`): the CPU's own slot for every real CPU.
        let me = crate::tlb_pin::pin_slot(self_index(), MAX_CPUS);
        PINNED[me].fetch_add(1, Ordering::AcqRel);
        let r = f();
        PINNED[me].fetch_sub(1, Ordering::AcqRel);
        r
    });
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    f()
}

// Flush selection (`FlushCaps`, `FlushOp`, `plan_*`, `canonical`): Verus-verified
// in `tlb_plan`, re-exported here unchanged.
#[cfg(any(test, kani))]
use crate::tlb_plan::canonical;
pub use crate::tlb_plan::*;

/// The ops of [`plan_local_dual`] that actually run: an op equal to the
/// first (both `Invlpg(va)` without PCIDs) is dropped, and a full flush
/// (`Cr4PgeToggle`) subsumes the `invlpg` before it. Cost contract
/// `cost_tlb_local_flush_one_op_per_page`: at most one `invlpg` per page.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LocalFlush {
    ops: [FlushOp; 2],
    n: usize,
}

impl LocalFlush {
    pub fn ops(&self) -> &[FlushOp] {
        &self.ops[..self.n]
    }
}

pub fn plan_local(c: FlushCaps, va: u64, current: u16) -> LocalFlush {
    let ops = plan_local_dual(c, va, current);
    if ops[1] == FlushOp::Cr4PgeToggle {
        LocalFlush {
            ops: [ops[1], ops[1]],
            n: 1,
        }
    } else if ops[0] == ops[1] {
        LocalFlush { ops, n: 1 }
    } else {
        LocalFlush { ops, n: 2 }
    }
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
fn run_local(op: impl FnOnce(FlushCaps, u16) -> FlushOp) {
    let c = hw::caps();
    hw::exec(op(c, hw::current_pcid()));
}

/// Local: drop every non-global entry of `pcid` on this CPU.
pub fn invpcid_single_ctx(pcid: u16) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    run_local(|c, cur| plan_ctx(c, pcid, cur));
    let _ = pcid;
}

/// Local: drop non-global `va` in `pcid` on this CPU.
pub fn invpcid_addr(pcid: u16, va: u64) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    run_local(|c, cur| plan_addr(c, pcid, va, cur));
    let _ = (pcid, va);
}

/// Local: drop every user (non-global) translation of every PCID.
pub fn flush_user_pcid_all() {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    run_local(|c, _| plan_all_nonglobal(c));
}

/// Local: drop everything, globals included.
pub fn invpcid_all() {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    run_local(|c, _| plan_all(c));
}

/// SDM model shared by host tests and Kani: does `op`, run with `c` and CR3
/// PCID `current`, invalidate a cached entry (`pcid`, `va`, `global`)?
/// Second result: is `op` legal on `c` (no #GP / #UD)?
#[cfg(any(test, kani))]
fn model(
    op: FlushOp,
    c: FlushCaps,
    current: u16,
    pcid: u16,
    va: u64,
    global: bool,
) -> (bool, bool) {
    use FlushOp::*;
    let pc = if c.pcide { pcid } else { 0 };
    let cur = if c.pcide { current } else { 0 };
    match op {
        Invlpg(v) => (v == va && (global || pc == cur), true),
        InvpcidAddr { pcid: p, va: v } => (
            v == va && p == pc && !global,
            c.invpcid && c.pcide && p <= PCID_MAX && canonical(v),
        ),
        InvpcidCtx(p) => (p == pc && !global, c.invpcid && c.pcide && p <= PCID_MAX),
        InvpcidAll => (true, c.invpcid),
        InvpcidAllNonGlobal => (!global, c.invpcid),
        Cr3Reload => (!global && pc == cur, true),
        Cr4PgeToggle => (true, true),
    }
}

#[cfg(test)]
mod pcid_tests {
    use super::*;
    const ALL_CAPS: [FlushCaps; 4] = [
        FlushCaps {
            invpcid: false,
            pcide: false,
        },
        FlushCaps {
            invpcid: false,
            pcide: true,
        },
        FlushCaps {
            invpcid: true,
            pcide: false,
        },
        FlushCaps {
            invpcid: true,
            pcide: true,
        },
    ];

    #[test]
    fn prefers_invpcid_and_falls_back() {
        let full = FlushCaps {
            invpcid: true,
            pcide: true,
        };
        let nopcid = FlushCaps {
            invpcid: false,
            pcide: true,
        };
        let k = 5;
        let u = k | KPTI_USER_PCID_BIT;
        assert_eq!(
            plan_addr(full, u, 0x4000, k),
            FlushOp::InvpcidAddr {
                pcid: u,
                va: 0x4000
            }
        );
        assert_eq!(plan_addr(nopcid, u, 0x4000, k), FlushOp::Cr4PgeToggle);
        assert_eq!(plan_ctx(full, u, k), FlushOp::InvpcidCtx(u));
        assert_eq!(plan_ctx(nopcid, k, k), FlushOp::Cr3Reload);
        assert_eq!(plan_all(full), FlushOp::InvpcidAll);
        assert_eq!(plan_all(nopcid), FlushOp::Cr4PgeToggle);
        assert_eq!(plan_all_nonglobal(full), FlushOp::InvpcidAllNonGlobal);
        assert_eq!(plan_all_nonglobal(ALL_CAPS[0]), FlushOp::Cr3Reload);
        // Non-canonical VA would #GP under INVPCID type 0.
        assert_eq!(
            plan_addr(full, u, 0x8000_0000_0000, k),
            FlushOp::Cr4PgeToggle
        );
    }

    #[test]
    fn dual_flush_hits_both_kpti_pcids() {
        for c in ALL_CAPS {
            for k in [0u16, 1, 7, 0x7ff] {
                for cur in [k, k | KPTI_USER_PCID_BIT] {
                    let ops = plan_local_dual(c, 0x7000_1000, cur);
                    for p in [k, k | KPTI_USER_PCID_BIT] {
                        for g in [false, true] {
                            assert!(ops.iter().all(|&o| model(o, c, cur, p, 0x7000_1000, g).1));
                            assert!(
                                ops.iter().any(|&o| model(o, c, cur, p, 0x7000_1000, g).0),
                                "{c:?} cur={cur} pcid={p} global={g}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn responder_flush_covers_every_pcid_and_global() {
        for c in ALL_CAPS {
            for p in [0u16, 3, 0x803, 0xfff] {
                for g in [false, true] {
                    assert_eq!(model(plan_all(c), c, 0, p, 0x1000, g), (true, true));
                    let ng = model(plan_all_nonglobal(c), c, 0, p, 0x1000, g);
                    assert!(ng.1 && (g || ng.0));
                }
            }
        }
    }
}

#[cfg(kani)]
mod pcid_proofs {
    use super::*;

    fn any_caps() -> FlushCaps {
        FlushCaps {
            invpcid: kani::any(),
            pcide: kani::any(),
        }
    }

    /// @proves_module:tlb
    /// `plan_addr` is legal and invalidates non-global (`pcid`, `va`).
    #[kani::proof]
    fn prove_plan_addr_sound() {
        let c = any_caps();
        let (pcid, va, cur): (u16, u64, u16) = (kani::any(), kani::any(), kani::any());
        kani::assume(cur <= PCID_MAX);
        let (hit, legal) = model(plan_addr(c, pcid, va, cur), c, cur, pcid, va, false);
        assert!(legal && hit);
    }

    /// @proves_module:tlb
    /// `plan_ctx` is legal and invalidates every non-global entry of `pcid`.
    #[kani::proof]
    fn prove_plan_ctx_sound() {
        let c = any_caps();
        let (pcid, va, cur): (u16, u64, u16) = (kani::any(), kani::any(), kani::any());
        kani::assume(cur <= PCID_MAX && pcid <= PCID_MAX);
        let (hit, legal) = model(plan_ctx(c, pcid, cur), c, cur, pcid, va, false);
        assert!(legal && hit);
    }

    /// @proves_module:tlb
    /// The responder's flush and the all-user flush are legal and complete.
    #[kani::proof]
    fn prove_plan_all_sound() {
        let c = any_caps();
        let (pcid, va, cur, g): (u16, u64, u16, bool) =
            (kani::any(), kani::any(), kani::any(), kani::any());
        kani::assume(cur <= PCID_MAX);
        assert_eq!(model(plan_all(c), c, cur, pcid, va, g), (true, true));
        let (hit, legal) = model(plan_all_nonglobal(c), c, cur, pcid, va, g);
        assert!(legal && (g || hit));
    }

    /// @proves_module:tlb
    /// KPTI: the initiator's local flush invalidates `va` in both the current
    /// PCID and its partner, global or not, without illegal instructions.
    #[kani::proof]
    fn prove_local_dual_covers_kpti_pair() {
        let c = any_caps();
        let (va, cur, g, user): (u64, u16, bool, bool) =
            (kani::any(), kani::any(), kani::any(), kani::any());
        kani::assume(cur <= PCID_MAX);
        let p = if user { cur ^ KPTI_USER_PCID_BIT } else { cur };
        let ops = plan_local_dual(c, va, cur);
        let a = model(ops[0], c, cur, p, va, g);
        let b = model(ops[1], c, cur, p, va, g);
        assert!(a.1 && b.1);
        assert!(a.0 || b.0);
    }
}

/// Guest selftest: a shootdown reaches and is acknowledged by every AP.
pub fn selftest() -> Result<usize, &'static str> {
    let n = registered_cpus();
    let before = stats().0;
    if !flush_page(0x7fff_0000_0000) {
        return Err("TLB shootdown not acknowledged by every CPU");
    }
    if n > 1 && stats().0 != before + 1 {
        return Err("TLB shootdown did not count a remote round");
    }
    let g = REQ_GEN.load(Ordering::SeqCst);
    for c in 0..NCPUS.load(Ordering::Acquire) as usize {
        if c != self_index()
            && ONLINE[c].load(Ordering::Acquire)
            && ACK[c].load(Ordering::Acquire) < g
        {
            return Err("TLB shootdown: an AP's ack is behind the request");
        }
    }
    // Per-root scope: a root no CPU ever loaded interrupts nobody. With
    // ROOT_SCOPE off it must still be acknowledged (falls back to every
    // user CPU).
    let before = stats().0;
    let expected_remote = usize::from(n > 1 && (kernel_root() == 0 || !ROOT_SCOPE));
    if !flush_root_cpus(0x000f_ffff_ffff_f000) || stats().0 != before + expected_remote as u64 {
        return Err("per-root shootdown scope mismatch");
    }
    Ok(n.saturating_sub(1))
}

#[cfg(kani)]
mod proofs {
    use super::*;

    const N: usize = 3; // CPU 0 initiates; 1 and 2 respond.

    /// Model of the other CPUs: whether each has the old translation cached,
    /// is inside a pinned usercopy through it, its acknowledged generation, and
    /// whether an IPI is pending. Responders run only at `relax` points.
    struct Model {
        target: [bool; N],
        pte_present: bool,
        cached: [bool; N],
        in_copy: [bool; N],
        pending: [bool; N],
        ack: [u64; N],
        req: u64,
        /// Generation of the PTE change under test.
        g_change: u64,
        responder_cpu: usize,
        /// CPU spinning in `acquire_step` as a second initiator (interrupts
        /// off, so IPIs are not delivered to it).
        waiting: [bool; N],
        /// Liveness mode: `relax` runs every other CPU fairly.
        fair: bool,
    }

    impl Model {
        /// Invariant: any CPU that acknowledged the change has no stale
        /// translation and is not copying through it.
        fn check(&self) {
            let mut c = 1;
            while c < N {
                if self.g_change != 0 && self.ack[c] >= self.g_change {
                    assert!(!self.cached[c] && !self.in_copy[c]);
                }
                c += 1;
            }
        }

        /// One nondeterministic step of some other CPU.
        fn step(&mut self) {
            let c: usize = kani::any();
            kani::assume(c >= 1 && c < N);
            match kani::any::<u8>() % 4 {
                // Hardware fills the TLB from a present PTE (speculation included).
                0 => {
                    if self.pte_present {
                        self.cached[c] = true;
                    }
                }
                // A usercopy starts through a live translation (interrupts off).
                1 => {
                    if self.pte_present || self.cached[c] {
                        self.cached[c] = true;
                        self.in_copy[c] = true;
                    }
                }
                2 => self.in_copy[c] = false,
                // A waiting initiator runs one production lock-wait step
                // (the lock is held by CPU 0); a pinned one may be mid-copy.
                3 if self.waiting[c] => {
                    self.responder_cpu = c;
                    let _ = acquire_step(self);
                }
                // The IPI is delivered only with interrupts enabled.
                _ => {
                    if self.pending[c] && !self.in_copy[c] && !self.waiting[c] {
                        self.pending[c] = false;
                        self.responder_cpu = c;
                        respond(self, c);
                    }
                }
            }
            self.check();
        }
    }

    impl Waiter for Model {
        fn try_acquire(&mut self) -> bool {
            false // CPU 0 holds the lock for the whole shootdown.
        }
        fn pinned(&self) -> bool {
            self.in_copy[self.responder_cpu]
        }
        fn pending(&self) -> bool {
            self.ack[self.responder_cpu] < self.req
        }
        fn answer(&mut self) {
            let c = self.responder_cpu;
            respond(self, c);
        }
    }

    impl Responder for Model {
        fn read_gen(&mut self) -> u64 {
            self.req
        }
        fn flush_all(&mut self) {
            self.cached[self.responder_cpu] = false;
        }
        fn ack(&mut self, cpu: usize, generation: u64) {
            self.ack[cpu] = generation;
            self.check();
        }
    }

    impl Initiator for Model {
        fn cpus(&self) -> usize {
            N
        }
        fn self_index(&self) -> usize {
            0
        }
        fn is_target(&self, cpu: usize) -> bool {
            self.target[cpu]
        }
        fn local_flush(&mut self, _va: u64) {
            self.cached[0] = false;
        }
        fn publish(&mut self, generation: u64) {
            self.req = generation;
            self.g_change = generation;
        }
        fn send_ipi(&mut self, cpu: usize) {
            self.pending[cpu] = true;
        }
        fn acked(&self, cpu: usize) -> u64 {
            self.ack[cpu]
        }
        fn relax(&mut self) {
            if !self.fair {
                self.step();
                return;
            }
            // Fair round: every other CPU finishes its copy, then either takes
            // the IPI (interrupts on) or runs one lock-wait step.
            let mut c = 1;
            while c < N {
                self.in_copy[c] = false;
                self.responder_cpu = c;
                if self.waiting[c] {
                    let _ = acquire_step(self);
                } else if self.pending[c] {
                    self.pending[c] = false;
                    respond(self, c);
                }
                self.check();
                c += 1;
            }
        }
    }

    /// @proves_module:tlb
    /// TLB shootdown ordering + usercopy pin: after an arbitrary interleaving
    /// of TLB fills, pinned usercopies and IPI deliveries on two other CPUs,
    /// if production `shootdown` returns `true` then no CPU still caches the
    /// unmapped translation or is copying through it, so the frame may be
    /// reused. Every acknowledgement also satisfies this (checked at each ack).
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_shootdown_ack_implies_no_stale_translation() {
        let mut m = Model {
            target: [true, true, kani::any()],
            pte_present: true,
            cached: [true, kani::any(), kani::any()],
            in_copy: [false, kani::any(), kani::any()],
            pending: [false; N],
            ack: [0; N],
            req: 0,
            g_change: 0,
            responder_cpu: 0,
            waiting: [false, kani::any(), kani::any()],
            fair: false,
        };
        // Non-target CPUs registered after the change: they flushed on
        // registration and so start clean.
        if !m.target[2] {
            m.cached[2] = false;
            m.in_copy[2] = false;
        }
        // Copies start through a cached translation.
        let mut c = 1;
        while c < N {
            if m.in_copy[c] {
                m.cached[c] = true;
            }
            c += 1;
        }
        // Prior traffic, then the initiator clears the PTE.
        m.step();
        m.pte_present = false;
        let mut generation: u64 = kani::any();
        kani::assume(generation < u64::MAX - 1);
        let ok = shootdown(&mut generation, &mut m, 0x4000, 3);
        if ok {
            let mut c = 0;
            while c < N {
                if c == 0 || m.target[c] {
                    assert!(!m.cached[c] && !m.in_copy[c]);
                }
                c += 1;
            }
        }
    }

    /// @proves_module:tlb
    /// Bounded liveness of production `shootdown` + `acquire_step` with two
    /// initiators: CPU 0 holds the lock; CPUs 1 and 2 are each arbitrarily a
    /// second initiator spinning with interrupts off, or idle, and may start
    /// inside a pinned copy. Under fair scheduling the shootdown is always
    /// acknowledged within 2 waits (no deadlock), and safety still holds.
    /// Removing the answer in `acquire_step` makes it FAIL.
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_two_initiators_never_deadlock() {
        let mut m = Model {
            target: [true, true, true],
            pte_present: false,
            cached: [true, kani::any(), kani::any()],
            in_copy: [false, kani::any(), kani::any()],
            pending: [false; N],
            ack: [0; N],
            req: 0,
            g_change: 0,
            responder_cpu: 0,
            waiting: [false, kani::any(), kani::any()],
            fair: true,
        };
        let mut c = 1;
        while c < N {
            if m.in_copy[c] {
                m.cached[c] = true;
            }
            c += 1;
        }
        let mut generation: u64 = kani::any();
        kani::assume(generation < u64::MAX - 1);
        assert!(shootdown(&mut generation, &mut m, 0x4000, 2));
        assert!(!m.cached[1] && !m.cached[2]);
    }

    /// @proves_module:tlb
    /// A pinned CPU never acknowledges from the lock wait: `acquire_step`
    /// gives up instead. Dropping the pinned check makes this FAIL.
    #[kani::proof]
    fn prove_pinned_waiter_never_acks() {
        let mut m = Model {
            target: [true, true, true],
            pte_present: false,
            cached: [false, true, false],
            in_copy: [false, true, false],
            pending: [false; N],
            ack: [0; N],
            req: kani::any(),
            g_change: 0,
            responder_cpu: 1,
            waiting: [false, true, false],
            fair: false,
        };
        kani::assume(m.req > 0);
        m.g_change = m.req;
        assert_eq!(acquire_step(&mut m), Wait::GiveUp);
        assert_eq!(m.ack[1], 0);
        assert!(m.in_copy[1] && m.cached[1]);
    }

    /// Scope rule: an AP that the initiator skipped (its `USER_CPU` bit read
    /// clear after the PTE change) never holds a stale user translation. The
    /// AP sets the bit (SeqCst) before loading the user root and can fill its
    /// TLB only after the load; the initiator clears the PTE, then reads the
    /// bit and flushes the AP iff set. All SeqCst interleavings are explored.
    #[kani::proof]
    #[kani::unwind(10)]
    fn prove_user_scope_skip_is_sound() {
        // AP program: 0 = set bit, 1 = load root, 2.. = may fill from the PTE.
        let mut ap_pc = 0u8;
        let mut bit = false;
        let mut skipped_at_scan = false;
        let mut loaded = false;
        let mut cached = false;
        // Initiator program: 0 = clear PTE, 1 = read bit and maybe flush.
        let mut init_pc = 0u8;
        let mut pte_present = true;
        let mut steps = 0;
        while steps < 8 {
            steps += 1;
            if init_pc < 2 && (ap_pc >= 3 || kani::any()) {
                if init_pc == 0 {
                    pte_present = false;
                } else if bit {
                    cached = false; // targeted: IPI flush + ack
                } else {
                    skipped_at_scan = true;
                }
                init_pc += 1;
            } else {
                // Hardware may fill from the live root at any step (speculation).
                if loaded && pte_present && kani::any() {
                    cached = true;
                } else {
                    match ap_pc {
                        0 => bit = true,
                        1 => loaded = true,
                        _ => {}
                    }
                    ap_pc = ap_pc.saturating_add(1);
                }
            }
        }
        if init_pc == 2 {
            assert!(!cached, "skipped AP kept a stale user translation");
        }
        // Mutation check: without the bit-before-load order the skip is unsound.
        kani::cover!(
            skipped_at_scan && loaded,
            "skipped AP later loaded the user root"
        );
    }
}

/// The same production `shootdown` / `respond` code over an operational
/// x86-TSO machine (Owens, Sarkar, Sewell, "A better x86 memory model:
/// x86-TSO") instead of sequential consistency.
///
/// Each CPU has a FIFO store buffer. A plain `mov` store (Release / Relaxed
/// stores, and the `write_volatile` PTE clear) enters the buffer; any step may
/// drain the oldest entry of any CPU to memory. Loads (every ordering, incl.
/// SeqCst, compile to `mov`) forward from the CPU's own buffer, else read
/// memory. Locked instructions (the SeqCst `xchg` in `publish`) and
/// serializing instructions (`invlpg` in `local_flush`, `mov cr3` / `invpcid`
/// in `flush_all`) drain the CPU's buffer first. The hardware page walker
/// reads memory only, never a store buffer, so a TLB fill can see a PTE the
/// initiator has already overwritten in its buffer: that is exactly the TSO
/// hazard the SC model cannot express.
///
/// Interleaving reduction: every memory event goes through a hook that first
/// lets the environment take any number (bounded by the unwind) of
/// nondeterministic steps: drains, TLB fills, IPI deliveries running the
/// production `respond`. A responder's body runs nested in such a hook, so
/// initiator instructions do not interleave inside it; that loses nothing,
/// because the only initiator events are loads of `ACK` and the IPI send, and
/// `respond`'s single shared store (the ack) stays buffered until a drain that
/// may happen at any later point.
#[cfg(kani)]
mod tso_proofs {
    use super::*;

    const N: usize = 3;
    const SB: usize = 3;
    const PTE: u8 = 0;
    const REQ: u8 = 1;
    const fn ack_loc(c: usize) -> u8 {
        2 + c as u8
    }
    const LOCS: usize = 2 + N;

    struct Tso {
        mem: [u64; LOCS],
        sb: [[(u8, u64); SB]; N],
        sb_len: [usize; N],
        /// TLB holds the translation of the unmapped page.
        cached: [bool; N],
        target: [bool; N],
        pending: [bool; N],
        /// Which CPU's code is executing a hook (0 = initiator).
        cur: usize,
        /// Mutations, for the non-vacuity covers.
        publish_locked: bool,
        local_flush_serializes: bool,
        responder_flush_serializes: bool,
        /// Liveness mode: relax drains everything and delivers every IPI.
        fair: bool,
        depth: u8,
        /// Mutation: the PTE clear is issued after the generation is published.
        pte_after_publish: bool,
    }

    impl Tso {
        fn drain_one(&mut self, c: usize) {
            if self.sb_len[c] == 0 {
                return;
            }
            let (l, v) = self.sb[c][0];
            self.mem[l as usize] = v;
            let mut i = 1;
            while i < SB {
                self.sb[c][i - 1] = self.sb[c][i];
                i += 1;
            }
            self.sb_len[c] -= 1;
        }
        fn drain_all(&mut self, c: usize) {
            while self.sb_len[c] > 0 {
                self.drain_one(c);
            }
        }
        fn store(&mut self, c: usize, l: u8, v: u64) {
            if self.sb_len[c] == SB {
                self.drain_one(c); // a full buffer stalls until it drains
            }
            self.sb[c][self.sb_len[c]] = (l, v);
            self.sb_len[c] += 1;
        }
        fn load(&self, c: usize, l: u8) -> u64 {
            let mut i = self.sb_len[c];
            while i > 0 {
                i -= 1;
                if self.sb[c][i].0 == l {
                    return self.sb[c][i].1; // store forwarding
                }
            }
            self.mem[l as usize]
        }
        /// The hardware walker: memory only.
        fn walk_fill(&mut self, c: usize) {
            if self.mem[PTE as usize] != 0 {
                self.cached[c] = true;
            }
        }
        /// Some environment steps before the next memory event.
        fn env(&mut self) {
            if self.depth > 0 {
                return; // inside a responder: its own events still drain/fill
            }
            let mut k = 0;
            while k < 2 && kani::any() {
                k += 1;
                let c: usize = kani::any();
                kani::assume(c < N);
                match kani::any::<u8>() % 3 {
                    0 => self.drain_one(c),
                    1 => self.walk_fill(c),
                    _ => self.deliver(c),
                }
            }
        }
        fn deliver(&mut self, c: usize) {
            if c != 0 && self.pending[c] {
                self.pending[c] = false;
                let saved = self.cur;
                self.cur = c;
                self.depth += 1;
                respond(self, c);
                self.depth -= 1;
                self.cur = saved;
            }
        }
        fn safe_for(&self, c: usize, g: u64) {
            if self.mem[ack_loc(c) as usize] >= g || self.load(0, ack_loc(c)) >= g {
                assert!(!self.cached[c] || self.mem[PTE as usize] != 0);
            }
        }
    }

    impl Responder for Tso {
        fn read_gen(&mut self) -> u64 {
            self.load(self.cur, REQ)
        }
        fn flush_all(&mut self) {
            let c = self.cur;
            if self.responder_flush_serializes {
                self.drain_all(c);
            }
            self.cached[c] = false;
            // Speculative walks may refill right after the flush.
            if kani::any() {
                self.walk_fill(c);
            }
        }
        fn ack(&mut self, cpu: usize, generation: u64) {
            self.store(self.cur, ack_loc(cpu), generation);
        }
    }

    impl Initiator for Tso {
        fn cpus(&self) -> usize {
            N
        }
        fn self_index(&self) -> usize {
            0
        }
        fn is_target(&self, cpu: usize) -> bool {
            self.target[cpu]
        }
        fn local_flush(&mut self, _va: u64) {
            self.env();
            if self.local_flush_serializes {
                self.drain_all(0);
            }
            self.cached[0] = false;
        }
        fn publish(&mut self, generation: u64) {
            self.env();
            if self.pte_after_publish {
                self.store(0, REQ, generation);
                self.store(0, PTE, 0);
                return;
            }
            if self.publish_locked {
                self.drain_all(0);
                self.mem[REQ as usize] = generation;
            } else {
                self.store(0, REQ, generation);
            }
        }
        fn send_ipi(&mut self, cpu: usize) {
            self.env();
            self.pending[cpu] = true;
        }
        fn acked(&self, cpu: usize) -> u64 {
            self.load(0, ack_loc(cpu))
        }
        fn relax(&mut self) {
            if self.fair {
                let mut c = 0;
                while c < N {
                    self.drain_all(c);
                    c += 1;
                }
                let mut c = 1;
                while c < N {
                    self.deliver(c);
                    self.drain_all(c);
                    c += 1;
                }
            } else {
                self.env();
            }
        }
    }

    fn machine(fair: bool) -> Tso {
        let mut m = Tso {
            mem: [0; LOCS],
            sb: [[(0, 0); SB]; N],
            sb_len: [0; N],
            cached: [true, kani::any(), kani::any()],
            target: [true, true, kani::any()],
            pending: [false; N],
            cur: 0,
            publish_locked: true,
            local_flush_serializes: true,
            responder_flush_serializes: true,
            fair,
            depth: 0,
            pte_after_publish: false,
        };
        m.mem[PTE as usize] = 1;
        // A non-target CPU registered (and flushed) after the PTE change.
        if !m.target[2] {
            m.cached[2] = false;
        }
        let g0: u64 = kani::any();
        kani::assume(g0 < 1000);
        m.mem[REQ as usize] = g0;
        let mut c = 1;
        while c < N {
            let a: u64 = kani::any();
            kani::assume(a <= g0);
            m.mem[ack_loc(c) as usize] = a;
            c += 1;
        }
        m
    }

    /// Initiator: the paging code's plain `write_volatile` PTE clear (into
    /// CPU 0's store buffer), then production `shootdown`.
    fn run(m: &mut Tso, spins: u32) -> (bool, u64) {
        if !m.pte_after_publish {
            m.store(0, PTE, 0);
        }
        let mut generation = m.mem[REQ as usize];
        let ok = shootdown(&mut generation, m, 0x4000, spins);
        (ok, generation)
    }

    /// @proves_module:tlb
    /// TSO safety: over every x86-TSO execution (store buffers, arbitrary
    /// drains, walker reads of memory, speculative refills right after a
    /// flush), if production `shootdown` returns `true` then no target CPU
    /// can still use the old translation: any cached entry was filled while
    /// the PTE in memory was already cleared is impossible, and the PTE clear
    /// has reached memory, so later walks see it.
    #[kani::proof]
    #[kani::unwind(5)]
    fn prove_tso_shootdown_ack_implies_no_stale_translation() {
        let mut m = machine(false);
        let (ok, _g) = run(&mut m, 2);
        if ok {
            // The PTE clear is globally visible (walkers can never refill).
            assert_eq!(m.mem[PTE as usize], 0);
            let mut c = 0;
            while c < N {
                if c == 0 || m.target[c] {
                    assert!(!m.cached[c], "stale translation survived a TSO shootdown");
                }
                c += 1;
            }
        }
        kani::cover!(ok, "shootdown completes under TSO");
    }

    /// Non-vacuity (mutation): publish the generation before the PTE clear,
    /// with plain `MOV`s and a non-serializing local flush. A responder can
    /// then read `g`, flush, refill from the still-present PTE in memory and
    /// ack, so `shootdown` returns `true` with a stale translation.
    /// `should_panic`: the suite FAILS if this mutant is ever proved safe.
    /// (Dropping only the `XCHG` is NOT a bug under TSO: FIFO store buffers
    /// keep the PTE clear ahead of `REQ_GEN`; this harness's earlier
    /// version showed exactly that.)
    #[kani::proof]
    #[kani::should_panic]
    #[kani::unwind(5)]
    fn mutant_tso_unlocked_publish_is_unsound() {
        let mut m = machine(false);
        m.publish_locked = false;
        m.local_flush_serializes = false;
        m.pte_after_publish = true;
        let (ok, _g) = run(&mut m, 2);
        if ok {
            assert!(!m.cached[1], "TSO mutant: stale translation after ok");
        }
    }

    /// @proves_module:tlb
    /// TSO liveness (bounded, fair): if every CPU eventually drains its
    /// store buffer and takes pending IPIs, production `shootdown` succeeds
    /// within one relax for every target set and every initial ack state.
    #[kani::proof]
    #[kani::unwind(5)]
    fn prove_tso_shootdown_live_under_fair_drain() {
        let mut m = machine(true);
        let (ok, g) = run(&mut m, 1);
        assert!(ok);
        let mut c = 1;
        while c < N {
            if m.target[c] {
                assert!(m.mem[ack_loc(c) as usize] >= g && !m.cached[c]);
            }
            c += 1;
        }
    }

    /// Per-CPU view for the all-N liveness proof: under fair scheduling a
    /// responder's TSO behaviour is independent of every other CPU (it reads
    /// `REQ_GEN`, flushes its own TLB, writes only its own `ACK` slot), and
    /// `prove_tso_shootdown_live_under_fair_drain` establishes the per-CPU
    /// lemma "one fair round leaves `ack[c] == g` visible to the initiator".
    /// This model takes that lemma as its `relax` and lets every count of
    /// CPUs up to `MAX_CPUS`, every target set, every initiator index and
    /// every initial ack state vary symbolically.
    struct Many {
        n: usize,
        me: usize,
        target: [bool; MAX_CPUS],
        ack: [u64; MAX_CPUS],
        req: u64,
        pending: [bool; MAX_CPUS],
        relaxed: u32,
    }

    impl Initiator for Many {
        fn cpus(&self) -> usize {
            self.n
        }
        fn self_index(&self) -> usize {
            self.me
        }
        fn is_target(&self, cpu: usize) -> bool {
            self.target[cpu]
        }
        fn local_flush(&mut self, _va: u64) {}
        fn publish(&mut self, generation: u64) {
            self.req = generation;
        }
        fn send_ipi(&mut self, cpu: usize) {
            self.pending[cpu] = true;
        }
        fn acked(&self, cpu: usize) -> u64 {
            self.ack[cpu]
        }
        fn relax(&mut self) {
            self.relaxed += 1;
            let mut c = 0;
            while c < self.n {
                if self.pending[c] {
                    self.pending[c] = false;
                    self.ack[c] = self.req; // per-CPU TSO lemma
                }
                c += 1;
            }
        }
    }

    /// @proves_module:tlb
    /// Liveness for every CPU count the kernel supports (1..=MAX_CPUS):
    /// production `shootdown` succeeds after exactly one fair round, every
    /// target ends acked at `g`, and no non-target is disturbed.
    #[kani::proof]
    #[kani::unwind(258)]
    fn prove_shootdown_live_all_cpu_counts() {
        let n: usize = kani::any();
        kani::assume(n >= 1 && n <= MAX_CPUS);
        let me: usize = kani::any();
        kani::assume(me < n);
        let g0: u64 = kani::any();
        kani::assume(g0 < u64::MAX - 1);
        let ack: [u64; MAX_CPUS] = kani::any();
        let mut c = 0;
        while c < MAX_CPUS {
            kani::assume(ack[c] <= g0);
            c += 1;
        }
        let mut m = Many {
            n,
            me,
            target: kani::any(),
            ack,
            req: g0,
            pending: [false; MAX_CPUS],
            relaxed: 0,
        };
        let before = m.ack;
        let mut generation = g0;
        assert!(shootdown(&mut generation, &mut m, 0x4000, 1));
        assert!(m.relaxed <= 1);
        let k: usize = kani::any();
        kani::assume(k < n && k != me);
        if m.target[k] {
            assert_eq!(m.ack[k], generation);
        } else {
            assert_eq!(m.ack[k], before[k]);
        }
    }

    /// @proves_module:tlb
    /// Responder independence (the frame condition behind the all-N liveness
    /// composition), on the production `respond` + `X86Responder` over the
    /// production `REQ_GEN` / `ACK` statics: responding on CPU `c` writes
    /// exactly `ACK[c] := REQ_GEN`, leaves every other `ACK[k]` and `REQ_GEN`
    /// unchanged, and its result does not depend on any other ack slot. Since
    /// responders only read `REQ_GEN` (never written by a responder) and write
    /// disjoint slots, any interleaving of responders commutes, so the per-CPU
    /// fair-round lemma holds for each CPU regardless of the others.
    /// (`flush_all` touches only the executing CPU's TLB: `mov cr3`/`invpcid`.)
    #[kani::proof]
    #[kani::unwind(258)]
    fn prove_respond_frame_condition() {
        let g: u64 = kani::any();
        REQ_GEN.store(g, Ordering::SeqCst);
        let mut before = [0u64; MAX_CPUS];
        let mut k = 0;
        while k < MAX_CPUS {
            let v: u64 = kani::any();
            ACK[k].store(v, Ordering::Relaxed);
            before[k] = v;
            k += 1;
        }
        let c: usize = kani::any();
        kani::assume(c < MAX_CPUS);
        respond(&mut X86Responder, c);
        assert_eq!(REQ_GEN.load(Ordering::SeqCst), g);
        assert_eq!(ACK[c].load(Ordering::Relaxed), g);
        let j: usize = kani::any();
        kani::assume(j < MAX_CPUS && j != c);
        assert_eq!(ACK[j].load(Ordering::Relaxed), before[j]);
    }
}

/// Model of one CPU's root set for [`rootset`]: every slot access first runs
/// `hook`, where the other actors may step: the hardware walker fills from
/// the loaded root, a shootdown IPI interrupts (full flush + `prune`), and
/// the initiator clears root `R`'s PTE and then evaluates `holds(R)`.
/// Modeling assumption: the initiator's `holds` read is one atomic step.
/// Under x86-TSO the reader can see a mix of old and new slot values from a
/// concurrent `prune`, but `prune` writes the kept roots before it clears
/// anything, so every mix still contains every root that may be cached.
#[cfg(any(kani, test))]
mod rootset_model {
    use super::rootset::{self, SLOTS, Slots};

    pub const K: u64 = 0x1000;
    pub const R: u64 = 0x2000;

    pub struct M {
        pub slots: [u64; SLOTS],
        pub ovf: bool,
        pub last: u64,
        pub cur: u64,
        pub cached_r: bool,
        pub pte: bool,
        pub init_pc: u8,
        pub skipped_at_scan: bool,
        pub in_irq: bool,
        pub irqs: u8,
        pub choice: fn(&mut M) -> u8,
    }

    struct Raw<'a>(&'a M);
    impl Slots for Raw<'_> {
        fn get(&self, i: usize) -> u64 {
            self.0.slots[i]
        }
        fn cas_free(&mut self, _: usize, _: u64) -> bool {
            unreachable!()
        }
        fn set(&mut self, _: usize, _: u64) {}
        fn ovf(&self) -> bool {
            self.0.ovf
        }
        fn set_ovf(&mut self, _: bool) {}
        fn last(&self) -> u64 {
            self.0.last
        }
        fn set_last(&mut self, _: u64) {}
    }

    impl M {
        pub fn new(choice: fn(&mut M) -> u8) -> Self {
            M {
                slots: [0; SLOTS],
                ovf: false,
                last: 0,
                cur: K,
                cached_r: false,
                pte: true,
                init_pc: 0,
                skipped_at_scan: false,
                in_irq: false,
                irqs: 0,
                choice,
            }
        }
        pub fn initiator_step(&mut self) {
            match self.init_pc {
                0 => self.pte = false,
                1 => {
                    if rootset::holds(&Raw(self), R) {
                        self.cached_r = false; // targeted: IPI flush + ack
                    } else {
                        self.skipped_at_scan = true;
                        assert!(!self.cached_r, "root scan skipped a cached translation");
                    }
                }
                _ => return,
            }
            self.init_pc += 1;
        }
        pub fn irq_prune(&mut self) {
            self.in_irq = true;
            self.irqs += 1;
            self.cached_r = false; // full flush of every PCID
            let cur = self.cur;
            rootset::prune(self, cur, K);
            self.in_irq = false;
        }
        pub fn hook(&mut self) {
            match (self.choice)(self) {
                1 if self.cur == R && self.pte => self.cached_r = true,
                2 => self.initiator_step(),
                3 if !self.in_irq && self.irqs < 2 => self.irq_prune(),
                _ => {}
            }
        }
        /// `write_cr3`: note (with hooks inside), then load.
        pub fn switch(&mut self, root: u64) {
            if root != K {
                rootset::note(self, root);
            }
            self.hook();
            self.cur = root;
        }
    }

    impl Slots for M {
        fn get(&self, i: usize) -> u64 {
            self.slots[i]
        }
        fn cas_free(&mut self, i: usize, root: u64) -> bool {
            self.hook();
            if self.slots[i] == 0 {
                self.slots[i] = root;
                true
            } else {
                false
            }
        }
        fn set(&mut self, i: usize, v: u64) {
            self.hook();
            self.slots[i] = v;
        }
        fn ovf(&self) -> bool {
            self.ovf
        }
        fn set_ovf(&mut self, v: bool) {
            self.hook();
            self.ovf = v;
        }
        fn last(&self) -> u64 {
            self.last
        }
        fn set_last(&mut self, root: u64) {
            self.hook();
            self.last = root;
        }
    }
}

#[cfg(kani)]
mod rootset_proofs {
    use super::rootset_model::*;

    fn any_choice(_: &mut M) -> u8 {
        kani::any()
    }

    /// Start from a reachable overflow: R is cached but absent from all slots.
    /// Race the subsequent switch, full flush/prune and initiator scan.
    #[kani::proof]
    #[kani::unwind(8)]
    fn prove_root_scope_overflow_skip_is_sound() {
        let mut m = M::new(|_| 0);
        for i in 0..super::rootset::SLOTS {
            m.switch(0x3000 + (i as u64) * 0x1000);
        }
        m.switch(R);
        m.cached_r = true; // legal walker fill while R is loaded, PTE present
        assert!(m.ovf && !m.slots.contains(&R));
        m.choice = any_choice;
        m.switch(if kani::any() {
            K
        } else if kani::any() {
            R
        } else {
            0x3000
        });
        m.hook();
        while m.init_pc < 2 {
            m.initiator_step();
        }
        assert!(!m.cached_r);
        kani::cover!(m.ovf);
        kani::cover!(!m.ovf);
        kani::cover!(m.skipped_at_scan, "formerly overflowing CPU safely skipped");
    }

    /// Per-root scope: a CPU the initiator skipped (`holds(R)` false after
    /// the PTE change) never keeps a stale translation of `R`, across any
    /// modeled interleaving of up to four root switches, IPI
    /// prunes interrupting `note` at every slot access, and walker fills.
    #[kani::proof]
    #[kani::unwind(8)]
    fn prove_root_scope_skip_is_sound() {
        let mut m = M::new(any_choice);
        let roots = [R, 0x3000, 0x4000, 0x5000, 0x6000, K];
        let mut n = 0;
        while n < 4 {
            n += 1;
            let i: usize = kani::any();
            kani::assume(i < roots.len());
            m.switch(roots[i]);
            m.hook();
        }
        while m.init_pc < 2 {
            m.initiator_step();
        }
        assert!(!m.cached_r, "skipped CPU kept a stale translation of R");
        // Non-vacuity: the skip happens and so does a stale-prone fill.
        kani::cover!(m.init_pc == 2 && m.cur == R);
    }
}

#[cfg(test)]
mod rootset_tests {
    use super::rootset::{self, SLOTS};
    use super::rootset_model::*;

    #[test]
    fn kernel_root_is_never_a_scope() {
        let k = 0x1000;
        assert_eq!(
            crate::tlb_plan::root_filter(true, k, k),
            0,
            "kernel root targets every user CPU"
        );
        assert_eq!(crate::tlb_plan::root_filter(true, 0, k), 0);
        assert_eq!(crate::tlb_plan::root_filter(true, 0x5000, 0), 0x5000);
        assert_eq!(crate::tlb_plan::root_filter(true, 0x5000, k), 0x5000);
    }

    #[test]
    fn root_scope_filter_matches_flag() {
        let k = 0x1000;
        for r in [0, k, 0x5000, 0xdead_0000] {
            let want = if super::ROOT_SCOPE {
                crate::tlb_plan::root_filter(true, r, k)
            } else {
                0
            };
            assert_eq!(super::effective_root(r, k), want);
        }
        assert!(
            super::ROOT_SCOPE,
            "H10/K-c: root-scoped shootdowns are enabled"
        );
    }

    fn quiet(_: &mut M) -> u8 {
        0
    }

    #[test]
    fn note_prune_holds() {
        let mut m = M::new(quiet);
        assert!(!rootset::holds(&m, R));
        m.switch(R);
        assert!(rootset::holds(&m, R));
        m.switch(0x3000);
        // R's PCID-tagged entries may survive the switch away.
        assert!(rootset::holds(&m, R));
        m.irq_prune();
        assert!(!rootset::holds(&m, R), "a full flush drops R");
        assert!(rootset::holds(&m, 0x3000), "loaded root kept");
        for r in 1..=(SLOTS as u64 + 1) {
            m.switch(0x10_0000 * r);
        }
        assert!(
            m.ovf && rootset::holds(&m, 0xdead_0000),
            "overflow targets all"
        );
        m.irq_prune();
        assert!(!m.ovf && !rootset::holds(&m, 0xdead_0000));
        m.switch(K);
        m.irq_prune();
        assert!(m.slots.iter().all(|&s| s != K), "kernel root never tracked");
    }
}

#[cfg(test)]
mod range_flush_tests {
    use super::*;

    /// Callers that change several pages but publish one shootdown (e.g.
    /// `flush_root_cpus`, batched unmaps) rely on every responder flushing its
    /// whole TLB. This breaks if `respond` ever flushes less (the `Responder`
    /// trait carries no VA to flush by).
    #[test]
    fn respond_always_flushes_all() {
        struct Rec {
            generation_: u64,
            flushes: u32,
            acked: Option<(usize, u64)>,
        }
        impl Responder for Rec {
            fn read_gen(&mut self) -> u64 {
                self.generation_
            }
            fn flush_all(&mut self) {
                assert!(self.acked.is_none(), "flush must precede the ack");
                self.flushes += 1;
            }
            fn ack(&mut self, cpu: usize, generation: u64) {
                self.acked = Some((cpu, generation));
            }
        }
        for g in [1, 2, u64::MAX] {
            let mut r = Rec {
                generation_: g,
                flushes: 0,
                acked: None,
            };
            respond(&mut r, 3);
            assert_eq!(r.flushes, 1);
            assert_eq!(r.acked, Some((3, g)));
        }
    }

    /// A late responder must not credit a request published after its flush.
    #[test]
    fn responder_credits_only_the_generation_sampled_before_flush() {
        struct LateResponder {
            published: u64,
            credited: Option<u64>,
        }
        impl Responder for LateResponder {
            fn read_gen(&mut self) -> u64 {
                self.published
            }
            fn flush_all(&mut self) {
                // Previous initiator timed out. The next publication becomes
                // visible just after this CPU finishes its invalidation.
                self.published += 1;
            }
            fn ack(&mut self, _: usize, generation: u64) {
                self.credited = Some(generation);
            }
        }
        let mut cpu = LateResponder {
            published: 7,
            credited: None,
        };
        respond(&mut cpu, 1);
        assert_eq!(cpu.published, 8);
        assert_eq!(
            cpu.credited,
            Some(7),
            "late responder credited a newer request"
        );
    }

    /// `flush_root_cpus` / `flush_all_cpus` use `plan_all` locally, which
    /// must drop every PCID's entries (both KPTI halves), never one context.
    #[test]
    fn local_full_flush_covers_every_pcid() {
        for invpcid in [false, true] {
            for pcide in [false, true] {
                let op = plan_all(FlushCaps { invpcid, pcide });
                assert!(
                    matches!(op, FlushOp::InvpcidAll | FlushOp::Cr4PgeToggle),
                    "{op:?}"
                );
            }
        }
    }
}

#[cfg(test)]
mod self_index_tests {
    use super::*;

    #[test]
    fn self_index_hot_path_does_not_scan() {
        let rev: [AtomicU32; 8] = [const { AtomicU32::new(0) }; 8];
        rev[5].store(3 + 1, Ordering::Release);
        let mut scans = 0;
        assert_eq!(
            index_of_apic(5, &rev, |_| {
                scans += 1;
                9
            }),
            3
        );
        assert_eq!(scans, 0, "registered APIC id must not scan APIC_ID");
        assert_eq!(
            index_of_apic(6, &rev, |_| {
                scans += 1;
                2
            }),
            2
        );
        assert_eq!(
            index_of_apic(4000, &rev, |_| {
                scans += 1;
                7
            }),
            7
        );
        assert_eq!(scans, 2, "unregistered or large ids fall back to the scan");
    }
}

#[cfg(test)]
mod retry_tests {
    use crate::tlb_ack::{Initiator, shootdown_rounds};

    struct Pair {
        remote: bool,
        flushes: u32,
        ipis: u32,
        published: u64,
        ack: u64,
        accept_at: u32,
    }

    impl Initiator for Pair {
        fn cpus(&self) -> usize {
            2
        }
        fn self_index(&self) -> usize {
            0
        }
        fn is_target(&self, cpu: usize) -> bool {
            cpu == 0 || self.remote
        }
        fn local_flush(&mut self, va: u64) {
            assert_eq!(va, 0x4000);
            self.flushes += 1;
        }
        fn publish(&mut self, generation: u64) {
            assert_eq!(self.flushes, self.ipis + 1);
            assert_eq!(self.published.checked_add(1), Some(generation));
            self.published = generation;
        }
        fn send_ipi(&mut self, cpu: usize) {
            assert_eq!(cpu, 1);
            self.ipis += 1;
            // A delayed ACK from the previous round must not certify this one.
            self.ack = self.published - u64::from(self.ipis < self.accept_at);
        }
        fn acked(&self, _: usize) -> u64 {
            self.ack
        }
        fn relax(&mut self) {}
    }

    #[test]
    fn retry_budget_and_terminal_generation() {
        for start in [0, u64::MAX - 2, u64::MAX - 1, u64::MAX] {
            for remote in [false, true] {
                for accept_at in 1..=4 {
                    let mut generation = start;
                    let mut pair = Pair {
                        remote,
                        flushes: 0,
                        ipis: 0,
                        published: start,
                        ack: start,
                        accept_at,
                    };
                    let ok = shootdown_rounds(&mut generation, &mut pair, 0x4000, 1, 2);
                    let available = (u64::MAX - start).min(3) as u32;
                    let sent = if remote { available.min(accept_at) } else { 0 };
                    assert_eq!(ok, !remote || accept_at <= available);
                    assert_eq!(pair.ipis, sent);
                    assert_eq!(generation, start + u64::from(sent));
                    assert_eq!(pair.published, generation);
                    assert_eq!(
                        pair.flushes,
                        if !remote {
                            1
                        } else if ok {
                            sent
                        } else {
                            3
                        }
                    );
                }
            }
        }
    }
}

#[cfg(kani)]
mod ipi_count_proofs {
    use super::*;

    const N: usize = 4;

    struct Count {
        n: usize,
        me: usize,
        target: [bool; N],
        ipis: [u8; N],
        req: u64,
        ack: [u64; N],
    }

    impl Initiator for Count {
        fn cpus(&self) -> usize {
            self.n
        }
        fn self_index(&self) -> usize {
            self.me
        }
        fn is_target(&self, cpu: usize) -> bool {
            self.target[cpu]
        }
        fn local_flush(&mut self, _va: u64) {}
        fn publish(&mut self, generation: u64) {
            self.req = generation;
        }
        fn send_ipi(&mut self, cpu: usize) {
            self.ipis[cpu] += 1;
            self.ack[cpu] = self.req;
        }
        fn acked(&self, cpu: usize) -> u64 {
            self.ack[cpu]
        }
        fn relax(&mut self) {}
    }

    /// @proves_module:tlb
    /// H10/K-c precision: the production `shootdown` over the production
    /// target rule (`wants_ipi`) sends exactly one IPI to every CPU other
    /// than the initiator that is online, may run user code (user-scoped
    /// flush) and may cache the root (root-scoped flush), and none to any
    /// other CPU. So the IPI count equals the number of root holders.
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_ipi_count_equals_root_holders() {
        let n: usize = kani::any();
        kani::assume(n >= 1 && n <= N);
        let me: usize = kani::any();
        kani::assume(me < n);
        let online: [bool; N] = kani::any();
        let user: [bool; N] = kani::any();
        let holds: [bool; N] = kani::any();
        let user_only: bool = kani::any();
        let root: u64 = kani::any();
        let mut target = [false; N];
        let mut c = 0;
        while c < N {
            target[c] = wants_ipi(online[c], user_only, || user[c], root, || holds[c]);
            c += 1;
        }
        let g0: u64 = kani::any();
        let mut m = Count {
            n,
            me,
            target,
            ipis: [0; N],
            req: g0,
            ack: [g0; N],
        };
        let mut generation = g0;
        let ok = shootdown(&mut generation, &mut m, 0x4000, 1);
        let mut want = 0u32;
        let mut got = 0u32;
        let mut c = 0;
        while c < n {
            let spec = c != me && online[c] && (!user_only || user[c]) && (root == 0 || holds[c]);
            assert_eq!(m.ipis[c], u8::from(spec && g0 != u64::MAX));
            want += spec as u32;
            got += m.ipis[c] as u32;
            c += 1;
        }
        // No remote target needs a generation. Otherwise exhaustion must
        // reject even if every stale ACK cell already contains MAX.
        assert_eq!(ok, want == 0 || g0 != u64::MAX);
        let issued = want != 0 && g0 != u64::MAX;
        assert_eq!(generation, if issued { g0 + 1 } else { g0 });
        assert_eq!(m.req, generation);
        assert_eq!(got, if issued { want } else { 0 });
        kani::cover!(g0 == u64::MAX - 1 && issued, "last generation issued");
        kani::cover!(g0 == u64::MAX && !ok, "remote flush refused");
        kani::cover!(g0 == u64::MAX && ok, "local-only flush permitted");
        kani::cover!(root != 0 && got == 1 && n == N);
    }

    /// Racy targets: every `is_target` read returns a fresh arbitrary value
    /// (CPUs load/drop the root, go online/offline between reads), as with
    /// the production `X86`, which re-reads `ONLINE`/`USER_CPU`/root slots on
    /// every scan. Phases: 0 = detect scan, 1 = send scan (after `publish`),
    /// 2 = ack scans (after the first `acked`).
    struct Racy {
        n: usize,
        me: usize,
        reads: core::cell::Cell<u32>,
        phase: core::cell::Cell<u8>,
        /// The value the send scan read for each CPU.
        seen: core::cell::Cell<[bool; N]>,
        read_mask: core::cell::Cell<u32>,
        ipis: [u8; N],
        rounds: u32,
        req: u64,
        ack: [u64; N],
    }

    impl Initiator for Racy {
        fn cpus(&self) -> usize {
            self.n
        }
        fn self_index(&self) -> usize {
            self.me
        }
        fn is_target(&self, cpu: usize) -> bool {
            self.reads.set(self.reads.get() + 1);
            let t: bool = kani::any();
            // First read of each CPU after `publish` is the send scan's (the
            // ack scan re-reads CPU 0 before its first `acked`).
            if self.phase.get() == 1 && self.read_mask.get() & (1 << cpu) == 0 {
                self.read_mask.set(self.read_mask.get() | (1 << cpu));
                let mut s = self.seen.get();
                s[cpu] = t;
                self.seen.set(s);
            }
            t
        }
        fn local_flush(&mut self, _va: u64) {
            self.phase.set(0);
            self.seen.set([false; N]);
        }
        fn publish(&mut self, generation: u64) {
            self.req = generation;
            self.rounds += 1;
            self.phase.set(1);
            self.read_mask.set(0);
        }
        fn send_ipi(&mut self, cpu: usize) {
            assert_eq!(self.phase.get(), 1, "IPI only from the send scan");
            self.ipis[cpu] += 1;
            // Arbitrary responder: acks this round or stays stale.
            if kani::any() {
                self.ack[cpu] = self.req;
            }
        }
        fn acked(&self, cpu: usize) -> u64 {
            self.phase.set(2);
            self.ack[cpu]
        }
        fn relax(&mut self) {}
    }

    /// @proves_module:tlb
    /// H10 exact count under races: for one production `shootdown` round
    /// whose `is_target` answers change arbitrarily between reads, the
    /// initiator sends exactly one IPI to each CPU other than itself that
    /// the send scan observed as a target, none to any other CPU, none
    /// before `publish`, and at most `n - 1` in total. Over the production
    /// retry glue `shootdown_rounds`, the total is exactly the sum of the
    /// per-round send-scan counts and at most `(retries + 1) * (n - 1)`.
    /// This is the tight bound: an exact global count of hardware cache
    /// holders is impossible (`TlbTargets.exact_impossible`).
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_ipi_count_exact_per_send_scan_under_races() {
        let n: usize = kani::any();
        kani::assume(n >= 1 && n <= N);
        let me: usize = kani::any();
        kani::assume(me < n);
        let g0: u64 = kani::any();
        let mut m = Racy {
            n,
            me,
            reads: core::cell::Cell::new(0),
            phase: core::cell::Cell::new(0),
            seen: core::cell::Cell::new([false; N]),
            read_mask: core::cell::Cell::new(0),
            ipis: [0; N],
            rounds: 0,
            req: g0,
            ack: [g0; N],
        };
        let mut generation = g0;
        let _ = shootdown(&mut generation, &mut m, 0x4000, 1);
        let seen = m.seen.get();
        let mut total = 0u32;
        let mut c = 0;
        while c < n {
            let want = m.rounds == 1 && c != me && seen[c];
            assert_eq!(m.ipis[c], u8::from(want));
            total += m.ipis[c] as u32;
            c += 1;
        }
        assert!(total <= (n as u32) - 1);
        assert!(m.rounds <= 1);
        kani::cover!(
            n == N && total == (N as u32) - 1,
            "every remote CPU signalled"
        );
        kani::cover!(
            n == N && m.rounds == 1 && total == 0,
            "targets vanished before the send scan"
        );
    }

    /// @proves_module:tlb
    /// H10 retry bound: production `shootdown_rounds` with racy targets and
    /// arbitrary (possibly never-acking) responders sends at most one IPI per
    /// remote CPU per round and at most `(retries + 1) * (n - 1)` IPIs total,
    /// with at most `retries + 1` published generations.
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_ipi_total_bounded_over_rounds_under_races() {
        let n: usize = kani::any();
        kani::assume(n >= 1 && n <= 3);
        let me: usize = kani::any();
        kani::assume(me < n);
        let retries: u32 = kani::any();
        kani::assume(retries <= 2);
        let g0: u64 = kani::any();
        let mut m = Racy {
            n,
            me,
            reads: core::cell::Cell::new(0),
            phase: core::cell::Cell::new(0),
            seen: core::cell::Cell::new([false; N]),
            read_mask: core::cell::Cell::new(0),
            ipis: [0; N],
            rounds: 0,
            req: g0,
            ack: [g0; N],
        };
        let mut generation = g0;
        let _ = crate::tlb_ack::shootdown_rounds(&mut generation, &mut m, 0x4000, 1, retries);
        let mut total = 0u32;
        let mut c = 0;
        while c < n {
            assert!(m.ipis[c] as u32 <= m.rounds);
            if c == me {
                assert_eq!(m.ipis[c], 0);
            }
            total += m.ipis[c] as u32;
            c += 1;
        }
        assert!(m.rounds <= retries + 1);
        assert!(total <= m.rounds * ((n as u32) - 1));
        assert!(total <= (retries + 1) * ((n as u32) - 1));
        assert_eq!(generation, g0 + m.rounds as u64);
        kani::cover!(
            retries == 2 && m.rounds == 3 && n == 3 && total == 6,
            "bound is tight"
        );
    }
}

#[cfg(test)]
#[path = "tlb_pin_reuse_tests.rs"]
mod pin_reuse_tests;
