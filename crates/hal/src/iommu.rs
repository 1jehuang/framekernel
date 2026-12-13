//! Intel VT-d DMA remapping (second-level translation, legacy root/context tables).
//!
//! Each attached PCI device gets its own protection domain (`did`) with a
//! private second-level page table. Drivers grant DMA frames with
//! [`map_dma`]; the IOVA equals the frame's physical address so driver
//! descriptors are unchanged, but the device can only reach frames granted to
//! its own domain. Every other access faults and is recorded by the hardware
//! fault-recording registers ([`poll_faults`]).
//!
//! Isolation invariant (proved for the production logic with Kani below):
//! a frame is owned by at most one domain at a time ([`DmaLedger`]), IOMMU
//! page-table frames are owned by the reserved domain 0 and can never be
//! granted to a device, and [`IommuSpace::translate`] of any IOVA in a domain
//! only ever yields a frame that domain owns.
//!
//! Devices not attached have no context entry and are fully blocked once
//! translation is enabled. Interrupt remapping and queued invalidation are not
//! used (register-based invalidation, polled drivers).

use crate::pci::PciDevice;

pub const PAGE: u64 = 4096;
// Verified (Verus, IO-2/IO-3): the ownership ledger lives in a pure module.
pub use crate::dma_ledger::{DID_IOMMU, DmaError, DmaLedger};
pub const MAX_DOMAINS: usize = 16;
pub const MAX_DMA_FRAMES: usize = 4096;

use plan::PTE_ADDR_MASK;

/// PCI requester id (`bus << 8 | dev << 3 | func`).
#[inline]
pub const fn source_id(bus: u8, dev: u8, func: u8) -> u16 {
    ((bus as u16) << 8) | (((dev & 0x1f) as u16) << 3) | ((func & 7) as u16)
}

/// Legacy-mode root entry (lower 64 bits) pointing at a bus's context table.
#[inline]
pub const fn root_entry(ctx_table: u64) -> u64 {
    plan::vtd_root_entry(ctx_table)
}

/// Legacy-mode context entry `(lo, hi)`: present, translation type 0
/// (untranslated requests only), second-level root `slpt`, address width
/// `aw` (1 = 3-level/39-bit, 2 = 4-level/48-bit) and domain `did`.
#[inline]
pub const fn context_entry(slpt: u64, did: u16, aw: u8) -> (u64, u64) {
    plan::vtd_context_entry(slpt, did, aw)
}

/// AMD-Vi device table entry bits (AMD IOMMU spec, DTE quadword 0).
pub use plan::{DTE_IR, DTE_IW, DTE_TV, DTE_V};

/// Pure decision/publication plans, Verus-verified (root
/// `crates/hal/verus/iommu_plan.rs`).
#[path = "iommu_plan.rs"]
pub mod plan;

/// Interrupt isolation plan (IRTE encoders, vector policy, entry life
/// cycle), Verus-verified (root `crates/hal/verus/irte_plan.rs`).
#[path = "irte_plan.rs"]
pub mod irte_plan;
pub use irte_plan::{
    amd_irte, decode_amd_irte, decode_vtd_irte, vtd_irte, vtd_msi_handle, vtd_msi_remappable,
};
const _: () = assert!(irte_plan::DEVICE_IRQ_VECTOR == crate::lapic::DEVICE_IRQ_VECTOR);
const _: () = assert!(irte_plan::TLB_VECTOR == crate::tlb::TLB_VECTOR);
const _: () = assert!(irte_plan::RESCHED_VECTOR == crate::percpu::RESCHED_VECTOR);
/// DTE Mode field (paging levels), bits 11:9.
const DTE_MODE_SHIFT: u32 = 9;

/// Fail-closed AMD-Vi DTE quadword 0: valid, translation valid, mode 0 and
/// IR=IW=0, so every DMA from the DeviceID is denied.
#[inline]
pub const fn amd_blocked_dte() -> u64 {
    plan::DTE_BLOCKED
}

/// Translating AMD-Vi DTE quadword 0 for a domain rooted at `root` with
/// `levels` (1..=6) page-table levels; quadword 1 carries the domain id.
#[inline]
pub const fn amd_dte(root: u64, levels: u8) -> u64 {
    DTE_V
        | DTE_TV
        | (((levels as u64) & 7) << DTE_MODE_SHIFT)
        | (root & PTE_ADDR_MASK)
        | DTE_IR
        | DTE_IW
}

/// Decode DTE quadwords 0/1 to `(root, levels, did)` if the entry permits
/// translated DMA; `None` if it denies all DMA (invalid, no TV, mode 0 or
/// no read/write permission).
#[inline]
pub const fn decode_amd_dte(q0: u64, q1: u64) -> Option<(u64, u8, u16)> {
    let mode = ((q0 >> DTE_MODE_SHIFT) & 7) as u8;
    if !plan::dte_translates(q0) {
        return None;
    }
    Some((q0 & PTE_ADDR_MASK, mode, (q1 & 0xffff) as u16))
}

/// AMD-Vi DTE quadword 2 interrupt fields (spec bits 128..191).
pub const DTE_IV: u64 = 1 << 0;
const DTE_INTTABLEN_SHIFT: u32 = 1;
const DTE_IRT_MASK: u64 = 0x000f_ffff_ffff_ffc0;
const DTE_INTCTL_SHIFT: u32 = 60;
/// IntCtl=10b: fixed/arbitrated MSIs are looked up in the IRT (an entry with
/// RemapEn=0 target-aborts). IntCtl=00b aborts every fixed MSI even when a
/// valid IRTE exists, so no remapped interrupt could ever be delivered.
const DTE_INTCTL_REMAP: u64 = 0b10 << DTE_INTCTL_SHIFT;
/// InitPass, EIntPass, NMIPass, Lint0Pass, Lint1Pass.
const DTE_PASS_BITS: u64 = (0b111 << 56) | (0b11 << 62);
/// Interrupt table length exponent: 2^8 = 256 32-bit IRTEs (1 KiB).
pub const AMD_IRT_LEN_LOG2: u8 = 8;

/// Deny-by-default AMD-Vi DTE quadword 2: interrupt map valid (IV=1), table
/// `irt` of 2^`len_log2` entries, IntCtl=00 (fixed/arbitrated interrupts are
/// target-aborted unless remapped) and no INIT/ExtInt/NMI/LINT pass-through.
/// With an all-zero table every entry has RemapEn=0, so no device interrupt
/// reaches a CPU.
#[inline]
pub const fn amd_dte_intr(irt: u64, len_log2: u8) -> u64 {
    DTE_IV
        | DTE_INTCTL_REMAP
        | (((len_log2 as u64) & 0xf) << DTE_INTTABLEN_SHIFT)
        | (irt & DTE_IRT_MASK)
}

/// Decode quadword 2 to `(irt, len_log2)` only if it confines interrupts:
/// IV set, IntCtl=10 (remap through the IRT) and every pass-through bit clear. `None` means the
/// device's interrupts are not remapped deny-by-default.
#[inline]
pub const fn decode_amd_dte_intr(q2: u64) -> Option<(u64, u8)> {
    if q2 & DTE_IV == 0
        || q2 & (3 << DTE_INTCTL_SHIFT) != DTE_INTCTL_REMAP
        || q2 & DTE_PASS_BITS != 0
    {
        return None;
    }
    Some((q2 & DTE_IRT_MASK, ((q2 >> DTE_INTTABLEN_SHIFT) & 0xf) as u8))
}

/// Byte offset of `devid`'s 32-byte entry in a device table of `entries`
/// entries, or `None` if out of range.
#[inline]
pub const fn amd_dte_offset(devid: u16, entries: u64) -> Option<u64> {
    if devid as u64 >= entries {
        None
    } else {
        Some(devid as u64 * 32)
    }
}

/// VT-d interrupt remapping table entries used by this kernel (one 4 KiB
/// page of 16-byte IRTEs; IRTA.S = 7 encodes 2^(7+1) entries).
pub const IRT_ENTRIES: u16 = 256;
pub const IRTA_SIZE_FIELD: u64 = 7;

/// VT-d queued-invalidation descriptors (low qword; high qword 0 except for
/// wait). Global context-cache, global IOTLB with read/write drain, global
/// interrupt entry cache, and an invalidation wait with status write.
pub const QI_CC_GLOBAL: u64 = plan::qi_cc_global();
pub const QI_IOTLB_GLOBAL: u64 = plan::qi_iotlb_global();
pub const QI_IEC_GLOBAL: u64 = plan::qi_iec_global();
pub use plan::qi_wait;

/// Next invalidation-queue tail (byte offset in a 4 KiB, 256-entry queue).
#[inline]
pub const fn qi_next_tail(tail: u64) -> u64 {
    plan::qi_next_tail(tail)
}

/// Decode a context entry back into `(slpt, did)` if present.
#[inline]
pub const fn decode_context_entry(lo: u64, hi: u64) -> Option<(u64, u16)> {
    if lo & 1 == 0 {
        return None;
    }
    Some((lo & PTE_ADDR_MASK, ((hi >> 8) & 0xffff) as u16))
}

/// Physical memory holding IOMMU page tables (512 x u64 per table frame).
pub trait TableMem {
    fn read(&self, table: u64, idx: usize) -> u64;
    fn write(&mut self, table: u64, idx: usize, val: u64);
    /// A zeroed 4 KiB table frame, or `None` on OOM.
    fn alloc_table(&mut self) -> Option<u64>;
}

/// Page-table entry encoding of a domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PteFormat {
    /// Intel VT-d second-level: R=bit0, W=bit1.
    Vtd,
    /// AMD-Vi v1 host page table: PR=bit0, NextLevel=bits 9-11
    /// (0 for a leaf), IR=bit61, IW=bit62.
    AmdV1,
}

impl PteFormat {
    #[inline]
    const fn present(self, e: u64) -> bool {
        plan::pte_present(matches!(self, PteFormat::AmdV1), e)
    }
    #[inline]
    const fn writable(self, e: u64) -> bool {
        plan::pte_writable(matches!(self, PteFormat::AmdV1), e)
    }
    /// Non-leaf entry at `level` (> 1) pointing at `next`.
    #[inline]
    pub const fn table(self, next: u64, level: u8) -> u64 {
        plan::pte_table(matches!(self, PteFormat::AmdV1), next, level)
    }
    /// Leaf entry for `frame`.
    #[inline]
    pub const fn leaf(self, frame: u64, write: bool) -> u64 {
        plan::pte_leaf(matches!(self, PteFormat::AmdV1), frame, write)
    }
}

/// A domain's DMA page table root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Domain {
    pub did: u16,
    pub root: u64,
    /// 3 (39-bit) or 4 (48-bit) levels.
    pub levels: u8,
    pub fmt: PteFormat,
}

impl Domain {
    #[inline]
    pub const fn width_bits(&self) -> u32 {
        12 + 9 * self.levels as u32
    }

    #[inline]
    pub const fn context_aw(&self) -> u8 {
        self.levels - 2
    }
}

/// Ledger + page-table memory: the only path that writes domain page tables.
pub struct IommuSpace<M: TableMem, const N: usize> {
    pub mem: M,
    pub ledger: DmaLedger<N>,
}

impl<M: TableMem, const N: usize> IommuSpace<M, N> {
    pub const fn new(mem: M) -> Self {
        Self {
            mem,
            ledger: DmaLedger::new(),
        }
    }

    /// Allocate an IOMMU-internal table frame, owned by [`DID_IOMMU`].
    pub fn alloc_table(&mut self) -> Result<u64, DmaError> {
        let t = self.mem.alloc_table().ok_or(DmaError::NoMemory)?;
        // A table frame must be a 4 KiB aligned address a PTE can encode
        // (`IoMem::io_alloc` contract, `prove_spacewalk_io_mem_contract`).
        if t & (PAGE - 1) != 0 || t & !PTE_ADDR_MASK != 0 {
            return Err(DmaError::BadAddress);
        }
        // `grant` is idempotent for the same owner: an allocator handing back
        // a live table frame would alias two tables, so demand a fresh frame.
        if self.ledger.owner(t >> 12).is_some() {
            return Err(DmaError::Conflict);
        }
        self.ledger.grant(DID_IOMMU, t >> 12)?;
        Ok(t)
    }

    /// Create an empty domain. `did` must not be [`DID_IOMMU`].
    pub fn new_domain(&mut self, did: u16, levels: u8) -> Result<Domain, DmaError> {
        self.new_domain_fmt(did, levels, PteFormat::Vtd)
    }

    /// Create an empty domain with an explicit page-table format.
    pub fn new_domain_fmt(
        &mut self,
        did: u16,
        levels: u8,
        fmt: PteFormat,
    ) -> Result<Domain, DmaError> {
        if did == DID_IOMMU || !(levels == 3 || levels == 4) {
            return Err(DmaError::BadAddress);
        }
        Ok(Domain {
            did,
            root: self.alloc_table()?,
            levels,
            fmt,
        })
    }

    /// Identity-map `frame` (IOVA = physical address) into `dom`, granting
    /// exclusive ownership first. Fails closed without touching tables.
    pub fn map(&mut self, dom: &Domain, frame: u64, write: bool) -> Result<(), DmaError> {
        if dom.did == DID_IOMMU
            || frame & (PAGE - 1) != 0
            || frame >> dom.width_bits() != 0
            || frame & !PTE_ADDR_MASK != 0
        {
            return Err(DmaError::BadAddress);
        }
        self.ledger.grant(dom.did, frame >> 12)?;
        // IO-2: the walk itself is Verus-proved (`plan::io_map`).
        let amd = dom.fmt == PteFormat::AmdV1;
        let mut w = SpaceWalk {
            sp: self,
            err: None,
        };
        match plan::io_map(&mut w, dom.root, dom.levels, amd, frame, write) {
            Ok(()) => Ok(()),
            Err(e) => {
                let err = match e {
                    plan::IoMapErr::BadAddress => DmaError::BadAddress,
                    plan::IoMapErr::NoMemory => w.err.unwrap_or(DmaError::NoMemory),
                };
                self.ledger.revoke(dom.did, frame >> 12);
                Err(err)
            }
        }
    }

    /// Remove `frame` from `dom` with no translation cache to invalidate (the
    /// domain is not installed in any context entry/DTE). Returns whether it
    /// was mapped there.
    pub fn unmap(&mut self, dom: &Domain, frame: u64) -> bool {
        self.revoke_after(dom, frame, |_| true)
    }

    /// IO-3 revocation order: clear the leaf PTE, then run `invalidate` (the
    /// IOTLB/context invalidation + completion wait, which sees the cleared
    /// table), and only if it completed release the ledger grant. If it did
    /// not, `dom` keeps owning the frame, so no other domain can be granted it
    /// while a stale IOTLB entry may still reach it; a retry is possible.
    /// Returns true iff the grant was released.
    pub fn revoke_after(
        &mut self,
        dom: &Domain,
        frame: u64,
        invalidate: impl FnOnce(&Self) -> bool,
    ) -> bool {
        if self.ledger.owner(frame >> 12) != Some(dom.did) || dom.did == DID_IOMMU {
            return false;
        }
        if !self.clear(dom, frame) || !invalidate(self) {
            return false;
        }
        self.release(dom, frame)
    }

    /// Step 1 of revocation: clear `dom`'s leaf PTE for `frame` but keep the
    /// ledger grant (stale IOTLB entries may still reach the frame). Returns
    /// whether a live leaf owned by `dom` was cleared.
    pub fn clear(&mut self, dom: &Domain, frame: u64) -> bool {
        if self.ledger.owner(frame >> 12) != Some(dom.did) || dom.did == DID_IOMMU {
            return false;
        }
        let amd = dom.fmt == PteFormat::AmdV1;
        let mut w = SpaceWalk {
            sp: self,
            err: None,
        };
        plan::io_clear(&mut w, dom.root, dom.levels, amd, frame)
    }

    /// Step 3 of revocation (after the invalidation completed): drop `dom`'s
    /// grant of `frame`. Refused while `dom` still translates the frame.
    pub fn release(&mut self, dom: &Domain, frame: u64) -> bool {
        if dom.did == DID_IOMMU || self.translate(dom, frame & !(PAGE - 1)).is_some() {
            return false;
        }
        self.ledger.revoke(dom.did, frame >> 12)
    }

    /// Tear down a domain that was never published to hardware (no context
    /// entry/DTE references it): clear every leaf and revoke every grant.
    /// Table frames stay owned by [`DID_IOMMU`] (never grantable).
    pub fn destroy_domain(&mut self, dom: &Domain) {
        if dom.did == DID_IOMMU {
            return;
        }
        // Explicit-stack walk: (table, level, next index) per level.
        let mut stack = [(0u64, 0u8, 0usize); 5];
        let mut sp = 1;
        stack[0] = (dom.root, dom.levels, 0);
        while sp > 0 {
            let (table, level, idx) = stack[sp - 1];
            if idx == 512 {
                sp -= 1;
                continue;
            }
            stack[sp - 1].2 = idx + 1;
            let e = self.mem.read(table, idx);
            if !dom.fmt.present(e) {
                continue;
            }
            let next = e & PTE_ADDR_MASK;
            if level > 1 {
                if self.ledger.owner(next >> 12) == Some(DID_IOMMU) && sp < stack.len() {
                    stack[sp] = (next, level - 1, 0);
                    sp += 1;
                }
            } else {
                self.mem.write(table, idx, 0);
                self.ledger.revoke(dom.did, next >> 12);
            }
        }
    }

    /// IO-1 VT-d table setup for requester `(bus, devfn)` under root table
    /// `root`: allocate the bus's context table if missing (root entry written
    /// only after the allocation succeeded), then write the context entry's
    /// high qword and, last, the low qword carrying the present bit, so the
    /// hardware never observes a present entry with a stale domain id. On
    /// `Err` the device's context entry is not present (DMA blocked).
    pub fn install_vtd_context(
        &mut self,
        root: u64,
        bus: u8,
        devfn: u8,
        dom: &Domain,
    ) -> Result<(), DmaError> {
        if dom.did == DID_IOMMU
            || dom.fmt != PteFormat::Vtd
            || !(dom.levels == 3 || dom.levels == 4)
        {
            return Err(DmaError::BadAddress);
        }
        let mut ctx = self.mem.read(root, bus as usize * 2) & PTE_ADDR_MASK;
        if ctx == 0 {
            ctx = self.alloc_table()?;
            self.mem.write(root, bus as usize * 2 + 1, 0);
            self.mem.write(root, bus as usize * 2, root_entry(ctx));
        } else if self.ledger.owner(ctx >> 12) != Some(DID_IOMMU)
            || self.mem.read(ctx, devfn as usize * 2) & 1 != 0
        {
            // A root entry must point at an IOMMU-owned table frame, and an
            // already-present entry (another domain) is never overwritten.
            return Err(DmaError::Conflict);
        }
        let (lo, hi) = context_entry(dom.root, dom.did, dom.context_aw());
        self.mem.write(ctx, devfn as usize * 2 + 1, hi);
        self.mem.write(ctx, devfn as usize * 2, lo);
        Ok(())
    }

    /// Clear `(bus, devfn)`'s context entry (present bit first): fail-closed
    /// rollback of [`Self::install_vtd_context`].
    pub fn clear_vtd_context(&mut self, root: u64, bus: u8, devfn: u8) {
        let ctx = self.mem.read(root, bus as usize * 2) & PTE_ADDR_MASK;
        if ctx != 0 && self.ledger.owner(ctx >> 12) == Some(DID_IOMMU) {
            self.mem.write(ctx, devfn as usize * 2, 0);
            self.mem.write(ctx, devfn as usize * 2 + 1, 0);
        }
    }

    /// The VT-d context entry hardware would use for `(bus, devfn)`:
    /// `(slpt, did)` if the root and context entries are present.
    pub fn vtd_context(&self, root: u64, bus: u8, devfn: u8) -> Option<(u64, u16)> {
        let re = self.mem.read(root, bus as usize * 2);
        if re & 1 == 0 {
            return None;
        }
        let ctx = re & PTE_ADDR_MASK;
        decode_context_entry(
            self.mem.read(ctx, devfn as usize * 2),
            self.mem.read(ctx, devfn as usize * 2 + 1),
        )
    }

    /// Software walk mirroring the hardware: `(physical address, writable)`.
    pub fn translate(&self, dom: &Domain, iova: u64) -> Option<(u64, bool)> {
        let amd = dom.fmt == PteFormat::AmdV1;
        let e = plan::io_translate(&MemView(&self.mem), dom.root, dom.levels, amd, iova)?;
        Some((
            (e & PTE_ADDR_MASK) | (iova & (PAGE - 1)),
            dom.fmt.writable(e),
        ))
    }
}

/// Read-only view of table memory for the proved walk.
struct MemView<'a, M: TableMem>(&'a M);

impl<M: TableMem> plan::IoRead for MemView<'_, M> {
    #[inline]
    fn io_read(&self, table: u64, index: usize) -> u64 {
        self.0.read(table, index)
    }
}

/// Table memory of an [`IommuSpace`] for the proved walk: table frames are
/// allocated through the ledger (owned by [`DID_IOMMU`]). Refines
/// `plan::IoMem` with `allocated(t)` = ledger owner of `t >> 12` is
/// [`DID_IOMMU`] and `entry` = `TableMem::read` (Kani
/// `prove_spacewalk_io_mem_contract`); only `TableMem` itself (plain
/// memory, zeroed fresh frames) stays trusted.
struct SpaceWalk<'a, M: TableMem, const N: usize> {
    sp: &'a mut IommuSpace<M, N>,
    err: Option<DmaError>,
}

impl<M: TableMem, const N: usize> plan::IoRead for SpaceWalk<'_, M, N> {
    #[inline]
    fn io_read(&self, table: u64, index: usize) -> u64 {
        self.sp.mem.read(table, index)
    }
}

impl<M: TableMem, const N: usize> plan::IoMem for SpaceWalk<'_, M, N> {
    #[inline]
    fn io_write(&mut self, table: u64, index: usize, entry: u64) {
        self.sp.mem.write(table, index, entry)
    }
    #[inline]
    fn io_alloc(&mut self) -> Option<u64> {
        match self.sp.alloc_table() {
            Ok(t) => Some(t),
            Err(e) => {
                self.err = Some(e);
                None
            }
        }
    }
}

pub use plan::InvPoll;

/// An invalidation queue (VT-d QI or AMD-Vi command buffer). The hardware
/// implementations are thin MMIO shells; the ordering lives in [`inv_sync`].
pub trait InvQueue {
    /// Reset the completion status word the wait descriptor will store to.
    fn arm(&mut self);
    /// Place one invalidation descriptor.
    fn push(&mut self, desc: u64) -> Result<(), &'static str>;
    /// Place the completion-wait descriptor (status store) after all pushes.
    fn push_wait(&mut self) -> Result<(), &'static str>;
    /// Fence and publish everything queued to the hardware (tail doorbell).
    fn ring(&mut self);
    fn poll(&mut self) -> InvPoll;
}

/// IO-3 invalidation-wait ordering: arm the status word, queue `descs`, then
/// the wait descriptor, publish, and report success only when a poll *after*
/// publishing observed the wait's status store with no queue error. Hardware
/// processes the queue in order, so `Ok` means every invalidation in `descs`
/// completed. Any push failure, error poll or `spins` exhaustion is `Err`.
pub fn inv_sync<Q: InvQueue>(q: &mut Q, descs: &[u64], spins: u32) -> Result<(), &'static str> {
    use plan::{InvEv, InvFail, InvStep};
    // Driven by the Verus-proved step machine `plan::inv_next`.
    let mut s = InvStep::Arm;
    let mut submit_err = "IOMMU: invalidation submit failed";
    loop {
        let ev = match s {
            InvStep::Arm => {
                q.arm();
                InvEv::Ok
            }
            InvStep::Push(i) => match descs.get(i).map(|&d| q.push(d)) {
                Some(Ok(())) => InvEv::Ok,
                Some(Err(e)) => {
                    submit_err = e;
                    InvEv::Rejected
                }
                None => InvEv::Rejected,
            },
            InvStep::PushWait => match q.push_wait() {
                Ok(()) => InvEv::Ok,
                Err(e) => {
                    submit_err = e;
                    InvEv::Rejected
                }
            },
            InvStep::Ring => {
                q.ring();
                InvEv::Ok
            }
            InvStep::Poll(_) => {
                let p = q.poll();
                if p == InvPoll::Pending {
                    #[cfg(not(kani))]
                    core::hint::spin_loop();
                }
                InvEv::Polled(p)
            }
            InvStep::Done => return Ok(()),
            InvStep::Fail(InvFail::Submit) => return Err(submit_err),
            InvStep::Fail(InvFail::Queue) => return Err("IOMMU: invalidation queue error"),
            InvStep::Fail(InvFail::Timeout) => return Err("IOMMU: invalidation wait timed out"),
        };
        s = plan::inv_next(s, descs.len(), spins, ev);
    }
}

// ---------------------------------------------------------------------------
// Hardware (bare-metal x86_64) implementation.
// ---------------------------------------------------------------------------

/// Pure fail-closed policy: may a device be attached and given bus
/// mastering in `phase`? `Ok(true)` = translated, `Ok(false)` = untranslated
/// dev mode, `Err` = refuse bus mastering.
pub(crate) fn admit(
    phase_active: bool,
    phase_failed: bool,
    require: bool,
) -> Result<bool, &'static str> {
    match plan::admit_plan(phase_active, phase_failed, require) {
        Some(t) => Ok(t),
        None if phase_failed => Err(
            "IOMMU: DMAR advertised but remapping failed to initialize; refusing bus mastering (fail-closed)",
        ),
        None => Err(
            "IOMMU: no DMAR/IVRS on this host (fail-closed; opt out only with RK_REQUIRE_IOMMU=0); refusing bus mastering",
        ),
    }
}

/// Parse the `RK_REQUIRE_IOMMU` build switch: only the exact value `0`
/// opts out of fail-closed IOMMU enforcement.
pub(crate) const fn require_from_env(v: Option<&str>) -> bool {
    match v {
        Some(v) => !matches!(v.as_bytes(), [b'0']),
        None => true,
    }
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
mod hw {
    use super::*;
    use crate::dmar::{DmarInfo, MAX_DRHD};
    use crate::ivrs::{IvrsInfo, MAX_IVHD};
    use crate::mm::{self, SpinLock};
    use core::sync::atomic::{AtomicU64, Ordering};

    const REG_CAP: u64 = 0x08;
    const REG_ECAP: u64 = 0x10;
    const REG_GCMD: u64 = 0x18;
    const REG_GSTS: u64 = 0x1c;
    const REG_RTADDR: u64 = 0x20;
    const REG_CCMD: u64 = 0x28;
    const REG_FSTS: u64 = 0x34;
    const REG_FECTL: u64 = 0x38;
    const GCMD_TE: u32 = 1 << 31;
    const GCMD_SRTP: u32 = 1 << 30;
    const GCMD_QIE: u32 = 1 << 26;
    const GCMD_IRE: u32 = 1 << 25;
    const GCMD_SIRTP: u32 = 1 << 24;
    const GSTS_CFIS: u32 = 1 << 23;
    const REG_IQH: u64 = 0x80;
    const REG_IQT: u64 = 0x88;
    const REG_IQA: u64 = 0x90;
    const REG_IRTA: u64 = 0xb8;
    const FSTS_IQE: u32 = 1 << 4;
    /// Persistent GSTS bits that must be echoed back into GCMD (TE, QIE, IRE, CFI).
    const GSTS_PERSIST: u32 = 0x9680_0000;

    pub(super) static RSDP: AtomicU64 = AtomicU64::new(0);

    /// Identity-mapped physical page-table memory.
    pub(super) struct PhysMem {
        coherent: bool,
    }

    fn clflush(addr: u64) {
        // SAFETY: `addr` lies in an identity-mapped IOMMU table frame owned by
        // this module; `clflush` only writes back a cache line.
        unsafe {
            core::arch::asm!("clflush [{0}]", in(reg) crate::phys::p2v(addr), options(nostack, preserves_flags))
        };
    }

    impl TableMem for PhysMem {
        fn read(&self, table: u64, idx: usize) -> u64 {
            // SAFETY: `table` is an IOMMU-owned 4 KiB table frame (ledger DID_IOMMU)
            // under identity mapping and `idx < 512` (9-bit index).
            unsafe {
                core::ptr::read_volatile(
                    crate::phys::ptr::<u64>(table + (idx as u64 & 0x1ff) * 8) as *const u64
                )
            }
        }
        fn write(&mut self, table: u64, idx: usize, val: u64) {
            let p = table + (idx as u64 & 0x1ff) * 8;
            // SAFETY: As in `read`; only IOMMU-owned table frames are written.
            unsafe { core::ptr::write_volatile(crate::phys::ptr::<u64>(p), val) };
            if !self.coherent {
                clflush(p);
            }
        }
        fn alloc_table(&mut self) -> Option<u64> {
            let f = mm::alloc_frame()?;
            if !self.coherent {
                for off in (0..PAGE).step_by(64) {
                    clflush(f.addr() + off);
                }
            }
            Some(f.addr())
        }
    }

    #[derive(Clone, Copy)]
    struct Unit {
        base: u64,
        root: u64,
        levels: u8,
        iotlb: u64,
        fro: u64,
        nfr: u64,
        /// Queued-invalidation queue (0 = register-based invalidation).
        iq: u64,
        /// Wait-descriptor status word (IOMMU-owned frame).
        qsem: u64,
        /// Interrupt remapping table (0 = interrupt remapping not enabled).
        irt: u64,
    }

    #[derive(Clone, Copy)]
    struct Attached {
        sid: u16,
        unit: usize,
        dom: Domain,
    }

    use plan::Phase;

    /// Build-time switch. Default (unset, or any value but `0`): fail closed,
    /// a host without any DMAR/IVRS table is refused bus mastering. The only
    /// opt-out is an explicit `RK_REQUIRE_IOMMU=0` build (plain-QEMU dev runs
    /// and the labelled IOMMU-off perf arm), which is logged on every attach.
    const REQUIRE_IOMMU: bool = require_from_env(option_env!("RK_REQUIRE_IOMMU"));

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Kind {
        Vtd,
        Amd,
    }

    pub(super) struct State {
        phase: Phase,
        kind: Kind,
        dmar: Option<DmarInfo>,
        ivrs: Option<IvrsInfo>,
        amd: [Option<AmdUnit>; MAX_IVHD],
        units: [Option<Unit>; MAX_DRHD],
        attached: [Option<Attached>; MAX_DOMAINS],
        /// Interrupt entry of attached slot `i` (VT-d handle `i + 1`, or the
        /// AMD-Vi private IRT `amd_irt[i]` of that DeviceID).
        irq: [irte_plan::IrteSlot; MAX_DOMAINS],
        amd_irt: [u64; MAX_DOMAINS],
        space: IommuSpace<PhysMem, MAX_DMA_FRAMES>,
    }

    pub(super) static STATE: SpinLock<State> = SpinLock::new(State {
        phase: Phase::Uninit,
        kind: Kind::Vtd,
        dmar: None,
        ivrs: None,
        amd: [None; MAX_IVHD],
        units: [None; MAX_DRHD],
        attached: [None; MAX_DOMAINS],
        irq: [irte_plan::IrteSlot::Free; MAX_DOMAINS],
        amd_irt: [0; MAX_DOMAINS],
        space: IommuSpace::new(PhysMem { coherent: true }),
    });

    #[inline]
    fn r32(base: u64, off: u64) -> u32 {
        // SAFETY: `base` is a DMAR-reported, page-aligned VT-d register block
        // (identity-mapped MMIO) and `off` is a documented register offset.
        unsafe { core::ptr::read_volatile(crate::phys::ptr::<u32>(base + off) as *const u32) }
    }
    #[inline]
    fn w32(base: u64, off: u64, v: u32) {
        // SAFETY: As in `r32`.
        unsafe { core::ptr::write_volatile(crate::phys::ptr::<u32>(base + off), v) }
    }
    #[inline]
    fn r64(base: u64, off: u64) -> u64 {
        // SAFETY: As in `r32`; 64-bit registers are 8-byte aligned.
        unsafe { core::ptr::read_volatile(crate::phys::ptr::<u64>(base + off) as *const u64) }
    }
    #[inline]
    fn w64(base: u64, off: u64, v: u64) {
        // SAFETY: As in `r64`.
        unsafe { core::ptr::write_volatile(crate::phys::ptr::<u64>(base + off), v) }
    }

    const WAIT_SPINS: u32 = 10_000_000;

    fn wait(mut done: impl FnMut() -> bool) -> Result<(), &'static str> {
        for _ in 0..WAIT_SPINS {
            if done() {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err("IOMMU: register handshake timed out")
    }

    fn gcmd(u: &Unit, bit: u32, set: bool) -> Result<(), &'static str> {
        let sts = r32(u.base, REG_GSTS) & GSTS_PERSIST;
        let cmd = if set { sts | bit } else { sts & !bit };
        w32(u.base, REG_GCMD, cmd);
        if bit == GCMD_SRTP || bit == GCMD_SIRTP {
            return wait(|| r32(u.base, REG_GSTS) & bit != 0);
        }
        wait(|| (r32(u.base, REG_GSTS) & bit != 0) == set)
    }

    /// Submit `descs` then an invalidation wait, and poll for completion.
    /// VT-d queued-invalidation shell for [`inv_sync`]: raw descriptor
    /// stores, cache-line writeback, tail doorbell and status polling.
    struct VtdQueue<'a> {
        u: &'a Unit,
        start: u64,
        tail: u64,
    }

    impl VtdQueue<'_> {
        fn put(&mut self, lo: u64, hi: u64) {
            mem_w64(self.u.iq + self.tail, lo);
            mem_w64(self.u.iq + self.tail + 8, hi);
            self.tail = qi_next_tail(self.tail);
        }
    }

    impl InvQueue for VtdQueue<'_> {
        fn arm(&mut self) {
            mem_w32(self.u.qsem, 0);
        }
        fn push(&mut self, desc: u64) -> Result<(), &'static str> {
            self.put(desc, 0);
            Ok(())
        }
        fn push_wait(&mut self) -> Result<(), &'static str> {
            let (lo, hi) = qi_wait(1, self.u.qsem);
            self.put(lo, hi);
            Ok(())
        }
        fn ring(&mut self) {
            // Descriptors and the cleared status word must be globally visible
            // (written back on non-snooping units) before the tail doorbell.
            let last = (self.tail + 0xff0) & 0xfc0;
            let mut off = self.start & 0xfc0;
            loop {
                clflush(self.u.iq + off);
                if off == last {
                    break;
                }
                off = (off + 64) & 0xfc0;
            }
            clflush(self.u.qsem);
            core::sync::atomic::fence(Ordering::SeqCst);
            w64(self.u.base, REG_IQT, self.tail);
        }
        fn poll(&mut self) -> InvPoll {
            // The status write is a DMA write: re-fetch the line each poll and
            // order later loads (callers releasing frames) after observing it.
            clflush(self.u.qsem);
            core::sync::atomic::fence(Ordering::SeqCst);
            let r = if r32(self.u.base, REG_FSTS) & FSTS_IQE != 0 {
                InvPoll::Error
            } else if mem_r32(self.u.qsem) == 1 {
                InvPoll::Done
            } else {
                InvPoll::Pending
            };
            core::sync::atomic::fence(Ordering::SeqCst);
            r
        }
    }

    /// Submit `descs` then an invalidation wait, and poll for completion
    /// (ordering proved on [`inv_sync`]).
    fn qi_submit(u: &Unit, descs: &[u64]) -> Result<(), &'static str> {
        let tail = r64(u.base, REG_IQT) & 0xff0;
        let mut q = VtdQueue {
            u,
            start: tail,
            tail,
        };
        inv_sync(&mut q, descs, WAIT_SPINS)
    }

    fn flush(u: &Unit) -> Result<(), &'static str> {
        core::sync::atomic::fence(Ordering::SeqCst);
        if u.iq != 0 {
            return qi_submit(u, &[QI_CC_GLOBAL, QI_IOTLB_GLOBAL]);
        }
        // Global context-cache invalidation (ICC=1, CIRG=01).
        w64(u.base, REG_CCMD, (1 << 63) | (1 << 61));
        wait(|| r64(u.base, REG_CCMD) & (1 << 63) == 0)?;
        // Global IOTLB invalidation (IVT=1, IIRG=01, drain reads/writes).
        w64(
            u.base,
            u.iotlb,
            (1 << 63) | (1 << 60) | (1 << 49) | (1 << 48),
        );
        wait(|| r64(u.base, u.iotlb) & (1 << 63) == 0)?;
        core::sync::atomic::fence(Ordering::SeqCst);
        Ok(())
    }

    fn init_unit(
        space: &mut IommuSpace<PhysMem, MAX_DMA_FRAMES>,
        base: u64,
    ) -> Result<Unit, &'static str> {
        let cap = r64(base, REG_CAP);
        let ecap = r64(base, REG_ECAP);
        let sagaw = (cap >> 8) & 0x1f;
        let levels = if sagaw & 0b100 != 0 {
            4
        } else if sagaw & 0b010 != 0 {
            3
        } else {
            return Err("IOMMU: no supported second-level AGAW");
        };
        if ecap & 1 == 0 {
            space.mem.coherent = false;
        }
        let root = space.alloc_table().map_err(DmaError::as_str)?;
        let mut u = Unit {
            base,
            root,
            levels,
            iotlb: ((ecap >> 8) & 0x3ff) * 16 + 8,
            fro: ((cap >> 24) & 0x3ff) * 16,
            nfr: ((cap >> 40) & 0xff) + 1,
            iq: 0,
            qsem: 0,
            irt: 0,
        };
        // Polled fault reporting: mask the fault event interrupt, clear stale faults.
        w32(base, REG_FECTL, 1 << 31);
        w32(base, REG_FSTS, r32(base, REG_FSTS));
        if r32(base, REG_GSTS) & GCMD_TE != 0 {
            gcmd(&u, GCMD_TE, false)?;
        }
        w64(base, REG_RTADDR, root);
        gcmd(&u, GCMD_SRTP, true)?;
        flush(&u)?;
        gcmd(&u, GCMD_TE, true)?;
        enable_ir(space, &mut u, ecap)?;
        Ok(u)
    }

    /// Interrupt remapping, deny by default: an all-zero (not-present) IRTE
    /// table and compatibility-format interrupts blocked (CFI clear), so no
    /// device-originated MSI or DMA write into 0xFEEx_xxxx reaches a CPU
    /// unless a source-validated IRTE was installed for it. Requires queued
    /// invalidation (the interrupt entry cache has no register interface);
    /// once QI is on, `flush` uses it too. Units without IR/QI are left
    /// translating DMA only and logged.
    fn enable_ir(
        space: &mut IommuSpace<PhysMem, MAX_DMA_FRAMES>,
        u: &mut Unit,
        ecap: u64,
    ) -> Result<(), &'static str> {
        const ECAP_QI: u64 = 1 << 1;
        const ECAP_IR: u64 = 1 << 3;
        if ecap & ECAP_IR == 0 || ecap & ECAP_QI == 0 {
            crate::kprintln!(
                "[rust-kernel] IOMMU: VT-d unit at {:#x} lacks interrupt remapping (ecap {:#x}); device interrupts NOT isolated",
                u.base,
                ecap
            );
            return Ok(());
        }
        let iq = space.alloc_table().map_err(DmaError::as_str)?;
        let qsem = space.alloc_table().map_err(DmaError::as_str)?;
        let irt = space.alloc_table().map_err(DmaError::as_str)?;
        if r32(u.base, REG_GSTS) & GCMD_QIE != 0 {
            gcmd(u, GCMD_QIE, false)?;
        }
        w64(u.base, REG_IQT, 0);
        w64(u.base, REG_IQA, iq);
        gcmd(u, GCMD_QIE, true)?;
        let _ = r64(u.base, REG_IQH);
        u.iq = iq;
        u.qsem = qsem;
        w64(u.base, REG_IRTA, irt | IRTA_SIZE_FIELD);
        gcmd(u, GCMD_SIRTP, true)?;
        qi_submit(u, &[QI_IEC_GLOBAL, QI_CC_GLOBAL, QI_IOTLB_GLOBAL])?;
        // CFI must stay clear: compatibility-format interrupts are blocked.
        if r32(u.base, REG_GSTS) & GSTS_CFIS != 0 {
            gcmd(u, GSTS_CFIS, false)?;
        }
        gcmd(u, GCMD_IRE, true)?;
        if r32(u.base, REG_GSTS) & GSTS_CFIS != 0 {
            return Err("IOMMU: compatibility-format interrupts still allowed");
        }
        u.irt = irt;
        crate::kprintln!(
            "[rust-kernel] IOMMU: VT-d unit at {:#x} interrupt remapping on ({} IRTEs, all blocked; compat format blocked)",
            u.base,
            IRT_ENTRIES
        );
        Ok(())
    }

    fn init(st: &mut State) {
        st.phase = Phase::Absent;
        let rsdp = RSDP.load(Ordering::Acquire);
        let addr = match crate::acpi::find_iommu_table(rsdp) {
            Some((crate::mitigation::IommuKind::IntelVtd, addr)) => addr,
            Some((crate::mitigation::IommuKind::AmdVi, addr)) => {
                st.kind = Kind::Amd;
                return amd_init(st, addr);
            }
            _ => return,
        };
        // SAFETY: `addr` is the firmware DMAR table; its header length field
        // lies at +4 and the table occupies `len` bytes of reserved memory.
        let len =
            unsafe { core::ptr::read_unaligned(crate::phys::ptr::<u32>(addr + 4) as *const u32) }
                as usize;
        // SAFETY: as above; the safe parser bounds every access within `len`.
        let bytes = unsafe {
            core::slice::from_raw_parts(
                crate::phys::ptr::<u8>(addr) as *const u8,
                len.min(64 * 1024),
            )
        };
        let Some(info) = crate::dmar::parse_dmar_bytes(bytes) else {
            crate::kprintln!(
                "[rust-kernel] IOMMU: malformed DMAR table; fail-closed, no bus mastering"
            );
            st.phase = Phase::Failed;
            return;
        };
        for (i, d) in info.units().iter().enumerate() {
            match init_unit(&mut st.space, d.reg_base) {
                Ok(u) => {
                    crate::kprintln!(
                        "[rust-kernel] IOMMU: VT-d unit {i} at {:#x} translating ({}-level, include_all={}, {} fault regs)",
                        u.base,
                        u.levels,
                        d.include_all,
                        u.nfr
                    );
                    for sc in d.scopes() {
                        let n = (sc.path_len as usize).min(crate::dmar::MAX_PATH);
                        crate::kprintln!(
                            "[rust-kernel] IOMMU:   unit {i} scope kind={} start_bus={:02x} path={:02x?} -> {:?}",
                            sc.kind,
                            sc.bus,
                            &sc.path[..n],
                            sc.resolve(&PciBridges)
                                .map(|t| (t, PciBridges.bridge(t.0, t.1, t.2)))
                        );
                    }
                    st.units[i] = Some(u);
                }
                Err(e) => crate::kprintln!(
                    "[rust-kernel] IOMMU: unit {i} at {:#x} failed: {e}",
                    d.reg_base
                ),
            }
        }
        st.dmar = Some(info);
        if st.units.iter().any(Option::is_some) {
            st.phase = Phase::Active;
        } else {
            crate::kprintln!(
                "[rust-kernel] IOMMU: no remapping unit initialized; fail-closed, no bus mastering"
            );
            st.phase = Phase::Failed;
        }
    }

    // ---------------------------------------------------------------------
    // AMD-Vi (IVRS): device table + command buffer + event log.
    // ---------------------------------------------------------------------

    const AMD_DEVTAB: u64 = 0x00;
    const AMD_CMDBUF: u64 = 0x08;
    const AMD_EVTLOG: u64 = 0x10;
    const AMD_CTRL: u64 = 0x18;
    const AMD_EFR: u64 = 0x30;
    const AMD_CMD_HEAD: u64 = 0x2000;
    const AMD_CMD_TAIL: u64 = 0x2008;
    const AMD_EVT_HEAD: u64 = 0x2010;
    const AMD_EVT_TAIL: u64 = 0x2018;
    const AMD_STATUS: u64 = 0x2020;
    const CTRL_IOMMU_EN: u64 = 1 << 0;
    const CTRL_EVTLOG_EN: u64 = 1 << 2;
    const CTRL_COHERENT: u64 = 1 << 10;
    const CTRL_CMDBUF_EN: u64 = 1 << 12;
    /// 256-entry (4 KiB) ring: length field 8 in bits 59:56.
    const RING_LEN_256: u64 = 8 << 56;
    const RING_BYTES: u64 = 4096;
    const AMD_LEVELS: u8 = 4;

    #[derive(Clone, Copy)]
    pub(super) struct AmdUnit {
        base: u64,
        /// Physically contiguous device table (32-byte entries).
        dt: u64,
        dt_pages: u64,
        cmd: u64,
        evt: u64,
        /// COMPLETION_WAIT store target (8-byte aligned, IOMMU-owned).
        sem: u64,
        inv_all: bool,
        /// Shared all-zero interrupt remapping table (every IRTE RemapEn=0).
        irt: u64,
    }

    impl AmdUnit {
        fn entries(&self) -> u64 {
            self.dt_pages * PAGE / 32
        }
        fn owns_table_frame(&self, frame: u64) -> bool {
            frame >= self.dt && frame < self.dt + self.dt_pages * PAGE
        }
    }

    fn mem_w64(addr: u64, v: u64) {
        // SAFETY: `addr` is 8-byte aligned inside an identity-mapped frame owned
        // by this module (device table, command ring or semaphore).
        unsafe { core::ptr::write_volatile(crate::phys::ptr::<u64>(addr), v) }
    }
    fn mem_r64(addr: u64) -> u64 {
        // SAFETY: As in `mem_w64`.
        unsafe { core::ptr::read_volatile(crate::phys::ptr::<u64>(addr) as *const u64) }
    }
    fn mem_w32(addr: u64, v: u32) {
        // SAFETY: `addr` is 4-byte aligned inside an identity-mapped frame owned
        // by this module (the queued-invalidation status frame, DID 0).
        unsafe { core::ptr::write_volatile(crate::phys::ptr::<u32>(addr), v) }
    }
    fn mem_r32(addr: u64) -> u32 {
        // SAFETY: As in `mem_w32`.
        unsafe { core::ptr::read_volatile(crate::phys::ptr::<u32>(addr) as *const u32) }
    }

    /// Blocked DTE: V=1, TV=1, Mode=0, IR=IW=0 (all DMA denied).
    fn dte_write(u: &AmdUnit, devid: u16, q0: u64, did: u16) {
        let Some(off) = amd_dte_offset(devid, u.entries()) else {
            return;
        };
        let e = u.dt + off;
        // Block, fill quadwords 3..1, publish quadword 0 last (proved:
        // `plan::amd_dte_publish`, `prove_amd_dte_publish_never_half_translates`).
        let q2 = if u.irt == 0 {
            0
        } else {
            amd_dte_intr(u.irt, AMD_IRT_LEN_LOG2)
        };
        let steps = plan::amd_dte_publish(q0, did, q2);
        let mut i = 0;
        while i < steps.len() {
            if i == steps.len() - 1 {
                core::sync::atomic::fence(Ordering::SeqCst);
            }
            mem_w64(e + steps[i].0, steps[i].1);
            if i == 0 {
                core::sync::atomic::fence(Ordering::SeqCst);
            }
            i += 1;
        }
    }

    fn amd_submit(u: &AmdUnit, cmd: [u32; 4]) -> Result<(), &'static str> {
        let tail = r64(u.base, AMD_CMD_TAIL) & (RING_BYTES - 16);
        let next = (tail + 16) % RING_BYTES;
        wait(|| r64(u.base, AMD_CMD_HEAD) & (RING_BYTES - 16) != next)?;
        let slot = u.cmd + tail;
        mem_w64(slot, cmd[0] as u64 | (cmd[1] as u64) << 32);
        mem_w64(slot + 8, cmd[2] as u64 | (cmd[3] as u64) << 32);
        core::sync::atomic::fence(Ordering::SeqCst);
        w64(u.base, AMD_CMD_TAIL, next);
        Ok(())
    }

    /// AMD-Vi command-buffer shell for [`inv_sync`]: each command is
    /// published by [`amd_submit`] in order; `push` invalidates domain `desc`.
    struct AmdQueue<'a>(&'a AmdUnit);

    impl InvQueue for AmdQueue<'_> {
        fn arm(&mut self) {
            mem_w64(self.0.sem, 0);
            core::sync::atomic::fence(Ordering::SeqCst);
        }
        fn push(&mut self, desc: u64) -> Result<(), &'static str> {
            amd_inv_dom(self.0, desc as u16)
        }
        fn push_wait(&mut self) -> Result<(), &'static str> {
            let sem = self.0.sem;
            amd_submit(self.0, amd_cmd(plan::amd_cmd_completion_wait(sem, 1)))
        }
        fn ring(&mut self) {}
        fn poll(&mut self) -> InvPoll {
            let r = if mem_r64(self.0.sem) == 1 {
                InvPoll::Done
            } else {
                InvPoll::Pending
            };
            // Nothing after the completion (frame release) may be hoisted above it.
            core::sync::atomic::fence(Ordering::SeqCst);
            r
        }
    }

    /// COMPLETION_WAIT with store: returns once every earlier command finished.
    fn amd_sync(u: &AmdUnit) -> Result<(), &'static str> {
        inv_sync(&mut AmdQueue(u), &[], WAIT_SPINS)
            .map_err(|_| "IOMMU: AMD-Vi completion wait timed out")
    }

    fn amd_inv_dte(u: &AmdUnit, devid: u16) -> Result<(), &'static str> {
        amd_submit(u, amd_cmd(plan::amd_cmd_inv_dte(devid)))
    }

    /// Split a proved two-qword command into the dword layout `amd_submit` takes.
    const fn amd_cmd(q: (u64, u64)) -> [u32; 4] {
        [
            q.0 as u32,
            (q.0 >> 32) as u32,
            q.1 as u32,
            (q.1 >> 32) as u32,
        ]
    }

    /// INVALIDATE_IOMMU_PAGES for the whole domain (S=1, PDE=1, all-ones address).
    fn amd_inv_dom(u: &AmdUnit, did: u16) -> Result<(), &'static str> {
        amd_submit(u, amd_cmd(plan::amd_cmd_inv_pages_all(did)))
    }

    fn amd_init_unit(
        space: &mut IommuSpace<PhysMem, MAX_DMA_FRAMES>,
        base: u64,
        max_devid: u16,
        ir: bool,
    ) -> Result<AmdUnit, &'static str> {
        let efr = r64(base, AMD_EFR);
        let ctrl = r64(base, AMD_CTRL);
        w64(
            base,
            AMD_CTRL,
            ctrl & !(CTRL_IOMMU_EN | CTRL_EVTLOG_EN | CTRL_CMDBUF_EN),
        );
        let dt_pages = ((max_devid as u64 + 1) * 32).div_ceil(PAGE).clamp(1, 512);
        let dt = mm::alloc_contiguous(dt_pages)
            .ok_or("IOMMU: OOM allocating AMD-Vi device table")?
            .addr();
        let cmd = space.alloc_table().map_err(DmaError::as_str)?;
        let evt = space.alloc_table().map_err(DmaError::as_str)?;
        let sem = space.alloc_table().map_err(DmaError::as_str)?;
        // IR only when firmware lists the IOAPIC special device (Linux's
        // rule); otherwise IV=1 would drop every MSI, so leave interrupts
        // untranslated (IV=0) and say so, like a VT-d unit without ECAP.IR.
        let irt = if ir {
            space.alloc_table().map_err(DmaError::as_str)?
        } else {
            crate::kprintln!(
                "[rust-kernel] IOMMU: AMD-Vi unit at {:#x} lacks interrupt remapping (no IVRS IOAPIC entry); device interrupts NOT isolated",
                base
            );
            0
        };
        let u = AmdUnit {
            irt,
            base,
            dt,
            dt_pages,
            cmd,
            evt,
            sem,
            inv_all: efr & (1 << 6) != 0,
        };
        // Fail closed: every DeviceID starts blocked, not pass-through (V=0).
        for devid in 0..u.entries() {
            dte_write(&u, devid as u16, amd_blocked_dte(), 0);
        }
        w64(base, AMD_DEVTAB, dt | (dt_pages - 1));
        w64(base, AMD_CMDBUF, cmd | RING_LEN_256);
        w64(base, AMD_EVTLOG, evt | RING_LEN_256);
        for r in [AMD_CMD_HEAD, AMD_CMD_TAIL, AMD_EVT_HEAD, AMD_EVT_TAIL] {
            w64(base, r, 0);
        }
        // Clear stale overflow / event-interrupt status (W1C).
        w64(base, AMD_STATUS, 0b11);
        let on = (ctrl & !(CTRL_IOMMU_EN | CTRL_EVTLOG_EN | CTRL_CMDBUF_EN))
            | CTRL_COHERENT
            | CTRL_EVTLOG_EN
            | CTRL_CMDBUF_EN;
        w64(base, AMD_CTRL, on);
        w64(base, AMD_CTRL, on | CTRL_IOMMU_EN);
        // Drop anything firmware left cached.
        if u.inv_all {
            amd_submit(&u, [0, 8 << 28, 0, 0])?;
        } else {
            for devid in 0..u.entries() {
                amd_inv_dte(&u, devid as u16)?;
                // INVALIDATE_INTERRUPT_TABLE: drop cached remapping state.
                amd_submit(&u, [devid as u32, 5 << 28, 0, 0])?;
                if devid % 64 == 63 {
                    amd_sync(&u)?;
                }
            }
        }
        amd_sync(&u)?;
        if u.irt == 0 {
            return Ok(u);
        }
        crate::kprintln!(
            "[rust-kernel] IOMMU: AMD-Vi unit at {:#x} interrupt remapping on ({} devids, empty IRT, IntCtl=remap, no pass-through)",
            base,
            u.entries()
        );
        Ok(u)
    }

    fn amd_init(st: &mut State, addr: u64) {
        // SAFETY: `addr` is the firmware IVRS table; its header length field
        // lies at +4 and the table occupies `len` bytes of reserved memory.
        let len =
            unsafe { core::ptr::read_unaligned(crate::phys::ptr::<u32>(addr + 4) as *const u32) }
                as usize;
        // SAFETY: as above; the safe parser bounds every access within `len`.
        let bytes = unsafe {
            core::slice::from_raw_parts(
                crate::phys::ptr::<u8>(addr) as *const u8,
                len.min(64 * 1024),
            )
        };
        let Some(info) = crate::ivrs::parse_ivrs_bytes(bytes) else {
            crate::kprintln!(
                "[rust-kernel] IOMMU: malformed IVRS table; fail-closed, no bus mastering"
            );
            st.phase = Phase::Failed;
            return;
        };
        let max = info.max_devid();
        for (i, h) in info.units().iter().enumerate() {
            match amd_init_unit(&mut st.space, h.reg_base, max, h.ioapic) {
                Ok(u) => {
                    crate::kprintln!(
                        "[rust-kernel] IOMMU: AMD-Vi unit {i} at {:#x} translating ({}-level, devtab {} pages, select_all={})",
                        u.base,
                        AMD_LEVELS,
                        u.dt_pages,
                        h.all
                    );
                    st.amd[i] = Some(u);
                }
                Err(e) => crate::kprintln!(
                    "[rust-kernel] IOMMU: AMD-Vi unit {i} at {:#x} failed: {e}",
                    h.reg_base
                ),
            }
        }
        st.ivrs = Some(info);
        if st.amd.iter().any(Option::is_some) {
            st.phase = Phase::Active;
        } else {
            crate::kprintln!(
                "[rust-kernel] IOMMU: no AMD-Vi unit initialized; fail-closed, no bus mastering"
            );
            st.phase = Phase::Failed;
        }
    }

    /// Live config-space bridge lookup for DMAR device-scope path walks.
    struct PciBridges;
    use crate::dmar::BridgeLookup as _;
    impl crate::dmar::BridgeLookup for PciBridges {
        fn bridge(&self, bus: u8, dev: u8, func: u8) -> Option<(u8, u8)> {
            if crate::pci::read_config(bus, dev, func, 0x00) & 0xFFFF == 0xFFFF {
                return None;
            }
            if (crate::pci::read_config(bus, dev, func, 0x0C) >> 16) & 0x7F != 1 {
                return None;
            }
            let v = crate::pci::read_config(bus, dev, func, 0x18);
            Some((((v >> 8) & 0xFF) as u8, ((v >> 16) & 0xFF) as u8))
        }
    }

    fn amd_attach(st: &mut State, dev: &PciDevice, sid: u16) -> Result<bool, &'static str> {
        let info = st.ivrs.ok_or("IOMMU: missing IVRS")?;
        let ui = info
            .unit_for(sid)
            .ok_or("IOMMU: device not covered by any AMD-Vi unit")?;
        let unit = st.amd[ui].ok_or("IOMMU: device's AMD-Vi unit failed to initialize")?;
        if sid as u64 >= unit.entries() {
            return Err("IOMMU: DeviceID beyond AMD-Vi device table");
        }
        let slot = st
            .attached
            .iter()
            .position(Option::is_none)
            .ok_or("IOMMU: too many DMA domains")?;
        let did = slot as u16 + 1;
        let dom = st
            .space
            .new_domain_fmt(did, AMD_LEVELS, PteFormat::AmdV1)
            .map_err(DmaError::as_str)?;
        // Firmware unity-mapped blocks (IVMD) this device must keep reaching.
        for r in info.unity() {
            if r.all || (r.devs.start <= sid && sid <= r.devs.end) {
                // Never alias an allocator frame (Kani:
                // firmware_reserved_ranges_never_issued).
                if !crate::mm::firmware_range_excluded(r.base, r.limit) {
                    st.space.destroy_domain(&dom);
                    return Err("IOMMU: IVMD block overlaps allocatable RAM; device refused");
                }
                let mut a = r.base & !(PAGE - 1);
                while a <= r.limit {
                    if let Err(e) = st.space.map(&dom, a, r.write) {
                        // Not yet published: plain software teardown.
                        st.space.destroy_domain(&dom);
                        return Err(e.as_str());
                    }
                    a += PAGE;
                }
            }
        }
        let q0 = amd_dte(dom.root, AMD_LEVELS);
        dte_write(&unit, sid, q0, did);
        let pub_res = amd_inv_dte(&unit, sid)
            .and_then(|_| amd_inv_dom(&unit, did))
            .and_then(|_| amd_sync(&unit));
        if let Err(e) = pub_res {
            dte_write(&unit, sid, amd_blocked_dte(), 0);
            let rollback_ok = amd_inv_dte(&unit, sid)
                .and_then(|_| amd_inv_dom(&unit, did))
                .and_then(|_| amd_sync(&unit))
                .is_ok();
            end_failed_attach(st, &dom, rollback_ok);
            return Err(e);
        }
        st.attached[slot] = Some(Attached { sid, unit: ui, dom });
        crate::kprintln!(
            "[rust-kernel] IOMMU: attached {:02x}:{:02x}.{} to domain {did} (AMD-Vi)",
            dev.bus,
            dev.dev,
            dev.func
        );
        Ok(true)
    }

    /// Invalidate `a`'s cached translations and wait for completion.
    fn flush_attached(st: &State, a: &Attached) -> Result<(), &'static str> {
        flush_with(st.kind, &st.units, &st.amd, a)
    }

    fn flush_with(
        kind: Kind,
        units: &[Option<Unit>; MAX_DRHD],
        amd: &[Option<AmdUnit>; MAX_IVHD],
        a: &Attached,
    ) -> Result<(), &'static str> {
        match kind {
            Kind::Vtd => flush(&units[a.unit].ok_or("IOMMU: unit gone")?),
            Kind::Amd => {
                let u = amd[a.unit].ok_or("IOMMU: unit gone")?;
                inv_sync(&mut AmdQueue(&u), &[a.dom.did as u64], WAIT_SPINS)
            }
        }
    }

    fn amd_poll_faults(st: &State, expected: Option<(u16, u64, bool)>) -> usize {
        let mut n = 0;
        for u in st.amd.iter().flatten() {
            let mut head = r64(u.base, AMD_EVT_HEAD) & (RING_BYTES - 16);
            let tail = r64(u.base, AMD_EVT_TAIL) & (RING_BYTES - 16);
            while head != tail {
                let lo = mem_r64(u.evt + head);
                let addr = mem_r64(u.evt + head + 8);
                let (sid, is_write, code) = plan::amd_event_decode(lo);
                crate::kprintln!(
                    "[rust-kernel] IOMMU fault: sid {:02x}:{:02x}.{} {} addr {:#x} reason {:#x}",
                    sid >> 8,
                    (sid >> 3) & 0x1f,
                    sid & 7,
                    if is_write { "write" } else { "read" },
                    addr & PTE_ADDR_MASK,
                    code
                );
                head = (head + 16) % RING_BYTES;
                n += plan::amd_matches(expected, sid, code) as usize;
            }
            w64(u.base, AMD_EVT_HEAD, head);
            w64(u.base, AMD_STATUS, 0b11);
        }
        n
    }

    fn ensure(st: &mut State) {
        if st.phase == Phase::Uninit {
            init(st);
        }
    }

    /// Failed attach (proved decision: `plan::attach_end`): destroy the
    /// unpublished domain only if the rollback invalidation completed;
    /// otherwise keep its grants and stop all DMA (`Phase::Failed`).
    fn end_failed_attach(st: &mut State, dom: &Domain, rollback_ok: bool) {
        match plan::attach_end(false, rollback_ok) {
            plan::AttachEnd::Destroyed => st.space.destroy_domain(dom),
            plan::AttachEnd::Poison | plan::AttachEnd::Attached => st.phase = Phase::Failed,
        }
    }

    fn find(st: &State, sid: u16) -> Option<Attached> {
        st.attached.iter().flatten().find(|a| a.sid == sid).copied()
    }

    pub(super) fn attach(dev: &PciDevice) -> Result<bool, &'static str> {
        let mut st = STATE.lock();
        ensure(&mut st);
        if !super::admit(
            st.phase == Phase::Active,
            st.phase == Phase::Failed,
            REQUIRE_IOMMU,
        )? {
            crate::kprintln!(
                "[rust-kernel] IOMMU: no DMAR/IVRS; {:02x}:{:02x}.{} DMA untranslated (RK_REQUIRE_IOMMU=0 opt-out, NOT isolated)",
                dev.bus,
                dev.dev,
                dev.func
            );
            return Ok(false);
        }
        let sid = source_id(dev.bus, dev.dev, dev.func);
        if find(&st, sid).is_some() {
            return Ok(true);
        }
        if st.kind == Kind::Amd {
            return amd_attach(&mut st, dev, sid);
        }
        let info = st.dmar.ok_or("IOMMU: missing DMAR")?;
        let ui = info
            .unit_for_with(&PciBridges, dev.bus, dev.dev, dev.func)
            .ok_or("IOMMU: device not covered by any remapping unit")?;
        let unit = st.units[ui].ok_or("IOMMU: device's remapping unit failed to initialize")?;
        let slot = st
            .attached
            .iter()
            .position(Option::is_none)
            .ok_or("IOMMU: too many DMA domains")?;
        let did = slot as u16 + 1;
        let dom = st
            .space
            .new_domain(did, unit.levels)
            .map_err(DmaError::as_str)?;
        let mut published = None;
        match vtd_build(&mut st, &info, dev, &unit, &dom, sid, &mut published) {
            Ok(()) => {}
            Err(e) => {
                // Fail closed: unpublish the context entry and invalidate
                // before releasing grants. If that cannot complete, hardware
                // state is unknown: stop all bus mastering.
                let mut rollback_ok = true;
                if let Some((ctx, devfn)) = published {
                    st.space.mem.write(ctx, devfn * 2, 0);
                    st.space.mem.write(ctx, devfn * 2 + 1, 0);
                    rollback_ok = flush(&unit).is_ok();
                }
                end_failed_attach(&mut st, &dom, rollback_ok);
                return Err(e);
            }
        }
        st.attached[slot] = Some(Attached { sid, unit: ui, dom });
        crate::kprintln!(
            "[rust-kernel] IOMMU: attached {:02x}:{:02x}.{} to domain {did}",
            dev.bus,
            dev.dev,
            dev.func
        );
        Ok(true)
    }

    fn vtd_build(
        st: &mut State,
        info: &DmarInfo,
        dev: &PciDevice,
        unit: &Unit,
        dom: &Domain,
        sid: u16,
        published: &mut Option<(u64, usize)>,
    ) -> Result<(), &'static str> {
        // Firmware-reserved regions this device must keep reaching (RMRR).
        for r in info.rmrrs() {
            if r.scopes()
                .iter()
                .any(|s| s.covers(&PciBridges, dev.bus, dev.dev, dev.func))
            {
                // Never alias an allocator frame (Kani:
                // firmware_reserved_ranges_never_issued).
                if !crate::mm::firmware_range_excluded(r.base, r.limit) {
                    return Err("IOMMU: RMRR overlaps allocatable RAM; device refused");
                }
                let mut a = r.base & !(PAGE - 1);
                while a <= r.limit {
                    st.space.map(dom, a, true).map_err(DmaError::as_str)?;
                    a += PAGE;
                }
            }
        }
        // Context table for this bus (shared per unit), then the device's
        // entry, present bit last (proved: `install_vtd_context`).
        let devfn = (sid & 0xff) as usize;
        st.space
            .install_vtd_context(unit.root, dev.bus, devfn as u8, dom)
            .map_err(|e| match e {
                DmaError::Conflict => "IOMMU: context entry already present",
                e => e.as_str(),
            })?;
        let ctx = st.space.mem.read(unit.root, dev.bus as usize * 2) & PTE_ADDR_MASK;
        *published = Some((ctx, devfn));
        flush(unit)
    }

    pub(super) fn map(dev: &PciDevice, frame: u64, write: bool) -> Result<(), &'static str> {
        let mut st = STATE.lock();
        match plan::translation_gate(st.phase, REQUIRE_IOMMU) {
            None => return Err("IOMMU: fail-closed"),
            Some(false) => return Ok(()),
            Some(true) => {}
        }
        let a = find(&st, source_id(dev.bus, dev.dev, dev.func))
            .ok_or("IOMMU: DMA map for unattached device")?;
        if st.amd.iter().flatten().any(|u| u.owns_table_frame(frame)) {
            return Err(DmaError::Conflict.as_str());
        }
        st.space
            .map(&a.dom, frame, write)
            .map_err(DmaError::as_str)?;
        if let Err(e) = flush_attached(&st, &a) {
            // Invalidation state unknown: clear the PTE again so the caller's
            // `maps()` check sees it gone only if a retry flush succeeds.
            let cleared = st.space.clear(&a.dom, frame);
            let reflush_ok = cleared && flush_attached(&st, &a).is_ok();
            match plan::map_flush_end(cleared, reflush_ok) {
                plan::FlushEnd::Release => {
                    st.space.release(&a.dom, frame);
                }
                plan::FlushEnd::Poison => st.phase = Phase::Failed,
            }
            return Err(e);
        }
        Ok(())
    }

    /// True iff, on return, `dev` can no longer reach `frame`: either no
    /// translation is active (device quiesced by caller), or the PTE was removed
    /// and the context/IOTLB invalidation completed.
    pub(super) fn unmap(dev: &PciDevice, frame: u64) -> bool {
        let mut st = STATE.lock();
        plan::revoke_if_ready(st.phase, REQUIRE_IOMMU, || {
            let Some(a) = find(&st, source_id(dev.bus, dev.dev, dev.func)) else {
                return false;
            };
            let st = &mut *st;
            let (kind, units, amd) = (st.kind, st.units, st.amd);
            st.space.revoke_after(&a.dom, frame, |_| {
                flush_with(kind, &units, &amd, &a).is_ok()
            })
        })
    }

    /// Whether `dev`'s domain currently has a translation for `frame`.
    pub(super) fn maps(dev: &PciDevice, frame: u64) -> bool {
        let st = STATE.lock();
        if st.phase != Phase::Active {
            return true;
        }
        find(&st, source_id(dev.bus, dev.dev, dev.func))
            .is_some_and(|a| st.space.translate(&a.dom, frame).is_some())
    }

    pub(super) fn usage() -> (usize, usize) {
        let st = STATE.lock();
        (
            st.attached.iter().filter(|a| a.is_some()).count(),
            st.space.ledger.len(),
        )
    }

    pub(super) fn kind_name() -> &'static str {
        match STATE.lock().kind {
            Kind::Vtd => "VT-d",
            Kind::Amd => "AMD-Vi",
        }
    }

    /// Number of active VT-d units with deny-by-default interrupt remapping.
    pub(super) fn ir_units() -> usize {
        let st = STATE.lock();
        st.units.iter().flatten().filter(|u| u.irt != 0).count()
            + st.amd.iter().flatten().filter(|u| u.irt != 0).count()
    }

    /// Device interrupts are kernel-owned today: any xAPIC destination.
    /// A tenant-owned device would pass its tenant's CPU mask instead.
    const ANY_CPU: [u64; 4] = [u64::MAX; 4];

    /// Route one MSI from attached `dev` to `vector` on xAPIC `dest`, returning
    /// the `(address, data)` the device must emit. VT-d with IR: a
    /// source-validated IRTE at a per-device handle plus a remappable-format
    /// message. AMD-Vi: a private IRT for this DeviceID (the shared deny-all
    /// table stays for every other device), message data = index 0. No IOMMU
    /// or no IR: the compatibility-format message.
    pub(super) fn msi_route(
        dev: &PciDevice,
        vector: u8,
        dest: u8,
    ) -> Result<(u32, u32), &'static str> {
        if !irte_plan::vector_assignable(vector) {
            return Err("IOMMU: MSI vector reserved for the kernel");
        }
        let compat = (0xFEE0_0000 | (dest as u32) << 12, vector as u32);
        let mut st = STATE.lock();
        if st.phase != Phase::Active {
            return Ok(compat);
        }
        let sid = source_id(dev.bus, dev.dev, dev.func);
        let slot = st
            .attached
            .iter()
            .position(|a| a.is_some_and(|a| a.sid == sid))
            .ok_or("IOMMU: MSI route for unattached device")?;
        let a = st.attached[slot].ok_or("IOMMU: unit gone")?;
        match st.kind {
            Kind::Vtd => {
                let u = st.units[a.unit].ok_or("IOMMU: unit gone")?;
                if u.irt == 0 {
                    return Ok(compat);
                }
                // One handle per attached device (slot + 1 < IRT_ENTRIES).
                let handle = slot as u16 + 1;
                let e = u.irt + handle as u64 * 16;
                // Re-route: retire the old grant and drain the interrupt
                // entry cache before the entry may be reused.
                if let Some(d) = irte_plan::irte_retire(st.irq[slot]) {
                    mem_w64(e, irte_plan::VTD_IRTE_RETIRED.0);
                    core::sync::atomic::fence(Ordering::SeqCst);
                    mem_w64(e + 8, irte_plan::VTD_IRTE_RETIRED.1);
                    st.irq[slot] = d;
                }
                if matches!(st.irq[slot], irte_plan::IrteSlot::Draining(_)) {
                    let done = qi_submit(&u, &[QI_IEC_GLOBAL]).is_ok();
                    st.irq[slot] = irte_plan::irte_drained(st.irq[slot], done);
                }
                let (n, lo, hi) = irte_plan::irte_alloc(st.irq[slot], sid, vector, dest, &ANY_CPU)
                    .ok_or("IOMMU: IRTE not reusable (invalidation incomplete)")?;
                mem_w64(e + 8, hi);
                core::sync::atomic::fence(Ordering::SeqCst);
                mem_w64(e, lo);
                st.irq[slot] = n;
                qi_submit(&u, &[QI_IEC_GLOBAL])?;
                Ok(vtd_msi_remappable(handle))
            }
            Kind::Amd => {
                let u = st.amd[a.unit].ok_or("IOMMU: unit gone")?;
                if u.irt == 0 {
                    return Ok(compat);
                }
                let Some(off) = amd_dte_offset(sid, u.entries()) else {
                    return Err("IOMMU: DeviceID beyond AMD-Vi device table");
                };
                // INVALIDATE_INTERRUPT_TABLE for this DeviceID + completion wait.
                let inv_irt = |u: &AmdUnit| -> Result<(), &'static str> {
                    amd_submit(u, [sid as u32, 5 << 28, 0, 0])?;
                    amd_sync(u)
                };
                if let Some(d) = irte_plan::irte_retire(st.irq[slot]) {
                    mem_w32(st.amd_irt[slot], 0);
                    st.irq[slot] = d;
                }
                if matches!(st.irq[slot], irte_plan::IrteSlot::Draining(_)) {
                    let done = inv_irt(&u).is_ok();
                    st.irq[slot] = irte_plan::irte_drained(st.irq[slot], done);
                }
                let (n, _, _) = irte_plan::irte_alloc(st.irq[slot], sid, vector, dest, &ANY_CPU)
                    .ok_or("IOMMU: IRTE not reusable (invalidation incomplete)")?;
                let fresh = st.amd_irt[slot] == 0;
                if fresh {
                    st.amd_irt[slot] = st.space.alloc_table().map_err(DmaError::as_str)?;
                }
                let irt = st.amd_irt[slot];
                mem_w32(irt, amd_irte(vector, dest));
                st.irq[slot] = n;
                core::sync::atomic::fence(Ordering::SeqCst);
                if fresh {
                    mem_w64(u.dt + off + 16, amd_dte_intr(irt, AMD_IRT_LEN_LOG2));
                    amd_inv_dte(&u, sid)?;
                }
                inv_irt(&u)?;
                Ok((0xFEE0_0000 | (dest as u32) << 12, 0))
            }
        }
    }

    pub(super) fn translates(dev: &PciDevice) -> bool {
        let st = STATE.lock();
        st.phase == Phase::Active && find(&st, source_id(dev.bus, dev.dev, dev.func)).is_some()
    }

    /// TSC cycles for one global IOTLB invalidation + completion wait on the
    /// first unit (`hal::cost_profile` boot calibration). `None`: no IOMMU.
    pub(super) fn bench_iotlb_flush() -> Option<u64> {
        let st = STATE.lock();
        if st.kind == Kind::Amd {
            let u = st.amd.iter().flatten().next()?;
            let t0 = crate::rng::rdtsc();
            amd_inv_dom(u, 0).ok()?;
            amd_sync(u).ok()?;
            return Some(crate::rng::rdtsc().wrapping_sub(t0));
        }
        let u = st.units.iter().flatten().next()?;
        let t0 = crate::rng::rdtsc();
        flush(u).ok()?;
        Some(crate::rng::rdtsc().wrapping_sub(t0))
    }

    pub(super) fn poll_faults(expected: Option<(u16, u64, bool)>) -> usize {
        let st = STATE.lock();
        if st.kind == Kind::Amd {
            return amd_poll_faults(&st, expected);
        }
        let mut n = 0;
        for u in st.units.iter().flatten() {
            for i in 0..u.nfr {
                let off = u.fro + i * 16;
                let hi = r64(u.base, off + 8);
                if hi & (1 << 63) == 0 {
                    continue;
                }
                let lo = r64(u.base, off);
                let sid = hi as u16;
                crate::kprintln!(
                    "[rust-kernel] IOMMU fault: sid {:02x}:{:02x}.{} {} addr {:#x} reason {:#x}",
                    sid >> 8,
                    (sid >> 3) & 0x1f,
                    sid & 7,
                    if hi & (1 << 62) != 0 { "read" } else { "write" },
                    lo & PTE_ADDR_MASK,
                    (hi >> 32) & 0xff
                );
                // F is write-1-to-clear.
                w32(u.base, off + 12, 1 << 31);
                n += plan::vtd_matches(expected, sid, lo & !4095, hi & (1 << 62) == 0) as usize;
            }
            // Clear primary pending / overflow status.
            w32(u.base, REG_FSTS, r32(u.base, REG_FSTS));
        }
        n
    }
}

/// Call `f(base, limit)` for every firmware-reserved DMA range (DMAR RMRR or
/// IVRS IVMD, inclusive limit) the firmware publishes under `rsdp`. Used by
/// `mm::init` to carve these ranges out of allocatable RAM before the first
/// frame is issued (Kani: `excluded_firmware_ranges_never_issued`). A missing
/// or malformed table yields nothing: the IOMMU then fails closed on attach.
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub fn for_each_firmware_reserved(rsdp: u64, mut f: impl FnMut(u64, u64)) {
    let Some((kind, addr)) = crate::acpi::find_iommu_table(rsdp) else {
        return;
    };
    // SAFETY: `addr` is the firmware DMAR/IVRS table; its header length
    // field lies at +4 and the table occupies `len` bytes of reserved memory.
    let len = unsafe { core::ptr::read_unaligned(crate::phys::ptr::<u32>(addr + 4) as *const u32) }
        as usize;
    // SAFETY: as above; the safe parsers bound every access within `len`.
    let bytes = unsafe {
        core::slice::from_raw_parts(
            crate::phys::ptr::<u8>(addr) as *const u8,
            len.min(64 * 1024),
        )
    };
    match kind {
        crate::mitigation::IommuKind::IntelVtd => {
            if let Some(info) = crate::dmar::parse_dmar_bytes(bytes) {
                info.rmrrs().iter().for_each(|r| f(r.base, r.limit));
            }
        }
        crate::mitigation::IommuKind::AmdVi => {
            if let Some(info) = crate::ivrs::parse_ivrs_bytes(bytes) {
                info.unity().iter().for_each(|r| f(r.base, r.limit));
            }
        }
    }
}

/// Record the ACPI RSDP so the IOMMU can locate `DMAR` lazily on first attach.
pub fn set_rsdp(rsdp: u64) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    hw::RSDP.store(rsdp, core::sync::atomic::Ordering::Release);
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    let _ = rsdp;
}

/// Give `dev` its own DMA domain (initializing VT-d on first use). Returns
/// `Ok(true)` if DMA from `dev` is now translated, `Ok(false)` if no VT-d
/// IOMMU is present. Must precede enabling bus mastering.
pub fn attach(dev: &PciDevice) -> Result<bool, &'static str> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    return hw::attach(dev);
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = dev;
        Ok(false)
    }
}

/// MSI `(address, data)` delivering `vector` to xAPIC `dest` from attached
/// `dev`, installing a source-validated remapping entry when interrupt
/// remapping is on (see `hw::msi_route`).
pub fn msi_route(dev: &PciDevice, vector: u8, dest: u8) -> Result<(u32, u32), &'static str> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    return hw::msi_route(dev, vector, dest);
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    Ok((0xFEE0_0000 | (dest as u32) << 12, vector as u32))
}

/// Grant `frame` to `dev`'s domain (IOVA = physical address). No-op without an IOMMU.
pub fn map_dma(
    dev: &PciDevice,
    frame: &crate::mm::PhysFrame,
    write: bool,
) -> Result<(), &'static str> {
    if !crate::dmaguard::covers_frame(frame.addr()) {
        return Err("DMA map without guard coverage");
    }
    // Pin first: from here until a completed revocation the frame can never be
    // freed to another owner, with or without IOMMU translation.
    if !crate::mm::dma_pin(frame) {
        return Err("DMA map of a frame that is not allocated (or pin table full)");
    }
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    let r = hw::map(dev, frame.addr(), write);
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    let r = {
        let _ = (dev, write);
        Ok(())
    };
    if r.is_err() {
        // A failed map may have installed the PTE before a failed flush; only
        // unpin if the device certainly cannot reach the frame.
        #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
        let still = false;
        #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
        let still = hw::maps(dev, frame.addr());
        // Verus (dma_isolation::lemma_map): never unpin while translated.
        if crate::dma_isolation::unpin_after_failed_map(still) {
            crate::mm::dma_unpin(frame.addr());
        }
    }
    r
}

/// Revoke `frame` from `dev`'s domain and flush the IOTLB. The DMA pin is
/// released only once the invalidation completed; if it did not, the frame stays
/// pinned (leaked) rather than reusable while a stale IOTLB entry may exist.
/// Without an IOMMU the caller must have quiesced the device for this frame.
pub fn unmap_dma(dev: &PciDevice, frame: &crate::mm::PhysFrame) -> bool {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    let invalidated = hw::unmap(dev, frame.addr());
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    let invalidated = {
        let _ = dev;
        true
    };
    // Verus (dma_isolation::lemma_unmap): unpin only after a completed revocation.
    crate::dma_isolation::unpin_after_unmap(invalidated) && crate::mm::dma_unpin(frame.addr())
}

/// Descriptor-span gate: a DMA buffer `[addr, addr+len)` named by a device
/// descriptor is admissible only if it is non-empty, does not wrap, and every
/// 4 KiB page it touches satisfies `granted` (see [`granted`]).
#[inline]
pub fn span_granted(addr: u64, len: u64, granted: impl Fn(u64) -> bool) -> bool {
    if len == 0 || addr == 0 {
        return false;
    }
    let Some(end) = addr.checked_add(len - 1) else {
        return false;
    };
    let (first, last) = (addr >> 12, end >> 12);
    // Descriptor buffers here are at most 2 pages (e1000 2 KiB, ENA <= 4 KiB+).
    if last - first > 1 {
        return false;
    }
    granted(first << 12) && granted(last << 12)
}

/// Data-path DMA capability: `frame` is currently granted to `dev` (DMA-pinned
/// by `map_dma` and, when remapping is active, translated in `dev`'s domain).
/// Drivers check every descriptor target with this before ringing a doorbell.
pub fn granted(dev: &PciDevice, frame: u64) -> bool {
    if !crate::mm::is_dma_pinned(frame) {
        return false;
    }
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    return hw::maps(dev, frame);
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = dev;
        true
    }
}

/// Whether DMA from `dev` is currently confined by VT-d translation.
pub fn translates(dev: &PciDevice) -> bool {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    return hw::translates(dev);
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = dev;
        false
    }
}

/// `(attached devices, DMA ledger entries in use)`; capacity is
/// [`MAX_DMA_FRAMES`]. Used for the end-of-run verdict line.
pub fn usage() -> (usize, usize) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    return hw::usage();
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    (0, 0)
}

/// "VT-d" or "AMD-Vi": which remapping hardware is in use.
pub fn kind_name() -> &'static str {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    return hw::kind_name();
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    "none"
}

/// Remapping units with interrupt remapping enabled (deny-by-default IRTEs,
/// compatibility-format interrupts blocked). 0 without VT-d IR.
pub fn interrupt_remapping_units() -> usize {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    return hw::ir_units();
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    0
}

/// TSC cycles of one global IOTLB invalidation with completion wait (cost
/// calibration); `None` when no IOMMU unit is active.
pub fn bench_iotlb_flush() -> Option<u64> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    return hw::bench_iotlb_flush();
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    None
}

/// Log and clear recorded DMA remapping faults; returns how many were pending.
pub fn poll_faults() -> usize {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    return hw::poll_faults(None);
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    0
}

/// VT-d checks BDF, page and direction; AMD-Vi checks BDF and event class.
/// Neither identifies an individual command.
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub(crate) fn poll_faults_for(dev: &PciDevice, page: u64, write: bool) -> usize {
    hw::poll_faults(Some((source_id(dev.bus, dev.dev, dev.func), page, write)))
}

#[cfg(test)]
mod tests {
    #[test]
    fn peer_fault_cannot_satisfy_probe() {
        let target = super::source_id(0x80, 3, 1);
        use super::plan::{amd_matches, vtd_matches};
        let probe = Some((target, 4096, true));
        for observed in 0..=u16::MAX {
            assert!(vtd_matches(None, observed, 0, false));
            assert!(amd_matches(None, observed, 7));
            assert_eq!(vtd_matches(probe, observed, 4096, true), target == observed);
            assert_eq!(amd_matches(probe, observed, 2), target == observed);
        }
        assert!(!vtd_matches(probe, target, 4096, false));
        assert!(!vtd_matches(probe, target, 4096 | (1 << 52), true));
        assert!(!amd_matches(probe, target, 1));
    }
    #[test]
    fn span_gate() {
        let g = |a: u64| a == 0x5000 || a == 0x6000;
        assert!(span_granted(0x5800, 2048, g));
        assert!(span_granted(0x5f00, 0x200, g)); // straddles two granted pages
        assert!(!span_granted(0x6f00, 0x200, g)); // second page ungranted
        assert!(!span_granted(0x5000, 0, g));
        assert!(!span_granted(0, 64, |_| true));
        assert!(!span_granted(u64::MAX - 10, 64, |_| true));
        assert!(!span_granted(0x5000, 0x2001, |_| true)); // > 2 pages
    }

    #[test]
    fn fail_closed_policy() {
        use super::admit;
        assert!(admit(false, true, false).is_err());
        assert!(admit(false, true, true).is_err());
        assert!(admit(true, true, false).is_err());
        assert_eq!(admit(true, false, false), Ok(true));
        assert_eq!(admit(false, false, false), Ok(false));
        assert!(admit(false, false, true).is_err());
    }

    #[test]
    fn amd_ir_encoding() {
        let q2 = amd_dte_intr(0x1234_5000, AMD_IRT_LEN_LOG2);
        assert_eq!(decode_amd_dte_intr(q2), Some((0x1234_5000, 8)));
        assert_eq!(decode_amd_dte_intr(0), None);
        assert_eq!(decode_amd_dte_intr(q2 | (1 << 60)), None);
        assert_eq!((q2 >> 60) & 3, 0b10);
        assert_eq!(decode_amd_dte_intr(q2 & !(1 << 61)), None);
        assert_eq!(decode_amd_dte_intr(q2 | (1 << 58)), None);
    }

    #[test]
    fn vtd_ir_encoding() {
        let (lo, hi) = vtd_irte(0xF3, 2, 0x0018);
        assert_eq!(decode_vtd_irte(lo, hi), Some((0xF3, 2, 0x0018)));
        assert_eq!(decode_vtd_irte(0, 0), None);
        let (a, d) = vtd_msi_remappable(0x8005);
        assert_eq!((a, d), (0xFEE0_00B4, 0));
        assert_eq!(vtd_msi_handle(a), Some(0x8005));
        assert_eq!(vtd_msi_handle(0xFEE0_0000), None);
        assert_eq!(qi_next_tail(0xff0), 0);
    }

    #[test]
    fn amd_dte_roundtrip_and_blocked() {
        let q0 = amd_dte(0x1234_5000, 4);
        assert_eq!(decode_amd_dte(q0, 7), Some((0x1234_5000, 4, 7)));
        assert_eq!(q0 & (DTE_IR | DTE_IW), DTE_IR | DTE_IW);
        assert_eq!(decode_amd_dte(amd_blocked_dte(), 7), None);
        assert_eq!(amd_dte_offset(3, 4), Some(96));
        assert_eq!(amd_dte_offset(4, 4), None);
    }

    #[test]
    fn require_switch_defaults_fail_closed() {
        use super::require_from_env;
        assert!(require_from_env(None));
        assert!(require_from_env(Some("1")));
        assert!(require_from_env(Some("")));
        assert!(require_from_env(Some("false")));
        assert!(require_from_env(Some("00")));
        assert!(!require_from_env(Some("0")));
    }

    use super::*;
    use std::collections::HashMap;

    #[derive(Default)]
    struct SimMem {
        cells: HashMap<(u64, usize), u64>,
        next: u64,
        limit: usize,
    }

    impl TableMem for SimMem {
        fn read(&self, t: u64, i: usize) -> u64 {
            *self.cells.get(&(t, i)).unwrap_or(&0)
        }
        fn write(&mut self, t: u64, i: usize, v: u64) {
            assert!(i < 512);
            self.cells.insert((t, i), v);
        }
        fn alloc_table(&mut self) -> Option<u64> {
            if self.limit == 0 {
                return None;
            }
            self.limit -= 1;
            self.next += 1;
            Some(0x4000_0000 + self.next * PAGE)
        }
    }

    fn space() -> IommuSpace<SimMem, 64> {
        IommuSpace::new(SimMem {
            limit: 32,
            ..Default::default()
        })
    }

    #[test]
    fn domains_only_reach_their_own_frames() {
        let mut s = space();
        let a = s.new_domain(1, 4).unwrap();
        let b = s.new_domain(2, 3).unwrap();
        s.map(&a, 0x1000, true).unwrap();
        s.map(&a, 0x20_0000, false).unwrap();
        s.map(&b, 0x2000, true).unwrap();
        assert_eq!(s.translate(&a, 0x1010), Some((0x1010, true)));
        assert_eq!(s.translate(&a, 0x20_0000), Some((0x20_0000, false)));
        assert_eq!(s.translate(&a, 0x2000), None);
        assert_eq!(s.translate(&b, 0x1000), None);
        // Exclusive ownership: B cannot take A's frame, nobody can take a table frame.
        assert_eq!(s.map(&b, 0x1000, true), Err(DmaError::Conflict));
        assert_eq!(s.map(&b, a.root, true), Err(DmaError::Conflict));
        assert_eq!(s.map(&b, 0x1001, true), Err(DmaError::BadAddress));
        assert_eq!(s.map(&b, 1 << 39, true), Err(DmaError::BadAddress));
        assert!(s.unmap(&a, 0x1000));
        assert_eq!(s.translate(&a, 0x1000), None);
        s.map(&b, 0x1000, true).unwrap();
        assert!(!s.unmap(&a, 0x1000));
        assert!(s.new_domain(DID_IOMMU, 4).is_err());
    }

    #[test]
    fn oom_during_map_leaves_no_grant() {
        let mut s = IommuSpace::<SimMem, 8>::new(SimMem {
            limit: 2,
            ..Default::default()
        });
        let a = s.new_domain(1, 4).unwrap();
        assert_eq!(s.map(&a, 0x5000, true), Err(DmaError::NoMemory));
        assert_eq!(s.ledger.owner(5), None);
    }

    #[test]
    fn clear_keeps_ownership_until_release() {
        let mut s = space();
        let a = s.new_domain(1, 4).unwrap();
        let b = s.new_domain(2, 4).unwrap();
        s.map(&a, 0x7000, true).unwrap();
        assert!(s.clear(&a, 0x7000));
        assert_eq!(s.translate(&a, 0x7000), None);
        // Invalidation not yet complete: still owned, nobody else may take it.
        assert_eq!(s.map(&b, 0x7000, true), Err(DmaError::Conflict));
        assert!(s.release(&a, 0x7000));
        s.map(&b, 0x7000, true).unwrap();
        // Release refuses while the PTE is still live.
        assert!(!s.release(&b, 0x7000));
    }

    #[test]
    fn destroy_domain_revokes_every_grant() {
        let mut s = space();
        let a = s.new_domain(1, 4).unwrap();
        for f in [0x1000u64, 0x20_0000, 0x4000_0000_0000 >> 4] {
            s.map(&a, f, true).unwrap();
        }
        s.destroy_domain(&a);
        for f in [0x1000u64, 0x20_0000, 0x4000_0000_0000 >> 4] {
            assert_eq!(s.ledger.owner(f >> 12), None);
            assert_eq!(s.translate(&a, f), None);
        }
        // Table frames stay IOMMU-owned and are never grantable.
        assert_eq!(s.ledger.owner(a.root >> 12), Some(DID_IOMMU));
        let b = s.new_domain(1, 4).unwrap();
        s.map(&b, 0x1000, true).unwrap();
    }

    #[test]
    fn entry_encodings_roundtrip() {
        assert_eq!(source_id(0, 3, 0), 0x18);
        let (lo, hi) = context_entry(0x1234_5000, 7, 2);
        assert_eq!(decode_context_entry(lo, hi), Some((0x1234_5000, 7)));
        assert_eq!(hi & 7, 2);
        assert_eq!(root_entry(0x9000), 0x9001);
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Fail-closed admission: a device is given untranslated bus mastering
    /// only when no remapping hardware exists, init did not fail, and the
    /// build explicitly opted out (`RK_REQUIRE_IOMMU=0`). A failed init is
    /// never admitted, and translated admission requires an active IOMMU.
    #[kani::proof]
    fn prove_iommu_admission_fail_closed() {
        let active: bool = kani::any();
        let failed: bool = kani::any();
        let opt_out: bool = kani::any();
        let require = require_from_env(if opt_out { Some("0") } else { None });
        assert_eq!(require, !opt_out);
        match admit(active, failed, require) {
            Ok(true) => assert!(active && !failed),
            Ok(false) => assert!(!active && !failed && opt_out),
            Err(_) => assert!(failed || (!active && !opt_out)),
        }
    }

    /// Sparse model memory: up to `C` written cells over at most `T` tables
    /// at `TBASE + k * 4096`, a region the harness treats as IOMMU-owned.
    struct ModelMem<const C: usize> {
        key: [(u64, usize); C],
        val: [u64; C],
        n: usize,
        tables: usize,
        max_tables: usize,
        /// Most recent write (hardware-visible publication order).
        last: (u64, usize),
    }

    const TBASE: u64 = 0x100_0000;

    impl<const C: usize> TableMem for ModelMem<C> {
        fn read(&self, t: u64, i: usize) -> u64 {
            assert!(t >= TBASE && ((t - TBASE) >> 12) < self.tables as u64 && i < 512);
            let mut k = 0;
            while k < self.n {
                if self.key[k] == (t, i) {
                    return self.val[k];
                }
                k += 1;
            }
            0
        }
        fn write(&mut self, t: u64, i: usize, v: u64) {
            assert!(t >= TBASE && ((t - TBASE) >> 12) < self.tables as u64 && i < 512);
            self.last = (t, i);
            let mut k = 0;
            while k < self.n {
                if self.key[k] == (t, i) {
                    self.val[k] = v;
                    return;
                }
                k += 1;
            }
            assert!(self.n < C);
            self.key[self.n] = (t, i);
            self.val[self.n] = v;
            self.n += 1;
        }
        fn alloc_table(&mut self) -> Option<u64> {
            if self.tables == self.max_tables {
                return None;
            }
            self.tables += 1;
            Some(TBASE + ((self.tables as u64 - 1) << 12))
        }
    }

    /// @proves_module:iommu
    /// Domain isolation: after arbitrary map attempts by two domains (arbitrary
    /// frames, including IOMMU table frames), any IOVA that domain A translates
    /// resolves to a frame the ledger says A exclusively owns, never a frame of
    /// domain B or of the IOMMU's own page tables.
    #[kani::proof]
    #[kani::unwind(12)]
    fn prove_device_mapping_confined_to_domain() {
        let mut s: IommuSpace<ModelMem<8>, 10> = IommuSpace::new(ModelMem {
            key: [(0, 0); 8],
            val: [0; 8],
            n: 0,
            tables: 0,
            max_tables: 8,
            last: (0, 0),
        });
        // Both hardware formats (VT-d second level and AMD-Vi v1).
        let fmt = if kani::any() {
            PteFormat::Vtd
        } else {
            PteFormat::AmdV1
        };
        let a = s.new_domain_fmt(1, 3, fmt).unwrap();
        let b = s.new_domain_fmt(2, 3, fmt).unwrap();
        for _ in 0..2 {
            let who: bool = kani::any();
            let frame: u64 = kani::any();
            let w: bool = kani::any();
            let _ = s.map(if who { &a } else { &b }, frame, w);
        }
        let iova: u64 = kani::any();
        if let Some((pa, _)) = s.translate(&a, iova) {
            assert!(s.ledger.owner(pa >> 12) == Some(a.did));
            assert!(pa >> 12 == iova >> 12);
        }
    }

    /// @proves_module:iommu
    /// Revocation: a foreign domain cannot unmap (or steal) another domain's
    /// frame, and after the owner unmaps, the device can no longer reach it and
    /// the frame is free for exactly one new owner. Read-only maps stay read-only.
    #[kani::proof]
    #[kani::unwind(12)]
    fn prove_unmap_revokes_device_access() {
        let mut s: IommuSpace<ModelMem<8>, 10> = IommuSpace::new(ModelMem {
            key: [(0, 0); 8],
            val: [0; 8],
            n: 0,
            tables: 0,
            max_tables: 8,
            last: (0, 0),
        });
        // Both hardware formats (VT-d second level and AMD-Vi v1).
        let fmt = if kani::any() {
            PteFormat::Vtd
        } else {
            PteFormat::AmdV1
        };
        let a = s.new_domain_fmt(1, 3, fmt).unwrap();
        let b = s.new_domain_fmt(2, 3, fmt).unwrap();
        let frame: u64 = kani::any();
        let w: bool = kani::any();
        kani::assume(s.map(&a, frame, w).is_ok());
        let off: u64 = kani::any::<u64>() & (PAGE - 1);
        assert!(s.translate(&a, frame | off) == Some((frame | off, w)));
        assert!(!s.unmap(&b, frame));
        assert!(s.map(&b, frame, kani::any()).is_err());
        assert!(s.translate(&b, frame | off).is_none());
        assert!(s.translate(&a, frame | off) == Some((frame | off, w)));
        assert!(s.unmap(&a, frame));
        assert!(s.translate(&a, frame | off).is_none());
        assert!(s.ledger.owner(frame >> 12).is_none());
    }

    /// @proves_module:iommu
    /// Descriptor-span gate: admits a span iff it is non-empty, non-wrapping,
    /// at most two pages, and every touched page is granted; revoking any
    /// touched page refuses it.
    #[kani::proof]
    #[kani::unwind(3)]
    fn prove_span_gate_grant_revoke() {
        let addr: u64 = kani::any();
        let len: u64 = kani::any();
        let g0: u64 = kani::any();
        let g1: u64 = kani::any();
        let has = |a: u64, x: u64, y: u64| (x != 0 && a == x) || (y != 0 && a == y);
        let ok = span_granted(addr, len, |a| has(a, g0, g1));
        if ok {
            assert!(len > 0 && addr != 0);
            let end = addr + (len - 1);
            let mut p = addr >> 12;
            while p <= end >> 12 {
                assert!(has(p << 12, g0, g1));
                p += 1;
            }
            // Revoke g0: refused if the span touched it.
            if (addr >> 12) << 12 == g0 || (end >> 12) << 12 == g0 {
                assert!(!span_granted(addr, len, |a| has(a, 0, g1) && a != g0));
            }
        }
    }

    /// @proves_module:iommu
    /// AMD-Vi deny-by-default interrupt DTE word roundtrips; any IntCtl or
    /// pass-through bit makes it non-confining.
    #[kani::proof]
    fn prove_amd_interrupt_remapping_encoding() {
        let irt: u64 = kani::any();
        kani::assume(irt & 0xfff == 0 && irt < 1 << 52);
        let n: u8 = kani::any();
        kani::assume(n <= 0xb);
        let q2 = amd_dte_intr(irt, n);
        assert!(decode_amd_dte_intr(q2) == Some((irt, n)));
        // Any IntCtl other than remap, or any pass-through bit, is rejected.
        let x: u64 = kani::any();
        kani::assume(x & (1 << 61) == 0);
        kani::assume(x != 0 && x & !((1 << 60) | (0b111 << 56) | (0b11 << 62)) == 0);
        assert!(decode_amd_dte_intr(q2 | x).is_none());
        assert!(decode_amd_dte_intr(q2 & !(1 << 61)).is_none());
        assert!(decode_amd_dte_intr(0).is_none());
    }

    /// @proves_module:iommu
    /// VT-d interrupt remapping encodings: an installed IRTE decodes to
    /// exactly its vector/destination and validates the full requester id; the
    /// all-zero (initial) entry produces no interrupt; remappable MSI addresses
    /// stay in the interrupt window, name exactly their handle and are never
    /// mistaken for compatibility format; QI tails stay inside the queue.
    #[kani::proof]
    fn prove_vtd_interrupt_remapping_encoding() {
        let (v, d, sid): (u8, u8, u16) = (kani::any(), kani::any(), kani::any());
        let (lo, hi) = vtd_irte(v, d, sid);
        assert!(decode_vtd_irte(lo, hi) == Some((v, d, sid)));
        assert!((hi >> 16) & 3 == 0 && (hi >> 18) & 3 == 1);
        assert!(decode_vtd_irte(0, 0).is_none());
        assert!(decode_vtd_irte(0, kani::any()).is_none());
        let h: u16 = kani::any();
        let (addr, _) = vtd_msi_remappable(h);
        assert!(addr & 0xFFF0_0000 == 0xFEE0_0000 && addr & (1 << 4) != 0);
        assert!(vtd_msi_handle(addr) == Some(h));
        let compat: u32 = kani::any();
        kani::assume(compat & (1 << 4) == 0);
        assert!(vtd_msi_handle(compat).is_none());
        let t: u64 = kani::any();
        let n = qi_next_tail(t);
        assert!(n & 0xf == 0 && n + 16 <= 4096);
        let (wlo, whi) = qi_wait(1, kani::any());
        assert!(wlo & 0xf == 5 && wlo & (1 << 5) != 0 && whi & 3 == 0);
    }

    /// @proves_module:iommu
    /// AMD-Vi parity with `prove_context_entry_and_slot_encoding`: a
    /// translating DTE decodes to exactly the domain's root, mode and id; the
    /// fail-closed DTE written for every DeviceID at init denies all DMA; and
    /// distinct in-range DeviceIDs get disjoint 32-byte entries inside the table.
    #[kani::proof]
    fn prove_amd_dte_encoding() {
        let root: u64 = kani::any();
        let levels: u8 = kani::any();
        let did: u16 = kani::any();
        kani::assume(root & !PTE_ADDR_MASK == 0 && (1..=6).contains(&levels));
        assert!(decode_amd_dte(amd_dte(root, levels), did as u64) == Some((root, levels, did)));
        assert!(decode_amd_dte(amd_blocked_dte(), kani::any()).is_none());
        let entries: u64 = kani::any();
        kani::assume(entries <= 1 << 16);
        let (a, b): (u16, u16) = (kani::any(), kani::any());
        kani::assume(a != b);
        if let (Some(oa), Some(ob)) = (amd_dte_offset(a, entries), amd_dte_offset(b, entries)) {
            assert!(oa + 32 <= entries * 32 && ob + 32 <= entries * 32);
            assert!(oa + 32 <= ob || ob + 32 <= oa);
        }
        assert!(amd_dte_offset(a, entries).is_some() == ((a as u64) < entries));
    }

    /// @proves_module:iommu
    /// Context entries name exactly the domain's table and id; devfn slots of
    /// distinct devices on one bus never collide.
    #[kani::proof]
    fn prove_context_entry_and_slot_encoding() {
        let slpt: u64 = kani::any();
        let did: u16 = kani::any();
        let aw: u8 = kani::any();
        kani::assume(slpt & !PTE_ADDR_MASK == 0);
        let (lo, hi) = context_entry(slpt, did, aw);
        assert!(decode_context_entry(lo, hi) == Some((slpt, did)));
        let (b1, d1, f1): (u8, u8, u8) = (kani::any(), kani::any(), kani::any());
        let (d2, f2): (u8, u8) = (kani::any(), kani::any());
        kani::assume(d1 < 32 && d2 < 32 && f1 < 8 && f2 < 8 && (d1, f1) != (d2, f2));
        assert!(source_id(b1, d1, f1) != source_id(b1, d2, f2));
    }

    fn model_space<const C: usize>(max_tables: usize) -> IommuSpace<ModelMem<C>, 10> {
        IommuSpace::new(ModelMem {
            key: [(0, 0); C],
            val: [0; C],
            n: 0,
            tables: 0,
            max_tables,
            last: (0, 0),
        })
    }

    /// @proves_module:iommu
    /// IO-1 VT-d table setup is fail-closed (production `install_vtd_context`,
    /// used by `hw::vtd_build`): for any requester, any domain id, an optional
    /// prior device on the same or another bus and nondeterministic table OOM,
    /// `Err` leaves the requester's context entry exactly as before (absent or
    /// the prior device's) and touches no other requester; `Ok` makes the
    /// hardware walk see exactly `(dom.root, did)`, publishes it with the
    /// present-bit qword as the final store, and never overwrites a present
    /// entry. `clear_vtd_context` then blocks the device again.
    #[kani::proof]
    #[kani::unwind(14)]
    fn prove_vtd_context_install_fail_closed() {
        let mut s = model_space::<12>(kani::any_where(|n: &usize| *n >= 3 && *n <= 5));
        let root = s.alloc_table().unwrap();
        let levels = if kani::any() { 3 } else { 4 };
        let did: u16 = kani::any_where(|d: &u16| *d >= 1 && *d <= 3);
        let dom = s.new_domain(did, levels).unwrap();
        let other = s.new_domain(9, 3).unwrap();
        let (bus, devfn): (u8, u8) = (kani::any(), kani::any());
        let (bus2, devfn2): (u8, u8) = (kani::any(), kani::any());
        if kani::any() {
            let _ = s.install_vtd_context(root, bus2, devfn2, &other);
        }
        let before = s.vtd_context(root, bus, devfn);
        let other_before = s.vtd_context(root, bus2, devfn2);
        match s.install_vtd_context(root, bus, devfn, &dom) {
            Err(_) => {
                assert!(s.vtd_context(root, bus, devfn) == before);
                assert!(s.vtd_context(root, bus2, devfn2) == other_before);
            }
            Ok(()) => {
                assert!(before.is_none());
                assert!(s.vtd_context(root, bus, devfn) == Some((dom.root, did)));
                let ctx = s.mem.read(root, bus as usize * 2) & PTE_ADDR_MASK;
                assert!(s.ledger.owner(ctx >> 12) == Some(DID_IOMMU));
                assert!(s.mem.last == (ctx, devfn as usize * 2));
                if (bus2, devfn2) != (bus, devfn) {
                    assert!(s.vtd_context(root, bus2, devfn2) == other_before);
                }
                s.clear_vtd_context(root, bus, devfn);
                assert!(s.vtd_context(root, bus, devfn).is_none());
            }
        }
    }

    /// @proves_module:iommu
    /// IO-3 revocation order (production `revoke_after`, used by `hw::unmap`):
    /// the invalidation runs only after the leaf PTE is gone and while the
    /// owner still holds the grant; the grant is released iff the invalidation
    /// completed; on failure the frame stays owned by the revoking domain, so
    /// no other domain can be granted it while a stale IOTLB entry may exist.
    /// A foreign domain never triggers an invalidation or a release.
    #[kani::proof]
    #[kani::unwind(12)]
    fn prove_revoke_releases_only_after_invalidation() {
        let mut s = model_space::<8>(8);
        let fmt = if kani::any() {
            PteFormat::Vtd
        } else {
            PteFormat::AmdV1
        };
        let a = s.new_domain_fmt(1, 3, fmt).unwrap();
        let b = s.new_domain_fmt(2, 3, fmt).unwrap();
        let frame: u64 = kani::any();
        kani::assume(s.map(&a, frame, kani::any()).is_ok());
        let mut foreign_called = false;
        assert!(!s.revoke_after(&b, frame, |_| {
            foreign_called = true;
            true
        }));
        assert!(!foreign_called);
        let ok: bool = kani::any();
        let mut called = false;
        let r = s.revoke_after(&a, frame, |sp| {
            assert!(sp.translate(&a, frame).is_none());
            assert!(sp.ledger.owner(frame >> 12) == Some(a.did));
            called = true;
            ok
        });
        assert!(called);
        assert!(s.translate(&a, frame).is_none());
        assert!(r == ok);
        if ok {
            assert!(s.ledger.owner(frame >> 12).is_none());
        } else {
            assert!(s.ledger.owner(frame >> 12) == Some(a.did));
            assert!(s.map(&b, frame, kani::any()).is_err());
            // Retry after a failed invalidation: the PTE is already gone, so
            // only `release` (which refuses while translated) completes it.
            assert!(s.release(&a, frame));
            assert!(s.ledger.owner(frame >> 12).is_none());
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Ev {
        None,
        Arm,
        Push(u64),
        Wait,
        Ring,
        Poll(InvPoll),
    }

    struct ModelQueue {
        log: [Ev; 10],
        n: usize,
    }

    impl ModelQueue {
        fn rec(&mut self, e: Ev) {
            assert!(self.n < self.log.len());
            self.log[self.n] = e;
            self.n += 1;
        }
    }

    impl InvQueue for ModelQueue {
        fn arm(&mut self) {
            self.rec(Ev::Arm);
        }
        fn push(&mut self, d: u64) -> Result<(), &'static str> {
            self.rec(Ev::Push(d));
            if kani::any() { Ok(()) } else { Err("full") }
        }
        fn push_wait(&mut self) -> Result<(), &'static str> {
            self.rec(Ev::Wait);
            if kani::any() { Ok(()) } else { Err("full") }
        }
        fn ring(&mut self) {
            self.rec(Ev::Ring);
        }
        fn poll(&mut self) -> InvPoll {
            let p = match kani::any::<u8>() % 3 {
                0 => InvPoll::Pending,
                1 => InvPoll::Done,
                _ => InvPoll::Error,
            };
            self.rec(Ev::Poll(p));
            p
        }
    }

    /// @proves_module:iommu
    /// IO-3 invalidation-wait ordering (production `inv_sync`, the core of
    /// `hw::qi_submit` (VT-d QI) and `hw::amd_sync`/`flush_with` (AMD-Vi)):
    /// `Ok` only if the trace is exactly arm, every descriptor in order, the
    /// wait descriptor, the doorbell, then polls ending in the first `Done`
    /// with no error before it. The status is armed before the wait is
    /// queued and nothing is polled before the doorbell; any error poll,
    /// push failure or timeout is `Err`.
    #[kani::proof]
    #[kani::unwind(12)]
    fn prove_inv_sync_wait_ordering() {
        let descs = [kani::any::<u64>(), kani::any::<u64>()];
        let nd: usize = kani::any_where(|n: &usize| *n <= 2);
        let mut q = ModelQueue {
            log: [Ev::None; 10],
            n: 0,
        };
        let spins = 3;
        let r = inv_sync(&mut q, &descs[..nd], spins);
        assert!(q.log[0] == Ev::Arm);
        let mut k = 1;
        while k < q.n {
            if let Ev::Poll(_) = q.log[k] {
                assert!(k >= nd + 3 && q.log[nd + 2] == Ev::Ring);
            }
            k += 1;
        }
        if r.is_ok() {
            let mut i = 0;
            while i < nd {
                assert!(q.log[1 + i] == Ev::Push(descs[i]));
                i += 1;
            }
            assert!(q.log[1 + nd] == Ev::Wait);
            assert!(q.log[2 + nd] == Ev::Ring);
            assert!(q.log[q.n - 1] == Ev::Poll(InvPoll::Done));
            let mut j = 3 + nd;
            while j < q.n - 1 {
                assert!(q.log[j] == Ev::Poll(InvPoll::Pending));
                j += 1;
            }
        }
        let mut j = 0;
        while j < q.n {
            if q.log[j] == Ev::Poll(InvPoll::Error) {
                assert!(r.is_err());
            }
            j += 1;
        }
    }

    /// @proves_module:iommu
    /// IO-1 AMD-Vi DTE publication (production `plan::amd_dte_publish`, the
    /// store sequence `hw::dte_write` executes): starting from any old DTE,
    /// after every store but the last the hardware decode denies all DMA,
    /// and after the last it translates exactly `(root, levels, did)`. A
    /// blocked rollback (`amd_blocked_dte`) denies DMA after every store.
    #[kani::proof]
    #[kani::unwind(7)]
    fn prove_amd_dte_publish_never_half_translates() {
        let mut dte: [u64; 4] = kani::any();
        let root: u64 = kani::any::<u64>() & PTE_ADDR_MASK;
        let levels: u8 = kani::any_where(|l: &u8| *l >= 1 && *l <= 6);
        let did: u16 = kani::any();
        let block: bool = kani::any();
        let q0 = if block {
            amd_blocked_dte()
        } else {
            amd_dte(root, levels)
        };
        let steps = plan::amd_dte_publish(q0, did, kani::any());
        let mut i = 0;
        while i < steps.len() {
            let (off, v) = steps[i];
            assert!(off % 8 == 0 && off < 32);
            dte[(off / 8) as usize] = v;
            let view = decode_amd_dte(dte[0], dte[1]);
            if i + 1 < steps.len() || block {
                assert!(view.is_none());
            } else {
                assert!(view == Some((root, levels, did)));
            }
            i += 1;
        }
    }

    /// @proves_module:iommu
    /// Flush failure => no-DMA: the decisions the hw shell takes after a
    /// failed invalidation release grants only after a completed retry and
    /// otherwise poison; a poisoned (Failed) IOMMU refuses every attach and
    /// every DMA map.
    #[kani::proof]
    fn prove_flush_failure_enters_no_dma() {
        let (a, b, c): (bool, bool, bool) = kani::any();
        if plan::map_flush_end(a, b) == plan::FlushEnd::Release {
            assert!(a && b);
        }
        match plan::attach_end(false, a) {
            plan::AttachEnd::Destroyed => assert!(a),
            plan::AttachEnd::Poison => assert!(!a),
            plan::AttachEnd::Attached => unreachable!(),
        }
        assert!(plan::translation_gate(plan::Phase::Failed, c).is_none());
        assert!(admit(c, true, b).is_err());
    }

    /// Table memory whose allocator returns ANY address (Kani adapter proof).
    struct AnyMem {
        cell: (u64, usize, u64),
        fresh: Option<u64>,
    }

    impl TableMem for AnyMem {
        fn read(&self, t: u64, i: usize) -> u64 {
            if (t, i) == (self.cell.0, self.cell.1) {
                self.cell.2
            } else if Some(t) == self.fresh {
                0
            } else {
                // Arbitrary but fixed content elsewhere.
                t ^ i as u64
            }
        }
        fn write(&mut self, t: u64, i: usize, v: u64) {
            self.cell = (t, i, v);
        }
        fn alloc_table(&mut self) -> Option<u64> {
            let r: Option<u64> = kani::any();
            self.fresh = r;
            r
        }
    }

    /// @proves_module:iommu
    /// `SpaceWalk` (the adapter `IommuSpace::{map, clear}` hand to the proved
    /// `iommu_plan::io_map` / `io_clear`) meets the `IoMem` contract with
    /// `allocated(t)` := ledger owner of `t >> 12` is `DID_IOMMU` and
    /// `entry` := `TableMem::read`, for ANY allocator result and ANY prior
    /// ledger owner: `io_alloc` returns only a frame that was not allocated
    /// before, is now, is 4 KiB aligned and PTE-encodable, reads as zero,
    /// and leaves every other frame's ownership alone; on `None` the ledger
    /// is unchanged and the error recorded; `io_write`/`io_read` never touch
    /// ownership and `io_read` returns the written entry.
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_spacewalk_io_mem_contract() {
        use plan::{IoMem, IoRead};
        let mut s: IommuSpace<AnyMem, 4> = IommuSpace::new(AnyMem {
            cell: (u64::MAX, 0, 0),
            fresh: None,
        });
        let (pd, pf): (u16, u64) = (kani::any(), kani::any());
        let _ = s.ledger.grant(pd, pf);
        let held = s.ledger.owner(pf) == Some(pd);
        let other: u64 = kani::any();
        let before = s.ledger.owner(other);
        let mut w = SpaceWalk {
            sp: &mut s,
            err: None,
        };
        if kani::any() {
            match w.io_alloc() {
                Some(t) => {
                    assert!(t & (PAGE - 1) == 0 && t & !PTE_ADDR_MASK == 0);
                    assert!(w.sp.ledger.owner(t >> 12) == Some(DID_IOMMU));
                    assert!(!(held && pf == t >> 12));
                    let i: usize = kani::any();
                    kani::assume(i < 512);
                    assert!(w.io_read(t, i) == 0);
                    if other != t >> 12 {
                        assert!(w.sp.ledger.owner(other) == before);
                    }
                    assert!(w.err.is_none());
                }
                None => {
                    assert!(w.sp.ledger.owner(other) == before);
                    assert!(w.err.is_some());
                }
            }
        } else {
            let (t, i, v): (u64, usize, u64) = (kani::any(), kani::any(), kani::any());
            kani::assume(i < 512);
            w.io_write(t, i, v);
            assert!(w.io_read(t, i) == v);
            assert!(w.sp.ledger.owner(other) == before);
        }
    }

    /// Counts every table access of the wrapped memory (cost contract).
    struct CountMem<M: TableMem> {
        m: M,
        reads: core::cell::Cell<usize>,
        writes: usize,
        allocs: usize,
    }

    impl<M: TableMem> TableMem for CountMem<M> {
        fn read(&self, t: u64, i: usize) -> u64 {
            self.reads.set(self.reads.get() + 1);
            self.m.read(t, i)
        }
        fn write(&mut self, t: u64, i: usize, v: u64) {
            self.writes += 1;
            self.m.write(t, i, v)
        }
        fn alloc_table(&mut self) -> Option<u64> {
            self.allocs += 1;
            self.m.alloc_table()
        }
    }

    /// @proves_module:iommu
    /// Cost contract for `iommu::map_dma` (`IommuSpace::map`, the only table
    /// work it does before its single post-map invalidation): for any frame,
    /// permission, prior mapping state and either PTE format, one map makes
    /// at most `levels - 1` table reads, `levels - 1` allocations and
    /// `levels` table writes (one per missing level plus the leaf), independent of how many
    /// frames/domains exist. `hw::map` then issues exactly one invalidation
    /// on success (two only on the failure/rollback path).
    #[kani::proof]
    #[kani::unwind(12)]
    fn cost_map_dma_bounded_table_writes() {
        let mut s: IommuSpace<CountMem<ModelMem<8>>, 10> = IommuSpace::new(CountMem {
            m: ModelMem {
                key: [(0, 0); 8],
                val: [0; 8],
                n: 0,
                tables: 0,
                max_tables: 8,
                last: (0, 0),
            },
            reads: core::cell::Cell::new(0),
            writes: 0,
            allocs: 0,
        });
        let fmt = if kani::any() {
            PteFormat::Vtd
        } else {
            PteFormat::AmdV1
        };
        let levels: u8 = 3;
        let d = s.new_domain_fmt(1, levels, fmt).unwrap();
        if kani::any() {
            let _ = s.map(&d, kani::any(), kani::any());
        }
        let (r0, w0, a0) = (s.mem.reads.get(), s.mem.writes, s.mem.allocs);
        let _ = s.map(&d, kani::any(), kani::any());
        assert!(s.mem.reads.get() - r0 <= levels as usize - 1);
        assert!(s.mem.allocs - a0 <= levels as usize - 1);
        assert!(s.mem.writes - w0 <= levels as usize);
    }
}
