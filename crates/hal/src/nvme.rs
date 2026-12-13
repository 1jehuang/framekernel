//! Polling NVMe 1.4 PCIe block driver (shared by QEMU `-device nvme` and AWS Nitro `.metal`).

use crate::pci::PciDevice;

#[derive(Debug, Clone, Copy)]
pub struct NvmeInfo {
    pub bar0_phys: u64,
    pub version_major: u16,
    pub version_minor: u8,
    pub version_tertiary: u8,
    pub max_queue_entries: u16,
}

/// Probe an NVMe controller's BAR0 MMIO `CAP` (0x00) and `VS` (0x08) registers.
pub fn probe_controller(dev: &PciDevice) -> Option<NvmeInfo> {
    if !dev.is_nvme() {
        return None;
    }
    let bar0_phys = dev.bar0;
    if bar0_phys == 0 {
        return None;
    }

    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        // SAFETY: Under UEFI identity mapping, `bar0_phys` is the NVMe controller's
        // MMIO register block (`CAP` at +0x00, `VS` at +0x08).
        let (cap, vs) = unsafe {
            let cap = core::ptr::read_volatile(crate::phys::ptr::<u64>(bar0_phys));
            let vs = core::ptr::read_volatile(crate::phys::ptr::<u32>(bar0_phys + 0x08));
            (cap, vs)
        };
        Some(NvmeInfo {
            bar0_phys,
            version_major: (vs >> 16) as u16,
            version_minor: ((vs >> 8) & 0xFF) as u8,
            version_tertiary: (vs & 0xFF) as u8,
            max_queue_entries: ((cap & 0xFFFF) as u16).saturating_add(1),
        })
    }

    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        Some(NvmeInfo {
            bar0_phys,
            version_major: 1,
            version_minor: 4,
            version_tertiary: 0,
            max_queue_entries: 64,
        })
    }
}

// Doorbell/slot/PRP geometry: Verus-proved for every input
// (root `crates/hal/verus/nvme_plan.rs`).
#[path = "nvme_plan.rs"]
mod plan;
pub use plan::{
    NVME_DOORBELL_WINDOW, NVME_QUEUE_DEPTH, Prp2, PrpPlan, nvme_cq_slot_offset,
    nvme_doorbell_offset, nvme_prp_plan, nvme_sq_slot_offset,
};

/// Completion entries rejected as stray (wrong CID or SQ id).
pub static NVME_STRAY_CQES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Acquire the six controller frames as a single unpublished set. No DMA
/// address has escaped yet, so rollback needs no reset or invalidation.
#[cfg(any(test, target_os = "uefi", target_os = "none"))]
fn acquire_initial_frames<T>(
    mut acquire: impl FnMut() -> Option<T>,
    mut release: impl FnMut(T),
) -> Option<[T; 6]> {
    let mut slots = [const { None }; 6];
    for slot in &mut slots {
        let Some(frame) = acquire() else {
            for held in slots.into_iter().flatten() {
                release(held);
            }
            return None;
        };
        *slot = Some(frame);
    }
    Some(slots.map(|slot| slot.expect("all six frame acquisitions succeeded")))
}

#[cfg(test)]
#[test]
fn partial_init_refunds_exactly_the_unpublished_frames() {
    for available in 0..=6 {
        let mut calls = 0;
        let mut refunds = [0; 6];
        let result = acquire_initial_frames(
            || {
                let index = calls;
                calls += 1;
                (index < available).then_some(index)
            },
            |index| refunds[index] += 1,
        );
        assert_eq!(calls, (available + 1).min(6));
        assert_eq!(result, (available == 6).then_some([0, 1, 2, 3, 4, 5]));
        assert_eq!(
            refunds,
            core::array::from_fn(|i| usize::from(available < 6 && i < available))
        );
    }
}

#[cfg(any(test, target_os = "uefi", target_os = "none"))]
impl<F: FnMut() -> u32> plan::EnableStatus for F {
    fn sample(&mut self) -> u32 {
        self()
    }
}

#[cfg(test)]
#[test]
fn enable_stops_on_fatal_even_if_ready_or_followed_by_success() {
    for first in [0, 1, 2, 3, u32::MAX, 0x101, 0x103] {
        for limit in 0..=3 {
            let mut calls = 0;
            let ok = plan::wait_enabled(
                &mut || {
                    calls += 1;
                    if calls == 1 { first } else { 1 }
                },
                limit,
            );
            assert_eq!(
                ok,
                limit > 0 && first & 2 == 0 && (first & 1 != 0 || limit > 1)
            );
            assert_eq!(calls, limit.min(if first == 0 { 2 } else { 1 }));
        }
    }
}

#[cfg(any(test, target_os = "uefi", target_os = "none"))]
fn wait_disabled(limit: u32, mut status: impl FnMut() -> u32) -> bool {
    plan::wait_disabled(&mut status, limit)
}

#[cfg(test)]
#[test]
fn disable_fatal_is_terminal_even_if_ready_clears() {
    for fatal in [2, 3, u32::MAX, 0x102] {
        let mut samples = [1, fatal, 0].into_iter();
        assert!(!wait_disabled(3, || samples.next().unwrap()));
        assert_eq!(samples.next(), Some(0));
    }
}

#[cfg(test)]
#[test]
fn reset_deadline_requires_an_observed_disabled_status() {
    for limit in 0..5 {
        for first_disabled in 0..6 {
            let mut reads = 0;
            let stopped = wait_disabled(limit, || {
                let status = if reads == first_disabled { 0 } else { 1 };
                reads += 1;
                status
            });
            assert_eq!(stopped, first_disabled < limit);
            assert_eq!(reads, limit.min(first_disabled + 1));
        }
    }
}

/// Observe the entire zeroed probe frame, including the last byte. This
/// detects nonzero residue, not writes that leave identical bytes behind.
///
/// # Safety
/// `page` must remain readable and exclusively owned for all 4096 bytes.
unsafe fn probe_changed(page: *const u8) -> bool {
    (0..4096).any(|i| {
        // SAFETY: the range is bounded by the caller's page allocation.
        unsafe { page.add(i).read_volatile() != 0 }
    })
}

#[cfg(test)]
#[test]
fn probe_detects_every_single_byte_change() {
    let mut page = [0u8; 4096];
    // SAFETY: this local array owns a complete page throughout the test.
    unsafe {
        assert!(!probe_changed(page.as_ptr()));
        for i in 0..page.len() {
            page[i] = 1;
            assert!(probe_changed(page.as_ptr()), "missed byte {i}");
            page[i] = 0;
        }
        assert!(!probe_changed(page.as_ptr()));
    }
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
mod driver {
    extern crate alloc;
    use crate::mm::{self, PhysFrame};
    use crate::pci::{self, PciDevice};

    const QUEUE_DEPTH: u16 = super::NVME_QUEUE_DEPTH;

    // One owner for *both* queues and their shared DMA storage. Set before
    // touching an SQ, clear only on a matching CQE (including device errors).
    // An ambiguous return leaves it set until Drop resets the controller.
    #[derive(Default)]
    struct CommandGuard {
        outstanding: bool,
    }

    impl CommandGuard {
        fn ready(&self) -> Result<(), &'static str> {
            if self.outstanding {
                Err("NVMe outstanding command requires reset")
            } else {
                Ok(())
            }
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SqEntry {
        cdw0: u32,
        nsid: u32,
        _rsvd: [u32; 2],
        mptr: u64,
        prp1: u64,
        prp2: u64,
        cdw10: u32,
        cdw11: u32,
        cdw12: u32,
        cdw13: u32,
        cdw14: u32,
        cdw15: u32,
    }

    impl SqEntry {
        const ZERO: Self = Self {
            cdw0: 0,
            nsid: 0,
            _rsvd: [0; 2],
            mptr: 0,
            prp1: 0,
            prp2: 0,
            cdw10: 0,
            cdw11: 0,
            cdw12: 0,
            cdw13: 0,
            cdw14: 0,
            cdw15: 0,
        };
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CqEntry {
        dw0: u32,
        _dw1: u32,
        sq_head_id: u32,
        status_cid: u32,
    }

    struct QueuePair {
        qid: u16,
        sq: PhysFrame,
        cq: PhysFrame,
        sq_tail: u16,
        cq_head: u16,
        cq_phase: bool,
        next_cid: u16,
        /// CQ created with IEN on a deliverable MSI-X vector and waits may
        /// halt (see `NvmeController::set_irq_wait`).
        irq: bool,
        /// One-shot: the next IRQ-mode wait halts before its first CQ check,
        /// so the CQE stays unconsumed and the device must raise its MSI-X.
        halt_first: bool,
    }

    impl QueuePair {
        fn new(qid: u16, sq: PhysFrame, cq: PhysFrame) -> Self {
            Self {
                qid,
                sq,
                cq,
                sq_tail: 0,
                cq_head: 0,
                cq_phase: true,
                next_cid: 1,
                irq: false,
                halt_first: false,
            }
        }

        fn submit_and_wait(
            &mut self,
            guard: &mut CommandGuard,
            bar0: u64,
            dstrd: u64,
            mut cmd: SqEntry,
        ) -> Result<u32, &'static str> {
            guard.ready()?;
            guard.outstanding = true;
            let cid = self.next_cid;
            self.next_cid = self.next_cid.wrapping_add(1).max(1);
            cmd.cdw0 |= (cid as u32) << 16;

            // SAFETY: `self.sq.addr` is our exclusively owned 4 KiB submission queue.
            unsafe {
                let sq_ptr = (crate::phys::p2v(self.sq.addr()) as usize
                    + super::nvme_sq_slot_offset(self.sq_tail))
                    as *mut SqEntry;
                core::ptr::write_volatile(sq_ptr, cmd);
            }
            self.sq_tail = (self.sq_tail + 1) % QUEUE_DEPTH;
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);

            // Ring SQ tail doorbell: offset 0x1000 + (2 * qid) * (4 << dstrd).
            let sq_db = bar0
                + super::nvme_doorbell_offset(self.qid, false, dstrd)
                    .ok_or("NVMe doorbell outside admitted window")?;
            // SAFETY: Valid NVMe submission queue tail doorbell MMIO register.
            unsafe {
                core::ptr::write_volatile(sq_db as *mut u32, self.sq_tail as u32);
            }

            // Wait for the CQ phase bit to flip: halt until an interrupt in
            // IRQ mode (MSI-X, or the caller's backstop timer), else spin.
            // The caller runs with IF=0, so a completion's MSI arriving
            // between the check and `sti; hlt` is delivered by the `hlt`.
            let mut spins = 0u64;
            let mut wakes = 0u32;
            // IF=0 here, so an MSI raised before the halt is delivered by it.
            if core::mem::take(&mut self.halt_first)
                && self.irq
                && crate::trap::idle_until_interrupt()
            {
                wakes += 1;
            }
            let res = loop {
                if spins >= 5_000_000 || wakes >= super::NVME_MAX_IRQ_WAKES {
                    break Err("NVMe command timed out");
                }
                // SAFETY: `self.cq.addr` is our exclusively owned 4 KiB completion queue.
                let cqe = unsafe {
                    core::ptr::read_volatile(
                        (crate::phys::p2v(self.cq.addr()) as usize
                            + super::nvme_cq_slot_offset(self.cq_head))
                            as *const CqEntry,
                    )
                };
                // Device-written entry: validated by the Verus-proved decoder
                // (phase, CID and SQ id) before anything is trusted.
                let verdict = super::plan::nvme_cqe_decode(
                    cqe.sq_head_id,
                    cqe.status_cid,
                    cid,
                    self.qid,
                    self.cq_phase,
                );
                if verdict != super::plan::CqeVerdict::NotReady {
                    (self.cq_head, self.cq_phase) =
                        super::plan::nvme_cq_advance(self.cq_head % QUEUE_DEPTH, self.cq_phase);
                    let cq_db = bar0
                        + super::nvme_doorbell_offset(self.qid, true, dstrd)
                            .ok_or("NVMe doorbell outside admitted window")?;
                    // SAFETY: Valid NVMe completion queue head doorbell MMIO register.
                    unsafe {
                        core::ptr::write_volatile(cq_db as *mut u32, self.cq_head as u32);
                    }
                    match verdict {
                        super::plan::CqeVerdict::Done(0) => {
                            guard.outstanding = false;
                            break Ok(cqe.dw0);
                        }
                        super::plan::CqeVerdict::Done(_) => {
                            guard.outstanding = false;
                            break Err("NVMe command completed with non-zero status");
                        }
                        // Stray (stale/duplicate/foreign CID): consumed, never
                        // completes this command; counts against the timeout.
                        _ => {
                            super::NVME_STRAY_CQES
                                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                            spins += 1;
                            continue;
                        }
                    }
                }
                if self.irq && crate::trap::idle_until_interrupt() {
                    wakes += 1;
                } else {
                    spins += 1;
                    core::hint::spin_loop();
                }
            };
            if self.irq {
                use core::sync::atomic::Ordering::Relaxed;
                super::IRQ_CMDS.fetch_add(1, Relaxed);
                super::IRQ_WAKES.fetch_add(wakes as u64, Relaxed);
                super::IRQ_POLL_SPINS.fetch_add(spins, Relaxed);
            }
            res
        }
    }

    // One bit per segment-zero PCI requester. A set bit excludes every init
    // path, both while an owner exists and permanently after reset or revocation loss.
    use core::sync::atomic::{AtomicU64, Ordering};
    static CLAIMED: [AtomicU64; 1024] = [const { AtomicU64::new(0) }; 1024];

    struct ControllerClaim {
        word: usize,
        mask: u64,
    }

    impl ControllerClaim {
        fn acquire(dev: &PciDevice) -> Result<Self, &'static str> {
            let (word, mask) = super::plan::claim_slot(dev.bus, dev.dev, dev.func)
                .ok_or("invalid NVMe PCI function")?;
            if CLAIMED[word].fetch_or(mask, Ordering::Acquire) & mask != 0 {
                return Err("NVMe function owned or quarantined");
            }
            Ok(Self { word, mask })
        }
    }

    impl Drop for ControllerClaim {
        fn drop(&mut self) {
            CLAIMED[self.word].fetch_and(!self.mask, Ordering::Release);
        }
    }

    pub struct NvmeController {
        claim: Option<ControllerClaim>,
        /// Kernel-virtual (direct-map) address of the BAR0 register block.
        bar0: u64,
        dstrd: u64,
        guard: CommandGuard,
        // A timed-out probe may still DMA into its temporary frame.
        retired_probe: Option<PhysFrame>,
        admin: QueuePair,
        io: QueuePair,
        dma_buf: PhysFrame,
        /// Bounce frames for multi-page reads (IOMMU-mapped for the device's
        /// lifetime; never freed, like the queues) and the PRP list frame.
        bulk: alloc::vec::Vec<PhysFrame>,
        prp_list: PhysFrame,
        /// Owning device: `Drop` quiesces it and revokes every DMA mapping.
        dev: PciDevice,
        /// IO CQ 1 raises MSI-X vector 1 (IEN=1) at `DEVICE_IRQ_VECTOR`.
        io_irq_capable: bool,
    }

    /// Return a controller frame to the pool. `unmap_dma` (revoke, wait for
    /// invalidation completion, release the pin) runs only once the Verus
    /// `nvme_frame_reclaim` gate admits the retirement state `r`; the frame
    /// is freed only if that gate admits the observed pin/revocation, else it
    /// stays pinned rather than reusable.
    fn release_frame(dev: &PciDevice, r: crate::dev_retire::Retire, f: PhysFrame) -> bool {
        let pinned = mm::is_dma_pinned(f.addr());
        let revoked = pinned
            && super::plan::nvme_frame_reclaim(r, false, false)
            && crate::iommu::unmap_dma(dev, &f);
        let reclaim = super::plan::nvme_frame_reclaim(r, pinned, revoked);
        if reclaim {
            mm::dealloc_frame(f);
        }
        reclaim
    }

    /// Live-controller release of a frame no submitted command ever named
    /// (failed bounce mapping, MDTS-trimmed bounce frames): the device was
    /// never given its address, so only the IOMMU revocation gates the free.
    fn release_unreferenced_frame(dev: &PciDevice, f: PhysFrame) -> bool {
        if !mm::is_dma_pinned(f.addr()) || crate::iommu::unmap_dma(dev, &f) {
            mm::dealloc_frame(f);
            return true;
        }
        false
    }

    impl Drop for NvmeController {
        /// Reset the controller (CC.EN=0, wait CSTS.RDY=0) so it stops all DMA,
        /// then revoke and free its queue, buffer, PRP-list and bounce frames.
        /// Without this every re-`init` leaked ~262 DMA pins and ledger slots.
        fn drop(&mut self) {
            // SAFETY: `bar0` is this controller's identity-mapped UC register
            // window (validated at init); CC is at 0x14 and CSTS at 0x1C.
            let disabled = unsafe {
                let cc = core::ptr::read_volatile((self.bar0 + 0x14) as *const u32);
                core::ptr::write_volatile((self.bar0 + 0x14) as *mut u32, cc & !1);
                super::wait_disabled(5_000_000, || {
                    core::ptr::read_volatile((self.bar0 + 0x1C) as *const u32)
                })
            };
            // Retirement order (Verus-proved in `dev_retire`, decided by
            // `plan::nvme_retire_reset`/`nvme_frame_reclaim`): `&mut self`
            // closes submission, a command the guard still holds stays
            // accounted until the reset ack (H1) voids it, and per-frame
            // IOMMU invalidation (H2) then gates each unpin.
            let r = super::plan::nvme_retire_reset(self.guard.outstanding, disabled);
            if !crate::dev_retire::may_invalidate(r) {
                // PhysFrame has no freeing destructor. Keep all frames and
                // pins allocated rather than recycle a live controller queue.
                // No later initializer may acquire another set of frames.
                core::mem::forget(self.claim.take());
                crate::kprintln!("NVMe reset timeout: retaining controller DMA frames");
                return;
            }
            let dev = self.dev;
            // Attempt every revocation even after a failure. Releasing the
            // claim with retained pins would let retries leak another batch.
            let mut complete = true;
            let z = || PhysFrame::placeholder();
            for f in [
                core::mem::replace(&mut self.admin.sq, z()),
                core::mem::replace(&mut self.admin.cq, z()),
                core::mem::replace(&mut self.io.sq, z()),
                core::mem::replace(&mut self.io.cq, z()),
                core::mem::replace(&mut self.dma_buf, z()),
                core::mem::replace(&mut self.prp_list, z()),
            ] {
                complete &= release_frame(&dev, r, f);
            }
            if let Some(f) = self.retired_probe.take() {
                complete &= release_frame(&dev, r, f);
            }
            for f in self.bulk.drain(..) {
                complete &= release_frame(&dev, r, f);
            }
            if !complete {
                core::mem::forget(self.claim.take());
                crate::kprintln!("NVMe incomplete DMA revocation: quarantining controller");
            }
        }
    }

    /// Pages per multi-page read when MDTS allows (1 MiB).
    const BULK_PAGES: usize = 256;

    impl NvmeController {
        pub fn init(dev: &PciDevice) -> Result<Self, &'static str> {
            Self::init_with(dev, false)
        }

        /// As [`Self::init`], with IO CQ 1 interrupt-enabled on MSI-X vector 1
        /// when the device allows it (`irq_capable`). Only for callers that
        /// then wait in IRQ mode (`set_irq_wait`), so no stray completion
        /// interrupt is left pending for an unrelated later waiter.
        pub fn init_irq(dev: &PciDevice) -> Result<Self, &'static str> {
            Self::init_with(dev, true)
        }

        fn init_with(dev: &PciDevice, want_irq: bool) -> Result<Self, &'static str> {
            if !dev.is_nvme() || dev.bar0 == 0 {
                return Err("not a valid NVMe PCIe device");
            }
            let claim = ControllerClaim::acquire(dev)?;
            // Own DMA domain before bus mastering: with VT-d active the device
            // can only reach the queue and buffer frames mapped below.
            crate::iommu::attach(dev)?;
            pci::enable_bus_master(dev);
            let bar0 = crate::phys::p2v(dev.bar0);

            // SAFETY: Reading NVMe CAP (0x00) and resetting CC (0x14) / polling CSTS (0x1C).
            let dstrd = unsafe {
                let cap = core::ptr::read_volatile(bar0 as *const u64);
                let dstrd = (cap >> 32) & 0xF;

                // Disable controller (CC.EN = 0) and wait for CSTS.RDY = 0.
                let cc = core::ptr::read_volatile((bar0 + 0x14) as *const u32);
                if (cc & 1) != 0 {
                    core::ptr::write_volatile((bar0 + 0x14) as *mut u32, cc & !1);
                }
                if !super::wait_disabled(5_000_000, || {
                    core::ptr::read_volatile((bar0 + 0x1C) as *const u32)
                }) {
                    return Err("NVMe controller did not disable before queue setup");
                }
                dstrd
            };
            // Fail closed before enabling the controller if a used doorbell
            // (admin qid 0, I/O qid 1) would fall outside the admitted window.
            if super::nvme_doorbell_offset(1, true, dstrd).is_none() {
                return Err("NVMe CAP.DSTRD places doorbells outside admitted window");
            }

            let mut bulk = alloc::vec::Vec::new();
            bulk.try_reserve_exact(BULK_PAGES)
                .map_err(|_| "OOM reserving NVMe bounce frame handles")?;
            let [asq, acq, iosq, iocq, dma_buf, prp_list] =
                super::acquire_initial_frames(mm::alloc_frame, mm::dealloc_frame)
                    .ok_or("OOM allocating NVMe controller frames")?;
            // Owned from here on: any early return drops `me`, which resets
            // the controller and revokes/frees every frame mapped so far.
            let mut me = Self {
                claim: Some(claim),
                bar0,
                dstrd,
                guard: CommandGuard::default(),
                retired_probe: None,
                admin: QueuePair::new(0, asq, acq),
                io: QueuePair::new(1, iosq, iocq),
                dma_buf,
                bulk,
                prp_list,
                dev: *dev,
                io_irq_capable: false,
            };
            for f in [
                &me.admin.sq,
                &me.admin.cq,
                &me.io.sq,
                &me.io.cq,
                &me.dma_buf,
                &me.prp_list,
            ] {
                crate::iommu::map_dma(dev, f, true)?;
            }
            // Bulk bounce frames: device-writable only. Best effort: on OOM or
            // mapping failure fall back to single-page reads.
            while me.bulk.len() < BULK_PAGES {
                let Some(f) = mm::alloc_frame() else { break };
                if crate::iommu::map_dma(dev, &f, true).is_err() {
                    if !release_unreferenced_frame(dev, f) {
                        core::mem::forget(me.claim.take());
                        return Err("NVMe failed bounce mapping not revoked");
                    }
                    break;
                }
                me.bulk.push(f);
            }

            // Program AQA (0x24), ASQ (0x28), ACQ (0x30), then enable CC (0x14).
            let aqa = (((QUEUE_DEPTH - 1) as u32) << 16) | ((QUEUE_DEPTH - 1) as u32);
            // CC: EN=1, CSS=0 (NVM), MPS=0 (4 KiB), AMS=0, IOSQES=6 (64B), IOCQES=4 (16B).
            let cc: u32 = 1 | (6 << 16) | (4 << 20);
            // SAFETY: Writing NVMe Admin Queue registers and enabling controller.
            unsafe {
                core::ptr::write_volatile((bar0 + 0x24) as *mut u32, aqa);
                core::ptr::write_volatile((bar0 + 0x28) as *mut u64, me.admin.sq.addr());
                core::ptr::write_volatile((bar0 + 0x30) as *mut u64, me.admin.cq.addr());
                core::ptr::write_volatile((bar0 + 0x14) as *mut u32, cc);

                if !super::plan::wait_enabled(
                    &mut || core::ptr::read_volatile((bar0 + 0x1C) as *const u32),
                    5_000_000,
                ) {
                    return Err("NVMe controller failed to become ready");
                }
            }

            // Create I/O Completion Queue 1 (Admin opcode 0x05), interrupt
            // enabled on MSI-X vector 1 when the table could be programmed;
            // fall back to a polled CQ if the device refuses that.
            let irq = want_irq && super::program_msix(dev);
            let mut create_cq = SqEntry::ZERO;
            create_cq.cdw0 = 0x05;
            create_cq.prp1 = me.io.cq.addr();
            create_cq.cdw10 = (((QUEUE_DEPTH - 1) as u32) << 16) | 1; // QSIZE | QID=1
            create_cq.cdw11 = super::nvme_create_cq_cdw11(irq);
            if irq
                && me
                    .admin
                    .submit_and_wait(&mut me.guard, bar0, dstrd, create_cq)
                    .is_ok()
            {
                me.io_irq_capable = true;
            } else {
                create_cq.cdw11 = super::nvme_create_cq_cdw11(false);
                me.admin
                    .submit_and_wait(&mut me.guard, bar0, dstrd, create_cq)?;
            }

            // Create I/O Submission Queue 1 (Admin opcode 0x01) paired with CQID 1.
            let mut create_sq = SqEntry::ZERO;
            create_sq.cdw0 = 0x01;
            create_sq.prp1 = me.io.sq.addr();
            create_sq.cdw10 = (((QUEUE_DEPTH - 1) as u32) << 16) | 1; // QSIZE | QID=1
            create_sq.cdw11 = (1 << 16) | 1; // CQID=1 | PC=1
            me.admin
                .submit_and_wait(&mut me.guard, bar0, dstrd, create_sq)?;

            // Respect MDTS (Identify Controller byte 77, units of the 4 KiB
            // minimum page size; 0 = unlimited).
            me.identify_serial()?;
            // SAFETY: `dma_buf` holds the 4 KiB Identify Controller structure just DMA'd.
            let mdts =
                unsafe { core::ptr::read_volatile(crate::phys::ptr::<u8>(me.dma_buf.addr() + 77)) };
            if mdts != 0 && mdts < 20 {
                let keep = me.bulk.len().min(1usize << mdts);
                for f in me.bulk.drain(keep..) {
                    if !release_unreferenced_frame(dev, f) {
                        core::mem::forget(me.claim.take());
                    }
                }
                if me.claim.is_none() {
                    return Err("NVMe trimmed bounce mapping not revoked");
                }
            }
            Ok(me)
        }

        /// Whether IO completions raise a deliverable MSI-X interrupt.
        pub fn irq_capable(&self) -> bool {
            self.io_irq_capable
        }

        /// Halt (instead of spinning) while waiting for IO completions. Needs
        /// an armed timer as backstop (`trap::idle_until_interrupt`); without
        /// one waits still spin. Returns whether IRQ waits are now on.
        pub fn set_irq_wait(&mut self, on: bool) -> bool {
            self.io.irq = on && self.io_irq_capable;
            self.io.irq
        }

        /// Deterministic MSI-X liveness probe: one NVM Flush (opcode 0x00)
        /// whose waiter halts before looking at the CQ, so the completion is
        /// never consumed early and the device must interrupt. A dead route
        /// shows up as a backstop-tick wake with no device IRQ.
        pub fn irq_probe(&mut self) -> Result<(), &'static str> {
            self.guard.ready()?;
            let mut cmd = SqEntry::ZERO;
            cmd.cdw0 = 0x00; // NVM Flush
            cmd.nsid = 1;
            self.io.halt_first = true;
            let r = self.submit(true, cmd, &[]);
            self.io.halt_first = false;
            r.map(|_| ())
        }

        /// Issue Identify Controller (opcode 0x06, CNS=1) and return the 20-byte ASCII serial.
        pub fn identify_serial(&mut self) -> Result<[u8; 20], &'static str> {
            self.guard.ready()?;
            mm::zero_frame(&self.dma_buf);
            let mut cmd = SqEntry::ZERO;
            cmd.cdw0 = 0x06; // Identify
            cmd.prp1 = self.dma_buf.addr();
            cmd.cdw10 = 1; // CNS = 1 (Identify Controller)
            self.submit(false, cmd, &[])?;

            let mut serial = [0u8; 20];
            // SAFETY: Identify Controller data structure places 20-byte serial at offset 4..24.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    (crate::phys::ptr::<u8>(self.dma_buf.addr())).add(4),
                    serial.as_mut_ptr(),
                    20,
                );
            }
            Ok(serial)
        }

        /// Submit `cmd` only if every DMA target (PRP1/PRP2 and the PRP-list
        /// entries `list` the driver wrote) is currently granted to this
        /// device (`iommu::granted`); otherwise nothing reaches the device.
        fn submit(&mut self, io: bool, cmd: SqEntry, list: &[u64]) -> Result<u32, &'static str> {
            self.guard.ready()?;
            let dev = self.dev;
            if !super::nvme_prps_granted(cmd.prp1, cmd.prp2, list, |a| {
                crate::iommu::granted(&dev, a)
            }) {
                return Err("NVMe DMA target not granted to this device");
            }
            let q = if io { &mut self.io } else { &mut self.admin };
            q.submit_and_wait(&mut self.guard, self.bar0, self.dstrd, cmd)
        }

        fn recover_probe_frame(&mut self, frame: PhysFrame) -> Result<PhysFrame, &'static str> {
            if let Err(e) = self.guard.ready() {
                self.retired_probe = Some(frame);
                return Err(e);
            }
            Ok(frame)
        }

        /// P0.6 stale-buffer test: a frame granted to the device, used for a
        /// real Identify, then revoked (`unmap_dma`) must (1) be refused by
        /// the descriptor gate and (2) if a descriptor is forced anyway, be
        /// blocked by the IOMMU with a recorded fault and untouched memory.
        /// Returns the fault count.
        pub fn stale_dma_probe(&mut self) -> Result<usize, &'static str> {
            self.guard.ready()?;
            let f = mm::alloc_frame().ok_or("OOM allocating stale-DMA probe frame")?;
            if crate::iommu::map_dma(&self.dev, &f, true).is_err() {
                if !release_unreferenced_frame(&self.dev, f) {
                    self.guard.outstanding = true;
                    core::mem::forget(self.claim.take());
                }
                return Err("stale probe: map_dma failed");
            }
            let mut cmd = SqEntry::ZERO;
            cmd.cdw0 = 0x06;
            cmd.prp1 = f.addr();
            cmd.cdw10 = 1;
            let granted_ok = self.submit(false, cmd, &[]).is_ok();
            let f = self.recover_probe_frame(f)?;
            // SAFETY: `f` is our exclusively owned 4 KiB frame.
            let wrote =
                unsafe { core::ptr::read_volatile(crate::phys::ptr::<u32>(f.addr() + 4)) } != 0;
            if !crate::iommu::unmap_dma(&self.dev, &f) {
                self.guard.outstanding = true;
                core::mem::forget(self.claim.take());
                return Err("stale probe: revocation did not complete (frame leaked)");
            }
            mm::zero_frame(&f);
            let _ = crate::iommu::poll_faults();
            let gate_refused = self.submit(false, cmd, &[]).is_err();
            let f = self.recover_probe_frame(f)?;
            // Bypass the gate: model a buggy/hostile descriptor naming the
            // revoked frame. Only the IOMMU stands between it and memory.
            let _ = self
                .admin
                .submit_and_wait(&mut self.guard, self.bar0, self.dstrd, cmd);
            let f = self.recover_probe_frame(f)?;
            // SAFETY: as above; the frame is still ours (not yet freed).
            let touched = unsafe { super::probe_changed(crate::phys::ptr::<u8>(f.addr())) };
            let faults = crate::iommu::poll_faults_for(&self.dev, f.addr(), true);
            mm::dealloc_frame(f);
            if !(granted_ok && wrote) {
                return Err("stale probe: granted Identify did not DMA");
            }
            if !gate_refused {
                return Err("stale probe: gate admitted a revoked frame");
            }
            if touched {
                return Err("stale probe: device wrote a revoked frame");
            }
            if faults == 0 {
                return Err("stale probe: revoked DMA blocked but no fault recorded");
            }
            Ok(faults)
        }

        /// IOMMU negative test: Identify into a frame never mapped into this
        /// device's domain must fail and leave a recorded DMA remapping fault.
        /// Returns the number of faults observed.
        pub fn unmapped_dma_probe(&mut self) -> Result<usize, &'static str> {
            self.guard.ready()?;
            let stray = mm::alloc_frame().ok_or("OOM allocating IOMMU probe frame")?;
            let _ = crate::iommu::poll_faults();
            let mut cmd = SqEntry::ZERO;
            cmd.cdw0 = 0x06;
            cmd.prp1 = stray.addr();
            cmd.cdw10 = 1;
            let res = self
                .admin
                .submit_and_wait(&mut self.guard, self.bar0, self.dstrd, cmd);
            let stray = self.recover_probe_frame(stray)?;
            // SAFETY: `stray` is our exclusively owned 4 KiB frame.
            let touched = unsafe { super::probe_changed(crate::phys::ptr::<u8>(stray.addr())) };
            let faults = crate::iommu::poll_faults_for(&self.dev, stray.addr(), true);
            mm::dealloc_frame(stray);
            // The device may still report success (QEMU drops failed DMA
            // writes silently); what matters is that memory stayed untouched
            // and the remapping hardware recorded the blocked access.
            let _ = res;
            if touched {
                return Err("IOMMU did not block NVMe DMA to an unmapped frame");
            }
            if faults == 0 {
                return Err("IOMMU blocked NVMe DMA but recorded no fault");
            }
            Ok(faults)
        }

        /// Write one 512-byte sector to namespace 1 at `lba`.
        pub fn write_sector(&mut self, lba: u64, data: &[u8; 512]) -> Result<(), &'static str> {
            self.guard.ready()?;
            mm::write_frame(&self.dma_buf, 0, data)?;
            let mut cmd = SqEntry::ZERO;
            cmd.cdw0 = 0x01; // NVM Write
            cmd.nsid = 1;
            cmd.prp1 = self.dma_buf.addr();
            cmd.cdw10 = lba as u32;
            cmd.cdw11 = (lba >> 32) as u32;
            cmd.cdw12 = 0; // 0-based: 1 logical block
            self.submit(true, cmd, &[])?;
            Ok(())
        }

        /// Read one 512-byte sector from namespace 1 at `lba`.
        pub fn read_sector(&mut self, lba: u64, out: &mut [u8; 512]) -> Result<(), &'static str> {
            self.guard.ready()?;
            mm::zero_frame(&self.dma_buf);
            let mut cmd = SqEntry::ZERO;
            cmd.cdw0 = 0x02; // NVM Read
            cmd.nsid = 1;
            cmd.prp1 = self.dma_buf.addr();
            cmd.cdw10 = lba as u32;
            cmd.cdw11 = (lba >> 32) as u32;
            cmd.cdw12 = 0; // 0-based: 1 logical block
            self.submit(true, cmd, &[])?;
            // SAFETY: `self.dma_buf` holds the 512 bytes DMA'd by the NVMe controller.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    crate::phys::ptr::<u8>(self.dma_buf.addr()) as *const u8,
                    out.as_mut_ptr(),
                    512,
                );
            }
            Ok(())
        }

        /// Largest `read_pages` transfer in bytes (0 if bulk reads are unavailable).
        pub fn max_read_bytes(&self) -> usize {
            if self.bulk.len() < 2 {
                0
            } else {
                self.bulk.len() * 4096
            }
        }

        /// Read `out.len()` bytes (a multiple of 4 KiB, at most
        /// `max_read_bytes()`) starting at 512-byte `lba` in one NVMe command,
        /// using a PRP list over the pre-mapped bounce frames.
        pub fn read_pages(&mut self, lba: u64, out: &mut [u8]) -> Result<(), &'static str> {
            self.guard.ready()?;
            let pages = out.len() / 4096;
            if out.len() % 4096 != 0 {
                return Err("NVMe read_pages: bad length");
            }
            let plan = super::nvme_prp_plan(pages, self.bulk.len())
                .ok_or("NVMe read_pages: bad length")?;
            let mut cmd = SqEntry::ZERO;
            cmd.cdw0 = 0x02; // NVM Read
            cmd.nsid = 1;
            cmd.prp1 = self.bulk[0].addr();
            let mut list = alloc::vec::Vec::new();
            if let super::Prp2::Direct(j) = plan.prp2 {
                cmd.prp2 = self.bulk[j].addr();
            } else if let super::Prp2::List(n) = plan.prp2 {
                for (i, f) in self.bulk[1..1 + n].iter().enumerate() {
                    list.push(f.addr());
                    // SAFETY: `prp_list` is our exclusively owned 4 KiB frame; at
                    // most 255 (< 512) 8-byte entries are written.
                    unsafe {
                        core::ptr::write_volatile(
                            (crate::phys::ptr::<u64>(self.prp_list.addr())).add(i),
                            f.addr(),
                        );
                    }
                }
                cmd.prp2 = self.prp_list.addr();
            }
            cmd.cdw10 = lba as u32;
            cmd.cdw11 = (lba >> 32) as u32;
            cmd.cdw12 = plan.nlb as u32; // 0-based count of 512 B blocks
            self.submit(true, cmd, &list)?;
            for (chunk, f) in out.chunks_exact_mut(4096).zip(&self.bulk) {
                // SAFETY: each bulk frame is an owned 4 KiB frame the command
                // completed DMA into; `chunk` is exactly 4096 bytes.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        crate::phys::ptr::<u8>(f.addr()) as *const u8,
                        chunk.as_mut_ptr(),
                        4096,
                    );
                }
            }
            Ok(())
        }

        /// Read 8 consecutive 512-byte sectors (4 KiB) in a single NVMe DMA command.
        pub fn read_page(&mut self, lba: u64, out: &mut [u8; 4096]) -> Result<(), &'static str> {
            self.guard.ready()?;
            let mut cmd = SqEntry::ZERO;
            cmd.cdw0 = 0x02; // NVM Read
            cmd.nsid = 1;
            cmd.prp1 = self.dma_buf.addr();
            cmd.cdw10 = lba as u32;
            cmd.cdw11 = (lba >> 32) as u32;
            cmd.cdw12 = 7; // 0-based: 8 logical blocks (4 KiB)
            self.submit(true, cmd, &[])?;
            // SAFETY: `self.dma_buf` is a 4 KiB physical frame holding the 8 DMA'd sectors.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    crate::phys::ptr::<u8>(self.dma_buf.addr()) as *const u8,
                    out.as_mut_ptr(),
                    4096,
                );
            }
            Ok(())
        }
    }
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub use driver::NvmeController;

/// Program MSI-X vectors 0 (admin, IEN=0 so never raised) and 1 (IO CQ 1)
/// to this CPU at `DEVICE_IRQ_VECTOR`, through interrupt remapping when on.
/// `false` if the function has no usable MSI-X table or no message route.
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
fn program_msix(dev: &PciDevice) -> bool {
    let Some(count) = crate::pci::enable_msix_masked(dev).filter(|&n| n >= 2) else {
        return false;
    };
    let Some((table, n)) = crate::pci::msix_table(dev) else {
        return false;
    };
    if n != count {
        return false;
    }
    let dest = (crate::lapic::current_apic_id() & 0xff) as u8;
    let Ok((addr, data)) = crate::iommu::msi_route(dev, crate::lapic::DEVICE_IRQ_VECTOR, dest)
    else {
        return false;
    };
    if !crate::pci::write_msix_pair(count, addr, data, |off, value| {
        // SAFETY: the table lookup checked the span; BAR mapping is a platform premise.
        unsafe { core::ptr::write_volatile(crate::phys::ptr::<u32>(table + off), value) };
    }) {
        return false;
    }
    crate::pci::msix_unmask_function(dev)
}

/// Hard bound on halts per command in IRQ mode (each is bounded by the
/// caller's backstop timer tick).
pub const NVME_MAX_IRQ_WAKES: u32 = 64;

static IRQ_CMDS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static IRQ_WAKES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static IRQ_POLL_SPINS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// IRQ-mode IO commands, halts taken while waiting, and spin iterations
/// (non-zero spins in IRQ mode mean a wait could not halt).
pub fn irq_stats() -> (u64, u64, u64) {
    use core::sync::atomic::Ordering::Relaxed;
    (
        IRQ_CMDS.load(Relaxed),
        IRQ_WAKES.load(Relaxed),
        IRQ_POLL_SPINS.load(Relaxed),
    )
}

/// CDW11 of Create I/O Completion Queue: PC=1, plus IEN=1 and IV=1 (MSI-X
/// vector 1) in interrupt mode (NVMe base spec, Figure "Create I/O CQ").
pub const fn nvme_create_cq_cdw11(irq: bool) -> u32 {
    if irq { (1 << 16) | (1 << 1) | 1 } else { 1 }
}

/// Run a live NVMe Identify + Write + Read roundtrip self-test on `dev`.
/// Returns the 20-byte ASCII serial number on success.
pub fn selftest(dev: &PciDevice) -> Result<[u8; 20], &'static str> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        let mut ctrl = driver::NvmeController::init(dev)?;
        let serial = ctrl.identify_serial()?;
        if crate::iommu::translates(dev) {
            let faults = ctrl.unmapped_dma_probe()?;
            let stale = ctrl.stale_dma_probe()?;
            crate::kprintln!(
                "[rust-kernel] P0.6 stale DMA ok: revoked buffer refused by gate, forced DMA blocked ({stale} fault(s))"
            );
            crate::kprintln!(
                "[rust-kernel] IOMMU ok: {} blocked NVMe DMA to unmapped frame ({faults} fault(s) recorded)",
                crate::iommu::kind_name()
            );
        }

        if serial.starts_with(b"rustkernel") {
            let mut tx = [0u8; 512];
            let pattern = b"rust-kernel-nvme-dma-roundtrip-ok!";
            tx[..pattern.len()].copy_from_slice(pattern);
            ctrl.write_sector(0, &tx)?;

            let mut rx = [0u8; 512];
            ctrl.read_sector(0, &mut rx)?;
            if rx != tx {
                return Err("NVMe sector read/write mismatch");
            }
        } else {
            // Real hardware (e.g. AWS Nitro EBS NVMe boot disk): safe read-only DMA read of LBA 0.
            let mut rx = [0u8; 512];
            ctrl.read_sector(0, &mut rx)?;
        }
        Ok(serial)
    }

    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = dev;
        Ok(*b"rustkernel          ")
    }
}

#[cfg(test)]
mod layout_tests {
    use super::*;

    #[test]
    fn doorbells_and_slots_stay_in_bounds() {
        assert_eq!(nvme_doorbell_offset(0, false, 0), Some(0x1000));
        assert_eq!(nvme_doorbell_offset(1, true, 0), Some(0x100c));
        assert_eq!(nvme_doorbell_offset(1, true, 15), None);
        assert_eq!(nvme_doorbell_offset(0, false, 16), None);
        for t in 0..=u16::MAX {
            assert!(nvme_sq_slot_offset(t) + 64 <= 4096);
            assert!(nvme_cq_slot_offset(t) + 16 <= 4096);
        }
    }

    #[test]
    fn create_cq_interrupt_fields() {
        assert_eq!(nvme_create_cq_cdw11(false), 1);
        let c = nvme_create_cq_cdw11(true);
        assert_eq!(c & 1, 1, "PC");
        assert_eq!((c >> 1) & 1, 1, "IEN");
        assert_eq!(c >> 16, 1, "IV = MSI-X vector 1 (0 is admin)");
    }

    #[test]
    fn cqe_decode_rejects_hostile_entries() {
        use plan::{CqeVerdict::*, nvme_cqe_decode as d};
        // Phase not flipped: not ready regardless of contents.
        assert_eq!(d(0, 0x0000_0007, 7, 0, true), NotReady);
        // Right phase, wrong CID or wrong SQ id: stray, never Done.
        assert_eq!(d(0, 0x0001_0008, 7, 0, true), Stray);
        assert_eq!(d(1 << 16, 0x0001_0007, 7, 0, true), Stray);
        // Match: status decoded.
        assert_eq!(d(0, 0x0001_0007, 7, 0, true), Done(0));
        assert_eq!(d(1 << 16, 0x0003_0007 | (5 << 17), 7, 1, true), Done(5));
        // Head wraps and flips phase only at the end of the ring.
        assert_eq!(
            plan::nvme_cq_advance(NVME_QUEUE_DEPTH - 1, true),
            (0, false)
        );
        assert_eq!(plan::nvme_cq_advance(0, true), (1, true));
    }

    #[test]
    fn prp_gate() {
        let g = |a: u64| a == 0x5000 || a == 0x7000;
        assert!(nvme_prps_granted(0, 0, &[], g));
        assert!(nvme_prps_granted(0x5010, 0x7000, &[0x5000], g));
        assert!(!nvme_prps_granted(0x6000, 0, &[], g));
        assert!(!nvme_prps_granted(0x5000, 0x8000, &[], g));
        assert!(!nvme_prps_granted(0x5000, 0x7000, &[0x7008], g));
        assert!(!nvme_prps_granted(0x5000, 0x7000, &[0], g));
    }
}

/// Data-path DMA capability gate: every physical page an NVMe command lets
/// the device touch (PRP1, PRP2, and for a PRP-list command the list frame's
/// entries) must be currently granted to this device (`granted`: DMA-pinned
/// by `iommu::map_dma` and translated in its domain). Zero PRP fields mean
/// "no data pointer". A revoked (unmapped, possibly freed) buffer fails
/// here before the doorbell, independently of IOMMU translation.
#[inline]
pub fn nvme_prps_granted(
    prp1: u64,
    prp2: u64,
    list: &[u64],
    granted: impl Fn(u64) -> bool,
) -> bool {
    // Page extraction and list-entry format proved in `plan` (Verus).
    plan::prp_page(prp1).is_none_or(&granted)
        && plan::prp_page(prp2).is_none_or(&granted)
        && list
            .iter()
            .all(|&a| plan::prp_list_entry_ok(a) && granted(a))
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// @proves_module:nvme
    /// Grant/revoke on the data path: with a model grant set of 3 frames, the
    /// gate admits a command iff every PRP page (and list entry) is granted,
    /// and after revoking any frame the command references it is refused.
    #[kani::proof]
    #[kani::unwind(4)]
    fn prove_nvme_gate_grant_revoke() {
        let mut g: [u64; 3] = [kani::any(), kani::any(), kani::any()];
        let prp1: u64 = kani::any();
        let prp2: u64 = kani::any();
        let list: [u64; 2] = [kani::any(), kani::any()];
        let n: usize = kani::any();
        kani::assume(n <= 2);
        let has = |g: &[u64; 3], a: u64| g.iter().any(|&x| x != 0 && x == a);
        let ok = nvme_prps_granted(prp1, prp2, &list[..n], |a| has(&g, a));
        let refs_ok = |g: &[u64; 3]| {
            (prp1 == 0 || has(g, prp1 & !0xfff))
                && (prp2 == 0 || has(g, prp2 & !0xfff))
                && list[..n]
                    .iter()
                    .all(|&a| a != 0 && a & 0xfff == 0 && has(g, a))
        };
        assert_eq!(ok, refs_ok(&g));
        // Revoke slot i (all copies of that frame): any command that used it
        // is refused afterwards.
        let i: usize = kani::any();
        kani::assume(i < 3);
        let f = g[i];
        kani::assume(f != 0);
        for x in g.iter_mut() {
            if *x == f {
                *x = 0;
            }
        }
        let used = prp1 & !0xfff == f && prp1 != 0
            || prp2 & !0xfff == f && prp2 != 0
            || list[..n].contains(&f);
        if used {
            assert!(!nvme_prps_granted(prp1, prp2, &list[..n], |a| has(&g, a)));
        }
    }

    /// @proves_module:nvme
    /// Poll loop over a hostile completion ring (the production decoder and
    /// head advance): for any device-written dwords, the outstanding command
    /// completes at most once, only from an entry carrying its CID/SQ id and
    /// the expected phase, and the head never leaves the ring.
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_nvme_cq_poll_hostile_ring() {
        let ring: [(u32, u32); 4] = kani::any();
        let cid: u16 = kani::any();
        let sqid: u16 = kani::any();
        let (mut head, mut phase) = (0u16, true);
        let mut done = 0;
        for &(dw2, dw3) in ring.iter() {
            match plan::nvme_cqe_decode(dw2, dw3, cid, sqid, phase) {
                plan::CqeVerdict::NotReady => break,
                v => {
                    if let plan::CqeVerdict::Done(_) = v {
                        assert!(dw3 & 0xffff == cid as u32 && dw2 >> 16 == sqid as u32);
                        done += 1;
                    }
                    (head, phase) = plan::nvme_cq_advance(head, phase);
                    assert!(head < NVME_QUEUE_DEPTH);
                    if done == 1 {
                        break;
                    }
                }
            }
        }
        assert!(done <= 1);
    }

    /// @proves_module:nvme
    /// Every doorbell the driver writes is a 4-byte register inside
    /// `0x1000..NVME_DOORBELL_WINDOW` for any device-reported CAP.DSTRD and
    /// queue id, and arithmetic never overflows.
    #[kani::proof]
    fn prove_nvme_doorbell_in_window() {
        let qid: u16 = kani::any();
        let completion: bool = kani::any();
        let dstrd: u64 = kani::any();
        if let Some(off) = nvme_doorbell_offset(qid, completion, dstrd) {
            assert!(off >= 0x1000 && off % 4 == 0 && off + 4 <= NVME_DOORBELL_WINDOW);
        }
        if dstrd > 15 {
            assert!(nvme_doorbell_offset(qid, completion, dstrd).is_none());
        }
    }

    /// @proves_module:nvme
    /// SQ/CQ slot accesses stay inside their owned 4 KiB frames, entry-aligned.
    #[kani::proof]
    fn prove_nvme_queue_slots_in_frame() {
        let i: u16 = kani::any();
        let sq = nvme_sq_slot_offset(i);
        let cq = nvme_cq_slot_offset(i);
        assert!(sq % 64 == 0 && sq + 64 <= 4096);
        assert!(cq % 16 == 0 && cq + 16 <= 4096);
    }

    /// @proves_module:nvme
    /// PRP-list read path (bc71142): every PRP the device sees names one of the
    /// first `pages` bounce frames (all IOMMU-mapped at init and owned for the
    /// driver lifetime), the list stays inside its 4 KiB frame, the transfer is
    /// exactly `pages` * 4 KiB, and the 16-bit NLB does not truncate.
    #[kani::proof]
    fn prove_nvme_prp_plan_confined_to_mapped_bounce_frames() {
        let pages: usize = kani::any();
        let bulk_len: usize = kani::any();
        if let Some(p) = nvme_prp_plan(pages, bulk_len) {
            assert!(pages >= 1 && pages <= bulk_len);
            assert!((p.nlb as usize + 1) * 512 == pages * 4096);
            match p.prp2 {
                Prp2::None => assert!(pages == 1),
                Prp2::Direct(j) => assert!(pages == 2 && j == 1 && j < bulk_len),
                Prp2::List(n) => {
                    assert!(pages > 2 && n == pages - 1);
                    // list slots 0..n hold bounce frames 1..=n
                    assert!(n * 8 <= 4096 && 1 + n <= bulk_len);
                }
            }
        } else {
            assert!(pages == 0 || pages > bulk_len || pages > 512);
        }
    }
}

#[cfg(kani)]
mod claim_proofs {
    use super::plan::claim_slot;

    #[kani::proof]
    fn prove_nvme_claim_peer_bits() {
        let (bus, dev, func): (u8, u8, u8) = kani::any();
        let slot = claim_slot(bus, dev, func);
        if dev >= 32 || func >= 8 {
            assert!(slot.is_none());
            return;
        }
        let (word, mask) = slot.unwrap();
        assert!(word < 1024 && mask.is_power_of_two());

        let (b, d, f): (u8, u8, u8) = kani::any();
        kani::assume(d < 32 && f < 8 && (b, d, f) != (bus, dev, func));
        let (peer_word, peer_mask) = claim_slot(b, d, f).unwrap();
        assert!(peer_word < 1024 && peer_mask.is_power_of_two());
        assert!(word != peer_word || mask & peer_mask == 0);

        // Model fetch_or on acquisition and fetch_and on release.
        let initial: u64 = kani::any();
        let claimed = initial | mask;
        let released = claimed & !mask;
        assert!(claimed & mask == mask && released & mask == 0);
        assert!(claimed & !mask == initial & !mask);
        assert!(released == initial & !mask);
        if word == peer_word {
            assert!(claimed & peer_mask == initial & peer_mask);
            assert!(released & peer_mask == initial & peer_mask);
        }
    }
}
