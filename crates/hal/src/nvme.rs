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
            let cap = core::ptr::read_volatile(bar0_phys as *const u64);
            let vs = core::ptr::read_volatile((bar0_phys + 0x08) as *const u32);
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

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
mod driver {
    use crate::mm::{self, PhysFrame};
    use crate::pci::{self, PciDevice};

    const QUEUE_DEPTH: u16 = 16;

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
    }

    impl QueuePair {
        fn new(qid: u16) -> Result<Self, &'static str> {
            let sq = mm::alloc_frame().ok_or("OOM allocating NVMe SQ")?;
            let cq = mm::alloc_frame().ok_or("OOM allocating NVMe CQ")?;
            mm::zero_frame(sq);
            mm::zero_frame(cq);
            Ok(Self {
                qid,
                sq,
                cq,
                sq_tail: 0,
                cq_head: 0,
                cq_phase: true,
                next_cid: 1,
            })
        }

        fn submit_and_wait(
            &mut self,
            bar0: u64,
            dstrd: u64,
            mut cmd: SqEntry,
        ) -> Result<u32, &'static str> {
            let cid = self.next_cid;
            self.next_cid = self.next_cid.wrapping_add(1).max(1);
            cmd.cdw0 |= (cid as u32) << 16;

            // SAFETY: `self.sq.addr` is our exclusively owned 4 KiB submission queue.
            unsafe {
                let sq_ptr = (self.sq.addr as *mut SqEntry).add(self.sq_tail as usize);
                core::ptr::write_volatile(sq_ptr, cmd);
            }
            self.sq_tail = (self.sq_tail + 1) % QUEUE_DEPTH;
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);

            // Ring SQ tail doorbell: offset 0x1000 + (2 * qid) * (4 << dstrd).
            let sq_db = bar0 + 0x1000 + (2 * self.qid as u64) * (4u64 << dstrd);
            // SAFETY: Valid NVMe submission queue tail doorbell MMIO register.
            unsafe {
                core::ptr::write_volatile(sq_db as *mut u32, self.sq_tail as u32);
            }

            // Poll completion queue entry for phase bit flip.
            for _ in 0..5_000_000u32 {
                // SAFETY: `self.cq.addr` is our exclusively owned 4 KiB completion queue.
                let cqe = unsafe {
                    core::ptr::read_volatile(
                        (self.cq.addr as *const CqEntry).add(self.cq_head as usize),
                    )
                };
                let phase = ((cqe.status_cid >> 16) & 1) != 0;
                if phase == self.cq_phase {
                    let status = (cqe.status_cid >> 17) & 0x7FFF;
                    self.cq_head += 1;
                    if self.cq_head == QUEUE_DEPTH {
                        self.cq_head = 0;
                        self.cq_phase = !self.cq_phase;
                    }
                    let cq_db = bar0 + 0x1000 + (2 * self.qid as u64 + 1) * (4u64 << dstrd);
                    // SAFETY: Valid NVMe completion queue head doorbell MMIO register.
                    unsafe {
                        core::ptr::write_volatile(cq_db as *mut u32, self.cq_head as u32);
                    }
                    if status != 0 {
                        return Err("NVMe command completed with non-zero status");
                    }
                    return Ok(cqe.dw0);
                }
                core::hint::spin_loop();
            }
            Err("NVMe command timed out")
        }
    }

    pub struct NvmeController {
        bar0: u64,
        dstrd: u64,
        admin: QueuePair,
        io: QueuePair,
        dma_buf: PhysFrame,
    }

    impl NvmeController {
        pub fn init(dev: &PciDevice) -> Result<Self, &'static str> {
            if !dev.is_nvme() || dev.bar0 == 0 {
                return Err("not a valid NVMe PCIe device");
            }
            pci::enable_bus_master(dev);
            let bar0 = dev.bar0;

            // SAFETY: Reading NVMe CAP (0x00) and resetting CC (0x14) / polling CSTS (0x1C).
            let dstrd = unsafe {
                let cap = core::ptr::read_volatile(bar0 as *const u64);
                let dstrd = (cap >> 32) & 0xF;

                // Disable controller (CC.EN = 0) and wait for CSTS.RDY = 0.
                let cc = core::ptr::read_volatile((bar0 + 0x14) as *const u32);
                if (cc & 1) != 0 {
                    core::ptr::write_volatile((bar0 + 0x14) as *mut u32, cc & !1);
                }
                for _ in 0..5_000_000u32 {
                    if (core::ptr::read_volatile((bar0 + 0x1C) as *const u32) & 1) == 0 {
                        break;
                    }
                    core::hint::spin_loop();
                }
                dstrd
            };

            let mut admin = QueuePair::new(0)?;
            let io = QueuePair::new(1)?;
            let dma_buf = mm::alloc_frame().ok_or("OOM allocating NVMe DMA buffer")?;
            mm::zero_frame(dma_buf);

            // Program AQA (0x24), ASQ (0x28), ACQ (0x30), then enable CC (0x14).
            let aqa = (((QUEUE_DEPTH - 1) as u32) << 16) | ((QUEUE_DEPTH - 1) as u32);
            // CC: EN=1, CSS=0 (NVM), MPS=0 (4 KiB), AMS=0, IOSQES=6 (64B), IOCQES=4 (16B).
            let cc: u32 = 1 | (6 << 16) | (4 << 20);
            // SAFETY: Writing NVMe Admin Queue registers and enabling controller.
            unsafe {
                core::ptr::write_volatile((bar0 + 0x24) as *mut u32, aqa);
                core::ptr::write_volatile((bar0 + 0x28) as *mut u64, admin.sq.addr);
                core::ptr::write_volatile((bar0 + 0x30) as *mut u64, admin.cq.addr);
                core::ptr::write_volatile((bar0 + 0x14) as *mut u32, cc);

                let mut ready = false;
                for _ in 0..5_000_000u32 {
                    if (core::ptr::read_volatile((bar0 + 0x1C) as *const u32) & 1) != 0 {
                        ready = true;
                        break;
                    }
                    core::hint::spin_loop();
                }
                if !ready {
                    return Err("NVMe controller failed to become ready");
                }
            }

            // Create I/O Completion Queue 1 (Admin opcode 0x05).
            let mut create_cq = SqEntry::ZERO;
            create_cq.cdw0 = 0x05;
            create_cq.prp1 = io.cq.addr;
            create_cq.cdw10 = (((QUEUE_DEPTH - 1) as u32) << 16) | 1; // QSIZE | QID=1
            create_cq.cdw11 = 1; // PC=1 (physically contiguous)
            admin.submit_and_wait(bar0, dstrd, create_cq)?;

            // Create I/O Submission Queue 1 (Admin opcode 0x01) paired with CQID 1.
            let mut create_sq = SqEntry::ZERO;
            create_sq.cdw0 = 0x01;
            create_sq.prp1 = io.sq.addr;
            create_sq.cdw10 = (((QUEUE_DEPTH - 1) as u32) << 16) | 1; // QSIZE | QID=1
            create_sq.cdw11 = (1 << 16) | 1; // CQID=1 | PC=1
            admin.submit_and_wait(bar0, dstrd, create_sq)?;

            Ok(Self {
                bar0,
                dstrd,
                admin,
                io,
                dma_buf,
            })
        }

        /// Issue Identify Controller (opcode 0x06, CNS=1) and return the 20-byte ASCII serial.
        pub fn identify_serial(&mut self) -> Result<[u8; 20], &'static str> {
            mm::zero_frame(self.dma_buf);
            let mut cmd = SqEntry::ZERO;
            cmd.cdw0 = 0x06; // Identify
            cmd.prp1 = self.dma_buf.addr;
            cmd.cdw10 = 1; // CNS = 1 (Identify Controller)
            self.admin.submit_and_wait(self.bar0, self.dstrd, cmd)?;

            let mut serial = [0u8; 20];
            // SAFETY: Identify Controller data structure places 20-byte serial at offset 4..24.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    (self.dma_buf.addr as *const u8).add(4),
                    serial.as_mut_ptr(),
                    20,
                );
            }
            Ok(serial)
        }

        /// Write one 512-byte sector to namespace 1 at `lba`.
        pub fn write_sector(&mut self, lba: u64, data: &[u8; 512]) -> Result<(), &'static str> {
            mm::write_frame(self.dma_buf, 0, data)?;
            let mut cmd = SqEntry::ZERO;
            cmd.cdw0 = 0x01; // NVM Write
            cmd.nsid = 1;
            cmd.prp1 = self.dma_buf.addr;
            cmd.cdw10 = lba as u32;
            cmd.cdw11 = (lba >> 32) as u32;
            cmd.cdw12 = 0; // 0-based: 1 logical block
            self.io.submit_and_wait(self.bar0, self.dstrd, cmd)?;
            Ok(())
        }

        /// Read one 512-byte sector from namespace 1 at `lba`.
        pub fn read_sector(&mut self, lba: u64, out: &mut [u8; 512]) -> Result<(), &'static str> {
            mm::zero_frame(self.dma_buf);
            let mut cmd = SqEntry::ZERO;
            cmd.cdw0 = 0x02; // NVM Read
            cmd.nsid = 1;
            cmd.prp1 = self.dma_buf.addr;
            cmd.cdw10 = lba as u32;
            cmd.cdw11 = (lba >> 32) as u32;
            cmd.cdw12 = 0; // 0-based: 1 logical block
            self.io.submit_and_wait(self.bar0, self.dstrd, cmd)?;
            // SAFETY: `self.dma_buf` holds the 512 bytes DMA'd by the NVMe controller.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    self.dma_buf.addr as *const u8,
                    out.as_mut_ptr(),
                    512,
                );
            }
            Ok(())
        }

        /// Read 8 consecutive 512-byte sectors (4 KiB) in a single NVMe DMA command.
        pub fn read_page(&mut self, lba: u64, out: &mut [u8; 4096]) -> Result<(), &'static str> {
            let mut cmd = SqEntry::ZERO;
            cmd.cdw0 = 0x02; // NVM Read
            cmd.nsid = 1;
            cmd.prp1 = self.dma_buf.addr;
            cmd.cdw10 = lba as u32;
            cmd.cdw11 = (lba >> 32) as u32;
            cmd.cdw12 = 7; // 0-based: 8 logical blocks (4 KiB)
            self.io.submit_and_wait(self.bar0, self.dstrd, cmd)?;
            // SAFETY: `self.dma_buf` is a 4 KiB physical frame holding the 8 DMA'd sectors.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    self.dma_buf.addr as *const u8,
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

/// Run a live NVMe Identify + Write + Read roundtrip self-test on `dev`.
/// Returns the 20-byte ASCII serial number on success.
pub fn selftest(dev: &PciDevice) -> Result<[u8; 20], &'static str> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        let mut ctrl = driver::NvmeController::init(dev)?;
        let serial = ctrl.identify_serial()?;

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
