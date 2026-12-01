//! AWS Elastic Network Adapter (ENA) bare-metal PCIe driver (`crates/hal`).
//!
//! Targets Amazon Nitro `.metal` ENA NICs (PCI vendor `0x1d0f`, devices `0xec20`/`0xec21`).
//! Implements BAR0 MMIO register probing, device reset, and Admin Queue (AQ/ACQ)
//! DMA ring initialization.

use crate::pci::PciDevice;

/// Amazon Web Services PCI Vendor ID.
pub const AWS_VENDOR_ID: u16 = 0x1d0f;
/// AWS ENA PF / VF PCI Device IDs.
pub const ENA_DEV_PF: u16 = 0xec20;
pub const ENA_DEV_VF: u16 = 0xec21;

// ENA MMIO register offsets (BAR0)
const ENA_REG_VERSION: usize = 0x00;
const ENA_REG_CONTROLLER_VERSION: usize = 0x04;
const ENA_REG_CAPS: usize = 0x08;
const ENA_REG_AQ_BASE_LO: usize = 0x10;
const ENA_REG_AQ_BASE_HI: usize = 0x14;
const ENA_REG_AQ_CAPS: usize = 0x18;
const ENA_REG_ACQ_BASE_LO: usize = 0x20;
const ENA_REG_ACQ_BASE_HI: usize = 0x24;
const ENA_REG_ACQ_CAPS: usize = 0x28;
const ENA_REG_DEV_CTL: usize = 0x54;
const ENA_REG_DEV_STS: usize = 0x58;

/// ENA I/O ring depth (power of 2 for zero-cost masking).
pub const ENA_RING_DEPTH: usize = 64;

/// Pure-logic ENA TX/RX ring state (Kani-verifiable index & bounds invariants).
#[derive(Clone, Copy, Debug)]
pub struct EnaRingState {
    pub head: usize,
    pub tail: usize,
    pub phase: bool,
}

impl EnaRingState {
    pub const fn new() -> Self {
        Self {
            head: 0,
            tail: 0,
            phase: true,
        }
    }

    /// Advance tail by 1 slot modulo `ENA_RING_DEPTH`, flipping phase on wrap.
    #[inline]
    pub fn push_slot(&mut self) -> Option<usize> {
        let next = (self.tail + 1) & (ENA_RING_DEPTH - 1);
        if next == self.head {
            return None; // ring full
        }
        let slot = self.tail;
        self.tail = next;
        if next == 0 {
            self.phase = !self.phase;
        }
        Some(slot)
    }

    /// Reclaim 1 completed slot from head modulo `ENA_RING_DEPTH`.
    #[inline]
    pub fn pop_slot(&mut self) -> Option<usize> {
        if self.head == self.tail {
            return None; // ring empty
        }
        let slot = self.head;
        self.head = (self.head + 1) & (ENA_RING_DEPTH - 1);
        Some(slot)
    }

    #[inline]
    pub fn pending(&self) -> usize {
        self.tail.wrapping_sub(self.head) & (ENA_RING_DEPTH - 1)
    }
}

/// Probed AWS ENA controller info.
#[derive(Clone, Copy, Debug)]
pub struct EnaInfo {
    pub bar0: u64,
    pub version_major: u8,
    pub version_minor: u8,
    pub controller_version: u32,
    pub caps: u32,
}

#[inline]
fn mmio_read32(base: u64, offset: usize) -> u32 {
    // SAFETY: Caller verified `base` is a valid ENA BAR0 MMIO region.
    unsafe { core::ptr::read_volatile((base as usize + offset) as *const u32) }
}

#[inline]
fn mmio_write32(base: u64, offset: usize, val: u32) {
    // SAFETY: Caller verified `base` is a valid ENA BAR0 MMIO region.
    unsafe { core::ptr::write_volatile((base as usize + offset) as *mut u32, val) }
}

/// Probe an AWS ENA PCIe device from the enumerated PCI bus.
pub fn probe(dev: &PciDevice) -> Option<EnaInfo> {
    if !dev.is_aws_ena() || dev.bar0 == 0 {
        return None;
    }
    let ver = mmio_read32(dev.bar0, ENA_REG_VERSION);
    let ctrl_ver = mmio_read32(dev.bar0, ENA_REG_CONTROLLER_VERSION);
    let caps = mmio_read32(dev.bar0, ENA_REG_CAPS);
    Some(EnaInfo {
        bar0: dev.bar0,
        version_major: ((ver >> 8) & 0xff) as u8,
        version_minor: (ver & 0xff) as u8,
        controller_version: ctrl_ver,
        caps,
    })
}

/// Reset an ENA controller and configure its Admin Queue (AQ) and Admin Completion Queue (ACQ)
/// physical DMA ring addresses (64-byte descriptors, 32 entries each).
pub fn init_admin_queues(info: &EnaInfo, aq_phys: u64, acq_phys: u64) -> Result<(), &'static str> {
    // Trigger device reset (bit 0 of DEV_CTL) and wait for DEV_STS bit 0 (ready) to clear.
    mmio_write32(info.bar0, ENA_REG_DEV_CTL, 1);
    for _ in 0..100_000 {
        if (mmio_read32(info.bar0, ENA_REG_DEV_STS) & 1) == 0 {
            break;
        }
        core::hint::spin_loop();
    }
    mmio_write32(info.bar0, ENA_REG_DEV_CTL, 0);

    // Program AQ and ACQ 64-bit DMA base addresses and queue depths (32 entries, 64B each).
    mmio_write32(info.bar0, ENA_REG_AQ_BASE_LO, aq_phys as u32);
    mmio_write32(info.bar0, ENA_REG_AQ_BASE_HI, (aq_phys >> 32) as u32);
    mmio_write32(info.bar0, ENA_REG_AQ_CAPS, (64 << 16) | 32);

    mmio_write32(info.bar0, ENA_REG_ACQ_BASE_LO, acq_phys as u32);
    mmio_write32(info.bar0, ENA_REG_ACQ_BASE_HI, (acq_phys >> 32) as u32);
    mmio_write32(info.bar0, ENA_REG_ACQ_CAPS, (64 << 16) | 32);

    Ok(())
}

/// ENA TX/RX DMA ring descriptor (16 bytes, aligned for AWS Nitro ENA I/O queues).
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, Default)]
pub struct EnaIoDesc {
    pub len_flags: u32,
    pub meta_ctrl: u32,
    pub buff_addr_lo: u32,
    pub buff_addr_hi: u32,
}

/// ENA I/O queue ring state for raw Ethernet frame TX/RX (pluggable into `smoltcp::phy::Device`).
pub struct EnaIoRing {
    pub bar0: u64,
    pub doorbell_offset: usize,
    pub tail: u16,
    pub depth: u16,
}

impl EnaIoRing {
    pub const fn new(bar0: u64, doorbell_offset: usize, depth: u16) -> Self {
        Self {
            bar0,
            doorbell_offset,
            tail: 0,
            depth,
        }
    }

    /// Ring the ENA hardware doorbell after enqueuing a TX/RX descriptor.
    #[inline]
    pub fn ring_doorbell(&mut self) {
        self.tail = (self.tail + 1) % self.depth;
        mmio_write32(self.bar0, self.doorbell_offset, self.tail as u32);
    }
}

/// ENA TX Submission Queue Descriptor (16-byte simplified header for bare-metal DMA).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct EnaTxDesc {
    pub len_ctrl: u32,
    pub meta_ctrl: u32,
    pub buff_addr_lo: u32,
    pub buff_addr_hi: u32,
}

impl EnaTxDesc {
    /// Build a single-buffer ENA TX descriptor for `phys_addr` of length `len`.
    pub const fn new(phys_addr: u64, len: u16, req_id: u16) -> Self {
        Self {
            len_ctrl: (len as u32) | (1 << 24) | (1 << 25), // first + last segment
            meta_ctrl: (req_id as u32) << 16,
            buff_addr_lo: phys_addr as u32,
            buff_addr_hi: (phys_addr >> 32) as u32,
        }
    }
}

/// ENA RX Submission Queue Descriptor (16-byte bare-metal DMA buffer posting).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct EnaRxDesc {
    pub len_ctrl: u32,
    pub req_id: u16,
    pub reserved: u16,
    pub buff_addr_lo: u32,
    pub buff_addr_hi: u32,
}

impl EnaRxDesc {
    /// Post a physical RX receive buffer of `len` bytes with phase bit `phase`.
    pub const fn new(phys_addr: u64, len: u16, req_id: u16, phase: bool) -> Self {
        let phase_bit = if phase { 1u32 << 24 } else { 0 };
        Self {
            len_ctrl: (len as u32) | phase_bit,
            req_id,
            reserved: 0,
            buff_addr_lo: phys_addr as u32,
            buff_addr_hi: (phys_addr >> 32) as u32,
        }
    }
}

/// ENA RX Completion Queue Entry (16-byte DMA completion descriptor).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct EnaRxCqe {
    pub status: u32,
    pub len_req: u32,
    pub hash: u32,
    pub meta: u32,
}

impl EnaRxCqe {
    /// Returns true if the completion entry's phase bit matches `expected_phase`.
    #[inline]
    pub const fn is_ready(&self, expected_phase: bool) -> bool {
        ((self.status & 1) != 0) == expected_phase
    }

    /// Received packet length in bytes.
    #[inline]
    pub const fn packet_len(&self) -> u16 {
        (self.len_req & 0xFFFF) as u16
    }

    /// Request ID of the completed RX buffer.
    #[inline]
    pub const fn req_id(&self) -> u16 {
        (self.len_req >> 16) as u16
    }
}

/// Ring an ENA TX/RX submission queue doorbell at `doorbell_offset`.
#[inline]
pub fn ring_doorbell(info: &EnaInfo, doorbell_offset: usize, tail: u16) {
    mmio_write32(info.bar0, doorbell_offset, tail as u32);
}

/// AWS ENA Admin Queue opcodes (per Amazon ENA hardware spec).
pub const ENA_ADMIN_CREATE_SQ: u8 = 1;
pub const ENA_ADMIN_CREATE_CQ: u8 = 2;
pub const ENA_ADMIN_GET_FEATURE: u8 = 8;
/// ENA Admin Queue doorbell BAR0 offset (`ENA_REGS_AQ_DB_OFF`).
pub const ENA_REGS_AQ_DB_OFF: usize = 0x28;

/// 64-byte AWS ENA Admin Queue command descriptor (`#[repr(C)]`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct EnaAdminCmd {
    pub cmd_id: u16,
    pub opcode: u8,
    pub flags: u8,
    pub words: [u32; 15],
}

impl EnaAdminCmd {
    /// Build an `ENA_ADMIN_CREATE_CQ` command for a completion queue at `cq_phys`.
    pub const fn create_cq(cmd_id: u16, cq_phys: u64, cq_depth: u16, entry_size_words: u8) -> Self {
        let mut words = [0u32; 15];
        words[0] = (entry_size_words as u32) << 8;
        words[1] = cq_depth as u32;
        words[2] = cq_phys as u32;
        words[3] = (cq_phys >> 32) as u32;
        Self {
            cmd_id,
            opcode: ENA_ADMIN_CREATE_CQ,
            flags: 1, // phase bit
            words,
        }
    }

    /// Build an `ENA_ADMIN_CREATE_SQ` command for a TX (`is_tx=true`) or RX (`is_tx=false`) queue.
    pub const fn create_sq(
        cmd_id: u16,
        sq_phys: u64,
        sq_depth: u16,
        cq_idx: u16,
        is_tx: bool,
    ) -> Self {
        let mut words = [0u32; 15];
        let dir = if is_tx { 1u32 << 5 } else { 2u32 << 5 };
        words[0] = dir | 1; // host memory policy
        words[1] = (cq_idx as u32) | ((sq_depth as u32) << 16);
        words[2] = sq_phys as u32;
        words[3] = (sq_phys >> 32) as u32;
        Self {
            cmd_id,
            opcode: ENA_ADMIN_CREATE_SQ,
            flags: 1, // phase bit
            words,
        }
    }
}

/// Write a 64-byte `EnaAdminCmd` into the ENA Admin Submission Queue at `aq_phys`
/// and ring the `ENA_REGS_AQ_DB_OFF` doorbell.
pub fn submit_admin_cmd(info: &EnaInfo, aq_phys: u64, tail: u16, cmd: EnaAdminCmd) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        let slot = (tail as usize) & 31;
        let dst =
            (aq_phys as usize + slot * core::mem::size_of::<EnaAdminCmd>()) as *mut EnaAdminCmd;
        // SAFETY: `aq_phys` is a 4 KiB DMA frame holding 32 x 64-byte ENA Admin Queue entries
        // under identity-mapped physical memory.
        unsafe {
            core::ptr::write_volatile(dst, cmd);
        }
        ring_doorbell(info, ENA_REGS_AQ_DB_OFF, tail.wrapping_add(1));
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    let _ = (info, aq_phys, tail, cmd);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ena_tx_descriptor_encodes_phys_addr_and_len() {
        let d = EnaTxDesc::new(0x0000_0001_2345_6000, 1500, 7);
        assert_eq!(d.buff_addr_lo, 0x2345_6000);
        assert_eq!(d.buff_addr_hi, 0x1);
        assert_eq!(d.len_ctrl & 0xFFFF, 1500);
    }

    #[test]
    fn ena_rx_descriptor_and_cqe_phase_and_len() {
        let rx = EnaRxDesc::new(0x0000_0002_1000_0000, 2048, 3, true);
        assert_eq!(rx.buff_addr_hi, 2);
        assert_eq!(rx.len_ctrl & 0xFFFF, 2048);
        assert_ne!(rx.len_ctrl & (1 << 24), 0);

        let cqe = EnaRxCqe {
            status: 1,
            len_req: (3u32 << 16) | 512,
            hash: 0,
            meta: 0,
        };
        assert!(cqe.is_ready(true));
        assert!(!cqe.is_ready(false));
        assert_eq!(cqe.packet_len(), 512);
        assert_eq!(cqe.req_id(), 3);
    }

    #[test]
    fn non_ena_pci_device_is_rejected() {
        let dev = PciDevice {
            bus: 0,
            dev: 1,
            func: 0,
            vendor_id: 0x8086,
            device_id: 0x100e,
            class: 0x02,
            subclass: 0x00,
            prog_if: 0x00,
            bar0: 0xfebc_0000,
        };
        assert!(probe(&dev).is_none());
    }
}
