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

/// Ring an ENA TX/RX submission queue doorbell at `doorbell_offset`.
#[inline]
pub fn ring_doorbell(info: &EnaInfo, doorbell_offset: usize, tail: u16) {
    mmio_write32(info.bar0, doorbell_offset, tail as u32);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ena_tx_descriptor_encodes_phys_addr_and_len() {
        let d = EnaTxDesc::new(0x0000_0001_2345_6000, 1500, 7);
        assert_eq!(d.buff_addr_lo, 0x2345_6000);
        assert_eq!(d.buff_addr_hi, 0x1);
        assert_eq!(d.len_ctrl & 0xffff, 1500);
        assert_eq!((d.meta_ctrl >> 16) as u16, 7);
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
