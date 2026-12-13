//! Intel 8254x (`e1000`) PCI NIC driver.
//!
//! QEMU has no AWS ENA model, so this driver is the QEMU-testable NIC that shares the
//! kernel's `smoltcp` TCP/IP stack with the ENA path. It uses legacy RX/TX descriptor
//! rings in identity-mapped DMA frames and exposes a safe copy-in/copy-out frame API.

#![cfg_attr(
    not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))),
    allow(dead_code, unused_imports)
)]

use crate::mm::{self, PhysFrame};
use crate::pci::PciDevice;

/// Verus-proved pure core: descriptor/buffer offsets, RX decode, RX step plan.
#[path = "e1000_ring.rs"]
pub mod ring;
use ring::{BUF_FRAMES, DESC_DD};
pub use ring::{BUF_SIZE, RING_LEN, decode_rx_desc};

const REG_CTRL: u64 = 0x0000;
const REG_STATUS: u64 = 0x0008;
const REG_ICR: u64 = 0x00C0;
const REG_IMS: u64 = 0x00D0;
const REG_IMC: u64 = 0x00D8;
const IMS_TXDW: u32 = 1 << 0;
const IMS_LSC: u32 = 1 << 2;
const IMS_RXDMT0: u32 = 1 << 4;
const IMS_RXO: u32 = 1 << 6;
const IMS_RXT0: u32 = 1 << 7;
const REG_RCTL: u64 = 0x0100;
const REG_TCTL: u64 = 0x0400;
const REG_TIPG: u64 = 0x0410;
const REG_RDBAL: u64 = 0x2800;
const REG_RDBAH: u64 = 0x2804;
const REG_RDLEN: u64 = 0x2808;
const REG_RDH: u64 = 0x2810;
const REG_RDT: u64 = 0x2818;
const REG_TDBAL: u64 = 0x3800;
const REG_TDBAH: u64 = 0x3804;
const REG_TDLEN: u64 = 0x3808;
const REG_TDH: u64 = 0x3810;
const REG_TDT: u64 = 0x3818;
const REG_MTA: u64 = 0x5200;
const REG_RAL: u64 = 0x5400;
const REG_RAH: u64 = 0x5404;

const CTRL_ASDE: u32 = 1 << 5;
const CTRL_SLU: u32 = 1 << 6;
const CTRL_RST: u32 = 1 << 26;
const RCTL_EN: u32 = 1 << 1;
const RCTL_BAM: u32 = 1 << 15;
const RCTL_SECRC: u32 = 1 << 26;
const TCTL_EN: u32 = 1 << 1;
const TCTL_PSP: u32 = 1 << 3;
const TX_CMD_EOP: u8 = 1 << 0;
const TX_CMD_IFCS: u8 = 1 << 1;
const TX_CMD_RS: u8 = 1 << 3;

/// QEMU `-device e1000` (82540EM), common 8254x parts, and the 82574L
/// (QEMU `-device e1000e`, which adds MSI/MSI-X; legacy descriptors still work).
#[inline]
pub const fn is_e1000(dev: &PciDevice) -> bool {
    dev.vendor_id == 0x8086
        && dev.class == 0x02
        && matches!(dev.device_id, 0x100E | 0x100F | 0x1004 | 0x100C | 0x10D3)
}

/// CPUID.1:ECX[31]: set by hypervisors, clear on bare metal.
#[inline]
pub fn hypervisor_present() -> bool {
    core::arch::x86_64::__cpuid(1).ecx & (1 << 31) != 0
}

/// Encode a legacy TX descriptor (`addr`, `len`, cmd = EOP|IFCS|RS).
#[inline]
pub const fn encode_tx_desc(addr: u64, len: u16) -> [u8; 16] {
    let a = addr.to_le_bytes();
    let l = len.to_le_bytes();
    [
        a[0],
        a[1],
        a[2],
        a[3],
        a[4],
        a[5],
        a[6],
        a[7],
        l[0],
        l[1],
        0,
        TX_CMD_EOP | TX_CMD_IFCS | TX_CMD_RS,
        0,
        0,
        0,
        0,
    ]
}

pub struct E1000 {
    bar0: u64,
    mac: [u8; 6],
    rx_ring: PhysFrame,
    tx_ring: PhysFrame,
    rx_bufs: [PhysFrame; BUF_FRAMES],
    tx_bufs: [PhysFrame; BUF_FRAMES],
    rx_next: usize,
    tx_next: usize,
    /// RX stopped: a slot's buffer lost its DMA grant (see `ring::rx_plan`).
    rx_halted: bool,
    /// No reset protocol: retain the probe and stop TX after an ambiguous completion.
    quarantined_tx: Option<PhysFrame>,
    tx_packets: u64,
    rx_packets: u64,
    /// Owning device: every descriptor target is checked against its grants.
    dev: PciDevice,
}

#[inline]
fn buf_addr(frames: &[PhysFrame; BUF_FRAMES], i: usize) -> u64 {
    let (f, off) = ring::buf_loc(i % RING_LEN);
    frames[f].addr() + off
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
impl E1000 {
    #[inline]
    fn rd(&self, reg: u64) -> u32 {
        let Some(addr) = ring::reg_addr(self.bar0, reg) else {
            return 0;
        };
        // SAFETY: `bar0` is the device's identity-mapped 128 KiB MMIO BAR (`new`
        // rejects a BAR that is unaligned or wraps), and `ring::reg_addr` (Verus)
        // returns only a 4-byte aligned address whose access lies inside it.
        unsafe { core::ptr::read_volatile(crate::phys::ptr::<u32>(addr)) }
    }

    #[inline]
    fn wr(&self, reg: u64, val: u32) {
        let Some(addr) = ring::reg_addr(self.bar0, reg) else {
            return;
        };
        // SAFETY: Same BAR/`ring::reg_addr` invariant as `rd`.
        unsafe { core::ptr::write_volatile(crate::phys::ptr::<u32>(addr), val) }
    }

    fn desc_ptr(ring: &PhysFrame, i: usize) -> *mut [u8; 16] {
        crate::phys::ptr::<[u8; 16]>(ring.addr() + self::ring::desc_offset(i))
    }

    /// Reset the controller, program rings and enable RX/TX, MSI-driven when
    /// the function has MSI (see `enable_irq`), else polled with IRQs masked.
    pub fn init(dev: &PciDevice) -> Result<Self, &'static str> {
        if !is_e1000(dev)
            || dev.bar0 == 0
            || dev.bar0 % 4 != 0
            || ring::reg_addr(dev.bar0, 0).is_none()
        {
            return Err("not an e1000 device");
        }
        // Unproved, QEMU-only driver (see scripts/unsafe-proof-ledger.txt):
        // refuse it on bare metal (CPUID.1:ECX[31] hypervisor bit clear).
        if !hypervisor_present() {
            return Err("e1000 is QEMU-only; refused on bare metal");
        }
        crate::iommu::attach(dev)?;
        crate::pci::enable_bus_master(dev);
        let alloc = || -> Result<PhysFrame, &'static str> {
            let f = mm::alloc_frame().ok_or("OOM allocating e1000 DMA frame")?;
            crate::iommu::map_dma(dev, &f, true)?;
            Ok(f)
        };
        let rx_ring = alloc()?;
        let tx_ring = alloc()?;
        let mut rx_bufs = core::array::from_fn(|_| PhysFrame::placeholder());
        let mut tx_bufs = core::array::from_fn(|_| PhysFrame::placeholder());
        for f in rx_bufs.iter_mut().chain(tx_bufs.iter_mut()) {
            *f = alloc()?;
        }
        let mut nic = Self {
            bar0: dev.bar0,
            mac: [0; 6],
            rx_ring,
            tx_ring,
            rx_bufs,
            tx_bufs,
            rx_next: 0,
            tx_next: 0,
            rx_halted: false,
            quarantined_tx: None,
            tx_packets: 0,
            rx_packets: 0,
            dev: *dev,
        };

        nic.wr(REG_IMC, 0xFFFF_FFFF);
        nic.wr(REG_CTRL, nic.rd(REG_CTRL) | CTRL_RST);
        let mut reset_done = false;
        for _ in 0..1_000_000u32 {
            if nic.rd(REG_CTRL) & CTRL_RST == 0 {
                reset_done = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !reset_done {
            return Err("e1000 reset timed out");
        }
        nic.wr(REG_IMC, 0xFFFF_FFFF);
        nic.wr(REG_CTRL, nic.rd(REG_CTRL) | CTRL_SLU | CTRL_ASDE);

        let ral = nic.rd(REG_RAL);
        let rah = nic.rd(REG_RAH);
        nic.mac = [
            ral as u8,
            (ral >> 8) as u8,
            (ral >> 16) as u8,
            (ral >> 24) as u8,
            rah as u8,
            (rah >> 8) as u8,
        ];
        // Ensure the receive address is valid (AV bit) for unicast filtering.
        nic.wr(REG_RAH, rah | (1 << 31));
        for i in 0..128u64 {
            nic.wr(REG_MTA + i * 4, 0);
        }

        for i in 0..RING_LEN {
            if !nic.gate(buf_addr(&nic.rx_bufs, i), BUF_SIZE as u64)
                || !nic.gate(buf_addr(&nic.tx_bufs, i), BUF_SIZE as u64)
            {
                return Err("e1000 DMA buffer not granted to device");
            }
            let mut d = [0u8; 16];
            d[..8].copy_from_slice(&buf_addr(&nic.rx_bufs, i).to_le_bytes());
            // SAFETY: `rx_ring` is a zeroed DMA frame owned by this driver and
            // `i < RING_LEN` keeps the 16-byte descriptor within the 4 KiB frame.
            unsafe { core::ptr::write_volatile(Self::desc_ptr(&nic.rx_ring, i), d) };
            let mut t = encode_tx_desc(buf_addr(&nic.tx_bufs, i), 0);
            t[12] = DESC_DD; // free slot sentinel
            // SAFETY: Same ownership/bounds invariant for the TX ring.
            unsafe { core::ptr::write_volatile(Self::desc_ptr(&nic.tx_ring, i), t) };
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);

        let ring_bytes = (RING_LEN * 16) as u32;
        if !nic.gate(nic.rx_ring.addr(), ring_bytes as u64)
            || !nic.gate(nic.tx_ring.addr(), ring_bytes as u64)
        {
            return Err("e1000 descriptor ring not granted to device");
        }
        nic.wr(REG_RDBAL, nic.rx_ring.addr() as u32);
        nic.wr(REG_RDBAH, (nic.rx_ring.addr() >> 32) as u32);
        nic.wr(REG_RDLEN, ring_bytes);
        nic.wr(REG_RDH, 0);
        nic.wr(REG_RDT, (RING_LEN - 1) as u32);
        nic.wr(REG_RCTL, RCTL_EN | RCTL_BAM | RCTL_SECRC);

        nic.wr(REG_TDBAL, nic.tx_ring.addr() as u32);
        nic.wr(REG_TDBAH, (nic.tx_ring.addr() >> 32) as u32);
        nic.wr(REG_TDLEN, ring_bytes);
        nic.wr(REG_TDH, 0);
        nic.wr(REG_TDT, 0);
        nic.wr(REG_TIPG, 0x0060_200A);
        nic.wr(REG_TCTL, TCTL_EN | TCTL_PSP | (0x10 << 4) | (0x40 << 12));
        nic.enable_irq();
        Ok(nic)
    }

    /// Interrupt-driven completions: route one MSI (through the IOMMU's
    /// interrupt remapping when on) to this CPU's `DEVICE_IRQ_VECTOR`, register
    /// ICR as the handler's read-to-clear ack, and unmask RX timer / RX
    /// overrun / descriptor-minimum / TX written-back / link change. Without
    /// an MSI capability or route everything stays masked and the stack polls.
    fn enable_irq(&self) {
        let dest = (crate::lapic::current_apic_id() & 0xff) as u8;
        let Ok((addr, data)) =
            crate::iommu::msi_route(&self.dev, crate::lapic::DEVICE_IRQ_VECTOR, dest)
        else {
            crate::trap::set_net_irq_live(false);
            return;
        };
        if !crate::pci::enable_msi(&self.dev, addr, data as u16) {
            crate::trap::set_net_irq_live(false);
            return;
        }
        let _ = self.rd(REG_ICR);
        crate::trap::set_device_irq_ack(self.bar0 + REG_ICR);
        self.wr(
            REG_IMS,
            IMS_TXDW | IMS_LSC | IMS_RXDMT0 | IMS_RXO | IMS_RXT0,
        );
        crate::trap::set_net_irq_live(true);
    }

    /// Copy one Ethernet frame into the next TX slot and ring the tail doorbell.
    pub fn transmit(&mut self, frame: &[u8]) -> Result<(), &'static str> {
        if self.quarantined_tx.is_some() {
            return Err("e1000 TX quarantined");
        }
        let len = ring::tx_len(frame.len()).ok_or("e1000 frame length out of range")?;
        let i = self.tx_next;
        // SAFETY: `i < RING_LEN`; descriptor lies within the owned TX ring frame.
        let cur = unsafe { core::ptr::read_volatile(Self::desc_ptr(&self.tx_ring, i)) };
        if cur[12] & DESC_DD == 0 {
            return Err("e1000 TX ring full");
        }
        let addr = buf_addr(&self.tx_bufs, i);
        if !self.gate(addr, u64::from(len)) {
            return Err("e1000 TX buffer not granted to device");
        }
        // SAFETY: `addr..addr+BUF_SIZE` is a driver-owned DMA buffer half-frame and
        // `frame.len() <= BUF_SIZE`; the device does not read it until TDT advances.
        unsafe {
            core::ptr::copy_nonoverlapping(
                frame.as_ptr(),
                crate::phys::ptr::<u8>(addr),
                usize::from(len),
            )
        };
        let d = encode_tx_desc(addr, len);
        // SAFETY: Same descriptor bounds as above.
        unsafe { core::ptr::write_volatile(Self::desc_ptr(&self.tx_ring, i), d) };
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        self.tx_next = ring::next(i);
        self.wr(REG_TDT, self.tx_next as u32);
        self.tx_packets += 1;
        Ok(())
    }

    /// Whether the next TX slot is free.
    pub fn tx_ready(&self) -> bool {
        if self.quarantined_tx.is_some() {
            return false;
        }
        // SAFETY: Descriptor index bounded by RING_LEN within owned TX ring frame.
        let cur = unsafe { core::ptr::read_volatile(Self::desc_ptr(&self.tx_ring, self.tx_next)) };
        cur[12] & DESC_DD != 0
    }

    /// Poll the RX ring; copies at most one received frame into `out`.
    /// Each step follows the Verus-proved [`ring::rx_plan`].
    pub fn receive(&mut self, out: &mut [u8]) -> Option<usize> {
        if self.rx_halted {
            return None;
        }
        loop {
            let i = self.rx_next;
            // SAFETY: `desc_offset` keeps the descriptor within the owned RX ring frame.
            let d = unsafe { core::ptr::read_volatile(Self::desc_ptr(&self.rx_ring, i)) };
            let res = decode_rx_desc(&d);
            let rb = buf_addr(&self.rx_bufs, i);
            let plan = ring::rx_plan(
                res,
                out.len(),
                res.is_some() && self.gate(rb, BUF_SIZE as u64),
            );
            if res.is_none() {
                return None;
            }
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            if let Some(len) = plan.copy {
                // SAFETY: `len <= BUF_SIZE` and `len <= out.len()` (rx_plan) bound
                // the read to the driver-owned RX buffer of slot `i` (buf_loc).
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        crate::phys::ptr::<u8>(rb) as *const u8,
                        out.as_mut_ptr(),
                        len,
                    )
                };
            }
            if plan.halt {
                // The buffer lost its grant: never hand it back, and never step
                // past the completed descriptor (it would replay next lap).
                self.rx_halted = true;
                self.wr(REG_RCTL, self.rd(REG_RCTL) & !RCTL_EN);
                return plan.copy;
            }
            let mut fresh = [0u8; 16];
            fresh[..8].copy_from_slice(&rb.to_le_bytes());
            // SAFETY: Same RX descriptor bounds; hand the slot back to the device.
            unsafe { core::ptr::write_volatile(Self::desc_ptr(&self.rx_ring, i), fresh) };
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            self.wr(REG_RDT, i as u32);
            self.rx_next = ring::next(i);
            if let Some(len) = plan.copy {
                self.rx_packets += 1;
                return Some(len);
            }
        }
    }

    /// Descriptor gate: `[addr, addr+len)` is granted to this device.
    fn gate(&self, addr: u64, len: u64) -> bool {
        let dev = self.dev;
        crate::iommu::span_granted(addr, len, |p| crate::iommu::granted(&dev, p))
    }

    /// P0.6 stale-buffer test: grant a frame, revoke it, then (1) the
    /// descriptor gate must refuse it and (2) a forced TX descriptor naming
    /// it must be blocked by the IOMMU (fault recorded). Returns faults.
    /// Call only while remapping translates this device.
    pub fn stale_dma_probe(&mut self) -> Result<usize, &'static str> {
        if self.quarantined_tx.is_some() {
            return Err("e1000 TX quarantined");
        }
        let f = mm::alloc_frame().ok_or("OOM allocating e1000 stale probe frame")?;
        if crate::iommu::map_dma(&self.dev, &f, false).is_err() {
            mm::dealloc_frame(f);
            return Err("e1000 stale probe: map_dma failed");
        }
        let was = self.gate(f.addr(), 64);
        if !crate::iommu::unmap_dma(&self.dev, &f) {
            return Err("e1000 stale probe: revocation incomplete (frame leaked)");
        }
        let refused = !self.gate(f.addr(), 64);
        let i = self.tx_next;
        // SAFETY: `i < RING_LEN`; descriptor lies within the owned TX ring frame.
        let cur = unsafe { core::ptr::read_volatile(Self::desc_ptr(&self.tx_ring, i)) };
        if cur[12] & DESC_DD == 0 {
            mm::dealloc_frame(f);
            return Err("e1000 stale probe: TX ring busy");
        }
        let _ = crate::iommu::poll_faults();
        // Bypass the gate: model a buggy/hostile descriptor naming the
        // revoked frame; only the IOMMU stands between it and memory.
        let d = encode_tx_desc(f.addr(), 64);
        // SAFETY: same descriptor bounds as `transmit`.
        unsafe { core::ptr::write_volatile(Self::desc_ptr(&self.tx_ring, i), d) };
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        self.tx_next = ring::next(i);
        self.wr(REG_TDT, self.tx_next as u32);
        let mut faults = 0;
        let mut completed = false;
        for _ in 0..2_000_000u32 {
            faults += crate::iommu::poll_faults_for(&self.dev, f.addr(), false);
            // SAFETY: as above.
            let c = unsafe { core::ptr::read_volatile(Self::desc_ptr(&self.tx_ring, i)) };
            if ring::probe_complete(c[12], faults) {
                completed = true;
                break;
            }
            core::hint::spin_loop();
        }
        // A remapping fault alone is not a descriptor writeback. Do not
        // synthesize DD or recycle the frame on an ambiguous timeout.
        if !completed {
            self.quarantined_tx = Some(f);
            return Err("e1000 stale probe: missing TX completion or fault (TX quarantined)");
        }
        // Point the slot back at its own granted buffer (still marked free).
        let mut t = encode_tx_desc(buf_addr(&self.tx_bufs, i), 0);
        t[12] = DESC_DD;
        // SAFETY: same descriptor bounds.
        unsafe { core::ptr::write_volatile(Self::desc_ptr(&self.tx_ring, i), t) };
        mm::dealloc_frame(f);
        if !was {
            return Err("e1000 stale probe: granted frame not admitted");
        }
        if !refused {
            return Err("e1000 stale probe: gate admitted a revoked frame");
        }
        Ok(faults)
    }

    pub fn link_up(&self) -> bool {
        self.rd(REG_STATUS) & 0x2 != 0
    }
}

#[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
impl E1000 {
    pub fn init(_dev: &PciDevice) -> Result<Self, &'static str> {
        Err("e1000 unavailable on hosted targets")
    }
    pub fn transmit(&mut self, _frame: &[u8]) -> Result<(), &'static str> {
        Err("e1000 unavailable on hosted targets")
    }
    pub fn tx_ready(&self) -> bool {
        false
    }
    pub fn receive(&mut self, _out: &mut [u8]) -> Option<usize> {
        None
    }
    pub fn link_up(&self) -> bool {
        false
    }

    pub fn stale_dma_probe(&mut self) -> Result<usize, &'static str> {
        Err("e1000 unsupported on this target")
    }
}

impl E1000 {
    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }
    pub fn tx_packets(&self) -> u64 {
        self.tx_packets
    }
    pub fn rx_packets(&self) -> u64 {
        self.rx_packets
    }
}

#[cfg(test)]
mod tests {
    use super::ring::RX_EOP;
    use super::*;

    #[test]
    fn stale_tx_requires_writeback_and_fault() {
        for status in 0..=u8::MAX {
            for faults in [0, 1, 255, usize::MAX] {
                assert_eq!(ring::probe_complete(status, faults), status % 2 == 1 && faults != 0);
            }
        }
        assert!(!ring::probe_complete(encode_tx_desc(4096, 64)[12], 1));
    }

    #[test]
    fn tx_desc_layout() {
        let d = encode_tx_desc(0x1122_3344_5566_7788, 60);
        assert_eq!(&d[..8], &0x1122_3344_5566_7788u64.to_le_bytes());
        assert_eq!(u16::from_le_bytes([d[8], d[9]]), 60);
        assert_eq!(d[11], 0b1011);
    }

    #[test]
    fn rx_desc_decode() {
        let mut d = [0u8; 16];
        assert_eq!(decode_rx_desc(&d), None);
        d[8..10].copy_from_slice(&64u16.to_le_bytes());
        d[12] = DESC_DD | RX_EOP;
        assert_eq!(decode_rx_desc(&d), Some(Ok(64)));
        d[13] = 1;
        assert_eq!(decode_rx_desc(&d), Some(Err(())));
        d[13] = 0;
        d[8..10].copy_from_slice(&4000u16.to_le_bytes());
        assert_eq!(decode_rx_desc(&d), Some(Err(())));
        d[8..10].copy_from_slice(&64u16.to_le_bytes());
        d[12] = DESC_DD;
        assert_eq!(decode_rx_desc(&d), Some(Err(())));
    }
}
