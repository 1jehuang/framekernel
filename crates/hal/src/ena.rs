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
    /// Informational copy of BAR0. Never used for MMIO: mutating it cannot
    /// redirect device register writes.
    pub bar0: u64,
    /// Private MMIO base captured by `probe`. Safe callers cannot construct an
    /// `EnaInfo` or change this field, so every MMIO access goes to a probed BAR.
    mmio: u64,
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
        mmio: dev.bar0,
        version_major: ((ver >> 8) & 0xff) as u8,
        version_minor: (ver & 0xff) as u8,
        controller_version: ctrl_ver,
        caps,
    })
}

/// Reset the controller and program the AQ/ACQ base addresses. Private: the
/// addresses must name HAL-owned DMA frames (see `EnaAdminQueues`).
fn program_admin_queues(info: &EnaInfo, aq_phys: u64, acq_phys: u64) -> Result<(), &'static str> {
    // Trigger device reset (bit 0 of DEV_CTL) and wait for DEV_STS bit 0 (ready) to clear.
    mmio_write32(info.mmio, ENA_REG_DEV_CTL, 1);
    for _ in 0..100_000 {
        if (mmio_read32(info.mmio, ENA_REG_DEV_STS) & 1) == 0 {
            break;
        }
        core::hint::spin_loop();
    }
    mmio_write32(info.mmio, ENA_REG_DEV_CTL, 0);

    mmio_write32(info.mmio, ENA_REG_AQ_BASE_LO, aq_phys as u32);
    mmio_write32(info.mmio, ENA_REG_AQ_BASE_HI, (aq_phys >> 32) as u32);
    mmio_write32(info.mmio, ENA_REG_AQ_CAPS, ENA_AQ_CAPS);

    mmio_write32(info.mmio, ENA_REG_ACQ_BASE_LO, acq_phys as u32);
    mmio_write32(info.mmio, ENA_REG_ACQ_BASE_HI, (acq_phys >> 32) as u32);
    mmio_write32(info.mmio, ENA_REG_ACQ_CAPS, ENA_AQ_CAPS);

    Ok(())
}

/// Admin queue depth (entries) and entry size (bytes).
pub const ENA_AQ_DEPTH: usize = 32;
pub const ENA_AQ_ENTRY_SIZE: usize = 64;
const ENA_AQ_CAPS: u32 = ((ENA_AQ_ENTRY_SIZE as u32) << 16) | ENA_AQ_DEPTH as u32;
/// Depth used for the HAL-created TX/RX I/O queues (16-byte entries, one 4 KiB frame).
pub const ENA_IO_QUEUE_DEPTH: u16 = 64;

/// Byte offset of admin slot `tail` inside the 4 KiB admin-queue frame.
/// Always `< 4096 - 64`-bounded and 64-byte aligned (proved below).
#[inline]
pub const fn admin_slot_offset(tail: u16) -> usize {
    ((tail as usize) & (ENA_AQ_DEPTH - 1)) * ENA_AQ_ENTRY_SIZE
}

/// Size of the BAR0 window the HAL will write doorbells into.
pub const ENA_DOORBELL_WINDOW: usize = 0x4000;

/// Admission for a doorbell register offset: 4-byte aligned, inside the
/// doorbell window and not one of the control registers below `0x1000`
/// (except the admin-queue doorbell, which the HAL rings itself).
#[inline]
pub const fn doorbell_offset_admitted(offset: usize) -> bool {
    offset.is_multiple_of(4) && offset >= 0x1000 && offset <= ENA_DOORBELL_WINDOW - 4
}

/// A 4 KiB DMA frame permanently owned by an ENA queue. Not `Clone`/`Copy` and
/// never exposed, so safe code cannot alias it or hand it to another owner.
/// Frames are intentionally never returned to the allocator: there is no
/// device-quiesce/reset-completion proof yet, so freeing could let the device
/// DMA into memory reissued to another tenant (P0.6).
#[derive(Debug)]
struct DmaFrame(crate::mm::PhysFrame);

impl DmaFrame {
    fn alloc() -> Result<Self, &'static str> {
        let f = crate::mm::alloc_frame().ok_or("OOM allocating ENA DMA frame")?;
        crate::mm::zero_frame(f);
        Ok(Self(f))
    }
    #[inline]
    fn phys(&self) -> u64 {
        self.0.addr
    }
}

/// Owned ENA admin queue pair plus the I/O queue frames it has created.
/// The only way to submit admin commands; every device-visible address it
/// programs is a HAL-allocated `DmaFrame`.
pub struct EnaAdminQueues {
    info: EnaInfo,
    aq: DmaFrame,
    _acq: DmaFrame,
    tail: u16,
    io_frames: [Option<DmaFrame>; 4],
}

impl EnaAdminQueues {
    /// Allocate AQ/ACQ frames, reset the device and program the admin queues.
    pub fn init(info: &EnaInfo) -> Result<Self, &'static str> {
        let aq = DmaFrame::alloc()?;
        let acq = DmaFrame::alloc()?;
        program_admin_queues(info, aq.phys(), acq.phys())?;
        Ok(Self {
            info: *info,
            aq,
            _acq: acq,
            tail: 0,
            io_frames: [None, None, None, None],
        })
    }

    fn submit(&mut self, cmd: EnaAdminCmd) {
        let off = admin_slot_offset(self.tail);
        #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
        {
            let dst = (self.aq.phys() as usize + off) as *mut EnaAdminCmd;
            // SAFETY: `self.aq` is a HAL-owned, identity-mapped 4 KiB frame that no
            // other owner can name; `admin_slot_offset` is 64-aligned and
            // `off + 64 <= 4096` (prove_ena_admin_slot_in_frame).
            unsafe { core::ptr::write_volatile(dst, cmd) };
            self.tail = self.tail.wrapping_add(1);
            mmio_write32(self.info.mmio, ENA_REGS_AQ_DB_OFF, self.tail as u32);
        }
        #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
        {
            let _ = (off, cmd, self.aq.phys());
            self.tail = self.tail.wrapping_add(1);
        }
    }

    /// Create TX (SQ/CQ 0) and RX (SQ/CQ 1) I/O queues over freshly allocated
    /// HAL-owned frames. Fails without submitting if called twice.
    pub fn create_io_queues(&mut self) -> Result<(), &'static str> {
        if self.io_frames.iter().any(Option::is_some) {
            return Err("ENA I/O queues already created");
        }
        let tx_cq = DmaFrame::alloc()?;
        let tx_sq = DmaFrame::alloc()?;
        let rx_cq = DmaFrame::alloc()?;
        let rx_sq = DmaFrame::alloc()?;
        let d = ENA_IO_QUEUE_DEPTH;
        self.submit(EnaAdminCmd::create_cq(1, tx_cq.phys(), d, 4));
        self.submit(EnaAdminCmd::create_sq(2, tx_sq.phys(), d, 0, true));
        self.submit(EnaAdminCmd::create_cq(3, rx_cq.phys(), d, 4));
        self.submit(EnaAdminCmd::create_sq(4, rx_sq.phys(), d, 1, false));
        self.io_frames = [Some(tx_cq), Some(tx_sq), Some(rx_cq), Some(rx_sq)];
        Ok(())
    }

    /// Number of admin commands submitted so far.
    pub fn submitted(&self) -> u16 {
        self.tail
    }

    pub fn info(&self) -> &EnaInfo {
        &self.info
    }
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

/// ENA I/O queue doorbell state. Fields are private: the MMIO base comes from a
/// probed `EnaInfo` and the doorbell offset/depth are admitted at construction.
pub struct EnaIoRing {
    mmio: u64,
    doorbell_offset: usize,
    tail: u16,
    depth: u16,
}

impl EnaIoRing {
    /// Returns `None` for a zero depth or an unadmitted doorbell offset.
    pub const fn new(info: &EnaInfo, doorbell_offset: usize, depth: u16) -> Option<Self> {
        if depth == 0 || !doorbell_offset_admitted(doorbell_offset) {
            return None;
        }
        Some(Self {
            mmio: info.mmio,
            doorbell_offset,
            tail: 0,
            depth,
        })
    }

    #[inline]
    pub const fn tail(&self) -> u16 {
        self.tail
    }

    /// Ring the ENA hardware doorbell after enqueuing a TX/RX descriptor.
    #[inline]
    pub fn ring_doorbell(&mut self) {
        self.tail = next_tail(self.tail, self.depth);
        mmio_write32(self.mmio, self.doorbell_offset, self.tail as u32);
    }
}

/// Next ring tail. `depth` is nonzero by `EnaIoRing::new`; returns 0 otherwise
/// instead of dividing by zero.
#[inline]
pub const fn next_tail(tail: u16, depth: u16) -> u16 {
    if depth == 0 {
        return 0;
    }
    (((tail as u32) + 1) % depth as u32) as u16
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

/// Ring an ENA TX/RX submission queue doorbell at an admitted `doorbell_offset`.
#[inline]
pub fn ring_doorbell(
    info: &EnaInfo,
    doorbell_offset: usize,
    tail: u16,
) -> Result<(), &'static str> {
    if !doorbell_offset_admitted(doorbell_offset) {
        return Err("ENA doorbell offset outside admitted window");
    }
    mmio_write32(info.mmio, doorbell_offset, tail as u32);
    Ok(())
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

    fn fake_info() -> EnaInfo {
        EnaInfo {
            bar0: 0,
            mmio: 0,
            version_major: 0,
            version_minor: 0,
            controller_version: 0,
            caps: 0,
        }
    }

    #[test]
    fn doorbell_admission_rejects_control_registers_and_out_of_window() {
        let info = fake_info();
        for bad in [
            0,
            0x28,
            0x54,
            0xfff,
            0x1001,
            ENA_DOORBELL_WINDOW,
            usize::MAX,
        ] {
            assert!(!doorbell_offset_admitted(bad));
            assert!(ring_doorbell(&info, bad, 1).is_err());
            assert!(EnaIoRing::new(&info, bad, 64).is_none());
        }
        assert!(EnaIoRing::new(&info, 0x1000, 0).is_none());
        assert!(doorbell_offset_admitted(0x1000));
    }

    #[test]
    fn admin_slot_offsets_stay_in_frame() {
        for t in 0..=u16::MAX {
            let o = admin_slot_offset(t);
            assert!(o + ENA_AQ_ENTRY_SIZE <= 4096 && o % 64 == 0);
        }
        assert_eq!(next_tail(63, 64), 0);
        assert_eq!(next_tail(5, 0), 0);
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

#[cfg(kani)]
mod proofs {
    use super::*;

    /// @proves_module:ena
    /// Every admin slot written by `EnaAdminQueues::submit` lies inside the
    /// owned 4 KiB AQ frame and is 64-byte aligned.
    #[kani::proof]
    fn prove_ena_admin_slot_in_frame() {
        let tail: u16 = kani::any();
        let off = admin_slot_offset(tail);
        assert!(off % ENA_AQ_ENTRY_SIZE == 0);
        assert!(off + core::mem::size_of::<EnaAdminCmd>() <= 4096);
    }

    /// @proves_module:ena
    /// Production doorbell admission: any admitted offset is a 4-byte register
    /// fully inside the doorbell window and outside the control registers, and
    /// `ring_doorbell`/`EnaIoRing::new` reject everything else before MMIO.
    #[kani::proof]
    fn prove_ena_doorbell_admission() {
        let off: usize = kani::any();
        let depth: u16 = kani::any();
        let info = EnaInfo {
            bar0: kani::any(),
            mmio: 0,
            version_major: 0,
            version_minor: 0,
            controller_version: 0,
            caps: 0,
        };
        if doorbell_offset_admitted(off) {
            assert!(off >= 0x1000 && off % 4 == 0 && off + 4 <= ENA_DOORBELL_WINDOW);
        } else {
            assert!(ring_doorbell(&info, off, 0).is_err());
            assert!(EnaIoRing::new(&info, off, depth).is_none());
        }
        if depth == 0 {
            assert!(EnaIoRing::new(&info, off, depth).is_none());
        }
    }

    /// @proves_module:ena
    /// `next_tail` never divides by zero and stays below a nonzero depth.
    #[kani::proof]
    fn prove_ena_next_tail_bounded() {
        let tail: u16 = kani::any();
        let depth: u16 = kani::any();
        let n = next_tail(tail, depth);
        if depth == 0 {
            assert!(n == 0);
        } else {
            assert!(n < depth);
        }
    }
}
