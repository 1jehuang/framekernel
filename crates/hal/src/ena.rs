//! AWS Elastic Network Adapter (ENA) bare-metal PCIe driver (`crates/hal`).
//!
//! Targets Amazon Nitro `.metal` ENA NICs (PCI vendor `0x1d0f`, devices `0xec20`/`0xec21`).
//!
//! Layouts and register offsets follow the upstream Linux `ena_com` definitions
//! (`ena_regs_defs.h`, `ena_admin_defs.h`, `ena_eth_io_defs.h`):
//!
//! * BAR0 register probing with readless MMIO reads (the device DMAs register values
//!   into a host response buffer, which Nitro uses by default).
//! * Device reset, Admin Queue / Admin Completion Queue / AENQ setup.
//! * `GET_FEATURE(DEVICE_ATTRIBUTES)` for the MAC, `SET_FEATURE(MTU)`.
//! * One host-placement TX queue and one RX queue (`CREATE_CQ` + `CREATE_SQ`), polled
//!   (no MSI-X), with real descriptor DMA: frames are copied into driver-owned DMA
//!   buffers, posted via 16-byte SQ descriptors with phase bits, and reclaimed from
//!   completion queues by phase.
//!
//! All descriptor encoding and ring cursor/phase logic is pure and host-tested below,
//! including a simulated device that consumes and completes descriptors across wraps.

#![cfg_attr(
    not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))),
    allow(dead_code, unused_imports)
)]

use crate::mm::PhysFrame;
use crate::pci::PciDevice;

/// Amazon Web Services PCI Vendor ID.
pub const AWS_VENDOR_ID: u16 = 0x1d0f;
/// AWS ENA PF / VF PCI Device IDs.
pub const ENA_DEV_PF: u16 = 0xec20;
pub const ENA_DEV_VF: u16 = 0xec21;

// ENA MMIO register offsets (BAR0), from `ena_regs_defs.h`.
pub const REG_VERSION: usize = 0x00;
pub const REG_CONTROLLER_VERSION: usize = 0x04;
pub const REG_CAPS: usize = 0x08;
pub const REG_AQ_BASE_LO: usize = 0x10;
pub const REG_AQ_BASE_HI: usize = 0x14;
pub const REG_AQ_CAPS: usize = 0x18;
pub const REG_ACQ_BASE_LO: usize = 0x20;
pub const REG_ACQ_BASE_HI: usize = 0x24;
pub const REG_ACQ_CAPS: usize = 0x28;
pub const REG_AQ_DB: usize = 0x2c;
pub const REG_AENQ_CAPS: usize = 0x34;
pub const REG_AENQ_BASE_LO: usize = 0x38;
pub const REG_AENQ_BASE_HI: usize = 0x3c;
pub const REG_AENQ_HEAD_DB: usize = 0x40;
pub const REG_INTR_MASK: usize = 0x4c;
pub const REG_DEV_CTL: usize = 0x54;
pub const REG_DEV_STS: usize = 0x58;
pub const REG_MMIO_REG_READ: usize = 0x5c;
pub const REG_MMIO_RESP_LO: usize = 0x60;
pub const REG_MMIO_RESP_HI: usize = 0x64;

pub const DEV_STS_READY: u32 = 1 << 0;
pub const DEV_STS_RESET_IN_PROGRESS: u32 = 1 << 3;
pub const DEV_CTL_RESET: u32 = 1 << 0;
/// `ENA_REGS_RESET_NORMAL` reset reason placed in DEV_CTL[31:28].
const RESET_REASON_NORMAL: u32 = 0;

/// Admin queue opcodes (`enum ena_admin_aq_opcode`).
pub const ADMIN_CREATE_SQ: u8 = 1;
pub const ADMIN_DESTROY_SQ: u8 = 2;
pub const ADMIN_CREATE_CQ: u8 = 3;
pub const ADMIN_DESTROY_CQ: u8 = 4;
pub const ADMIN_GET_FEATURE: u8 = 8;
pub const ADMIN_SET_FEATURE: u8 = 9;

/// Feature IDs (`enum ena_admin_aq_feature_id`).
pub const FEATURE_DEVICE_ATTRIBUTES: u8 = 1;
pub const FEATURE_MTU: u8 = 14;
pub const FEATURE_LLQ: u8 = 4;
pub const FEATURE_HW_HINTS: u8 = 3;
pub const FEATURE_STATELESS_OFFLOAD: u8 = 11;
pub const FEATURE_RSS_IND_TABLE: u8 = 12;
pub const FEATURE_MAX_QUEUES_EXT: u8 = 7;
pub const FEATURE_AENQ_CONFIG: u8 = 26;
pub const FEATURE_HOST_ATTR_CONFIG: u8 = 28;

/// Diagnostics for bring-up on real hardware: the last failed admin command as
/// `opcode << 24 | status << 16 | feature_id << 8`, and the device's
/// `supported_features` bitmap from DEVICE_ATTRIBUTES.
static LAST_ADMIN_FAILURE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static DEV_SUPPORTED_FEATURES: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);

/// Per-attempt CREATE_CQ diagnostics: `irq << 28 | vector << 24 | status << 16 | ext`.
static CQ_ATTEMPTS: [core::sync::atomic::AtomicU32; 8] =
    [const { core::sync::atomic::AtomicU32::new(0) }; 8];
static CQ_ATTEMPT_N: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static MSIX_TABLE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Failed CREATE_CQ attempts as `(irq << 4 | vector, status, extended_status)`, the
/// count, and the MSI-X table size (0 = no MSI-X capability).
pub fn cq_attempts() -> ([(u8, u8, u16); 8], usize, u32) {
    let mut out = [(0, 0, 0); 8];
    let n = CQ_ATTEMPT_N
        .load(core::sync::atomic::Ordering::Relaxed)
        .min(8);
    for (i, o) in out.iter_mut().enumerate().take(n) {
        let v = CQ_ATTEMPTS[i].load(core::sync::atomic::Ordering::Relaxed);
        *o = ((v >> 24) as u8, (v >> 16) as u8, v as u16);
    }
    (
        out,
        n,
        MSIX_TABLE.load(core::sync::atomic::Ordering::Relaxed),
    )
}

/// Bring-up words: [0] AENQ_CONFIG status, [1] HOST_ATTR status, [2] MAX_QUEUES_EXT
/// status, [3..11] MAX_QUEUES_EXT response dwords 8..40.
static BRINGUP: [core::sync::atomic::AtomicU32; 12] =
    [const { core::sync::atomic::AtomicU32::new(0xdead) }; 12];

/// Snapshot of ENA bring-up diagnostic words (see `BRINGUP`).
pub fn bringup_diag() -> [u32; 12] {
    core::array::from_fn(|i| BRINGUP[i].load(core::sync::atomic::Ordering::Relaxed))
}

/// `(opcode, status, feature_id)` of the last failed ENA admin command, if any.
pub fn last_admin_failure() -> Option<(u8, u8, u8)> {
    let v = LAST_ADMIN_FAILURE.load(core::sync::atomic::Ordering::Relaxed);
    (v != 0).then_some(((v >> 24) as u8, (v >> 16) as u8, (v >> 8) as u8))
}

/// ENA DEVICE_ATTRIBUTES `supported_features` bitmap (0 until read).
pub fn supported_features() -> u32 {
    DEV_SUPPORTED_FEATURES.load(core::sync::atomic::Ordering::Relaxed)
}
pub const AENQ_DEPTH: u16 = 16;

// Ring/doorbell geometry: Verus-proved for every counter and offset
// (root `crates/hal/verus/ena_slots.rs`).
#[path = "ena_slots.rs"]
mod slots;
pub use slots::{
    ADMIN_ENTRY_SIZE, ADMIN_QUEUE_DEPTH, BUF_SIZE, ENA_DOORBELL_WINDOW, ENA_RING_DEPTH,
    RX_CDESC_SIZE, RX_DESC_SIZE, TX_CDESC_SIZE, TX_DESC_SIZE, admin_slot_offset,
    doorbell_offset_admitted, io_slot_offset, owned_bit, rx_accept, tx_accept,
};
use slots::{BUF_FRAMES, BUFS_PER_FRAME};

/// RX/TX completions rejected because their device-written `req_id` named a
/// slot the device did not own (out of ring, never posted, or already completed).
pub static ENA_STRAY_CDESCS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Mark in-ring slot `slot` as owned by the device.
fn own_set(map: &mut [u64; ENA_RING_DEPTH / 64], slot: usize) {
    if slot < ENA_RING_DEPTH {
        let (w, b) = slots::owned_bit(slot);
        map[w] |= b;
    }
}

/// Whether in-ring slot `slot` is owned by the device.
fn own_test(map: &[u64; ENA_RING_DEPTH / 64], slot: usize) -> bool {
    slot < ENA_RING_DEPTH && {
        let (w, b) = slots::owned_bit(slot);
        map[w] & b != 0
    }
}

/// Consume a device-written completion `req_id`: true (and ownership returns
/// to the driver) only if it names an in-ring slot the device owns, so each
/// posting completes at most once.
fn own_take(map: &mut [u64; ENA_RING_DEPTH / 64], id: u16) -> bool {
    let ok = slots::tx_accept(id, own_test(map, id as usize));
    if ok {
        let (w, b) = slots::owned_bit(id as usize);
        map[w] &= !b;
    }
    ok
}

pub const ENA_MTU: u32 = 1500;

const DIRECTION_TX: u8 = 1;
const DIRECTION_RX: u8 = 2;
const PLACEMENT_HOST: u8 = 1;
const COMPLETION_POLICY_DESC: u8 = 0;

// TX descriptor bits (`ena_eth_io_tx_desc`).
const TX_LEN_REQ_ID_HI_SHIFT: u32 = 16;
const TX_LEN_PHASE: u32 = 1 << 24;
const TX_LEN_FIRST: u32 = 1 << 26;
const TX_LEN_LAST: u32 = 1 << 27;
const TX_LEN_COMP_REQ: u32 = 1 << 28;
const TX_META_REQ_ID_LO_SHIFT: u32 = 22;
// RX descriptor ctrl bits (`ena_eth_io_rx_desc`).
const RX_CTRL_PHASE: u8 = 1 << 0;
const RX_CTRL_FIRST: u8 = 1 << 2;
const RX_CTRL_LAST: u8 = 1 << 3;
const RX_CTRL_COMP_REQ: u8 = 1 << 4;
// RX completion status bits (`ena_eth_io_rx_cdesc_base`).
const RX_CDESC_PHASE: u32 = 1 << 24;
const RX_CDESC_FIRST: u32 = 1 << 26;
const RX_CDESC_LAST: u32 = 1 << 27;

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

/// Free-running u16 ring cursor (SQ tail or CQ head) with ENA phase semantics:
/// phase starts at 1 and flips each time the counter wraps past `depth`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingCursor {
    pub counter: u16,
    pub depth: u16,
}

impl RingCursor {
    /// `depth` must be a power of two no larger than 32768.
    pub const fn new(depth: u16) -> Self {
        Self { counter: 0, depth }
    }
    #[inline]
    pub const fn slot(&self) -> usize {
        (self.counter & (self.depth - 1)) as usize
    }
    #[inline]
    pub const fn phase(&self) -> bool {
        (self.counter / self.depth) & 1 == 0
    }
    #[inline]
    pub fn advance(&mut self) {
        self.counter = self.counter.wrapping_add(1);
    }
}

/// Encode an `ena_common_mem_addr` (u32 low, u16 high, u16 reserved) at `out[off..off+8]`.
#[inline]
fn put_mem_addr(out: &mut [u8], off: usize, addr: u64) {
    out[off..off + 4].copy_from_slice(&(addr as u32).to_le_bytes());
    out[off + 4..off + 6].copy_from_slice(&((addr >> 32) as u16).to_le_bytes());
    out[off + 6..off + 8].copy_from_slice(&[0, 0]);
}

#[inline]
fn get_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline]
fn get_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// Encode a host-placement TX descriptor (single buffer, first+last, completion requested).
pub fn encode_tx_desc(addr: u64, len: u16, req_id: u16, phase: bool) -> [u8; TX_DESC_SIZE] {
    let len_ctrl = len as u32
        | (((req_id as u32) >> 10) & 0x3f) << TX_LEN_REQ_ID_HI_SHIFT
        | TX_LEN_FIRST
        | TX_LEN_LAST
        | TX_LEN_COMP_REQ
        | if phase { TX_LEN_PHASE } else { 0 };
    let meta_ctrl = ((req_id as u32) & 0x3ff) << TX_META_REQ_ID_LO_SHIFT;
    // buff_addr_hi_hdr_sz: addr bits [47:32] in [15:0], header_length (0 in host mode) in [31:24].
    let hi = ((addr >> 32) as u32) & 0xffff;
    let mut d = [0u8; TX_DESC_SIZE];
    d[0..4].copy_from_slice(&len_ctrl.to_le_bytes());
    d[4..8].copy_from_slice(&meta_ctrl.to_le_bytes());
    d[8..12].copy_from_slice(&(addr as u32).to_le_bytes());
    d[12..16].copy_from_slice(&hi.to_le_bytes());
    d
}

/// Decode a TX completion (`ena_eth_io_tx_cdesc`): `Some(req_id)` once its phase matches.
pub fn decode_tx_cdesc(c: &[u8; TX_CDESC_SIZE], phase: bool) -> Option<u16> {
    if ((c[3] & 1) != 0) != phase {
        return None;
    }
    Some(get_u16(c, 0))
}

/// Limit one reap to one ring, including stale IDs. Otherwise a stream of
/// phase-matching stray completions can prevent the probe timeout forever.
fn reap_tx_batch(
    head: &mut RingCursor,
    owned: &mut [u64; ENA_RING_DEPTH / 64],
    inflight: &mut usize,
    mut read: impl FnMut(usize) -> [u8; TX_CDESC_SIZE],
) -> bool {
    let mut remaining = ENA_RING_DEPTH;
    let mut reaped = false;
    while let Some(next) = slots::tx_poll_budget(remaining, *inflight) {
        remaining = next;
        let c = read(io_slot_offset(head.counter, TX_CDESC_SIZE));
        let Some(id) = decode_tx_cdesc(&c, head.phase()) else {
            break;
        };
        head.advance();
        reaped = true;
        if own_take(owned, id) {
            *inflight -= 1;
        } else {
            ENA_STRAY_CDESCS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
    }
    reaped
}

/// SQ positions and request IDs need not coincide. The grant, descriptor
/// address and ownership bit all refer to the selected buffer, not the SQ slot.
fn post_rx_buffer(
    tail: &mut RingCursor,
    owned: &mut [u64; ENA_RING_DEPTH / 64],
    returned: Option<usize>,
    grant: impl FnOnce(usize) -> Option<u64>,
    write: impl FnOnce(usize, &[u8; RX_DESC_SIZE]),
) {
    let slot = tail.slot();
    let Some(id) = slots::rx_select(
        slot,
        own_test(owned, slot),
        returned,
        returned.is_some_and(|id| own_test(owned, id)),
    ) else {
        return;
    };
    let Some(addr) = grant(id) else {
        return;
    };
    let d = encode_rx_desc(addr, BUF_SIZE as u16, id as u16, tail.phase());
    write(slot * RX_DESC_SIZE, &d);
    own_set(owned, id);
    tail.advance();
}

/// Encode an RX buffer descriptor (`ena_eth_io_rx_desc`).
pub fn encode_rx_desc(addr: u64, len: u16, req_id: u16, phase: bool) -> [u8; RX_DESC_SIZE] {
    let mut d = [0u8; RX_DESC_SIZE];
    d[0..2].copy_from_slice(&len.to_le_bytes());
    d[3] = RX_CTRL_FIRST | RX_CTRL_LAST | RX_CTRL_COMP_REQ | if phase { RX_CTRL_PHASE } else { 0 };
    d[4..6].copy_from_slice(&req_id.to_le_bytes());
    d[8..12].copy_from_slice(&(addr as u32).to_le_bytes());
    d[12..14].copy_from_slice(&((addr >> 32) as u16).to_le_bytes());
    d
}

/// Decoded RX completion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxCompletion {
    pub req_id: u16,
    pub len: u16,
    pub first: bool,
    pub last: bool,
}

/// Decode an RX completion (`ena_eth_io_rx_cdesc_base`) once its phase matches.
pub fn decode_rx_cdesc(c: &[u8; RX_CDESC_SIZE], phase: bool) -> Option<RxCompletion> {
    let status = get_u32(c, 0);
    if ((status & RX_CDESC_PHASE) != 0) != phase {
        return None;
    }
    Some(RxCompletion {
        len: get_u16(c, 4),
        req_id: get_u16(c, 6),
        first: status & RX_CDESC_FIRST != 0,
        last: status & RX_CDESC_LAST != 0,
    })
}

/// 64-byte admin queue entry builder.
pub type AdminEntry = [u8; ADMIN_ENTRY_SIZE];

fn admin_common(cmd_id: u16, opcode: u8, phase: bool) -> AdminEntry {
    let mut e = [0u8; ADMIN_ENTRY_SIZE];
    e[0..2].copy_from_slice(&(cmd_id & 0x0fff).to_le_bytes());
    e[2] = opcode;
    e[3] = phase as u8;
    e
}

/// `ena_admin_aq_create_cq_cmd` (polled: interrupt mode disabled).
pub fn admin_create_cq(
    cmd_id: u16,
    phase: bool,
    cq_phys: u64,
    depth: u16,
    entry_size: usize,
) -> AdminEntry {
    let mut e = admin_common(cmd_id, ADMIN_CREATE_CQ, phase);
    e[4] = 0; // cq_caps_1: interrupt_mode_enabled = 0 (see admin_create_cq_irq)
    e[5] = ((entry_size / 4) as u8) & 0x1f;
    e[6..8].copy_from_slice(&depth.to_le_bytes());
    put_mem_addr(&mut e, 12, cq_phys);
    e
}

/// `admin_create_cq` with `interrupt_mode_enabled` and MSI-X vector 0. MSI-X stays
/// disabled in PCI config space, so the device cannot signal; completions are polled.
pub fn admin_create_cq_irq(
    cmd_id: u16,
    phase: bool,
    cq_phys: u64,
    depth: u16,
    entry_size: usize,
    msix_vector: u32,
) -> AdminEntry {
    let mut e = admin_create_cq(cmd_id, phase, cq_phys, depth, entry_size);
    e[4] = 1 << 5;
    e[8..12].copy_from_slice(&msix_vector.to_le_bytes());
    e
}

/// `ena_admin_aq_create_sq_cmd` with host placement and per-descriptor completions.
pub fn admin_create_sq(
    cmd_id: u16,
    phase: bool,
    is_tx: bool,
    cq_idx: u16,
    sq_phys: u64,
    depth: u16,
) -> AdminEntry {
    let mut e = admin_common(cmd_id, ADMIN_CREATE_SQ, phase);
    e[4] = (if is_tx { DIRECTION_TX } else { DIRECTION_RX }) << 5;
    e[6] = PLACEMENT_HOST | (COMPLETION_POLICY_DESC << 4);
    e[7] = 1; // is_physically_contiguous
    e[8..10].copy_from_slice(&cq_idx.to_le_bytes());
    e[10..12].copy_from_slice(&depth.to_le_bytes());
    put_mem_addr(&mut e, 12, sq_phys);
    e
}

/// `ena_admin_get_feat_cmd` for `feature_id` (current values, inline response).
pub fn admin_get_feature(cmd_id: u16, phase: bool, feature_id: u8) -> AdminEntry {
    let mut e = admin_common(cmd_id, ADMIN_GET_FEATURE, phase);
    e[17] = feature_id;
    e
}

/// `ena_admin_set_feat_cmd` for AENQ_CONFIG (enabled event groups).
/// Body is `ena_admin_feature_aenq_desc {supported_groups, enabled_groups}`: the
/// enabled mask goes at byte 24 (Linux trace), masked to the groups Linux enables.
pub fn admin_set_aenq(cmd_id: u16, phase: bool, supported: u32) -> AdminEntry {
    let mut e = admin_common(cmd_id, ADMIN_SET_FEATURE, phase);
    e[17] = FEATURE_AENQ_CONFIG;
    e[24..28].copy_from_slice(&(supported & AENQ_GROUPS_LINUX).to_le_bytes());
    e
}

/// AENQ groups Linux enables: all but REFRESH_CAPABILITIES (bit 5).
pub const AENQ_GROUPS_LINUX: u32 = 0xdf;
pub const FEATURE_RSS_HASH_FUNCTION: u8 = 10;
pub const FEATURE_20: u8 = 20;
pub const FEATURE_HW_TIMESTAMP: u8 = 31;
/// `sizeof(ena_admin_feature_rss_flow_hash_control)`: key_parts, reserved, key[10].
pub const RSS_HASH_CTRL_SIZE: usize = 48;
const AQ_CTRL_DATA_INDIRECT: u8 = 1 << 2;
const RSS_TOEPLITZ: u32 = 1;

/// `GET_FEATURE` with a feature_version (Linux `ena_com_get_feature`).
pub fn admin_get_feature_v(cmd_id: u16, phase: bool, feature_id: u8, ver: u8) -> AdminEntry {
    let mut e = admin_get_feature(cmd_id, phase, feature_id);
    e[18] = ver;
    e
}

fn ctrl_buf(e: &mut AdminEntry, phys: u64, len: u32) {
    e[3] |= AQ_CTRL_DATA_INDIRECT;
    e[4..8].copy_from_slice(&len.to_le_bytes());
    put_mem_addr(e, 8, phys);
}

/// `GET_FEATURE(RSS_HASH_FUNCTION)` reading the key into `key_phys` (Linux
/// `ena_com_get_hash_function` during `ena_com_rss_init`).
pub fn admin_get_rss_hash_fn(cmd_id: u16, phase: bool, key_phys: u64) -> AdminEntry {
    let mut e = admin_get_feature(cmd_id, phase, FEATURE_RSS_HASH_FUNCTION);
    ctrl_buf(&mut e, key_phys, RSS_HASH_CTRL_SIZE as u32);
    e
}

/// `SET_FEATURE(RSS_HASH_FUNCTION)`: Toeplitz, init_val 0xffffffff, key from `key_phys`.
pub fn admin_set_rss_hash_fn(cmd_id: u16, phase: bool, key_phys: u64) -> AdminEntry {
    let mut e = admin_common(cmd_id, ADMIN_SET_FEATURE, phase);
    e[17] = FEATURE_RSS_HASH_FUNCTION;
    ctrl_buf(&mut e, key_phys, RSS_HASH_CTRL_SIZE as u32);
    e[24..28].copy_from_slice(&(1u32 << RSS_TOEPLITZ).to_le_bytes());
    e[28..32].copy_from_slice(&u32::MAX.to_le_bytes());
    e
}

/// `ena_admin_feature_rss_flow_hash_control` with a fixed 40-byte Toeplitz key
/// (the well-known Microsoft RSS verification key; Linux uses a random one).
pub fn encode_rss_hash_ctrl() -> [u8; RSS_HASH_CTRL_SIZE] {
    const KEY: [u8; 40] = [
        0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b, 0x0e, 0xc2, 0x41, 0x67, 0x25, 0x3d, 0x43, 0xa3, 0x8f,
        0xb0, 0xd0, 0xca, 0x2b, 0xcb, 0xae, 0x7b, 0x30, 0xb4, 0x77, 0xcb, 0x2d, 0xa3, 0x80, 0x30,
        0xf2, 0x0c, 0x6a, 0x42, 0xb7, 0x3b, 0xbe, 0xac, 0x01, 0xfa,
    ];
    let mut b = [0u8; RSS_HASH_CTRL_SIZE];
    b[0..4].copy_from_slice(&10u32.to_le_bytes());
    b[8..].copy_from_slice(&KEY);
    b
}

/// `ena_admin_set_feat_cmd` for HOST_ATTR_CONFIG pointing at an `ena_admin_host_info` page.
pub fn admin_set_host_attr(cmd_id: u16, phase: bool, info_phys: u64) -> AdminEntry {
    let mut e = admin_common(cmd_id, ADMIN_SET_FEATURE, phase);
    e[17] = FEATURE_HOST_ATTR_CONFIG;
    put_mem_addr(&mut e, 20, info_phys);
    e
}

/// Fill an `ena_admin_host_info` (os_type Linux, spec 2.0, driver_version as
/// amzn-drivers 2.18.0g: devices gate features on the advertised driver).
/// amzn-drivers 2.18.0 `driver_version`: major | minor << 8 | subminor << 16 | 'g' << 24.
pub const HOST_DRIVER_VERSION: u32 = 2 | 18 << 8 | (b'g' as u32) << 24;
/// `driver_supported_features`: Linux 2.18 advertises bits 1-4 and 6-9. We omit
/// rx_offset (1: device may offset RX data), PHC (8) and debug-area-ext (9), none
/// of which this driver consumes. Kept: interrupt moderation (2), rx buffer
/// mirroring (3), RSS configurable key (4), rx page reuse (6), TX IPv6 csum (7).
pub const HOST_DRIVER_FEATURES: u32 = 1 << 2 | 1 << 3 | 1 << 4 | 1 << 6 | 1 << 7;

pub fn encode_host_info(bdf: u16, num_cpus: u16) -> [u8; 196] {
    let mut h = [0u8; 196];
    h[0..4].copy_from_slice(&1u32.to_le_bytes()); // ENA_ADMIN_OS_LINUX
    h[4..15].copy_from_slice(b"rust-kernel");
    h[132..136].copy_from_slice(&0x0006_0100u32.to_le_bytes()); // os_dist
    h[136..141].copy_from_slice(b"6.1.0");
    h[168..172].copy_from_slice(&0x0006_0100u32.to_le_bytes());
    h[172..176].copy_from_slice(&HOST_DRIVER_VERSION.to_le_bytes());
    h[184..186].copy_from_slice(&0x0200u16.to_le_bytes());
    h[186..188].copy_from_slice(&bdf.to_le_bytes());
    h[188..190].copy_from_slice(&num_cpus.to_le_bytes());
    h[192..196].copy_from_slice(&HOST_DRIVER_FEATURES.to_le_bytes());
    h
}

/// `ena_admin_set_feat_cmd` for MTU.
pub fn admin_set_mtu(cmd_id: u16, phase: bool, mtu: u32) -> AdminEntry {
    let mut e = admin_common(cmd_id, ADMIN_SET_FEATURE, phase);
    e[17] = FEATURE_MTU;
    e[20..24].copy_from_slice(&mtu.to_le_bytes());
    e
}

/// Decoded admin completion (`ena_admin_acq_common_desc` + raw body).
#[derive(Clone, Copy, Debug)]
pub struct AdminCompletion {
    pub cmd_id: u16,
    pub status: u8,
    pub raw: AdminEntry,
}

pub fn decode_acq_entry(e: &AdminEntry, phase: bool) -> Option<AdminCompletion> {
    if ((e[3] & 1) != 0) != phase {
        return None;
    }
    Some(AdminCompletion {
        cmd_id: get_u16(e, 0) & 0x0fff,
        status: e[2],
        raw: *e,
    })
}

/// LLQ (low-latency queue, device-placement TX) geometry this driver supports:
/// inline header, 128 B entries, 2 descriptors before the header (meta + data),
/// multiple descriptors per entry. Linux's default configuration.
pub use slots::LLQ_ENTRY_SIZE;
pub const LLQ_DESCS_BEFORE_HEADER: usize = 2;
pub const LLQ_MAX_HEADER: usize = LLQ_ENTRY_SIZE - LLQ_DESCS_BEFORE_HEADER * TX_DESC_SIZE;
const LLQ_HEADER_INLINE: u16 = 1;
const LLQ_ENTRY_128B: u16 = 1;
const LLQ_DESCS_BEFORE_HEADER_2: u16 = 2;
const LLQ_MULTIPLE_DESCS_PER_ENTRY: u16 = 2;
/// `ena_admin_accel_mode` flags: DISABLE_META_CACHING (0), LIMIT_TX_BURST (1).
const LLQ_ACCEL_FLAGS: u16 = 0b11;
const PLACEMENT_DEV: u8 = 3;
/// ENA device-memory BAR (LLQ descriptor rings), `ENA_MEM_BAR`.
pub const ENA_MEM_BAR: u8 = 2;
/// Device-provided LLQ ring offsets are untrusted: the ring must lie within this
/// prefix of the memory BAR (Linux ENA devices place rings in the first MiBs).
pub use slots::LLQ_BAR_WINDOW;

/// Device LLQ capabilities from `GET_FEATURE(LLQ)` (`ena_admin_feature_llq_desc`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LlqCaps {
    pub max_llq_num: u32,
    pub max_llq_depth: u32,
    pub header_location: u16,
    pub entry_size: u16,
    pub descs_before_header: u16,
    pub stride: u16,
    pub accel_supported: u16,
    pub max_tx_burst_bytes: u16,
}

pub fn parse_llq_caps(c: &AdminCompletion) -> LlqCaps {
    let r = &c.raw;
    LlqCaps {
        max_llq_num: get_u32(r, 8),
        max_llq_depth: get_u32(r, 12),
        header_location: get_u16(r, 16),
        entry_size: get_u16(r, 20),
        descs_before_header: get_u16(r, 24),
        stride: get_u16(r, 28),
        accel_supported: get_u16(r, 36),
        max_tx_burst_bytes: get_u16(r, 38),
    }
}

impl LlqCaps {
    /// True when the device supports this driver's fixed LLQ geometry at `depth`,
    /// with room for at least one entry per doorbell.
    pub fn usable(&self, depth: u16) -> bool {
        self.max_llq_num > 0
            && self.max_llq_depth >= depth as u32
            && self.header_location & LLQ_HEADER_INLINE != 0
            && self.entry_size & LLQ_ENTRY_128B != 0
            && self.descs_before_header & LLQ_DESCS_BEFORE_HEADER_2 != 0
            && self.stride & LLQ_MULTIPLE_DESCS_PER_ENTRY != 0
            && (self.accel_supported & 2 == 0 || self.max_tx_burst_bytes as usize >= LLQ_ENTRY_SIZE)
    }
}

/// `SET_FEATURE(LLQ)` enabling this driver's geometry (Linux `ena_com_set_llq`).
pub fn admin_set_llq(cmd_id: u16, phase: bool, accel_supported: u16) -> AdminEntry {
    let mut e = admin_common(cmd_id, ADMIN_SET_FEATURE, phase);
    e[17] = FEATURE_LLQ;
    e[30..32].copy_from_slice(&LLQ_HEADER_INLINE.to_le_bytes());
    e[34..36].copy_from_slice(&LLQ_ENTRY_128B.to_le_bytes());
    e[38..40].copy_from_slice(&LLQ_DESCS_BEFORE_HEADER_2.to_le_bytes());
    e[42..44].copy_from_slice(&LLQ_MULTIPLE_DESCS_PER_ENTRY.to_le_bytes());
    e[48..50].copy_from_slice(&(LLQ_ACCEL_FLAGS & accel_supported).to_le_bytes());
    e
}

/// `CREATE_SQ` for a TX queue in device (LLQ) placement: no host ring address.
pub fn admin_create_sq_llq(cmd_id: u16, phase: bool, cq_idx: u16, depth: u16) -> AdminEntry {
    let mut e = admin_create_sq(cmd_id, phase, true, cq_idx, 0, depth);
    e[6] = PLACEMENT_DEV | (COMPLETION_POLICY_DESC << 4);
    e
}

/// One LLQ TX entry (Linux `ena_com_prepare_tx` with meta caching disabled):
/// [meta desc][data desc][first `LLQ_MAX_HEADER` frame bytes inline]. Bytes past
/// the inline header are DMA'd from `frame_phys + header_len`.
pub fn encode_llq_tx_entry(
    frame: &[u8],
    frame_phys: u64,
    req_id: u16,
    phase: bool,
) -> [u8; LLQ_ENTRY_SIZE] {
    let mut e = [0u8; LLQ_ENTRY_SIZE];
    let ph = if phase { TX_LEN_PHASE } else { 0 };
    // Meta: META_DESC | EXT_VALID | ETH_META_TYPE | META_STORE | FIRST, no offloads.
    let meta = 1u32 << 23 | 1 << 14 | 1 << 20 | 1 << 21 | TX_LEN_FIRST | ph;
    e[0..4].copy_from_slice(&meta.to_le_bytes());
    let hdr = frame.len().min(LLQ_MAX_HEADER);
    let rest = frame.len() - hdr;
    let addr = if rest > 0 { frame_phys + hdr as u64 } else { 0 };
    let len_ctrl = rest as u32
        | (((req_id as u32) >> 10) & 0x3f) << TX_LEN_REQ_ID_HI_SHIFT
        | TX_LEN_LAST
        | TX_LEN_COMP_REQ
        | ph;
    let meta_ctrl = ((req_id as u32) & 0x3ff) << TX_META_REQ_ID_LO_SHIFT;
    let hi = ((addr >> 32) as u32) & 0xffff | (hdr as u32) << 24;
    e[16..20].copy_from_slice(&len_ctrl.to_le_bytes());
    e[20..24].copy_from_slice(&meta_ctrl.to_le_bytes());
    e[24..28].copy_from_slice(&(addr as u32).to_le_bytes());
    e[28..32].copy_from_slice(&hi.to_le_bytes());
    e[32..32 + hdr].copy_from_slice(&frame[..hdr]);
    e
}

/// `CREATE_SQ` response `llq_descriptors_offset` (device-memory BAR offset).
pub fn parse_create_sq_llq_offset(c: &AdminCompletion) -> u32 {
    get_u32(&c.raw, 16)
}

/// Response fields of `CREATE_SQ`: (sq_idx, sq_doorbell_offset).
pub fn parse_create_sq_resp(c: &AdminCompletion) -> (u16, u32) {
    (get_u16(&c.raw, 8), get_u32(&c.raw, 12))
}

/// Response fields of `CREATE_CQ`: (cq_idx, actual_depth, cq_head_db_register_offset).
pub fn parse_create_cq_resp(c: &AdminCompletion) -> (u16, u16, u32) {
    (get_u16(&c.raw, 8), get_u16(&c.raw, 10), get_u32(&c.raw, 16))
}

/// `cq_interrupt_unmask_register_offset` of a `CREATE_CQ` response
/// (`ena_admin_acq_create_cq_resp_desc`, after `numa_node_register_offset`
/// and `cq_head_db_register_offset`).
pub fn parse_create_cq_unmask(c: &AdminCompletion) -> u32 {
    get_u32(&c.raw, 20)
}

/// `ENA_ETH_IO_INTR_REG_INTR_UNMASK_MASK`: re-arm a CQ's MSI-X after its
/// completions were consumed (no interrupt moderation delays).
pub const INTR_REG_UNMASK: u32 = 1 << 30;

/// MAC address from a `GET_FEATURE(DEVICE_ATTRIBUTES)` response.
pub fn parse_dev_attr_mac(c: &AdminCompletion) -> [u8; 6] {
    let mut m = [0u8; 6];
    m.copy_from_slice(&c.raw[32..38]);
    m
}

/// Probed AWS ENA controller info.
#[derive(Clone, Copy, Debug)]
pub struct EnaInfo {
    // Use one immutable snapshot for MMIO, DMA and interrupt routing.
    pci: PciDevice,
    /// Informational only. Changing this copy never redirects register access.
    pub bar0: u64,
    pub version_major: u8,
    pub version_minor: u8,
    pub controller_version: u32,
    pub caps: u32,
}

#[inline]
fn mmio_read32(base: u64, offset: usize) -> u32 {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    // SAFETY: Caller verified `base` is a valid, identity-mapped ENA BAR0 MMIO region and
    // every offset used by this driver is an aligned register below 0x100.
    unsafe {
        core::ptr::read_volatile(crate::phys::ptr::<u32>((base as usize + offset) as u64))
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = (base, offset);
        0
    }
}

#[inline]
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
/// Copy one LLQ entry into device memory with 64-bit stores (Linux
/// `__iowrite64_copy`), then order it ahead of the doorbell.
fn llq_write_entry(dst: u64, entry: &[u8; LLQ_ENTRY_SIZE]) {
    for (i, w) in entry.chunks_exact(8).enumerate() {
        let v = u64::from_le_bytes([w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]]);
        // SAFETY: `dst` is `llq_base + slot * LLQ_ENTRY_SIZE` with slot < ring depth;
        // init admitted `llq_base` as the device-memory BAR plus a device offset
        // whose whole ring lies inside `LLQ_BAR_WINDOW`, so every 8-byte aligned
        // store lies in the admitted prefix. BAR mapping and size are trusted.
        unsafe { core::ptr::write_volatile(crate::phys::ptr::<u64>(dst + 8 * i as u64), v) };
    }
    // SAFETY: `sfence` has no memory-safety preconditions; it drains the stores
    // above (possibly write-combined) before the doorbell write.
    unsafe { core::arch::asm!("sfence", options(nostack, preserves_flags)) };
}

fn mmio_write32(base: u64, offset: usize, val: u32) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    // SAFETY: Same BAR0/offset invariant as `mmio_read32`.
    unsafe {
        core::ptr::write_volatile(
            crate::phys::ptr::<u32>((base as usize + offset) as u64),
            val,
        )
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    let _ = (base, offset, val);
}

impl EnaInfo {
    pub fn pci(&self) -> &PciDevice {
        &self.pci
    }
}

fn endpoint_present(dev: &PciDevice) -> bool {
    endpoint_with(dev, crate::pci::read_config, crate::pci::bar_base)
}

fn endpoint_with(
    dev: &PciDevice,
    mut read: impl FnMut(u8, u8, u8, u8) -> u32,
    bar: impl FnOnce(&PciDevice, u8) -> Option<u64>,
) -> bool {
    // Reject out-of-range BDF components before mechanism #1 masks them.
    if !dev.is_aws_ena() || dev.bar0 == 0 || dev.dev >= 32 || dev.func >= 8 {
        return false;
    }
    let mut cfg = |reg| read(dev.bus, dev.dev, dev.func, reg);
    let command = cfg(4);
    slots::endpoint_matches(
        (dev.device_id as u32) << 16 | dev.vendor_id as u32,
        cfg(0),
        (dev.class as u32) << 16 | (dev.subclass as u32) << 8 | dev.prog_if as u32,
        cfg(8) >> 8,
        cfg(12) & 0x007f_0000 == 0,
        command != u32::MAX && command & 2 != 0,
        dev.bar0,
        bar(dev, 0),
    )
}

/// Probe only after matching the caller's record against live configuration.
pub fn probe(dev: &PciDevice) -> Option<EnaInfo> {
    if !endpoint_present(dev) {
        return None;
    }
    let ver = mmio_read32(dev.bar0, REG_VERSION);
    let ctrl_ver = mmio_read32(dev.bar0, REG_CONTROLLER_VERSION);
    let caps = mmio_read32(dev.bar0, REG_CAPS);
    Some(EnaInfo {
        pci: *dev,
        bar0: dev.bar0,
        version_major: ((ver >> 8) & 0xff) as u8,
        version_minor: (ver & 0xff) as u8,
        controller_version: ctrl_ver,
        caps,
    })
}

#[inline]
fn buf_addr(frames: &[PhysFrame; BUF_FRAMES], i: usize) -> u64 {
    frames[i / BUFS_PER_FRAME].addr() + ((i % BUFS_PER_FRAME) * BUF_SIZE) as u64
}

impl<F: FnMut() -> u32> slots::StatusSource for F {
    fn sample(&mut self) -> u32 {
        self()
    }
}

fn poll_status(
    mut read: impl FnMut() -> u32,
    mask: u32,
    set: bool,
    limit: u32,
) -> Result<(), &'static str> {
    match slots::poll(&mut read, mask, set, limit) {
        None => Err("ENA device status unavailable"),
        Some(true) => Ok(()),
        Some(false) => Err("ENA device status timeout"),
    }
}

// Always deassert reset, even when its start could not be observed.
fn reset_sequence<T>(
    dev: &mut T,
    mut drive: impl FnMut(&mut T, u32),
    mut read: impl FnMut(&mut T) -> u32,
    limit: u32,
) -> Result<(), &'static str> {
    drive(dev, DEV_CTL_RESET | (RESET_REASON_NORMAL << 28));
    let started = poll_status(|| read(dev), DEV_STS_RESET_IN_PROGRESS, true, limit);
    drive(dev, 0);
    started?;
    poll_status(|| read(dev), DEV_STS_RESET_IN_PROGRESS, false, limit)
}

// One external ENA is supported per boot. Even a failed IOMMU attach or
// partial queue setup may leave device-visible state. `Drop` reclaims DMA
// frames only after a reset ack, but re-admission is still not offered.
struct InitAdmission(core::sync::atomic::AtomicBool);

impl InitAdmission {
    const fn new() -> Self {
        Self(core::sync::atomic::AtomicBool::new(false))
    }

    fn run<T>(&self, setup: impl FnOnce() -> Result<T, &'static str>) -> Result<T, &'static str> {
        use core::sync::atomic::Ordering;
        self.0
            .compare_exchange(false, true, Ordering::Relaxed, Ordering::Relaxed)
            .map_err(|_| "ENA initialization already attempted this boot")?;
        setup()
    }
}

/// Only the IOMMU decides whether a compatibility-format interrupt is allowed.
/// Never enable bus mastering or publish queues after it refuses a route.
#[cfg(any(
    test,
    all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))
))]
fn with_interrupt_route<T>(
    route: Result<(u32, u32), &'static str>,
    setup: impl FnOnce(u32, u32) -> Result<T, &'static str>,
) -> Result<T, &'static str> {
    let (address, data) = route?;
    setup(address, data)
}

static INIT_ADMISSION: InitAdmission = InitAdmission::new();

// No addresses have been published to the NIC before this batch succeeds.
// On failure return only the initialized prefix through the revocation gate.
fn stage_queues<T, E, const N: usize>(
    empty: impl Fn() -> T,
    mut alloc: impl FnMut() -> Result<T, E>,
    mut revoke: impl FnMut(T),
) -> Result<([T; N], [T; N], [T; 8]), E> {
    let mut tx = core::array::from_fn(|_| empty());
    let mut rx = core::array::from_fn(|_| empty());
    let mut rings = core::array::from_fn(|_| empty());
    let mut filled = 0;
    let mut failure = None;
    for slot in tx.iter_mut().chain(&mut rx).chain(&mut rings) {
        match alloc() {
            Ok(frame) => {
                *slot = frame;
                filled += 1;
            }
            Err(err) => {
                failure = Some(err);
                break;
            }
        }
    }
    if let Some(err) = failure {
        for frame in tx.into_iter().chain(rx).chain(rings).take(filled) {
            revoke(frame);
        }
        return Err(err);
    }
    Ok((tx, rx, rings))
}

// Register each admin payload before its first submission. The RSS GET
// destination must never alias SET input, even if GET times out.
struct AuxPages<T> {
    host: Option<T>,
    rss_get: Option<T>,
    rss_set: Option<T>,
    probe: Option<T>,
}

impl<T> AuxPages<T> {
    fn empty() -> Self {
        Self {
            host: None,
            rss_get: None,
            rss_set: None,
            probe: None,
        }
    }

    // Failed revocation, missing evidence or an undrained descriptor occupies the sole probe
    // slot until reset. Never allocate a second frame over an unresolved one.
    fn begin_probe(&mut self, alloc: impl FnOnce() -> Option<T>) -> Result<&T, &'static str> {
        if self.probe.is_some() {
            return Err("ENA stale probe: previous frame retained until reset");
        }
        Ok(self
            .probe
            .insert(alloc().ok_or("OOM allocating ENA stale probe frame")?))
    }

    fn retire(&mut self, acked: bool, mut revoke: impl FnMut(T)) -> bool {
        if !slots::retire_reclaims(acked) {
            return false;
        }
        for page in [
            self.host.take(),
            self.rss_get.take(),
            self.rss_set.take(),
            self.probe.take(),
        ]
        .into_iter()
        .flatten()
        {
            revoke(page);
        }
        true
    }
}

// Reset covers posted RX, outstanding TX and admin commands together.
// Never move even one queue page before the acknowledgement gate.
fn retire_queues<T, const N: usize>(
    acked: bool,
    aux: &mut AuxPages<T>,
    rings: [&mut T; 8],
    tx: &mut [T; N],
    rx: &mut [T; N],
    empty: impl Fn() -> T,
    mut revoke: impl FnMut(T),
) -> bool {
    if !aux.retire(acked, &mut revoke) {
        return false;
    }
    for slot in rings {
        revoke(core::mem::replace(slot, empty()));
    }
    for (out, input) in tx.iter_mut().zip(rx) {
        revoke(core::mem::replace(out, empty()));
        revoke(core::mem::replace(input, empty()));
    }
    true
}

/// Live polled ENA NIC with one TX and one RX host-placement queue.
///
/// DMA frames return to the allocator only through `Drop`, after the device
/// acknowledged reset and each frame's IOMMU revocation completed (the
/// `dev_retire` order, gated by the Verus-proved `slots::retire_reclaims`).
/// Without a reset ack every frame and pin is retained (P0.6). `Ena` is not
/// `Clone`, so frames have one owner.
pub struct Ena {
    bar0: u64,
    mac: [u8; 6],
    aux_pages: AuxPages<PhysFrame>,
    mmio_resp: PhysFrame,
    mmio_seq: Option<u16>,
    aq: PhysFrame,
    acq: PhysFrame,
    aenq: PhysFrame,
    aq_tail: RingCursor,
    acq_head: RingCursor,
    next_cmd_id: Option<u16>,
    tx_sq: PhysFrame,
    tx_cq: PhysFrame,
    rx_sq: PhysFrame,
    rx_cq: PhysFrame,
    tx_bufs: [PhysFrame; BUF_FRAMES],
    rx_bufs: [PhysFrame; BUF_FRAMES],
    tx_tail: RingCursor,
    tx_cq_head: RingCursor,
    tx_inflight: usize,
    /// Slots currently owned by the device (posted, not yet completed).
    /// Completions naming any other slot are rejected (no double completion).
    tx_owned: [u64; ENA_RING_DEPTH / 64],
    rx_owned: [u64; ENA_RING_DEPTH / 64],
    rx_tail: RingCursor,
    rx_cq_head: RingCursor,
    tx_db: u32,
    /// Physical address of the TX LLQ ring in the device-memory BAR; 0 = host placement.
    llq_base: u64,
    rx_db: u32,
    tx_cq_head_db: u32,
    rx_cq_head_db: u32,
    /// CQ interrupt unmask registers (0 = that CQ is polled, no interrupt).
    tx_cq_unmask: u32,
    rx_cq_unmask: u32,
    tx_packets: u64,
    rx_packets: u64,
    /// Owning device: every descriptor buffer is checked against its grants.
    dev: PciDevice,
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
impl Ena {
    const SPIN_LIMIT: u32 = 50_000_000;

    /// Return a DMA frame to the pool: a device-reachable (pinned) frame is
    /// freed only after its IOMMU revocation completed; otherwise it stays
    /// pinned forever rather than become reusable.
    fn release_frame(dev: &PciDevice, f: PhysFrame) {
        let pinned = crate::mm::is_dma_pinned(f.addr());
        let revoked = pinned && crate::iommu::unmap_dma(dev, &f);
        if slots::frame_reusable(pinned, revoked) {
            crate::mm::dealloc_frame(f);
        }
    }

    /// ena_com_dev_reset: true iff the device acknowledged the reset in time.
    fn reset_device(&mut self) -> bool {
        reset_sequence(
            self,
            |nic, value| nic.wr(REG_DEV_CTL, value),
            |nic| nic.rd(REG_DEV_STS),
            200_000,
        )
        .is_ok()
    }
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
impl Drop for Ena {
    /// Retirement order (Verus-proved in `dev_retire`): `&mut self` closes
    /// submission, the reset ack is the H1 premise that voids every
    /// outstanding descriptor, and per-frame IOMMU invalidation then gates
    /// each unpin in `release_frame`. A timed-out reset retains everything.
    fn drop(&mut self) {
        let acked = self.reset_device();
        let dev = self.dev;
        if !retire_queues(
            acked,
            &mut self.aux_pages,
            [
                &mut self.aq,
                &mut self.acq,
                &mut self.aenq,
                &mut self.tx_sq,
                &mut self.tx_cq,
                &mut self.rx_sq,
                &mut self.rx_cq,
                &mut self.mmio_resp,
            ],
            &mut self.tx_bufs,
            &mut self.rx_bufs,
            PhysFrame::placeholder,
            |f| Self::release_frame(&dev, f),
        ) {
            crate::kprintln!("ENA reset timeout: retaining NIC DMA frames");
        }
    }
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
impl Ena {
    #[inline]
    fn wr(&self, reg: usize, v: u32) {
        mmio_write32(self.bar0, reg, v)
    }

    /// Readless register read: the device DMAs `{req_id, reg_off, reg_val}` into
    /// `mmio_resp`. Falls back to a direct MMIO read if the device never answers.
    fn rd(&mut self, reg: usize) -> u32 {
        // On timeout, never overwrite the response slot again: a late DMA
        // may still be pending. Direct reads do not use the slot.
        let Some(seq) = slots::begin_request(&mut self.mmio_seq, u16::MAX) else {
            return mmio_read32(self.bar0, reg);
        };
        let resp = crate::phys::ptr::<u32>(self.mmio_resp.addr());
        // SAFETY: `mmio_resp` is a driver-owned zeroed DMA frame; we write the 8-byte
        // response slot at its start before handing the request to the device.
        unsafe { core::ptr::write_volatile(resp, (seq.wrapping_add(0xdead) as u32) & 0xffff) };
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        self.wr(REG_MMIO_REG_READ, ((reg as u32) << 16) | seq as u32);
        for _ in 0..1_000_000u32 {
            // SAFETY: Same owned response slot; the device writes it via DMA.
            let w0 = unsafe { core::ptr::read_volatile(resp) };
            if (w0 & 0xffff) as u16 == seq {
                core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
                if (w0 >> 16) as usize == reg {
                    // SAFETY: Second word of the same owned 8-byte response slot.
                    let value = unsafe { core::ptr::read_volatile(resp.add(1)) };
                    self.mmio_seq = slots::after_reply(seq, w0 as u16, u16::MAX);
                    return value;
                }
                break;
            }
            core::hint::spin_loop();
        }
        mmio_read32(self.bar0, reg)
    }

    fn alloc(dev: &PciDevice) -> Result<PhysFrame, &'static str> {
        let f = crate::mm::alloc_frame().ok_or("OOM allocating ENA DMA frame")?;
        if let Err(err) = crate::iommu::map_dma(dev, &f, true) {
            // A failed map may still have installed a translation. The frame
            // was never submitted, but still needs confirmed revocation.
            Self::release_frame(dev, f);
            return Err(err);
        }
        Ok(f)
    }

    fn write_bytes(frame: &PhysFrame, off: usize, data: &[u8]) {
        debug_assert!(off + data.len() <= 4096);
        // SAFETY: `frame` is a driver-owned, identity-mapped DMA frame and every caller
        // passes `off + len <= 4096` (ring slot * entry size within one 4 KiB frame).
        unsafe {
            core::ptr::copy_nonoverlapping(
                data.as_ptr(),
                crate::phys::ptr::<u8>((frame.addr() as usize + off) as u64),
                data.len(),
            );
        }
    }

    fn read_bytes<const N: usize>(frame: &PhysFrame, off: usize) -> [u8; N] {
        debug_assert!(off + N <= 4096);
        // SAFETY: Same owned-frame/bounds invariant as `write_bytes`; read volatile because
        // the device updates completion entries via DMA.
        unsafe {
            core::ptr::read_volatile(crate::phys::ptr::<[u8; N]>(
                (frame.addr() as usize + off) as u64,
            ))
        }
    }

    fn admin(
        &mut self,
        mut build: impl FnMut(u16, bool) -> AdminEntry,
    ) -> Result<AdminCompletion, &'static str> {
        let cmd_id = slots::begin_request(&mut self.next_cmd_id, 0x0fff)
            .ok_or("ENA admin channel unresolved or exhausted")?;
        let entry = build(cmd_id, self.aq_tail.phase());
        let diag = (entry[2] as u32) << 24 | (entry[17] as u32) << 8;
        Self::write_bytes(&self.aq, admin_slot_offset(self.aq_tail.counter), &entry);
        self.aq_tail.advance();
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        self.wr(REG_AQ_DB, self.aq_tail.counter as u32);
        for _ in 0..Self::SPIN_LIMIT {
            let e: AdminEntry =
                Self::read_bytes(&self.acq, admin_slot_offset(self.acq_head.counter));
            if let Some(c) = decode_acq_entry(&e, self.acq_head.phase()) {
                core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
                self.acq_head.advance();
                if c.cmd_id != cmd_id {
                    LAST_ADMIN_FAILURE
                        .store(diag | 0xff << 16, core::sync::atomic::Ordering::Relaxed);
                    return Err("ENA admin completion id mismatch");
                }
                // A matching error status is a completed command and may
                // permit a fallback. Timeout and wrong IDs never do.
                self.next_cmd_id = slots::after_reply(cmd_id, c.cmd_id, 0x0fff);
                // Full admin trace (bring-up only issues ~10 commands): opcode,
                // feature, status, ext status, command dwords 1-5, response dwords 2-5.
                crate::kprintln!(
                    "[ena] aq op={} feat={} st={} ext={:#x} cmd={:02x?} resp={:02x?}",
                    entry[2],
                    entry[17],
                    c.status,
                    get_u16(&c.raw, 4),
                    &entry[4..24],
                    &c.raw[8..24]
                );
                if c.status != 0 {
                    if entry[2] == ADMIN_CREATE_CQ {
                        let i = CQ_ATTEMPT_N.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                        if i < 8 {
                            CQ_ATTEMPTS[i].store(
                                ((entry[4] as u32 >> 5) & 1) << 28
                                    | (entry[8] as u32 & 0xf) << 24
                                    | (c.status as u32) << 16
                                    | get_u16(&c.raw, 4) as u32,
                                core::sync::atomic::Ordering::Relaxed,
                            );
                        }
                    }
                    LAST_ADMIN_FAILURE.store(
                        diag | (c.status as u32) << 16,
                        core::sync::atomic::Ordering::Relaxed,
                    );
                    // Bring-up trace for real hardware: every failed admin command, its
                    // extended status, and whether the IOMMU recorded a DMA fault for it
                    // (an unmapped ring would surface as status 6 "unknown error").
                    let faults = crate::iommu::poll_faults();
                    crate::kprintln!(
                        "[ena] admin fail op={} feat={} status={} ext={:#x} caps={:#04x}/{:#04x}/{:#04x} iommu_faults={}",
                        entry[2],
                        entry[17],
                        c.status,
                        get_u16(&c.raw, 4),
                        entry[4],
                        entry[6],
                        entry[7],
                        faults
                    );
                    return Err("ENA admin command failed");
                }
                return Ok(c);
            }
            core::hint::spin_loop();
        }
        LAST_ADMIN_FAILURE.store(diag | 0xfe << 16, core::sync::atomic::Ordering::Relaxed);
        Err("ENA admin command timed out")
    }

    fn wait_sts(&mut self, mask: u32, set: bool) -> Result<(), &'static str> {
        poll_status(|| self.rd(REG_DEV_STS), mask, set, 200_000)
    }

    /// Reset the device, bring up admin queues, and create one TX + one RX I/O queue.
    pub fn init(info: &EnaInfo) -> Result<Self, &'static str> {
        INIT_ADMISSION.run(|| Self::init_admitted(info))
    }

    fn init_admitted(info: &EnaInfo) -> Result<Self, &'static str> {
        if !endpoint_present(&info.pci) {
            return Err("ENA PCI endpoint changed since probe");
        }
        crate::iommu::attach(&info.pci)?;
        let count = crate::pci::enable_msix_masked(&info.pci)
            .filter(|&n| n >= 2)
            .ok_or("ENA requires two masked MSI-X vectors")?;
        let (table, _) = crate::pci::msix_table(&info.pci)
            .filter(|&(_, n)| n == count)
            .ok_or("ENA MSI-X table missing or changed")?;
        let dest = (crate::lapic::current_apic_id() & 0xff) as u8;
        with_interrupt_route(
            crate::iommu::msi_route(&info.pci, crate::lapic::DEVICE_IRQ_VECTOR, dest),
            |addr, data| Self::init_routed(info, addr, data, table, count),
        )
    }

    fn init_routed(
        info: &EnaInfo,
        msi_addr: u32,
        msi_data: u32,
        table: u64,
        count: u16,
    ) -> Result<Self, &'static str> {
        if !crate::pci::write_msix_pair(count, msi_addr, msi_data, |off, value| {
            // SAFETY: the table lookup checked the span; BAR mapping is a platform premise.
            unsafe { core::ptr::write_volatile(crate::phys::ptr::<u32>(table + off), value) };
        }) {
            return Err("ENA MSI-X vector programming refused");
        }
        if !crate::pci::msix_unmask_function(&info.pci) {
            return Err("ENA MSI-X function unmask refused");
        }
        MSIX_TABLE.store(u32::from(count), core::sync::atomic::Ordering::Relaxed);
        crate::pci::enable_bus_master(&info.pci);
        let (tx_bufs, rx_bufs, [mmio_resp, aq, acq, aenq, tx_sq, tx_cq, rx_sq, rx_cq]) =
            stage_queues(
                PhysFrame::placeholder,
                || Self::alloc(&info.pci),
                |frame| Self::release_frame(&info.pci, frame),
            )?;
        let depth = ENA_RING_DEPTH as u16;
        let mut nic = Self {
            bar0: info.pci.bar0,
            mac: [0; 6],
            aux_pages: AuxPages::empty(),
            mmio_resp,
            mmio_seq: Some(1),
            aq,
            acq,
            aenq,
            aq_tail: RingCursor::new(ADMIN_QUEUE_DEPTH),
            acq_head: RingCursor::new(ADMIN_QUEUE_DEPTH),
            next_cmd_id: Some(1),
            tx_sq,
            tx_cq,
            rx_sq,
            rx_cq,
            tx_bufs,
            rx_bufs,
            tx_tail: RingCursor::new(depth),
            tx_cq_head: RingCursor::new(depth),
            tx_inflight: 0,
            tx_owned: [0; ENA_RING_DEPTH / 64],
            rx_owned: [0; ENA_RING_DEPTH / 64],
            rx_tail: RingCursor::new(depth),
            rx_cq_head: RingCursor::new(depth),
            tx_db: 0,
            llq_base: 0,
            rx_db: 0,
            tx_cq_head_db: 0,
            rx_cq_head_db: 0,
            tx_cq_unmask: 0,
            rx_cq_unmask: 0,
            tx_packets: 0,
            rx_packets: 0,
            dev: info.pci,
        };

        // Readless MMIO response buffer.
        nic.wr(REG_MMIO_RESP_LO, nic.mmio_resp.addr() as u32);
        nic.wr(REG_MMIO_RESP_HI, (nic.mmio_resp.addr() >> 32) as u32);

        // Device reset (ena_com_dev_reset).
        if slots::status_match(nic.rd(REG_DEV_STS), DEV_STS_READY, true) != Some(true) {
            return Err("ENA device not ready before reset");
        }
        reset_sequence(
            &mut nic,
            |dev, value| {
                dev.wr(REG_DEV_CTL, value);
                if value != 0 {
                    dev.wr(REG_MMIO_RESP_LO, dev.mmio_resp.addr() as u32);
                    dev.wr(REG_MMIO_RESP_HI, (dev.mmio_resp.addr() >> 32) as u32);
                }
            },
            |dev| dev.rd(REG_DEV_STS),
            200_000,
        )?;
        nic.wait_sts(DEV_STS_READY, true)?;

        // Admin queues (ena_com_admin_init) and AENQ.
        let aq_caps = ADMIN_QUEUE_DEPTH as u32 | ((ADMIN_ENTRY_SIZE as u32) << 16);
        nic.wr(REG_AQ_BASE_LO, nic.aq.addr() as u32);
        nic.wr(REG_AQ_BASE_HI, (nic.aq.addr() >> 32) as u32);
        nic.wr(REG_ACQ_BASE_LO, nic.acq.addr() as u32);
        nic.wr(REG_ACQ_BASE_HI, (nic.acq.addr() >> 32) as u32);
        nic.wr(REG_AQ_CAPS, aq_caps);
        nic.wr(REG_ACQ_CAPS, aq_caps);
        nic.wr(REG_AENQ_BASE_LO, nic.aenq.addr() as u32);
        nic.wr(REG_AENQ_BASE_HI, (nic.aenq.addr() >> 32) as u32);
        nic.wr(
            REG_AENQ_CAPS,
            AENQ_DEPTH as u32 | ((ADMIN_ENTRY_SIZE as u32) << 16),
        );
        nic.wr(REG_INTR_MASK, 0); // Linux: admin interrupts unmasked (we still poll)
        nic.wr(REG_AENQ_HEAD_DB, AENQ_DEPTH as u32);

        let st = |r: &Result<AdminCompletion, &'static str>| match r {
            Ok(_) => 0,
            Err(_) => last_admin_failure().map_or(0xffff, |f| f.1 as u32),
        };
        // Linux order (captured on c8a, docs/ena-c8a-bringup.md): SET HOST_ATTR first.
        // The device gates the supported_features it reports in DEVICE_ATTRIBUTES
        // (LLQ among them) on the host_info it has seen.
        let host = nic.aux_pages.host.insert(Self::alloc(&info.pci)?);
        let p = &info.pci;
        let bdf = (p.bus as u16) << 8 | (p.dev as u16) << 3 | p.func as u16;
        Self::write_bytes(
            host,
            0,
            &encode_host_info(
                bdf,
                crate::smp::online_cpu_count().min(u16::MAX as u32) as u16,
            ),
        );
        let host_addr = host.addr();
        let r = nic.admin(|id, ph| admin_set_host_attr(id, ph, host_addr));
        BRINGUP[1].store(st(&r), core::sync::atomic::Ordering::Relaxed);
        let attr = nic.admin(|id, ph| admin_get_feature(id, ph, FEATURE_DEVICE_ATTRIBUTES))?;
        nic.mac = parse_dev_attr_mac(&attr);
        DEV_SUPPORTED_FEATURES.store(
            get_u32(&attr.raw, 16),
            core::sync::atomic::Ordering::Relaxed,
        );
        // Linux pre-create sequence, in the captured order (docs/traces/
        // ena-linux-c8a.large-al2023.txt): GET MAX_QUEUES_EXT v1, GET AENQ, GET
        // STATELESS_OFFLOAD, GET LLQ v1, GET AENQ, SET AENQ, SET LLQ, GET 31 v1,
        // GET 20, GET RSS_IND_TABLE v1, GET/GET/SET RSS hash fn, SET HOST_ATTR, SET MTU.
        let r = nic.admin(|id, ph| admin_get_feature_v(id, ph, FEATURE_MAX_QUEUES_EXT, 1));
        BRINGUP[2].store(st(&r), core::sync::atomic::Ordering::Relaxed);
        if let Ok(c) = &r {
            for i in 0..9 {
                BRINGUP[3 + i].store(
                    get_u32(&c.raw, 8 + 4 * i),
                    core::sync::atomic::Ordering::Relaxed,
                );
            }
        }
        let _ = nic.admin(|id, ph| admin_get_feature(id, ph, FEATURE_AENQ_CONFIG));
        let _ = nic.admin(|id, ph| admin_get_feature(id, ph, FEATURE_STATELESS_OFFLOAD));
        let llq = nic
            .admin(|id, ph| admin_get_feature_v(id, ph, FEATURE_LLQ, 1))
            .ok()
            .map(|c| parse_llq_caps(&c));
        let groups = nic
            .admin(|id, ph| admin_get_feature(id, ph, FEATURE_AENQ_CONFIG))
            .map(|c| get_u32(&c.raw, 8))
            .unwrap_or(0);
        let r = nic.admin(|id, ph| admin_set_aenq(id, ph, groups));
        BRINGUP[0].store(st(&r), core::sync::atomic::Ordering::Relaxed);
        // LLQ (device-placement TX) exactly as Linux: configured before any queue
        // exists, whenever the device offers our geometry and BAR2 is mapped.
        let mem_bar = crate::pci::bar_base(&info.pci, ENA_MEM_BAR);
        let llq_on = match (llq, mem_bar) {
            (Some(caps), Some(_)) if caps.usable(depth) => nic
                .admin(|id, ph| admin_set_llq(id, ph, caps.accel_supported))
                .is_ok(),
            _ => false,
        };
        let _ = nic.admin(|id, ph| admin_get_feature_v(id, ph, FEATURE_HW_TIMESTAMP, 1));
        let _ = nic.admin(|id, ph| admin_get_feature(id, ph, FEATURE_20));
        let _ = nic.admin(|id, ph| admin_get_feature_v(id, ph, FEATURE_RSS_IND_TABLE, 1));
        let rss_get = nic.aux_pages.rss_get.insert(Self::alloc(&info.pci)?).addr();
        let _ = nic.admin(|id, ph| admin_get_rss_hash_fn(id, ph, rss_get));
        let _ = nic.admin(|id, ph| admin_get_feature(id, ph, FEATURE_RSS_HASH_FUNCTION));
        let rss_key = nic.aux_pages.rss_set.insert(Self::alloc(&info.pci)?);
        Self::write_bytes(rss_key, 0, &encode_rss_hash_ctrl());
        let rss_set = rss_key.addr();
        let _ = nic.admin(|id, ph| admin_set_rss_hash_fn(id, ph, rss_set));
        let _ = nic.admin(|id, ph| admin_set_host_attr(id, ph, host_addr));
        // MTU is optional (the device default is 1500).
        let _ = nic.admin(|id, ph| admin_set_mtu(id, ph, ENA_MTU));

        // TX queue. CREATE_CQ order is Linux's (interrupt mode, IO vector 1) first:
        // c8a.metal's ENA rejects the polled variant with status 6, and a failed
        // CREATE_CQ ahead of CREATE_SQ there was followed by CREATE_SQ status 6
        // with no IOMMU fault, so never lead with a command the device may refuse.
        let (tx_cq_sz, tx_sq_phys, tx_cq_phys) =
            (TX_CDESC_SIZE, nic.tx_sq.addr(), nic.tx_cq.addr());
        let mut tx_irq = true;
        let c = nic
            .admin(|id, ph| admin_create_cq_irq(id, ph, tx_cq_phys, depth, tx_cq_sz, 1))
            .or_else(|_| {
                tx_irq = false;
                nic.admin(|id, ph| admin_create_cq(id, ph, tx_cq_phys, depth, tx_cq_sz))
            })
            .or_else(|_| {
                tx_irq = true;
                nic.admin(|id, ph| admin_create_cq_irq(id, ph, tx_cq_phys, depth, tx_cq_sz, 0))
            })?;
        let (tx_cq_idx, _, tx_cq_db) = parse_create_cq_resp(&c);
        let tx_cq_unmask = if tx_irq {
            parse_create_cq_unmask(&c)
        } else {
            0
        };
        // With LLQ configured, TX is device placement (Linux sq_caps_2 = 0x03);
        // host placement is the fallback (the path proven on c7i.metal).
        let llq_tx = match mem_bar {
            Some(bar) if llq_on => nic
                .admin(|id, ph| admin_create_sq_llq(id, ph, tx_cq_idx, depth))
                .map(|c| (bar, c)),
            _ => Err("ENA LLQ unavailable"),
        };
        let tx = match llq_tx {
            Ok((bar, c)) => {
                // CREATE_SQ succeeded. Invalid geometry must abort bring-up
                // and reset, not create a second queue on the same CQ.
                let off = parse_create_sq_llq_offset(&c) as u64;
                nic.llq_base = slots::llq_ring_base(bar, off)
                    .ok_or("ENA LLQ descriptor ring outside aligned window")?;
                Ok(c)
            }
            Err(_) => nic.admin(|id, ph| {
                admin_create_sq(id, ph, true, tx_cq_idx, tx_sq_phys, depth)
            }),
        };
        let c = match tx {
            Ok(c) => c,
            Err(e) => {
                // Diagnostic probe: is host-placement RX also refused? Both
                // commands land in the admin trace; the TX error is returned.
                let (rx_sq_phys, rx_cq_phys) = (nic.rx_sq.addr(), nic.rx_cq.addr());
                if let Ok(c) = nic.admin(|id, ph| {
                    admin_create_cq_irq(id, ph, rx_cq_phys, depth, RX_CDESC_SIZE, 1)
                }) {
                    let rx_cq_idx = parse_create_cq_resp(&c).0;
                    let _ = nic.admin(|id, ph| {
                        admin_create_sq(id, ph, false, rx_cq_idx, rx_sq_phys, depth)
                    });
                }
                return Err(e);
            }
        };
        nic.tx_db = parse_create_sq_resp(&c).1;
        nic.tx_cq_head_db = tx_cq_db;
        nic.tx_cq_unmask = tx_cq_unmask;

        // RX queue.
        let (rx_sq_phys, rx_cq_phys) = (nic.rx_sq.addr(), nic.rx_cq.addr());
        let mut rx_irq = true;
        let c = nic
            .admin(|id, ph| admin_create_cq_irq(id, ph, rx_cq_phys, depth, RX_CDESC_SIZE, 1))
            .or_else(|_| {
                rx_irq = false;
                nic.admin(|id, ph| admin_create_cq(id, ph, rx_cq_phys, depth, RX_CDESC_SIZE))
            })
            .or_else(|_| {
                rx_irq = true;
                nic.admin(|id, ph| admin_create_cq_irq(id, ph, rx_cq_phys, depth, RX_CDESC_SIZE, 0))
            })?;
        let (rx_cq_idx, _, rx_cq_db) = parse_create_cq_resp(&c);
        nic.rx_cq_unmask = if rx_irq {
            parse_create_cq_unmask(&c)
        } else {
            0
        };
        let c = nic.admin(|id, ph| admin_create_sq(id, ph, false, rx_cq_idx, rx_sq_phys, depth))?;
        nic.rx_db = parse_create_sq_resp(&c).1;
        nic.rx_cq_head_db = rx_cq_db;
        // Device-provided doorbell offsets are untrusted: admit them before any MMIO.
        for db in [nic.tx_db, nic.rx_db] {
            if !doorbell_offset_admitted(db as usize) {
                return Err("ENA SQ doorbell offset outside admitted window");
            }
        }
        for db in [
            &mut nic.tx_cq_head_db,
            &mut nic.rx_cq_head_db,
            &mut nic.tx_cq_unmask,
            &mut nic.rx_cq_unmask,
        ] {
            if *db != 0 && !doorbell_offset_admitted(*db as usize) {
                *db = 0; // optional register: ignore rather than write out of window
            }
        }

        if !slots::separate_doorbells([
            nic.tx_db,
            nic.rx_db,
            nic.tx_cq_head_db,
            nic.rx_cq_head_db,
            nic.tx_cq_unmask,
            nic.rx_cq_unmask,
        ]) {
            return Err("ENA overlapping queue doorbells");
        }

        // Post every RX buffer but one (keeps tail != head + depth).
        for _ in 0..ENA_RING_DEPTH - 1 {
            nic.post_rx(None);
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        nic.wr(nic.rx_db as usize, nic.rx_tail.counter as u32);
        Ok(nic)
    }

    /// Descriptor gate: `[addr, addr+len)` is granted to this device.
    fn gate(&self, addr: u64, len: u64) -> bool {
        let dev = self.dev;
        crate::iommu::span_granted(addr, len, |p| crate::iommu::granted(&dev, p))
    }

    fn post_rx(&mut self, returned: Option<usize>) {
        let dev = self.dev;
        let bufs = &self.rx_bufs;
        let sq = &self.rx_sq;
        post_rx_buffer(
            &mut self.rx_tail,
            &mut self.rx_owned,
            returned,
            |id| {
                let addr = buf_addr(bufs, id);
                crate::iommu::span_granted(addr, BUF_SIZE as u64, |p| crate::iommu::granted(&dev, p))
                    .then_some(addr)
            },
            |offset, d| Self::write_bytes(sq, offset, d),
        );
    }

    fn reap_tx(&mut self) {
        let cq = &self.tx_cq;
        let reaped = reap_tx_batch(
            &mut self.tx_cq_head,
            &mut self.tx_owned,
            &mut self.tx_inflight,
            |offset| Self::read_bytes(cq, offset),
        );
        if reaped && self.tx_cq_head_db != 0 {
            self.wr(self.tx_cq_head_db as usize, self.tx_cq_head.counter as u32);
        }
    }

    /// Whether a TX slot is free (reaps completions first).
    pub fn tx_ready(&mut self) -> bool {
        self.reap_tx();
        self.tx_inflight < ENA_RING_DEPTH - 1
    }

    /// Copy one Ethernet frame into the next TX DMA buffer and ring the SQ doorbell.
    pub fn transmit(&mut self, frame: &[u8]) -> Result<(), &'static str> {
        if frame.is_empty() || frame.len() > BUF_SIZE {
            return Err("ENA frame length out of range");
        }
        if !self.tx_ready() {
            return Err("ENA TX ring full");
        }
        let slot = self.tx_tail.slot();
        if own_test(&self.tx_owned, slot) {
            return Err("ENA TX slot still owned by device");
        }
        let addr = buf_addr(&self.tx_bufs, slot);
        // LLQ entries also carry `addr` for bytes past the inline header.
        if !self.gate(addr, frame.len() as u64) {
            return Err("ENA TX buffer not granted to device");
        }
        // SAFETY: `addr..addr+BUF_SIZE` is a driver-owned DMA buffer and the device does
        // not read it until the doorbell below publishes the descriptor.
        unsafe {
            core::ptr::copy_nonoverlapping(
                frame.as_ptr(),
                crate::phys::ptr::<u8>(addr),
                frame.len(),
            )
        };
        if self.llq_base != 0 {
            let e = encode_llq_tx_entry(frame, addr, slot as u16, self.tx_tail.phase());
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            llq_write_entry(self.llq_base + (slot * LLQ_ENTRY_SIZE) as u64, &e);
        } else {
            let d = encode_tx_desc(addr, frame.len() as u16, slot as u16, self.tx_tail.phase());
            Self::write_bytes(
                &self.tx_sq,
                io_slot_offset(self.tx_tail.counter, TX_DESC_SIZE),
                &d,
            );
        }
        own_set(&mut self.tx_owned, slot);
        self.tx_tail.advance();
        self.tx_inflight += 1;
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        self.wr(self.tx_db as usize, self.tx_tail.counter as u32);
        self.tx_packets += 1;
        Ok(())
    }

    /// Whether both IO CQs raise MSI-X (vector 0/1 at `DEVICE_IRQ_VECTOR`) and
    /// can be re-armed: completions then wake the idle CPU, no 1 ms poll.
    pub fn irq_capable(&self) -> bool {
        self.tx_cq_unmask != 0
            && self.rx_cq_unmask != 0
            && MSIX_TABLE.load(core::sync::atomic::Ordering::Relaxed) >= 2
    }

    /// Re-arm both CQ interrupts (Linux `ena_unmask_interrupt`) once their
    /// completions are drained. The device masks a CQ's interrupt when it
    /// fires; unmasking with completions still pending fires it again, so a
    /// frame landing between the drain and this write is not lost.
    fn rearm_irq(&mut self) {
        if self.tx_cq_unmask == 0 || self.rx_cq_unmask == 0 {
            return;
        }
        self.reap_tx();
        self.wr(self.tx_cq_unmask as usize, INTR_REG_UNMASK);
        self.wr(self.rx_cq_unmask as usize, INTR_REG_UNMASK);
    }

    /// Switch IO completions to interrupt-driven wakeups if the device
    /// accepted interrupt-mode CQs. Returns whether the IRQ path is live.
    pub fn enable_irq(&mut self) -> bool {
        if !self.irq_capable() {
            return false;
        }
        self.rearm_irq();
        crate::trap::set_net_irq_live(true);
        true
    }

    /// Poll the RX completion queue; copies at most one received frame into `out`.
    pub fn receive(&mut self, out: &mut [u8]) -> Option<usize> {
        for _ in 0..ENA_RING_DEPTH {
            let c: [u8; RX_CDESC_SIZE] = Self::read_bytes(
                &self.rx_cq,
                io_slot_offset(self.rx_cq_head.counter, RX_CDESC_SIZE),
            );
            let Some(comp) = decode_rx_cdesc(&c, self.rx_cq_head.phase()) else {
                // Drained: re-arm the CQ interrupts before the caller sleeps.
                self.rearm_irq();
                return None;
            };
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            self.rx_cq_head.advance();
            let id = comp.req_id as usize;
            // Device-written req_id/len: the Verus-proved gate admits only a
            // posted, not-yet-completed slot with a length inside its buffer.
            let owned = own_take(&mut self.rx_owned, comp.req_id);
            if !owned {
                ENA_STRAY_CDESCS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            }
            let got = if let Some(len) = slots::rx_accept(
                comp.first,
                comp.last,
                comp.req_id,
                comp.len,
                out.len(),
                owned,
            ) {
                // SAFETY: `id < ENA_RING_DEPTH` selects a driver-owned RX buffer and
                // `len <= BUF_SIZE` bounds the copy within it.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        crate::phys::ptr::<u8>(buf_addr(&self.rx_bufs, id)) as *const u8,
                        out.as_mut_ptr(),
                        len,
                    )
                };
                Some(len)
            } else {
                None // multi-descriptor or malformed frame: drop
            };
            // Stray completions consume CQ budget but return no buffer.
            if owned {
                self.post_rx(Some(id));
            }
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            self.wr(self.rx_db as usize, self.rx_tail.counter as u32);
            if self.rx_cq_head_db != 0 {
                self.wr(self.rx_cq_head_db as usize, self.rx_cq_head.counter as u32);
            }
            if let Some(n) = got {
                self.rx_packets += 1;
                return Some(n);
            }
        }
        // A full lap of dropped completions must not monopolize the caller.
        self.rearm_irq();
        None
    }

    /// ENA links are always up once queues exist (link changes arrive via AENQ).
    pub fn link_up(&self) -> bool {
        true
    }

    /// Whether this NIC's DMA is IOMMU-translated (the P0.6 probe needs it).
    pub fn iommu_translated(&self) -> bool {
        crate::iommu::translates(&self.dev)
    }

    /// P0.6 stale-DMA probe (live, after the network acceptance tests): grant a
    /// frame, revoke it, check the descriptor gate refuses it, then bypass the
    /// gate with a TX descriptor naming the revoked frame (a buggy or hostile
    /// driver) and require the IOMMU to block the device's read with a fault.
    /// The probe frame is freed only after a completed revocation.
    pub fn stale_dma_probe(&mut self) -> Result<usize, &'static str> {
        let f = self.aux_pages.begin_probe(crate::mm::alloc_frame)?;
        let addr = f.addr();
        if crate::iommu::map_dma(&self.dev, f, false).is_err() {
            // A failed map can leave a live translation. Keep the handle for
            // reset-gated cleanup even when the mapping was not published.
            return Err("ENA stale probe: map_dma failed");
        }
        let was = self.gate(addr, STALE_PROBE_LEN as u64);
        let f = self.aux_pages.probe.as_ref().ok_or("ENA probe missing")?;
        if !crate::iommu::unmap_dma(&self.dev, f) {
            return Err("ENA stale probe: revocation incomplete (frame retained)");
        }
        let refused = !self.gate(addr, STALE_PROBE_LEN as u64);
        if !self.tx_ready() || own_test(&self.tx_owned, self.tx_tail.slot()) {
            if let Some(f) = self.aux_pages.probe.take() {
                crate::mm::dealloc_frame(f);
            }
            return Err("ENA stale probe: TX ring busy");
        }
        let _ = crate::iommu::poll_faults();
        let slot = self.tx_tail.slot();
        if self.llq_base != 0 {
            let frame = [0u8; STALE_PROBE_LEN];
            // Inline header comes from `frame`; the rest is fetched from the
            // revoked frame (header offset is inside it).
            let e = encode_llq_tx_entry(&frame, addr, slot as u16, self.tx_tail.phase());
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            llq_write_entry(self.llq_base + (slot * LLQ_ENTRY_SIZE) as u64, &e);
        } else {
            let d = encode_tx_desc(
                addr,
                STALE_PROBE_LEN as u16,
                slot as u16,
                self.tx_tail.phase(),
            );
            Self::write_bytes(
                &self.tx_sq,
                io_slot_offset(self.tx_tail.counter, TX_DESC_SIZE),
                &d,
            );
        }
        own_set(&mut self.tx_owned, slot);
        self.tx_tail.advance();
        self.tx_inflight += 1;
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        self.wr(self.tx_db as usize, self.tx_tail.counter as u32);
        let mut faults = 0;
        for _ in 0..Self::SPIN_LIMIT {
            faults += crate::iommu::poll_faults_for(&self.dev, addr, false);
            self.reap_tx();
            if faults > 0 && self.tx_inflight == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        // A fault is not a TX completion. If the descriptor remains live,
        // a later grant for this address could make it reachable again.
        let (f, count) = finish_probe(
            &mut self.aux_pages.probe,
            own_test(&self.tx_owned, slot),
            self.tx_inflight,
            was,
            refused,
            faults,
        )?;
        crate::mm::dealloc_frame(f);
        Ok(count)
    }
}

#[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
impl Ena {
    pub fn init(_info: &EnaInfo) -> Result<Self, &'static str> {
        Err("ENA unavailable on hosted targets")
    }
    pub fn transmit(&mut self, _frame: &[u8]) -> Result<(), &'static str> {
        Err("ENA unavailable on hosted targets")
    }
    pub fn tx_ready(&mut self) -> bool {
        false
    }
    pub fn receive(&mut self, _out: &mut [u8]) -> Option<usize> {
        None
    }
    pub fn link_up(&self) -> bool {
        false
    }
    pub fn irq_capable(&self) -> bool {
        false
    }
    pub fn enable_irq(&mut self) -> bool {
        false
    }
    pub fn iommu_translated(&self) -> bool {
        false
    }
    pub fn stale_dma_probe(&mut self) -> Result<usize, &'static str> {
        Err("ENA unavailable on hosted targets")
    }
}

impl Ena {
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

/// P0.6 stale-DMA probe: TX length for the forced descriptor. It exceeds the LLQ
/// inline header, so even in LLQ mode the device must DMA-read `addr` (the
/// revoked frame) for the bytes past the header; fits one 2 KiB TX buffer.
pub const STALE_PROBE_LEN: usize = 1024;
const _: () = assert!(STALE_PROBE_LEN > LLQ_MAX_HEADER && STALE_PROBE_LEN <= BUF_SIZE);

/// Keep the original handle for reset-gated cleanup if either the probe
/// evidence or the independent TX drain check is incomplete.
fn finish_probe<T>(
    frame: &mut Option<T>,
    owned: bool,
    inflight: usize,
    admitted: bool,
    refused: bool,
    faults: usize,
) -> Result<(T, usize), &'static str> {
    let count = stale_probe_verdict(admitted, refused, faults)?;
    let f = slots::take_drained_probe(frame, owned, inflight)
        .ok_or("ENA stale probe: TX not drained; revoked frame retained")?;
    Ok((f, count))
}

/// Verdict of the P0.6 ENA stale-DMA probe: the frame was admitted while
/// granted, refused by the descriptor gate after revocation, and the forced
/// (gate-bypassing) DMA to it was blocked by the IOMMU with >= 1 fault.
pub fn stale_probe_verdict(
    granted_admitted: bool,
    revoked_refused: bool,
    faults: usize,
) -> Result<usize, &'static str> {
    if !granted_admitted {
        return Err("ENA stale probe: granted frame not admitted");
    }
    if !revoked_refused {
        return Err("ENA stale probe: gate admitted a revoked frame");
    }
    if faults == 0 {
        return Err("ENA stale probe: forced DMA recorded no IOMMU fault");
    }
    Ok(faults)
}

#[cfg(test)]
mod tests {
    #[test]
    fn status_poll_stops_at_first_decisive_read() {
        for set in [false, true] {
            let yes = u32::from(set);
            let no = 1 - yes;
            for (samples, limit, expected, count) in [
                ([yes, no, no], 0, Err("ENA device status timeout"), 0),
                ([no, no, yes], 2, Err("ENA device status timeout"), 2),
                ([no, yes, u32::MAX], 2, Ok(()), 2),
                ([no, u32::MAX, yes], 3, Err("ENA device status unavailable"), 2),
            ] {
                let mut reads = samples.into_iter();
                assert_eq!(poll_status(|| reads.next().unwrap(), 1, set, limit), expected);
                assert_eq!(3 - reads.len(), count);
            }
        }
    }

    #[test]
    fn reset_requires_two_valid_observations_in_order() {
        const BUSY: u32 = DEV_STS_RESET_IN_PROGRESS;
        for (reads, expected, consumed, before_clear) in [
            ([0, BUSY, BUSY, 0], true, 4, 2),
            ([BUSY, 0, 0, 0], true, 2, 1),
            ([0, 0, BUSY, 0], false, 2, 2),
            ([BUSY, BUSY, BUSY, 0], false, 3, 1),
            ([u32::MAX, 0, 0, 0], false, 1, 1),
            ([BUSY, u32::MAX, 0, 0], false, 2, 1),
        ] {
            let mut state = (0usize, 0usize);
            let ok = reset_sequence(
                &mut state,
                |s, value| {
                    match s.1 {
                        0 => assert_eq!(
                            (s.0, value),
                            (0, DEV_CTL_RESET | (RESET_REASON_NORMAL << 28))
                        ),
                        1 => assert_eq!((s.0, value), (before_clear, 0)),
                        _ => panic!("unexpected reset write"),
                    }
                    s.1 += 1;
                },
                |s| {
                    assert_ne!(s.1, 0);
                    let value = reads[s.0];
                    s.0 += 1;
                    value
                },
                2,
            );
            assert_eq!((ok.is_ok(), state), (expected, (consumed, 2)));
        }
    }

    #[test]
    fn stage_queues_rolls_back_every_partial_prefix() {
        let count = 2 * BUF_FRAMES + 8;
        for fail in 0..=count {
            let mut next = 0;
            let mut attempts = 0;
            let mut released = Vec::new();
            let result = stage_queues::<_, _, BUF_FRAMES>(
                || usize::MAX,
                || {
                    attempts += 1;
                    if next == fail {
                        return Err(next);
                    }
                    next += 1;
                    Ok(next - 1)
                },
                |frame| released.push(frame),
            );
            assert_eq!(attempts, (fail + 1).min(count));
            if fail == count {
                let (tx, rx, rings) = result.unwrap();
                assert!(released.is_empty());
                assert!(tx.into_iter().chain(rx).chain(rings).eq(0..count));
            } else {
                assert_eq!(result.unwrap_err(), fail);
                assert!(released.into_iter().eq(0..fail));
            }
        }
    }

    #[test]
    fn unresolved_probe_cannot_be_replaced_or_released_twice() {
        let mut pages = AuxPages::empty();
        assert!(pages.begin_probe(|| None).is_err());
        assert_eq!(pages.begin_probe(|| Some(42)), Ok(&42));
        for (owned, count) in [(true, 1), (true, 0), (false, 1)] {
            assert_eq!(
                slots::take_drained_probe(&mut pages.probe, owned, count),
                None
            );
            assert!(pages.begin_probe(|| panic!("allocated twice")).is_err());
        }
        assert_eq!(
            slots::take_drained_probe(&mut pages.probe, false, 0),
            Some(42)
        );
        assert!(pages.retire(true, |_| panic!("double release")));
    }

    #[test]
    fn staged_queue_handles_reach_callbacks_in_device_order() {
        const N: usize = BUF_FRAMES;
        const END: usize = 2 * N + 8;
        for mask in 0u8..16 {
            let mut next = 0;
            let (mut tx, mut rx, mut rings) = stage_queues::<_, (), N>(
                || usize::MAX,
                || {
                    next += 1;
                    Ok(next - 1)
                },
                |_| panic!("unexpected rollback"),
            ).unwrap();
            assert_eq!(next, END);
            let mut aux = AuxPages {
                host: (mask & 1 != 0).then_some(END),
                rss_get: (mask & 2 != 0).then_some(END + 1),
                rss_set: (mask & 4 != 0).then_some(END + 2),
                probe: (mask & 8 != 0).then_some(END + 3),
            };
            let mut calls = Vec::new();
            for acked in [false, true] {
                assert_eq!(retire_queues(
                    acked, &mut aux, rings.each_mut(), &mut tx, &mut rx,
                    || usize::MAX, |id| calls.push(id),
                ), acked);
                if !acked {
                    assert!(calls.is_empty());
                }
            }
            let expected = (0..4).filter(|i| mask & (1 << i) != 0).map(|i| END + i)
                .chain(2 * N..END)
                .chain((0..N).flat_map(|i| [i, N + i]));
            assert!(calls.into_iter().eq(expected));
        }
    }

    #[test]
    fn reset_loss_preserves_every_slot_and_failed_revoke_is_local() {
        const END: usize = 12 + 2 * BUF_FRAMES;
        for failed in 0..=END {
            let mut aux = AuxPages {
                host: Some(0),
                rss_get: Some(1),
                rss_set: Some(2),
                probe: Some(3),
            };
            let mut rings: [usize; 8] = core::array::from_fn(|i| 4 + i);
            let mut tx: [usize; BUF_FRAMES] = core::array::from_fn(|i| 12 + i);
            let mut rx: [usize; BUF_FRAMES] = core::array::from_fn(|i| 12 + BUF_FRAMES + i);
            let mut seen = [false; END];
            for acked in [false, true] {
                assert_eq!(
                    retire_queues(
                        acked,
                        &mut aux,
                        rings.each_mut(),
                        &mut tx,
                        &mut rx,
                        || {
                            assert!(acked);
                            usize::MAX
                        },
                        |id| {
                            assert!(acked && !seen[id]);
                            seen[id] = true;
                            assert_eq!(slots::frame_reusable(true, id != failed), id != failed);
                            assert!(slots::frame_reusable(false, false));
                        }
                    ),
                    acked
                );
            }
            assert!(seen.into_iter().all(|v| v));
            assert!(
                rings
                    .iter()
                    .chain(&tx)
                    .chain(&rx)
                    .all(|&id| id == usize::MAX)
            );
        }
    }

    #[test]
    fn aux_pages_retire_only_after_ack_for_every_partial_setup() {
        for mask in 0u8..16 {
            let mut pages = AuxPages::empty();
            pages.host = (mask & 1 != 0).then_some(1);
            pages.rss_get = (mask & 2 != 0).then_some(2);
            pages.rss_set = (mask & 4 != 0).then_some(4);
            pages.probe = (mask & 8 != 0).then_some(8);
            assert!(!pages.retire(false, |_| panic!("unconfirmed reset")));
            let mut seen = 0u8;
            assert!(pages.retire(true, |bit| {
                assert_eq!(seen & bit, 0);
                seen |= bit;
            }));
            assert_eq!(seen, mask);
            assert!(pages.retire(true, |_| panic!("double release")));
        }
    }

    use super::*;
    extern crate std;
    use std::vec;
    use std::vec::Vec;

    #[test]
    fn admission_is_spent_before_setup_and_survives_failure_or_drop() {
        for fail in [false, true] {
            let gate = InitAdmission::new();
            let result = gate.run(|| {
                assert!(gate.run::<()>(|| panic!("overlapping setup")).is_err());
                if fail {
                    Err("partial DMA setup")
                } else {
                    Ok(vec![0u8])
                }
            });
            assert_eq!(result.is_err(), fail);
            drop(result);
            for _ in 0..64 {
                assert!(
                    gate.run::<()>(|| panic!("repeated DMA allocation"))
                        .is_err()
                );
            }
        }
    }

    #[test]
    fn concurrent_init_refuses_every_contender_before_partial_setup_returns() {
        use std::{sync::Barrier, thread};
        const CALLERS: usize = 8;
        let gate = InitAdmission::new();
        let start = Barrier::new(CALLERS);
        let decided = Barrier::new(CALLERS);
        let results = thread::scope(|scope| {
            let jobs: Vec<_> = (0..CALLERS)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        let mut entered = false;
                        let result = gate.run::<()>(|| {
                            entered = true;
                            // Keep setup in flight until all other callers have returned.
                            decided.wait();
                            Err("partial setup")
                        });
                        if !entered {
                            decided.wait();
                        }
                        (entered, result)
                    })
                })
                .collect();
            jobs.into_iter()
                .map(|job| job.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(results.iter().filter(|(entered, _)| *entered).count(), 1);
        for (entered, result) in results {
            assert_eq!(
                result,
                Err(if entered {
                    "partial setup"
                } else {
                    "ENA initialization already attempted this boot"
                })
            );
        }
        assert!(
            gate.run::<()>(|| panic!("reopened after partial setup"))
                .is_err()
        );
    }

    #[test]
    fn refused_interrupt_route_never_starts_device_setup() {
        let denied = Err("invalidation incomplete");
        assert_eq!(
            with_interrupt_route::<()>(denied, |_, _| panic!("device setup after route refusal")),
            Err("invalidation incomplete")
        );
        for route in [(0xfee01000, 0x51), (0xfee00030, 0)] {
            assert_eq!(
                with_interrupt_route(Ok(route), |addr, data| Ok((addr, data))),
                Ok(route)
            );
        }
    }

    #[test]
    fn endpoint_requires_exact_live_function_and_memory_bar() {
        let dev = PciDevice {
            bus: 241, dev: 31, func: 7, vendor_id: 0x1d0f, device_id: 0xec21,
            class: 2, subclass: 1, prog_if: 3, bar0: 0x1_0000_0000,
        };
        let matches = |change: u8, mask: u32, base| endpoint_with(&dev, |b, d, f, reg| {
            assert_eq!((b, d, f), (241, 31, 7));
            let value = match reg {
                0 => 0xec21_1d0f, 4 => 2, 8 => 0x0201_0304, 12 => 0x0080_0000,
                _ => panic!(),
            };
            value ^ if change == reg { mask } else { 0 }
        }, |record, index| {
            assert_eq!((*record, index), (dev, 0));
            base
        });
        assert!(matches(8, 255, Some(dev.bar0)));
        // A failed configuration read also has the memory-enable bit set.
        assert!(!matches(4, !2u32, Some(dev.bar0)));
        for (reg, bit) in [(0, 1), (0, 1 << 16), (4, 2), (8, 256), (8, 1 << 24), (12, 1 << 16)] {
            assert!(!matches(reg, bit, Some(dev.bar0)));
        }
        assert!(!matches(0, 0, None));
        assert!(!matches(0, 0, Some(dev.bar0 + 4096)));
        for bad in [PciDevice { dev: 32, ..dev }, PciDevice { func: 8, ..dev }] {
            assert!(!endpoint_with(&bad, |_, _, _, _| panic!(), |_, _| panic!()));
        }
    }

    #[test]
    fn llq_ring_never_crosses_window_or_direct_map() {
        let base = 0x8000_0000;
        let bytes = (ENA_RING_DEPTH * LLQ_ENTRY_SIZE) as u64;
        let last = LLQ_BAR_WINDOW - bytes;
        let top = 255u64 << 39;
        assert_eq!(slots::llq_ring_base(base, last), Some(base + last));
        assert_eq!(slots::llq_ring_base(top - bytes, 0), Some(top - bytes));
        assert_eq!(slots::llq_ring_base(top - bytes, 8), None);
        assert_eq!(slots::llq_ring_base(0, 0), None);
        for shift in 1..8 {
            assert_eq!(slots::llq_ring_base(base, shift), None);
            assert_eq!(slots::llq_ring_base(base + shift, 0), None);
        }
        for off in [last + 8, u32::MAX as u64, u64::MAX - 7] {
            assert_eq!(slots::llq_ring_base(base, off), None);
        }
        assert_eq!(slots::llq_ring_base(u64::MAX - 7, 8), None);
    }

    #[test]
    fn request_ids_never_wrap_or_retry_unresolved_channels() {
        for cap in [0x0fff, u16::MAX] {
            let mut next = Some(1);
            for expected in 1..=cap {
                let issued = slots::begin_request(&mut next, cap).unwrap();
                assert_eq!(issued, expected);
                assert_eq!(slots::begin_request(&mut next, cap), None);
                let mut mismatch = slots::after_reply(issued, issued ^ 1, cap);
                assert_eq!(slots::begin_request(&mut mismatch, cap), None);
                next = slots::after_reply(issued, issued, cap);
            }
            assert_eq!(slots::begin_request(&mut next, cap), None);
        }
    }

    #[test]
    fn reordered_rx_never_posts_an_owned_buffer() {
        let mut owned = [0; ENA_RING_DEPTH / 64];
        let mut tail = RingCursor::new(ENA_RING_DEPTH as u16);
        let addr = |id: usize| Some(0x1000_0000 + (id * BUF_SIZE) as u64);
        for _ in 0..ENA_RING_DEPTH - 1 {
            post_rx_buffer(&mut tail, &mut owned, None, addr, |_, _| {});
        }
        // Completing 1 and 2 before 0 leaves buffer 0 live when SQ wraps.
        for (id, slot, expected) in [(1, 255, 255), (2, 0, 2), (0, 1, 1)] {
            assert!(own_take(&mut owned, id));
            assert!(!own_test(&owned, expected));
            post_rx_buffer(&mut tail, &mut owned, Some(id as usize), addr, |off, d| {
                assert_eq!(off, slot * RX_DESC_SIZE);
                assert_eq!(get_u16(d, 4) as usize, expected);
                assert_eq!(get_u32(d, 8) as u64, addr(expected).unwrap());
            });
            assert!(own_test(&owned, expected));
            assert_eq!(owned.iter().map(|w| w.count_ones()).sum::<u32>(), 255);
        }
        let before = (tail, owned);
        post_rx_buffer(&mut tail, &mut owned, Some(2), |_| panic!(), |_, _| panic!());
        assert_eq!((tail, owned), before);
        assert!(own_take(&mut owned, 5));
        let before = (tail, owned);
        post_rx_buffer(&mut tail, &mut owned, Some(5), |_| None, |_, _| panic!());
        assert_eq!((tail, owned), before);
    }

    #[test]
    fn stray_tx_stream_stops_at_one_lap_and_preserves_probe() {
        let mut head = RingCursor { counter: u16::MAX, depth: ENA_RING_DEPTH as u16 };
        let mut owned = [0; ENA_RING_DEPTH / 64];
        own_set(&mut owned, 7);
        let mut inflight = 1;
        let mut reads = 0;
        let mut probe = Some(99);
        assert!(reap_tx_batch(&mut head, &mut owned, &mut inflight, |off| {
            assert!(reads < ENA_RING_DEPTH);
            assert_eq!(off, ((reads + ENA_RING_DEPTH - 1) % ENA_RING_DEPTH) * TX_CDESC_SIZE);
            let mut c = [0; TX_CDESC_SIZE];
            c[3] = u8::from(reads != 0);
            reads += 1;
            c
        }));
        assert_eq!(reads, ENA_RING_DEPTH);
        assert_eq!(inflight, 1);
        assert!(own_test(&owned, 7));
        assert!(slots::take_drained_probe(&mut probe, own_test(&owned, 7), inflight).is_none());
        let mut c = [0; TX_CDESC_SIZE];
        c[0] = 7;
        assert!(!reap_tx_batch(&mut head, &mut owned, &mut inflight, |_| c));
        c[3] = 1;
        assert!(reap_tx_batch(&mut head, &mut owned, &mut inflight, |_| c));
        assert_eq!(slots::take_drained_probe(&mut probe, own_test(&owned, 7), inflight), Some(99));
        assert!(!reap_tx_batch(&mut head, &mut owned, &mut inflight, |_| panic!()));
    }

    #[test]
    fn missing_probe_fault_keeps_frame_until_reset() {
        let mut pages = AuxPages::empty();
        assert_eq!(pages.begin_probe(|| Some(42)), Ok(&42));
        assert!(finish_probe(&mut pages.probe, false, 0, true, true, 0).is_err());
        assert!(pages.begin_probe(|| panic!("replaced probe")).is_err());
        let mut released = None;
        assert!(pages.retire(true, |id| released = Some(id)));
        assert_eq!(released, Some(42));
    }

    #[test]
    fn stale_probe_verdict_requires_admit_refuse_and_fault() {
        assert!(slots::probe_tx_drained(false, 0));
        for (owned, inflight) in [(true, 0), (false, 1), (true, 1), (false, usize::MAX)] {
            assert!(!slots::probe_tx_drained(owned, inflight));
        }
        assert_eq!(stale_probe_verdict(true, true, 2), Ok(2));
        assert!(stale_probe_verdict(false, true, 1).is_err());
        assert!(stale_probe_verdict(true, false, 1).is_err());
        assert!(stale_probe_verdict(true, true, 0).is_err());
    }

    #[test]
    fn stale_probe_llq_entry_forces_dma_from_revoked_frame() {
        let revoked = 0x0000_0012_3456_7000u64;
        let e = encode_llq_tx_entry(&[0u8; STALE_PROBE_LEN], revoked, 3, true);
        let rest = get_u32(&e, 16) & 0xffff;
        let lo = get_u32(&e, 24) as u64;
        let hi = (get_u32(&e, 28) & 0xffff) as u64;
        assert_eq!(rest as usize, STALE_PROBE_LEN - LLQ_MAX_HEADER);
        let addr = hi << 32 | lo;
        assert!(
            addr >= revoked && addr < revoked + 4096,
            "DMA must target the revoked frame"
        );
    }

    #[test]
    fn tx_descriptor_layout_matches_linux_ena_eth_io_tx_desc() {
        let req_id = 0x0abc; // spans lo (10 bits) and hi (6 bits)
        let d = encode_tx_desc(0x0000_1234_5678_9000, 1514, req_id, true);
        let len_ctrl = get_u32(&d, 0);
        let meta = get_u32(&d, 4);
        assert_eq!(len_ctrl & 0xffff, 1514);
        assert_ne!(len_ctrl & TX_LEN_PHASE, 0);
        assert_ne!(len_ctrl & TX_LEN_FIRST, 0);
        assert_ne!(len_ctrl & TX_LEN_LAST, 0);
        assert_ne!(len_ctrl & TX_LEN_COMP_REQ, 0);
        let hi = (len_ctrl >> 16) & 0x3f;
        let lo = meta >> 22;
        assert_eq!((hi << 10) | lo, req_id as u32);
        assert_eq!(get_u32(&d, 8), 0x5678_9000);
        assert_eq!(get_u32(&d, 12), 0x1234);
        let d0 = encode_tx_desc(0, 60, 0, false);
        assert_eq!(get_u32(&d0, 0) & TX_LEN_PHASE, 0);
    }

    #[test]
    fn rx_descriptor_and_completion_layout() {
        let d = encode_rx_desc(0x0000_0002_1000_0800, 2048, 5, true);
        assert_eq!(get_u16(&d, 0), 2048);
        assert_eq!(
            d[3],
            RX_CTRL_PHASE | RX_CTRL_FIRST | RX_CTRL_LAST | RX_CTRL_COMP_REQ
        );
        assert_eq!(get_u16(&d, 4), 5);
        assert_eq!(get_u32(&d, 8), 0x1000_0800);
        assert_eq!(get_u16(&d, 12), 2);

        let mut c = [0u8; RX_CDESC_SIZE];
        assert_eq!(decode_rx_cdesc(&c, true), None);
        let st = RX_CDESC_PHASE | RX_CDESC_FIRST | RX_CDESC_LAST;
        c[0..4].copy_from_slice(&st.to_le_bytes());
        c[4..6].copy_from_slice(&60u16.to_le_bytes());
        c[6..8].copy_from_slice(&9u16.to_le_bytes());
        assert_eq!(
            decode_rx_cdesc(&c, true),
            Some(RxCompletion {
                req_id: 9,
                len: 60,
                first: true,
                last: true
            })
        );
        assert_eq!(decode_rx_cdesc(&c, false), None);
    }

    #[test]
    fn admin_command_layouts() {
        let cq = admin_create_cq(7, true, 0x0000_0003_0000_1000, 64, RX_CDESC_SIZE);
        assert_eq!(get_u16(&cq, 0), 7);
        assert_eq!(cq[2], ADMIN_CREATE_CQ);
        assert_eq!(cq[3], 1);
        assert_eq!(cq[5], 4);
        assert_eq!(get_u16(&cq, 6), 64);
        assert_eq!(get_u32(&cq, 12), 0x1000);
        assert_eq!(get_u16(&cq, 16), 3);

        let sq = admin_create_sq(8, false, true, 2, 0x5000, 64);
        assert_eq!(sq[2], ADMIN_CREATE_SQ);
        assert_eq!(sq[3], 0);
        assert_eq!(sq[4] >> 5, DIRECTION_TX);
        assert_eq!(sq[6] & 0xf, PLACEMENT_HOST);
        assert_eq!(sq[7] & 1, 1);
        assert_eq!(get_u16(&sq, 8), 2);
        assert_eq!(get_u16(&sq, 10), 64);
        assert_eq!(get_u32(&sq, 12), 0x5000);
        assert_eq!(
            admin_create_sq(1, true, false, 0, 0, 64)[4] >> 5,
            DIRECTION_RX
        );

        let gf = admin_get_feature(1, true, FEATURE_DEVICE_ATTRIBUTES);
        assert_eq!(
            (gf[2], gf[17]),
            (ADMIN_GET_FEATURE, FEATURE_DEVICE_ATTRIBUTES)
        );
        let mtu = admin_set_mtu(2, true, 1500);
        assert_eq!(
            (mtu[2], mtu[17], get_u32(&mtu, 20)),
            (ADMIN_SET_FEATURE, FEATURE_MTU, 1500)
        );

        let mut resp = [0u8; ADMIN_ENTRY_SIZE];
        resp[0..2].copy_from_slice(&3u16.to_le_bytes());
        resp[3] = 1;
        resp[8..10].copy_from_slice(&4u16.to_le_bytes());
        resp[12..16].copy_from_slice(&0x1008u32.to_le_bytes());
        resp[16..20].copy_from_slice(&0x2000u32.to_le_bytes());
        resp[20..24].copy_from_slice(&0x2004u32.to_le_bytes());
        resp[32..38].copy_from_slice(&[2, 0, 0, 0xaa, 0xbb, 0xcc]);
        assert!(decode_acq_entry(&resp, false).is_none());
        let c = decode_acq_entry(&resp, true).unwrap();
        assert_eq!((c.cmd_id, c.status), (3, 0));
        assert_eq!(parse_create_sq_resp(&c), (4, 0x1008));
        assert_eq!(parse_create_cq_resp(&c).2, 0x2000);
        // Linux ena_admin_acq_create_cq_resp_desc: the unmask register follows
        // the head doorbell; it must pass the same doorbell-window admission.
        assert_eq!(parse_create_cq_unmask(&c), 0x2004);
        assert!(doorbell_offset_admitted(parse_create_cq_unmask(&c) as usize));
        assert_eq!(INTR_REG_UNMASK, 0x4000_0000);
        assert_eq!(parse_dev_attr_mac(&c), [2, 0, 0, 0xaa, 0xbb, 0xcc]);
    }

    #[test]
    fn cursor_phase_flips_every_wrap_including_u16_overflow() {
        let mut c = RingCursor::new(64);
        assert!(c.phase());
        for i in 0..64 {
            assert_eq!(c.slot(), i);
            c.advance();
        }
        assert_eq!(c.slot(), 0);
        assert!(!c.phase());
        c.counter = u16::MAX;
        assert_eq!(c.slot(), 63);
        assert!(!c.phase());
        c.advance();
        assert_eq!((c.slot(), c.phase()), (0, true));
    }

    /// Simulated ENA device: consumes SQ descriptors up to the doorbell value and writes
    /// completions with its own phase tracking, exactly as the hardware does.
    struct FakeDev {
        sq_head: RingCursor,
        cq_tail: RingCursor,
    }

    impl FakeDev {
        fn new() -> Self {
            Self {
                sq_head: RingCursor::new(ENA_RING_DEPTH as u16),
                cq_tail: RingCursor::new(ENA_RING_DEPTH as u16),
            }
        }
    }

    #[test]
    fn simulated_tx_rx_dma_rings_across_many_wraps() {
        const D: usize = ENA_RING_DEPTH;
        let mut tx_sq = vec![0u8; D * TX_DESC_SIZE];
        let mut tx_cq = vec![0u8; D * TX_CDESC_SIZE];
        let mut rx_sq = vec![0u8; D * RX_DESC_SIZE];
        let mut rx_cq = vec![0u8; D * RX_CDESC_SIZE];
        let mut tx_tail = RingCursor::new(D as u16);
        let mut tx_cq_head = RingCursor::new(D as u16);
        let mut rx_tail = RingCursor::new(D as u16);
        let mut rx_cq_head = RingCursor::new(D as u16);
        let mut txdev = FakeDev::new();
        let mut rxdev = FakeDev::new();
        let mut inflight = 0usize;

        let post_rx = |rx_sq: &mut Vec<u8>, rx_tail: &mut RingCursor| {
            let s = rx_tail.slot();
            let d = encode_rx_desc(
                0x10_0000 + (s * BUF_SIZE) as u64,
                BUF_SIZE as u16,
                s as u16,
                rx_tail.phase(),
            );
            rx_sq[s * RX_DESC_SIZE..][..RX_DESC_SIZE].copy_from_slice(&d);
            rx_tail.advance();
        };
        for _ in 0..D - 1 {
            post_rx(&mut rx_sq, &mut rx_tail);
        }

        let mut sent = 0u16;
        let mut received = 0u16;
        for round in 0..(20 * D as u32) {
            // Driver transmits a burst (bounded by free slots).
            let burst = (round % 7) as usize + 1;
            for _ in 0..burst {
                if inflight >= D - 1 {
                    break;
                }
                let s = tx_tail.slot();
                let d = encode_tx_desc(
                    0x20_0000 + (s * BUF_SIZE) as u64,
                    60 + (sent % 100),
                    s as u16,
                    tx_tail.phase(),
                );
                tx_sq[s * TX_DESC_SIZE..][..TX_DESC_SIZE].copy_from_slice(&d);
                tx_tail.advance();
                inflight += 1;
                sent = sent.wrapping_add(1);
            }
            // Device consumes TX up to doorbell, validates phase/req_id, completes.
            while txdev.sq_head.counter != tx_tail.counter {
                let s = txdev.sq_head.slot();
                let lc = get_u32(&tx_sq[s * TX_DESC_SIZE..], 0);
                assert_eq!(
                    (lc & TX_LEN_PHASE) != 0,
                    txdev.sq_head.phase(),
                    "stale TX descriptor"
                );
                let req =
                    (((lc >> 16) & 0x3f) << 10) | (get_u32(&tx_sq[s * TX_DESC_SIZE..], 4) >> 22);
                assert_eq!(req as usize, s);
                let cs = txdev.cq_tail.slot() * TX_CDESC_SIZE;
                tx_cq[cs..cs + 2].copy_from_slice(&(req as u16).to_le_bytes());
                tx_cq[cs + 3] = txdev.cq_tail.phase() as u8;
                txdev.cq_tail.advance();
                txdev.sq_head.advance();
                // Each TX loops back as an RX frame if a buffer is posted.
                if rxdev.sq_head.counter != rx_tail.counter {
                    let rs = rxdev.sq_head.slot();
                    let rd = &rx_sq[rs * RX_DESC_SIZE..][..RX_DESC_SIZE];
                    assert_eq!(
                        (rd[3] & RX_CTRL_PHASE) != 0,
                        rxdev.sq_head.phase(),
                        "stale RX descriptor"
                    );
                    let id = get_u16(rd, 4);
                    let cs = rxdev.cq_tail.slot() * RX_CDESC_SIZE;
                    let mut st = RX_CDESC_FIRST | RX_CDESC_LAST;
                    if rxdev.cq_tail.phase() {
                        st |= RX_CDESC_PHASE;
                    }
                    rx_cq[cs..cs + 4].copy_from_slice(&st.to_le_bytes());
                    rx_cq[cs + 4..cs + 6].copy_from_slice(&((lc & 0xffff) as u16).to_le_bytes());
                    rx_cq[cs + 6..cs + 8].copy_from_slice(&id.to_le_bytes());
                    rxdev.cq_tail.advance();
                    rxdev.sq_head.advance();
                }
            }
            // Driver reaps TX completions.
            loop {
                let s = tx_cq_head.slot() * TX_CDESC_SIZE;
                let c: [u8; 8] = tx_cq[s..s + 8].try_into().unwrap();
                match decode_tx_cdesc(&c, tx_cq_head.phase()) {
                    Some(id) => {
                        assert_eq!(id as usize, tx_cq_head.slot());
                        tx_cq_head.advance();
                        inflight -= 1;
                    }
                    None => break,
                }
            }
            // Driver drains RX and recycles buffers.
            loop {
                let s = rx_cq_head.slot() * RX_CDESC_SIZE;
                let c: [u8; 16] = rx_cq[s..s + 16].try_into().unwrap();
                let Some(comp) = decode_rx_cdesc(&c, rx_cq_head.phase()) else {
                    break;
                };
                assert!(comp.first && comp.last);
                assert_eq!(comp.req_id as usize, rx_cq_head.slot());
                assert_eq!(comp.len, 60 + (received % 100));
                received = received.wrapping_add(1);
                rx_cq_head.advance();
                post_rx(&mut rx_sq, &mut rx_tail);
            }
        }
        assert_eq!(inflight, 0);
        assert_eq!(sent, received);
        assert!(sent as usize > 20 * D, "test must wrap many times");
    }

    #[test]
    fn hostile_completions_never_double_complete() {
        let mut m = [0u64; ENA_RING_DEPTH / 64];
        // Never posted, out of ring: rejected.
        assert!(!own_take(&mut m, 3));
        assert!(!own_take(&mut m, ENA_RING_DEPTH as u16));
        assert!(!own_take(&mut m, u16::MAX));
        own_set(&mut m, 3);
        own_set(&mut m, 200);
        assert!(own_test(&m, 200));
        // Each posting completes exactly once.
        assert!(own_take(&mut m, 3));
        assert!(!own_take(&mut m, 3));
        assert!(own_take(&mut m, 200));
        assert_eq!(m, [0; ENA_RING_DEPTH / 64]);
        // RX gate: length bounded by the posted buffer and the caller.
        assert_eq!(slots::rx_accept(true, true, 3, 60, 1514, true), Some(60));
        assert_eq!(slots::rx_accept(true, true, 3, 60, 1514, false), None);
        assert_eq!(slots::rx_accept(true, true, 3, 0, 1514, true), None);
        assert_eq!(slots::rx_accept(true, true, 3, 1515, 1514, true), None);
        assert_eq!(
            slots::rx_accept(true, true, 3, BUF_SIZE as u16 + 1, 9000, true),
            None
        );
        assert_eq!(slots::rx_accept(true, false, 3, 60, 1514, true), None);
        assert_eq!(slots::rx_accept(true, true, 256, 60, 1514, true), None);
    }

    #[test]
    fn doorbell_roles_only_allow_shared_unmask() {
        let distinct = [0x1000, 0x1004, 0x1008, 0x100c, 0x1010, 0x1014];
        for enabled in 0..16 {
            let mut offsets = distinct;
            for i in 2..6 {
                if enabled & (1 << (i - 2)) == 0 {
                    offsets[i] = 0;
                }
            }
            assert!(slots::separate_doorbells(offsets));
            for i in 0..6 {
                for j in i + 1..6 {
                    let mut conflicting = offsets;
                    conflicting[j] = conflicting[i];
                    assert_eq!(
                        slots::separate_doorbells(conflicting),
                        i == 4 || offsets[i] == 0
                    );
                }
            }
        }
    }

    #[test]
    fn doorbell_admission_and_slot_offsets() {
        for bad in [
            0,
            0x2c,
            0x54,
            0xfff,
            0x1001,
            ENA_DOORBELL_WINDOW,
            usize::MAX,
        ] {
            assert!(!doorbell_offset_admitted(bad));
        }
        assert!(doorbell_offset_admitted(0x1000));
        for t in 0..=u16::MAX {
            let o = admin_slot_offset(t);
            assert!(o + ADMIN_ENTRY_SIZE <= 4096 && o % 64 == 0);
            assert!(io_slot_offset(t, RX_CDESC_SIZE) + RX_CDESC_SIZE <= 4096);
        }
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

    fn trace_bytes(s: &str) -> AdminEntry {
        let mut e = [0u8; 64];
        for (i, b) in s.split_whitespace().enumerate() {
            e[i] = u8::from_str_radix(b, 16).unwrap();
        }
        e
    }

    // Bytes from docs/traces/ena-linux-c8a.large-al2023.txt (Linux 2.17.4g, c8a.large).
    #[test]
    fn llq_negotiation_matches_linux_trace() {
        let get = trace_bytes(
            "05 00 00 01 00 00 00 00 02 00 00 00 00 04 00 00 01 00 01 00 05 00 01 00 \
             02 00 02 00 02 00 02 00 01 01 00 04 03 00 00 04",
        );
        let caps = parse_llq_caps(&AdminCompletion {
            cmd_id: 5,
            status: 0,
            raw: get,
        });
        assert_eq!((caps.max_llq_num, caps.max_llq_depth), (2, 0x400));
        assert_eq!((caps.accel_supported, caps.max_tx_burst_bytes), (3, 0x400));
        assert!(caps.usable(ENA_RING_DEPTH as u16));
        assert!(!LlqCaps { stride: 1, ..caps }.usable(ENA_RING_DEPTH as u16));

        let linux = trace_bytes(
            "09 00 09 01 00 00 00 00 00 00 00 00 00 00 00 00 00 04 00 00 00 00 00 00 \
             00 00 00 00 00 00 01 00 00 00 01 00 00 00 02 00 00 00 02 00 00 00 00 00",
        );
        // The trace stops at byte 48 (accel_mode is beyond it).
        assert_eq!(
            &admin_set_llq(9, true, caps.accel_supported)[..48],
            &linux[..48]
        );
        assert_eq!(get_u16(&admin_set_llq(9, true, 3), 48), 3);
        assert_eq!(get_u16(&admin_set_llq(9, true, 1), 48), 1);
    }

    /// Compare the first 48 bytes (the trace's width) against a Linux command.
    fn assert_linux(ours: AdminEntry, linux: &str) {
        assert_eq!(&ours[..48], &trace_bytes(linux)[..48], "vs Linux: {linux}");
    }

    #[test]
    fn pre_create_sequence_matches_linux_trace() {
        // GET MAX_QUEUES_EXT v1, GET LLQ v1, GET HW_TIMESTAMP v1, GET 20, GET RSS_IND v1.
        assert_linux(
            admin_get_feature_v(2, true, FEATURE_MAX_QUEUES_EXT, 1),
            "02 00 08 01 00 00 00 00 00 00 00 00 00 00 00 00 00 07 01",
        );
        assert_linux(
            admin_get_feature_v(5, true, FEATURE_LLQ, 1),
            "05 00 08 01 00 00 00 00 00 00 00 00 00 00 00 00 00 04 01",
        );
        assert_linux(
            admin_get_feature(3, true, FEATURE_AENQ_CONFIG),
            "03 00 08 01 00 00 00 00 00 00 00 00 00 00 00 00 00 1a",
        );
        assert_linux(
            admin_get_feature(4, true, FEATURE_STATELESS_OFFLOAD),
            "04 00 08 01 00 00 00 00 00 00 00 00 00 00 00 00 00 0b",
        );
        assert_linux(
            admin_get_feature_v(0xa, true, FEATURE_HW_TIMESTAMP, 1),
            "0a 00 08 01 00 00 00 00 00 00 00 00 00 00 00 00 00 1f 01",
        );
        assert_linux(
            admin_get_feature(0xb, true, FEATURE_20),
            "0b 00 08 01 00 00 00 00 00 00 00 00 00 00 00 00 00 14",
        );
        assert_linux(
            admin_get_feature_v(0xc, true, FEATURE_RSS_IND_TABLE, 1),
            "0c 00 08 01 00 00 00 00 00 00 00 00 00 00 00 00 00 0c 01",
        );
        // SET AENQ: device supports 0xff, Linux enables 0xdf at byte 24.
        assert_linux(
            admin_set_aenq(8, true, 0xff),
            "08 00 09 01 00 00 00 00 00 00 00 00 00 00 00 00 00 1a 00 00 00 00 00 00 df",
        );
        // RSS hash function: GET indirect, GET, SET Toeplitz init 0xffffffff.
        let key = 0x1_0608_0000;
        assert_linux(
            admin_get_rss_hash_fn(0xd, true, key),
            "0d 00 08 05 30 00 00 00 00 00 08 06 01 00 00 00 00 0a",
        );
        assert_linux(
            admin_get_feature(0xe, true, FEATURE_RSS_HASH_FUNCTION),
            "0e 00 08 01 00 00 00 00 00 00 00 00 00 00 00 00 00 0a",
        );
        assert_linux(
            admin_set_rss_hash_fn(0xf, true, key),
            "0f 00 09 05 30 00 00 00 00 00 08 06 01 00 00 00 00 0a 00 00 00 00 00 00 \
             02 00 00 00 ff ff ff ff",
        );
        let k = encode_rss_hash_ctrl();
        assert_eq!(get_u32(&k, 0), 10);
        // HOST_ATTR (first send; Linux's second adds a debug area we do not have).
        assert_linux(
            admin_set_host_attr(0, true, 0x1_013e_7000),
            "00 00 09 01 00 00 00 00 00 00 00 00 00 00 00 00 00 1c 00 00 00 70 3e 01 01",
        );
        assert_linux(
            admin_set_mtu(0x11, true, 9001),
            "11 00 09 01 00 00 00 00 00 00 00 00 00 00 00 00 00 0e 00 00 29 23",
        );
    }

    #[test]
    fn llq_create_sq_matches_linux_trace() {
        let linux = trace_bytes("15 00 01 01 20 00 03 01 03 00 00 04");
        let e = admin_create_sq_llq(0x15, true, 3, 0x400);
        assert_eq!(&e[..12], &linux[..12]);
        assert!(e[12..24].iter().all(|&b| b == 0), "no host ring address");
        let resp = trace_bytes("15 00 00 01 00 00 00 00 01 00 00 00 20 10 00 00 00 00 04 00");
        let c = AdminCompletion {
            cmd_id: 0x15,
            status: 0,
            raw: resp,
        };
        assert_eq!(parse_create_sq_resp(&c), (1, 0x1020));
        assert_eq!(parse_create_sq_llq_offset(&c), 0x4_0000);
    }

    #[test]
    fn llq_tx_entry_layout() {
        let small: [u8; 60] = core::array::from_fn(|i| i as u8);
        let e = encode_llq_tx_entry(&small, 0x1_2345_6000, 0x7ff, true);
        let w = |o| get_u32(&e, o);
        assert_eq!(
            w(0) & (1 << 23 | 1 << 14 | 1 << 20 | 1 << 21),
            1 << 23 | 1 << 14 | 1 << 20 | 1 << 21
        );
        assert_ne!(w(0) & TX_LEN_FIRST, 0);
        assert_ne!(w(0) & TX_LEN_PHASE, 0);
        // Whole frame inline: no DMA buffer, length 0, header_length 60.
        assert_eq!(w(16) & 0xffff, 0);
        assert_eq!((w(24), w(28) & 0xffff, w(28) >> 24), (0, 0, 60));
        assert_eq!((w(16) >> TX_LEN_REQ_ID_HI_SHIFT) & 0x3f, 1);
        assert_eq!((w(20) >> TX_META_REQ_ID_LO_SHIFT) & 0x3ff, 0x3ff);
        assert_eq!(&e[32..92], &small[..]);

        let big = [0xabu8; 1514];
        let e = encode_llq_tx_entry(&big, 0x1_2345_6000, 0, false);
        let w = |o| get_u32(&e, o);
        assert_eq!(w(0) & TX_LEN_PHASE, 0);
        assert_eq!(w(16) & 0xffff, (1514 - LLQ_MAX_HEADER) as u32);
        let addr = 0x1_2345_6000u64 + LLQ_MAX_HEADER as u64;
        assert_eq!((w(24), w(28) & 0xffff), (addr as u32, (addr >> 32) as u32));
        assert_eq!(w(28) >> 24, LLQ_MAX_HEADER as u32);
        assert_ne!(w(16) & TX_LEN_LAST, 0);
    }

    #[test]
    fn host_info_matches_linux_driver_identity() {
        let h = encode_host_info(0x2700, 4);
        // driver_version 2.18.0 'g' (amzn-drivers master; AL2023 c8a ran 2.17.4g).
        assert_eq!(&h[172..176], &[2, 18, 0, b'g']);
        let f = u32::from_le_bytes(h[192..196].try_into().unwrap());
        assert_eq!(f, 0xdc);
        // Never claim features whose wire format this driver does not handle.
        assert_eq!(f & (1 << 1 | 1 << 8 | 1 << 9), 0);
        assert_eq!(u16::from_le_bytes([h[186], h[187]]), 0x2700);
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    // Independent two-sample oracle for each phase, including zero budget.
    #[kani::proof]
    #[kani::unwind(40)]
    fn prove_ena_reset_sequence() {
        let samples: [[u32; 2]; 2] = kani::any();
        let limit: u32 = kani::any();
        kani::assume(limit <= 2);
        let mut trace = (0usize, [0usize; 2]);
        let result = reset_sequence(
            &mut trace,
            |t, value| {
                assert!(t.0 < 2 && value == if t.0 == 0 { 1 } else { 0 });
                t.0 += 1;
            },
            |t| {
                let phase = t.0 - 1;
                let index = t.1[phase];
                t.1[phase] += 1;
                samples[phase][index]
            },
            limit,
        );
        assert!(trace.0 == 2);
        let mut counts = [0usize; 2];
        let mut expected = Ok(());
        for phase in 0..2 {
            if expected.is_err() {
                break;
            }
            expected = Err("ENA device status timeout");
            for i in 0..limit as usize {
                counts[phase] += 1;
                let status = samples[phase][i];
                if status == u32::MAX {
                    expected = Err("ENA device status unavailable");
                    break;
                }
                if (status & 8 != 0) == (phase == 0) {
                    expected = Ok(());
                    break;
                }
            }
        }
        assert!(trace.1 == counts && result == expected);
    }

    /// Two buffers per direction plus all eight ring slots. Tags identify
    /// individual transfers independently of the symbolic allocator error.
    #[kani::proof]
    #[kani::unwind(14)]
    fn prove_ena_stage_prefix() {
        let fail: u8 = kani::any();
        let error: u16 = kani::any();
        let mut attempts = 0u8;
        let mut returned = 0u8;
        let result = stage_queues::<_, _, 2>(
            || u8::MAX,
            || {
                let tag = attempts;
                attempts += 1;
                if tag == fail { Err(error) } else { Ok(tag) }
            },
            |tag| {
                assert!(tag == returned && tag < fail);
                returned += 1;
            },
        );
        if fail < 12 {
            assert!(attempts == fail + 1 && returned == fail);
            assert!(result == Err(error));
        } else {
            assert!(attempts == 12 && returned == 0);
            assert!(result == Ok(([0, 1], [2, 3], [4, 5, 6, 7, 8, 9, 10, 11])));
        }
    }

    /// Check the production register selection and decoding against an
    /// arbitrary snapshot. Actual PCI serialization remains a premise.
    #[kani::proof]
    fn prove_ena_endpoint_snapshot() {
        let dev = PciDevice {
            bus: kani::any(), dev: kani::any(), func: kani::any(),
            vendor_id: kani::any(), device_id: kani::any(), class: kani::any(),
            subclass: kani::any(), prog_if: kani::any(), bar0: kani::any(),
        };
        let id: u32 = kani::any();
        let cmd: u32 = kani::any();
        let class: u32 = kani::any();
        let header: u32 = kani::any();
        let base: Option<u64> = kani::any();
        let valid = dev.dev < 32 && dev.func < 8 && dev.bar0 != 0 && dev.is_aws_ena();
        let admitted = endpoint_with(&dev, |b, d, f, offset| {
            assert!(valid && (b, d, f) == (dev.bus, dev.dev, dev.func));
            match offset {
                0 => id, 4 => cmd, 8 => class, 12 => header, _ => panic!(),
            }
        }, |record, index| {
            assert!(valid && record == &dev && index == 0);
            base
        });
        assert_eq!(admitted, valid
            && id as u16 == dev.vendor_id && (id >> 16) as u16 == dev.device_id
            && (class >> 24) as u8 == dev.class && (class >> 16) as u8 == dev.subclass
            && (class >> 8) as u8 == dev.prog_if && ((header >> 16) as u8 & 127) == 0
            && cmd != u32::MAX && cmd & 2 != 0 && base == Some(dev.bar0) && dev.bar0 & 15 == 0
            && dev.bar0 <= (255u64 << 39) - 0x4000);
    }

    /// @proves_module:ena
    /// Arbitrary host/RSS occupancy and two independent reset observations.
    /// Role tags distinguish callback tokens even for equal payloads. This
    /// checks transfer, not physical address uniqueness or DMA quiescence.
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_ena_probe_reset_transfer() {
        let id: u64 = kani::any();
        let peers: [Option<u64>; 3] = kani::any();
        let (revoked, owned, inflight, admitted, refused, faults) = kani::any();
        let mut pages = AuxPages {
            host: peers[0].map(|v| (0usize, v)),
            rss_get: peers[1].map(|v| (1, v)),
            rss_set: peers[2].map(|v| (2, v)),
            probe: None,
        };
        let mut expected = [pages.host, pages.rss_get, pages.rss_set, None];
        let probe = (3, id);
        assert_eq!(pages.begin_probe(|| Some(probe)), Ok(&probe));
        let direct = if revoked {
            finish_probe(&mut pages.probe, owned, inflight, admitted, refused, faults).ok()
        } else {
            None
        };
        let ready = revoked && admitted && refused && faults != 0 && !owned && inflight == 0;
        assert_eq!(direct, ready.then_some((probe, faults)));
        if !ready {
            let mut allocated = false;
            assert!(pages.begin_probe(|| {
                allocated = true;
                Some((3, !id))
            }).is_err());
            assert!(!allocated);
        }
        expected[3] = (!ready).then_some(probe);
        assert_eq!([pages.host, pages.rss_get, pages.rss_set, pages.probe], expected);
        let mut sent = [None; 4];
        let mut reset = false;
        for acked in kani::any::<[bool; 2]>() {
            let result = pages.retire(acked, |page| {
                assert!(sent[page.0].replace(page).is_none());
            });
            assert_eq!(result, acked);
            reset |= acked;
            assert_eq!(sent, if reset { expected } else { [None; 4] });
            let held = [pages.host, pages.rss_get, pages.rss_set, pages.probe];
            assert_eq!(held, if reset { [None; 4] } else { expected });
        }
    }

    /// @proves_module:ena
    #[kani::proof]
    fn prove_ena_probe_release() {
        let original: Option<u64> = kani::any();
        let mut frame = original;
        let (owned, inflight, admitted, refused, faults) = kani::any();
        let got = finish_probe(&mut frame, owned, inflight, admitted, refused, faults).ok();
        if admitted && refused && faults != 0 && !owned && inflight == 0 {
            assert_eq!(got, original.map(|id| (id, faults)));
            assert!(frame.is_none());
        } else {
            assert!(got.is_none());
            assert_eq!(frame, original);
        }
    }

    /// @proves_module:ena
    /// This checks the verdict, not the provenance of a device fault.
    #[kani::proof]
    fn prove_ena_stale_probe_verdict() {
        let admitted: bool = kani::any();
        let refused: bool = kani::any();
        let faults: usize = kani::any();
        let result = stale_probe_verdict(admitted, refused, faults).ok();
        assert_eq!(
            result,
            (admitted && refused && faults != 0).then_some(faults)
        );
    }

    /// @proves_module:ena
    /// TX reap over a hostile completion queue (production `own_set` /
    /// `own_take`): whatever `req_id`s the device writes, in-flight never
    /// underflows and each posted slot is reclaimed at most once.
    #[kani::proof]
    #[kani::unwind(5)]
    fn prove_ena_reap_hostile_req_ids() {
        let mut m = [0u64; ENA_RING_DEPTH / 64];
        let posted: [u8; 2] = kani::any();
        let mut inflight = 0usize;
        for p in posted {
            if !own_test(&m, p as usize) {
                own_set(&mut m, p as usize);
                inflight += 1;
            }
        }
        let ids: [u16; 4] = kani::any();
        let mut reclaimed = 0usize;
        for id in ids {
            if own_take(&mut m, id) {
                assert!(posted.contains(&(id as u8)) && (id as usize) < ENA_RING_DEPTH);
                assert!(inflight > 0);
                inflight -= 1;
                reclaimed += 1;
            }
        }
        assert!(reclaimed <= 2 && inflight + reclaimed <= 2);
    }

    /// @proves_module:ena
    /// Every admin slot the driver writes or polls lies inside its owned 4 KiB frame.
    #[kani::proof]
    fn prove_ena_admin_slot_in_frame() {
        let c: u16 = kani::any();
        let off = admin_slot_offset(c);
        assert!(off % ADMIN_ENTRY_SIZE == 0);
        assert!(off + ADMIN_ENTRY_SIZE <= 4096);
    }

    /// @proves_module:ena
    /// Advancing one I/O descriptor changes phase exactly at the ring boundary,
    /// including when the free-running counter wraps from 65535 to zero.
    #[kani::proof]
    fn prove_ena_io_cursor_wrap() {
        let counter: u16 = kani::any();
        let mut cursor = RingCursor {
            counter,
            depth: ENA_RING_DEPTH as u16,
        };
        let slot = usize::from(counter) % ENA_RING_DEPTH;
        let phase = (usize::from(counter) / ENA_RING_DEPTH) % 2 == 0;
        assert_eq!(cursor.slot(), slot);
        assert_eq!(cursor.phase(), phase);
        cursor.advance();
        assert_eq!(cursor.slot(), (slot + 1) % ENA_RING_DEPTH);
        assert_eq!(cursor.phase(), phase ^ (slot + 1 == ENA_RING_DEPTH));
    }

    /// @proves_module:ena
    /// I/O descriptor/completion slots of every size used stay inside one 4 KiB frame.
    #[kani::proof]
    fn prove_ena_io_slot_in_frame() {
        let c: u16 = kani::any();
        for sz in [TX_DESC_SIZE, TX_CDESC_SIZE, RX_DESC_SIZE, RX_CDESC_SIZE] {
            assert!(io_slot_offset(c, sz) + sz <= 4096);
        }
    }

    /// @proves_module:ena
    /// Any admitted device-reported doorbell is a 4-byte register inside the window and
    /// outside the control registers.
    #[kani::proof]
    fn prove_ena_doorbell_admission() {
        let off: usize = kani::any();
        if doorbell_offset_admitted(off) {
            assert!(off >= 0x1000 && off % 4 == 0 && off + 4 <= ENA_DOORBELL_WINDOW);
        }
    }

    #[kani::proof]
    #[kani::unwind(7)]
    fn prove_ena_doorbell_byte_separation() {
        let layout: [u32; 6] = kani::any();
        let a: usize = kani::any();
        let b: usize = kani::any();
        kani::assume(a < b && b < 6 && a < 4);
        let left = layout[a] as usize;
        let right = layout[b] as usize;
        kani::assume(doorbell_offset_admitted(left) && doorbell_offset_admitted(right));
        if slots::separate_doorbells(layout) {
            assert!(left + 4 <= right || right + 4 <= left);
        }
    }

    /// @proves_module:ena
    /// Decode only the cursor's phase; ignored status bits must not change payload fields.
    #[kani::proof]
    fn prove_ena_rx_completion_phase_and_fields() {
        let bytes: [u8; RX_CDESC_SIZE] = kani::any();
        let cursor = RingCursor {
            counter: kani::any(),
            depth: ENA_RING_DEPTH as u16,
        };
        let decoded = decode_rx_cdesc(&bytes, cursor.phase());
        let matching = ((bytes[3] & 1) != 0) == cursor.phase();
        assert_eq!(decoded.is_some(), matching);
        if let Some(c) = decoded {
            assert_eq!(c.first, bytes[3] & 4 != 0);
            assert_eq!(c.last, bytes[3] & 8 != 0);
            assert_eq!(c.len, u16::from_le_bytes([bytes[4], bytes[5]]));
            assert_eq!(c.req_id, u16::from_le_bytes([bytes[6], bytes[7]]));
        }
    }

    /// @proves_module:ena
    /// An admitted completion fits its slot, backing frame and caller's output.
    #[kani::proof]
    fn prove_ena_rx_buf_index_bounded() {
        let req_id: u16 = kani::any();
        let id = req_id as usize;
        let (first, last, len, cap) = kani::any();
        let before: [u64; ENA_RING_DEPTH / 64] = kani::any();
        let mut after = before;
        let owned = own_take(&mut after, req_id);
        let word = id / 64;
        let mask = 1u64 << (id % 64);
        assert_eq!(owned, id < ENA_RING_DEPTH && before[word] & mask != 0);
        let witness: usize = kani::any();
        kani::assume(witness < before.len());
        assert_eq!(
            after[witness],
            if witness == word {
                before[witness] & !mask
            } else {
                before[witness]
            }
        );
        assert!(!own_take(&mut after, req_id)); // no intervening repost
        let accepted = slots::rx_accept(first, last, req_id, len, cap, owned);
        let n = len as usize;
        let expected =
            first && last && owned && id < ENA_RING_DEPTH && n != 0 && n <= BUF_SIZE && n <= cap;
        assert_eq!(accepted, expected.then_some(n));
        if let Some(count) = accepted {
            assert!(id / BUFS_PER_FRAME < BUF_FRAMES);
            assert!((id % BUFS_PER_FRAME) * BUF_SIZE + count <= 4096);
            assert!(count <= cap);
        }
    }
}
