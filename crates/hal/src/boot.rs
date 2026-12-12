//! Normalized boot handoff data passed from the bootloader to `kernel::kmain`.
//!
//! Pure cores verified by Verus (root `crates/hal/verus/boot.rs`, every
//! input): [`push_plan`] (region table never indexed out of bounds, merges
//! only exactly adjacent ranges) and [`host_key::next_state`] (the host-key
//! slot protocol: only `set` fills it, only one `take` empties it, and once
//! taken or closed it can never hold a key again).

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PAGE_SIZE: u64 = 4096;
#[cfg(any(not(kani), feature = "kani-full-boot-map"))]
pub const MAX_MEMORY_REGIONS: usize = 128;
#[cfg(all(kani, not(feature = "kani-full-boot-map")))]
pub const MAX_MEMORY_REGIONS: usize = 4;

/// A contiguous range of usable physical RAM (4 KiB page-aligned).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryRegion {
    pub start: u64,
    pub len: u64,
}

impl MemoryRegion {
    pub const EMPTY: Self = Self { start: 0, len: 0 };

    #[inline]
    pub const fn end(&self) -> u64 {
        self.start.saturating_add(self.len)
    }
}

/// Platform-independent boot information handed off after `ExitBootServices`.
#[derive(Debug, Clone, Copy)]
pub struct BootInfo {
    pub usable_regions: [MemoryRegion; MAX_MEMORY_REGIONS],
    pub usable_region_count: usize,
    pub total_usable_bytes: u64,
    /// Physical address of the ACPI RSDP (v2 preferred, v1 fallback) if present.
    pub rsdp_addr: Option<u64>,
    /// Where the snapshot sealing host key came from (the key itself lives in
    /// [`host_key`], never in `BootInfo`).
    pub host_key: HostKeySource,
    /// Control-plane tenant memory quota (`RkMemMax`), applied at launch as
    /// the parent cgroup's `memory.max`.
    pub mem_quota: MemQuotaSource,
}

/// Provenance of the snapshot-image sealing host key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKeySource {
    /// No `RkSnapKey`: images seal under a random per-boot key.
    PerBoot,
    /// `RkSnapKey` loaded (boot-services-only variable).
    Firmware,
    /// `RkSnapKey` present but refused; per-boot key used.
    Rejected(&'static str),
}

/// Provenance of the control-plane tenant memory quota.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum MemQuotaSource {
    /// No `RkMemMax`: no control-plane quota.
    None,
    /// `RkMemMax` loaded: quota in 4 KiB frames.
    Firmware(u64),
    /// `RkMemMax` present but refused; no quota applied.
    Rejected(&'static str),
}

/// UEFI variable attribute bits used by loader variables.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const EFI_VARIABLE_BOOTSERVICE_ACCESS: u32 = 0x2;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const EFI_VARIABLE_RUNTIME_ACCESS: u32 = 0x4;

#[cfg(verus_keep_ghost)]
verus! {
    pub open spec fn quota_accepted(attrs: u32, data: &[u8]) -> bool {
        attrs & 0x4u32 == 0 && attrs & 0x2u32 != 0 && data.len() == 8
            && vstd::bytes::spec_u64_from_le_bytes(data@) >= 4096
    }
}

/// Validate a read of `RkMemMax` (8-byte little-endian byte count,
/// boot-services-only) and convert it to whole frames, rounding down as
/// cgroup v2 `memory.max` does. A runtime-visible variable is refused: a
/// tenant could otherwise rewrite its own quota through the OS.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures match r {
    MemQuotaSource::Firmware(n) => quota_accepted(attrs, data)
        && n == vstd::bytes::spec_u64_from_le_bytes(data@) / 4096,
    MemQuotaSource::Rejected(_) => !quota_accepted(attrs, data),
    MemQuotaSource::None => false,
}))]
pub fn parse_mem_quota(attrs: u32, data: &[u8]) -> MemQuotaSource {
    if attrs & EFI_VARIABLE_RUNTIME_ACCESS != 0 {
        return MemQuotaSource::Rejected("RkMemMax has RUNTIME_ACCESS");
    }
    if attrs & EFI_VARIABLE_BOOTSERVICE_ACCESS == 0 {
        return MemQuotaSource::Rejected("RkMemMax lacks BOOTSERVICE_ACCESS");
    }
    if data.len() != 8 {
        return MemQuotaSource::Rejected("RkMemMax is not 8 bytes");
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(data);
    let frames = u64::from_le_bytes(b) / PAGE_SIZE;
    if frames == 0 {
        return MemQuotaSource::Rejected("RkMemMax is below one page");
    }
    MemQuotaSource::Firmware(frames)
}

/// What [`BootInfo::push_usable_region`] does with a new range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum PushPlan {
    /// Empty range: nothing.
    Skip,
    /// Grow region `count - 1` (it ends exactly at `start`).
    Extend,
    /// Write region `count` and bump the count.
    Append,
    /// Table full: drop the range (memory left unused, never out of bounds).
    Full,
}

/// Decide a push. `last_end` is the end of region `count - 1` when
/// `count > 0`. Verus: `Extend` only onto an existing, exactly adjacent
/// region; `Append` only below `max`, so `regions[count]` is in bounds.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires count <= max,
    ensures
        r == PushPlan::Skip <==> len == 0,
        r == PushPlan::Extend ==> count > 0 && last_end == start && len > 0,
        r == PushPlan::Append ==> count < max && len > 0 && !(count > 0 && last_end == start),
        r == PushPlan::Full ==> count == max && len > 0 && !(count > 0 && last_end == start),
))]
pub fn push_plan(count: usize, max: usize, last_end: u64, start: u64, len: u64) -> PushPlan {
    if len == 0 {
        PushPlan::Skip
    } else if count > 0 && last_end == start {
        PushPlan::Extend
    } else if count < max {
        PushPlan::Append
    } else {
        PushPlan::Full
    }
}

/// Validate the entire returned map before consuming its exit key. Descriptor
/// extensions to the supported v1 prefix are allowed. Unknown versions are
/// not interpreted, even if their stride matches.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    match r {
        Some(n) => version == 1 && stride > 0 && stride >= minimum && bytes <= capacity && bytes > 0
            && bytes % stride == 0 && n == bytes / stride,
        None => version != 1 || bytes == 0 || bytes > capacity || stride == 0 || stride < minimum
            || bytes % stride != 0,
    },
))]
pub fn efi_map_count(
    bytes: usize,
    capacity: usize,
    stride: usize,
    minimum: usize,
    version: u32,
) -> Option<usize> {
    if version != 1 {
        return None;
    }
    if bytes == 0 || bytes > capacity || stride == 0 || stride < minimum {
        return None;
    }
    if bytes % stride != 0 {
        return None;
    }
    Some(bytes / stride)
}

/// Byte offset of UEFI memory descriptor `i` in the `GetMemoryMap` buffer,
/// or `None` if any of its `desc_min` bytes would lie outside the map the
/// firmware reported or outside our buffer (a firmware `map_size` larger
/// than the buffer, a `desc_size` below the struct size, or an index past
/// the map). Verus: `Some(off)` implies `off == i * desc_size` and
/// `off + desc_min <= map_size <= buf_len`, so the read is in bounds for
/// every firmware-supplied value.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        match r {
            Some(off) => off as int == i as int * desc_size as int
                && off as int + desc_min as int <= map_size as int
                && map_size <= buf_len && desc_size > 0 && desc_size >= desc_min,
            None => map_size > buf_len || desc_size < desc_min || desc_size == 0
                || i as int * desc_size as int + desc_min as int > map_size as int,
        },
))]
pub fn efi_desc_offset(
    map_size: usize,
    buf_len: usize,
    desc_size: usize,
    desc_min: usize,
    i: usize,
) -> Option<usize> {
    if map_size > buf_len || desc_size < desc_min || desc_size == 0 {
        return None;
    }
    if i > map_size / desc_size {
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(i as int * desc_size as int > map_size as int) by (nonlinear_arith)
                requires i > map_size / desc_size, desc_size > 0;
        }
        return None;
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(i as int * desc_size as int <= map_size as int) by (nonlinear_arith)
            requires i <= map_size / desc_size, desc_size > 0;
    }
    let off = i * desc_size;
    if desc_min > map_size - off {
        return None;
    }
    Some(off)
}

// Compose the two production calls in the loader's read_desc closure.
// The descriptor prefix is nonempty (size_of::<EfiMemoryDescriptor>()).
#[cfg(verus_keep_ghost)]
#[verus_verify]
#[verus_spec(requires minimum > 0,)]
fn verify_descriptor_domain(
    bytes: usize,
    capacity: usize,
    stride: usize,
    minimum: usize,
    version: u32,
    i: usize,
) {
    if let Some(count) = efi_map_count(bytes, capacity, stride, minimum, version) {
        let offset = efi_desc_offset(bytes, capacity, stride, minimum, i);
        proof! {
            assert(i < count <==> i as int * stride + minimum <= bytes) by (nonlinear_arith)
                requires count == bytes / stride, bytes % stride == 0,
                    stride >= minimum, minimum > 0;
            assert(offset.is_some() <==> i < count);
        }
    }
}

/// Inclusive page indices. Page units permit the top physical page without
/// representing the exclusive byte address 2^64.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures match r {
    Some((lo, hi)) => start % 4096 == 0 && lo == start / 4096 && pages > 0
        && hi as int == lo as int + pages as int - 1 && hi <= u64::MAX / 4096,
    None => start % 4096 != 0 || pages == 0
        || start as int / 4096 + pages as int - 1 > u64::MAX as int / 4096,
}))]
pub fn efi_page_span(start: u64, pages: u64) -> Option<(u64, u64)> {
    let lo = start / 4096;
    if start % 4096 != 0 || pages == 0 || pages - 1 > u64::MAX / 4096 - lo {
        return None;
    }
    Some((lo, lo + (pages - 1)))
}

/// Does this non-runtime loader-code descriptor contain the entire target page?
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == (
    ty == 1 && attributes & 0x8000_0000_0000_0000u64 == 0
    && target % 4096 == 0 && start % 4096 == 0 && pages > 0
    && start as int / 4096 + pages as int - 1 <= u64::MAX as int / 4096
    && start / 4096 <= target / 4096
    && target as int / 4096 < start as int / 4096 + pages as int
)))]
pub fn efi_loader_owns_page(ty: u32, attributes: u64, start: u64, pages: u64, target: u64) -> bool {
    let Some((lo, hi)) = efi_page_span(start, pages) else {
        return false;
    };
    let page = target / 4096;
    ty == 1
        && attributes & 0x8000_0000_0000_0000u64 == 0
        && target % 4096 == 0
        && lo <= page
        && page <= hi
}

/// `read` must observe one stable firmware map. Check *all* types, before
/// filtering conventional RAM. Sorted, disjoint input needs one read per
/// descriptor. An out-of-order start inside the prior high-water mark needs
/// a prefix scan, bounded by the fixed GetMemoryMap buffer.
#[cfg(not(verus_keep_ghost))]
pub fn efi_ranges_disjoint(count: usize, read: impl Fn(usize) -> Option<(u64, u64)>) -> bool {
    struct Firmware<F>(F);
    impl<F: Fn(usize) -> Option<(u64, u64)>> PageSpans for Firmware<F> {
        fn span(&self, i: usize) -> Option<(u64, u64)> {
            (self.0)(i).and_then(|(s, n)| efi_page_span(s, n))
        }
    }
    check_spans(count, &Firmware(read))
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
trait PageSpans {
    #[cfg(verus_keep_ghost)]
    verus! { uninterp spec fn at(&self, i: usize) -> Option<(u64, u64)>; }
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == self.at(i)))]
    fn span(&self, i: usize) -> Option<(u64, u64)>;
}

#[cfg(verus_keep_ghost)]
verus! {
spec fn valid_span(v: Option<(u64, u64)>) -> bool {
    match v { Some((a,b)) => a <= b, None => false }
}
spec fn apart(x: Option<(u64,u64)>, y: Option<(u64,u64)>) -> bool {
    match (x,y) { (Some((a,b)), Some((c,d))) => b < c || d < a, _ => false }
}
spec fn disjoint<S: PageSpans>(s: &S, n: usize) -> bool {
    &&& forall|k:usize| k < n ==> valid_span(#[trigger] s.at(k))
    &&& forall|a:usize,b:usize| a < b < n ==> apart(#[trigger] s.at(a), #[trigger] s.at(b))
}
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == disjoint(s, count)))]
fn check_spans<S: PageSpans>(count: usize, s: &S) -> bool {
    let mut highest = 0;
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(invariant
        i <= count, disjoint(s,i),
        forall|k:usize| k < i ==> (#[trigger] s.at(k)).unwrap().1 <= highest,
        decreases count-i,
    ))]
    while i < count {
        let Some((lo, hi)) = s.span(i) else {
            return false;
        };
        if lo > hi {
            return false;
        }
        if lo <= highest {
            let mut j = 0;
            #[cfg_attr(verus_keep_ghost, verus_spec(invariant
                j <= i, i < count, s.at(i) == Some((lo,hi)),
                forall|k:usize| k < j ==> apart(#[trigger] s.at(k), s.at(i)),
                decreases i-j,
            ))]
            while j < i {
                let Some((a, b)) = s.span(j) else {
                    return false;
                };
                if lo <= b && a <= hi {
                    return false;
                }
                j += 1;
            }
        }
        highest = highest.max(hi);
        i += 1;
    }
    true
}

/// A conventional-memory type alone is insufficient: never donate a
/// runtime-tagged descriptor to the allocator, even on inconsistent input.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    r == (ty == 7 && attributes & 0x8000_0000_0000_0000u64 == 0),
))]
pub const fn efi_conventional_nonruntime(ty: u32, attributes: u64) -> bool {
    const EFI_CONVENTIONAL_MEMORY: u32 = 7;
    const EFI_MEMORY_RUNTIME: u64 = 0x8000_0000_0000_0000;
    ty == EFI_CONVENTIONAL_MEMORY && attributes & EFI_MEMORY_RUNTIME == 0
}

/// The usable RAM range a UEFI descriptor contributes: only
/// `EfiConventionalMemory` with at least one page, a 4 KiB-aligned start
/// and an end that does not pass `u64::MAX`. Verus: `Some((s, l))` implies
/// `s == start`, `l == pages * 4096 > 0`, `s` page aligned and `s + l` does
/// not wrap. (Previously a huge `pages` saturated to a bogus length and an
/// unaligned start reached the frame allocator.)
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        match r {
            Some((s, l)) => conventional && s == start && l as int == pages as int * 4096
                && l > 0 && s % 4096 == 0 && s as int + l as int <= u64::MAX as int,
            None => !conventional || pages == 0 || start % 4096 != 0
                || start as int + pages as int * 4096 > u64::MAX as int,
        },
))]
pub fn efi_usable(conventional: bool, start: u64, pages: u64) -> Option<(u64, u64)> {
    if !conventional || pages == 0 || start % PAGE_SIZE != 0 {
        return None;
    }
    if pages > (u64::MAX - start) / PAGE_SIZE {
        return None;
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(pages as int * 4096 <= u64::MAX as int - start as int) by (nonlinear_arith)
            requires pages <= (u64::MAX - start) / 4096, start <= u64::MAX;
    }
    Some((start, pages * PAGE_SIZE))
}

/// Most UEFI configuration-table entries scanned for the RSDP (firmware
/// lists a few dozen; a hostile `NumberOfTableEntries` cannot make the
/// loader read past them indefinitely).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_CONFIG_TABLES: usize = 1024;

/// Entries to scan: `min(n, MAX_CONFIG_TABLES)`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (if n <= MAX_CONFIG_TABLES { n } else { MAX_CONFIG_TABLES }),
))]
pub fn config_table_count(n: usize) -> usize {
    if n > MAX_CONFIG_TABLES {
        MAX_CONFIG_TABLES
    } else {
        n
    }
}

/// RSDP config-table entry kinds.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const CFG_OTHER: u8 = 0;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const CFG_ACPI10: u8 = 1;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const CFG_ACPI20: u8 = 2;

#[cfg(verus_keep_ghost)]
verus! {

/// RSDP chosen from a config-table history `(kind, addr)`: the first
/// non-null ACPI 2.0 entry, else the first non-null ACPI 1.0 entry, else 0.
pub open spec fn first_of(es: Seq<(u8, u64)>, kind: u8) -> u64
    decreases es.len(),
{
    if es.len() == 0 { 0 } else {
        let p = first_of(es.drop_last(), kind);
        if p != 0 { p } else if es.last().0 == kind && es.last().1 != 0 { es.last().1 } else { 0 }
    }
}

pub open spec fn scan(es: Seq<(u8, u64)>) -> (u64, u64)
    decreases es.len(),
{
    if es.len() == 0 { (0, 0) } else {
        let (v2, v1) = scan(es.drop_last());
        rsdp_scan_spec(v2, v1, es.last().0, es.last().1)
    }
}

pub open spec fn rsdp_scan_spec(v2: u64, v1: u64, kind: u8, addr: u64) -> (u64, u64) {
    if addr == 0 { (v2, v1) }
    else if kind == CFG_ACPI20 && v2 == 0 { (addr, v1) }
    else if kind == CFG_ACPI10 && v1 == 0 { (v2, addr) }
    else { (v2, v1) }
}

/// For a config table of ANY length: the scan state is exactly the first
/// non-null ACPI 2.0 and ACPI 1.0 pointers seen.
pub proof fn lemma_scan(es: Seq<(u8, u64)>)
    ensures scan(es) == (first_of(es, CFG_ACPI20), first_of(es, CFG_ACPI10)),
    decreases es.len(),
{
    if es.len() > 0 { lemma_scan(es.drop_last()); }
}

} // verus!

/// One config-table entry: keep the first non-null ACPI 2.0 and ACPI 1.0
/// RSDP pointers (null entries are ignored, never reported as an RSDP).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == rsdp_scan_spec(v2, v1, kind, addr),
))]
pub fn rsdp_scan_step(v2: u64, v1: u64, kind: u8, addr: u64) -> (u64, u64) {
    let null = addr == 0;
    if null {
        (v2, v1)
    } else if kind == CFG_ACPI20 && v2 == 0 {
        (addr, v1)
    } else if kind == CFG_ACPI10 && v1 == 0 {
        (v2, addr)
    } else {
        (v2, v1)
    }
}

/// The RSDP to use: ACPI 2.0 preferred, else ACPI 1.0, else none.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (if v2 != 0 { Some(v2) } else if v1 != 0 { Some(v1) } else { None }),
))]
pub fn rsdp_choice(v2: u64, v1: u64) -> Option<u64> {
    if v2 != 0 {
        Some(v2)
    } else if v1 != 0 {
        Some(v1)
    } else {
        None
    }
}

impl BootInfo {
    pub const fn empty() -> Self {
        Self {
            usable_regions: [MemoryRegion::EMPTY; MAX_MEMORY_REGIONS],
            usable_region_count: 0,
            total_usable_bytes: 0,
            rsdp_addr: None,
            host_key: HostKeySource::PerBoot,
            mem_quota: MemQuotaSource::None,
        }
    }

    /// Record a usable physical RAM region, coalescing adjacent ranges when possible.
    pub fn push_usable_region(&mut self, start: u64, len: u64) {
        let n = self.usable_region_count.min(MAX_MEMORY_REGIONS);
        let last_end = if n > 0 {
            self.usable_regions[n - 1].end()
        } else {
            0
        };
        match push_plan(n, MAX_MEMORY_REGIONS, last_end, start, len) {
            PushPlan::Skip | PushPlan::Full => {}
            PushPlan::Extend => {
                let last = &mut self.usable_regions[n - 1];
                last.len = last.len.saturating_add(len);
                self.total_usable_bytes = self.total_usable_bytes.saturating_add(len);
            }
            PushPlan::Append => {
                self.usable_regions[n] = MemoryRegion { start, len };
                self.usable_region_count = n + 1;
                self.total_usable_bytes = self.total_usable_bytes.saturating_add(len);
            }
        }
    }

    #[inline]
    pub fn usable_regions(&self) -> &[MemoryRegion] {
        &self.usable_regions[..self.usable_region_count.min(MAX_MEMORY_REGIONS)]
    }
}

/// Snapshot-image sealing host key delivered by the loader (UEFI variable
/// `RkSnapKey`, boot-services-only). Kernel-only memory: written once before
/// `kmain`, taken once by the snapshot sealer, then zeroized. There is no
/// interface that exposes it to userspace.
pub mod host_key {
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicU8, Ordering};
    #[cfg(verus_keep_ghost)]
    use vstd::prelude::*;

    #[cfg_attr(verus_keep_ghost, verus_verify)]
    pub const EMPTY: u8 = 0;
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    pub const BUSY: u8 = 1;
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    pub const FULL: u8 = 2;
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    pub const TAKEN: u8 = 3;

    /// Slot protocol steps. The CAS steps (`SetClaim`, `TakeClaim`,
    /// `Close`) are compare-exchanges from the single `from` state the table
    /// names; the stores (`SetPublish`, `TakeWipe`) are made only by the
    /// claimant, which alone touches the key bytes while the state is BUSY.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    pub enum Op {
        SetClaim,
        SetPublish,
        TakeClaim,
        TakeWipe,
        Close,
    }

    /// `(required current state, next state)` of each step.
    /// Verus: the only way into FULL is `SetPublish` from BUSY, which is
    /// reachable only by `SetClaim` from EMPTY; TAKEN is absorbing (no step
    /// leaves it); every key-byte access happens in BUSY.
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures
            match op {
                Op::SetClaim => r == (EMPTY, BUSY),
                Op::SetPublish => r == (BUSY, FULL),
                Op::TakeClaim => r == (FULL, BUSY),
                Op::TakeWipe => r == (BUSY, TAKEN),
                Op::Close => r == (EMPTY, TAKEN),
            },
            r.1 == FULL ==> op == Op::SetPublish && r.0 == BUSY,
            r.0 == TAKEN ==> false,
            r.1 == BUSY ==> (op == Op::SetClaim && r.0 == EMPTY) || (op == Op::TakeClaim && r.0 == FULL),
            r.1 == TAKEN ==> (op == Op::TakeWipe && r.0 == BUSY) || (op == Op::Close && r.0 == EMPTY),
            r.0 != r.1,
    ))]
    pub const fn next_state(op: Op) -> (u8, u8) {
        match op {
            Op::SetClaim => (EMPTY, BUSY),
            Op::SetPublish => (BUSY, FULL),
            Op::TakeClaim => (FULL, BUSY),
            Op::TakeWipe => (BUSY, TAKEN),
            Op::Close => (EMPTY, TAKEN),
        }
    }

    fn cas(op: Op, success: Ordering) -> bool {
        let (from, to) = next_state(op);
        SLOT.state
            .compare_exchange(from, to, success, Ordering::Relaxed)
            .is_ok()
    }

    fn publish(op: Op) {
        SLOT.state.store(next_state(op).1, Ordering::Release);
    }

    struct Slot {
        state: AtomicU8,
        key: UnsafeCell<[u8; 32]>,
    }
    // SAFETY: `key` is only accessed by the single thread that won the
    // `state` CAS (EMPTY->BUSY in `set`, FULL->BUSY in `take`).
    unsafe impl Sync for Slot {}

    static SLOT: Slot = Slot {
        state: AtomicU8::new(EMPTY),
        key: UnsafeCell::new([0; 32]),
    };

    /// Store the host key. Only the first call wins; returns whether it did.
    pub fn set(k: &[u8; 32]) -> bool {
        if !cas(Op::SetClaim, Ordering::Acquire) {
            return false;
        }
        // SAFETY: we own the slot exclusively (BUSY) until the Release store.
        unsafe { *SLOT.key.get() = *k };
        publish(Op::SetPublish);
        true
    }

    /// Move the key out (at most once) and zeroize the slot.
    pub fn take() -> Option<[u8; 32]> {
        if !cas(Op::TakeClaim, Ordering::Acquire) {
            // Close the slot so a late `set` cannot plant a key after use.
            let _ = cas(Op::Close, Ordering::AcqRel);
            return None;
        }
        let p = SLOT.key.get();
        // SAFETY: exclusive (BUSY); `p` is a valid, aligned [u8; 32].
        let k = unsafe { *p };
        // SAFETY: as above; volatile so the wipe is not elided.
        unsafe { core::ptr::write_volatile(p, [0; 32]) };
        publish(Op::TakeWipe);
        Some(k)
    }

    /// The raw slot bytes (proof-only observer of the zeroization).
    #[cfg(kani)]
    fn slot_bytes() -> [u8; 32] {
        // SAFETY: proof harnesses are single-threaded.
        unsafe { *SLOT.key.get() }
    }

    /// P1.5: the host key is handed out at most once, the slot is wiped
    /// when it is, and no later `set` can plant a replacement key.
    #[allow(unexpected_cfgs)]
    #[cfg(kani)]
    mod kani_proofs {
        #[kani::proof]
        #[kani::unwind(34)]
        fn prove_host_key_taken_once_and_wiped() {
            let k: [u8; 32] = kani::any();
            let present: bool = kani::any();
            if present {
                assert!(super::set(&k));
            }
            let first = super::take();
            assert_eq!(first, if present { Some(k) } else { None });
            assert_eq!(super::slot_bytes(), [0u8; 32]);
            assert_eq!(super::take(), None);
            let k2: [u8; 32] = kani::any();
            assert!(!super::set(&k2));
            assert_eq!(super::take(), None);
            assert_eq!(super::slot_bytes(), [0u8; 32]);
        }
    }
}

#[cfg(test)]
mod mem_quota_tests {
    use super::*;

    #[test]
    fn rsdp_config_scan_prefers_first_nonnull_acpi20() {
        let scan = |es: &[(u8, u64)]| {
            let (mut v2, mut v1) = (0, 0);
            for &(k, a) in es {
                (v2, v1) = rsdp_scan_step(v2, v1, k, a);
            }
            rsdp_choice(v2, v1)
        };
        assert_eq!(scan(&[]), None);
        assert_eq!(scan(&[(CFG_ACPI20, 0), (CFG_OTHER, 5)]), None);
        assert_eq!(scan(&[(CFG_ACPI10, 0x10), (CFG_ACPI10, 0x11)]), Some(0x10));
        assert_eq!(
            scan(&[
                (CFG_ACPI10, 0x10),
                (CFG_ACPI20, 0),
                (CFG_ACPI20, 0x20),
                (CFG_ACPI20, 0x21)
            ]),
            Some(0x20)
        );
        assert_eq!(config_table_count(usize::MAX), MAX_CONFIG_TABLES);
        assert_eq!(config_table_count(7), 7);
    }

    #[test]
    fn physical_map_matches_pairwise_page_ownership() {
        for code in 0..16usize.pow(3) {
            let mut bits = code;
            let ranges: [(u64, u64); 3] = core::array::from_fn(|_| {
                let v = bits % 16;
                bits /= 16;
                ((v % 4) as u64 * 4096, (v / 4) as u64)
            });
            let mut owners = [0; 7];
            for (start, n) in ranges {
                for p in start / 4096..start / 4096 + n {
                    owners[p as usize] += 1;
                }
            }
            let want = ranges.iter().all(|r| r.1 != 0) && owners.iter().all(|&n| n <= 1);
            assert_eq!(efi_ranges_disjoint(3, |i| Some(ranges[i])), want);
        }
        let top = u64::MAX & !4095;
        assert!(efi_ranges_disjoint(1, |_| Some((top, 1))));
        assert!(!efi_ranges_disjoint(1, |_| Some((top, 2))));
        assert!(!efi_ranges_disjoint(1, |_| None));
    }

    #[test]
    fn efi_map_plan_rejects_bad_firmware_values() {
        assert!(efi_conventional_nonruntime(7, 8)); // ordinary write-back RAM
        assert!(!efi_conventional_nonruntime(7, (1 << 63) | 8));
        assert!(!efi_conventional_nonruntime(6, 8));
        assert_eq!(efi_map_count(96, 96, 48, 40, 1), Some(2));
        for version in [0, 2, u32::MAX] {
            assert_eq!(efi_map_count(96, 96, 48, 40, version), None);
        }
        for (bytes, capacity, stride) in [
            (0, 96, 48),
            (97, 128, 48),
            (96, 95, 48),
            (96, 96, 0),
            (96, 96, 32),
        ] {
            assert_eq!(efi_map_count(bytes, capacity, stride, 40, 1), None);
        }
        // Complete prefixes are accepted up to and including the last byte.
        for stride in [40, 48, 64] {
            let count = efi_map_count(3 * stride, 192, stride, 40, 1).unwrap();
            for i in 0..=count {
                assert_eq!(
                    efi_desc_offset(3 * stride, 192, stride, 40, i),
                    (i < count).then_some(i * stride)
                );
            }
        }
        assert_eq!(config_table_count(usize::MAX), MAX_CONFIG_TABLES);
        assert_eq!(efi_desc_offset(96, 4096, 48, 40, 1), Some(48));
        // Index past the map, map larger than the buffer, short descriptors.
        assert_eq!(efi_desc_offset(96, 4096, 48, 40, 2), None);
        assert_eq!(efi_desc_offset(8192, 4096, 48, 40, 0), None);
        assert_eq!(efi_desc_offset(96, 4096, 32, 40, 0), None);
        assert_eq!(efi_desc_offset(96, 4096, 0, 0, 0), None);
        assert_eq!(
            efi_desc_offset(usize::MAX, usize::MAX, 48, 40, usize::MAX),
            None
        );
        // Usable ranges.
        assert_eq!(efi_usable(true, 0x1000, 2), Some((0x1000, 0x2000)));
        assert_eq!(efi_usable(false, 0x1000, 2), None);
        assert_eq!(efi_usable(true, 0x1000, 0), None);
        assert_eq!(efi_usable(true, 0x1001, 1), None); // unaligned start
        assert_eq!(efi_usable(true, 0x1000, u64::MAX), None); // was saturated
        assert_eq!(efi_usable(true, u64::MAX - 0xfff, 1), None); // start unaligned at top
        assert_eq!(efi_usable(true, u64::MAX & !0xfff, 1), None); // end would be 2^64
        assert_eq!(
            efi_usable(true, u64::MAX & !0x1fff, 1),
            Some((u64::MAX & !0x1fff, 0x1000))
        );
    }

    #[test]
    fn push_plan_bounds_and_merge() {
        let mut b = BootInfo::empty();
        b.push_usable_region(0x1000, 0x1000);
        b.push_usable_region(0x2000, 0x1000); // adjacent: merged
        b.push_usable_region(0x9000, 0); // empty: skipped
        assert_eq!(
            b.usable_regions(),
            &[MemoryRegion {
                start: 0x1000,
                len: 0x2000
            }]
        );
        for i in 0..2 * MAX_MEMORY_REGIONS as u64 {
            b.push_usable_region(0x10_0000 + i * 0x2000, 0x1000);
        }
        assert_eq!(b.usable_regions().len(), MAX_MEMORY_REGIONS);
        // A corrupted count (pub field) is clamped, never an index panic.
        b.usable_region_count = usize::MAX;
        b.push_usable_region(0x7000_0000, 0x1000);
        assert_eq!(b.usable_regions().len(), MAX_MEMORY_REGIONS);
    }
    const BS: u32 = EFI_VARIABLE_BOOTSERVICE_ACCESS | 0x1;

    #[test]
    fn mem_quota_parse() {
        let v = (128u64 << 20).to_le_bytes();
        assert_eq!(parse_mem_quota(BS, &v), MemQuotaSource::Firmware(32768));
        // Rounds down to whole pages like cgroup memory.max.
        assert_eq!(
            parse_mem_quota(BS, &8191u64.to_le_bytes()),
            MemQuotaSource::Firmware(1)
        );
        assert!(matches!(
            parse_mem_quota(BS | EFI_VARIABLE_RUNTIME_ACCESS, &v),
            MemQuotaSource::Rejected(_)
        ));
        assert!(matches!(
            parse_mem_quota(0x1, &v),
            MemQuotaSource::Rejected(_)
        ));
        assert!(matches!(
            parse_mem_quota(BS, &v[..7]),
            MemQuotaSource::Rejected(_)
        ));
        assert!(matches!(
            parse_mem_quota(BS, &4095u64.to_le_bytes()),
            MemQuotaSource::Rejected(_)
        ));
    }
}

/// `RkMemMax` is honoured only from a boot-services-only 8-byte variable and
/// always yields a non-zero frame quota no larger than the byte count.
#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod mem_quota_proofs {
    use super::*;

    #[kani::proof]
    fn prove_mem_quota_parse_sound() {
        let attrs: u32 = kani::any();
        let buf: [u8; 9] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        match parse_mem_quota(attrs, &buf[..len]) {
            MemQuotaSource::Firmware(f) => {
                assert!(attrs & EFI_VARIABLE_RUNTIME_ACCESS == 0);
                assert!(attrs & EFI_VARIABLE_BOOTSERVICE_ACCESS != 0);
                assert!(len == 8);
                let bytes = u64::from_le_bytes(buf[..8].try_into().unwrap());
                assert!(f >= 1 && f * PAGE_SIZE <= bytes && bytes - f * PAGE_SIZE < PAGE_SIZE);
            }
            MemQuotaSource::Rejected(_) => {}
            MemQuotaSource::None => panic!("parse never reports absent"),
        }
    }
}

#[cfg(kani)]
mod region_table_proofs {
    use super::*;

    /// One transition from arbitrary table contents and any valid occupancy.
    /// No assumption that the table is sorted, or that the stored total is
    /// correct: this checks what the update changes, not firmware provenance.
    #[kani::proof]
    #[cfg_attr(feature = "kani-full-boot-map", kani::unwind(130))]
    #[cfg_attr(not(feature = "kani-full-boot-map"), kani::unwind(6))]
    fn arbitrary_boot_region_update_preserves_unaffected_slots() {
        let mut info = BootInfo::empty();
        let n: usize = kani::any();
        kani::assume(n <= MAX_MEMORY_REGIONS);
        info.usable_region_count = n;
        for r in &mut info.usable_regions {
            r.start = kani::any();
            r.len = kani::any();
        }
        let before = info.usable_regions;
        let total: u64 = kani::any();
        info.total_usable_bytes = total;
        let start: u64 = kani::any();
        let len: u64 = kani::any();
        let extend = n != 0 && len != 0 && before[n - 1].end() == start;
        let append = len != 0 && !extend && n < MAX_MEMORY_REGIONS;
        info.push_usable_region(start, len);
        assert_eq!(info.usable_region_count, n + usize::from(append));
        assert_eq!(
            info.total_usable_bytes,
            total.saturating_add(if extend || append { len } else { 0 })
        );
        // An unconstrained observer checks every slot without an assertion loop.
        {
            let i: usize = kani::any();
            kani::assume(i < MAX_MEMORY_REGIONS);
            let old = &before[i];
            let expected = if append && i == n {
                MemoryRegion { start, len }
            } else if extend && i + 1 == n {
                MemoryRegion {
                    start: old.start,
                    len: old.len.saturating_add(len),
                }
            } else {
                *old
            };
            assert_eq!(info.usable_regions[i], expected);
        }
        kani::cover!(extend, "tail extended");
        kani::cover!(append, "new slot used");
        kani::cover!(
            n == MAX_MEMORY_REGIONS && len != 0 && !extend,
            "full table refused"
        );
        kani::cover!(len == 0, "empty range skipped");
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn full_boot_map_only_accounts_for_retained_bytes() {
        let mut info = BootInfo::empty();
        // Seed disjoint pages with a one-page gap. The Kani build uses four slots.
        for i in 0..MAX_MEMORY_REGIONS {
            info.push_usable_region((2 * i + 1) as u64 * PAGE_SIZE, PAGE_SIZE);
        }
        let n = MAX_MEMORY_REGIONS;
        let end = 2 * n as u64 * PAGE_SIZE;
        let start: u64 = kani::any();
        let len: u64 = kani::any();
        kani::assume(start.checked_add(len).is_some());
        info.push_usable_region(start, len);
        let retained = if start == end { len } else { 0 };
        assert_eq!(info.usable_region_count, n);
        assert_eq!(info.total_usable_bytes, n as u64 * PAGE_SIZE + retained);
        for (i, r) in info.usable_regions().iter().enumerate() {
            assert_eq!(r.start, (2 * i + 1) as u64 * PAGE_SIZE);
            assert_eq!(r.len, PAGE_SIZE + if i == n - 1 { retained } else { 0 });
        }
    }
}

/// Firmware quota variable: the operator-only provenance check is total.
#[cfg(kani)]
mod mem_quota_kani {
    use super::*;

    /// Proof: for every attribute word and every value up to 9 bytes,
    /// [`parse_mem_quota`] never panics; it yields a quota only for a
    /// boot-services-only, exactly 8-byte value, and that quota is the
    /// nonzero whole-frame floor of the byte count (never rounded up).
    #[kani::proof]
    #[kani::unwind(11)]
    fn prove_mem_quota_only_from_boot_only_variable() {
        let attrs: u32 = kani::any();
        let buf: [u8; 9] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 9);
        if let MemQuotaSource::Firmware(frames) = parse_mem_quota(attrs, &buf[..len]) {
            assert!(attrs & EFI_VARIABLE_RUNTIME_ACCESS == 0);
            assert!(attrs & EFI_VARIABLE_BOOTSERVICE_ACCESS != 0);
            assert!(len == 8);
            let mut b = [0u8; 8];
            b.copy_from_slice(&buf[..8]);
            let bytes = u64::from_le_bytes(b);
            assert!(
                frames >= 1
                    && frames * PAGE_SIZE <= bytes
                    && bytes - frames * PAGE_SIZE < PAGE_SIZE
            );
        }
    }
}

#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod efi_map_kani {
    use super::{efi_desc_offset, efi_map_count};

    /// @proves_module:boot
    /// Proof: the UEFI memory-map parser is panic-free over symbolic firmware
    /// `map_size`/`desc_size`/`desc_ver` and any descriptor index. When the
    /// map is accepted, descriptor `i` is readable exactly when `i < count`,
    /// sits at `i * desc_size`, and its `desc_min` bytes lie inside both the
    /// reported map and our buffer, so the consumer's slice read cannot fault.
    #[kani::proof]
    fn prove_efi_memory_map_parser_bounded() {
        let buf: [u8; 96] = kani::any();
        let buf_len: usize = kani::any();
        kani::assume(buf_len <= buf.len());
        let (map_size, desc_size, desc_min, i): (usize, usize, usize, usize) =
            (kani::any(), kani::any(), kani::any(), kani::any());
        kani::assume(desc_min >= 1 && desc_min <= 40);
        let ver: u32 = kani::any();
        let off = efi_desc_offset(map_size, buf_len, desc_size, desc_min, i);
        if let Some(off) = off {
            assert!(off == i * desc_size && off + desc_min <= map_size && map_size <= buf_len);
            let d = &buf[off..off + desc_min];
            assert!(d.len() == desc_min);
        }
        match efi_map_count(map_size, buf_len, desc_size, desc_min, ver) {
            Some(n) => {
                assert!(ver == 1 && n * desc_size == map_size && map_size <= buf_len);
                assert_eq!(off.is_some(), i < n);
            }
            None => assert!(
                ver != 1
                    || map_size == 0
                    || map_size > buf_len
                    || desc_size < desc_min
                    || map_size % desc_size != 0
            ),
        }
    }
}
