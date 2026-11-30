//! Normalized boot handoff data passed from the bootloader to `kernel::kmain`.

pub const PAGE_SIZE: u64 = 4096;
#[cfg(not(kani))]
pub const MAX_MEMORY_REGIONS: usize = 128;
#[cfg(kani)]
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
}

impl BootInfo {
    pub const fn empty() -> Self {
        Self {
            usable_regions: [MemoryRegion::EMPTY; MAX_MEMORY_REGIONS],
            usable_region_count: 0,
            total_usable_bytes: 0,
            rsdp_addr: None,
        }
    }

    /// Record a usable physical RAM region, coalescing adjacent ranges when possible.
    pub fn push_usable_region(&mut self, start: u64, len: u64) {
        if len == 0 {
            return;
        }
        if self.usable_region_count > 0 {
            let last = &mut self.usable_regions[self.usable_region_count - 1];
            if last.end() == start {
                last.len = last.len.saturating_add(len);
                self.total_usable_bytes = self.total_usable_bytes.saturating_add(len);
                return;
            }
        }
        if self.usable_region_count < MAX_MEMORY_REGIONS {
            self.usable_regions[self.usable_region_count] = MemoryRegion { start, len };
            self.usable_region_count += 1;
            self.total_usable_bytes = self.total_usable_bytes.saturating_add(len);
        }
    }

    #[inline]
    pub fn usable_regions(&self) -> &[MemoryRegion] {
        &self.usable_regions[..self.usable_region_count]
    }
}
