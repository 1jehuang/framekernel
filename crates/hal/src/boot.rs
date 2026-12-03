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
    /// Where the snapshot sealing host key came from (the key itself lives in
    /// [`host_key`], never in `BootInfo`).
    pub host_key: HostKeySource,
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

impl BootInfo {
    pub const fn empty() -> Self {
        Self {
            usable_regions: [MemoryRegion::EMPTY; MAX_MEMORY_REGIONS],
            usable_region_count: 0,
            total_usable_bytes: 0,
            rsdp_addr: None,
            host_key: HostKeySource::PerBoot,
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

/// Snapshot-image sealing host key delivered by the loader (UEFI variable
/// `RkSnapKey`, boot-services-only). Kernel-only memory: written once before
/// `kmain`, taken once by the snapshot sealer, then zeroized. There is no
/// interface that exposes it to userspace.
pub mod host_key {
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicU8, Ordering};

    const EMPTY: u8 = 0;
    const BUSY: u8 = 1;
    const FULL: u8 = 2;
    const TAKEN: u8 = 3;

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
        if SLOT
            .state
            .compare_exchange(EMPTY, BUSY, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return false;
        }
        // SAFETY: we own the slot exclusively (BUSY) until the Release store.
        unsafe { *SLOT.key.get() = *k };
        SLOT.state.store(FULL, Ordering::Release);
        true
    }

    /// Move the key out (at most once) and zeroize the slot.
    pub fn take() -> Option<[u8; 32]> {
        if SLOT
            .state
            .compare_exchange(FULL, BUSY, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            // Close the slot so a late `set` cannot plant a key after use.
            let _ = SLOT
                .state
                .compare_exchange(EMPTY, TAKEN, Ordering::AcqRel, Ordering::Relaxed);
            return None;
        }
        let p = SLOT.key.get();
        // SAFETY: exclusive (BUSY); `p` is a valid, aligned [u8; 32].
        let k = unsafe { *p };
        // SAFETY: as above; volatile so the wipe is not elided.
        unsafe { core::ptr::write_volatile(p, [0; 32]) };
        SLOT.state.store(TAKEN, Ordering::Release);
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
