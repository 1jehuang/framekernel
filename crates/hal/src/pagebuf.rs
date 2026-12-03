//! `PageBuf`: one owned 4 KiB page of the unified physical frame allocator,
//! exposed as a safe byte slice through the kernel direct map.
//!
//! Page-cache and tmpfs file data live in these instead of the kernel heap
//! (ARCHITECTURE invariant 5): the heap stays small and file pages are frames
//! that can later be mapped into user space directly. Hosted builds (unit
//! tests) back the page with a heap box so the same code is testable.

extern crate alloc;

const PAGE_SIZE: u64 = 4096;

const LEN: usize = PAGE_SIZE as usize;

/// An exclusively owned, zero-initialised 4 KiB page.
pub struct PageBuf {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    frame: crate::mm::PhysFrame,
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    bytes: alloc::boxed::Box<[u8; LEN]>,
}

impl PageBuf {
    /// Allocate a zeroed page, or `None` when physical memory is exhausted.
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    pub fn new_zeroed() -> Option<Self> {
        let frame = crate::mm::alloc_frame()?;
        crate::mm::zero_frame(&frame);
        Some(Self { frame })
    }

    /// Allocate a zeroed page (hosted: heap-backed).
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    pub fn new_zeroed() -> Option<Self> {
        Some(Self {
            bytes: alloc::boxed::Box::new([0; LEN]),
        })
    }

    /// Physical address of the backing frame (0 on hosted builds).
    #[inline]
    pub fn phys(&self) -> u64 {
        #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
        return self.frame.addr();
        #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
        0
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
        // SAFETY: `self.frame` is a 4 KiB-aligned frame this value owns
        // exclusively (allocated in `new_zeroed`, freed only in `drop`), and
        // `phys::ptr` returns its direct-map alias, valid for LEN bytes. The
        // shared borrow of `self` forbids concurrent `as_mut_slice`.
        unsafe {
            core::slice::from_raw_parts(crate::phys::ptr::<u8>(self.frame.addr()) as *const u8, LEN)
        }
        #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
        &self.bytes[..]
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
        // SAFETY: as in `as_slice`; `&mut self` guarantees unique access.
        unsafe {
            core::slice::from_raw_parts_mut(crate::phys::ptr::<u8>(self.frame.addr()), LEN)
        }
        #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
        &mut self.bytes[..]
    }

    /// An independent copy (CoW break of a shared page).
    pub fn try_clone(&self) -> Option<Self> {
        let mut p = Self::new_zeroed()?;
        p.as_mut_slice().copy_from_slice(self.as_slice());
        Some(p)
    }
}

impl Drop for PageBuf {
    fn drop(&mut self) {
        #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
        crate::mm::dealloc_frame(core::mem::replace(
            &mut self.frame,
            crate::mm::PhysFrame::placeholder(),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeroed_writable_and_clone_is_independent() {
        let mut a = PageBuf::new_zeroed().unwrap();
        assert!(a.as_slice().iter().all(|&b| b == 0));
        a.as_mut_slice()[4095] = 7;
        let mut b = a.try_clone().unwrap();
        b.as_mut_slice()[0] = 1;
        assert_eq!((a.as_slice()[0], a.as_slice()[4095]), (0, 7));
        assert_eq!((b.as_slice()[0], b.as_slice()[4095]), (1, 7));
    }
}
