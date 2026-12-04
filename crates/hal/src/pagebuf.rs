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
///
/// Linear: no `Clone`, and the frame is private, so two `PageBuf`s never
/// share a frame (their views are disjoint, `pagebuf_view`).
/// ```compile_fail
/// fn dup(p: &hal::pagebuf::PageBuf) -> hal::pagebuf::PageBuf { p.clone() }
/// ```
/// ```compile_fail
/// fn steal(p: hal::pagebuf::PageBuf) { let _ = p.frame; }
/// ```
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

    /// Direct-map base of the owned frame (Verus `pagebuf_view::view_base`).
    /// A live `PageBuf` always holds an allocator-issued frame, so `None`
    /// (placeholder, misaligned, wrapping) is a HAL bug, not user input.
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    #[inline]
    fn view(&self) -> u64 {
        match crate::pagebuf_view::view_base(self.frame.addr(), crate::phys::offset()) {
            Some(v) => v,
            None => panic!(
                "PageBuf: frame {:#x} has no direct-map view",
                self.frame.addr()
            ),
        }
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
        // SAFETY: `self.frame` is a frame this value owns exclusively
        // (allocated in `new_zeroed`, freed only in `drop`). `view` is the
        // Verus-proved `pagebuf_view::view_base`: the direct-map image of
        // exactly that one page-aligned, non-placeholder frame, no wrap, and
        // disjoint from every other frame's view. The shared borrow of `self`
        // forbids concurrent `as_mut_slice`.
        unsafe {
            core::slice::from_raw_parts(self.view() as *const u8, LEN)
        }
        #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
        &self.bytes[..]
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
        // SAFETY: as in `as_slice`; `&mut self` guarantees unique access.
        unsafe {
            core::slice::from_raw_parts_mut(self.view() as *mut u8, LEN)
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
