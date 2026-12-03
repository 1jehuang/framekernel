//! Live regression for forged physical frames that point into the kernel heap.
//!
//! This exercises rejection of one reserved heap allocation, not complete
//! physical-frame ownership or provenance enforcement.

extern crate alloc;

use self::alloc::boxed::Box;
use crate::{boot::BootInfo, mm, paging, uaccess::USER_MIN};

#[repr(align(4096))]
struct HeapPage([u8; 4096]);

/// Run only after the guest heap and active page tables have been initialized.
pub(crate) fn run() -> Result<(), &'static str> {
    const SENTINEL: u8 = 0x6b;
    const TEST_ADDR: u64 = USER_MIN + 0x2345_6000;

    let heap_page = Box::new(HeapPage([SENTINEL; 4096]));
    // The heap lives in the kernel direct map; its physical address, page
    // aligned, looks like a frame but remains owned by the heap allocator.
    let frame = mm::PhysFrame::forged_for_selftest(crate::phys::v2p(heap_page.0.as_ptr() as u64));
    if frame.addr() % 4096 != 0 {
        return Err("heap guard selftest allocation is not page aligned");
    }
    if paging::translate(TEST_ADDR).is_some() {
        return Err("heap guard selftest address already mapped");
    }

    mm::zero_frame(&frame);
    if heap_page.0.iter().any(|&byte| byte != SENTINEL) {
        return Err("zero_frame modified a forged kernel-heap frame");
    }

    let write_result = mm::write_frame(&frame, 0, &[0x55]);
    if heap_page.0.iter().any(|&byte| byte != SENTINEL) {
        return Err("write_frame modified a forged kernel-heap frame");
    }
    if write_result.is_ok() {
        return Err("write_frame accepted a forged kernel-heap frame");
    }

    let before_dealloc = mm::frame_stats();
    mm::dealloc_frame(mm::PhysFrame::forged_for_selftest(frame.addr()));
    if mm::frame_stats() != before_dealloc {
        return Err("dealloc_frame changed stats for a kernel-heap frame");
    }
    if heap_page.0.iter().any(|&byte| byte != SENTINEL) {
        return Err("dealloc_frame modified a forged kernel-heap frame");
    }

    let map_result =
        paging::map_4k_borrowed(TEST_ADDR, &frame, paging::PageFlags::USER_RW).map(|_| ());
    if paging::translate(TEST_ADDR).is_some() {
        return Err("map_4k exposed a forged kernel-heap frame to userspace");
    }
    if map_result.is_ok() {
        return Err("map_4k accepted a forged kernel-heap frame");
    }

    let before_reinit = mm::frame_stats();
    let reinit_result = mm::init(&BootInfo::empty(), 1);
    if reinit_result != (0, 0) {
        return Err("mm::init accepted initialization after boot");
    }
    if mm::frame_stats() != before_reinit {
        return Err("mm::init changed frame stats after boot");
    }
    if heap_page.0.iter().any(|&byte| byte != SENTINEL) {
        return Err("kernel-heap sentinel changed after rejected operations");
    }

    Ok(())
}
