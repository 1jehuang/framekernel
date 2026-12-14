//! One requester bit per mask. Only its successful acquirer may release it.
use super::sync::{AtomicU64, Ordering};

#[inline]
pub(crate) fn acquire(word: &AtomicU64, mask: u64) -> bool {
    word.fetch_or(mask, Ordering::Acquire) & mask == 0
}

#[inline]
pub(crate) fn release(word: &AtomicU64, mask: u64) {
    word.fetch_and(!mask, Ordering::Release);
}
