//! Safe userspace memory access (`copy_from_user` / `copy_to_user`) with
//! canonical user-range and page-table validation.

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
use crate::boot::PAGE_SIZE;
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
use crate::paging;

/// Inclusive lower bound of Ring 3 user virtual addresses (PML4 slot 1; PML4 slot 0 is kernel identity map).
pub const USER_MIN: u64 = 0x0000_0080_0000_0000;

/// Exclusive upper bound of canonical user virtual addresses on x86_64.
pub const USER_MAX: u64 = 0x0000_7FFF_FFFF_F000;

/// Linux `EFAULT` errno value.
pub const EFAULT: i64 = 14;

/// Validate that `[user_ptr, user_ptr + len)` lies strictly within canonical Ring 3 user memory
/// (`[USER_MIN, USER_MAX)`), never overlapping the kernel identity map in PML4[0].
#[inline]
pub fn is_valid_user_range(user_ptr: u64, len: usize) -> bool {
    if len == 0 {
        return user_ptr >= USER_MIN && user_ptr < USER_MAX;
    }
    if user_ptr < USER_MIN {
        return false;
    }
    match user_ptr.checked_add(len as u64) {
        Some(end) => end <= USER_MAX,
        None => false,
    }
}

/// Copy `dst.len()` bytes from userspace address `user_ptr` into kernel slice `dst`.
/// Returns `Err(-EFAULT)` if the range is non-canonical, overflows, or contains unmapped pages.
/// Hosted targets reject every nonempty copy because they have no HAL-managed user mappings.
pub fn copy_from_user(user_ptr: u64, dst: &mut [u8]) -> Result<(), i64> {
    if dst.is_empty() {
        return Ok(());
    }
    if !is_valid_user_range(user_ptr, dst.len()) {
        return Err(-EFAULT);
    }

    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        let start_page = user_ptr & !(PAGE_SIZE - 1);
        let end_page = (user_ptr + dst.len() as u64 - 1) & !(PAGE_SIZE - 1);
        let mut page = start_page;
        while page <= end_page {
            if paging::translate(page).is_none() {
                return Err(-EFAULT);
            }
            page += PAGE_SIZE;
        }
        // SAFETY: Every page in `[user_ptr, user_ptr + dst.len())` is verified present
        // in the active page table and strictly below `USER_MAX`.
        unsafe {
            core::ptr::copy_nonoverlapping(user_ptr as *const u8, dst.as_mut_ptr(), dst.len());
        }
        Ok(())
    }

    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        Err(-EFAULT)
    }
}

/// Copy `src.len()` bytes from kernel slice `src` to userspace address `user_ptr`.
/// Returns `Err(-EFAULT)` if the range is non-canonical, overflows, or contains unmapped pages.
/// Hosted targets reject every nonempty copy because they have no HAL-managed user mappings.
pub fn copy_to_user(user_ptr: u64, src: &[u8]) -> Result<(), i64> {
    if src.is_empty() {
        return Ok(());
    }
    if !is_valid_user_range(user_ptr, src.len()) {
        return Err(-EFAULT);
    }

    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        let start_page = user_ptr & !(PAGE_SIZE - 1);
        let end_page = (user_ptr + src.len() as u64 - 1) & !(PAGE_SIZE - 1);
        let mut page = start_page;
        while page <= end_page {
            if paging::translate(page).is_none() {
                return Err(-EFAULT);
            }
            page += PAGE_SIZE;
        }
        // SAFETY: Every page in `[user_ptr, user_ptr + src.len())` is verified present
        // in the active page table and strictly below `USER_MAX`.
        unsafe {
            core::ptr::copy_nonoverlapping(src.as_ptr(), user_ptr as *mut u8, src.len());
        }
        Ok(())
    }

    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        Err(-EFAULT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(not(any(target_os = "uefi", target_os = "none")))]
    fn hosted_usercopy_fails_closed_without_modifying_destination() {
        for ptr in [0, USER_MIN - 1, USER_MIN, USER_MAX - 1, USER_MAX, u64::MAX] {
            let mut dst = [0xa5; 8];
            assert_eq!(copy_from_user(ptr, &mut dst), Err(-EFAULT));
            assert_eq!(dst, [0xa5; 8]);
            assert_eq!(copy_to_user(ptr, &[1; 8]), Err(-EFAULT));
        }
    }

    #[test]
    fn empty_usercopy_succeeds_even_for_invalid_addresses() {
        for ptr in [0, USER_MIN, USER_MAX, u64::MAX] {
            assert_eq!(copy_from_user(ptr, &mut []), Ok(()));
            assert_eq!(copy_to_user(ptr, &[]), Ok(()));
        }
    }

    #[test]
    fn user_range_validation() {
        assert!(!is_valid_user_range(0, 16));
        assert!(!is_valid_user_range(0xFFFF_8000_0000_0000, 16));
        assert!(!is_valid_user_range(USER_MAX - 8, 16));
        assert!(!is_valid_user_range(u64::MAX, 1));
        assert!(!is_valid_user_range(0x40_0000, 4096));
        assert!(is_valid_user_range(USER_MIN, 4096));
    }
}
