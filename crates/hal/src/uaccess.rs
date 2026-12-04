//! Safe userspace memory access (`copy_from_user` / `copy_to_user`) with
//! canonical user-range and page-table validation plus instruction-scoped #PF recovery.

#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
use crate::boot::PAGE_SIZE;
#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
use crate::paging;

/// Inclusive lower bound of Ring 3 user virtual addresses: Linux's default
/// `vm.mmap_min_addr` (64 KiB), so page 0 and the low 64 KiB stay unmapped.
/// The kernel lives only in the kernel half (PML4[256..511]) on every boot
/// path, so the whole lower half from here up is user space.
pub const USER_MIN: u64 = 0x0000_0000_0001_0000;

/// Exclusive upper bound of canonical user virtual addresses on x86_64
/// (Linux `TASK_SIZE`: one guard page below the canonical hole).
pub const USER_MAX: u64 = 0x0000_7FFF_FFFF_F000;

/// Linux `EFAULT` errno value.
pub const EFAULT: i64 = 14;

#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
#[path = "uaccess_fault.rs"]
mod fault;

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
mod instruction_copy {
    use core::arch::{asm, naked_asm};
    use core::sync::atomic::{AtomicU8, Ordering};

    /// Nonzero once CR4.SMAP is set on the BSP. Entry stubs and the copy
    /// wrappers execute STAC/CLAC only when it is set, because those opcodes
    /// raise #UD on CPUs without SMAP. Every CPU replays the BSP's decision.
    pub(crate) static SMAP_ACTIVE: AtomicU8 = AtomicU8::new(0);

    /// Enable SMEP (CR4 bit 20) and SMAP (CR4 bit 21) on the calling CPU when
    /// CPUID.(7,0):EBX reports them. With SMAP on, any supervisor data access
    /// to a U=1 page outside the STAC/CLAC window below faults, so a stray
    /// kernel dereference of a user pointer cannot silently read tenant memory.
    pub(crate) fn init_cpu(bsp: bool) {
        use core::arch::x86_64::{__cpuid, __cpuid_count};
        if bsp {
            // The boot selftest enables protection before the lazy syscall
            // init; probe CPUID once so the second BSP call is a CR4 replay.
            static PROBED: AtomicU8 = AtomicU8::new(0);
            if PROBED.swap(1, Ordering::AcqRel) != 0 {
                return;
            }
            if __cpuid(0).eax < 7 {
                return;
            }
            let ebx = __cpuid_count(7, 0).ebx;
            if ebx & (1 << 20) != 0 {
                SMEP_SUPPORTED.store(1, Ordering::Release);
            }
            if ebx & (1 << 20) != 0 && ebx & (1 << 21) != 0 {
                SMAP_ACTIVE.store(1, Ordering::Release);
            }
        }
        let mut bits = 0u64;
        if SMEP_SUPPORTED.load(Ordering::Acquire) != 0 {
            bits |= 1 << 20;
        }
        if SMAP_ACTIVE.load(Ordering::Acquire) != 0 {
            bits |= 1 << 21;
        }
        if bits == 0 {
            return;
        }
        // SAFETY: CPUID on the BSP reported SMEP/SMAP, and APs are the same
        // CPU model, so these CR4 bits are valid. RFLAGS.AC is clear here (the
        // kernel never sets it outside copy wrappers), so turning SMAP on
        // cannot fault the current instruction stream. Kernel code and data
        // are supervisor pages, so SMEP does not affect kernel execution.
        unsafe {
            if bits & (1 << 21) != 0 {
                asm!("clac", options(nomem, nostack));
            }
            asm!(
                "mov {t}, cr4",
                "or {t}, {bits}",
                "mov cr4, {t}",
                t = out(reg) _,
                bits = in(reg) bits,
                options(nostack),
            );
        }
    }

    static SMEP_SUPPORTED: AtomicU8 = AtomicU8::new(0);

    pub(crate) fn smap_active() -> bool {
        SMAP_ACTIVE.load(Ordering::Relaxed) != 0
    }

    // SAFETY: These routines are entered only by the wrappers below with valid
    // kernel buffers and user addresses in RDI/RSI, a byte count in RCX and DF=0.
    // The first instruction's exact address is the immutable exception-table key.
    #[unsafe(naked)]
    unsafe extern "sysv64" fn from_user_site() -> i64 {
        naked_asm!("rep movsb", "xor eax, eax", "ret");
    }

    // SAFETY: Same register contract as from_user_site. The distinct success
    // encoding prevents identical-code folding from merging directional sites.
    #[unsafe(naked)]
    unsafe extern "sysv64" fn to_user_site() -> i64 {
        naked_asm!("rep movsb", "mov eax, 0", "ret");
    }

    // SAFETY: Boot selftest probe for SMAP. A one-byte supervisor load from the
    // user address in RDI with no STAC window; it must fault when SMAP is on.
    // Distinct body (returns 1) keeps it from folding into the copy sites.
    #[unsafe(naked)]
    unsafe extern "sysv64" fn stray_read_site() -> i64 {
        naked_asm!("mov al, byte ptr [rdi]", "mov eax, 1", "ret");
    }

    /// Selftest only: read one user byte as the kernel would on a stray
    /// dereference (no STAC). Returns 1 if the load succeeded, -EFAULT if it
    /// faulted and was recovered.
    pub(super) unsafe fn stray_read(addr: u64) -> i64 {
        let result: i64;
        // SAFETY: The callee only loads from RDI; a #PF at its exact first
        // instruction is redirected to return_efault like the copy sites.
        unsafe {
            asm!("call {site}", site = sym stray_read_site,
                inlateout("rdi") addr => _, lateout("rax") result,
                clobber_abi("sysv64"));
        }
        result
    }

    // SAFETY: A recognized #PF redirects here with the copy call's original
    // return address still on its stack. Return EFAULT to that caller, not to an
    // attacker-selected address. No shared recovery state or stack slot is used.
    #[unsafe(naked)]
    unsafe extern "sysv64" fn return_efault() -> i64 {
        naked_asm!("mov rax, {error}", "ret", error = const -super::EFAULT);
    }

    pub(super) unsafe fn from_user(dst: *mut u8, src: u64, len: usize) -> i64 {
        let result: i64;
        // SAFETY: Caller supplies an exclusively writable kernel destination and
        // a user source span. Ordinary data faults at rep movsb are recoverable.
        // The explicit ABI clobbers cover the helper and its trap-recovery path.
        unsafe {
            asm!(
                "cmp byte ptr [rip + {smap}], 0", "je 2f", "stac", "2:",
                "cld", "call {site}",
                "cmp byte ptr [rip + {smap}], 0", "je 3f", "clac", "3:",
                site = sym from_user_site, smap = sym SMAP_ACTIVE,
                inlateout("rdi") dst => _, inlateout("rsi") src => _,
                inlateout("rcx") len => _, lateout("rax") result,
                clobber_abi("sysv64"),
            );
        }
        result
    }

    pub(super) unsafe fn to_user(dst: u64, src: *const u8, len: usize) -> i64 {
        let result: i64;
        // SAFETY: Caller supplies a valid kernel source and a user destination
        // span. Register, stack and fault-recovery contracts match from_user.
        unsafe {
            asm!(
                "cmp byte ptr [rip + {smap}], 0", "je 2f", "stac", "2:",
                "cld", "call {site}",
                "cmp byte ptr [rip + {smap}], 0", "je 3f", "clac", "3:",
                site = sym to_user_site, smap = sym SMAP_ACTIVE,
                inlateout("rdi") dst => _, inlateout("rsi") src => _,
                inlateout("rcx") len => _, lateout("rax") result,
                clobber_abi("sysv64"),
            );
        }
        result
    }

    pub(super) fn recovery(rip: u64, cs: u64, error: u64, addr: u64) -> Option<u64> {
        for (fault_ip, write) in [
            (from_user_site as *const () as u64, false),
            (to_user_site as *const () as u64, true),
            (stray_read_site as *const () as u64, false),
        ] {
            let site = super::fault::FaultSite {
                fault_ip,
                recovery_ip: return_efault as *const () as u64,
                write,
            };
            if let Some(target) = super::fault::recovery_target(site, rip, cs, error, addr) {
                return Some(target);
            }
        }
        None
    }
}

/// Called before the general page-fault callback, which may take process locks
/// already held by a syscall doing usercopy. No callback/lock is needed to fix up
/// a fault at one of the two exact kernel copy instructions.
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub(crate) fn init_access_protection(bsp: bool) {
    instruction_copy::init_cpu(bsp);
}

/// True when CR4.SMAP is enforced (STAC/CLAC are live on every CPU).
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub fn smap_active() -> bool {
    instruction_copy::smap_active()
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub(crate) use instruction_copy::SMAP_ACTIVE;

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub(crate) fn fault_recovery_target(rip: u64, cs: u64, error: u64, addr: u64) -> Option<u64> {
    instruction_copy::recovery(rip, cs, error, addr)
}

/// Validate that `[user_ptr, user_ptr + len)` lies strictly within canonical Ring 3 user memory
/// (`[USER_MIN, USER_MAX)`), never overlapping the kernel identity map in PML4[0].
#[inline]
pub fn is_valid_user_range(user_ptr: u64, len: usize) -> bool {
    if len == 0 {
        return (USER_MIN..USER_MAX).contains(&user_ptr);
    }
    if user_ptr < USER_MIN {
        return false;
    }
    match user_ptr.checked_add(len as u64) {
        Some(end) => end <= USER_MAX,
        None => false,
    }
}

/// Inclusive page bounds for a validated nonempty user range.
/// Kept private so a caller cannot bypass the byte-range validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
struct UserPages {
    first: u64,
    last: u64,
}

#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
impl UserPages {
    #[inline]
    fn new(addr: u64, len: usize) -> Option<Self> {
        if len == 0 || !is_valid_user_range(addr, len) {
            return None;
        }
        Some(Self {
            first: addr & !(PAGE_SIZE - 1),
            last: (addr + len as u64 - 1) & !(PAGE_SIZE - 1),
        })
    }
}

#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
const TABLE_ADDRESS_MASK: u64 = 0x000f_ffff_ffff_f000;

/// Walk the *same* four-level permission algorithm in the guest, tests and Kani.
/// The reader supplies one entry from a valid table and must keep mappings stable.
/// This establishes P/U/W checks, not frame ownership, reserved-bit validity,
/// protection-key handling, SMAP handling or synchronization with concurrent unmap.
#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
#[inline]
fn user_page_accessible(
    root: u64,
    addr: u64,
    write: bool,
    mut read_entry: impl FnMut(u64, usize) -> Option<u64>,
) -> bool {
    if !is_valid_user_range(addr, 1) || root == 0 || root & TABLE_ADDRESS_MASK != root {
        return false;
    }
    let mut table = root;
    for shift in [39, 30, 21, 12] {
        let index = ((addr >> shift) & 0x1ff) as usize;
        let Some(entry) = read_entry(table, index) else {
            return false;
        };
        let required = paging::FLAG_PRESENT
            | paging::FLAG_USER
            | if write { paging::FLAG_WRITABLE } else { 0 };
        // Fork CoW: a level-1 leaf with logical W (`FLAG_COW_W`) is writable;
        // the copy's write fault breaks the share in the trap handler.
        let cow_ok = shift == 12
            && write
            && entry & (paging::FLAG_COW | paging::FLAG_COW_W)
                == paging::FLAG_COW | paging::FLAG_COW_W;
        if entry & required != required
            && !(cow_ok
                && entry & (required & !paging::FLAG_WRITABLE) == required & !paging::FLAG_WRITABLE)
        {
            return false;
        }
        // At level 1 bit 7 is PAT, not a huge-page marker.
        if shift == 12 {
            return true;
        }
        if entry & paging::FLAG_HUGE != 0 {
            // PS is reserved at PML4 level. Only 1 GiB and 2 MiB leaves stop early.
            return shift == 30 || shift == 21;
        }
        table = entry & TABLE_ADDRESS_MASK;
        if table == 0 {
            return false;
        }
    }
    false
}

/// Shared nonempty-span traversal. The caller supplies the permission decision
/// for each page, so tests and proofs exercise the production early-return loop.
#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
fn validate_copy_span(
    addr: u64,
    len: usize,
    mut page_accessible: impl FnMut(u64) -> bool,
) -> Result<(), i64> {
    let pages = UserPages::new(addr, len).ok_or(-EFAULT)?;
    let mut page = pages.first;
    loop {
        if !page_accessible(page) {
            return Err(-EFAULT);
        }
        if page == pages.last {
            return Ok(());
        }
        page += PAGE_SIZE;
    }
}

/// The one composition used by both copy directions: empty copies succeed
/// without touching memory, every page is validated before `copy` runs, and
/// the copy status (0 or the fixup's -EFAULT) becomes the result. Kani runs
/// this exact function with a modelled faulting copy instruction.
#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
#[inline(always)]
fn copy_checked(
    addr: u64,
    len: usize,
    page_accessible: impl FnMut(u64) -> bool,
    copy: impl FnOnce() -> i64,
) -> Result<(), i64> {
    if len == 0 {
        return Ok(());
    }
    validate_copy_span(addr, len, page_accessible)?;
    let status = copy();
    if status == 0 { Ok(()) } else { Err(status) }
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
fn active_page_accessible(write: bool) -> impl FnMut(u64) -> bool {
    let root = paging::active_pml4();
    move |page| {
        user_page_accessible(root, page, write, |table, index| {
            // SAFETY: CR3 and the present non-leaf entries are kernel-owned valid
            // identity-mapped page tables under the current HAL contract. The
            // walker bounds index below 512. No concurrent table reclamation is
            // permitted during usercopy. Proving/enforcing that ownership and
            // synchronization contract remains a separate P0 obligation.
            Some(unsafe {
                core::ptr::read_volatile((crate::phys::ptr::<u64>(table) as *const u64).add(index))
            })
        })
    }
}

/// Copy `dst.len()` bytes from userspace address `user_ptr` into kernel slice `dst`.
/// Returns `Err(-EFAULT)` for invalid ranges or absent/supervisor-only pages.
/// A recoverable copy-instruction fault may leave a copied prefix in `dst`.
/// The walk and copy run under the TLB-shootdown usercopy pin (`tlb`).
/// Hosted targets reject every nonempty copy because they have no HAL-managed user mappings.
pub fn copy_from_user(user_ptr: u64, dst: &mut [u8]) -> Result<(), i64> {
    if dst.is_empty() {
        return Ok(());
    }
    crate::cost::add(crate::cost::Cost::CopyCalls, 1);
    crate::cost::add(crate::cost::Cost::CopyInBytes, dst.len() as u64);

    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        let len = dst.len();
        // Usercopy pin: no TLB shootdown can complete (and so no frame or
        // page table can be released) while this walk + copy runs.
        crate::tlb::pinned_usercopy(|| {
            copy_checked(user_ptr, len, active_page_accessible(false), || {
                // SAFETY: copy_checked runs this only after every source page passed
                // the user/read permission walk. `dst` is an exclusively borrowed
                // kernel buffer of `len` bytes. A concurrent unmap faults at the
                // registered instruction and is recovered to -EFAULT.
                unsafe { instruction_copy::from_user(dst.as_mut_ptr(), user_ptr, len) }
            })
        })
    }

    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = user_ptr;
        Err(-EFAULT)
    }
}

/// Per-CPU "a usercopy hit cgroup `memory.max`" flags (see [`note_memcg_oom`]).
static MEMCG_OOM: [core::sync::atomic::AtomicBool; crate::tlb::MAX_CPUS] =
    [const { core::sync::atomic::AtomicBool::new(false) }; crate::tlb::MAX_CPUS];

/// A kernel usercopy write needed a CoW break whose frame charge hit the
/// cgroup `memory.max`. Linux charges in the fault (`do_wp_page` ->
/// `mem_cgroup_charge`), the memcg OOM killer SIGKILLs the task and the
/// usercopy itself fails with -EFAULT (`kernelmode_fixup_or_oops`), so the
/// syscall never returns to user mode. The copy returns -EFAULT here; the
/// syscall return path consumes this flag with [`take_memcg_oom`] and kills
/// the task. Ring 0 never switches tasks mid-syscall, so the flag is
/// consumed on the CPU (and by the task) that set it.
pub fn note_memcg_oom() {
    MEMCG_OOM[crate::tlb::cpu_slot()].store(true, core::sync::atomic::Ordering::Relaxed);
}

/// Consume this CPU's [`note_memcg_oom`] flag.
pub fn take_memcg_oom() -> bool {
    MEMCG_OOM[crate::tlb::cpu_slot()].swap(false, core::sync::atomic::Ordering::Relaxed)
}

/// Copy `src.len()` bytes from kernel slice `src` to userspace address `user_ptr`.
/// Returns `Err(-EFAULT)` for invalid ranges or absent/supervisor/read-only pages.
/// A recoverable copy-instruction fault may leave a copied prefix in userspace.
/// The walk and copy run under the TLB-shootdown usercopy pin (`tlb`).
/// Hosted targets reject every nonempty copy because they have no HAL-managed user mappings.
pub fn copy_to_user(user_ptr: u64, src: &[u8]) -> Result<(), i64> {
    if src.is_empty() {
        return Ok(());
    }
    crate::cost::add(crate::cost::Cost::CopyCalls, 1);
    crate::cost::add(crate::cost::Cost::CopyOutBytes, src.len() as u64);

    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        // Usercopy pin: no TLB shootdown can complete (and so no frame or
        // page table can be released) while this walk + copy runs.
        // Fork CoW: break shared pages up front, outside the usercopy pin, so
        // the old frame's TLB shootdown can complete and free it. A share
        // re-created by a racing fork is still broken by the trap path.
        let end = user_ptr.saturating_add(src.len() as u64);
        let mut page = user_ptr & !(PAGE_SIZE - 1);
        while page < end {
            match paging::cow_fault(page) {
                paging::CowFault::OverLimit => {
                    note_memcg_oom();
                    return Err(-EFAULT);
                }
                paging::CowFault::NoMemory => return Err(-EFAULT),
                _ => {}
            }
            page += PAGE_SIZE;
        }
        crate::tlb::pinned_usercopy(|| {
            copy_checked(user_ptr, src.len(), active_page_accessible(true), || {
                // SAFETY: copy_checked runs this only after every destination page
                // passed the user/write permission walk. `src` is a live kernel
                // buffer. A concurrent unmap/write-protect faults at the registered
                // instruction and is recovered to -EFAULT.
                unsafe { instruction_copy::to_user(user_ptr, src.as_ptr(), src.len()) }
            })
        })
    }

    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = user_ptr;
        Err(-EFAULT)
    }
}

/// Guest regression for the real CR3 reader and copy entry points.
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub(crate) fn selftest() -> Result<(), &'static str> {
    use crate::mm;
    use paging::PageFlags;

    // Enable SMEP/SMAP on the BSP now (idempotent) so the probe below runs
    // with the same CR4 the kernel uses for every later usercopy.
    init_access_protection(true);
    let addr = USER_MIN + 0x1234_5000;
    if paging::translate(addr).is_some() || paging::translate(addr + PAGE_SIZE).is_some() {
        return Err("usercopy test addresses already mapped");
    }
    let frame = mm::alloc_frame().ok_or("OOM in usercopy selftest")?;
    let result = (|| {
        mm::write_frame(&frame, 0, &[0x5a]).map_err(|_| "usercopy seed failed")?;
        paging::map_4k_borrowed(addr, &frame, PageFlags::USER_RO)?;
        let mut byte = [0];
        if copy_from_user(addr, &mut byte) != Ok(()) || byte != [0x5a] {
            return Err("usercopy read-only read failed");
        }
        if copy_to_user(addr, &[0xa5]) != Err(-EFAULT) {
            return Err("usercopy accepted read-only destination");
        }
        // Deliberately bypass prevalidation in this private HAL regression so a
        // real #PF must return through the fixed assembly instruction's fixup.
        // SAFETY: The kernel byte buffers are valid and nonoverlapping. The user
        // test addresses are canonical and reserved for this single boot test.
        // Missing/protected memory is precisely the supported assembly failure.
        unsafe {
            if instruction_copy::to_user(addr, [0xa5].as_ptr(), 1) != -EFAULT {
                return Err("usercopy write-protection fault did not recover");
            }
            byte = [0x77];
            if instruction_copy::from_user(byte.as_mut_ptr(), addr + PAGE_SIZE, 1) != -EFAULT
                || byte != [0x77]
                || instruction_copy::to_user(addr + PAGE_SIZE, [0xa5].as_ptr(), 1) != -EFAULT
            {
                return Err("usercopy absent-page fault did not recover");
            }
        }
        if copy_from_user(addr, &mut byte) != Ok(()) || byte != [0x5a] {
            return Err("protected usercopy changed read-only payload");
        }
        // The mapper refuses supervisor leaves in the user half (P0.4
        // invariant; the walker's U check is covered by unit/Kani proofs).
        if paging::map_4k_borrowed(addr, &frame, PageFlags::KERNEL_RW).is_ok() {
            return Err("mapper admitted a supervisor leaf in the user half");
        }
        byte = [0x77];
        if copy_from_user(addr, &mut byte) != Ok(()) || byte != [0x5a] {
            return Err("rejected supervisor remap disturbed the user leaf");
        }
        paging::map_4k_borrowed(addr, &frame, PageFlags::USER_RW)?;
        if copy_to_user(addr, &[0xa5]) != Ok(())
            || copy_from_user(addr, &mut byte) != Ok(())
            || byte != [0xa5]
        {
            return Err("usercopy writable roundtrip failed");
        }
        // SMAP: a supervisor load from a present USER page outside the
        // STAC window must fault (recovered here as EFAULT); without SMAP it
        // succeeds, which is what the guarded copy wrappers rely on.
        // SAFETY: addr is mapped USER_RW above; the probe only reads one byte.
        let stray = unsafe { instruction_copy::stray_read(addr) };
        if instruction_copy::smap_active() {
            if stray != -EFAULT {
                return Err("SMAP active but stray kernel read of a user page succeeded");
            }
        } else if stray != 1 {
            return Err("stray-read probe failed without SMAP");
        }
        if copy_from_user(addr, &mut byte) != Ok(()) || byte != [0xa5] {
            return Err("usercopy failed after SMAP probe");
        }
        let mut boundary = [0x77; 2];
        if copy_from_user(addr + PAGE_SIZE - 1, &mut boundary) != Err(-EFAULT)
            || boundary != [0x77; 2]
            || copy_to_user(addr + PAGE_SIZE - 1, &[1, 2]) != Err(-EFAULT)
        {
            return Err("usercopy did not reject unmapped trailing page");
        }
        mm::write_frame(&frame, PAGE_SIZE as usize - 1, &[0x6b])
            .map_err(|_| "usercopy boundary seed failed")?;
        // SAFETY: Only the first user byte is mapped. The valid two-byte kernel
        // buffers remain live across the real fault, and the assembly contract
        // permits partial progress before returning EFAULT.
        unsafe {
            if instruction_copy::from_user(boundary.as_mut_ptr(), addr + PAGE_SIZE - 1, 2)
                != -EFAULT
                || boundary != [0x6b, 0x77]
                || instruction_copy::to_user(addr + PAGE_SIZE - 1, [0x4d, 0xe3].as_ptr(), 2)
                    != -EFAULT
            {
                return Err("usercopy partial cross-page fault did not recover");
            }
        }
        if copy_from_user(addr + PAGE_SIZE - 1, &mut byte) != Ok(()) || byte != [0x4d] {
            return Err("usercopy partial write progress mismatch");
        }
        crate::kprintln!(
            "[rust-kernel] P0 usercopy fault fixup: protected/absent/partial-copy EFAULT passed"
        );
        Ok(())
    })();
    let unmapped = paging::unmap_4k(addr);
    if unmapped.map(|f| f.addr()) != Some(frame.addr()) {
        // Do not recycle a frame whose mapping state cannot be established.
        return Err("usercopy selftest failed to unmap owned frame");
    }
    mm::dealloc_frame(frame);
    if result.is_ok() {
        crate::kprintln!(
            "[rust-kernel] P0 usercopy regression: RO/supervisor rejection + RW copy + cross-page EFAULT passed; smap={}",
            if instruction_copy::smap_active() {
                "on, stray user read faulted"
            } else {
                "unsupported"
            }
        );
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn walk(entries: [u64; 4], write: bool) -> (bool, usize) {
        let mut reads = 0;
        let allowed = user_page_accessible(0x1000, USER_MIN, write, |_, index| {
            assert!(index < 512);
            let entry = entries[reads];
            reads += 1;
            Some(entry)
        });
        (allowed, reads)
    }

    #[test]
    fn span_validation_visits_every_page_and_stops_at_first_denial() {
        let first = USER_MIN + PAGE_SIZE;
        for (addr, len, pages) in [
            (first, 1, 1),
            (first, PAGE_SIZE as usize, 1),
            (first + PAGE_SIZE - 1, 2, 2),
            (first + 1, PAGE_SIZE as usize * 2, 3),
            (USER_MAX - 1, 1, 1),
        ] {
            for denied in 0..=pages {
                let mut visits = 0;
                let base = addr & !(PAGE_SIZE - 1);
                let result = validate_copy_span(addr, len, |page| {
                    assert_eq!(page, base + visits as u64 * PAGE_SIZE);
                    let allowed = visits != denied;
                    visits += 1;
                    allowed
                });
                assert_eq!(
                    result,
                    if denied == pages {
                        Ok(())
                    } else {
                        Err(-EFAULT)
                    }
                );
                assert_eq!(visits, if denied == pages { pages } else { denied + 1 });
            }
        }
    }

    #[test]
    fn invalid_spans_never_reach_permission_reader() {
        for (addr, len) in [
            (USER_MIN, 0),
            (USER_MIN - 1, 1),
            (USER_MAX, 1),
            (USER_MAX - 1, 2),
            (u64::MAX, 2),
            (USER_MIN, usize::MAX),
        ] {
            assert_eq!(
                validate_copy_span(addr, len, |_| panic!("invalid span read a page")),
                Err(-EFAULT)
            );
        }
    }

    #[test]
    fn usercopy_checks_present_user_and_write_at_every_level() {
        // Exhaust all P/W/U combinations at all four levels, not just leaf PTEs.
        for bits in 0u64..4096 {
            let entries = core::array::from_fn(|level| 0x2000 | ((bits >> (level * 3)) & 7));
            for write in [false, true] {
                let required = if write { 7 } else { 5 };
                let expected = entries.iter().all(|entry| entry & required == required);
                assert_eq!(walk(entries, write).0, expected);
            }
        }
    }

    #[test]
    fn usercopy_huge_leaf_permissions_and_pat_are_distinguished() {
        let valid = 0x2000 | paging::FLAG_PRESENT | paging::FLAG_USER | paging::FLAG_WRITABLE;
        for level in 0..4 {
            let mut entries = [valid; 4];
            entries[level] |= paging::FLAG_HUGE;
            let (allowed, reads) = walk(entries, true);
            assert_eq!(allowed, level != 0);
            assert_eq!(reads, if level == 0 { 1 } else { level + 1 });
        }
        let mut entries = [valid; 4];
        entries[0] &= !paging::FLAG_USER;
        entries[1] |= paging::FLAG_HUGE;
        assert_eq!(walk(entries, false), (false, 1));
        entries = [valid; 4];
        entries[1] |= paging::FLAG_HUGE;
        entries[1] &= !paging::FLAG_WRITABLE;
        assert_eq!(walk(entries, false), (true, 2));
        assert_eq!(walk(entries, true), (false, 2));
    }

    #[test]
    fn invalid_range_root_and_missing_tables_fail_closed() {
        for addr in [0, USER_MIN - 1, USER_MAX, u64::MAX] {
            assert!(!user_page_accessible(0x1000, addr, false, |_, _| {
                panic!("invalid address must not read a table")
            }));
        }
        for root in [0, 1, 0x1001, 1u64 << 63] {
            assert!(!user_page_accessible(root, USER_MIN, false, |_, _| {
                panic!("invalid root must not read a table")
            }));
        }
        assert!(!user_page_accessible(0x1000, USER_MIN, false, |_, _| None));
        assert_eq!(walk([5; 4], false), (false, 1));
    }

    #[test]
    fn validated_pages_include_cross_page_and_last_user_byte() {
        assert_eq!(UserPages::new(USER_MIN, 0), None);
        assert_eq!(UserPages::new(USER_MIN - 1, 1), None);
        assert_eq!(UserPages::new(u64::MAX, 2), None);
        assert_eq!(UserPages::new(USER_MAX, 1), None);
        assert_eq!(
            UserPages::new(USER_MIN + PAGE_SIZE - 1, 2),
            Some(UserPages {
                first: USER_MIN,
                last: USER_MIN + PAGE_SIZE
            })
        );
        assert_eq!(
            UserPages::new(USER_MAX - 1, 1),
            Some(UserPages {
                first: USER_MAX - PAGE_SIZE,
                last: USER_MAX - PAGE_SIZE
            })
        );
    }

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
        assert!(!is_valid_user_range(USER_MIN - 4096, 4096));
        // Classic non-PIE ET_EXEC base, as on Linux.
        assert!(is_valid_user_range(0x40_0000, 4096));
        assert!(is_valid_user_range(USER_MIN, 4096));
    }
}

#[cfg(kani)]
#[path = "uaccess_proofs.rs"]
mod proofs;
