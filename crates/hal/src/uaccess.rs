//! Safe userspace memory access (`copy_from_user` / `copy_to_user`) with
//! canonical user-range and page-table validation plus instruction-scoped #PF recovery.

#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
use crate::boot::PAGE_SIZE;
#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
use crate::paging;

pub use crate::paging::pt_core::{EFAULT, USER_MAX, USER_MIN, is_valid_user_range};

#[cfg(any(kani, target_os = "uefi", target_os = "none"))]
use crate::paging::pt_core::fault;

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
            // SMP startup selects the policy before waking APs. Later BSP
            // callers return without probing CPUID or rewriting CR4.
            static PROBED: AtomicU8 = AtomicU8::new(0);
            if PROBED.swap(1, Ordering::AcqRel) != 0 {
                return;
            }
            if __cpuid(0).eax < 7 {
                return;
            }
            let ebx = __cpuid_count(7, 0).ebx;
            // CPUID.7.0:EBX feature positions differ from CR4 enable bits.
            let smep = ebx & (1 << 7) != 0;
            let smap = ebx & (1 << 20) != 0;
            if smep {
                SMEP_SUPPORTED.store(1, Ordering::Release);
            }
            if smep && smap {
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

/// Select and apply the policy on the BSP before AP startup; each AP applies
/// the published policy to its own CR4 before it reports online.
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

/// Called before the general page-fault callback, which may take process locks
/// already held by a syscall doing usercopy. No callback/lock is needed to fix up
/// a fault at one of the two exact kernel copy instructions.
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub(crate) fn fault_recovery_target(rip: u64, cs: u64, error: u64, addr: u64) -> Option<u64> {
    instruction_copy::recovery(rip, cs, error, addr)
}

/// Inclusive page bounds for a validated nonempty user range.
/// Kept private so a caller cannot bypass the byte-range validation.
/// (Model of the span `pt_core::validate_copy_span` walks; tests and Kani.)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(any(test, kani))]
struct UserPages {
    first: u64,
    last: u64,
}

#[cfg(any(test, kani))]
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
    read_entry: impl FnMut(u64, usize) -> Option<u64>,
) -> bool {
    user_page_access(root, addr, write, read_entry) != Access::Denied
}

/// Outcome of one permission walk. `CowShared`: allowed, but the level-1
/// leaf is a fork-CoW share (logical W, hardware read-only) that a write
/// must break first. Lets `copy_to_user` find CoW pages in the same walk
/// that checks permissions (K-b1: one page walk per copy, not two).
#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Access {
    Denied,
    Allowed,
    CowShared,
}

#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
#[inline]
fn user_page_access(
    root: u64,
    addr: u64,
    write: bool,
    mut read_entry: impl FnMut(u64, usize) -> Option<u64>,
) -> Access {
    if !is_valid_user_range(addr, 1) || root == 0 || root & TABLE_ADDRESS_MASK != root {
        return Access::Denied;
    }
    let mut table = root;
    // O(1) fork: a lazily shared table link (pt_share) has W clear but is
    // logically writable; a write through it needs a share break first.
    // Each level is the Verus-proved `uaccess_walk::walk_step`.
    let mut via_shared = false;
    for shift in [39u64, 30, 21, 12] {
        let index = ((addr >> shift) & 0x1ff) as usize;
        let Some(entry) = read_entry(table, index) else {
            return Access::Denied;
        };
        match crate::uaccess_walk::walk_step(shift, entry, write, via_shared) {
            crate::uaccess_walk::Step::Deny => return Access::Denied,
            crate::uaccess_walk::Step::Allow => return Access::Allowed,
            crate::uaccess_walk::Step::CowShared => return Access::CowShared,
            crate::uaccess_walk::Step::Descend {
                table: t,
                via_shared: v,
            } => {
                table = t;
                via_shared = v;
            }
        }
    }
    Access::Denied
}

#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
const _: () = {
    use crate::uaccess_walk as w;
    assert!(w::P == paging::FLAG_PRESENT && w::W == paging::FLAG_WRITABLE);
    assert!(w::U == paging::FLAG_USER && w::HUGE == paging::FLAG_HUGE);
    assert!(w::COW == paging::FLAG_COW && w::COW_W == paging::FLAG_COW_W);
    assert!(w::TABLE_ADDRESS_MASK == TABLE_ADDRESS_MASK);
};

/// Pre-`walk_step` reference walk, kept for the differential host test.
#[cfg(test)]
fn user_page_access_reference(
    root: u64,
    addr: u64,
    write: bool,
    mut read_entry: impl FnMut(u64, usize) -> Option<u64>,
) -> Access {
    if !is_valid_user_range(addr, 1) || root == 0 || root & TABLE_ADDRESS_MASK != root {
        return Access::Denied;
    }
    let mut table = root;
    let mut via_shared = false;
    for shift in [39, 30, 21, 12] {
        let index = ((addr >> shift) & 0x1ff) as usize;
        let Some(entry) = read_entry(table, index) else {
            return Access::Denied;
        };
        let shared_link = shift != 12 && write && crate::pt_share::is_shared_link(entry);
        via_shared |= shared_link;
        let required = paging::FLAG_PRESENT
            | paging::FLAG_USER
            | if write && !shared_link {
                paging::FLAG_WRITABLE
            } else {
                0
            };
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
            return Access::Denied;
        }
        // At level 1 bit 7 is PAT, not a huge-page marker.
        if shift == 12 {
            return if entry & required == required && !via_shared {
                Access::Allowed
            } else {
                Access::CowShared
            };
        }
        if entry & paging::FLAG_HUGE != 0 {
            // PS is reserved at PML4 level. Only 1 GiB and 2 MiB leaves stop early.
            // A huge leaf reached through a lazily shared link is still
            // shared with another space: a write must break the share.
            return if (shift == 30 || shift == 21) && !via_shared {
                Access::Allowed
            } else if shift == 30 || shift == 21 {
                Access::CowShared
            } else {
                Access::Denied
            };
        }
        table = entry & TABLE_ADDRESS_MASK;
        if table == 0 {
            return Access::Denied;
        }
    }
    Access::Denied
}

/// Adapts a per-page permission closure to the Verus-proved
/// [`pt_core::PageCheck`](crate::paging::pt_core::PageCheck) interface.
#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
struct ClosureCheck<F>(F);

#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
impl<F: FnMut(u64) -> bool> crate::paging::pt_core::PageCheck for ClosureCheck<F> {
    #[inline(always)]
    fn accessible(&mut self, page: u64) -> bool {
        (self.0)(page)
    }
}

/// Shared nonempty-span traversal (proved in `pt_core::validate_copy_span`).
/// The caller supplies the permission decision for each page.
#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
#[inline(always)]
fn validate_copy_span(
    addr: u64,
    len: usize,
    page_accessible: impl FnMut(u64) -> bool,
) -> Result<(), i64> {
    crate::paging::pt_core::validate_copy_span(addr, len, &mut ClosureCheck(page_accessible))
}

/// The one composition used by both copy directions (proved in
/// `pt_core::copy_checked`): empty copies succeed without touching memory,
/// every page is validated before `copy` runs, and the copy status (0 or the
/// fixup's -EFAULT) becomes the result. Kani runs this exact function with a
/// modelled faulting copy instruction.
#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
#[inline(always)]
fn copy_checked(
    addr: u64,
    len: usize,
    page_accessible: impl FnMut(u64) -> bool,
    copy: impl FnOnce() -> i64,
) -> Result<(), i64> {
    crate::paging::pt_core::copy_checked(addr, len, &mut ClosureCheck(page_accessible), copy)
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
#[inline(always)]
fn active_entry(table: u64, index: usize) -> Option<u64> {
    // SAFETY: CR3 and the present non-leaf entries are kernel-owned valid
    // identity-mapped page tables under the current HAL contract. The
    // walker bounds index below 512. No concurrent table reclamation is
    // permitted during usercopy. Proving/enforcing that ownership and
    // synchronization contract remains a separate P0 obligation.
    Some(unsafe {
        core::ptr::read_volatile((crate::phys::ptr::<u64>(table) as *const u64).add(index))
    })
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
fn active_page_accessible(write: bool) -> impl FnMut(u64) -> bool {
    let root = paging::active_pml4();
    move |page| user_page_accessible(root, page, write, active_entry)
}

/// `copy_to_user`'s first-pass page check: deny (and remember) the first
/// fork-CoW share so it is broken outside the usercopy pin. Exactly
/// [`user_page_accessible`] otherwise (same walk).
#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
#[inline(always)]
fn write_check_stop_at_cow<'a>(
    root: u64,
    cow_at: &'a mut Option<u64>,
    mut read_entry: impl FnMut(u64, usize) -> Option<u64> + 'a,
) -> impl FnMut(u64) -> bool + 'a {
    move |page| match user_page_access(root, page, true, &mut read_entry) {
        Access::Allowed => true,
        Access::CowShared => {
            *cow_at = Some(page);
            false
        }
        Access::Denied => false,
    }
}

/// `copy_from_user`'s result rule: on `Err`, `dst` holds no user byte. If
/// the copy instruction ran (`started`) its prefix is wiped to zero;
/// otherwise `dst` was never written and keeps the caller's contents.
#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
#[inline(always)]
fn discard_on_error(
    r: Result<(), i64>,
    started: bool,
    dst: &mut [u8],
    on_result: impl FnOnce(&Result<(), i64>),
) -> Result<(), i64> {
    if r.is_err() && started {
        dst.fill(0);
    }
    on_result(&r);
    r
}

/// Copy `dst.len()` bytes from userspace address `user_ptr` into kernel slice `dst`.
/// Returns `Err(-EFAULT)` for invalid ranges or absent/supervisor-only pages.
/// A faulting copy returns `Err` with no user byte left in `dst` (a started
/// copy is zeroed, a rejected one never wrote it): no partial user prefix
/// is ever visible to the caller (K-b1, `prove_failed_copy_leaks_no_prefix`).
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
        let mut started = false;
        let r = crate::tlb::pinned_usercopy(|| {
            copy_checked(user_ptr, len, active_page_accessible(false), || {
                started = true;
                // SAFETY: copy_checked runs this only after every source page passed
                // the user/read permission walk. `dst` is an exclusively borrowed
                // kernel buffer of `len` bytes. A concurrent unmap faults at the
                // registered instruction and is recovered to -EFAULT.
                unsafe { instruction_copy::from_user(dst.as_mut_ptr(), user_ptr, len) }
            })
        });
        // K-b1: a failed copy hands the caller no user bytes at all (the
        // faulting copy may have written a prefix: wipe it; a copy rejected
        // before the instruction ran left `dst` untouched), so only a
        // successful copy is a consumed fetch (`discard_on_error`, Kani).
        discard_on_error(r, started, dst, |r| {
            if r.is_ok() {
                ledger::note(false, user_ptr, len);
            }
        })
    }

    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = user_ptr;
        Err(-EFAULT)
    }
}

/// Per-CPU "a usercopy hit cgroup `memory.max`" marks (see [`note_memcg_oom`]):
/// the address-space root (`active_pml4() | 1`) the over-limit copy ran on, or
/// 0. Tagged by root, not a bare flag: a usercopy whose syscall never takes
/// the `Return` path (the `CLONE_CHILD_CLEARTID` store of an exiting thread,
/// a blocking retry) leaves its mark behind, and a bare per-CPU flag then
/// SIGKILLed whichever unrelated task next returned from a syscall on that
/// CPU (smp4 memcg_accept check 82: the waiting parent was OOM-killed).
static MEMCG_OOM: [core::sync::atomic::AtomicU64; crate::tlb::MAX_CPUS] =
    [const { core::sync::atomic::AtomicU64::new(0) }; crate::tlb::MAX_CPUS];

/// The mark [`note_memcg_oom`] stores for address-space root `root`.
#[inline]
pub const fn memcg_oom_mark(root: u64) -> u64 {
    root | 1
}

/// Pure core of [`take_memcg_oom`]: whether the CPU's `mark` belongs to the
/// task on `root` (only then is it consumed).
#[inline]
pub const fn memcg_oom_owned(mark: u64, root: u64) -> bool {
    mark != 0 && mark == memcg_oom_mark(root)
}

/// A kernel usercopy write needed a CoW break whose frame charge hit the
/// cgroup `memory.max`. Linux charges in the fault (`do_wp_page` ->
/// `mem_cgroup_charge`), the memcg OOM killer SIGKILLs the task and the
/// usercopy itself fails with -EFAULT (`kernelmode_fixup_or_oops`), so the
/// syscall never returns to user mode. The copy returns -EFAULT here; the
/// syscall return path consumes this flag with [`take_memcg_oom`] and kills
/// the task. The mark is tagged with the address-space root so only the
/// task that set it consumes it.
pub fn note_memcg_oom() {
    MEMCG_OOM[crate::tlb::cpu_slot()].store(
        memcg_oom_mark(crate::paging::active_pml4()),
        core::sync::atomic::Ordering::Relaxed,
    );
}

/// Consume this CPU's [`note_memcg_oom`] mark if the current address space
/// set it. A mark left by another task (one that exited or blocked before
/// its syscall returned) is never charged to the caller.
pub fn take_memcg_oom() -> bool {
    let slot = &MEMCG_OOM[crate::tlb::cpu_slot()];
    let mark = slot.load(core::sync::atomic::Ordering::Relaxed);
    if !memcg_oom_owned(mark, crate::paging::active_pml4()) {
        static SEEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
        if mark != 0 && !SEEN.swap(true, core::sync::atomic::Ordering::Relaxed) {
            // Evidence for the smp4 check 82 class of bug: before marks
            // were tagged, this caller would have been OOM-killed.
            crate::kprintln!("[memcg] usercopy OOM mark of another address space ignored");
        }
        return false;
    }
    slot.compare_exchange(
        mark,
        0,
        core::sync::atomic::Ordering::Relaxed,
        core::sync::atomic::Ordering::Relaxed,
    )
    .is_ok()
}

/// Drop every CPU's [`note_memcg_oom`] mark for `root` (its address space
/// is being destroyed; the frame may become another task's root).
pub fn forget_memcg_oom(root: u64) {
    let m = memcg_oom_mark(root & !0xfff);
    for slot in MEMCG_OOM.iter() {
        let _ = slot.compare_exchange(
            m,
            0,
            core::sync::atomic::Ordering::Relaxed,
            core::sync::atomic::Ordering::Relaxed,
        );
    }
}

#[cfg(test)]
mod memcg_oom_mark_tests {
    use super::*;

    /// Regression (smp4 memcg_accept check 82): a mark left on a CPU by one
    /// address space is never consumed by another, so an unrelated task
    /// returning from a syscall there is not OOM-killed.
    #[test]
    fn mark_is_owned_only_by_its_root() {
        let a = 0x1234_5000;
        let b = 0x8888_0000;
        assert!(memcg_oom_owned(memcg_oom_mark(a), a));
        assert!(!memcg_oom_owned(memcg_oom_mark(a), b));
        assert!(!memcg_oom_owned(0, a));
        // Root 0 (hosted) still distinguishes "no mark" from a mark.
        assert!(memcg_oom_owned(memcg_oom_mark(0), 0));
        assert!(!memcg_oom_owned(0, 0));
    }

    #[test]
    fn take_ignores_foreign_marks_and_forget_clears() {
        let me = crate::tlb::cpu_slot();
        let here = crate::paging::active_pml4();
        let other = here ^ 0x10_0000;
        MEMCG_OOM[me].store(memcg_oom_mark(other), core::sync::atomic::Ordering::Relaxed);
        assert!(!take_memcg_oom(), "foreign mark consumed (wrong victim)");
        forget_memcg_oom(other);
        assert_eq!(MEMCG_OOM[me].load(core::sync::atomic::Ordering::Relaxed), 0);
        note_memcg_oom();
        assert!(take_memcg_oom());
        assert!(!take_memcg_oom(), "consumed once");
    }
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
        let copy = || {
            // SAFETY: copy_checked runs this only after every destination page
            // passed the user/write permission walk. `src` is a live kernel
            // buffer. A concurrent unmap/write-protect faults at the registered
            // instruction and is recovered to -EFAULT.
            unsafe { instruction_copy::to_user(user_ptr, src.as_ptr(), src.len()) }
        };
        // One walk: the permission walk (under the usercopy pin: no TLB
        // shootdown can complete, so no frame or table is released while it
        // and the copy run) also spots fork-CoW shares. With none, that walk
        // is the only one (the old pre-break pass walked every page twice).
        let mut cow_at = None;
        let root = paging::active_pml4();
        let first = crate::tlb::pinned_usercopy(|| {
            copy_checked(
                user_ptr,
                src.len(),
                write_check_stop_at_cow(root, &mut cow_at, active_entry),
                copy,
            )
        });
        let Some(cow_page) = cow_at else {
            if first.is_ok() {
                ledger::note(true, user_ptr, src.len());
            }
            return first;
        };
        // Fork CoW: break shares outside the pin so the old frame's TLB
        // shootdown can complete and free it, then walk + copy again. A
        // share re-created by a racing fork is still broken by the trap path.
        let end = user_ptr.saturating_add(src.len() as u64);
        let mut page = cow_page;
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
        let r = crate::tlb::pinned_usercopy(|| {
            copy_checked(user_ptr, src.len(), active_page_accessible(true), copy)
        });
        if r.is_ok() {
            ledger::note(true, user_ptr, src.len());
        }
        r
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
        // The pin defers reclamation, not PTE edits. Schedule a downgrade
        // after the real write walk and force a local TLB miss, representing
        // a copier that observes the new leaf before the writer gets its ACK.
        let root = paging::active_pml4();
        let mut downgraded = false;
        let mut cow = None;
        let revoked = crate::tlb::pinned_usercopy(|| {
            copy_checked(
                addr,
                1,
                write_check_stop_at_cow(root, &mut cow, active_entry),
                || {
                    downgraded = paging::protect_4k_stale(addr, PageFlags::USER_RO);
                    crate::tlb::flush_page_local(addr);
                    // SAFETY: single boot-test byte, still backed by `frame`.
                    // The write to the now read-only leaf must take the #PF fixup.
                    unsafe { instruction_copy::to_user(addr, [0x19].as_ptr(), 1) }
                },
            )
        });
        if !paging::flush_stale(root).acked()
            || !downgraded
            || revoked != Err(-EFAULT)
            || copy_from_user(addr, &mut byte) != Ok(())
            || byte != [0xa5]
        {
            return Err("post-validation write downgrade did not preserve payload");
        }
        paging::map_4k_borrowed(addr, &frame, PageFlags::USER_RW)?;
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

#[path = "uaccess_ledger.rs"]
pub mod ledger;
