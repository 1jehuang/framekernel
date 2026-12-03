//! Legacy BIOS boot path: GRUB (i386-pc, MBR) loads this ELF via Multiboot2,
//! a 32-bit trampoline enters long mode with an identity map in PML4 slot 0
//! (matching the UEFI firmware identity-map contract), and `bios_main`
//! normalizes the Multiboot2 info into `hal::BootInfo` before `kernel::kmain`.
#![no_std]
#![no_main]

use core::panic::PanicInfo;
use hal::{BootInfo, PAGE_SIZE, kprintln};

const MB2_BOOTLOADER_MAGIC: u32 = 0x36d7_6289;

core::arch::global_asm!(
    r#"
    .section .multiboot2, "a"
    .balign 8
mb2_header_start:
    .long 0xe85250d6
    .long 0
    .long mb2_header_end - mb2_header_start
    .long -(0xe85250d6 + 0 + (mb2_header_end - mb2_header_start))
    .short 0
    .short 0
    .long 8
mb2_header_end:

    .section .boot32, "ax"
    .code32
    .global _start32
_start32:
    cli
    cld
    mov edi, eax
    mov esi, ebx
    mov esp, offset ABS_BIOS_BOOT_STACK_TOP

    // PML4[0..64] -> 64 contiguous PDPTs (identity 0..64 TiB with 1 GiB pages).
    // Firmware may place 64-bit PCI BARs far above RAM (SeaBIOS with >4 GiB RAM
    // uses e.g. 0xe00_0000_0000), so the map must cover the full physical space.
    xor ecx, ecx
8:
    mov eax, ecx
    shl eax, 12
    add eax, offset ABS_BIOS_PDPT
    or eax, 0x3
    mov dword ptr [ABS_BIOS_PML4 + ecx*8], eax
    mov dword ptr [ABS_BIOS_PML4 + ecx*8 + 4], 0
    inc ecx
    cmp ecx, 64
    jne 8b

    // CPUID 0x80000001.EDX[26] = 1 GiB pages
    push edi
    push esi
    mov eax, 0x80000001
    cpuid
    pop esi
    pop edi
    test edx, (1 << 26)
    jz 2f

    // 64 x 512 x 1 GiB identity pages (0..64 TiB)
    xor ecx, ecx
1:
    mov eax, ecx
    shl eax, 30
    or eax, 0x83
    mov edx, ecx
    shr edx, 2
    mov dword ptr [ABS_BIOS_PDPT + ecx*8], eax
    mov dword ptr [ABS_BIOS_PDPT + ecx*8 + 4], edx
    inc ecx
    cmp ecx, 32768
    jne 1b
    // 3..4 GiB is the PCI/LAPIC/IOAPIC MMIO hole: map it UC (PCD|PWT).
    // Legacy BIOS MTRRs need not cover it, and WB-cached LAPIC ICR writes
    // never reach the APIC (APs then never receive INIT/SIPI).
    or dword ptr [ABS_BIOS_PDPT + 3*8], 0x18
    jmp 4f

2:
    // Fallback: 4 PDs of 2 MiB pages (0..4 GiB)
    xor ecx, ecx
3:
    mov eax, ecx
    shl eax, 12
    add eax, offset ABS_BIOS_PDS
    or eax, 0x3
    mov dword ptr [ABS_BIOS_PDPT + ecx*8], eax
    inc ecx
    cmp ecx, 4
    jne 3b
    xor ecx, ecx
5:
    mov eax, ecx
    shl eax, 21
    or eax, 0x83
    mov edx, ecx
    shr edx, 11
    mov dword ptr [ABS_BIOS_PDS + ecx*8], eax
    mov dword ptr [ABS_BIOS_PDS + ecx*8 + 4], edx
    inc ecx
    cmp ecx, 2048
    jne 5b
    // UC for the 3..4 GiB MMIO hole (see above).
    mov ecx, 1536
7:
    or dword ptr [ABS_BIOS_PDS + ecx*8], 0x18
    inc ecx
    cmp ecx, 2048
    jne 7b

4:
    mov eax, offset ABS_BIOS_PML4
    mov cr3, eax
    mov eax, cr4
    or eax, (1 << 5)          // PAE
    or eax, (1 << 9) | (1 << 10) // OSFXSR | OSXMMEXCPT
    mov cr4, eax
    mov ecx, 0xC0000080
    rdmsr
    or eax, (1 << 8) | (1 << 11) // LME | NXE
    wrmsr
    mov eax, cr0
    and eax, ~(1 << 2)        // clear EM
    or eax, (1 << 31) | (1 << 16) | (1 << 1) | 1 // PG | WP | MP | PE
    mov cr0, eax
    lgdt [ABS_bios_gdt_ptr]
    // ljmp 0x08:ABS_bios_long_mode (hand-encoded ptr16:32 far jump)
    .byte 0xEA
    .long ABS_bios_long_mode
    .short 0x08

    .code64
    .global bios_long_mode
bios_long_mode:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    xor ax, ax
    mov fs, ax
    mov gs, ax
    lea rsp, [rip + BIOS_BOOT_STACK_TOP]
    and rsp, -16
    // rdi = magic, rsi = mbi phys (zero-extended by 32-bit moves)
    call bios_main
6:
    hlt
    jmp 6b

    .balign 8
    .global bios_gdt, bios_gdt_ptr
bios_gdt:
    .quad 0
    .quad 0x00af9a000000ffff
    .quad 0x00cf92000000ffff
bios_gdt_ptr:
    .short 23
    .long ABS_bios_gdt

    .section .bss.bios_boot, "aw", @nobits
    .balign 4096
    .global BIOS_PML4
BIOS_PML4:
    .skip 4096
    .global BIOS_PDPT, BIOS_PDS, BIOS_BOOT_STACK_TOP
BIOS_PDPT:
    .skip 4096 * 64
BIOS_PDS:
    .skip 4096 * 4
    .balign 16
BIOS_BOOT_STACK:
    .skip 256 * 1024
BIOS_BOOT_STACK_TOP:
    .code64
"#
);

unsafe extern "C" {
    static __kernel_start: u8;
    static __kernel_end: u8;
    static __rela_start: u8;
    static __rela_end: u8;
}

/// Copy of the firmware RSDP, kept inside the (reserved) kernel image so the
/// physical address we hand to the kernel stays valid after frame allocation.
#[repr(align(16))]
struct RsdpBuf([u8; 64]);
static mut RSDP_COPY: RsdpBuf = RsdpBuf([0; 64]);

#[inline]
fn rd32(addr: u64) -> u32 {
    // SAFETY: callers only pass addresses within the bounds-checked Multiboot2
    // info block, which GRUB placed in identity-mapped low RAM.
    unsafe { core::ptr::read_unaligned(addr as *const u32) }
}
#[inline]
fn rd64(addr: u64) -> u64 {
    // SAFETY: see `rd32`.
    unsafe { core::ptr::read_unaligned(addr as *const u64) }
}

fn parse_mbi(mbi: u64) -> BootInfo {
    let mut info = BootInfo::empty();
    // SAFETY: linker-provided symbol, only its address is taken.
    let kernel_end = hal::phys::v2p((&raw const __kernel_end) as u64);
    let total = rd32(mbi) as u64;
    let mbi_end = mbi + total;
    // Reserve the kernel image and the MBI page range itself.
    let reserve_lo = 0x10_0000u64;
    let reserve_hi = kernel_end.next_multiple_of(PAGE_SIZE);
    let mbi_lo = mbi & !(PAGE_SIZE - 1);
    let mbi_hi = mbi_end.next_multiple_of(PAGE_SIZE);

    let mut rsdp_v1 = None;
    let mut rsdp_v2 = None;
    let mut tag = mbi + 8;
    while tag + 8 <= mbi_end {
        let ty = rd32(tag);
        let size = rd32(tag + 4) as u64;
        if ty == 0 || size < 8 {
            break;
        }
        match ty {
            6 => {
                let entry_size = rd32(tag + 8) as u64;
                let mut e = tag + 16;
                while entry_size >= 24 && e + 24 <= tag + size {
                    let base = rd64(e);
                    let len = rd64(e + 8);
                    let kind = rd32(e + 16);
                    if kind == 1 {
                        // Keep all of conventional memory (<1 MiB) out of the allocator: the
                        // SMP trampoline/mailbox lives at 0x8000..0xA000 and BIOS data
                        // (EBDA, IVT/BDA) must not be handed out as frames.
                        let start = base.max(0x10_0000).next_multiple_of(PAGE_SIZE);
                        let end = base.saturating_add(len) & !(PAGE_SIZE - 1);
                        push_excluding(
                            &mut info,
                            start,
                            end,
                            &[(reserve_lo, reserve_hi), (mbi_lo, mbi_hi)],
                        );
                    }
                    e += entry_size;
                }
            }
            14 => rsdp_v1 = Some((tag + 8, size - 8)),
            15 => rsdp_v2 = Some((tag + 8, size - 8)),
            _ => {}
        }
        tag = (tag + size).next_multiple_of(8);
    }
    if let Some((src, len)) = rsdp_v2.or(rsdp_v1) {
        let len = (len as usize).min(64);
        // SAFETY: single-threaded early boot; RSDP_COPY exclusively ours and src
        // lies within the MBI.
        unsafe {
            let dst = (&raw mut RSDP_COPY.0) as *mut u8;
            core::ptr::copy_nonoverlapping(src as *const u8, dst, len);
            info.rsdp_addr = Some(hal::phys::v2p(dst as u64));
        }
    }
    info
}

fn push_excluding(info: &mut BootInfo, start: u64, end: u64, holes: &[(u64, u64)]) {
    if start >= end {
        return;
    }
    for (i, &(lo, hi)) in holes.iter().enumerate() {
        if lo < end && hi > start {
            push_excluding(info, start, lo.min(end), &holes[i + 1..]);
            push_excluding(info, hi.max(start), end, &holes[i + 1..]);
            return;
        }
    }
    info.push_usable_region(start, end - start);
}

/// Entered from the 32-bit trampoline at the low link address: move to the
/// kernel-half alias (same as the UEFI entry) before any other code runs.
#[unsafe(no_mangle)]
pub extern "sysv64" fn bios_main(magic: u32, mbi: u64) -> ! {
    let lo = (&raw const __kernel_start) as u64;
    let hi = (&raw const __kernel_end) as u64;
    let (rs, re) = (
        (&raw const __rela_start) as u64,
        (&raw const __rela_end) as u64,
    );
    // SAFETY: linker-bounded `.rela.dyn` of this image, loaded with it.
    let rela = unsafe { core::slice::from_raw_parts(rs as *const u8, (re - rs) as usize) };
    // SAFETY: first Rust code on the BSP (interrupts off, no AP), statics
    // untouched since load, and the trampoline's identity map fills slots
    // 0..63 with the kernel half empty.
    unsafe { hal::highhalf::enter_elf(rela, lo, hi, bios_main_high, magic as usize, mbi as usize) }
}

extern "sysv64" fn bios_main_high(magic: usize, mbi: usize) -> ! {
    let (magic, mbi) = (magic as u32, mbi as u64);
    // Very first Rust code: bring up the cmdline-named MMIO UART (AWS metal
    // EC2 serial console) before anything else can hang silently.
    if magic == MB2_BOOTLOADER_MAGIC {
        if let Some(cmd) = mbi_cmdline(mbi) {
            if hal::serial::early_console_from_cmdline(cmd).is_some() {
                hal::serial::early_marker(
                    "[rk-early] A: bios_main entered (long mode, paging on)\n",
                );
            }
        }
    }
    hal::init();
    hal::serial::early_marker("[rk-early] B: hal::init done (COM1/GDT)\n");
    kprintln!(
        "[rust-kernel] legacy BIOS boot via Multiboot2 (high half: image at {:#x})",
        (&raw const __kernel_start) as u64
    );
    if !hal::highhalf::running_high() {
        kprintln!("[rust-kernel] BIOS entry not running from the kernel half");
        hal::exit_qemu(0x11)
    }
    if magic != MB2_BOOTLOADER_MAGIC {
        kprintln!("[rust-kernel] bad Multiboot2 magic {magic:#x}");
        hal::exit_qemu(0x11)
    }
    // `rk.x2apic` emulates AWS SPR+ metal firmware (hand-off in x2APIC) so
    // QEMU exercises the same MSR-based LAPIC path.
    if mbi_cmdline(mbi).is_some_and(|c| c.windows(9).any(|w| w == b"rk.x2apic")) {
        hal::lapic::enable_x2apic();
    }
    let apic_base = force_xapic_mode();
    kprintln!(
        "[rust-kernel] IA32_APIC_BASE at handoff = {apic_base:#x} ({})",
        if hal::lapic::is_x2apic() {
            "x2APIC kept"
        } else {
            "xAPIC"
        }
    );
    hal::serial::early_marker("[rk-early] C: LAPIC mode recorded, parsing MBI\n");
    let info = parse_mbi(mbi);
    hal::serial::early_marker("[rk-early] D: MBI parsed, probing ACPI SPCR/PCI\n");
    // Same as boot-uefi: the IOMMU driver finds DMAR/IVRS via this RSDP.
    #[cfg(not(feature = "iommu-off"))]
    hal::iommu::set_rsdp(info.rsdp_addr.unwrap_or(0));
    #[cfg(feature = "iommu-off")]
    kprintln!("[rust-kernel] iommu=off (perf-bench build; NOT an isolation acceptance run)");
    if let Some(u) = hal::serial::probe_console(info.rsdp_addr) {
        kprintln!(
            "[rust-kernel] MMIO console uart at {:#x} stride {}",
            u.base,
            u.stride
        );
    }
    hal::serial::early_marker("[rk-early] E: entering kernel::kmain\n");
    kernel::kmain(&info)
}

/// Locate the Multiboot2 command-line tag (type 1) without parsing anything else.
fn mbi_cmdline(mbi: u64) -> Option<&'static [u8]> {
    if mbi == 0 {
        return None;
    }
    let total = rd32(mbi) as u64;
    if !(16..=1 << 20).contains(&total) {
        return None;
    }
    let end = mbi + total;
    let mut tag = mbi + 8;
    while tag + 8 <= end {
        let ty = rd32(tag);
        let size = rd32(tag + 4) as u64;
        if ty == 0 || size < 8 || tag + size > end {
            return None;
        }
        if ty == 1 {
            let len = (size - 8) as usize;
            // SAFETY: the tag lies within the bounds-checked MBI in
            // identity-mapped low RAM, which GRUB leaves intact and parse_mbi
            // reserves from the frame allocator.
            let s = unsafe { core::slice::from_raw_parts((tag + 8) as *const u8, len) };
            return Some(s.split(|&b| b == 0).next().unwrap_or(&[]));
        }
        tag = (tag + size).next_multiple_of(8);
    }
    None
}

/// Record the firmware LAPIC mode and software-enable the LAPIC. Legacy BIOS
/// on Sapphire Rapids+ `.metal` hands off in (possibly locked) x2APIC mode, so
/// we stay in whichever mode firmware chose; `hal::lapic` handles both.
/// Legacy BIOS also leaves SVR.APIC_EN=0, and some APICs then drop outgoing
/// INIT/SIPI, so enable it with spurious vector 0xFF (UEFI firmware does this).
/// Returns the original IA32_APIC_BASE value.
fn force_xapic_mode() -> u64 {
    let orig = hal::lapic::detect();
    hal::lapic::software_enable(orig & 0xf_ffff_f000, 0xff);
    orig
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    kprintln!("[rust-kernel] PANIC: {info}");
    hal::exit_qemu(0x11)
}
