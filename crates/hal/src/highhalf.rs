//! Run the kernel image from its kernel-half alias.
//!
//! UEFI loads the PE image somewhere in low physical memory, identity-mapped
//! in PML4 slot 0, which Linux reserves for user space. At the very top of
//! `efi_main`, before any other code has written a static, [`enter`]:
//!
//! 1. mirrors the firmware's identity PML4 slots 0..254 into the kernel-half
//!    slots 256..510 (the direct map at [`DIRECT_MAP_BASE`]),
//! 2. applies the image's own PE base relocations with delta
//!    [`DIRECT_MAP_BASE`], so every link-time absolute pointer into the image
//!    (vtables, `&'static` data, fn pointers, uaccess fixup tables) names the
//!    high alias, and
//! 3. moves RIP and RSP to the high alias.
//!
//! From then on every address the kernel takes of its own code, statics and
//! stacks is a kernel-half address; `phys::v2p` maps those back for hardware.

use crate::phys::DIRECT_MAP_BASE;

/// IMAGE_REL_BASED_ABSOLUTE (padding) and IMAGE_REL_BASED_DIR64.
const REL_ABSOLUTE: u16 = 0;
const REL_DIR64: u16 = 10;

/// Where the relocation directory and image span live in a loaded PE image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeLayout {
    pub size_of_image: u32,
    pub reloc_rva: u32,
    pub reloc_size: u32,
}

fn rd16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn rd32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

/// Parse the DOS + PE32+ headers at the start of a loaded image.
pub fn parse_headers(hdr: &[u8]) -> Option<PeLayout> {
    if hdr.get(0..2)? != b"MZ" {
        return None;
    }
    let pe = rd32(hdr, 0x3c)? as usize;
    if hdr.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let opt = pe + 24;
    if rd16(hdr, opt)? != 0x20b {
        return None; // not PE32+
    }
    let size_of_image = rd32(hdr, opt + 56)?;
    let ndirs = rd32(hdr, opt + 108)?;
    let (reloc_rva, reloc_size) = if ndirs > 5 {
        (rd32(hdr, opt + 112 + 40)?, rd32(hdr, opt + 112 + 44)?)
    } else {
        (0, 0)
    };
    if reloc_rva as u64 + reloc_size as u64 > size_of_image as u64 {
        return None;
    }
    Some(PeLayout {
        size_of_image,
        reloc_rva,
        reloc_size,
    })
}

#[path = "pe_section.rs"]
mod pe_section;

/// `(rva, virtual_size)` of the PE section called `name` (at most 8 bytes),
/// from the DOS + PE32+ headers at the start of a loaded image.
pub fn find_section(hdr: &[u8], name: &[u8]) -> Option<(u32, u32)> {
    let (table, count, image) = pe_section::metadata(hdr)?;
    pe_section::lookup(hdr, table, count, image, name)
}

/// Visit every DIR64 slot RVA in a base-relocation directory. `None` on a
/// malformed directory or an unsupported relocation type (nothing visited
/// after the error matters: callers validate before patching).
pub fn for_each_dir64(relocs: &[u8], size_of_image: u32, mut f: impl FnMut(u32)) -> Option<usize> {
    let mut off = 0usize;
    let mut n = 0usize;
    while off + 8 <= relocs.len() {
        let page = rd32(relocs, off)?;
        let block = rd32(relocs, off + 4)? as usize;
        if block < 8 || off + block > relocs.len() || block % 2 != 0 {
            return None;
        }
        let mut e = off + 8;
        while e < off + block {
            let v = rd16(relocs, e)?;
            match v >> 12 {
                REL_ABSOLUTE => {}
                REL_DIR64 => {
                    // Verus: the slot lies wholly inside the image.
                    let rva = plan::dir64_rva(page, v, size_of_image)?;
                    f(rva);
                    n += 1;
                }
                _ => return None,
            }
            e += 2;
        }
        off += block;
    }
    Some(n)
}

fn preflight(relocs: &[u8], layout: &PeLayout) -> Option<usize> {
    if relocs.len() != layout.reloc_size as usize {
        return None;
    }
    let mut safe = true;
    let count = for_each_dir64(relocs, layout.size_of_image, |slot| {
        safe &= plan::outside_directory(slot, layout.reloc_rva, layout.reloc_size);
    })?;
    safe.then_some(count)
}

/// Relocated value of one DIR64 slot: only pointers into the image move.
#[inline]
pub fn relocate_value(v: u64, base: u64, size: u64) -> u64 {
    plan::relocate_value(v, base, size, DIRECT_MAP_BASE)
}

// Relocation arithmetic: Verus-proved for every input
// (root `crates/hal/verus/highhalf_plan.rs`).
#[path = "highhalf_plan.rs"]
mod plan;

/// ELF `R_X86_64_RELATIVE`.
pub const R_X86_64_RELATIVE: u32 = 8;

/// Walk an ELF64 `.rela.dyn` table of a static-pie image linked (and loaded)
/// at `[lo, hi)`: calls `f(slot_va, link_value)` for each entry. Validates
/// the whole table first: every entry must be `R_X86_64_RELATIVE` with its
/// symbol index zero and its 8-byte slot inside the image but disjoint
/// from the live table, else `None` and `f` is never called.
pub fn for_each_relative(
    rela: &[u8],
    lo: u64,
    hi: u64,
    mut f: impl FnMut(u64, u64),
) -> Option<usize> {
    if rela.len() % 24 != 0 {
        return None;
    }
    let ent = |c: &[u8]| {
        let q = |o: usize| u64::from_le_bytes(c[o..o + 8].try_into().unwrap());
        (q(0), q(8), q(16))
    };
    for c in rela.chunks_exact(24) {
        let (off, info, _) = ent(c);
        if !plan::relative_slot(info, off, lo, hi, rela.as_ptr() as u64, rela.len() as u64) {
            return None;
        }
    }
    for c in rela.chunks_exact(24) {
        let (off, _, add) = ent(c);
        f(off, add);
    }
    Some(rela.len() / 24)
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
mod imp {
    use super::*;
    use core::arch::asm;

    #[cfg(target_os = "uefi")]
    unsafe extern "C" {
        /// Linker-defined start of the loaded PE image (lld-link).
        static __ImageBase: u8;
    }

    /// Loaded image span `(base, size)`.
    #[cfg(target_os = "uefi")]
    pub fn image() -> (u64, u64) {
        let base = &raw const __ImageBase as u64;
        (base, layout(base).size_of_image as u64)
    }

    /// Virtual span `(start, len)` of the running image's section `name`.
    #[cfg(target_os = "uefi")]
    pub fn section(name: &[u8]) -> Option<(u64, u64)> {
        let base = &raw const __ImageBase as u64;
        // SAFETY: as in `layout`: the first image page holds the headers.
        let hdr = unsafe { core::slice::from_raw_parts(base as *const u8, 4096) };
        let (rva, len) = find_section(hdr, name)?;
        pe_section::loaded_span(base, rva, len)
    }

    // Hybrid/BIOS (ELF, crates/boot-bios/linker.ld): no PE headers, so the
    // KPTI sections come from linker-script bracket symbols.
    #[cfg(target_os = "none")]
    unsafe extern "C" {
        static __kentry_start: u8;
        static __kentry_end: u8;
        static __kdata_start: u8;
        static __kdata_end: u8;
    }

    /// Virtual span `(start, len)` of the running image's section `name`.
    #[cfg(target_os = "none")]
    pub fn section(name: &[u8]) -> Option<(u64, u64)> {
        let (a, b) = match name {
            b".kentry" => (
                &raw const __kentry_start as u64,
                &raw const __kentry_end as u64,
            ),
            b".kdata" => (
                &raw const __kdata_start as u64,
                &raw const __kdata_end as u64,
            ),
            _ => return None,
        };
        (b > a).then_some((a, b - a))
    }

    #[cfg(target_os = "uefi")]
    fn layout(base: u64) -> PeLayout {
        // SAFETY: the PE headers (first page) of the running image are mapped
        // and never written by the loader after load.
        let hdr = unsafe { core::slice::from_raw_parts(base as *const u8, 4096) };
        parse_headers(hdr).expect("running image has no valid PE32+ header")
    }

    fn with_wp_clear<R>(f: impl FnOnce() -> R) -> R {
        let cr0: u64;
        // SAFETY: interrupts are disabled by the caller for the duration (no
        // other code runs on this CPU), and WP is restored before return.
        unsafe {
            asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
            asm!("mov cr0, {}", in(reg) cr0 & !(1 << 16), options(nostack, preserves_flags));
        }
        let r = f();
        // SAFETY: restores the saved CR0.
        unsafe { asm!("mov cr0, {}", in(reg) cr0, options(nostack, preserves_flags)) };
        r
    }

    /// See the module docs. Call first thing in `efi_main`, on the BSP, with
    /// boot services live and no AP running. Never returns; `f(a, b)` runs on
    /// the high alias of the current stack.
    ///
    /// # Safety
    /// No code may have written any image static yet (relocation assumes
    /// link-time values), and the firmware page tables must identity-map the
    /// image and stack in PML4 slots 0..254 with slots 256..510 empty.
    #[cfg(target_os = "uefi")]
    pub unsafe fn enter(f: extern "sysv64" fn(usize, usize) -> !, a: usize, b: usize) -> ! {
        let (base, size) = image();
        let l = layout(base);
        let cr3: u64;
        // SAFETY: reading CR3 has no side effects.
        unsafe { asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags)) };
        let pml4 = (cr3 & 0x000f_ffff_ffff_f000) as *mut u64;
        // SAFETY: `relocs` is the image's own relocation directory, inside the
        // loaded image span checked by `parse_headers`.
        let relocs = unsafe {
            core::slice::from_raw_parts(
                (base + l.reloc_rva as u64) as *const u8,
                l.reloc_size as usize,
            )
        };
        // Validate the whole directory before touching anything.
        // The second pass holds a shared slice throughout. Even an in-image
        // write must not alias it or rewrite a later block after validation.
        let n = preflight(relocs, &l).expect("malformed or self-modifying PE relocations");
        with_wp_clear(|| {
            mirror_low(pml4);
            for_each_dir64(relocs, l.size_of_image, |rva| {
                let p = (base + rva as u64) as *mut u64;
                // SAFETY: `rva + 8 <= SizeOfImage` (checked); the slot is part
                // of the loaded image, writable with CR0.WP clear. Values are
                // still link-time (contract), so only image pointers move.
                unsafe {
                    let v = p.read_unaligned();
                    p.write_unaligned(relocate_value(v, base, size));
                }
            });
        });
        // The kernel half now maps all firmware-mapped memory on this (the
        // only) CPU, and every later root copies it: hand out direct-map
        // addresses from the first `p2v` on, so no heap, MMIO or table pointer
        // ever names the low identity map.
        crate::phys::enable_direct_map();
        let _ = n;
        // SAFETY: see `jump_high`; the image was relocated above.
        unsafe { jump_high(relocate_value(f as usize as u64, base, size), a, b) }
    }

    /// Mirror PML4 slots 0..254 into 256..510 supervisor-only.
    fn mirror_low(pml4: *mut u64) {
        for i in 0..255 {
            // SAFETY: the boot PML4 is identity mapped (UEFI contract, and the
            // BIOS entry's own tables); slot `256 + i` is empty (asserted) so
            // no live translation changes, and the new entry reuses the
            // identity tables supervisor-only, so the alias has identical
            // memory types.
            unsafe {
                let lo = pml4.add(i).read_volatile();
                let hi = pml4.add(plan::mirror_index(i).expect("invalid mirror slot"));
                let old = hi.read_volatile();
                assert!(old & 1 == 0, "firmware maps the kernel half");
                if let Some(word) = plan::mirror_entry(lo, old) {
                    hi.write_volatile(word);
                }
            }
        }
    }

    /// Continue at `hi_f(a, b)` on the high alias of the current stack.
    ///
    /// # Safety
    /// `hi_f` is the relocated high alias of a never-returning function, and
    /// the current stack and code are mirrored into the kernel half.
    unsafe fn jump_high(hi_f: u64, a: usize, b: usize) -> ! {
        // SAFETY: the high alias maps the same frames as the current low code
        // and stack (mirrored above), so after adding DIRECT_MAP_BASE to RSP
        // and jumping to `f`'s alias execution continues on the same memory.
        // `f` never returns. RSP stays 16-byte aligned at the call.
        unsafe {
            asm!(
                "add rsp, {d}",
                "and rsp, -16",
                "xor ebp, ebp",
                "call {f}",
                "ud2",
                d = in(reg) DIRECT_MAP_BASE,
                f = in(reg) hi_f,
                in("rdi") a,
                in("rsi") b,
                options(noreturn),
            )
        }
    }

    /// Static-pie ELF variant of [`enter`] for the legacy BIOS entry: the
    /// image `[lo, hi)` runs at its link address with an identity map, and
    /// `rela` is its `.rela.dyn` (only `R_X86_64_RELATIVE`, link-time values
    /// already applied in place).
    ///
    /// # Safety
    /// Same as [`enter`]: BSP, interrupts off, no AP running, no pointer
    /// static rewritten since load, identity map in slots 0..254 with the
    /// kernel half empty, and `rela` is the running image's own table.
    pub unsafe fn enter_elf(
        rela: &[u8],
        lo: u64,
        hi: u64,
        f: extern "sysv64" fn(usize, usize) -> !,
        a: usize,
        b: usize,
    ) -> ! {
        let cr3: u64;
        // SAFETY: reading CR3 has no side effects.
        unsafe { asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags)) };
        mirror_low((cr3 & 0x000f_ffff_ffff_f000) as *mut u64);
        let size = hi - lo;
        let n = for_each_relative(rela, lo, hi, |_, _| {}).expect("malformed ELF relocations");
        with_wp_clear(|| {
            for_each_relative(rela, lo, hi, |off, v| {
                // SAFETY: the slot lies inside the loaded image (validated)
                // and is writable with CR0.WP clear; only image pointers move.
                unsafe { (off as *mut u64).write_unaligned(relocate_value(v, lo, size)) };
            });
        });
        crate::phys::enable_direct_map();
        let _ = n;
        // SAFETY: relocated and mirrored above.
        unsafe { jump_high(relocate_value(f as usize as u64, lo, size), a, b) }
    }

    /// True when executing from the kernel-half alias.
    pub fn running_high() -> bool {
        let rip: u64;
        // SAFETY: reads RIP only.
        unsafe { asm!("lea {}, [rip]", out(reg) rip, options(nomem, nostack, preserves_flags)) };
        rip >= DIRECT_MAP_BASE
    }
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
#[cfg(all(target_arch = "x86_64", target_os = "uefi"))]
pub use imp::{enter, image};
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub use imp::{enter_elf, running_high, section};

#[cfg(test)]
mod tests {
    use super::*;

    fn block(page: u32, entries: &[u16]) -> Vec<u8> {
        let mut v = Vec::new();
        let len = 8 + 2 * entries.len() as u32;
        v.extend_from_slice(&page.to_le_bytes());
        v.extend_from_slice(&len.to_le_bytes());
        for e in entries {
            v.extend_from_slice(&e.to_le_bytes());
        }
        v
    }

    #[test]
    fn mirror_preserves_lower_walk_and_reserves_last_slot() {
        for i in 0..512 {
            assert_eq!(plan::mirror_index(i), (i < 255).then_some(i + 256));
        }
        for flags in 0..4096 {
            let low = 0x800f_ffff_ffff_f000 | flags;
            assert_eq!(plan::mirror_entry(low, 1), None);
            assert_eq!(plan::mirror_entry(low, 0), (flags & 1 != 0).then_some(low & !4));
        }
    }

    #[test]
    fn preflight_preserves_directory() {
        let layout = PeLayout {
            size_of_image: 0x3000,
            reloc_rva: 0x1100,
            reloc_size: 12,
        };
        for offset in 0xf8..=0x10c {
            let d = block(0x1000, &[0xa000 + offset, 0xa200]);
            let adjacent = offset == 0xf8 || offset == 0x10c;
            assert_eq!(preflight(&d, &layout), adjacent.then_some(2));
        }
    }

    #[test]
    fn walks_dir64_and_skips_padding() {
        let mut d = block(0x1000, &[0xa020, 0xa038]);
        d.extend(block(0x2000, &[0xa008, 0x0000]));
        let mut seen = Vec::new();
        assert_eq!(for_each_dir64(&d, 0x3000, |r| seen.push(r)), Some(3));
        assert_eq!(seen, [0x1020, 0x1038, 0x2008]);
    }

    #[test]
    fn rejects_malformed() {
        assert_eq!(
            for_each_dir64(&block(0x1000, &[0x3020]), 0x3000, |_| {}),
            None
        );
        assert_eq!(
            for_each_dir64(&block(0x2ff9, &[0xa000]), 0x3000, |_| {}),
            None
        );
        let mut bad = block(0x1000, &[0xa000]);
        bad[4] = 0xff;
        assert_eq!(for_each_dir64(&bad, 0x3000, |_| {}), None);
    }

    #[test]
    fn only_image_pointers_move() {
        let (b, s) = (0xd600_000u64, 0x40_0000u64);
        assert_eq!(relocate_value(b, b, s), b + DIRECT_MAP_BASE);
        assert_eq!(relocate_value(b + s - 1, b, s), b + s - 1 + DIRECT_MAP_BASE);
        assert_eq!(relocate_value(b + s, b, s), b + s);
        assert_eq!(relocate_value(0, b, s), 0);
    }

    #[test]
    fn relative_relocs_validated_before_use() {
        let e = |off: u64, ty: u64, add: u64| {
            let mut v = off.to_le_bytes().to_vec();
            v.extend(ty.to_le_bytes());
            v.extend(add.to_le_bytes());
            v
        };
        let mut t = e(0x1000, 8, 0x1234);
        t.extend(e(0x1ff8, 8, 7));
        let mut seen = Vec::new();
        assert_eq!(
            for_each_relative(&t, 0x1000, 0x2000, |o, v| seen.push((o, v))),
            Some(2)
        );
        assert_eq!(seen, [(0x1000, 0x1234), (0x1ff8, 7)]);
        // Slot crossing the image end, wrong type, or truncated: nothing applied.
        for bad in [
            e(0x1ffc, 8, 0),
            e(0x1000, 1, 0),
            e(0x1000, (1 << 32) | 8, 0),
            e(0x1000, 8, 0)[..20].to_vec(),
        ] {
            let mut t2 = t.clone();
            t2.extend(bad);
            assert_eq!(
                for_each_relative(&t2, 0x1000, 0x2000, |_, _| panic!()),
                None
            );
        }
    }

    #[test]
    fn relative_slots_never_touch_live_table() {
        let mut entries = [0u8; 48];
        let start = entries.as_ptr() as u64;
        entries[..8].copy_from_slice(&(start - 8).to_le_bytes());
        entries[8] = 8;
        entries[32] = 8;
        for slot in start - 7..start + 48 {
            entries[24..32].copy_from_slice(&slot.to_le_bytes());
            assert_eq!(for_each_relative(&entries, 0, u64::MAX, |_, _| panic!()), None);
        }
        entries[24..32].copy_from_slice(&(start + 48).to_le_bytes());
        assert_eq!(for_each_relative(&entries, 0, u64::MAX, |_, _| {}), Some(2));
    }

    #[test]
    fn parses_pe32plus_header() {
        let mut h = vec![0u8; 512];
        h[0..2].copy_from_slice(b"MZ");
        h[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        h[0x80..0x84].copy_from_slice(b"PE\0\0");
        let opt = 0x80 + 24;
        h[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        h[opt + 56..opt + 60].copy_from_slice(&0x3b3000u32.to_le_bytes());
        h[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        h[opt + 152..opt + 156].copy_from_slice(&0x3b1000u32.to_le_bytes());
        h[opt + 156..opt + 160].copy_from_slice(&0x1a84u32.to_le_bytes());
        assert_eq!(
            parse_headers(&h),
            Some(PeLayout {
                size_of_image: 0x3b3000,
                reloc_rva: 0x3b1000,
                reloc_size: 0x1a84
            })
        );
        h[opt + 1] = 0x01; // 0x10b: PE32
        assert_eq!(parse_headers(&h), None);
    }

    #[test]
    fn finds_named_sections() {
        let mut h = vec![0u8; 1024];
        h[0..2].copy_from_slice(b"MZ");
        h[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        h[0x80..0x84].copy_from_slice(b"PE\0\0");
        h[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
        h[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
        let opt = 0x80 + 24;
        h[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        h[opt + 56..opt + 60].copy_from_slice(&0x10000u32.to_le_bytes());
        let t = opt + 240;
        assert_eq!(pe_section::metadata(&h[..t]), Some((t, 2, 0x10000)));
        assert_eq!(pe_section::metadata(&h[..t - 1]), None);
        let mut malformed = h.clone();
        malformed[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(pe_section::metadata(&malformed), None);
        malformed = h.clone();
        malformed[0x94..0x96].copy_from_slice(&112u16.to_le_bytes());
        malformed[opt + 108] = 6; // relocation entry outside declared optional header
        assert_eq!(pe_section::metadata(&malformed), None);
        for (i, (n, rva, sz)) in [
            (&b".text\0\0\0"[..], 0x1000u32, 0x800u32),
            (b".kentry\0", 0x8000, 0xeef),
        ]
        .into_iter()
        .enumerate()
        {
            let s = t + 40 * i;
            h[s..s + 8].copy_from_slice(n);
            h[s + 8..s + 12].copy_from_slice(&sz.to_le_bytes());
            h[s + 12..s + 16].copy_from_slice(&rva.to_le_bytes());
        }
        assert_eq!(find_section(&h, b".kentry"), Some((0x8000, 0xeef)));
        assert_eq!(find_section(&h, b".text"), Some((0x1000, 0x800)));
        assert_eq!(find_section(&h, b".kdata"), None);
        assert_eq!(find_section(&h, b".kentryXX"), None);
        assert_eq!(find_section(&h[..t + 79], b".text"), None);
        h[t + 12..t + 16].copy_from_slice(&0xf800u32.to_le_bytes());
        assert_eq!(find_section(&h, b".text"), Some((0xf800, 0x800)));
        h[t + 12..t + 16].copy_from_slice(&0xf801u32.to_le_bytes());
        assert_eq!(find_section(&h, b".text"), None);
        assert_eq!(
            pe_section::loaded_span(u64::MAX - 3, 1, 2),
            Some((u64::MAX - 2, 2))
        );
        assert_eq!(pe_section::loaded_span(u64::MAX - 3, 1, 3), None);
        assert_eq!(pe_section::loaded_span(u64::MAX, 1, 0), None);
        assert_eq!(find_section(&h[..t + 50], b".kentry"), None);
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// @proves_module:highhalf
    /// The relocation walker is panic-free on arbitrary directory bytes and
    /// every DIR64 slot it hands to the patcher lies wholly inside the image
    /// (`rva + 8 <= size_of_image`), so `enter` never writes outside it.
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_dir64_slots_inside_image() {
        let buf: [u8; 10] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let size: u32 = kani::any();
        let _ = for_each_dir64(&buf[..len], size, |rva| {
            assert!(rva as u64 + 8 <= size as u64);
        });
    }

    /// @proves_module:highhalf
    /// Header parsing is panic-free and the relocation directory it reports
    /// lies inside the image span.
    #[kani::proof]
    fn prove_pe_headers_reloc_dir_inside_image() {
        let buf: [u8; 512] = kani::any();
        if let Some(l) = parse_headers(&buf) {
            assert!(l.reloc_rva as u64 + l.reloc_size as u64 <= l.size_of_image as u64);
        }
    }

    /// @proves_module:highhalf
    /// Relocation moves exactly the in-image pointers, by exactly the
    /// direct-map offset, and never overflows for an image below 2^47.
    #[kani::proof]
    fn prove_relocate_value_moves_only_image_pointers() {
        let (v, base, size): (u64, u64, u64) = (kani::any(), kani::any(), kani::any());
        kani::assume(base.checked_add(size).is_some_and(|e| e <= 1 << 47));
        let r = relocate_value(v, base, size);
        if v >= base && v < base + size {
            assert!(r == v + DIRECT_MAP_BASE);
        } else {
            assert!(r == v);
        }
    }
}
