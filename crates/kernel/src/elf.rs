//! Safe ELF64 static executable loader for x86_64 Linux binaries.

use crate::vfs::FileRef;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use hal::paging::{FLAG_NO_EXECUTE, FLAG_PRESENT, FLAG_USER, FLAG_WRITABLE, PageFlags};
use hal::{PAGE_SIZE, mm, paging, uaccess};

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EM_X86_64: u16 = 62;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 1 << 0;
const PF_W: u32 = 1 << 1;

/// ET_DYN (PIE) load bias. It sits high in PML4 slot 1 (the serialized fork
/// clones only slots 0-1), far above the fixed stack/interp/brk/VVAR window at
/// `0x80_0000_0000` and the upward mmap area: a large PIE (a debug `jcode`
/// spans ~206 MiB) must never overlap the main-thread stack.
pub(crate) const PIE_LOAD_BASE: u64 = 0x0000_00E0_0000_0000;
/// User stack top in PML4 slot 1 (completely isolated from UEFI identity map in slot 0).
pub(crate) const USER_STACK_TOP: u64 = 0x0000_0080_0700_0000;
pub(crate) const USER_STACK_PAGES: u64 = 32; // 128 KiB eagerly mapped
/// Linux default `RLIMIT_STACK` (8 MiB). Below the eager pages the stack is
/// demand-zero (see `linux_abi::STACK_GROWTH`). mmap grows upward from above
/// `USER_STACK_TOP`, so nothing else is placed in this window.
pub(crate) const USER_STACK_LIMIT: u64 = 8 << 20;

#[derive(Debug)]
pub struct LoadedElf {
    pub entry_rip: u64,
    pub user_rsp: u64,
    pub mapped_pages: Vec<u64>,
    /// Read-only PT_LOAD segments mapped zero-copy from the file (not in
    /// `mapped_pages`): what a snapshot image records as file-backed.
    pub file_segs: Vec<FileSeg>,
}

/// `[start, end)` maps the file from offset `file_off` (page aligned).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileSeg {
    pub start: u64,
    pub end: u64,
    pub file_off: u64,
    pub flags: PageFlags,
    /// The segment belongs to the `PT_INTERP` dynamic linker, not the executable.
    pub interp: bool,
}

/// A random-access ELF file image: a contiguous slice (embedded fixtures)
/// or frame-backed VFS file data, read without materialising the whole file.
pub trait Image {
    fn len(&self) -> usize;
    /// Fill `dst` from `off`; `false` if the range is out of bounds.
    fn read(&self, off: usize, dst: &mut [u8]) -> bool;
}

impl Image for [u8] {
    fn len(&self) -> usize {
        <[u8]>::len(self)
    }
    fn read(&self, off: usize, dst: &mut [u8]) -> bool {
        match off.checked_add(dst.len()).and_then(|e| self.get(off..e)) {
            Some(src) => {
                dst.copy_from_slice(src);
                true
            }
            None => false,
        }
    }
}

impl<const N: usize> Image for [u8; N] {
    fn len(&self) -> usize {
        N
    }
    fn read(&self, off: usize, dst: &mut [u8]) -> bool {
        self[..].read(off, dst)
    }
}

impl Image for Vec<u8> {
    fn len(&self) -> usize {
        Vec::len(self)
    }
    fn read(&self, off: usize, dst: &mut [u8]) -> bool {
        self[..].read(off, dst)
    }
}

impl Image for crate::filedata::FileData {
    fn len(&self) -> usize {
        crate::filedata::FileData::len(self)
    }
    fn read(&self, off: usize, dst: &mut [u8]) -> bool {
        off.checked_add(dst.len())
            .is_some_and(|e| e <= Image::len(self))
            && self.read_at(off, dst) == dst.len()
    }
}

impl<T: Image + ?Sized> Image for Arc<T> {
    fn len(&self) -> usize {
        (**self).len()
    }
    fn read(&self, off: usize, dst: &mut [u8]) -> bool {
        (**self).read(off, dst)
    }
}

fn read_n<const N: usize, I: Image + ?Sized>(img: &I, off: usize) -> Option<[u8; N]> {
    let mut b = [0u8; N];
    img.read(off, &mut b).then_some(b)
}

fn read_u16<I: Image + ?Sized>(img: &I, off: usize) -> Option<u16> {
    read_n(img, off).map(u16::from_le_bytes)
}

fn read_u32<I: Image + ?Sized>(img: &I, off: usize) -> Option<u32> {
    read_n(img, off).map(u32::from_le_bytes)
}

fn read_u64<I: Image + ?Sized>(img: &I, off: usize) -> Option<u64> {
    read_n(img, off).map(u64::from_le_bytes)
}

/// `e_ident[0..6]` (magic, class, data), or `None` if shorter than an ELF header.
fn ident<I: Image + ?Sized>(img: &I) -> Option<[u8; 6]> {
    if img.len() < 64 {
        return None;
    }
    read_n(img, 0)
}

/// Copy file bytes `[file_off, file_off + len)` into `frame` at `page_off`.
fn copy_to_frame<I: Image + ?Sized>(
    img: &I,
    frame: &mm::PhysFrame,
    page_off: usize,
    file_off: usize,
    len: usize,
) -> Result<(), &'static str> {
    // Heap, not stack: the exec path is already deep and 4 KiB frames here
    // overflowed the kernel stack guard.
    let mut buf = alloc::vec![0u8; PAGE_SIZE as usize];
    let buf = buf.get_mut(..len).ok_or("ELF copy exceeds a page")?;
    if !img.read(file_off, buf) {
        return Err("ELF segment out of file bounds");
    }
    mm::write_frame(frame, page_off, buf)
}

/// Validate and load a static x86_64 ELF64 binary into Ring 3 user pages.
/// Load a static/PIE ELF64 binary with default `argv = ["rust-kernel"]` and empty `envp`.
pub fn load_elf64<I: Image + ?Sized>(image: &I) -> Result<LoadedElf, &'static str> {
    load_elf64_with_args(image, &["rust-kernel"], &[], None)
}

/// `AT_RANDOM` payload: exactly two freshly drawn entropy words, nothing
/// constant (`prove_at_random_is_drawn_entropy`).
pub(crate) fn at_random_bytes(mut draw: impl FnMut() -> Option<u64>) -> Option<[u8; 16]> {
    // Little-endian u128 of (hi << 64 | lo): bytes 0..8 = lo, 8..16 = hi,
    // with no slicing (no-panic lint).
    let lo = draw()?;
    let hi = draw()?;
    Some(((u128::from(hi) << 64) | u128::from(lo)).to_le_bytes())
}

/// Load a static/PIE ELF64 binary with explicit `argv`, `envp`, and optional `AT_BASE` override.
pub fn load_elf64_with_args<I: Image + ?Sized>(
    image: &I,
    argv: &[&str],
    envp: &[&str],
    at_base_override: Option<u64>,
) -> Result<LoadedElf, &'static str> {
    load_elf64_shared(image, None, argv, envp, at_base_override)
}

/// As `load_elf64_with_args`; with `shared` (the same bytes as a VFS `Arc`),
/// read-only segments map zero-copy from the cross-tenant page cache.
/// Linux `AT_PHDR`: `PT_PHDR`'s address if present, else the first
/// `PT_LOAD`'s load address (`p_vaddr - p_offset`) plus `e_phoff`, biased.
pub(crate) fn phdr_vaddr<I: Image + ?Sized>(
    image: &I,
    phoff: usize,
    phentsize: usize,
    phnum: usize,
    bias: u64,
) -> u64 {
    let ph = |i: usize| {
        let o = phoff.checked_add(i.checked_mul(phentsize)?)?;
        o.checked_add(24)?;
        Some((
            read_u32(image, o)?,
            read_u64(image, o + 8)?,
            read_u64(image, o + 16)?,
        ))
    };
    let mut first_load = None;
    for i in 0..phnum {
        match ph(i) {
            Some((6, _, vaddr)) => return vaddr.wrapping_add(bias),
            Some((PT_LOAD, off, vaddr)) if first_load.is_none() => {
                first_load = Some(vaddr.wrapping_sub(off))
            }
            _ => {}
        }
    }
    first_load
        .unwrap_or(0)
        .wrapping_add(phoff as u64)
        .wrapping_add(bias)
}

pub(crate) use crate::elf_check::Ehdr;

// The pure validators in `elf_check` (Verus-verified, unbounded) carry their
// own copies of these hal constants; keep them identical.
const _: () = {
    assert!(crate::elf_check::USER_MIN == uaccess::USER_MIN);
    assert!(crate::elf_check::USER_MAX == uaccess::USER_MAX);
    assert!(crate::elf_check::FLAG_PRESENT == FLAG_PRESENT);
    assert!(crate::elf_check::FLAG_WRITABLE == FLAG_WRITABLE);
    assert!(crate::elf_check::FLAG_USER == FLAG_USER);
    assert!(crate::elf_check::FLAG_NO_EXECUTE == FLAG_NO_EXECUTE);
    assert!(crate::elf_check::PAGE_SIZE == PAGE_SIZE as u64);
    assert!(crate::elf_check::PT_LOAD == PT_LOAD);
    assert!(crate::elf_check::PF_X == PF_X);
    assert!(crate::elf_check::PF_W == PF_W);
    assert!(crate::elf_check::EM_X86_64 == EM_X86_64);
    assert!(crate::elf_check::PIE_LOAD_BASE == PIE_LOAD_BASE);
};

/// A validated `PT_LOAD` program header (bias applied). Invariants proven
/// (Verus, `elf_check::check_phdr`): `[p_offset, p_offset + p_filesz)` lies
/// inside the image, `p_filesz <= p_memsz != 0`, `[p_vaddr, p_vaddr +
/// p_memsz)` is a valid user range (so page rounding cannot overflow) and the
/// flags are not W+X.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LoadPhdr {
    pub p_offset: usize,
    pub p_vaddr: u64,
    pub p_filesz: usize,
    pub p_memsz: u64,
    pub writable: bool,
    pub flags: PageFlags,
}

/// Parse and validate the ELF64 header. Pure: no allocation, no mapping.
pub(crate) fn parse_ehdr<I: Image + ?Sized>(image: &I) -> Result<Ehdr, &'static str> {
    parse_ehdr_bias(image, None)
}

/// `parse_ehdr` with an explicit load bias (the `PT_INTERP` loader places the
/// interpreter at a fixed base whatever its `e_type`).
pub(crate) fn parse_ehdr_bias<I: Image + ?Sized>(
    image: &I,
    bias_override: Option<u64>,
) -> Result<Ehdr, &'static str> {
    let h: [u8; 64] = read_n(image, 0).ok_or("invalid ELF magic")?;
    crate::elf_check::check_ehdr(&h, bias_override)
}

/// Read program header `i` and validate it if it is a non-empty `PT_LOAD`.
/// `Ok(None)` for other types or `p_memsz == 0`. Pure and overflow-free.
pub(crate) fn read_load_phdr<I: Image + ?Sized>(
    image: &I,
    phoff: usize,
    phentsize: usize,
    i: usize,
    load_bias: u64,
) -> Result<Option<LoadPhdr>, &'static str> {
    let off = crate::elf_check::phdr_offset(phoff, phentsize, i)
        .ok_or("program header offset overflow")?;
    // A header cut short by EOF is still classified by its `p_type`.
    let mut buf = [0u8; 56];
    let n = image.len().saturating_sub(off).min(56);
    let ph = buf.get_mut(..n).ok_or("truncated phdr")?;
    if !image.read(off, ph) {
        return Err("truncated phdr");
    }
    Ok(
        crate::elf_check::check_phdr(ph, image.len(), load_bias)?.map(|p| LoadPhdr {
            p_offset: p.p_offset,
            p_vaddr: p.p_vaddr,
            p_filesz: p.p_filesz,
            p_memsz: p.p_memsz,
            writable: p.writable,
            flags: PageFlags(p.flags),
        }),
    )
}

/// Validate the whole image (header and every program header) before any
/// frame is allocated or page mapped, so a malformed binary is rejected
/// (ENOEXEC) atomically. Pure: proven panic-free in `kani_proofs`.
pub(crate) fn validate_elf<I: Image + ?Sized>(
    image: &I,
    bias_override: Option<u64>,
) -> Result<Ehdr, &'static str> {
    let h = parse_ehdr_bias(image, bias_override)?;
    for i in 0..h.phnum {
        read_load_phdr(image, h.phoff, h.phentsize, i, h.load_bias)?;
    }
    Ok(h)
}

fn load_elf64_shared<I: Image + ?Sized>(
    image: &I,
    shared: Option<&FileRef>,
    argv: &[&str],
    envp: &[&str],
    at_base_override: Option<u64>,
) -> Result<LoadedElf, &'static str> {
    let Ehdr {
        entry_rip,
        phoff,
        phentsize,
        phnum,
        load_bias,
    } = validate_elf(image, None)?;

    // libc derives stack and pointer guards from AT_RANDOM. Fail before
    // installing any mappings if either per-exec entropy word is unavailable.
    let rand_bytes = at_random_bytes(hal::rng::try_hardware_entropy_u64)
        .ok_or("AT_RANDOM entropy unavailable")?;

    let mut mapped_pages = Vec::new();
    let mut file_segs = Vec::new();

    for i in 0..phnum {
        let Some(LoadPhdr {
            p_offset,
            p_vaddr,
            p_filesz,
            p_memsz,
            writable,
            flags,
        }) = read_load_phdr(image, phoff, phentsize, i, load_bias)?
        else {
            continue;
        };

        let start_page = p_vaddr & !(PAGE_SIZE - 1);
        let end_page = (p_vaddr + p_memsz + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);

        let mut page = start_page;
        if map_ro_segment_shared(
            shared, writable, p_offset, p_vaddr, p_filesz, p_memsz, start_page, end_page, flags,
        ) {
            page = end_page;
            file_segs.push(FileSeg {
                start: start_page,
                end: end_page,
                file_off: (p_offset - (p_vaddr - start_page) as usize) as u64,
                flags,
                interp: false,
            });
        }
        while page < end_page {
            // Charged: p_memsz is tenant-controlled (a huge .bss must hit memory.max).
            let frame =
                mm::alloc_frame_charged().map_err(|_| "OOM allocating ELF segment frame")?;

            // Copy overlapping file bytes into this page.
            let seg_file_end = p_vaddr + p_filesz as u64;
            let copy_start = page.max(p_vaddr);
            let copy_end = (page + PAGE_SIZE).min(seg_file_end);
            if copy_end > copy_start {
                let page_off = (copy_start - page) as usize;
                let file_off = p_offset + (copy_start - p_vaddr) as usize;
                let len = (copy_end - copy_start) as usize;
                copy_to_frame(image, &frame, page_off, file_off, len)?;
            }

            paging::map_4k(page, frame, flags)?;
            crate::stats::add(crate::stats::Ctr::ElfEagerPages, 1);
            mapped_pages.push(page);
            page += PAGE_SIZE;
        }
    }

    // Map user stack (USER_RW, non-executable).
    let stack_base = USER_STACK_TOP - USER_STACK_PAGES * PAGE_SIZE;
    for i in 0..USER_STACK_PAGES {
        let vaddr = stack_base + i * PAGE_SIZE;
        let frame = mm::alloc_frame_charged().map_err(|_| "OOM allocating user stack frame")?;
        paging::map_4k(vaddr, frame, PageFlags::USER_RW)?;
        mapped_pages.push(vaddr);
    }

    // Populate standard Linux x86_64 initial stack layout (16-byte aligned) for musl/glibc:
    //   [USER_STACK_TOP - 32]  16 random bytes (AT_RANDOM target)
    //   [USER_STACK_TOP - 48]  "rust-kernel\0" (argv[0] target)
    //   [user_rsp]             argc=1, argv[0], NULL, envp[0]=NULL, auxv (AT_PHDR, AT_PHENT, AT_PHNUM, AT_PAGESZ, AT_RANDOM, AT_NULL)
    let rand_addr = USER_STACK_TOP - 32;
    hal::uaccess::copy_to_user(rand_addr, &rand_bytes)
        .map_err(|_| "failed to write AT_RANDOM bytes")?;

    // Write all argv and envp NUL-terminated strings below rand_addr.
    let mut sp = rand_addr;
    let mut argv_ptrs = Vec::with_capacity(argv.len());
    for arg in argv {
        let len = (arg.len() + 1) as u64;
        sp -= len;
        hal::uaccess::copy_to_user(sp, arg.as_bytes()).map_err(|_| "write argv")?;
        hal::uaccess::copy_to_user(sp + arg.len() as u64, &[0u8]).map_err(|_| "write argv nul")?;
        argv_ptrs.push(sp);
    }
    let mut envp_ptrs = Vec::with_capacity(envp.len());
    for env in envp {
        let len = (env.len() + 1) as u64;
        sp -= len;
        hal::uaccess::copy_to_user(sp, env.as_bytes()).map_err(|_| "write envp")?;
        hal::uaccess::copy_to_user(sp + env.len() as u64, &[0u8]).map_err(|_| "write envp nul")?;
        envp_ptrs.push(sp);
    }
    // 16-byte align before pushing [argc, argv..., 0, envp..., 0, auxv...].
    sp &= !0xF;

    let phdr_vaddr = phdr_vaddr(image, phoff, phentsize, phnum, load_bias);
    let at_base = at_base_override.unwrap_or(load_bias);
    let mut words: Vec<u64> = Vec::new();
    words.push(argv_ptrs.len() as u64);
    words.extend_from_slice(&argv_ptrs);
    words.push(0);
    words.extend_from_slice(&envp_ptrs);
    words.push(0);
    words.extend_from_slice(&[
        3,
        phdr_vaddr,
        4,
        phentsize as u64,
        5,
        phnum as u64,
        6,
        PAGE_SIZE,
        7,
        at_base,
        9,
        entry_rip,
        16,
        hal::hwcap::elf_hwcap(),
        26,
        hal::hwcap::elf_hwcap2(),
        25,
        rand_addr,
    ]);
    // AT_SYSINFO_EHDR: shared vDSO (+ vvar) pages, absent if not built.
    if let Some(ehdr) = crate::vdso::map_current(false) {
        words.extend_from_slice(&[33, ehdr]);
    }
    words.extend_from_slice(&[0, 0]);
    // Ensure final RSP is 16-byte aligned per System V AMD64 ABI.
    let mut user_rsp = sp - (words.len() as u64 * 8);
    if (user_rsp & 0xF) != 0 {
        user_rsp -= 8;
    }
    let mut stack_bytes = Vec::with_capacity(words.len() * 8);
    for w in &words {
        stack_bytes.extend_from_slice(&w.to_le_bytes());
    }
    hal::uaccess::copy_to_user(user_rsp, &stack_bytes)
        .map_err(|_| "failed to write initial Linux auxv stack")?;

    Ok(LoadedElf {
        entry_rip,
        user_rsp,
        mapped_pages,
        file_segs,
    })
}

/// Parse `PT_INTERP` (p_type = 3) from an ELF64 image to discover the dynamic linker path
/// (e.g. `/lib/ld-musl-x86_64.so.1`), if present.
pub fn parse_interp<I: Image + ?Sized>(image: &I) -> Option<String> {
    const PT_INTERP: u32 = 3;
    let id = ident(image)?;
    if !matches!(id, [0x7f, b'E', b'L', b'F', 2, _]) {
        return None;
    }
    let phoff = read_u64(image, 32)? as usize;
    let phentsize = read_u16(image, 54)? as usize;
    let phnum = read_u16(image, 56)? as usize;
    if phentsize < 56 || phnum > 64 {
        return None;
    }
    for i in 0..phnum {
        let off = phoff.checked_add(i.checked_mul(phentsize)?)?;
        if off.checked_add(56)? > image.len() {
            return None;
        }
        let p_type = read_u32(image, off)?;
        if p_type == PT_INTERP {
            let p_offset = read_u64(image, off + 8)? as usize;
            let p_filesz = read_u64(image, off + 32)? as usize;
            if p_filesz > 4096 {
                return None; // PATH_MAX
            }
            let mut buf = alloc::vec![0u8; p_filesz];
            if !image.read(p_offset, &mut buf) {
                return None;
            }
            let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            buf.truncate(end);
            return String::from_utf8(buf).ok();
        }
    }
    None
}

/// Load an ELF64 binary, automatically checking `PT_INTERP` for dynamic binaries.
/// If `PT_INTERP` is present, maps BOTH the main executable (at `PIE_LOAD_BASE`) AND
/// the dynamic linker (e.g. `/lib64/ld-linux-x86-64.so.2` at `0x80_0800_0000`), sets
/// `AT_PHDR`/`AT_ENTRY` to the main executable and `AT_BASE` to the interpreter, and
/// returns the interpreter's entry point per Linux x86_64 ELF ABI.
#[cfg(any(target_os = "uefi", target_os = "none"))]
pub fn load_elf64_with_interp<I: Image + ?Sized>(
    image: &I,
    vfs: &crate::vfs::CowVfs,
    cwd: &str,
) -> Result<LoadedElf, &'static str> {
    load_elf64_with_interp_args(image, vfs, cwd, &["rust-kernel"], &[])
}

/// Load an ELF64 binary with explicit `argv` and `envp`, supporting `PT_INTERP` dynamic linking.
pub fn load_elf64_with_interp_args<I: Image + ?Sized>(
    image: &I,
    vfs: &crate::vfs::CowVfs,
    cwd: &str,
    argv: &[&str],
    envp: &[&str],
) -> Result<LoadedElf, &'static str> {
    load_interp_inner(image, None, vfs, cwd, argv, envp)
}

/// As `load_elf64_with_interp_args`, mapping read-only segments of the
/// executable and its `PT_INTERP` zero-copy from the shared page cache.
pub fn load_elf64_with_interp_args_shared(
    image: &FileRef,
    vfs: &crate::vfs::CowVfs,
    cwd: &str,
    argv: &[&str],
    envp: &[&str],
) -> Result<LoadedElf, &'static str> {
    load_interp_inner(image, Some(image), vfs, cwd, argv, envp)
}

fn load_interp_inner<I: Image + ?Sized>(
    image: &I,
    shared: Option<&FileRef>,
    vfs: &crate::vfs::CowVfs,
    cwd: &str,
    argv: &[&str],
    envp: &[&str],
) -> Result<LoadedElf, &'static str> {
    const INTERP_BASE: u64 = 0x0000_0080_0800_0000;
    if let Some(interp_path) = parse_interp(image) {
        let interp_bytes = vfs
            .read_file(cwd, &interp_path)
            .map_err(|_| "PT_INTERP dynamic linker not found in VFS")?;
        let mut main_loaded = load_elf64_shared(image, shared, argv, envp, Some(INTERP_BASE))?;
        let interp_shared = shared.map(|_| &interp_bytes);
        let interp_loaded = load_elf64_at(&interp_bytes, interp_shared, Some(INTERP_BASE))?;
        main_loaded.mapped_pages.extend(interp_loaded.mapped_pages);
        main_loaded.file_segs.extend(interp_loaded.file_segs);
        return Ok(LoadedElf {
            entry_rip: interp_loaded.entry_rip,
            user_rsp: main_loaded.user_rsp,
            mapped_pages: main_loaded.mapped_pages,
            file_segs: main_loaded.file_segs,
        });
    }
    load_elf64_shared(image, shared, argv, envp, None)
}

/// Load a static or PIE ELF64 at an explicit `bias_override` (used for `PT_INTERP`).
fn load_elf64_at<I: Image + ?Sized>(
    image: &I,
    shared: Option<&FileRef>,
    bias_override: Option<u64>,
) -> Result<LoadedElf, &'static str> {
    // Same validators as the main executable (W^X, file bounds, user range):
    // the interpreter comes from the tenant-writable VFS.
    let Ehdr {
        entry_rip,
        phoff,
        phentsize,
        phnum,
        load_bias,
    } = validate_elf(image, bias_override)?;
    let mut mapped_pages = Vec::new();
    let mut file_segs = Vec::new();
    for i in 0..phnum {
        let Some(LoadPhdr {
            p_offset,
            p_vaddr,
            p_filesz,
            p_memsz,
            writable,
            flags,
        }) = read_load_phdr(image, phoff, phentsize, i, load_bias)?
        else {
            continue;
        };
        let start_page = p_vaddr & !(PAGE_SIZE - 1);
        let end_page = (p_vaddr + p_memsz + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        let mut page = start_page;
        if map_ro_segment_shared(
            shared, writable, p_offset, p_vaddr, p_filesz, p_memsz, start_page, end_page, flags,
        ) {
            page = end_page;
            file_segs.push(FileSeg {
                start: start_page,
                end: end_page,
                file_off: (p_offset - (p_vaddr - start_page) as usize) as u64,
                flags,
                interp: false,
            });
        }
        while page < end_page {
            let frame = mm::alloc_frame_charged().map_err(|_| "OOM allocating interp frame")?;
            let copy_start = page.max(p_vaddr);
            let copy_end = (page + PAGE_SIZE).min(p_vaddr + p_filesz as u64);
            if copy_end > copy_start {
                let page_off = (copy_start - page) as usize;
                let file_off = p_offset + (copy_start - p_vaddr) as usize;
                let len = (copy_end - copy_start) as usize;
                copy_to_frame(image, &frame, page_off, file_off, len)?;
            }
            paging::map_4k(page, frame, flags)?;
            crate::stats::add(crate::stats::Ctr::ElfEagerPages, 1);
            mapped_pages.push(page);
            page += PAGE_SIZE;
        }
    }
    for f in &mut file_segs {
        f.interp = true;
    }
    Ok(LoadedElf {
        entry_rip,
        user_rsp: 0,
        mapped_pages,
        file_segs,
    })
}

/// Map a read-only, fully file-backed PT_LOAD segment zero-copy from the shared
/// page cache (as Linux maps file pages). Returns `false` (caller copies) when
/// not applicable. Shared leaves are never freed by `unload_elf` or teardown.
#[allow(clippy::too_many_arguments)]
fn map_ro_segment_shared(
    shared: Option<&FileRef>,
    writable: bool,
    p_offset: usize,
    p_vaddr: u64,
    p_filesz: usize,
    p_memsz: u64,
    start_page: u64,
    end_page: u64,
    flags: PageFlags,
) -> bool {
    #[cfg(any(target_os = "uefi", target_os = "none"))]
    {
        let Some(data) = shared else {
            return false;
        };
        let misalign = (p_vaddr - start_page) as usize;
        if writable || p_filesz as u64 != p_memsz || p_offset % PAGE_SIZE as usize != misalign {
            return false;
        }
        let file_base = p_offset - misalign;
        let mut page = start_page;
        while page < end_page {
            let pos = file_base + (page - start_page) as usize;
            if crate::linux_abi::map_shared_file_page(data, pos, page, flags).is_none() {
                return false; // remaining pages fall back to private copies
            }
            crate::stats::add(crate::stats::Ctr::ElfSharedPages, 1);
            page += PAGE_SIZE;
        }
        true
    }
    #[cfg(not(any(target_os = "uefi", target_os = "none")))]
    {
        let _ = (
            shared, writable, p_offset, p_vaddr, p_filesz, p_memsz, start_page, end_page, flags,
        );
        false
    }
}

/// Unmap and free all pages owned by a loaded ELF image, and drop the
/// `[vvar]`/`[vdso]` shared mappings `load_elf64` added (one shared-frame
/// reference each), so a long-lived address space that ran a fixture does
/// not pin them.
pub fn unload_elf(loaded: LoadedElf) {
    for vaddr in loaded.mapped_pages {
        if let Some(frame) = paging::unmap_4k(vaddr) {
            mm::dealloc_frame(frame);
        }
    }
    for va in [crate::vdso::VVAR_ADDR, crate::vdso::VDSO_ADDR] {
        // A shared leaf's reference is dropped inside; an owned frame here
        // would be a foreign mapping, returned to the allocator.
        if let Some(paging::Unmapped::Owned(f)) = paging::unmap_4k_entry(va) {
            mm::dealloc_frame(f);
        }
    }
}

/// Build a valid, minimal static Linux x86_64 ELF64 binary in memory that calls:
///   1. `getpid()` (syscall 39)
///   2. `write(1, "[ring3] hello from Linux x86_64 ELF64 in Ring 3!\n", 49)` (syscall 1)
///   3. `exit_group(42)` (syscall 231)
pub fn build_selftest_elf64() -> Vec<u8> {
    const BASE_VADDR: u64 = 0x0000_0080_0000_0000;
    const CODE_OFF: usize = 0x100;
    const ENTRY_VADDR: u64 = BASE_VADDR + CODE_OFF as u64;
    const MSG: &[u8] = b"[ring3] hello from Linux x86_64 ELF64 in Ring 3!\n";

    // x86_64 machine code:
    //   mov eax, 39               ; b8 27 00 00 00
    //   syscall                   ; 0f 05
    //   mov eax, 1                ; b8 01 00 00 00
    //   mov edi, 1                ; bf 01 00 00 00
    //   movabs rsi, MSG_VADDR     ; 48 be <u64>
    //   mov edx, MSG.len()        ; ba <u32>
    //   syscall                   ; 0f 05
    //   mov eax, 231              ; b8 e7 00 00 00
    //   mov edi, 42               ; bf 2a 00 00 00
    //   syscall                   ; 0f 05
    //   ud2                       ; 0f 0b (unreachable)
    let mut code = Vec::new();
    let msg_off_in_code: usize = 5 + 2 + 5 + 5 + 10 + 5 + 2 + 5 + 5 + 2 + 2;
    let msg_vaddr = ENTRY_VADDR + msg_off_in_code as u64;

    code.extend_from_slice(&[0xB8, 39, 0, 0, 0]); // mov eax, 39 (SYS_GETPID)
    code.extend_from_slice(&[0x0F, 0x05]); // syscall
    code.extend_from_slice(&[0xB8, 1, 0, 0, 0]); // mov eax, 1 (SYS_WRITE)
    code.extend_from_slice(&[0xBF, 1, 0, 0, 0]); // mov edi, 1 (stdout)
    code.extend_from_slice(&[0x48, 0xBE]); // movabs rsi, imm64
    code.extend_from_slice(&msg_vaddr.to_le_bytes());
    code.push(0xBA); // mov edx, imm32
    code.extend_from_slice(&(MSG.len() as u32).to_le_bytes());
    code.extend_from_slice(&[0x0F, 0x05]); // syscall
    code.extend_from_slice(&[0xB8, 231, 0, 0, 0]); // mov eax, 231 (SYS_EXIT_GROUP)
    code.extend_from_slice(&[0xBF, 42, 0, 0, 0]); // mov edi, 42
    code.extend_from_slice(&[0x0F, 0x05]); // syscall
    code.extend_from_slice(&[0x0F, 0x0B]); // ud2
    debug_assert_eq!(code.len(), msg_off_in_code);
    code.extend_from_slice(MSG);

    let file_size = CODE_OFF + code.len();
    let mut img = alloc::vec![0u8; file_size];

    // ELF64 header (64 bytes)
    img[0..4].copy_from_slice(&ELF_MAGIC);
    img[4] = ELFCLASS64;
    img[5] = ELFDATA2LSB;
    img[6] = 1; // EV_CURRENT
    img[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    img[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    img[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    img[24..32].copy_from_slice(&ENTRY_VADDR.to_le_bytes()); // e_entry
    img[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    img[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    img[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    img[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

    // Single PT_LOAD program header at offset 64 (56 bytes): PF_R | PF_X
    let ph = 64;
    img[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    img[ph + 4..ph + 8].copy_from_slice(&(4u32 | PF_X).to_le_bytes()); // PF_R | PF_X
    img[ph + 8..ph + 16].copy_from_slice(&0u64.to_le_bytes()); // p_offset
    img[ph + 16..ph + 24].copy_from_slice(&BASE_VADDR.to_le_bytes()); // p_vaddr
    img[ph + 24..ph + 32].copy_from_slice(&BASE_VADDR.to_le_bytes()); // p_paddr
    img[ph + 32..ph + 40].copy_from_slice(&(file_size as u64).to_le_bytes()); // p_filesz
    img[ph + 40..ph + 48].copy_from_slice(&(file_size as u64).to_le_bytes()); // p_memsz
    img[ph + 48..ph + 56].copy_from_slice(&PAGE_SIZE.to_le_bytes()); // p_align

    img[CODE_OFF..CODE_OFF + code.len()].copy_from_slice(&code);
    img
}

#[cfg(test)]
mod parse_interp_tests {
    use super::parse_interp;

    /// Regression found by `prove_elf_parse_interp_panic_free_on_arbitrary_bytes`:
    /// a hostile `e_phoff` near `usize::MAX` used to overflow `off + 56` and panic.
    #[test]
    fn hostile_phoff_returns_none_instead_of_panicking() {
        let mut img = [0u8; 64];
        img[0..4].copy_from_slice(b"\x7fELF");
        img[4] = 2;
        img[32..40].copy_from_slice(&(u64::MAX - 8).to_le_bytes());
        img[54..56].copy_from_slice(&56u16.to_le_bytes());
        img[56..58].copy_from_slice(&1u16.to_le_bytes());
        assert_eq!(parse_interp(&img), None);
    }
}

#[cfg(test)]
mod validate_tests {
    use super::*;

    fn one_load(e_type: u16, p_flags: u32, p_offset: u64) -> Vec<u8> {
        let mut img = build_selftest_elf64();
        img[16..18].copy_from_slice(&e_type.to_le_bytes());
        img[64 + 4..64 + 8].copy_from_slice(&p_flags.to_le_bytes());
        img[64 + 8..64 + 16].copy_from_slice(&p_offset.to_le_bytes());
        img
    }

    /// Regression: the `PT_INTERP` loader (`load_elf64_at`) duplicated the
    /// phdr checks without W^X, so a tenant-written interpreter could map a
    /// writable+executable segment. It now runs `validate_elf`.
    #[test]
    fn interp_wx_segment_rejected() {
        let img = one_load(3, PF_W | PF_X | 4, 0);
        assert_eq!(
            validate_elf(&img, Some(0x0000_0080_0800_0000)),
            Err("ELF PT_LOAD violates W^X")
        );
        assert!(validate_elf(&one_load(3, PF_X | 4, 0), Some(0x0000_0080_0800_0000)).is_ok());
    }

    #[test]
    fn hostile_headers_are_errors_not_panics() {
        assert!(validate_elf(&one_load(2, 5, u64::MAX), None).is_err());
        let mut img = one_load(2, 5, 0);
        img[32..40].copy_from_slice(&u64::MAX.to_le_bytes()); // e_phoff
        assert!(validate_elf(&img, None).is_err());
        let mut img = one_load(2, 5, 0);
        img[64 + 40..64 + 48].copy_from_slice(&u64::MAX.to_le_bytes()); // p_memsz
        assert!(validate_elf(&img, None).is_err());
        let mut img = one_load(2, 5, 0);
        img[56..58].copy_from_slice(&u16::MAX.to_le_bytes()); // e_phnum
        assert!(validate_elf(&img, None).is_err());
        assert!(validate_elf(&[0u8; 0][..], None).is_err());
        assert!(validate_elf(&one_load(4, 5, 0), Some(0x1000_0000)).is_err());
    }
}

/// P3.1: the ELF header/program-header validators that `load_elf64*` runs
/// before touching page tables never panic on arbitrary bytes, and every
/// accepted `PT_LOAD` satisfies the bounds the mapping loop relies on.
#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(9)]
    fn prove_elf_ehdr_parse_panic_free() {
        let buf: [u8; 72] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        if let Ok(h) = parse_ehdr(&buf[..len]) {
            assert!(len >= 64);
            assert!(h.phentsize >= 56 && h.phnum >= 1);
            assert!(uaccess::is_valid_user_range(h.entry_rip, 1));
        }
    }

    #[kani::proof]
    #[kani::unwind(9)]
    fn prove_elf_load_phdr_panic_free_and_bounded() {
        let buf: [u8; 64] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let img = &buf[..len];
        let bias = if kani::any() { 0 } else { PIE_LOAD_BASE };
        let r = read_load_phdr(img, kani::any(), kani::any(), kani::any(), bias);
        if let Ok(Some(p)) = r {
            assert!(p.p_offset + p.p_filesz <= len);
            assert!(p.p_memsz != 0 && p.p_filesz as u64 <= p.p_memsz);
            assert!(uaccess::is_valid_user_range(p.p_vaddr, p.p_memsz as usize));
            // Page rounding in the loader cannot overflow.
            assert!(p.p_vaddr.checked_add(p.p_memsz + PAGE_SIZE - 1).is_some());
            assert!(!p.flags.is_wx_violation());
        }
    }

    /// The whole pre-mapping validator (header + every phdr, with or without
    /// an interpreter bias) is panic-free on arbitrary bytes and accepts only
    /// images whose every PT_LOAD satisfies the mapping-loop bounds.
    #[kani::proof]
    #[kani::unwind(9)]
    fn prove_elf_validate_panic_free() {
        let buf: [u8; 120] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        kani::assume(u16::from_le_bytes([buf[56], buf[57]]) <= 2);
        let img = &buf[..len];
        let bias = if kani::any() { None } else { Some(kani::any()) };
        if let Ok(h) = validate_elf(img, bias) {
            assert!(len >= 64 && h.phnum >= 1 && h.phnum <= 2);
            for i in 0..h.phnum {
                match read_load_phdr(img, h.phoff, h.phentsize, i, h.load_bias) {
                    Ok(Some(p)) => {
                        assert!(p.p_offset + p.p_filesz <= len);
                        assert!(!p.flags.is_wx_violation());
                    }
                    Ok(None) => {}
                    Err(_) => panic!("validate_elf accepted a bad phdr"),
                }
            }
        }
    }
}

#[cfg(kani)]
mod at_random_proofs {
    /// Both words are required and every byte comes from those words.
    #[kani::proof]
    fn prove_at_random_is_drawn_entropy() {
        let (a, b): (Option<u64>, Option<u64>) = (kani::any(), kani::any());
        let mut n = 0;
        let out = super::at_random_bytes(|| {
            n += 1;
            if n == 1 { a } else { b }
        });
        assert!(n == if a.is_some() { 2 } else { 1 });
        if let (Some(lo), Some(hi)) = (a, b) {
            let bytes = out.unwrap();
            assert!(u64::from_le_bytes(bytes[..8].try_into().unwrap()) == lo);
            assert!(u64::from_le_bytes(bytes[8..].try_into().unwrap()) == hi);
        } else {
            assert!(out.is_none());
        }
    }
}

#[cfg(test)]
mod at_random_tests {
    #[test]
    fn at_random_requires_both_words() {
        for words in [[None, Some(1)], [Some(1), None], [None, None]] {
            let mut draws = words.into_iter();
            assert_eq!(super::at_random_bytes(|| draws.next().unwrap()), None);
            assert_eq!(draws.len(), usize::from(words[0].is_none()));
        }
        let mut draws = [0, u64::MAX].into_iter();
        assert_eq!(
            super::at_random_bytes(|| draws.next()),
            Some((u128::from(u64::MAX) << 64).to_le_bytes())
        );
    }

    #[test]
    fn at_random_differs_per_draw() {
        let mut x = 0u64;
        let mut d = || {
            x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
            Some(x)
        };
        let a = super::at_random_bytes(&mut d).unwrap();
        let b = super::at_random_bytes(&mut d).unwrap();
        assert_ne!(a, b);
    }
}
