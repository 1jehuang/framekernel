//! Pure ELF64 header / program-header validation for the exec path. Every
//! byte here is tenant-controlled (the binary and its `PT_INTERP` come from
//! the writable VFS). `elf.rs` reads the raw 64-byte header and each 56-byte
//! program header through the bounds-checked `Image` trait and hands them
//! here; nothing is mapped until every header has passed.
//!
//! Verus (`crates/kernel/verus/elf_check.rs`, unbounded): every function is
//! panic-free (no overflow, no out-of-bounds index) for header slices of
//! ANY length and ANY values, and an accepted `PT_LOAD` lies inside the file,
//! has `0 < p_filesz <= p_memsz`-style bounds, a valid user range (so page
//! rounding cannot overflow) and is never writable+executable. Mutants in
//! `scripts/verify-verus.sh`.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// `hal::uaccess::USER_MIN` / `USER_MAX` (equality is a compile-time assert in `elf.rs`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const USER_MIN: u64 = 0x0000_0000_0001_0000;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const USER_MAX: u64 = 0x0000_7FFF_FFFF_F000;
/// `hal` page-table flag bits (compile-time asserted equal in `elf.rs`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const FLAG_PRESENT: u64 = 1 << 0;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const FLAG_WRITABLE: u64 = 1 << 1;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const FLAG_USER: u64 = 1 << 2;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const FLAG_NO_EXECUTE: u64 = 1 << 63;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PAGE_SIZE: u64 = 4096;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PT_LOAD: u32 = 1;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PF_X: u32 = 1;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PF_W: u32 = 2;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const EM_X86_64: u16 = 62;
/// ET_DYN (PIE) load bias (`elf::PIE_LOAD_BASE`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PIE_LOAD_BASE: u64 = 0x0000_00E0_0000_0000;

#[cfg(verus_keep_ghost)]
verus! {
/// ELF halfword at a checked byte offset.
pub open spec fn halfword(b: &[u8], o: int) -> u16
    recommends 0 <= o && o + 2 <= b.len()
{
    (b@[o] as u16) | ((b@[o + 1] as u16) << 8)
}
/// `hal::uaccess::is_valid_user_range` as a spec.
pub open spec fn user_range(p: u64, len: u64) -> bool {
    if len == 0 { USER_MIN <= p && p < USER_MAX } else { USER_MIN <= p && p + len <= USER_MAX }
}
pub open spec fn is_wx(f: u64) -> bool {
    (f & FLAG_WRITABLE) != 0 && (f & FLAG_NO_EXECUTE) == 0
}
}

/// Byte-for-byte `hal::uaccess::is_valid_user_range` (Kani-proved equal in `elf.rs`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == user_range(p, len as u64)))]
pub const fn user_range_ok(p: u64, len: usize) -> bool {
    if len == 0 {
        return USER_MIN <= p && p < USER_MAX;
    }
    if p < USER_MIN {
        return false;
    }
    match p.checked_add(len as u64) {
        Some(end) => end <= USER_MAX,
        None => false,
    }
}

/// Little-endian `u16` at `o`, `None` past the end.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r.is_some() == (o <= b.len() && b.len() - o >= 2),
        r.is_some() ==> r.unwrap() == halfword(b, o as int)
))]
pub fn le16(b: &[u8], o: usize) -> Option<u16> {
    if o > b.len() || b.len() - o < 2 {
        return None;
    }
    Some(b[o] as u16 | (b[o + 1] as u16) << 8)
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r.is_some() == (o <= b.len() && b.len() - o >= 4)))]
pub fn le32(b: &[u8], o: usize) -> Option<u32> {
    if o > b.len() || b.len() - o < 4 {
        return None;
    }
    Some(b[o] as u32 | (b[o + 1] as u32) << 8 | (b[o + 2] as u32) << 16 | (b[o + 3] as u32) << 24)
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r.is_some() == (o <= b.len() && b.len() - o >= 8)))]
pub fn le64(b: &[u8], o: usize) -> Option<u64> {
    let lo = match le32(b, o) {
        Some(v) => v,
        None => return None,
    };
    if b.len() - o < 8 {
        return None;
    }
    let hi = match le32(b, o + 4) {
        Some(v) => v,
        None => return None,
    };
    Some(lo as u64 | (hi as u64) << 32)
}

/// Validated ELF64 file header fields used by the loader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct Ehdr {
    pub entry_rip: u64,
    pub phoff: usize,
    pub phentsize: usize,
    pub phnum: usize,
    pub load_bias: u64,
}

/// A validated `PT_LOAD` program header (bias applied); `flags` are raw
/// page-table bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct LoadPhdr {
    pub p_offset: usize,
    pub p_vaddr: u64,
    pub p_filesz: usize,
    pub p_memsz: u64,
    pub writable: bool,
    pub flags: u64,
}

/// Validate the first 64 bytes of the file (`h`; shorter is "invalid ELF magic").
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures match r {
        Ok(e) => h.len() >= 64 && e.phentsize >= 56 && e.phnum >= 1 && e.phnum <= 0xffff
            && user_range(e.entry_rip, 1)
            && (halfword(h, 16) == 2 || halfword(h, 16) == 3)
            && halfword(h, 18) == EM_X86_64
            && e.phentsize == halfword(h, 54) as usize
            && e.phnum == halfword(h, 56) as usize
            && e.load_bias == match bias_override {
                Some(b) => b,
                None => if halfword(h, 16) == 3 { PIE_LOAD_BASE } else { 0 },
            },
        Err(_) => true,
    }
))]
pub fn check_ehdr(h: &[u8], bias_override: Option<u64>) -> Result<Ehdr, &'static str> {
    if h.len() < 64 {
        return Err("invalid ELF magic");
    }
    if h[0] != 0x7F || h[1] != b'E' || h[2] != b'L' || h[3] != b'F' {
        return Err("invalid ELF magic");
    }
    if h[4] != 2 || h[5] != 1 {
        return Err("unsupported ELF class/endianness");
    }
    let e_type = match le16(h, 16) {
        Some(v) => v,
        None => return Err("truncated ELF header"),
    };
    let load_bias: u64 = match (e_type, bias_override) {
        (2 | 3, Some(b)) => b,
        (2, None) => 0,
        (3, None) => PIE_LOAD_BASE,
        _ => return Err("ELF is not ET_EXEC or ET_DYN"),
    };
    if le16(h, 18) != Some(EM_X86_64) {
        return Err("ELF is not x86_64");
    }
    let entry_rip = match le64(h, 24) {
        Some(v) => v.wrapping_add(load_bias),
        None => return Err("missing e_entry"),
    };
    let phoff = match le64(h, 32) {
        Some(v) => v as usize,
        None => return Err("missing e_phoff"),
    };
    let phentsize = match le16(h, 54) {
        Some(v) => v as usize,
        None => return Err("missing e_phentsize"),
    };
    let phnum = match le16(h, 56) {
        Some(v) => v as usize,
        None => return Err("missing e_phnum"),
    };
    if phentsize < 56 || phnum == 0 {
        return Err("invalid ELF program header table");
    }
    if !user_range_ok(entry_rip, 1) {
        return Err("ELF entry outside user range");
    }
    Ok(Ehdr {
        entry_rip,
        phoff,
        phentsize,
        phnum,
        load_bias,
    })
}

/// File offset of program header `i`, `None` on overflow (or if its 56 bytes
/// would overflow).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures match r {
        Some(o) => o as int == phoff as int + i as int * phentsize as int && o as int + 56 <= usize::MAX as int,
        None => true,
    }
))]
pub fn phdr_offset(phoff: usize, phentsize: usize, i: usize) -> Option<usize> {
    let d = match i.checked_mul(phentsize) {
        Some(d) => d,
        None => return None,
    };
    let o = match phoff.checked_add(d) {
        Some(o) => o,
        None => return None,
    };
    if o > usize::MAX - 56 {
        return None;
    }
    Some(o)
}

/// Validate one 56-byte program header `ph` (shorter is "truncated phdr")
/// for a file of `image_len` bytes. `Ok(None)` for non-`PT_LOAD` or empty.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures match r {
        Ok(Some(p)) => p.p_offset as int + p.p_filesz as int <= image_len as int
            && p.p_memsz != 0 && p.p_filesz as u64 <= p.p_memsz
            && user_range(p.p_vaddr, p.p_memsz)
            && p.p_vaddr as int + p.p_memsz as int + PAGE_SIZE as int <= u64::MAX as int
            && !is_wx(p.flags)
            && p.writable == ((p.flags & FLAG_WRITABLE) != 0),
        _ => true,
    }
))]
pub fn check_phdr(
    ph: &[u8],
    image_len: usize,
    load_bias: u64,
) -> Result<Option<LoadPhdr>, &'static str> {
    let p_type = match le32(ph, 0) {
        Some(v) => v,
        None => return Err("truncated phdr"),
    };
    if p_type != PT_LOAD {
        return Ok(None);
    }
    if ph.len() < 56 {
        return Err("truncated phdr");
    }
    let (p_flags, p_offset, p_vaddr, p_filesz, p_memsz) = match (
        le32(ph, 4),
        le64(ph, 8),
        le64(ph, 16),
        le64(ph, 32),
        le64(ph, 40),
    ) {
        (Some(f), Some(o), Some(v), Some(fs), Some(ms)) => {
            (f, o as usize, v.wrapping_add(load_bias), fs as usize, ms)
        }
        _ => return Err("truncated phdr"),
    };
    if p_memsz == 0 {
        return Ok(None);
    }
    if (p_filesz as u64) > p_memsz {
        return Err("ELF p_filesz > p_memsz");
    }
    match p_offset.checked_add(p_filesz) {
        Some(e) if e <= image_len => {}
        _ => return Err("ELF segment out of file bounds"),
    }
    if p_memsz > usize::MAX as u64 || !user_range_ok(p_vaddr, p_memsz as usize) {
        return Err("ELF segment outside user range");
    }
    let mut flags = FLAG_PRESENT | FLAG_USER;
    if (p_flags & PF_W) != 0 {
        flags |= FLAG_WRITABLE;
    }
    if (p_flags & PF_X) == 0 {
        flags |= FLAG_NO_EXECUTE;
    }
    if (flags & FLAG_WRITABLE) != 0 && (flags & FLAG_NO_EXECUTE) == 0 {
        return Err("ELF PT_LOAD violates W^X");
    }
    let writable = (flags & FLAG_WRITABLE) != 0;
    Ok(Some(LoadPhdr {
        p_offset,
        p_vaddr,
        p_filesz,
        p_memsz,
        writable,
        flags,
    }))
}
