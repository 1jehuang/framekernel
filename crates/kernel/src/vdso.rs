//! x86_64 vDSO: a prebuilt `linux-vdso.so.1` (see `vdso/vdso.S`) exporting
//! `__vdso_clock_gettime`/`__vdso_gettimeofday`/`__vdso_time` (version
//! `LINUX_2.6`), plus the kernel-written `vvar` clock page it reads. Both pages
//! are shared, read-only frames mapped into every exec'd address space (fork
//! aliases them) and advertised through `AT_SYSINFO_EHDR`.

use crate::clock;
use hal::mm::{PublishedFrame, SharedOwner, SpinLock};
use hal::paging::{self, PageFlags};

/// The vDSO image (regenerate with `crates/kernel/vdso/build.sh`).
pub static IMAGE: &[u8] = include_bytes!("../vdso/vdso.so");

const PAGE: u64 = 4096;
/// `vvar` page; the vDSO text follows it (the image is linked with
/// `vvar_page = . - 4096`). Between the PT_INTERP base and the mmap base.
pub const VVAR_ADDR: u64 = 0x0000_0080_0f00_0000;
pub const VDSO_ADDR: u64 = VVAR_ADDR + PAGE;

/// `vvar` word offsets (must match `vdso.S`).
const OFF_SEQ: usize = 0;
const OFF_BASE_TSC: usize = 8;
const OFF_BASE_NS: usize = 16;
const OFF_MULT_SHIFT: usize = 24;
const OFF_REALTIME: usize = 32;
/// Nonzero: `CLOCK_MONOTONIC*` take the syscall (the task's MONOTONIC lags).
const OFF_MONO_SYSCALL: usize = 40;

struct Pages {
    vvar: PublishedFrame,
    /// Same clock words with `mono_syscall = 1`, mapped into thawed snapshot
    /// clones whose `CLOCK_MONOTONIC` lags (`ProcessContext::mono_lag`).
    vvar_lagged: PublishedFrame,
    /// Owner reference held for the kernel's lifetime (never released).
    text: SharedOwner,
    seq: u64,
}

static VDSO: SpinLock<Option<Pages>> = SpinLock::new(None);

/// `vvar` body words for the current clock: `[base_tsc, base_ns, mult|shift<<32, realtime_off]`.
pub fn vvar_words(user_clock_offset_ns: u64) -> [(usize, u64); 4] {
    let (mult, shift) = clock::tsc_mult_shift();
    [
        (OFF_BASE_TSC, 0),
        (OFF_BASE_NS, user_clock_offset_ns),
        (OFF_MULT_SHIFT, mult as u64 | (shift as u64) << 32),
        (OFF_REALTIME, clock::realtime_offset_ns()),
    ]
}

/// Allocate and fill the vDSO pages once. Hosted builds have no frames: no-op.
///
/// memcg: deliberately uncharged (as on Linux). These three frames are one
/// global kernel image mapped read-only into every tenant, allocated once at
/// boot and never freed, so no tenant can grow them.
pub fn init(user_clock_offset_ns: u64) {
    let mut g = VDSO.lock();
    if g.is_some() || IMAGE.len() as u64 > PAGE {
        return;
    }
    let (Some(v), Some(l), Some(t)) = (
        hal::mm::alloc_frame(),
        hal::mm::alloc_frame(),
        hal::mm::alloc_frame(),
    ) else {
        return;
    };
    hal::mm::zero_frame(&t);
    if hal::mm::write_frame(&t, 0, IMAGE).is_err() {
        return;
    }
    let Ok(text) = t.into_shared() else {
        return;
    };
    *g = Some(Pages {
        vvar: PublishedFrame::new(v),
        vvar_lagged: PublishedFrame::new(l),
        text,
        seq: 0,
    });
    drop(g);
    publish(user_clock_offset_ns);
}

/// Seqcount-publish the current clock parameters to the `vvar` page.
pub fn publish(user_clock_offset_ns: u64) {
    use core::sync::atomic::{Ordering, compiler_fence};
    let mut g = VDSO.lock();
    let Some(p) = g.as_mut() else { return };
    p.seq += 1; // odd: readers retry
    let words = vvar_words(user_clock_offset_ns);
    for (page, lagged) in [(&p.vvar, 0), (&p.vvar_lagged, 1)] {
        let _ = page.store_u64(OFF_SEQ, p.seq);
        compiler_fence(Ordering::SeqCst);
        for (off, v) in words {
            let _ = page.store_u64(off, v);
        }
        let _ = page.store_u64(OFF_MONO_SYSCALL, lagged);
        compiler_fence(Ordering::SeqCst);
        let _ = page.store_u64(OFF_SEQ, p.seq + 1);
    }
    p.seq += 1;
}

/// Map `[vvar]` (read-only) and `[vdso]` (read+exec) into the active address
/// space; returns `AT_SYSINFO_EHDR`, or `None` if the vDSO is unavailable.
pub fn map_current(mono_lagged: bool) -> Option<u64> {
    let g = VDSO.lock();
    let p = g.as_ref()?;
    let vvar = if mono_lagged { &p.vvar_lagged } else { &p.vvar };
    paging::map_4k_shared(VVAR_ADDR, vvar.shared(), PageFlags::USER_RO).ok()?;
    paging::map_4k_shared(VDSO_ADDR, p.text.frame(), PageFlags::USER_RX).ok()?;
    Some(VDSO_ADDR)
}

/// Switch the active address space's `[vvar]` to the lagged-MONOTONIC page
/// (snapshot thaw). No-op if the vDSO is not mapped there.
pub fn use_lagged_vvar_current() {
    let g = VDSO.lock();
    let Some(p) = g.as_ref() else { return };
    if let Some(paging::Unmapped::Shared(_)) = paging::unmap_4k_entry(VVAR_ADDR) {
        let _ = paging::map_4k_shared(VVAR_ADDR, p.vvar_lagged.shared(), PageFlags::USER_RO);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u16le(b: &[u8], o: usize) -> u16 {
        u16::from_le_bytes([b[o], b[o + 1]])
    }
    fn u32le(b: &[u8], o: usize) -> u32 {
        u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
    }
    fn u64le(b: &[u8], o: usize) -> u64 {
        u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
    }

    /// Resolve a dynamic symbol the way musl's `__vdsosym` does (PT_LOAD/PT_DYNAMIC,
    /// DT_HASH nchain, STT_FUNC + GLOBAL/WEAK, defined).
    fn musl_vdsosym(img: &[u8], name: &str) -> Option<u64> {
        assert_eq!(&img[..4], b"\x7fELF");
        let phoff = u64le(img, 0x20) as usize;
        let phnum = u16le(img, 0x38) as usize;
        let (mut base, mut dyn_off) = (None, None);
        for i in 0..phnum {
            let ph = phoff + i * 56;
            match u32le(img, ph) {
                1 => base = Some(u64le(img, ph + 8) as i64 - u64le(img, ph + 16) as i64),
                2 => dyn_off = Some(u64le(img, ph + 16)),
                _ => {}
            }
        }
        let base = base?;
        let at = |va: u64| (va as i64 + base) as usize;
        let mut d = at(dyn_off?);
        let (mut strtab, mut symtab, mut hash) = (0, 0, 0);
        loop {
            let (tag, val) = (u64le(img, d), u64le(img, d + 8));
            match tag {
                0 => break,
                4 => hash = at(val),
                5 => strtab = at(val),
                6 => symtab = at(val),
                _ => {}
            }
            d += 16;
        }
        assert!(strtab != 0 && symtab != 0 && hash != 0);
        let nsym = u32le(img, hash + 4) as usize;
        for i in 0..nsym {
            let s = symtab + i * 24;
            let info = img[s + 4];
            let shndx = u16le(img, s + 6);
            let nm = strtab + u32le(img, s) as usize;
            let end = nm + img[nm..].iter().position(|&c| c == 0)?;
            if info & 0xf == 2
                && matches!(info >> 4, 1 | 2)
                && shndx != 0
                && &img[nm..end] == name.as_bytes()
            {
                return Some(u64le(img, s + 8));
            }
        }
        None
    }

    #[test]
    fn image_fits_one_page_and_exports_linux_symbols() {
        assert!(IMAGE.len() as u64 <= PAGE);
        for n in [
            "__vdso_clock_gettime",
            "__vdso_gettimeofday",
            "__vdso_time",
            "clock_gettime",
        ] {
            let va = musl_vdsosym(IMAGE, n).unwrap_or_else(|| panic!("{n} missing"));
            assert!(va > 0 && va < PAGE, "{n} at {va:#x}");
        }
        assert_eq!(musl_vdsosym(IMAGE, "getcpu"), None);
    }

    #[test]
    fn image_reads_vvar_one_page_below() {
        // read_ns begins `lea vvar_page(%rip), %r9` = 4c 8d 0d <rel32>.
        let pos = IMAGE
            .windows(3)
            .position(|w| w == [0x4c, 0x8d, 0x0d])
            .unwrap();
        let rel = i32::from_le_bytes(IMAGE[pos + 3..pos + 7].try_into().unwrap()) as i64;
        assert_eq!(pos as i64 + 7 + rel, -(PAGE as i64));
    }

    #[test]
    fn vvar_layout_matches_vdso_s() {
        let w = vvar_words(1_000_000_000);
        assert_eq!(w.map(|(o, _)| o), [8, 16, 24, 32]);
        assert_eq!(w[1].1, 1_000_000_000);
        let (mult, shift) = clock::tsc_mult_shift();
        assert_eq!(w[2].1, mult as u64 | (shift as u64) << 32);
    }
}
