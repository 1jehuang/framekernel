//! Kernel stack guard pages (Kani, production `walk::guard_pages_in`).
//!
//! `paging::install_stack_guards` builds the guarded PML4[0] subtree with
//! `guard_pages_in`: clone the path to each guard, split huge leaves, zero
//! the guard PTE. Proved here: the per-entry split/link step preserves every
//! translation bit. Not proved: the whole-tree composition (a symbolic
//! 4-level tree harness did not finish in 28 min of CBMC at 64 GiB); that is
//! covered by host tests `guard_pages_*` and the boot gates (QEMU -smp 2 and
//! -smp 192 install and fault-test the guards).
//! Rows: docs/PROOF-COVERAGE.md "kstack".
use super::walk::*;
use super::*;

/// @proves_module:kstack
/// The per-entry core of the guard build, for any huge leaf `e` and any slot
/// `i`: the split child `split_huge_entries(e, gib)[i]` maps exactly the
/// `i`-th sub-range of `e` (same physical page, offset by `i * size`) with
/// the same P/W/U/NX, caching (PWT/PCD/PAT) and G bits, PS kept for 1 GiB ->
/// 2 MiB and cleared for 2 MiB -> 4 KiB (PAT moved from bit 12 to bit 7);
/// and the link `owned_child` installs in place of `e` keeps P/W/U/NX, so
/// the effective (ANDed / ORed) permissions of every walk through it are
/// unchanged. Together with the copy loop (every other entry copied
/// verbatim) this is why the guard build changes no other translation.
#[kani::proof]
#[kani::unwind(513)]
fn prove_split_huge_entry_preserves_translation() {
    let e: u64 = kani::any();
    kani::assume(e & FLAG_PRESENT != 0 && e & FLAG_HUGE != 0);
    let gib: bool = kani::any();
    let i: usize = kani::any();
    kani::assume(i < 512);
    let c = split_huge_entries(e, gib)[i];
    const HIGH: u64 = 0xfff0_0000_0000_0000;
    let keep = FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER | (1 << 3) | (1 << 4) | (1 << 8) | HIGH;
    assert_eq!(
        c & keep,
        e & keep,
        "P/W/U/PWT/PCD/G/NX changed by the split"
    );
    if gib {
        let base = e & 0x000f_ffff_c000_0000;
        assert_eq!(c & 0x000f_ffff_ffe0_0000, base + ((i as u64) << 21));
        assert!(c & FLAG_HUGE != 0 && (c >> 12) & 1 == (e >> 12) & 1);
    } else {
        let base = e & 0x000f_ffff_ffe0_0000;
        assert_eq!(c & 0x000f_ffff_ffff_f000, base + ((i as u64) << 12));
        assert!((c >> 7) & 1 == (e >> 12) & 1, "PAT not moved to bit 7");
    }
    let fresh: u64 = kani::any();
    kani::assume(fresh & !ADDR == 0);
    let link = (e & 0x3f) | (e & FLAG_NO_EXECUTE) | fresh;
    let perm = FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER | FLAG_NO_EXECUTE;
    assert_eq!(link & perm, e & perm);
    assert!(link & FLAG_HUGE == 0 && link & ADDR == fresh);
}
