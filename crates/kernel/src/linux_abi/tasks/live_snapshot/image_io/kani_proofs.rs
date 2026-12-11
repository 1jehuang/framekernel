//! Kani no-panic and rejection proofs for the IMPORT decoders of
//! `image_io` (symbolic, hostile image bytes). Each harness drives the
//! production decoder, not a model: a bounds bug, overflow or `expect`
//! reachable from malformed bytes fails the proof, and accepted records are
//! checked against the invariants the restore path relies on.

use super::*;

/// `Rd`: any interleaving of word, counted-table and length-prefixed reads
/// over arbitrary bytes never panics, never moves the cursor past the end,
/// and every returned slice lies inside the blob after the previous cursor.
#[kani::proof]
#[kani::unwind(6)]
fn prove_image_rd_reader_never_overreads() {
    let buf: [u8; 24] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let mut r = Rd::new(&buf[..len]);
    for _ in 0..4 {
        let before = r.i;
        match kani::any::<u8>() % 3 {
            0 => {
                let got = r.u64();
                assert_eq!(got.is_some(), before + 8 <= len);
            }
            1 => {
                let max: usize = kani::any();
                let row: usize = kani::any();
                if let Some(n) = r.table_count(max, row) {
                    assert!(n <= max && row != 0 && n.saturating_mul(row) <= len - r.i);
                }
            }
            _ => {
                let max: usize = kani::any();
                if let Some(s) = r.bytes(max) {
                    assert!(s.len() <= max && r.i == before + 8 + s.len());
                }
            }
        }
        assert!(r.i <= len && r.i >= before);
        assert_eq!(r.done(), r.i == len);
    }
}

/// Zombie table: arbitrary bytes (header + one row, truncated at any
/// point; longer tables hit CBMC's memory limit on the symbolic `Vec`) never panic; an accepted table consumed the blob exactly and every
/// row is a known parent with a positive i32 vpid.
#[kani::proof]
#[kani::unwind(3)]
fn prove_zombies_from_blob_rejects_malformed() {
    let buf: [u8; 32] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let nprocs: usize = kani::any();
    if let Some(z) = zombies_from_blob(&buf[..len], nprocs) {
        assert_eq!(len, 8 + 24 * z.len());
        for &(parent, vpid, _) in &z {
            assert!(parent < nprocs && vpid > 0);
        }
    }
}

/// Registers: an arbitrary blob of any length (FXSAVE-only frame, as on
/// the host) never panics, and an accepted one can only return to user
/// RIP/RSP with user FS/GS bases, sanitized RFLAGS and RCX = RIP.
#[kani::proof]
fn prove_regs_from_blob_user_only() {
    const N: usize = REG_WORDS * 8 + 512;
    let buf: [u8; N] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= N);
    let v2: bool = kani::any();
    if let Some(r) = regs_from_blob(&buf[..len], v2) {
        assert_eq!(len, reg_words(v2) * 8 + FxState::sigframe_size());
        assert!(privilege::is_user_return_rip(r.rcx));
        assert!(privilege::is_user_return_rsp(r.rsp));
        assert!(privilege::is_user_fs_base(r.fs_base));
        assert!(privilege::is_user_fs_base(r.gs_base));
        assert!(!v2 || r.gs_base == 0);
        assert_eq!(r.r11, privilege::sanitize_user_rflags(r.r11));
    }
}

/// Epoll rows: an accepted eventfd or socketpair watch round-trips through
/// the `u32` fields of `EpollItem` losslessly (no truncation of hostile
/// high bits), and a level-triggered eventfd watch carries no edge state.
#[kani::proof]
fn prove_epoll_watch_rows_fit_item() {
    let (events, reported, level): (u64, u64, u64) = kani::any();
    if event_watch_ok(events, reported, level) {
        assert_eq!(events as u32 as u64, events);
        assert_eq!(reported as u32 as u64, reported);
        assert!(level < u64::MAX);
        assert!(events & (1 << 31) != 0 || (reported == 0 && level == 0));
    }
    if pair_watch_ok(events, reported, level) {
        assert_eq!(events as u32 as u64, events);
        assert_eq!(reported as u32 as u64, reported);
        assert!(level <= PACKET_SLOTS as u64);
    }
}

/// FD records and file cursors: an accepted record indexes the FD table in
/// bounds (`apply_fds` indexes `fds[fd]`), and an accepted cursor keeps a
/// non-negative offset and an access-mode code that fits its `u8`.
#[kani::proof]
fn prove_fd_records_index_in_bounds() {
    let (fd, ce, off, flags): (u64, u64, u64, u64) = kani::any();
    let (has_path, empty): (bool, bool) = kani::any();
    if ip::fd_rec_ok(fd, MAX_FDS, ce, has_path, empty) {
        assert!((fd as usize) < MAX_FDS && ce <= 1);
        assert!(has_path || empty);
    }
    if ip::file_off_ok(off, flags) {
        assert!(off <= i64::MAX as u64);
        assert_eq!((flags >> 2) as u8 as u64, flags >> 2);
        assert!(flags >> 2 <= 4);
    }
}

// Not proved here: `reserve_thread_ids` (thread-id table). Even a 16-byte
// symbolic header with no B-tree insert reachable runs CBMC out of memory
// on the BTreeMap code; it stays covered by host tests
// (`threads_roundtrip_and_reject_forgeries`) and the Verus `threads_count`.
