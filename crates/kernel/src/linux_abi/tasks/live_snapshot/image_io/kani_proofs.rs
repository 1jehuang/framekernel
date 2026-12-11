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

/// State blob: arbitrary bytes for up to one signal action never panic;
/// an accepted blob holds every word `apply_state` reads, user cursors,
/// a user (or no) clear-tid word, user/SIG_DFL/SIG_IGN handlers, a positive
/// i32 group and a non-negative source BOOTTIME.
#[kani::proof]
#[kani::unwind(3)]
fn prove_state_check_total() {
    const N: usize = (STATE_WORDS + 4 + 2) * 8;
    let buf: [u8; N] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= N);
    let nact: usize = kani::any();
    kani::assume(nact <= 1 || nact == ip::MAX_SIGACTS + 1);
    let b = &buf[..len];
    if let Some(h) = state_check(b, nact) {
        assert!(nact <= ip::MAX_SIGACTS);
        assert!(len % 8 == 0 && len / 8 >= STATE_WORDS + 4 * nact);
        assert!(word(b, 0) <= hal::uaccess::USER_MAX && word(b, 1) <= hal::uaccess::USER_MAX);
        assert!(word(b, 2) <= i64::MAX as u64);
        let w4 = word(b, 4);
        assert!(w4 == 0 || privilege::is_user_return_rip(w4));
        for i in 0..nact {
            let h = word(b, STATE_WORDS + 4 * i);
            assert!(h <= 1 || privilege::is_user_return_rip(h));
        }
        assert!(h.pgid.is_none_or(|g| (1..=i32::MAX as i64).contains(&g)));
        assert!(h.src_boot.is_none_or(|t| t <= i64::MAX as u64));
    }
}

/// Thread ids: any index into any blob and record size never panics or
/// overflows, and an accepted id is a valid Linux tid read from the slot
/// the layout names.
#[kani::proof]
fn prove_thread_blob_tid_total() {
    let buf: [u8; 24] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let (n, i): (usize, usize) = kani::any();
    if let Some(t) = thread_blob_tid(&buf[..len], n, i) {
        assert!(t >= 1 && t <= i32::MAX as u64);
        let at = if i == 0 { 0 } else { (i - 1) * n + 8 };
        assert!(at + 8 <= len && word(&buf[at..], 0) == t);
    }
}

// `threads_count` (whole records, `len >= 8`, `len - 8 == k * n`) is
// proved for all inputs by Verus `image_parse::threads_count`; Kani on its
// symbolic division does not terminate, so it is not re-proved here.

/// Thread record header: arbitrary bytes of any length never panic; an
/// accepted record has a valid tid, a user clear-tid pointer, u32 flags,
/// never blocks SIGKILL/SIGSTOP, and is either runnable with no deadline
/// or parked on an aligned, non-null user futex word.
#[kani::proof]
fn prove_thread_rec_check_total() {
    const N: usize = THREAD_WORDS * 8 + 8;
    let buf: [u8; N] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= N);
    if let Some(r) = thread_rec_check(&buf[..len]) {
        assert!(len >= THREAD_WORDS * 8);
        assert!(r.tid >= 1 && r.tid <= i32::MAX as u64);
        assert!(r.child_tidptr <= hal::uaccess::USER_MAX && r.flags <= u32::MAX as u64);
        assert!(r.sig_blocked & ((1 << 8) | (1 << 18)) == 0);
        match r.futex {
            None => assert!(r.park_wire == NO_DEADLINE),
            Some(u) => assert!(u != 0 && u % 4 == 0 && u <= hal::uaccess::USER_MAX),
        }
    }
}

/// Object record header: arbitrary bytes never panic; an accepted header
/// carries a kind `obj_kind` admits and a payload within that kind's bound,
/// borrowed from inside the blob.
#[kani::proof]
#[kani::unwind(2)]
fn prove_obj_header_total() {
    const N: usize = 5 * 8 + 2;
    let buf: [u8; N] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= N);
    let mut r = Rd::new(&buf[..len]);
    if let Some((kind, a, b, c, data)) = obj_header(&mut r) {
        let k = u64::from_le_bytes(buf[..8].try_into().unwrap());
        assert_eq!(ip::obj_kind(k, a, b, c, data.is_empty()), Some(kind));
        assert!(data.len() <= obj_data_max(k));
        assert!(r.i == 40 + data.len() && r.i <= len);
    }
}

/// FD blob header: arbitrary bytes (cwd length word assumed <= 3, as UTF-8 and
/// NUL scans unwind per byte) never panic; an accepted header has an
/// absolute NUL-free cwd and at most `MAX_FDS` records.
#[kani::proof]
#[kani::unwind(14)]
fn prove_fd_blob_header_total() {
    const N: usize = 8 + 3 + 8;
    let buf: [u8; N] = kani::any();
    kani::assume(u64::from_le_bytes(buf[..8].try_into().unwrap()) <= 3);
    let len: usize = kani::any();
    kani::assume(len <= N);
    let mut r = Rd::new(&buf[..len]);
    if let Some((cwd, n)) = fd_table_header(&mut r) {
        assert!(n <= MAX_FDS && r.i <= len);
        assert!(cwd.starts_with('/') && !cwd.contains('\0'));
    }
}

/// FD record: arbitrary bytes (path up to 3 bytes) never panic; an
/// accepted record indexes the table in bounds with a 0/1 close-on-exec
/// word, and file kinds (only they) carry an absolute NUL-free path.
#[kani::proof]
#[kani::unwind(6)]
fn prove_fd_blob_records_total() {
    const N: usize = 6 * 8 + 3;
    let buf: [u8; N] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= N);
    let mut r = Rd::new(&buf[..len]);
    if let Some(rec) = fd_record(&mut r) {
        assert!(rec.fd < MAX_FDS && r.i <= len);
        let file = rec.kind == FD_FILE || rec.kind == FD_FILE_OFD || rec.kind == FD_ORPHAN;
        assert_eq!(rec.path.is_some(), file);
        if let Some(p) = rec.path {
            assert!(p.starts_with('/') && !p.contains('\0'));
        }
    }
}

// The B-tree/Arc parts of the apply loops (duplicate-tid detection, object
// graph assembly, VFS handle resolution) are not run under Kani (CBMC runs
// out of memory on BTreeMap/Arc). Every untrusted word they consume first
// passes one of the total validators proved above; the remaining logic is
// covered by host tests (`threads_roundtrip_and_reject_forgeries` etc.).

/// Object/fd reference resolution (`fd_refs`, routed from `apply_fds`):
/// for ANY fd record words and ANY object-kind table of this image, an
/// accepted record references only in-table slots of exactly the kind its
/// fd kind requires (so restored fds can only alias objects decoded from
/// the same image, never a dangling or foreign one), and every well-formed
/// reference is accepted.
#[kani::proof]
#[kani::unwind(4)]
fn prove_fd_refs_resolve_in_image() {
    let tbl: [u64; 3] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= tbl.len());
    let kinds = &tbl[..len];
    let (kind, x, y): (u64, u64, u64) = kani::any();
    let ok = |i: u64, want: u64| i < len as u64 && kinds[i as usize] == want;
    let want: Option<[Option<(u64, u64)>; 2]> = match kind {
        FD_CONSOLE | FD_RESET | FD_FILE => Some([None, None]),
        FD_FILE_OFD if y <= 1 => Some([Some((x, OBJ_FILE)), None]),
        FD_ORPHAN => Some([Some((x, OBJ_ORPHAN)), Some((y >> 1, OBJ_FILE))]),
        FD_PIPE_R | FD_PIPE_W => Some([Some((x, OBJ_PIPE)), None]),
        FD_EPOLL if y == 0 => Some([Some((x, ip::OBJ_EPOLL)), None]),
        FD_EVENT => Some([Some((x, OBJ_EVENT)), None]),
        FD_PAIR if y < 2 => Some([Some((x, ip::OBJ_PAIR)), None]),
        _ => None,
    };
    let got = fd_refs(kind, x, y, kinds);
    match want {
        None => assert!(got.is_none()),
        Some(spec) => {
            let accept = spec.iter().flatten().all(|&(i, k)| ok(i, k));
            assert_eq!(got.is_some(), accept);
            if let Some(slots) = got {
                for (s, w) in slots.iter().zip(spec.iter()) {
                    match (s, w) {
                        (None, None) => {}
                        (Some(i), Some((j, k))) => {
                            assert!(*i as u64 == *j && *i < len && kinds[*i] == *k)
                        }
                        _ => panic!("slot shape"),
                    }
                }
            }
        }
    }
}

/// Duplicate tids (`reserve_tids`, routed from `reserve_thread_ids` with a
/// Vec-backed identity set instead of the BTreeMap CBMC cannot hold): an
/// active tid plus two 8-byte records is accepted iff every tid is valid,
/// the leader appears at most once and the non-leader tids are pairwise
/// distinct and not already reserved; rejection is `None` (import EINVAL).
#[kani::proof]
#[kani::unwind(5)]
fn prove_reserve_tids_rejects_duplicates() {
    let t: [u64; 3] = kani::any();
    let mut buf = [0u8; 24];
    for (i, v) in t.iter().enumerate() {
        buf[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
    }
    let leader: i64 = kani::any();
    let pre: i64 = kani::any();
    let mut set: Vec<i64> = Vec::with_capacity(4);
    set.push(pre);
    let got = reserve_tids(
        |id| {
            if set.contains(&id) {
                false
            } else {
                set.push(id);
                true
            }
        },
        leader,
        &buf,
        8,
    );
    let valid = t.iter().all(|&v| (1..=i32::MAX as u64).contains(&v));
    let leaders = t.iter().filter(|&&v| v as i64 == leader).count();
    let others: Vec<i64> = t
        .iter()
        .map(|&v| v as i64)
        .filter(|&v| v != leader)
        .collect();
    let distinct = others
        .iter()
        .enumerate()
        .all(|(i, a)| others[..i].iter().all(|b| b != a))
        && !others.contains(&pre);
    assert_eq!(got.is_some(), valid && leaders <= 1 && distinct);
}
