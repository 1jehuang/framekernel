//! Production-connected usercopy obligations. These prove the software P/U/W
//! decision on arbitrary entry traces, not the validity/lifetime of raw tables,
//! mapping stability or the hardware semantics of the copy instruction. The
//! composition harness models `rep movsb` faults to connect validation, the
//! production fault classifier and the copy result.
use super::*;

const ROOT: u64 = 0x1000;
const REQUIRED_READ: u64 = paging::FLAG_PRESENT | paging::FLAG_USER;

fn trace_walk(addr: u64, write: bool, entries: [u64; 4]) -> (bool, usize) {
    let mut reads = 0;
    let allowed = user_page_accessible(ROOT, addr, write, |table, index| {
        assert!(reads < 4);
        let expected_table = if reads == 0 {
            ROOT
        } else {
            entries[reads - 1] & TABLE_ADDRESS_MASK
        };
        assert_eq!(table, expected_table);
        assert_eq!(index, ((addr >> [39, 30, 21, 12][reads]) & 511) as usize);
        let entry = entries[reads];
        reads += 1;
        Some(entry)
    });
    (allowed, reads)
}

#[kani::proof]
fn prove_user_range_exact_contract() {
    let addr: u64 = kani::any();
    let len: usize = kani::any();
    let end = addr as u128 + len as u128;
    let expected = addr >= USER_MIN
        && if len == 0 {
            addr < USER_MAX
        } else {
            end <= USER_MAX as u128
        };
    assert_eq!(is_valid_user_range(addr, len), expected);
}

#[kani::proof]
fn prove_validated_pages_cover_every_requested_byte() {
    let addr: u64 = kani::any();
    let len: usize = kani::any();
    let offset: usize = kani::any();
    let pages = UserPages::new(addr, len);
    assert_eq!(pages.is_some(), len != 0 && is_valid_user_range(addr, len));
    if let Some(pages) = pages {
        assert_eq!(pages.first % PAGE_SIZE, 0);
        assert_eq!(pages.last % PAGE_SIZE, 0);
        assert!(pages.first >= USER_MIN);
        assert!(pages.first <= pages.last);
        assert!(pages.last < USER_MAX);
        assert!(pages.last.checked_add(PAGE_SIZE).is_some());
        assert!(pages.first <= addr);
        assert!(addr - pages.first < PAGE_SIZE);
        assert_eq!(pages.last, (addr + len as u64 - 1) & !(PAGE_SIZE - 1));
        if offset < len {
            let byte = addr + offset as u64;
            let page = byte & !(PAGE_SIZE - 1);
            assert!(pages.first <= page && page <= pages.last);
        }
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn prove_permission_walk_matches_four_level_contract() {
    let addr: u64 = kani::any();
    let write: bool = kani::any();
    let entries: [u64; 4] = kani::any();
    kani::assume(is_valid_user_range(addr, 1));
    let required = REQUIRED_READ | if write { paging::FLAG_WRITABLE } else { 0 };
    // Unrolled specification includes every possible entry bit pattern and leaf
    // depth. It is independent of the production walk's loop and early returns.
    // O(1) fork: a lazily shared link (P, U, TBL_SHARED, W and PS clear)
    // admits a write; the access reports the share for a break first.
    let link_ok = |e: u64| {
        e & required == required
            || (write
                && e & REQUIRED_READ == REQUIRED_READ
                && e & (paging::FLAG_PRESENT
                    | paging::FLAG_WRITABLE
                    | paging::FLAG_HUGE
                    | (1 << 11))
                    == paging::FLAG_PRESENT | (1 << 11))
    };
    let p0 = link_ok(entries[0]);
    let p1 = link_ok(entries[1]);
    let p2 = link_ok(entries[2]);
    // Fork CoW: a level-1 leaf with logical W (COW + COW_W) admits a write
    // (the copy's write fault or `copy_to_user`'s pre-break breaks it).
    let cow3 = write
        && entries[3] & (paging::FLAG_COW | paging::FLAG_COW_W)
            == paging::FLAG_COW | paging::FLAG_COW_W
        && entries[3] & REQUIRED_READ == REQUIRED_READ;
    let p3 = entries[3] & required == required || cow3;
    let next0 = entries[0] & TABLE_ADDRESS_MASK != 0;
    let next1 = entries[1] & TABLE_ADDRESS_MASK != 0;
    let next2 = entries[2] & TABLE_ADDRESS_MASK != 0;
    let huge0 = entries[0] & paging::FLAG_HUGE != 0;
    let huge1 = entries[1] & paging::FLAG_HUGE != 0;
    let huge2 = entries[2] & paging::FLAG_HUGE != 0;
    let expected =
        p0 && !huge0 && next0 && p1 && (huge1 || (next1 && p2 && (huge2 || (next2 && p3))));
    let (allowed, reads) = trace_walk(addr, write, entries);
    assert_eq!(allowed, expected);
    // No permission failure, null link, or huge leaf may trigger even a
    // speculative extra reader call from the software walker.
    let expected_reads = if !p0 || huge0 || !next0 {
        1
    } else if !p1 || huge1 || !next1 {
        2
    } else if !p2 || huge2 || !next2 {
        3
    } else {
        4
    };
    assert_eq!(reads, expected_reads);
}

#[kani::proof]
#[kani::unwind(6)]
fn prove_permission_walk_rejects_invalid_roots_and_addresses_without_reading() {
    let root: u64 = kani::any();
    let addr: u64 = kani::any();
    let write: bool = kani::any();
    kani::assume(!is_valid_user_range(addr, 1) || root == 0 || root & TABLE_ADDRESS_MASK != root);
    let allowed = user_page_accessible(root, addr, write, |_, _| {
        assert!(
            false,
            "invalid root/range must be rejected before reading a table"
        );
        None
    });
    assert!(!allowed);
}

#[kani::proof]
#[kani::unwind(6)]
fn prove_permission_walk_rejects_missing_reader_entry() {
    let addr: u64 = kani::any();
    let missing: usize = kani::any();
    let write: bool = kani::any();
    kani::assume(is_valid_user_range(addr, 1));
    kani::assume(missing < 4);
    let mut reads = 0;
    let allowed = user_page_accessible(ROOT, addr, write, |_, _| {
        let level = reads;
        reads += 1;
        if level == missing {
            None
        } else {
            Some(0x2000 | REQUIRED_READ | paging::FLAG_WRITABLE)
        }
    });
    assert!(!allowed);
    assert_eq!(reads, missing + 1);
}

#[kani::proof]
#[kani::unwind(6)]
fn prove_permission_walk_enforces_each_ancestor_permission() {
    let level: usize = kani::any();
    let bit: u8 = kani::any();
    kani::assume(level < 4);
    kani::assume(bit < 3);
    let mut entries = [0x2000 | REQUIRED_READ | paging::FLAG_WRITABLE; 4];
    entries[level] &= !(1u64 << bit);
    assert!(!trace_walk(USER_MIN, true, entries).0);
    if bit != 1 {
        assert!(!trace_walk(USER_MIN, false, entries).0);
    } else {
        assert!(trace_walk(USER_MIN, false, entries).0);
    }
}

/// The production preflight loop, not a stand-in iterator. Bounds permit every
/// alignment and up to three visited pages. Arbitrary-length induction and raw
/// reader/mapping lifetime correctness are separate obligations.
#[kani::proof]
#[kani::unwind(4)]
fn prove_span_traversal_visits_all_pages_or_first_denial() {
    let addr: u64 = kani::any();
    let len: usize = kani::any();
    let permissions: [bool; 3] = kani::any();
    kani::assume(len > 0 && len <= 2 * PAGE_SIZE as usize);
    kani::assume(is_valid_user_range(addr, len));
    let first = addr & !(PAGE_SIZE - 1);
    let last = (addr + len as u64 - 1) & !(PAGE_SIZE - 1);
    let count = ((last - first) / PAGE_SIZE + 1) as usize;
    assert!((1..=3).contains(&count));
    let mut visits = 0;
    let result = validate_copy_span(addr, len, |page| {
        assert!(visits < count);
        assert_eq!(page, first + visits as u64 * PAGE_SIZE);
        let permitted = permissions[visits];
        visits += 1;
        permitted
    });
    let expected_visits = if !permissions[0] {
        1
    } else if count >= 2 && !permissions[1] {
        2
    } else {
        count
    };
    let expected_ok =
        permissions[0] && (count < 2 || permissions[1]) && (count < 3 || permissions[2]);
    assert_eq!(visits, expected_visits);
    assert_eq!(result, if expected_ok { Ok(()) } else { Err(-EFAULT) });
}

#[kani::proof]
#[kani::unwind(2)]
fn prove_invalid_span_never_calls_permission_reader() {
    let addr: u64 = kani::any();
    let len: usize = kani::any();
    kani::assume(len == 0 || !is_valid_user_range(addr, len));
    let result = validate_copy_span(addr, len, |_| {
        assert!(
            false,
            "invalid span must be rejected before reading any page"
        );
        false
    });
    assert_eq!(result, Err(-EFAULT));
}

/// Kernel-text addresses for the modelled copy site (any distinct nonzero pair).
const SITE_IP: u64 = 0xffff_8000_0010_0000;
const FIXUP_IP: u64 = 0xffff_8000_0010_0040;

/// End-to-end usercopy composition, both directions, over a 1..=3 byte span that
/// may straddle a page boundary. Runs production `copy_checked` (range check +
/// per-page validation + copy + status mapping) and production
/// `fault::recovery_target`, with `rep movsb` modelled byte-by-byte under
/// CR0.WP=1 at CPL0. Between validation and the copy each page may be
/// concurrently unmapped or write-protected (munmap/mprotect race). Proves:
/// - invalid ranges and denied pages return -EFAULT without running the copy;
/// - every fault the copy can take is classified recoverable and redirected to
///   the fixup, so a racing unmap never escalates to a kernel panic;
/// - Ok implies the full exact copy; Err(-EFAULT) implies only an exact prefix
///   was transferred and no byte past the faulting one was touched.
#[kani::proof]
#[kani::unwind(5)]
fn prove_usercopy_composition_and_fault_recovery() {
    let write: bool = kani::any();
    let len = 1 + (kani::any::<u8>() % 3) as usize;
    // Start within 2 bytes of the end of the first modelled page, or anywhere
    // arbitrary (exercises range rejection).
    let near_boundary: bool = kani::any();
    let addr: u64 = if near_boundary {
        USER_MIN + PAGE_SIZE - 1 - u64::from(kani::any::<u8>() % 3)
    } else {
        kani::any()
    };
    let page0 = USER_MIN;
    // Per-page state at validation time and during the copy: (present, writable, user).
    let before: [(bool, bool, bool); 2] = [kani::any(), kani::any()];
    let mut during = before;
    for p in &mut during {
        // Races may only revoke access (unmap or write-protect), never grant it.
        if kani::any() {
            p.0 = false;
        }
        if kani::any() {
            p.1 = false;
        }
    }
    let page_index = |a: u64| -> Option<usize> {
        let i = a.wrapping_sub(page0) / PAGE_SIZE;
        (a >= page0 && i < 2).then_some(i as usize)
    };
    let src: [u8; 3] = kani::any();
    let mut dst: [u8; 3] = kani::any();
    let dst_before = dst;
    let mut copied = 0usize;
    let mut ran = false;
    let result = copy_checked(
        addr,
        len,
        |page| match page_index(page) {
            Some(i) => {
                let (p, w, u) = before[i];
                p && u && (w || !write)
            }
            // Pages outside the model are unmapped.
            None => false,
        },
        || {
            ran = true;
            for k in 0..len {
                let a = addr + k as u64;
                let i = page_index(a).expect("validated bytes lie in modelled pages");
                let (p, w, _u) = during[i];
                if !p || (write && !w) {
                    let error = u64::from(p) | if write { 2 } else { 0 };
                    let site = fault::FaultSite {
                        fault_ip: SITE_IP,
                        recovery_ip: FIXUP_IP,
                        write,
                    };
                    let target = fault::recovery_target(site, SITE_IP, 0x08, error, a);
                    assert_eq!(target, Some(FIXUP_IP), "copy fault not recoverable");
                    return -EFAULT;
                }
                dst[k] = src[k];
                copied += 1;
            }
            0
        },
    );
    let all_ok_before = (0..len).all(|k| {
        page_index(addr.wrapping_add(k as u64)).is_some_and(|i| {
            let (p, w, u) = before[i];
            p && u && (w || !write)
        })
    }) && is_valid_user_range(addr, len);
    assert_eq!(ran, all_ok_before, "copy ran iff every page validated");
    match result {
        Ok(()) => {
            assert_eq!(copied, len);
            assert!(dst[..len] == src[..len]);
        }
        Err(e) => {
            assert_eq!(e, -EFAULT);
            assert!(copied < len || !ran);
            for k in 0..3 {
                let expect = if k < copied { src[k] } else { dst_before[k] };
                assert_eq!(dst[k], expect);
            }
        }
    }
    // With no race, validated copies always complete.
    if ran && during == before {
        assert_eq!(result, Ok(()));
    }
}

/// Full race model for the TLB-pinned window between validation and copy.
/// A concurrent CPU may unmap, write-protect, remap to a different frame, or
/// (only if the paging invariant below is broken) clear the U bit of a
/// present leaf. At CPL0 without SMAP a supervisor-only leaf does NOT fault,
/// so usercopy safety depends on the paging invariant
/// `USER_LEAF_INVARIANT`: every present leaf in `[USER_MIN, USER_MAX)`
/// installed by a non-selftest path carries FLAG_USER (mmap/mprotect/brk/ELF/
/// vDSO/fault paths all use `PageFlags::USER_*`). Proves, under that
/// invariant, that every byte the production composition transfers went
/// through a present U=1 (and W=1 for writes) leaf at the moment of access,
/// and that every other access is a recoverable fault yielding -EFAULT with an
/// exact prefix. The `kani::cover!` documents that, without the invariant, a
/// silent supervisor-frame copy is reachable: the invariant is load-bearing.
#[kani::proof]
#[kani::unwind(5)]
fn prove_usercopy_race_accesses_only_user_leaves() {
    let write: bool = kani::any();
    let invariant_holds: bool = kani::any();
    let len = 1 + (kani::any::<u8>() % 3) as usize;
    let addr = USER_MIN + PAGE_SIZE - 1 - u64::from(kani::any::<u8>() % 3);
    let page0 = USER_MIN;
    // (present, writable, user, frame_id) at validation and during the copy.
    let before: [(bool, bool, bool, u8); 2] = [kani::any(), kani::any()];
    let mut during = before;
    for p in &mut during {
        if kani::any() {
            p.0 = false; // munmap
        }
        if kani::any() {
            p.1 = false; // mprotect(PROT_READ)
        }
        if kani::any() {
            p.3 = kani::any(); // MAP_FIXED / CoW remap to another user frame
        }
        if kani::any() {
            p.2 = false; // supervisor-only downgrade (forbidden by the invariant)
        }
        if invariant_holds && p.0 {
            kani::assume(p.2);
        }
    }
    let page_index = |a: u64| ((a - page0) / PAGE_SIZE) as usize;
    let mut silent_supervisor_access = false;
    let mut copied = 0usize;
    let result = copy_checked(
        addr,
        len,
        |page| {
            let i = ((page - page0) / PAGE_SIZE) as usize;
            i < 2 && {
                let (p, w, u, _) = before[i];
                p && u && (w || !write)
            }
        },
        || {
            for k in 0..len {
                let a = addr + k as u64;
                let (p, w, u, _frame) = during[page_index(a)];
                // CR0.WP=1, CPL0, no SMAP: fault iff not present or (write && !W).
                if !p || (write && !w) {
                    let site = fault::FaultSite {
                        fault_ip: SITE_IP,
                        recovery_ip: FIXUP_IP,
                        write,
                    };
                    let error = u64::from(p) | if write { 2 } else { 0 };
                    assert_eq!(
                        fault::recovery_target(site, SITE_IP, 0x08, error, a),
                        Some(FIXUP_IP)
                    );
                    return -EFAULT;
                }
                if !u {
                    silent_supervisor_access = true;
                }
                copied += 1;
            }
            0
        },
    );
    kani::cover!(!invariant_holds && silent_supervisor_access);
    if invariant_holds {
        assert!(!silent_supervisor_access, "copy touched a supervisor leaf");
    }
    match result {
        Ok(()) => assert_eq!(copied, len),
        Err(e) => {
            assert_eq!(e, -EFAULT);
            assert!(copied < len);
        }
    }
}

/// COST CONTRACT usercopy (production `copy_checked`, both directions): an
/// empty copy does no work; otherwise the permission walk runs once per
/// touched page, at most `len / 4096 + 2` times, and the byte copy (the only
/// data movement) runs at most once, so each user byte crosses at most once
/// per call. Denied spans never run the copy. Docs: PROOF-COVERAGE.md perf.
#[kani::proof]
#[kani::unwind(5)]
fn cost_usercopy_linear_and_single_copy() {
    let addr: u64 = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 2 * PAGE_SIZE as usize + 1);
    let mut walks = 0usize;
    let mut copies = 0usize;
    let result = copy_checked(
        addr,
        len,
        |_| {
            walks += 1;
            kani::any()
        },
        || {
            copies += 1;
            0
        },
    );
    assert!(copies <= 1);
    if len == 0 {
        assert_eq!((walks, copies), (0, 0));
        assert_eq!(result, Ok(()));
    } else {
        assert!(walks <= len / PAGE_SIZE as usize + 2);
        assert_eq!(copies == 1, result.is_ok());
    }
}

// ---- K-b1: per-syscall copied-range ledger (`uaccess_ledger.rs`) ----

/// `overlaps` is exactly "the two half-open ranges share a byte".
#[kani::proof]
fn prove_ledger_overlap_exact() {
    let (a0, a1, b0, b1): (u64, u64, u64, u64) = kani::any();
    // Ledger ranges are nonempty (`record` skips len 0; user addresses
    // never reach u64::MAX, so `end > start`).
    kani::assume(a0 < a1 && b0 < b1);
    let x: u64 = kani::any();
    let r = ledger::overlaps(a0, a1, b0, b1);
    if a0 <= x && x < a1 && b0 <= x && x < b1 {
        assert!(r);
    }
    if r {
        let w = if a0 > b0 { a0 } else { b0 };
        assert!(a0 <= w && w < a1 && b0 <= w && w < b1);
    }
}

/// `record` reports an overlap iff the new nonempty range shares a byte
/// with a range recorded earlier in the same syscall, and remembers it.
#[kani::proof]
#[kani::unwind(35)]
fn prove_ledger_record_detects_every_refetch() {
    let mut l = ledger::Ledger::new();
    let n: usize = kani::any();
    kani::assume(n <= 2);
    let mut prev = [(0u64, 0u64); 2];
    for (i, p) in prev.iter_mut().enumerate().take(n) {
        let a: u64 = kani::any();
        let len: usize = kani::any();
        kani::assume(len > 0 && len <= 1 << 20 && a <= USER_MAX);
        l.record(a, len);
        *p = (a, a + len as u64);
        assert_eq!(l.range(i), *p);
    }
    let a: u64 = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 1 << 20 && a <= USER_MAX);
    let hit = l.record(a, len);
    let end = a + len as u64;
    let mut expect = false;
    for p in prev.iter().take(n) {
        expect |= len > 0 && ledger::overlaps(a, end, p.0, p.1);
    }
    assert_eq!(hit, expect);
    assert!(!l.overflow);
}

/// One walk for `copy_to_user`: the CoW-aware first pass allows exactly the
/// pages `user_page_accessible(write)` allows, except it stops (and
/// reports the page) at a fork-CoW share, which the permissive walk allows.
#[kani::proof]
#[kani::unwind(6)]
fn prove_stop_at_cow_matches_write_walk() {
    let addr: u64 = kani::any();
    let entries: [u64; 4] = kani::any();
    let (full, nreads) = trace_walk(addr, true, entries);
    // A link read above the stopping level is lazily shared (pt_share).
    let shared = |e: u64| {
        e & (paging::FLAG_PRESENT | paging::FLAG_WRITABLE | paging::FLAG_HUGE | (1 << 11))
            == paging::FLAG_PRESENT | (1 << 11)
    };
    let via_shared = (nreads > 1 && shared(entries[0]))
        || (nreads > 2 && shared(entries[1]))
        || (nreads > 3 && shared(entries[2]));
    let cow_leaf = via_shared
        || (nreads == 4
            && entries[3] & paging::FLAG_WRITABLE == 0
            && entries[3] & (paging::FLAG_COW | paging::FLAG_COW_W)
                == paging::FLAG_COW | paging::FLAG_COW_W);
    let mut cow_at = None;
    let mut reads = 0;
    let ok = {
        let mut f = write_check_stop_at_cow(ROOT, &mut cow_at, |table, index| {
            let _ = (table, index);
            let e = entries[reads];
            reads += 1;
            Some(e)
        });
        f(addr)
    };
    // Exact: stops iff the permissive walk allows and the leaf is a CoW share.
    assert_eq!(ok, full && !cow_leaf);
    assert_eq!(cow_at.is_some(), full && cow_leaf);
    if ok {
        assert!(full && cow_at.is_none());
    } else if let Some(p) = cow_at {
        assert!(full && p == addr);
        if !via_shared {
            let leaf = entries[3];
            assert!(leaf & paging::FLAG_WRITABLE == 0);
            assert!(
                leaf & (paging::FLAG_COW | paging::FLAG_COW_W)
                    == paging::FLAG_COW | paging::FLAG_COW_W
            );
        }
    } else {
        assert!(!full);
    }
}

/// `trim_last` only ever shrinks the last record to a prefix of itself
/// (never widens, never touches other records): trimming cannot hide a
/// re-fetch of a consumed byte.
#[kani::proof]
#[kani::unwind(35)]
fn prove_ledger_trim_only_shrinks_last() {
    let mut l = ledger::Ledger::new();
    let (a, la, b, lb): (u64, usize, u64, usize) = kani::any();
    kani::assume(la > 0 && la <= 4096 && lb > 0 && lb <= 4096 && a <= USER_MAX && b <= USER_MAX);
    l.record(a, la);
    l.record(b, lb);
    let before = (l.range(0), l.range(1));
    let (addr, keep): (u64, usize) = kani::any();
    l.trim_last(addr, keep);
    assert_eq!(l.range(0), before.0);
    let (s1, e1) = l.range(1);
    assert_eq!(s1, before.1.0);
    assert!(e1 <= before.1.1);
    if addr == b && keep < lb {
        assert_eq!(e1, b + keep as u64);
    } else {
        assert_eq!(e1, before.1.1);
    }
}

/// K-b1 failed-copy rule: whatever prefix a faulting copy wrote, an `Err`
/// from a started copy reaches the caller with every destination byte zero,
/// an unstarted one leaves `dst` as it was (no user byte), and the ledger
/// hook sees exactly the copy's result (Ok = consumed fetch).
#[kani::proof]
fn prove_failed_copy_leaks_no_prefix() {
    let mut dst: [u8; 4] = kani::any(); // arbitrary partial-copy contents
    let r: Result<(), i64> = if kani::any() { Ok(()) } else { Err(-EFAULT) };
    let before = dst;
    let started: bool = kani::any();
    let mut seen = None;
    let out = discard_on_error(r, started, &mut dst, |x| seen = Some(*x));
    assert_eq!(out, r);
    assert_eq!(seen, Some(r));
    if out.is_err() && started {
        assert!(dst.iter().all(|&b| b == 0));
    } else {
        assert_eq!(dst, before);
    }
}

/// A reader failure matters exactly when the software walk reaches it.
/// Compare the full three-way result, not just an allowed/denied bit.
#[kani::proof]
#[kani::unwind(6)]
fn prove_missing_table_read_preserves_earlier_terminal_decisions() {
    let addr: u64 = kani::any();
    let write: bool = kani::any();
    let entries: [u64; 4] = kani::any();
    let missing: usize = kani::any();
    kani::assume(is_valid_user_range(addr, 1) && missing < 4);
    let mut baseline = 0usize;
    let expected = user_page_access(ROOT, addr, write, |_, _| {
        let e = entries[baseline];
        baseline += 1;
        Some(e)
    });
    let mut calls = 0usize;
    let observed = user_page_access(ROOT, addr, write, |_, _| {
        let i = calls;
        calls += 1;
        if i == missing { None } else { Some(entries[i]) }
    });
    if missing < baseline {
        assert_eq!(observed, Access::Denied);
        assert_eq!(calls, missing + 1);
    } else {
        assert_eq!(observed, expected);
        assert_eq!(calls, baseline);
    }
}
