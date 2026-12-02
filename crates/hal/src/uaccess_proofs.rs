//! Production-connected usercopy obligations. These prove the software P/U/W
//! decision on arbitrary entry traces, not the validity/lifetime of raw tables,
//! mapping stability, fault recovery, or the safety of the final memory copy.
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
    let p0 = entries[0] & required == required;
    let p1 = entries[1] & required == required;
    let p2 = entries[2] & required == required;
    let p3 = entries[3] & required == required;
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
    assert!((1..=4).contains(&reads));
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
