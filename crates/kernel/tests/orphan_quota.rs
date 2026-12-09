//! Exercise public worker VFS operations at an exact four-byte quota.
use kernel::vfs::{CowVfs, VfsError};

#[test]
fn unlinked_aliases_hold_one_charge_until_last_independent_close() {
    let mut v = CowVfs::new(4);
    v.write_file("/", "/tmp/a", b"four").unwrap();
    v.link("/", "/tmp/a", "/tmp/b", false).unwrap();
    let (a, first) = v.open_handle("/tmp/a").unwrap();
    let (b, last) = v.open_handle("/tmp/b").unwrap();
    assert_eq!(a, b);
    v.unlink("/", "/tmp/a").unwrap();
    v.unlink("/", "/tmp/b").unwrap();
    drop(first);
    assert_eq!(
        v.write_file("/", "/tmp/a", b"x"),
        Err(VfsError::QuotaExceeded)
    );
    assert_eq!(v.delta_bytes(), 4);
    assert!(v.open_handle("/tmp/a").is_none());
    drop(last);
    // No intervening quota report (which itself reaps closed handles).
    v.write_file("/", "/tmp/a", b"next").unwrap();
    assert_eq!(v.usage().bytes, 4);
    assert_ne!(v.open_handle("/tmp/a").unwrap().0, a);
}
