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

#[test]
fn mkdir_reuses_only_a_closed_orphans_inode() {
    let mut v = CowVfs::new(4);
    v.set_max_inodes(1);
    v.write_file("/", "/tmp/f", b"x").unwrap();
    let (_, token) = v.open_handle("/tmp/f").unwrap();
    v.unlink("/", "/tmp/f").unwrap();
    assert_eq!(v.mkdir("/", "/tmp/d"), Err(VfsError::QuotaExceeded));
    drop(token);
    v.mkdir("/", "/tmp/d").unwrap();
    assert_eq!(v.mkdir("/", "/tmp/e"), Err(VfsError::QuotaExceeded));
    assert_eq!((v.usage().inodes, v.usage().bytes), (1, 0));
}

#[test]
fn symlink_reuses_closed_orphan_bytes_without_a_quota_read() {
    let mut v = CowVfs::new(4);
    v.write_file("/", "/tmp/f", b"four").unwrap();
    let (_, token) = v.open_handle("/tmp/f").unwrap();
    v.unlink("/", "/tmp/f").unwrap();
    assert_eq!(
        v.symlink(b"dest", "/", "/tmp/l"),
        Err(VfsError::QuotaExceeded)
    );
    drop(token);
    v.symlink(b"dest", "/", "/tmp/l").unwrap();
    assert_eq!(&*v.readlink("/", "/tmp/l").unwrap(), b"dest");
    assert_eq!(
        v.symlink(b"x", "/", "/tmp/extra"),
        Err(VfsError::QuotaExceeded)
    );
    assert_eq!(v.usage().bytes, 4);
}

#[test]
fn naming_tmpfile_transfers_its_existing_inode_slot() {
    let mut v = CowVfs::new(4);
    v.set_max_inodes(1);
    let (key, token) = v.tmpfile("/tmp", 0o600, true).unwrap();
    v.write_range("/", &key, 0, b"data").unwrap();
    assert_eq!(v.mkdir("/", "/tmp/extra"), Err(VfsError::QuotaExceeded));
    v.link_handle(&key, "/", "/tmp/named").unwrap();
    assert_eq!(v.open_handle("/tmp/named").unwrap().0, key);
    assert_eq!(v.delta_bytes(), 4);
    assert_eq!(&*v.read_file("/", "/tmp/named").unwrap(), b"data");
    assert_eq!(
        v.link_handle(&key, "/", "/tmp/extra"),
        Err(VfsError::QuotaExceeded)
    );
    drop(token);
    assert_eq!(v.usage().inodes, 1);
    v.unlink("/", "/tmp/named").unwrap();
    assert_eq!(v.usage().inodes, 0);
}

#[test]
fn replacing_through_uncharged_alias_counts_only_the_new_payload() {
    let mut v = CowVfs::new(6);
    v.write_file("/tmp", "other", b"xx").unwrap();
    v.write_file("/tmp", "a", b"four").unwrap();
    v.link("/tmp", "a", "b", false).unwrap();
    assert_eq!(v.check_write_quota("/tmp", "b", 4), Ok(()));
    v.write_file("/tmp", "b", b"next").unwrap();
    assert_eq!(
        v.write_file("/tmp", "b", b"extra"),
        Err(VfsError::QuotaExceeded)
    );
    assert_eq!(&*v.read_file("/tmp", "a").unwrap(), b"next");
    assert_eq!(&*v.read_file("/tmp", "b").unwrap(), b"next");
    assert_eq!(&*v.read_file("/tmp", "other").unwrap(), b"xx");
    assert_eq!(v.delta_bytes(), 6);
}

#[test]
fn subtree_copy_up_retries_after_final_orphan_close() {
    let mut parent = CowVfs::new(64);
    parent.mkdir("/tmp", "src").unwrap();
    parent.write_file("/tmp/src", "file", b"base").unwrap();
    let mut child = parent.fork();
    child.set_max_inodes(2);
    child.write_file("/tmp", "scratch", b"x").unwrap();
    let (_, held) = child.open_handle("/tmp/scratch").unwrap();
    child.unlink("/tmp", "scratch").unwrap();
    assert_eq!(
        child.rename("/tmp", "src", "dst", false),
        Err(VfsError::QuotaExceeded)
    );
    assert_eq!(&*child.read_file("/tmp/src", "file").unwrap(), b"base");
    assert!(!child.is_dir("/tmp", "dst"));
    drop(held);
    child.rename("/tmp", "src", "dst", false).unwrap();
    assert_eq!(&*child.read_file("/tmp/dst", "file").unwrap(), b"base");
    assert!(!child.is_dir("/tmp", "src"));
    assert_eq!(child.usage().inodes, 2);
    assert_eq!(child.mkdir("/tmp", "extra"), Err(VfsError::QuotaExceeded));
    assert_eq!(&*parent.read_file("/tmp/src", "file").unwrap(), b"base");
}

#[test]
fn rename_over_accounts_for_the_displaced_open_base_file() {
    let mut parent = CowVfs::new(16);
    parent.write_file("/tmp", "dst", b"base").unwrap();
    let mut child = parent.fork();
    child.set_max_inodes(1);
    child.write_file("/tmp", "src", b"new").unwrap();
    let (_, held) = child.open_handle("/tmp/dst").unwrap();
    assert_eq!(
        child.rename("/tmp", "src", "dst", false),
        Err(VfsError::QuotaExceeded)
    );
    assert_eq!(&*child.read_file("/tmp", "src").unwrap(), b"new");
    assert_eq!(&*child.read_file("/tmp", "dst").unwrap(), b"base");
    drop(held);
    child.rename("/tmp", "src", "dst", false).unwrap();
    assert_eq!(child.usage().inodes, 1);
    assert_eq!(&*child.read_file("/tmp", "dst").unwrap(), b"new");
}

#[test]
fn rename_over_reuses_a_closed_destinations_slot() {
    let mut parent = CowVfs::new(16);
    parent.write_file("/tmp", "src", b"base").unwrap();
    let mut child = parent.fork();
    child.set_max_inodes(1);
    child.write_file("/tmp", "dst", b"old").unwrap();
    let (_, held) = child.open_handle("/tmp/dst").unwrap();
    assert_eq!(
        child.rename("/tmp", "src", "dst", false),
        Err(VfsError::QuotaExceeded)
    );
    drop(held);
    child.rename("/tmp", "src", "dst", false).unwrap();
    assert_eq!((child.usage().inodes, child.usage().bytes), (1, 0));
    assert_eq!(&*child.read_file("/tmp", "dst").unwrap(), b"base");
}

#[test]
fn held_destination_uses_surviving_link_instead_of_an_orphan_slot() {
    let mut parent = CowVfs::new(8);
    parent.write_file("/tmp", "src", b"base").unwrap();
    let mut child = parent.fork();
    child.set_max_inodes(2);
    child.write_file("/tmp", "dst", b"old").unwrap();
    child.link("/tmp", "dst", "heir", false).unwrap();
    let (key, held) = child.open_handle("/tmp/dst").unwrap();
    child.rename("/tmp", "src", "dst", false).unwrap();
    assert_eq!(child.handle_name(&key), Some(("/tmp/heir".into(), false)));
    assert!(child.orphan_payload(&key).is_none());
    assert_eq!(&*child.read_file("/tmp", "heir").unwrap(), b"old");
    assert_eq!(&*child.read_file("/tmp", "dst").unwrap(), b"base");
    assert_eq!((child.usage().inodes, child.usage().bytes), (2, 3));
    drop(held);
    assert_eq!(child.usage().inodes, 2);
}

#[test]
fn admitted_rename_preserves_open_base_inode_until_last_close() {
    let mut parent = CowVfs::new(8);
    parent.write_file("/tmp", "dst", b"base").unwrap();
    let mut child = parent.fork();
    child.set_max_inodes(2);
    child.write_file("/tmp", "src", b"new").unwrap();
    let (key, held) = child.open_handle("/tmp/dst").unwrap();
    child.rename("/tmp", "src", "dst", false).unwrap();
    assert_eq!(child.handle_name(&key), Some(("/tmp/dst".into(), true)));
    assert_eq!(&*child.orphan_payload(&key).unwrap().0, b"base");
    assert_eq!(&*child.read_file("/tmp", "dst").unwrap(), b"new");
    assert_eq!((child.usage().inodes, child.usage().bytes), (2, 3));
    assert_eq!(child.mkdir("/tmp", "extra"), Err(VfsError::QuotaExceeded));
    drop(held);
    child.mkdir("/tmp", "extra").unwrap();
    assert!(child.orphan_payload(&key).is_none());
    assert_eq!(child.usage().inodes, 2);
}

#[test]
fn unlink_after_rename_keeps_the_displaced_bytes_until_last_close() {
    let mut v = CowVfs::new(7);
    v.write_file("/tmp", "src", b"new").unwrap();
    v.write_file("/tmp", "dst", b"four").unwrap();
    v.link("/tmp", "dst", "alias", false).unwrap();
    let (key, held) = v.open_handle("/tmp/dst").unwrap();
    v.rename("/tmp", "src", "dst", false).unwrap();
    v.unlink("/tmp", "alias").unwrap();
    assert_eq!(&*v.orphan_payload(&key).unwrap().0, b"four");
    assert_eq!(
        v.write_file("/tmp", "alias", b"x"),
        Err(VfsError::QuotaExceeded)
    );
    assert!(v.open_handle("/tmp/alias").is_none());
    drop(held);
    v.write_file("/tmp", "alias", b"next").unwrap();
    assert_ne!(v.open_handle("/tmp/alias").unwrap().0, key);
    assert_eq!(&*v.read_file("/tmp", "dst").unwrap(), b"new");
    assert_eq!(v.usage().bytes, 7);
}

#[test]
fn last_close_racing_rename_never_loses_a_name_or_double_charges() {
    use std::sync::Barrier;
    use std::thread;

    let mut parent = CowVfs::new(8);
    parent.write_file("/tmp", "dst", b"base").unwrap();
    for round in 0..34 {
        let mut child = parent.fork();
        child.set_max_inodes(1);
        child.write_file("/tmp", "src", b"new").unwrap();
        let (key, token) = child.open_handle("/tmp/dst").unwrap();
        let gate = Barrier::new(2);
        let result = thread::scope(|scope| {
            let gate = &gate;
            scope.spawn(move || {
                if round != 0 {
                    gate.wait();
                }
                drop(token);
                if round == 0 {
                    gate.wait();
                }
            });
            // Force both linear orders, then race the same real operations.
            if round != 1 {
                gate.wait();
            }
            let r = child.rename("/tmp", "src", "dst", false);
            if round == 1 {
                gate.wait();
            }
            r
        });
        if round == 0 {
            assert_eq!(result, Ok(()));
        }
        if round == 1 {
            assert_eq!(result, Err(VfsError::QuotaExceeded));
        }
        if result != Ok(()) {
            assert_eq!(result, Err(VfsError::QuotaExceeded));
            assert_eq!(&*child.read_file("/tmp", "src").unwrap(), b"new");
            assert_eq!(&*child.read_file("/tmp", "dst").unwrap(), b"base");
            child.rename("/tmp", "src", "dst", false).unwrap();
        }
        assert_eq!(&*child.read_file("/tmp", "dst").unwrap(), b"new");
        assert_eq!(
            child.read_file("/tmp", "src").err(),
            Some(VfsError::NotFound)
        );
        assert_eq!((child.usage().inodes, child.usage().bytes), (1, 3));
        assert!(child.orphan_payload(&key).is_none());
        assert_eq!(&*parent.read_file("/tmp", "dst").unwrap(), b"base");
    }
}

#[test]
fn sweep_refunds_only_orphans_with_no_surviving_open() {
    // Distinct sizes make every subset's refund distinguishable. Two real
    // opens per file exercise dead/live tokens in either insertion order.
    for live in 0u8..64 {
        let mut v = CowVfs::new(7);
        let mut held = Vec::new();
        let mut keys = Vec::new();
        let mut retained = 0;
        for (i, path) in ["/tmp/a", "/tmp/b", "/tmp/c"].into_iter().enumerate() {
            let n = 1 << i;
            v.write_file("/", path, &vec![i as u8; n]).unwrap();
            let (key, first) = v.open_handle(path).unwrap();
            let (other, second) = v.open_handle(path).unwrap();
            assert_eq!(key, other);
            v.unlink("/", path).unwrap();
            keys.push(key);
            held.push((first, second));
        }
        let mut survivors = Vec::new();
        for (i, (first, second)) in held.into_iter().enumerate() {
            let mask = (live >> (2 * i)) & 3;
            if mask != 0 {
                retained += 1 << i;
            }
            if mask & 1 != 0 {
                survivors.push(first);
            }
            if mask & 2 != 0 {
                survivors.push(second);
            }
        }
        let free = 7 - retained;
        assert_eq!(
            v.write_file("/tmp", "new", &vec![0; free + 1]),
            Err(VfsError::QuotaExceeded)
        );
        v.write_file("/tmp", "new", &vec![0; free]).unwrap();
        for (i, key) in keys.iter().enumerate() {
            assert_eq!(
                v.orphan_payload(key).is_some(),
                (live >> (2 * i)) & 3 != 0,
                "mask {live}, orphan {i}"
            );
        }
        assert_eq!(v.usage().bytes, 7);
        drop(survivors);
        v.write_file("/tmp", "new", b"1234567").unwrap();
        assert_eq!(v.usage().inodes, 1);
    }
}
