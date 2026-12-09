use kernel::vfs::CowVfs;

#[test]
fn forked_hard_links_share_writes_only_within_each_workspace() {
    let mut base = CowVfs::new(1 << 20);
    let original: Vec<u8> = (0..8192).map(|i| (i % 251) as u8).collect();
    base.write_file("/tmp", "data", &original).unwrap();
    base.link("/tmp", "data", "alias", false).unwrap();
    let snap = base.snapshot();
    let mut first = base.fork_from(&snap);
    let mut second = base.fork_from(&snap);
    let check = |v: &CowVfs, expected: &[u8]| {
        for name in ["data", "alias"] {
            assert_eq!(&*v.read_file("/tmp", name).unwrap(), expected);
        }
    };
    first.write_range("/tmp", "alias", 4094, b"first").unwrap();
    second.write_range("/tmp", "data", 4095, b"other").unwrap();
    let mut a = original.clone();
    a[4094..4099].copy_from_slice(b"first");
    let mut b = original.clone();
    b[4095..4100].copy_from_slice(b"other");
    check(&first, &a);
    check(&second, &b);
    first.rollback(&snap);
    check(&first, &original);
    check(&second, &b);
    check(&base, &original);
}
