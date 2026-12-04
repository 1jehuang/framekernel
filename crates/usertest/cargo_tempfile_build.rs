//! build.rs for the 36-cargo-tempfile fixture (scripts/stage-cargo-tempfile-fixture.sh).
//! Reproduces the `tempfile` crate's syscall pattern with std + libc only.
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

extern "C" {
    fn renameat2(olddirfd: i32, old: *const i8, newdirfd: i32, new: *const i8, flags: u32) -> i32;
}
const AT_FDCWD: i32 = -100;
const RENAME_NOREPLACE: u32 = 1;

fn noreplace(from: &Path, to: &Path) -> std::io::Result<()> {
    let a = std::ffi::CString::new(from.as_os_str().as_encoded_bytes()).unwrap();
    let b = std::ffi::CString::new(to.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: both pointers are valid NUL-terminated strings for the call.
    if unsafe { renameat2(AT_FDCWD, a.as_ptr(), AT_FDCWD, b.as_ptr(), RENAME_NOREPLACE) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// tempfile's naming: prefix + 6 pseudo-random alnum chars, retried on EEXIST.
fn create_excl(dir: &Path, prefix: &str, seed: &mut u64) -> (PathBuf, fs::File) {
    for _ in 0..64 {
        *seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let name: String = (0..6)
            .map(|i| b"abcdefghijklmnopqrstuvwxyz0123456789"[((*seed >> (i * 8 + 8)) % 36) as usize] as char)
            .collect();
        let p = dir.join(format!("{prefix}{name}"));
        match OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(&p) {
            Ok(f) => return (p, f),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => panic!("create_new {p:?}: {e}"),
        }
    }
    panic!("no unique temp name");
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    let tmp = std::env::temp_dir();
    let mut seed = std::process::id() as u64;
    let before = fs::read_dir(&tmp).unwrap().count();

    // TempDir: nested tree, removed recursively at the end.
    let tdir = loop {
        seed = seed.wrapping_add(0x9e3779b97f4a7c15);
        let d = tmp.join(format!(".tmpd{:x}", seed & 0xffffff));
        match fs::create_dir(&d) {
            Ok(()) => break d,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => panic!("mkdir {d:?}: {e}"),
        }
    };
    fs::create_dir_all(tdir.join("a/b")).unwrap();
    fs::write(tdir.join("a/b/c.txt"), b"nested").unwrap();

    // tempfile(): anonymous, unlinked immediately, still readable via fd.
    let (p, mut anon) = create_excl(&tmp, ".tmp", &mut seed);
    fs::remove_file(&p).unwrap();
    anon.write_all(&[7u8; 9000]).unwrap();
    anon.seek(SeekFrom::Start(8990)).unwrap();
    let mut tail = Vec::new();
    anon.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, [7u8; 10]);
    assert_eq!(anon.metadata().unwrap().len(), 9000);

    // NamedTempFile::persist_noclobber via renameat2(RENAME_NOREPLACE).
    let (p1, mut f1) = create_excl(&tdir, ".tmp", &mut seed);
    f1.write_all(b"pub const A: u32 = 1;\n").unwrap();
    f1.sync_all().unwrap();
    let dst1 = out.join("a.rs");
    let _ = fs::remove_file(&dst1);
    noreplace(&p1, &dst1).expect("renameat2 NOREPLACE into OUT_DIR");
    // A second noclobber onto the same name must fail EEXIST and keep the source.
    let (p2, mut f2) = create_excl(&tdir, ".tmp", &mut seed);
    f2.write_all(b"clobber").unwrap();
    let e = noreplace(&p2, &dst1).unwrap_err();
    assert_eq!(e.raw_os_error(), Some(17), "RENAME_NOREPLACE onto existing: {e}");
    assert!(p2.exists());
    // Fallback persist_noclobber: hard link then unlink the temp name.
    let dst2 = out.join("b.rs");
    let _ = fs::remove_file(&dst2);
    fs::hard_link(&p2, &dst2).unwrap();
    fs::remove_file(&p2).unwrap();
    f2.set_len(0).unwrap();
    f2.seek(SeekFrom::Start(0)).unwrap();
    f2.write_all(b"pub const B: u32 = 2;\n").unwrap();
    drop(f2);
    assert_eq!(fs::read(&dst2).unwrap(), b"pub const B: u32 = 2;\n");

    // NamedTempFile::persist: rename over an existing file, open fd survives.
    let gen = out.join("gen.rs");
    fs::write(&gen, b"stale").unwrap();
    let (p3, mut f3) = create_excl(&tdir, ".tmp", &mut seed);
    let a = fs::read_to_string(&dst1).unwrap();
    let b = fs::read_to_string(&dst2).unwrap();
    let body = format!(
        "{a}{b}pub const C: u32 = 3;\nconst GEN: &str = \"tempfile ok: {} persisted, 0 leaked\";\n",
        A_COUNT
    );
    f3.write_all(body.as_bytes()).unwrap();
    fs::rename(&p3, &gen).unwrap();
    f3.write_all(b"// appended after persist\n").unwrap();
    drop(f3);
    assert!(fs::read_to_string(&gen).unwrap().ends_with("// appended after persist\n"));
    drop(f1);
    drop(anon);

    fs::remove_dir_all(&tdir).unwrap();
    let after = fs::read_dir(&tmp).unwrap().count();
    assert_eq!(before, after, "temp entries leaked in {tmp:?}");
}

const A_COUNT: u32 = 3;
