//! Git workspace acceptance: init, two commits, `git gc` (repack, pack-refs,
//! prune, reflog expire), `git fsck --strict`, and history readback through a
//! packed repo. Usage: git_accept GIT_BIN WORKDIR. Exits non-zero on failure.
use std::process::Command;

fn git(bin: &str, dir: &str, args: &[&str]) -> String {
    let out = Command::new(bin)
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_DATE", "1700000000 +0000")
        .env("GIT_COMMITTER_DATE", "1700000000 +0000")
        .output()
        .unwrap_or_else(|e| panic!("spawn git {args:?}: {e}"));
    assert!(
        out.status.success(),
        "git {args:?} failed: {} stdout={:?} stderr={:?}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn count_loose(objects: &std::path::Path) -> usize {
    let mut n = 0;
    for e in std::fs::read_dir(objects).expect("objects dir") {
        let e = e.unwrap();
        let name = e.file_name();
        let name = name.to_string_lossy();
        if name.len() == 2 && name.chars().all(|c| c.is_ascii_hexdigit()) {
            n += std::fs::read_dir(e.path()).unwrap().count();
        }
    }
    n
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (bin, dir) = (args[1].as_str(), args[2].as_str());
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).expect("workdir");
    git(bin, dir, &["init", "-q", "-b", "main"]);
    git(bin, dir, &["config", "user.name", "rk"]);
    git(bin, dir, &["config", "user.email", "rk@example.invalid"]);
    git(bin, dir, &["config", "gc.auto", "0"]);
    std::fs::create_dir_all(format!("{dir}/src")).unwrap();
    for i in 0..40 {
        std::fs::write(format!("{dir}/src/f{i}.rs"), format!("pub fn f{i}() -> u32 {{ {i} }}\n").repeat(20))
            .unwrap();
    }
    git(bin, dir, &["add", "-A"]);
    git(bin, dir, &["commit", "-q", "-m", "first"]);
    std::fs::write(format!("{dir}/src/f0.rs"), "pub fn f0() -> u32 { 100 }\n").unwrap();
    std::fs::remove_file(format!("{dir}/src/f39.rs")).unwrap();
    git(bin, dir, &["commit", "-q", "-am", "second"]);
    // An unreachable blob that gc --prune=now must delete.
    std::fs::write(format!("{dir}/junk"), "unreachable junk\n").unwrap();
    let junk = git(bin, dir, &["hash-object", "-w", "junk"]).trim().to_string();
    std::fs::remove_file(format!("{dir}/junk")).unwrap();
    let objects = std::path::Path::new(dir).join(".git/objects");
    assert!(count_loose(&objects) >= 48, "expected loose objects before gc");

    git(bin, dir, &["gc", "--prune=now", "--quiet"]);

    let loose = count_loose(&objects);
    assert_eq!(loose, 0, "loose objects survived gc: {loose}");
    let packs: Vec<_> = std::fs::read_dir(objects.join("pack"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(packs.iter().any(|p| p.ends_with(".pack")), "no pack: {packs:?}");
    assert!(packs.iter().any(|p| p.ends_with(".idx")), "no idx: {packs:?}");
    assert!(std::path::Path::new(dir).join(".git/packed-refs").exists(), "no packed-refs");
    git(bin, dir, &["fsck", "--strict", "--no-progress"]);
    let st = Command::new(bin)
        .args(["cat-file", "-e", &junk])
        .current_dir(dir)
        .status()
        .unwrap();
    assert!(!st.success(), "unreachable blob survived gc --prune=now");
    let log = git(bin, dir, &["log", "--format=%s"]);
    assert_eq!(log, "second\nfirst\n", "history after gc");
    let f0 = git(bin, dir, &["show", "HEAD~1:src/f0.rs"]);
    assert_eq!(f0.lines().count(), 20, "old blob from pack");
    let stat = git(bin, dir, &["diff", "--shortstat", "HEAD~1", "HEAD"]);
    assert!(stat.contains("2 files changed"), "diff after gc: {stat:?}");
    assert_eq!(git(bin, dir, &["status", "--porcelain"]), "", "clean tree");
    println!("git acceptance: commit + gc + fsck + packed history passed");
}
