//! Rootfs-driven guest workload acceptance (`/workspace/acceptance.d`).
//!
//! Each `NAME.run` file holds a working directory on its first line and the
//! argv (one argument per line, argv[0] = absolute executable path) after it.
//! An optional `NAME.check` holds two paths: an output file the workload must
//! write and the file whose bytes it must equal. Workloads run in sorted
//! order, each on a fresh CoW fork of the rootfs, so new workloads (Cargo
//! test, vendored registries, justrust builds) need only rootfs staging, not
//! kernel edits. Every run prints a `[workload]` cycle line, and passing
//! workloads print `[rust-kernel] scripted acceptance NAME passed`.

#[cfg(any(target_os = "uefi", target_os = "none"))]
use crate::vfs::CowVfs;
#[cfg(any(target_os = "uefi", target_os = "none"))]
use alloc::string::String;
use alloc::vec::Vec;
#[cfg(any(target_os = "uefi", target_os = "none"))]
use hal::kprintln;

#[cfg(any(target_os = "uefi", target_os = "none"))]
const DIR: &str = "/workspace/acceptance.d";

/// Parse a `.run` file into `(cwd, argv)`. Blank trailing lines are ignored.
#[cfg_attr(not(any(target_os = "uefi", target_os = "none")), allow(dead_code))]
pub fn parse_run(text: &str) -> Option<(&str, Vec<&str>)> {
    let mut lines = text.lines().filter(|l| !l.is_empty());
    let cwd = lines.next()?;
    let argv: Vec<&str> = lines.collect();
    if !cwd.starts_with('/') || argv.first().is_none_or(|a| !a.starts_with('/')) {
        return None;
    }
    Some((cwd, argv))
}

/// Run every scripted workload. Returns the number that passed; panics (fails
/// the boot acceptance) on any malformed spec, non-zero exit or output mismatch.
#[cfg(any(target_os = "uefi", target_os = "none"))]
pub fn run_all(base: &mut CowVfs, repeats: usize) -> usize {
    let Ok(mut names) = base.list_dir("/", DIR) else {
        return 0;
    };
    names.retain(|n| n.ends_with(".run"));
    // The QEMU jcode-workload boot builds and executes Jcode once in lib.rs;
    // the multi-hour 6x-jcode-* specs are sampled only on metal.
    if cfg!(feature = "jcode-workload") && !cfg!(feature = "jcode-bench") {
        let source = base
            .stat_node("/", "/workspace/j/source/Cargo.toml")
            .is_some();
        names.retain(|n| !n.contains("-jcode-") && !(source && n == "62-jexec-peer.run"));
    }
    names.sort();
    let mut passed = 0;
    for (i, name) in names.iter().enumerate() {
        let stem = &name[..name.len() - 4];
        let spec = base
            .read_file("/", &alloc::format!("{DIR}/{name}"))
            .expect("acceptance.d spec readable");
        let text = String::from_utf8(spec.to_vec()).expect("UTF-8 workload spec");
        let (cwd, argv) = parse_run(&text).expect("malformed acceptance.d spec");
        let pid = 200 + i as i64;
        // Labels the following `[workload]` lines so metal runs can be
        // matched to aws-linux-baseline.sh's scripted_<stem> samples.
        kprintln!(
            "[workload-bench] scripted_{} begin samples={}",
            stem,
            repeats + 1
        );
        crate::stats::set_summary_label(Some(stem));
        // `NAME.once`: the workload samples internally (e.g. snap_bench), so
        // bench repeats would only multiply its wall time.
        let once = base
            .read_file("/", &alloc::format!("{DIR}/{stem}.once"))
            .is_ok();
        for _ in 0..if once { 0 } else { repeats } {
            let (_, st) = crate::bench_sample(|| {
                crate::run_build_fixture_in(base.fork(), pid, argv[0], &argv, cwd)
            });
            assert_eq!(st, 0, "scripted workload bench sample failed");
        }
        let (done, status) = crate::run_build_fixture_in(base.fork(), pid, argv[0], &argv, cwd);
        crate::stats::set_summary_label(None);
        assert_eq!(status, 0, "scripted workload {stem} exited non-zero");
        if let Ok(check) = base.read_file("/", &alloc::format!("{DIR}/{stem}.check")) {
            let check = String::from_utf8(check.to_vec()).expect("UTF-8 check spec");
            let mut paths = check.lines().filter(|l| !l.is_empty());
            let (actual, expected) = (paths.next().unwrap(), paths.next().unwrap());
            let a = done
                .vfs
                .read_file("/", actual)
                .expect("workload output missing");
            let e = done
                .vfs
                .read_file("/", expected)
                .expect("expected output missing");
            assert_eq!(&*a, &*e, "scripted workload {stem} output mismatch");
        }
        kprintln!("[rust-kernel] scripted acceptance {} passed", stem);
        passed += 1;
    }
    passed
}

#[cfg(test)]
mod tests {
    use super::parse_run;

    #[test]
    fn parses_cwd_and_argv() {
        let (cwd, argv) = parse_run("/w\n/bin/cargo\ntest\n--offline\n\n").unwrap();
        assert_eq!(cwd, "/w");
        assert_eq!(argv, ["/bin/cargo", "test", "--offline"]);
    }

    #[test]
    fn rejects_relative_or_empty() {
        assert!(parse_run("").is_none());
        assert!(parse_run("w\n/bin/x\n").is_none());
        assert!(parse_run("/w\nbin/x\n").is_none());
        assert!(parse_run("/w\n").is_none());
    }
}
