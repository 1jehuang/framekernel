//! Shared in-guest timing loop for the non-rust-kernel baselines (gVisor,
//! Firecracker). Static musl binary, no dependencies; built with
//! `rustc --target x86_64-unknown-linux-musl -O`.
//!
//! Matches aws-linux-baseline.sh exactly: the same fixed workloads
//! (rustc_version, std_link, cargo_build) plus every
//! /workspace/acceptance.d/NAME.run (cwd on line 1, one argv token per line),
//! the same env, 1 warm-up + SAMPLES timed runs, and a fresh copy of the
//! pristine /workspace before every sample (outside the timed region).
//! Timing covers spawn -> exit of the tool only.
//!
//! usage: rk-bench-runner TAG SAMPLES [--init]
//!   --init: run as PID 1 (Firecracker): mount /proc, /dev, reset the VM at end.
use std::fs;
use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Per-workload hard timeout (`--timeout=SECS`, default 1800). A separate
/// watchdog PROCESS (this binary re-run with `--watchdog`) checks once a second
/// for STATE, which the runner writes (a sample generation number) before t0
/// and removes after the sample ends. It never needs waking: an in-runner
/// thread (+10 us/sample) and a pipe wake-up at t0 (+5.7 us) both showed up in
/// an n=800 A/A, a plain file write does not. If one generation stays current
/// past the limit, it creates FIRED and SIGKILLs every other process in the
/// sandbox/VM (only the runner is legitimate), so the hung sample returns, is
/// logged TIMEOUT, and the workload is abandoned. Nothing is added inside the
/// timed spawn..exit window.
const STATE: &str = "/dev/.rk-wd-state";
const FIRED: &str = "/dev/.rk-wd-fired";

extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
    fn getpid() -> i32;
    fn getppid() -> i32;
}

fn watchdog_main(limit: Duration) -> ! {
    // SAFETY: getpid/getppid have no preconditions.
    let (me, parent) = unsafe { (getpid(), getppid()) };
    let (mut seen, mut since) = (String::new(), Instant::now());
    loop {
        std::thread::sleep(Duration::from_secs(1));
        // SAFETY: getppid has no preconditions. Exit once the runner is gone.
        if unsafe { getppid() } != parent {
            std::process::exit(0);
        }
        let cur = fs::read_to_string(STATE).unwrap_or_default();
        if cur.is_empty() || cur != seen {
            (seen, since) = (cur, Instant::now());
            continue;
        }
        if since.elapsed() >= limit {
            let _ = fs::write(FIRED, b"1");
            for e in fs::read_dir("/proc").into_iter().flatten().flatten() {
                let Ok(pid) = e.file_name().to_string_lossy().parse::<i32>() else { continue };
                if pid != me && pid != parent && pid != 1 {
                    // SAFETY: kill(2) with a concrete pid and SIGKILL; worst case ESRCH.
                    unsafe { kill(pid, 9) };
                }
            }
            since = Instant::now(); // re-arm until the runner moves on
        }
    }
}

static GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn wd(b: u8) {
    if b == b'S' {
        let _ = fs::remove_file(FIRED);
        let g = GEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let _ = fs::write(STATE, g.to_string());
    } else {
        let _ = fs::remove_file(STATE);
    }
}

fn fired() -> bool {
    Path::new(FIRED).exists()
}

extern "C" {
    fn mount(src: *const u8, tgt: *const u8, fs: *const u8, flags: u64, data: *const u8) -> i32;
    fn reboot(cmd: i32) -> i32;
    fn sync();
}

const ENV: &[(&str, &str)] = &[
    ("LD_LIBRARY_PATH", "/usr/lib"),
    ("HOME", "/workspace"),
    ("PATH", "/bin"),
    ("TMPDIR", "/workspace"),
    ("CARGO_HOME", "/workspace/cargo-home"),
    ("RUSTC", "/bin/rustc"),
];

fn copy_tree(src: &Path, dst: &Path) -> std::io::Result<()> {
    let md = fs::symlink_metadata(src)?;
    if md.file_type().is_symlink() {
        symlink(fs::read_link(src)?, dst)
    } else if md.is_dir() {
        fs::create_dir(dst)?;
        fs::set_permissions(dst, md.permissions())?;
        for e in fs::read_dir(src)? {
            let e = e?;
            copy_tree(&e.path(), &dst.join(e.file_name()))?;
        }
        Ok(())
    } else {
        fs::copy(src, dst).map(|_| ())
    }
}

fn run_raw(tag: &str, p: &Path) {
    let text = fs::read_to_string(p).unwrap_or_default();
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let cwd = lines.next().unwrap_or("/").to_string();
    let argv: Vec<&str> = lines.collect();
    let stem = p.file_stem().unwrap().to_string_lossy();
    if argv.is_empty() {
        return;
    }
    let _ = fs::remove_dir_all("/workspace");
    copy_tree(Path::new("/workspace.pristine"), Path::new("/workspace")).expect("fresh workspace");
    wd(b'S');
    let out = Command::new(argv[0])
        .args(&argv[1..])
        .current_dir(&cwd)
        .env_clear()
        .envs(ENV.iter().copied())
        .stdin(Stdio::null())
        .output();
    wd(b'E');
    if fired() {
        log(tag, &format!("raw_{stem} rc=124 TIMEOUT"));
        return;
    }
    match out
    {
        Ok(o) => {
            for l in String::from_utf8_lossy(&o.stdout).lines() {
                log(tag, l);
            }
            log(
                tag,
                &format!("raw_{stem} rc={}", o.status.code().unwrap_or(128)),
            );
        }
        Err(e) => log(tag, &format!("raw_{stem} rc=127 {}: {e} (cwd {cwd})", argv[0])),
    }
}

fn log(tag: &str, s: &str) {
    let mut o = std::io::stdout().lock();
    let _ = writeln!(o, "[{tag}] {s}");
    let _ = o.flush();
}

/// Post-sample output check, outside the timed region. Mirrors the guest:
/// optionally run a built executable, then require byte-equal files.
struct Check {
    exec: Option<(&'static str, &'static str)>, // (program, cwd)
    actual: String,
    expected: String,
}

fn verify(c: &Check) -> Result<(), String> {
    if let Some((prog, cwd)) = c.exec {
        let st = Command::new(prog)
            .current_dir(cwd)
            .env_clear()
            .envs(ENV.iter().copied())
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("{prog}: {e}"))?;
        if !st.status.success() {
            return Err(format!("{prog} exited {:?}", st.status.code()));
        }
    }
    let a = fs::read(&c.actual).map_err(|e| format!("{}: {e}", c.actual))?;
    let e = fs::read(&c.expected).map_err(|e| format!("{}: {e}", c.expected))?;
    if a == e {
        Ok(())
    } else {
        Err(format!("{} != {}", c.actual, c.expected))
    }
}

fn run(tag: &str, samples: u32, name: &str, cwd: &str, argv: &[String], check: Option<Check>) {
    let mut ok: Vec<f64> = Vec::new();
    for i in 0..=samples {
        let _ = fs::remove_dir_all("/workspace");
        copy_tree(Path::new("/workspace.pristine"), Path::new("/workspace"))
            .expect("fresh workspace");
        wd(b'S');
        let t0 = Instant::now();
        let st = Command::new(&argv[0])
            .args(&argv[1..])
            .current_dir(cwd)
            .env_clear()
            .envs(ENV.iter().copied())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output();
        let ns = t0.elapsed().as_nanos();
        wd(b'E');
        let (mut rc, mut err) = match st {
            Ok(o) => (o.status.code().unwrap_or(128), o.stderr),
            Err(e) => (127, e.to_string().into_bytes()),
        };
        if fired() {
            log(tag, &format!("{name} sample={i} rc=124 TIMEOUT ns={ns}"));
            log(tag, &format!("[bench-summary] {name} n=0 TIMEOUT"));
            return;
        }
        if rc == 0 {
            if let Some(c) = &check {
                if let Err(m) = verify(c) {
                    rc = 200; // check failure: not counted as a good sample
                    err = format!("check failed: {m}").into_bytes();
                }
            }
        }
        if i == 0 {
            log(tag, &format!("{name} warmup rc={rc} ns={ns}"));
        } else {
            log(tag, &format!("{name} sample={i} rc={rc} ns={ns}"));
            if rc == 0 {
                ok.push(ns as f64 / 1e6);
            }
        }
        if rc != 0 {
            log(tag, &String::from_utf8_lossy(&err[..err.len().min(400)]));
        }
    }
    ok.sort_by(|a, b| a.total_cmp(b));
    if ok.is_empty() {
        log(tag, &format!("[bench-summary] {name} n=0 FAILED"));
    } else {
        let n = ok.len();
        let med = if n % 2 == 1 {
            ok[n / 2]
        } else {
            (ok[n / 2 - 1] + ok[n / 2]) / 2.0
        };
        log(
            tag,
            &format!(
                "[bench-summary] {name} n={n} med={med:.1} min={:.1} max={:.1} ms",
                ok[0],
                ok[n - 1]
            ),
        );
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let tag = a.get(1).cloned().unwrap_or_else(|| "baseline-bench".into());
    let samples: u32 = a.get(2).and_then(|s| s.parse().ok()).unwrap_or(7);
    let init = a.iter().any(|s| s == "--init");
    let limit = a
        .iter()
        .find_map(|s| s.strip_prefix("--timeout=")?.parse().ok())
        .unwrap_or(1800u64);
    if a.iter().any(|s| s == "--watchdog") {
        watchdog_main(Duration::from_secs(limit));
    }
    if init {
        // SAFETY: musl mount(2) with static NUL-terminated strings, flags 0, no data.
        unsafe {
            mount(
                b"proc\0".as_ptr(),
                b"/proc\0".as_ptr(),
                b"proc\0".as_ptr(),
                0,
                core::ptr::null(),
            );
            mount(
                b"devtmpfs\0".as_ptr(),
                b"/dev\0".as_ptr(),
                b"devtmpfs\0".as_ptr(),
                0,
                core::ptr::null(),
            );
        }
    }
    // Watchdog after /proc is mounted (it scans /proc to kill hung work).
    if Command::new(&a[0])
        .args(["x", "0", "--watchdog", &format!("--timeout={limit}")])
        .stdin(Stdio::null())
        .spawn()
        .is_err()
    {
        log(&tag, "WARN watchdog spawn failed; no per-workload timeout");
    }
    let cpus = fs::read_to_string("/proc/cpuinfo")
        .map(|s| s.matches("processor").count())
        .unwrap_or(0);
    let kernel = fs::read_to_string("/proc/version").unwrap_or_default();
    log(
        &tag,
        &format!("boot ok cpus={cpus} kernel={}", kernel.trim()),
    );
    if !Path::new("/workspace.pristine").exists() {
        fs::rename("/workspace", "/workspace.pristine").expect("stash pristine workspace");
    }
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    run(
        &tag,
        samples,
        "rustc_version",
        "/",
        &s(&["/bin/rustc", "--version"]),
        None,
    );
    if let Ok(argv) = fs::read_to_string("/workspace.pristine/std-rustc.argv") {
        let argv: Vec<String> = argv.split_whitespace().map(String::from).collect();
        let chk = Check {
            exec: Some(("/workspace/std_app", "/")),
            actual: "/workspace/std-result.txt".into(),
            expected: "/workspace/std-result.expected".into(),
        };
        run(&tag, samples, "std_link", "/", &argv, Some(chk));
    }
    run(
        &tag,
        samples,
        "cargo_build",
        "/workspace/cargo-fixture",
        &s(&[
            "/bin/cargo",
            "build",
            "--offline",
            "--locked",
            "--jobs",
            "1",
            "--package",
            "cargo-fixture",
        ]),
        Some(Check {
            exec: Some((
                "/workspace/cargo-target/debug/cargo-fixture",
                "/workspace/cargo-fixture",
            )),
            actual: "/workspace/cargo-result.txt".into(),
            expected: "/workspace/cargo-result.expected".into(),
        }),
    );
    let mut specs: Vec<_> = fs::read_dir("/workspace.pristine/acceptance.d")
        .map(|d| d.filter_map(|e| e.ok()).map(|e| e.path()).collect())
        .unwrap_or_default();
    specs.retain(|p| p.extension().is_some_and(|e| e == "run"));
    // NAME.once + NAME.raw: a self-sampling bench (fork_rss) run ONCE, its
    // stdout passed through tagged (the same static binary the guest runs).
    let raw: Vec<_> = specs
        .iter()
        .filter(|p| p.with_extension("raw").exists())
        .cloned()
        .collect();
    // NAME.once: rk-internal sampled bench (snap_bench rk); its matched
    // comparison runs on the host (scripts/snap-bench-host.py), not here.
    specs.retain(|p| !p.with_extension("once").exists());
    // NAME.rkonly: rk-guest-only acceptance (e.g. orphan_teardown leaves
    // blocked survivors only rk's session teardown reaps); not a baseline row.
    specs.retain(|p| {
        let skip = p.with_extension("rkonly").exists();
        if skip {
            let s = p.file_stem().unwrap().to_string_lossy();
            log(&tag, &format!("[bench-summary] scripted_{s} n=0 SKIPPED rk-only"));
        }
        !skip
    });
    specs.sort();
    for p in specs {
        let text = fs::read_to_string(&p).unwrap_or_default();
        let mut lines = text.lines().filter(|l| !l.trim().is_empty());
        let cwd = lines.next().unwrap_or("/").trim().to_string();
        let argv: Vec<String> = lines.map(|l| l.trim().to_string()).collect();
        if argv.is_empty() {
            continue;
        }
        let stem = p.file_stem().unwrap().to_string_lossy();
        let chk = fs::read_to_string(p.with_extension("check"))
            .ok()
            .and_then(|c| {
                let mut l = c.lines().map(str::trim).filter(|l| !l.is_empty());
                Some(Check {
                    exec: None,
                    actual: l.next()?.into(),
                    expected: l.next()?.into(),
                })
            });
        let has = if chk.is_some() { "checked" } else { "rc-only" };
        log(&tag, &format!("scripted_{stem} verify={has}"));
        run(&tag, samples, &format!("scripted_{stem}"), &cwd, &argv, chk);
    }
    for p in raw {
        run_raw(&tag, &p);
    }
    log(&tag, "done");
    if init {
        // SAFETY: sync(2)/reboot(2) take no pointers; PID 1 powers the VM off.
        unsafe {
            sync();
            reboot(0x01234567); // LINUX_REBOOT_CMD_RESTART: Firecracker exits on guest reset (reboot=k)
        }
    }
}
