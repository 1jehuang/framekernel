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
use std::time::Instant;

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

fn log(tag: &str, s: &str) {
    let mut o = std::io::stdout().lock();
    let _ = writeln!(o, "[{tag}] {s}");
    let _ = o.flush();
}

fn run(tag: &str, samples: u32, name: &str, cwd: &str, argv: &[String]) {
    let mut ok: Vec<f64> = Vec::new();
    for i in 0..=samples {
        let _ = fs::remove_dir_all("/workspace");
        copy_tree(Path::new("/workspace.pristine"), Path::new("/workspace"))
            .expect("fresh workspace");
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
        let (rc, err) = match st {
            Ok(o) => (o.status.code().unwrap_or(128), o.stderr),
            Err(e) => (127, e.to_string().into_bytes()),
        };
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
    );
    if let Ok(argv) = fs::read_to_string("/workspace.pristine/std-rustc.argv") {
        let argv: Vec<String> = argv.split_whitespace().map(String::from).collect();
        run(&tag, samples, "std_link", "/", &argv);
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
    );
    let mut specs: Vec<_> = fs::read_dir("/workspace.pristine/acceptance.d")
        .map(|d| d.filter_map(|e| e.ok()).map(|e| e.path()).collect())
        .unwrap_or_default();
    specs.retain(|p| p.extension().is_some_and(|e| e == "run"));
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
        run(&tag, samples, &format!("scripted_{stem}"), &cwd, &argv);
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
