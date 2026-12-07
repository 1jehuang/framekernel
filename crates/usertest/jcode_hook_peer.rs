//! Companion to the unchanged strict fixture: keep another real worker
//! request outstanding while cancelling or timing out the target. No model credentials.
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn until(mut check: impl FnMut() -> bool, why: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !check() {
        assert!(Instant::now() < deadline, "{why}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn main() {
    let bin = std::env::args().nth(1).expect("worker binary");
    let base = std::env::args()
        .nth(2)
        .unwrap_or_else(|| "/workspace".into());
    exercise(&bin, &format!("{base}/hook-peers"), false);
    exercise(&bin, &format!("{base}/hook-timeout-peers"), true);
}

fn exercise(bin: &str, dir: &str, timeout: bool) {
    // Each scripted workload runs on a fresh filesystem fork.
    std::fs::create_dir(dir).expect("fresh peer fixture directory");
    let mut worker = Command::new(bin)
        .args(["server", "exec-worker"])
        .env("JCODE_NO_TELEMETRY", "1")
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut tx = worker.stdin.take().unwrap();
    let mut rx = BufReader::new(worker.stdout.take().unwrap());
    let path = Path::new(dir);
    for (id, ready, cmd) in [
        (41, "peer", "echo ready > peer; while ! test -f release; do sleep .05; done; echo independent-peer-ok"),
        (42, "target", "sleep 20 </dev/null >/dev/null 2>&1 & echo $$ $! > target; wait"),
    ] {
        let ms = if timeout && id == 42 { 1500 } else { 15000 };
        writeln!(tx, r#"{{"type":"run_hook","id":{id},"command":"{cmd}","working_dir":"{dir}","timeout_ms":{ms}}}"#).unwrap();
        tx.flush().unwrap();
        until(|| std::fs::metadata(path.join(ready)).is_ok_and(|m| m.len() > 0), "hook not ready");
    }
    let text = std::fs::read_to_string(path.join("target")).unwrap();
    let ids: Vec<i32> = text
        .split_whitespace()
        .map(|s| s.parse().unwrap())
        .collect();
    assert!(ids.len() == 2 && ids[0] != ids[1] && ids.iter().all(|&p| p > 0));
    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    let probe = |pid| {
        // SAFETY: signal zero is an existence probe of a validated positive PID.
        if unsafe { kill(pid, 0) } == 0 {
            None
        } else {
            std::io::Error::last_os_error().raw_os_error()
        }
    };
    assert!(ids.iter().all(|&p| probe(p).is_none()));
    if !timeout {
        writeln!(tx, r#"{{"type":"cancel","id":42}}"#).unwrap();
        tx.flush().unwrap();
    }
    until(
        || ids.iter().all(|&p| probe(p) == Some(3)),
        "target group not reaped",
    );
    let mut line = String::new();
    if timeout {
        assert!(rx.read_line(&mut line).unwrap() > 0);
        assert!(
            line.starts_with(r#"{"type":"hook_result","id":42,"#)
                && line.contains(r#""exit_code":124,"#)
                && line.contains(r#""timed_out":true"#),
            "wrong timeout response: {line}"
        );
        line.clear();
    }
    std::fs::write(path.join("release"), b"go").unwrap();
    assert!(rx.read_line(&mut line).unwrap() > 0);
    assert!(
        line.starts_with(r#"{"type":"hook_result","id":41,"#)
            && line.contains(r#""exit_code":0"#)
            && line.contains("independent-peer-ok"),
        "wrong peer response: {line}"
    );
    drop(tx);
    line.clear();
    assert_eq!(
        rx.read_line(&mut line).unwrap(),
        0,
        "unexpected late frame: {line}"
    );
    assert!(worker.wait().unwrap().success());
    if timeout {
        println!(
            "jcode exec-worker: overlapping peer hook completed after timed-out group was reaped"
        );
    } else {
        println!(
            "jcode exec-worker: overlapping peer hook completed after target group was reaped"
        );
    }
}
