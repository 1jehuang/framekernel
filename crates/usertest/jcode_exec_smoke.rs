//! Jcode execute acceptance: drive `jcode server exec-worker` over its stdio
//! JSON-lines protocol (no model credentials) through a real tool workflow:
//! write a file, run bash with a pipeline plus git and rg subprocesses, read
//! the file back, and edit it. Usage: jcode_exec_smoke JCODE_BIN WORKDIR
//! [BUILD_CMD...]: when JCODE_BIN is missing (fresh CoW sample), BUILD_CMD
//! runs first so the .run works standalone on the guest and on AL2023.
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (bin, dir) = (&args[1], &args[2]);
    std::fs::create_dir_all(dir).expect("workdir");
    if !std::path::Path::new(bin).exists() && args.len() > 3 {
        let st = Command::new(&args[3]).args(&args[4..]).status().expect("spawn build");
        assert!(st.success(), "build command failed: {st}");
    }
    let ver = Command::new(bin).arg("--version").output().expect("spawn jcode --version");
    assert!(
        ver.status.success(),
        "jcode --version failed: {} stdout={:?} stderr={:?}",
        ver.status,
        String::from_utf8_lossy(&ver.stdout),
        String::from_utf8_lossy(&ver.stderr)
    );
    let ver = String::from_utf8_lossy(&ver.stdout).trim().to_string();
    assert!(ver.starts_with("jcode"), "unexpected version output: {ver}");

    let mut child = Command::new(bin)
        .args(["server", "exec-worker"])
        .env("JCODE_NO_TELEMETRY", "1")
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn exec-worker");
    // Watchdog: a wedged worker is killed so the run fails with its syscall
    // accounting instead of hanging until the harness wall clock.
    let pid = child.id() as i32;
    let progress = std::path::Path::new(dir).join(".smoke-stage");
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(60));
        extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        let stage = std::fs::read_to_string(progress).unwrap_or_else(|_| "not recorded".into());
        eprintln!("jcode_exec_smoke: 60 s watchdog, last shell stage: {}", stage.trim());
        // SAFETY: plain libc kill(2) on our own child pid.
        unsafe { kill(pid, 9) };
    });
    let mut tx = child.stdin.take().unwrap();
    let mut rx = BufReader::new(child.stdout.take().unwrap());
    let file = format!("{dir}/a.txt");
    let mut id = 0;
    let mut call = |name: &str, input: String| -> String {
        id += 1;
        let frame = format!(
            "{{\"type\":\"call\",\"id\":{id},\"name\":\"{name}\",\"input\":{input},\"session_id\":\"smoke\",\"message_id\":\"m\",\"tool_call_id\":\"t{id}\",\"working_dir\":\"{}\"}}\n",
            esc(dir)
        );
        tx.write_all(frame.as_bytes()).expect("write frame");
        tx.flush().unwrap();
        let want = format!("\"type\":\"result\",\"id\":{id},");
        loop {
            let mut line = String::new();
            assert!(rx.read_line(&mut line).expect("read frame") > 0, "worker EOF waiting for {name} request {id}");
            if line.contains(&want) {
                assert!(line.contains("\"error\":null"), "{name} failed: {line}");
                return line;
            }
        }
    };
    call(
        "write",
        format!("{{\"file_path\":\"{}\",\"content\":\"hello guest\\n\"}}", esc(&file)),
    );
    let sh = "echo init > .smoke-stage && git init -q && echo add > .smoke-stage && git add a.txt && echo commit > .smoke-stage && git -c user.name=t -c user.email=t@t commit -qm init \
              && echo log > .smoke-stage && echo commits=$(git log --oneline | wc -l) && echo search > .smoke-stage && echo rg=$(rg -c hello a.txt) \
              && echo count > .smoke-stage && echo bytes=$(cat a.txt | wc -c) && echo done > .smoke-stage";
    let out = call(
        "bash",
        format!("{{\"command\":\"{}\",\"intent\":\"smoke\"}}", esc(sh)),
    );
    for want in ["commits=1", "rg=1", "bytes=12"] {
        assert!(out.contains(want), "bash output missing {want}: {out}");
    }
    call(
        "edit",
        format!(
            "{{\"file_path\":\"{}\",\"old_string\":\"guest\",\"new_string\":\"kernel\"}}",
            esc(&file)
        ),
    );
    let out = call("read", format!("{{\"file_path\":\"{}\"}}", esc(&file)));
    assert!(out.contains("hello kernel"), "read after edit: {out}");
    let patch = "*** Begin Patch\n*** Add File: patched.txt\n+framekernel-worker-marker\n*** End Patch";
    call("apply_patch", format!("{{\"patch_text\":\"{}\"}}", esc(patch)));
    let out = call("agentgrep", format!(
        "{{\"mode\":\"grep\",\"path\":\"{}\",\"query\":\"framekernel-worker-marker\"}}", esc(dir)
    ));
    assert!(out.contains("patched.txt"), "search did not find the patched file: {out}");
    // Queue both calls before reading either reply. Each result must carry
    // its own ID and file contents, independent of completion order.
    let pending = [(id + 1, file, "hello kernel"),
                   (id + 2, format!("{dir}/patched.txt"), "framekernel-worker-marker")];
    for (rid, path, _) in &pending {
        writeln!(tx, "{{\"type\":\"call\",\"id\":{rid},\"name\":\"read\",\"input\":{{\"file_path\":\"{}\"}},\"session_id\":\"smoke\",\"message_id\":\"m\",\"tool_call_id\":\"t{rid}\",\"working_dir\":\"{}\"}}", esc(path), esc(dir)).unwrap();
    }
    tx.flush().unwrap();
    let mut seen = [false; 2];
    while seen != [true; 2] {
        let mut line = String::new();
        assert!(rx.read_line(&mut line).unwrap() > 0, "EOF with outstanding reads");
        for (i, (rid, _, marker)) in pending.iter().enumerate() {
            if line.contains(&format!("\"type\":\"result\",\"id\":{rid},")) {
                assert!(!seen[i] && line.contains("\"error\":null") && line.contains(marker),
                        "duplicate, failed or misrouted read {rid}: {line}");
                seen[i] = true;
            }
        }
    }
    println!("jcode exec-worker: two outstanding reads matched their request IDs");
    drop(tx);
    let status = child.wait().expect("wait exec-worker");
    assert!(status.success(), "exec-worker exit {status}");
    println!("jcode exec-worker smoke: PASS ({ver})");
}
