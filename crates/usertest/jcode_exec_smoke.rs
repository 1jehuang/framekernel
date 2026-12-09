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

    // Seed immutable inputs before launching the worker, not through a
    // concurrent producer with a separate file description or VFS view.
    let seed_batch = |verify: bool| {
        for i in 0..BATCH {
            let path = format!("{dir}/read-batch-{i:02}");
            let marker = format!("batch-content-{i:02}-end");
            std::fs::write(&path, &marker).expect("seed batch fixture");
            if verify { assert_eq!(std::fs::read_to_string(path).unwrap(), marker); }
        }
    };
    let late_seed = std::env::var_os("JCODE_SMOKE_LATE_SEED").is_some();
    if !late_seed { seed_batch(true); }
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
    let rpc = std::sync::Arc::new(std::sync::Mutex::new((0, "none", "not started")));
    let watchdog_rpc = rpc.clone();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(60));
        extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        let stage = std::fs::read_to_string(progress).unwrap_or_else(|_| "not recorded".into());
        eprintln!("jcode_exec_smoke: 60 s watchdog, last shell stage: {}", stage.trim());
        if let Ok(last) = watchdog_rpc.try_lock() {
            eprintln!("jcode_exec_smoke: last synchronous RPC id={} tool={} phase={}", last.0, last.1, last.2);
        }
        // SAFETY: plain libc kill(2) on our own child pid.
        unsafe { kill(pid, 9) };
    });
    let mut tx = child.stdin.take().unwrap();
    let mut rx = BufReader::new(child.stdout.take().unwrap());
    let file = format!("{dir}/a.txt");
    let mut id = 0;
    let mut call = |name: &'static str, input: String| -> String {
        id += 1;
        let frame = format!(
            "{{\"type\":\"call\",\"id\":{id},\"name\":\"{name}\",\"input\":{input},\"session_id\":\"smoke\",\"message_id\":\"m\",\"tool_call_id\":\"t{id}\",\"working_dir\":\"{}\"}}\n",
            esc(dir)
        );
        *rpc.lock().unwrap() = (id, name, "sending");
        tx.write_all(frame.as_bytes()).unwrap_or_else(|e| panic!("write {name} request {id}: {e}"));
        tx.flush().unwrap();
        *rpc.lock().unwrap() = (id, name, "waiting for result");
        let want = format!("\"type\":\"result\",\"id\":{id},");
        loop {
            let mut line = String::new();
            assert!(rx.read_line(&mut line).expect("read frame") > 0, "worker EOF waiting for {name} request {id}");
            if line.contains(&want) {
                assert!(line.contains("\"error\":null"), "{name} failed: {line}");
                *rpc.lock().unwrap() = (id, name, "matched result");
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
    if std::env::var("JCODE_SMOKE_NODE").as_deref() == Ok("1") {
        let node = r#"/bin/node --jitless -e 'const fs = require("node:fs/promises"); fs.readFile("a.txt", "utf8").then(s => fs.writeFile("node-result.txt", process.versions.node + ":" + s.toUpperCase())).then(() => console.log("async-file-ok"))'"#;
        let out = call("bash", format!("{{\"command\":\"{}\",\"intent\":\"Node async filesystem\"}}", esc(node)));
        assert!(out.contains("async-file-ok"), "Node probe failed: {out}");
        let out = call("read", format!("{{\"file_path\":\"{}\"}}", esc(&format!("{dir}/node-result.txt"))));
        assert!(out.contains(":HELLO GUEST"), "independent read of Node output failed: {out}");
        println!("jcode exec-worker: Node --jitless async filesystem and independent read passed");
    }
    // Use the worker to create and launch the probe, not a host-side pipe.
    call("write", format!("{{\"file_path\":\"{}\",\"content\":\"{}\"}}",
        esc(&format!("{dir}/mcp-probe.sh")), esc(include_str!("jcode_mcp_probe.sh"))));
    let out = call("bash", r#"{"command":"/bin/bash mcp-probe.sh","intent":"stdio exchange"}"#.into());
    assert!(out.contains("mcp-stdio-exchange-ok"), "MCP probe failed: {out}");
    call(
        "edit",
        format!(
            "{{\"file_path\":\"{}\",\"old_string\":\"guest\",\"new_string\":\"kernel\"}}",
            esc(&file)
        ),
    );
    let out = call("read", format!("{{\"file_path\":\"{}\"}}", esc(&file)));
    assert!(out.contains("hello kernel"), "read after edit: {out}");
    println!("jcode exec-worker: bash-launched MCP stdio exchange and EOF passed, peer edit/read succeeded");
    let patch = "*** Begin Patch\n*** Add File: patched.txt\n+framekernel-worker-marker\n*** End Patch";
    call("apply_patch", format!("{{\"patch_text\":\"{}\"}}", esc(patch)));
    let out = call("agentgrep", format!(
        "{{\"mode\":\"grep\",\"path\":\"{}\",\"query\":\"framekernel-worker-marker\"}}", esc(dir)
    ));
    assert!(out.contains("patched.txt"), "search did not find the patched file: {out}");
    // Submit a complete 16-call batch before consuming replies. Every path
    // and payload is distinct, so matching IDs alone is not sufficient.
    const BATCH: usize = 16;
    // Do not let a parent-side read flush the final pending write.
    if late_seed { seed_batch(false); }
    let pending: Vec<_> = (0..BATCH).map(|i| {
        let path = format!("{dir}/read-batch-{i:02}");
        let marker = format!("batch-content-{i:02}-end");
        (id + 1 + i, path, marker)
    }).collect();
    for (rid, path, _) in &pending {
        writeln!(tx, "{{\"type\":\"call\",\"id\":{rid},\"name\":\"read\",\"input\":{{\"file_path\":\"{}\"}},\"session_id\":\"smoke\",\"message_id\":\"m\",\"tool_call_id\":\"t{rid}\",\"working_dir\":\"{}\"}}", esc(path), esc(dir)).unwrap();
    }
    tx.flush().unwrap();
    let mut seen = [false; BATCH];
    while seen != [true; BATCH] {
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
    println!("jcode exec-worker: 16 outstanding reads matched their request IDs");
    // Opt-in until the real worker provides process-tree cancellation.
    let check_tree = std::env::var("JCODE_SMOKE_DESCENDANTS").as_deref() == Ok("1");
    for descendant in [false, true] {
        if descendant && !check_tree { break; }
        // Cancel has no acknowledgement. Observe both the shell and its child alive.
        // Bound the child lifetime even if cancellation only kills the shell.
        // Follow up on the same worker, so EOF/restart cannot masquerade as cancel.
        let cancel = id + BATCH + 1 + if descendant { 2 } else { 0 };
        let follow = cancel + 1;
        let ready = std::path::Path::new(dir).join(".cancel-pid");
        match std::fs::remove_file(&ready) {
            Ok(()) => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => panic!("clear hook readiness: {e}"),
        }
        let command = if descendant { "sleep 20 </dev/null >/dev/null 2>&1 & kid=$!; echo $$ $kid > .cancel-pid; wait" } else { "echo $$ 0 > .cancel-pid && while :; do :; done" };
        writeln!(tx, "{{\"type\":\"run_hook\",\"id\":{cancel},\"command\":\"{command}\",\"working_dir\":\"{}\",\"timeout_ms\":30000}}", esc(dir)).unwrap();
        tx.flush().unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let (pid, kid) = loop {
            if let Ok(text) = std::fs::read_to_string(&ready) {
                let mut fields = text.split_whitespace().map(str::parse::<i32>);
                if let (Some(Ok(pid)), Some(Ok(kid)), None) = (fields.next(), fields.next(), fields.next()) {
                    assert!(pid > 0 && (!descendant || kid > 0) && pid != kid);
                    break (pid, kid);
                }
            }
            assert!(std::time::Instant::now() < deadline, "hook never started");
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        extern "C" { fn kill(pid: i32, sig: i32) -> i32; }
        // SAFETY: signal zero queries existence without signalling the process.
        let probe = |p| unsafe { kill(p, 0) };
        assert_eq!(probe(pid), 0, "hook must be live before cancel");
        if descendant { assert_eq!(probe(kid), 0, "descendant must be live before cancel"); }
        writeln!(tx, "{{\"type\":\"cancel\",\"id\":{cancel}}}").unwrap();
        writeln!(tx, "{{\"type\":\"run_hook\",\"id\":{follow},\"command\":\"echo cancel-followup-ok\",\"working_dir\":\"{}\",\"timeout_ms\":5000}}", esc(dir)).unwrap();
        tx.flush().unwrap();
        let mut reply = String::new();
        assert!(rx.read_line(&mut reply).unwrap() > 0, "EOF after cancel");
        assert!(reply.starts_with(&format!("{{\"type\":\"hook_result\",\"id\":{follow},"))
            && reply.contains("\"exit_code\":0") && reply.contains("cancel-followup-ok"),
            "misrouted or failed follow-up: {reply}");
        while probe(pid) == 0 {
            assert!(std::time::Instant::now() < deadline, "cancelled hook {pid} remains live or unreaped");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(3), "expected ESRCH");
        assert!(std::time::Instant::now() < deadline, "cancel/follow-up exceeded 5 s");
        if descendant {
            while probe(kid) == 0 {
                assert!(std::time::Instant::now() < deadline, "cancelled hook descendant {kid} remains live or unreaped after shell cleanup");
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(3), "expected descendant ESRCH");
            println!("jcode exec-worker: cancelled hook descendant disappeared");
        }
    }
    drop(tx);
    let mut extra = String::new();
    assert_eq!(rx.read_line(&mut extra).unwrap(), 0, "unexpected late frame: {extra}");
    println!("jcode exec-worker: in-flight hook cancelled and reaped, follow-up ID matched");
    let status = child.wait().expect("wait exec-worker");
    assert!(status.success(), "exec-worker exit {status}");
    println!("jcode exec-worker smoke: PASS ({ver})");
}
