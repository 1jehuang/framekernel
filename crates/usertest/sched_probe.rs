//! Process scheduler acceptance probe (ARCHITECTURE §5.3).
//!
//! 1. Bidirectional pipe ping-pong between two *processes*: parent and child
//!    each block on a read that only the other can satisfy, 2000 round trips.
//! 2. A CPU hog process that never blocks must not starve the ping-pong:
//!    with preemption, the round trips still finish (without it they hang).
//! 3. Futex wake: two threads hand a token back and forth through a
//!    Mutex+Condvar (FUTEX_WAIT/FUTEX_WAKE) 2000 times.
//! Prints `sched_probe pingpong=2000 hog_ok=1 futex=2000`.
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};

const ROUNDS: u32 = 2000;

fn echo_child() {
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let n: u32 = line.unwrap().trim().parse().unwrap();
        writeln!(out, "{}", n + 1).unwrap();
        out.flush().unwrap();
    }
}

fn hog() -> ! {
    let mut x = 1u64;
    loop {
        x = std::hint::black_box(x.wrapping_mul(6364136223846793005).wrapping_add(1));
    }
}

fn pingpong(exe: &str) -> u32 {
    let mut child = Command::new(exe)
        .arg("echo")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn echo child");
    let mut tx = child.stdin.take().unwrap();
    let mut rx = BufReader::new(child.stdout.take().unwrap());
    let mut n = 0u32;
    let mut line = String::new();
    for _ in 0..ROUNDS {
        writeln!(tx, "{n}").unwrap();
        tx.flush().unwrap();
        line.clear();
        rx.read_line(&mut line).unwrap();
        let got: u32 = line.trim().parse().unwrap();
        assert_eq!(got, n + 1);
        n = got;
    }
    drop(tx);
    assert!(child.wait().unwrap().success());
    n
}

fn futex_pingpong() -> u32 {
    let pair = Arc::new((Mutex::new((0u32, false)), Condvar::new()));
    let p2 = pair.clone();
    let t = std::thread::spawn(move || {
        let (m, cv) = &*p2;
        for _ in 0..ROUNDS {
            let mut g = cv.wait_while(m.lock().unwrap(), |s| !s.1).unwrap();
            g.0 += 1;
            g.1 = false;
            cv.notify_one();
        }
    });
    let (m, cv) = &*pair;
    for _ in 0..ROUNDS {
        let mut g = cv.wait_while(m.lock().unwrap(), |s| s.1).unwrap();
        g.1 = true;
        cv.notify_one();
    }
    t.join().unwrap();
    let g = cv.wait_while(m.lock().unwrap(), |s| s.1).unwrap();
    g.0
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("echo") => return echo_child(),
        Some("hog") => hog(),
        // K-d: an idle tenant (one task asleep 2 s, nothing else runnable).
        Some("idle") => return std::thread::sleep(std::time::Duration::from_secs(2)),
        _ => {}
    }
    let exe = &args[0];
    let pp = pingpong(exe);
    let mut h = Command::new(exe).arg("hog").spawn().expect("spawn hog");
    let under_hog = pingpong(exe);
    h.kill().unwrap();
    let _ = h.wait();
    let fx = futex_pingpong();
    println!(
        "sched_probe pingpong={pp} hog_ok={} futex={fx}",
        u8::from(under_hog == ROUNDS)
    );
}
