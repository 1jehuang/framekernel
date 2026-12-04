//! Process scheduler acceptance probe (ARCHITECTURE §5.3).
//!
//! 1. Bidirectional pipe ping-pong between two *processes*: parent and child
//!    each block on a read that only the other can satisfy, 2000 round trips.
//! 2. A CPU hog process that never blocks must not starve the ping-pong:
//!    with preemption, the round trips still finish (without it they hang).
//! 3. Futex wake: two threads hand a token back and forth through a
//!    Mutex+Condvar (FUTEX_WAIT/FUTEX_WAKE) 2000 times.
//! Prints `sched_probe pingpong=2000 hog_ok=1 futex=2000`.
//! 4. `xwake` (SMP): a child process on an AP `FUTEX_WAKE`s the BSP-pinned
//!    root, which waits on a shared word while the BSP halts in tickless idle
//!    with no timer armed; the child then spins without syscalls. Without
//!    the enqueue kick the root only wakes when the child's CPU next
//!    schedules. Prints `sched_probe xwake rounds=R median_us=M max_us=X`
//!    and fails if the median wake latency reaches 2 ms.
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

unsafe fn sys(n: usize, a: [usize; 6]) -> isize {
    let r: isize;
    // SAFETY: raw Linux x86_64 syscall; the caller passes valid arguments.
    unsafe {
        std::arch::asm!("syscall", inlateout("rax") n as isize => r,
            in("rdi") a[0], in("rsi") a[1], in("rdx") a[2], in("r10") a[3],
            in("r8") a[4], in("r9") a[5], lateout("rcx") _, lateout("r11") _,
            options(nostack));
    }
    r
}

fn mono_ns() -> u64 {
    let mut ts = [0i64; 2];
    // SAFETY: clock_gettime(CLOCK_MONOTONIC, &ts).
    unsafe { sys(228, [1, ts.as_mut_ptr() as usize, 0, 0, 0, 0]) };
    ts[0] as u64 * 1_000_000_000 + ts[1] as u64
}

fn xwake() -> ! {
    use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst};
    const ROUNDS: usize = 9;
    // SAFETY: mmap(NULL, 4096, RW, MAP_SHARED|MAP_ANONYMOUS, -1, 0).
    let p = unsafe { sys(9, [0, 4096, 3, 0x21, usize::MAX, 0]) };
    assert!(p > 0, "mmap shared: {p}");
    // SAFETY: fresh page-aligned shared mapping, only accessed atomically.
    let word = unsafe { &*(p as *const AtomicU32) };
    let ready = unsafe { &*((p + 8) as *const AtomicU32) };
    let stamp = unsafe { &*((p + 16) as *const AtomicU64) };
    let mut lat = Vec::new();
    for _ in 0..ROUNDS {
        word.store(0, SeqCst);
        ready.store(0, SeqCst);
        // SAFETY: fork; the child only touches the shared page and raw syscalls.
        let pid = unsafe { sys(57, [0; 6]) };
        if pid == 0 {
            while ready.load(SeqCst) == 0 {
                std::hint::spin_loop();
            }
            let t = mono_ns();
            while mono_ns() - t < 20_000_000 {}
            stamp.store(mono_ns(), SeqCst);
            word.store(1, SeqCst);
            // SAFETY: FUTEX_WAKE (shared) on the word.
            unsafe { sys(202, [p as usize, 1, 1, 0, 0, 0]) };
            // Hog this AP with no syscalls for ~100 ms.
            let mut x = 1u64;
            for _ in 0..200_000_000u64 {
                x = std::hint::black_box(x.wrapping_mul(6364136223846793005).wrapping_add(1));
            }
            // SAFETY: exit(0).
            unsafe { sys(60, [0; 6]) };
            unreachable!();
        }
        assert!(pid > 0, "fork: {pid}");
        ready.store(1, SeqCst);
        while word.load(SeqCst) == 0 {
            // SAFETY: FUTEX_WAIT (shared) while the word is 0, no timeout.
            unsafe { sys(202, [p as usize, 0, 0, 0, 0, 0]) };
        }
        lat.push(mono_ns().saturating_sub(stamp.load(SeqCst)) / 1000);
        let mut st = 0i32;
        // SAFETY: wait4(pid, &st, 0, NULL).
        unsafe { sys(61, [pid as usize, &mut st as *mut i32 as usize, 0, 0, 0, 0]) };
    }
    lat.sort();
    let (med, max) = (lat[ROUNDS / 2], lat[ROUNDS - 1]);
    println!("sched_probe xwake rounds={ROUNDS} median_us={med} max_us={max}");
    std::process::exit(if med < 2000 { 0 } else { 1 })
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("echo") => return echo_child(),
        Some("hog") => hog(),
        // K-d: an idle tenant (one task asleep 2 s, nothing else runnable).
        Some("xwake") => xwake(),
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
