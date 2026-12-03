//! Guest concurrency acceptance: threads, futex-backed sync, pipes, and wait.
//!
//! Run as `/bin/concurrency_probe RESULT_PATH`. Writes a single summary line
//! that the scripted acceptance compares byte-for-byte.
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Barrier, Condvar, Mutex};
use std::thread;

const THREADS: u64 = 4;
const ITERS: u64 = 2000;

fn child(mode: &str) -> ! {
    match mode {
        "echo" => {
            print!("PIPE OK");
            std::process::exit(0)
        }
        "exit7" => std::process::exit(7),
        "upper" => {
            // Reads stdin the parent writes *after* spawn (autocfg/rustc `-`).
            let mut s = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut s).unwrap();
            print!("{}", s.to_uppercase());
            std::process::exit(0)
        }
        "segv" => {
            // SAFETY: deliberately invalid; the kernel must kill only this child with SIGSEGV.
            let v = unsafe { std::ptr::read_volatile(0x17 as *const u8) };
            std::process::exit(v as i32)
        }
        _ => std::process::exit(99),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 3 && args[1] == "--child" {
        child(&args[2]);
    }
    let out = args.get(1).expect("usage: concurrency_probe RESULT_PATH");

    // Mutex contention across threads (futex wait/wake under contention).
    let counter = Arc::new(Mutex::new(0u64));
    let atomic = Arc::new(AtomicU64::new(0));
    let barrier = Arc::new(Barrier::new(THREADS as usize));
    let handles: Vec<_> = (0..THREADS)
        .map(|i| {
            let (c, a, b) = (counter.clone(), atomic.clone(), barrier.clone());
            thread::spawn(move || {
                b.wait();
                for _ in 0..ITERS {
                    *c.lock().unwrap() += 1;
                    a.fetch_add(1, Ordering::SeqCst);
                    thread::yield_now();
                }
                i * 10
            })
        })
        .collect();
    let joined: u64 = handles.into_iter().map(|h| h.join().unwrap()).sum();
    let mutex_total = *counter.lock().unwrap();
    let atomic_total = atomic.load(Ordering::SeqCst);

    // Condvar ping-pong between two threads.
    let pair = Arc::new((Mutex::new(0u32), Condvar::new()));
    let p2 = pair.clone();
    let ponger = thread::spawn(move || {
        let (m, cv) = &*p2;
        for round in 0..50u32 {
            let mut g = cv.wait_while(m.lock().unwrap(), |v| *v != round * 2 + 1).unwrap();
            *g += 1;
            cv.notify_all();
        }
    });
    {
        let (m, cv) = &*pair;
        for round in 0..50u32 {
            let mut g = cv.wait_while(m.lock().unwrap(), |v| *v != round * 2).unwrap();
            *g += 1;
            cv.notify_all();
        }
    }
    ponger.join().unwrap();
    let pingpong = *pair.0.lock().unwrap();

    // mpsc fan-in from producer threads.
    let (tx, rx) = mpsc::channel::<u64>();
    for t in 0..3u64 {
        let tx = tx.clone();
        thread::spawn(move || {
            for k in 0..100 {
                tx.send(t * 1000 + k).unwrap();
            }
        });
    }
    drop(tx);
    let chan_sum: u64 = rx.iter().sum();

    // Pipes + wait: child writes to a stdout pipe, another exits 7.
    // An exec'd child is staged until the parent blocks on it, so the parent
    // can feed its stdin after spawn (autocfg pipes source into `rustc -`).
    let me = std::env::current_exe().unwrap_or_else(|_| "/bin/concurrency_probe".into());
    let echo = Command::new(&me)
        .args(["--child", "echo"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn echo child");
    let echo_out = echo.wait_with_output().unwrap();
    let piped = String::from_utf8_lossy(&echo_out.stdout).into_owned();
    let mut upper = Command::new(&me)
        .args(["--child", "upper"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn upper child");
    std::io::Write::write_all(&mut upper.stdin.take().unwrap(), b"fed after spawn").unwrap();
    let fed = String::from_utf8_lossy(&upper.wait_with_output().unwrap().stdout).into_owned();
    let st = Command::new(&me).args(["--child", "exit7"]).status().unwrap();

    let segv = Command::new(&me).args(["--child", "segv"]).status().unwrap();
    let segv_sig = std::os::unix::process::ExitStatusExt::signal(&segv).unwrap_or(-1);

    // glibc realloc grows large blocks with mremap(MREMAP_MAYMOVE); contents
    // must survive the move (ld.lld lost its symbol table without this).
    let mut big: Vec<u64> = (0..200_000).collect();
    for _ in 0..4 {
        big.reserve(big.capacity() * 2);
    }
    let realloc = big.iter().sum::<u64>();

    let line = format!(
        "threads joined={joined} mutex={mutex_total} atomic={atomic_total} pingpong={pingpong} chan={chan_sum} pipe={piped} fed={fed} realloc={realloc} echo_status={} exit7={} segv_signal={segv_sig}\n",
        echo_out.status.code().unwrap_or(-1),
        st.code().unwrap_or(-1)
    );
    print!("{line}");
    std::fs::write(out, line).unwrap();
}
