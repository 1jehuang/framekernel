//! Timed-wait acceptance: every blocking call parks on an absolute deadline
//! and returns Linux-exact results (ETIMEDOUT, 0 ready, remaining time,
//! EINVAL on bad timeouts), and real wakeups end waits early.
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

extern "C" {
    fn syscall(nr: i64, ...) -> i64;
    fn pipe(fds: *mut i32) -> i32;
    fn write(fd: i32, buf: *const core::ffi::c_void, n: usize) -> isize;
    fn __errno_location() -> *mut i32;
    fn sigaction(sig: i32, act: *const SigAction, old: *mut SigAction) -> i32;
    fn alarm(secs: u32) -> u32;
}

/// glibc `struct sigaction` (x86_64).
#[repr(C)]
struct SigAction {
    handler: usize,
    mask: [u64; 16],
    flags: i32,
    restorer: usize,
}

const SIGALRM: i32 = 14;
const SA_RESTART: i32 = 0x1000_0000;
const EINTR: i32 = 4;
const SYS_GETITIMER: i64 = 36;
const SYS_SETITIMER: i64 = 38;
static HITS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

extern "C" fn on_alarm(_: i32) {
    HITS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
}

fn catch_alarm(restart: bool) {
    let act = SigAction {
        handler: on_alarm as *const () as usize,
        mask: [0; 16],
        flags: if restart { SA_RESTART } else { 0 },
        restorer: 0,
    };
    assert_eq!(unsafe { sigaction(SIGALRM, &act, std::ptr::null_mut()) }, 0);
}

/// Arm a one-shot ITIMER_REAL of `ms` milliseconds.
fn arm_ms(ms: i64) {
    let v = [0i64, 0, ms / 1000, (ms % 1000) * 1000];
    let (r, _) = sys(SYS_SETITIMER, [0, v.as_ptr() as i64, 0, 0, 0, 0]);
    assert_eq!(r, 0);
}

fn hits() -> u32 {
    HITS.load(std::sync::atomic::Ordering::SeqCst)
}

/// Signals interrupt timed waits as on Linux: EINTR (even with SA_RESTART for
/// poll/select/sleeps/timed futex), with the unslept time written to `rem`.
fn signal_interrupts() {
    // alarm/getitimer/setitimer bookkeeping.
    check("alarm none", unsafe { alarm(100) } == 0);
    check("alarm left", unsafe { alarm(0) } == 100);
    let mut cur = [0i64; 4];
    let (r, _) = sys(SYS_GETITIMER, [0, cur.as_mut_ptr() as i64, 0, 0, 0, 0]);
    check("getitimer disarmed", r == 0 && cur == [0; 4]);
    let (r, e) = sys(SYS_GETITIMER, [5, cur.as_mut_ptr() as i64, 0, 0, 0, 0]);
    check("getitimer EINVAL", r == -1 && e == EINVAL);
    arm_ms(10_000);
    let mut old = [0i64; 4];
    let zero = [0i64; 4];
    let (r, _) = sys(
        SYS_SETITIMER,
        [0, zero.as_ptr() as i64, old.as_mut_ptr() as i64, 0, 0, 0],
    );
    check(
        "setitimer old value",
        r == 0 && old[0] == 0 && (8..=10).contains(&old[2]),
    );

    catch_alarm(true);
    // nanosleep: EINTR with rem ~ requested - 30 ms.
    let req = Ts { sec: 2, nsec: 0 };
    let mut rem = Ts::default();
    let h = hits();
    let t = Instant::now();
    arm_ms(30);
    let (r, e) = sys(
        SYS_NANOSLEEP,
        [
            &req as *const _ as i64,
            &mut rem as *mut _ as i64,
            0,
            0,
            0,
            0,
        ],
    );
    let left = ns(rem);
    check("nanosleep EINTR", r == -1 && e == EINTR && hits() == h + 1);
    check(
        "nanosleep rem",
        left > 1_000_000_000 && left < 1_975_000_000 && t.elapsed() < Duration::from_millis(1_000),
    );

    // clock_nanosleep relative writes rem, TIMER_ABSTIME does not.
    let mut rem = Ts::default();
    arm_ms(20);
    let (r, _) = sys(
        SYS_CLOCK_NANOSLEEP,
        [
            1,
            0,
            &req as *const _ as i64,
            &mut rem as *mut _ as i64,
            0,
            0,
        ],
    );
    check(
        "clock_nanosleep EINTR rem",
        r == -1 && errno() == EINTR && ns(rem) > 1_000_000_000,
    );
    let target = ns(mono()) + 2_000_000_000;
    let abs = Ts {
        sec: target / 1_000_000_000,
        nsec: target % 1_000_000_000,
    };
    let mut rem = Ts { sec: 77, nsec: 0 };
    arm_ms(20);
    let (r, _) = sys(
        SYS_CLOCK_NANOSLEEP,
        [
            1,
            1,
            &abs as *const _ as i64,
            &mut rem as *mut _ as i64,
            0,
            0,
        ],
    );
    check(
        "clock_nanosleep abstime EINTR",
        r == -1 && errno() == EINTR && rem.sec == 77,
    );

    // poll/select/timed futex: EINTR even under SA_RESTART.
    let mut fds = [0i32; 2];
    check("pipe3", unsafe { pipe(fds.as_mut_ptr()) } == 0);
    let mut p = PollFd {
        fd: fds[0],
        events: 1,
        revents: 0,
    };
    arm_ms(20);
    let (r, e) = sys(SYS_POLL, [&mut p as *mut _ as i64, 1, 5_000, 0, 0, 0]);
    check("poll EINTR", r == -1 && e == EINTR);
    arm_ms(20);
    let (r, e) = sys(SYS_POLL, [&mut p as *mut _ as i64, 1, -1, 0, 0, 0]);
    check("poll infinite EINTR", r == -1 && e == EINTR);
    let mut set = [0u64; 16];
    set[0] = 1 << fds[0];
    let mut tv = [5i64, 0];
    arm_ms(20);
    let (r, e) = sys(
        SYS_SELECT,
        [
            fds[0] as i64 + 1,
            set.as_mut_ptr() as i64,
            0,
            0,
            tv.as_mut_ptr() as i64,
            0,
        ],
    );
    check(
        "select EINTR remaining",
        r == -1 && e == EINTR && tv[0] >= 3 && tv[0] < 5,
    );
    let word = 3u32;
    let rel = Ts { sec: 5, nsec: 0 };
    arm_ms(20);
    let (r, e) = sys(
        SYS_FUTEX,
        [
            &word as *const u32 as i64,
            128,
            3,
            &rel as *const _ as i64,
            0,
            0,
        ],
    );
    check("timed futex EINTR", r == -1 && e == EINTR);

    // Without a handler pending, a periodic timer keeps firing.
    let h = hits();
    let v = [0i64, 10_000, 0, 10_000];
    sys(SYS_SETITIMER, [0, v.as_ptr() as i64, 0, 0, 0, 0]);
    let t = Instant::now();
    while hits() < h + 3 && t.elapsed() < Duration::from_secs(2) {
        let short = Ts {
            sec: 0,
            nsec: 50_000_000,
        };
        sys(SYS_NANOSLEEP, [&short as *const _ as i64, 0, 0, 0, 0, 0]);
    }
    check("periodic itimer", hits() >= h + 3);
    arm_ms(0);
    let _ = &zero;
}

const SIGUSR1: i32 = 10;
const SYS_GETTID: i64 = 186;
const SYS_GETPID: i64 = 39;
const SYS_TGKILL: i64 = 234;
const SYS_TKILL: i64 = 200;
static USR1_TID: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

extern "C" fn on_usr1(_: i32) {
    USR1_TID.store(
        sys(SYS_GETTID, [0; 6]).0,
        std::sync::atomic::Ordering::SeqCst,
    );
}

fn catch_usr1(restart: bool) {
    let act = SigAction {
        handler: on_usr1 as *const () as usize,
        mask: [0; 16],
        flags: if restart { SA_RESTART } else { 0 },
        restorer: 0,
    };
    assert_eq!(unsafe { sigaction(SIGUSR1, &act, std::ptr::null_mut()) }, 0);
}

fn sleep_ms(ms: i64) {
    let t = Ts {
        sec: 0,
        nsec: ms * 1_000_000,
    };
    sys(SYS_NANOSLEEP, [&t as *const _ as i64, 0, 0, 0, 0, 0]);
}

/// A thread-directed signal wakes a sibling blocked in an untimed FUTEX_WAIT:
/// the handler runs on that thread, the wait restarts under SA_RESTART (a
/// later FUTEX_WAKE wakes it and it returns 0), and fails with EINTR without.
fn tgkill_interrupts_sibling() {
    use std::sync::atomic::{AtomicI64, AtomicU32, Ordering::SeqCst};
    for restart in [true, false] {
        catch_usr1(restart);
        USR1_TID.store(0, SeqCst);
        let word: &'static AtomicU32 = Box::leak(Box::new(AtomicU32::new(0)));
        let tid: &'static AtomicI64 = Box::leak(Box::new(AtomicI64::new(0)));
        let w = std::thread::spawn(move || {
            tid.store(sys(SYS_GETTID, [0; 6]).0, SeqCst);
            let addr = word.as_ptr() as i64;
            sys(SYS_FUTEX, [addr, 128, 0, 0, 0, 0])
        });
        while tid.load(SeqCst) == 0 {
            sleep_ms(2);
        }
        sleep_ms(20); // let it park in FUTEX_WAIT
        let pid = sys(SYS_GETPID, [0; 6]).0;
        check("gettid is per-thread", tid.load(SeqCst) != pid);
        let target = tid.load(SeqCst);
        let (r, err) = sys(SYS_TGKILL, [pid, target, SIGUSR1 as i64, 0, 0, 0]);
        if r != 0 {
            println!("timed_waits: tgkill pid={pid} tid={target} restart={restart} result={r} errno={err} finished={}", w.is_finished());
            if w.is_finished() {
                println!("timed_waits: premature futex result {:?}", w.join());
                check("tgkill sibling", false);
                return;
            }
        }
        check("tgkill sibling", r == 0);
        let t = Instant::now();
        while USR1_TID.load(SeqCst) == 0 && t.elapsed() < Duration::from_secs(2) {
            sleep_ms(5);
        }
        check(
            "handler ran on target thread",
            USR1_TID.load(SeqCst) == tid.load(SeqCst),
        );
        if restart {
            sleep_ms(20);
            check("restarted wait still blocked", !w.is_finished());
            let (n, _) = sys(SYS_FUTEX, [word.as_ptr() as i64, 129, 1, 0, 0, 0]);
            check("FUTEX_WAKE wakes restarted waiter", n == 1);
            check("restarted futex returns 0", w.join().unwrap().0 == 0);
        } else {
            let (r, e) = w.join().unwrap();
            check(
                "untimed futex EINTR without SA_RESTART",
                r == -1 && e == EINTR,
            );
        }
    }
    // tkill to a missing thread is ESRCH; signal 0 probes a live one.
    let (r, e) = sys(SYS_TKILL, [0x7fff_fff0, SIGUSR1 as i64, 0, 0, 0, 0]);
    check("tkill ESRCH", r == -1 && e == 3);
    let me = sys(SYS_GETTID, [0; 6]).0;
    check("tkill probe", sys(SYS_TKILL, [me, 0, 0, 0, 0, 0]).0 == 0);
}

const SYS_POLL: i64 = 7;
const SYS_SELECT: i64 = 23;
const SYS_NANOSLEEP: i64 = 35;
const SYS_FUTEX: i64 = 202;
const SYS_CLOCK_GETTIME: i64 = 228;
const SYS_CLOCK_NANOSLEEP: i64 = 230;
const SYS_PSELECT6: i64 = 270;
const SYS_PPOLL: i64 = 271;
const EINVAL: i32 = 22;
const EAGAIN: i32 = 11;
const ETIMEDOUT: i32 = 110;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Ts {
    sec: i64,
    nsec: i64,
}

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

fn errno() -> i32 {
    unsafe { *__errno_location() }
}

fn sys(nr: i64, a: [i64; 6]) -> (i64, i32) {
    let r = unsafe { syscall(nr, a[0], a[1], a[2], a[3], a[4], a[5]) };
    (r, if r < 0 { errno() } else { 0 })
}

fn mono() -> Ts {
    let mut ts = Ts::default();
    let (r, _) = sys(SYS_CLOCK_GETTIME, [1, &mut ts as *mut _ as i64, 0, 0, 0, 0]);
    assert_eq!(r, 0);
    ts
}

fn ns(t: Ts) -> i64 {
    t.sec * 1_000_000_000 + t.nsec
}

fn check(name: &str, ok: bool) {
    if !ok {
        println!("timed_waits: FAIL {name}");
        std::process::exit(1);
    }
}

/// Known gVisor ABI divergences from Linux (gVisor bugs, not workload bugs):
/// on gVisor only, these checks log a `DIVERGE` line and continue, so the
/// identical workload still yields timings there. Linux, Firecracker and
/// rust-kernel stay strict (osrelease unreadable => strict).
fn check_gvisor_diverges(name: &str, ok: bool, got_errno: i32) {
    let gvisor = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|r| r.contains("gvisor"))
        .unwrap_or(false);
    if !ok && gvisor {
        println!("timed_waits: DIVERGE {name} errno={got_errno} (gvisor)");
        return;
    }
    check(name, ok);
}

/// Elapsed time is at least `min_ms` and not absurdly late.
fn took(start: Instant, min_ms: u64) -> bool {
    let e = start.elapsed();
    e >= Duration::from_millis(min_ms) && e < Duration::from_millis(min_ms + 2_000)
}

fn eventfd_semantics() {
    const EFD_SEMAPHORE: i64 = 1;
    const EFD_NONBLOCK: i64 = 0o4000;
    let (fd, _) = sys(290, [3, EFD_NONBLOCK, 0, 0, 0, 0]);
    check("eventfd2 create", fd >= 0);
    let mut p = PollFd {
        fd: fd as i32,
        events: 1 | 4,
        revents: 0,
    };
    let (r, _) = sys(SYS_POLL, [&mut p as *mut _ as i64, 1, 0, 0, 0, 0]);
    check("eventfd poll readable", r == 1 && p.revents == 5);
    let add = 4u64.to_le_bytes();
    let (r, _) = sys(1, [fd, add.as_ptr() as i64, 8, 0, 0, 0]);
    check("eventfd write", r == 8);
    let mut buf = [0u8; 8];
    let (r, _) = sys(0, [fd, buf.as_mut_ptr() as i64, 8, 0, 0, 0]);
    check("eventfd read sum", r == 8 && u64::from_le_bytes(buf) == 7);
    let (r, e) = sys(0, [fd, buf.as_mut_ptr() as i64, 8, 0, 0, 0]);
    check("eventfd empty EAGAIN", r == -1 && e == 11);
    let (r, e) = sys(0, [fd, buf.as_mut_ptr() as i64, 4, 0, 0, 0]);
    check("eventfd short EINVAL", r == -1 && e == 22);
    let (sem, _) = sys(290, [2, EFD_NONBLOCK | EFD_SEMAPHORE, 0, 0, 0, 0]);
    let (r, _) = sys(0, [sem, buf.as_mut_ptr() as i64, 8, 0, 0, 0]);
    check("eventfd semaphore", r == 8 && u64::from_le_bytes(buf) == 1);
    let (_, e) = sys(290, [0, 0x40, 0, 0, 0, 0]);
    check("eventfd bad flags EINVAL", e == 22);
    sys(3, [fd, 0, 0, 0, 0, 0]);
    sys(3, [sem, 0, 0, 0, 0, 0]);
    println!("timed_waits: eventfd2 counter/semaphore/poll ok");

    // epoll: EPOLLET fires once per edge (re-armed by EAGAIN), level repeats.
    {
        const EPOLLIN: u32 = 1;
        const EPOLLET: u32 = 1 << 31;
        let (ep, _) = sys(291, [0, 0, 0, 0, 0, 0]);
        let (efd, _) = sys(290, [1, 0o4000, 0, 0, 0, 0]);
        let (lfd, _) = sys(290, [1, 0o4000, 0, 0, 0, 0]);
        check("epoll create", ep >= 0 && efd >= 0 && lfd >= 0);
        let mut ev = [0u8; 12];
        let ctl = |fd: i64, events: u32, data: u64, ev: &mut [u8; 12]| {
            ev[0..4].copy_from_slice(&events.to_le_bytes());
            ev[4..12].copy_from_slice(&data.to_le_bytes());
            sys(233, [ep, 1, fd, ev.as_ptr() as i64, 0, 0]).0
        };
        check(
            "epoll add et",
            ctl(efd, EPOLLIN | EPOLLET, 0xE7, &mut ev) == 0,
        );
        check("epoll add level", ctl(lfd, EPOLLIN, 0x1E, &mut ev) == 0);
        let mut out = [0u8; 24];
        let mut wait = || {
            let (n, _) = sys(232, [ep, out.as_mut_ptr() as i64, 2, 0, 0, 0]);
            let mut datas: Vec<u64> = (0..n.max(0) as usize)
                .map(|i| u64::from_le_bytes(out[i * 12 + 4..i * 12 + 12].try_into().unwrap()))
                .collect();
            // Ready-list order is not ABI (Linux requeues re-armed ET items
            // at the tail): compare as a set, highest first.
            datas.sort_unstable_by(|a, b| b.cmp(a));
            datas
        };
        check("epoll first both", wait() == [0xE7, 0x1E]);
        // Edge fired once; level keeps reporting.
        check("epoll et no repeat", wait() == [0x1E]);
        // A new write while still readable is a new edge (mio's waker).
        sys(1, [efd, 1u64.to_le_bytes().as_ptr() as i64, 8, 0, 0, 0]);
        check("epoll et write edge", wait() == [0xE7, 0x1E]);
        check("epoll et write once", wait() == [0x1E]);
        let mut buf = [0u8; 8];
        sys(0, [efd, buf.as_mut_ptr() as i64, 8, 0, 0, 0]);
        let (r, e) = sys(0, [efd, buf.as_mut_ptr() as i64, 8, 0, 0, 0]);
        check("epoll et drained EAGAIN", r == -1 && e == 11);
        sys(1, [efd, 2u64.to_le_bytes().as_ptr() as i64, 8, 0, 0, 0]);
        check("epoll et new edge", wait() == [0xE7, 0x1E]);
        for fd in [ep, efd, lfd] {
            sys(3, [fd, 0, 0, 0, 0, 0]);
        }
        println!("timed_waits: epoll edge/level/user data ok");
    }

    // AF_UNIX SOCK_STREAM socketpair (tokio's signal driver): no boundaries.
    let mut sv = [0i32; 2];
    let (r, _) = sys(53, [1, 1 | 0o4000, 0, sv.as_mut_ptr() as i64, 0, 0]);
    check("socketpair stream", r == 0);
    let (a, b) = (sv[0] as i64, sv[1] as i64);
    sys(1, [a, b"abc".as_ptr() as i64, 3, 0, 0, 0]);
    sys(1, [a, b"de".as_ptr() as i64, 2, 0, 0, 0]);
    let mut s4 = [0u8; 4];
    let (r, _) = sys(0, [b, s4.as_mut_ptr() as i64, 4, 0, 0, 0]);
    check("stream read spans writes", r == 4 && &s4 == b"abcd");
    let (r, _) = sys(0, [b, s4.as_mut_ptr() as i64, 4, 0, 0, 0]);
    check("stream read remainder", r == 1 && s4[0] == b'e');
    let (r, e) = sys(0, [b, s4.as_mut_ptr() as i64, 4, 0, 0, 0]);
    check("stream SOCK_NONBLOCK EAGAIN", r == -1 && e == 11);
    let mut ev = [0i32; 2];
    let (r, _) = sys(53, [1, 1, 0, ev.as_mut_ptr() as i64, 0, 0]);
    check("socketpair blocking", r == 0);
    let (r, _) = sys(72, [ev[0] as i64, 4, 0o4000, 0, 0, 0]);
    check("F_SETFL O_NONBLOCK", r == 0);
    let (r, e) = sys(0, [ev[0] as i64, s4.as_mut_ptr() as i64, 4, 0, 0, 0]);
    check("F_SETFL nonblock EAGAIN", r == -1 && e == 11);
    sys(3, [ev[0] as i64, 0, 0, 0, 0, 0]);
    sys(3, [ev[1] as i64, 0, 0, 0, 0, 0]);
    sys(3, [a, 0, 0, 0, 0, 0]);
    sys(3, [b, 0, 0, 0, 0, 0]);
    println!("timed_waits: AF_UNIX stream socketpair ok");
}

fn main() {
    // Clock is real and monotonic.
    let a = mono();
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_millis(5) {}
    let b = mono();
    check("clock advances with time", ns(b) - ns(a) >= 5_000_000);

    // nanosleep: relative, EINVAL on bad nsec.
    let t = Instant::now();
    let req = Ts {
        sec: 0,
        nsec: 20_000_000,
    };
    let (r, _) = sys(SYS_NANOSLEEP, [&req as *const _ as i64, 0, 0, 0, 0, 0]);
    check("nanosleep 20ms", r == 0 && took(t, 20));
    let bad = Ts {
        sec: 0,
        nsec: 1_000_000_000,
    };
    let (r, e) = sys(SYS_NANOSLEEP, [&bad as *const _ as i64, 0, 0, 0, 0, 0]);
    check("nanosleep EINVAL", r == -1 && e == EINVAL);

    // clock_nanosleep TIMER_ABSTIME to now+25ms, a past deadline, bad clock.
    let t = Instant::now();
    let now = mono();
    let target = ns(now) + 25_000_000;
    let abs = Ts {
        sec: target / 1_000_000_000,
        nsec: target % 1_000_000_000,
    };
    let (r, _) = sys(
        SYS_CLOCK_NANOSLEEP,
        [1, 1, &abs as *const _ as i64, 0, 0, 0],
    );
    check(
        "clock_nanosleep abstime",
        r == 0 && took(t, 24) && ns(mono()) >= target,
    );
    let t = Instant::now();
    let past = Ts { sec: 0, nsec: 1 };
    let (r, _) = sys(
        SYS_CLOCK_NANOSLEEP,
        [1, 1, &past as *const _ as i64, 0, 0, 0],
    );
    check(
        "clock_nanosleep past abstime",
        r == 0 && t.elapsed() < Duration::from_millis(50),
    );
    let (r, e) = sys(
        SYS_CLOCK_NANOSLEEP,
        [3, 0, &req as *const _ as i64, 0, 0, 0],
    );
    // Linux: CLOCK_THREAD_CPUTIME_ID has no nsleep op -> EOPNOTSUPP.
    check_gvisor_diverges("clock_nanosleep thread-cpu clock", r == -1 && e == 95, e);
    let (r, e) = sys(
        SYS_CLOCK_NANOSLEEP,
        [99, 0, &req as *const _ as i64, 0, 0, 0],
    );
    check("clock_nanosleep bad clock", r == -1 && e == EINVAL);

    // futex: EAGAIN on mismatch, ETIMEDOUT after a relative timeout,
    // ETIMEDOUT on an absolute WAIT_BITSET deadline.
    let word = 7u32;
    let addr = &word as *const u32 as i64;
    let (r, e) = sys(SYS_FUTEX, [addr, 128, 8, 0, 0, 0]);
    check("futex EAGAIN", r == -1 && e == EAGAIN);
    let t = Instant::now();
    let rel = Ts {
        sec: 0,
        nsec: 30_000_000,
    };
    let (r, e) = sys(SYS_FUTEX, [addr, 128, 7, &rel as *const _ as i64, 0, 0]);
    check(
        "futex relative ETIMEDOUT",
        r == -1 && e == ETIMEDOUT && took(t, 30),
    );
    let t = Instant::now();
    let target = ns(mono()) + 20_000_000;
    let abs = Ts {
        sec: target / 1_000_000_000,
        nsec: target % 1_000_000_000,
    };
    let (r, e) = sys(
        SYS_FUTEX,
        [addr, 9 | 128, 7, &abs as *const _ as i64, 0, -1],
    );
    check(
        "futex bitset abs ETIMEDOUT",
        r == -1 && e == ETIMEDOUT && took(t, 19),
    );
    let badts = Ts { sec: -1, nsec: 0 };
    let (r, e) = sys(SYS_FUTEX, [addr, 128, 7, &badts as *const _ as i64, 0, 0]);
    check_gvisor_diverges("futex EINVAL timeout", r == -1 && e == EINVAL, e);

    // poll / ppoll on an empty pipe time out with 0 ready.
    let mut fds = [0i32; 2];
    check("pipe", unsafe { pipe(fds.as_mut_ptr()) } == 0);
    // statx(fd, "", AT_EMPTY_PATH) on a pipe is fstat (ripgrep stats stdout).
    let mut stx = [0u8; 256];
    let (r, _) = sys(
        332,
        [
            fds[1] as i64,
            b"\0".as_ptr() as i64,
            0x1000,
            0x7ff,
            stx.as_mut_ptr() as i64,
            0,
        ],
    );
    let mode = u16::from_le_bytes([stx[28], stx[29]]);
    check(
        "statx empty-path pipe",
        r == 0 && mode & 0o170000 == 0o010000,
    );
    let mut fl = sys(72, [fds[1] as i64, 3, 0, 0, 0, 0]).0;
    check("F_GETFL pipe write end", fl & 3 == 1);
    fl = sys(72, [fds[0] as i64, 3, 0, 0, 0, 0]).0;
    check("F_GETFL pipe read end", fl & 3 == 0);
    let mut p = PollFd {
        fd: fds[0],
        events: 1,
        revents: 0,
    };
    let t = Instant::now();
    let (r, _) = sys(SYS_POLL, [&mut p as *mut _ as i64, 1, 25, 0, 0, 0]);
    check("poll timeout", r == 0 && p.revents == 0 && took(t, 25));
    let t = Instant::now();
    let pts = Ts {
        sec: 0,
        nsec: 25_000_000,
    };
    let (r, _) = sys(
        SYS_PPOLL,
        [&mut p as *mut _ as i64, 1, &pts as *const _ as i64, 0, 8, 0],
    );
    check("ppoll timeout", r == 0 && took(t, 25));
    let (r, e) = sys(
        SYS_PPOLL,
        [&mut p as *mut _ as i64, 1, &bad as *const _ as i64, 0, 8, 0],
    );
    check("ppoll EINVAL", r == -1 && e == EINVAL);

    // select: timeout writes back 0 remaining; ready pipe reports its bit
    // and leaves the (unslept) timeout alone; negative nfds is EINVAL.
    let mut set = [0u64; 16];
    set[0] = 1 << fds[0];
    let mut tv = [0i64, 30_000];
    let t = Instant::now();
    let (r, _) = sys(
        SYS_SELECT,
        [
            fds[0] as i64 + 1,
            set.as_mut_ptr() as i64,
            0,
            0,
            tv.as_mut_ptr() as i64,
            0,
        ],
    );
    check(
        "select timeout",
        r == 0 && set[0] == 0 && tv == [0, 0] && took(t, 30),
    );
    let (r, e) = sys(SYS_SELECT, [-1, 0, 0, 0, 0, 0]);
    check("select EINVAL nfds", r == -1 && e == EINVAL);
    // Linux folds tv_usec >= 1e6 into seconds; only a negative result is EINVAL.
    let mut badtv = [0i64, -1];
    let (r, e) = sys(SYS_SELECT, [1, 0, 0, 0, badtv.as_mut_ptr() as i64, 0]);
    check("select EINVAL tv", r == -1 && e == EINVAL);
    check(
        "write",
        unsafe { write(fds[1], b"x".as_ptr().cast(), 1) } == 1,
    );
    set[0] = 1 << fds[0];
    let mut wset = [0u64; 16];
    wset[0] = 1 << fds[1];
    let mut tv = [5i64, 0];
    let (r, _) = sys(
        SYS_SELECT,
        [
            fds[1].max(fds[0]) as i64 + 1,
            set.as_mut_ptr() as i64,
            wset.as_mut_ptr() as i64,
            0,
            tv.as_mut_ptr() as i64,
            0,
        ],
    );
    check(
        "select ready",
        r == 2 && set[0] == 1 << fds[0] && wset[0] == 1 << fds[1] && tv[0] >= 4,
    );
    set[0] = 1 << fds[0];
    let pts = Ts { sec: 1, nsec: 0 };
    let (r, _) = sys(
        SYS_PSELECT6,
        [
            fds[0] as i64 + 1,
            set.as_mut_ptr() as i64,
            0,
            0,
            &pts as *const _ as i64,
            0,
        ],
    );
    check("pselect6 ready", r == 1 && set[0] == 1 << fds[0]);

    // A wakeup ends a timed wait early: a writer thread fills the pipe after
    // 20 ms while the main thread polls with a 5 s timeout; a condvar
    // wait_timeout is notified long before its deadline.
    let mut fds2 = [0i32; 2];
    check("pipe2", unsafe { pipe(fds2.as_mut_ptr()) } == 0);
    let wfd = fds2[1];
    let w = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(20));
        unsafe { write(wfd, b"y".as_ptr().cast(), 1) };
    });
    let mut p2 = PollFd {
        fd: fds2[0],
        events: 1,
        revents: 0,
    };
    let t = Instant::now();
    let (r, _) = sys(SYS_POLL, [&mut p2 as *mut _ as i64, 1, 5_000, 0, 0, 0]);
    check(
        "poll woken early",
        r == 1 && p2.revents & 1 != 0 && t.elapsed() < Duration::from_millis(2_000),
    );
    w.join().unwrap();

    let pair = Arc::new((Mutex::new(false), Condvar::new()));
    let p3 = pair.clone();
    let n = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(15));
        *p3.0.lock().unwrap() = true;
        p3.1.notify_one();
    });
    let t = Instant::now();
    let (g, res) = pair
        .1
        .wait_timeout_while(pair.0.lock().unwrap(), Duration::from_secs(5), |ready| {
            !*ready
        })
        .unwrap();
    check(
        "condvar notified early",
        *g && !res.timed_out() && t.elapsed() < Duration::from_millis(2_000),
    );
    drop(g);
    n.join().unwrap();
    let (g, res) = pair
        .1
        .wait_timeout(pair.0.lock().unwrap(), Duration::from_millis(20))
        .unwrap();
    check("condvar timeout", res.timed_out());
    drop(g);

    eventfd_semantics();

    signal_interrupts();
    tgkill_interrupts_sibling();
    println!("timed_waits: tgkill wakes futex waiter, SA_RESTART restart ok");

    println!("timed_waits: signal EINTR/rem/itimer ok");
    println!(
        "timed_waits: nanosleep/clock_nanosleep/futex/poll/ppoll/select/pselect6/condvar passed"
    );
}
