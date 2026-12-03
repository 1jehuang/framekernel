//! Pure Linux timed-wait semantics: timeout decoding, absolute deadlines,
//! remaining-time reporting and signal-interruption (EINTR / SA_RESTART)
//! policy for `futex`, `poll`/`ppoll`, `select`/`pselect6`, `epoll_wait`,
//! `nanosleep` and `clock_nanosleep`.
//!
//! Everything here is plain arithmetic over nanoseconds so it is host-tested;
//! `linux_abi` does the user copies and parks tasks on the returned deadline.

pub const NSEC_PER_SEC: u64 = 1_000_000_000;
pub const EINVAL: i64 = 22;
pub const EINTR: i64 = 4;
pub const ETIMEDOUT: i64 = 110;

pub const SYS_READ: u64 = 0;
pub const SYS_WRITE: u64 = 1;
pub const SYS_POLL: u64 = 7;
pub const SYS_SELECT: u64 = 23;
pub const SYS_NANOSLEEP: u64 = 35;
pub const SYS_RECVFROM: u64 = 45;
pub const SYS_WAIT4: u64 = 61;
pub const SYS_FUTEX: u64 = 202;
pub const SYS_EPOLL_WAIT: u64 = 232;
pub const SYS_CLOCK_NANOSLEEP: u64 = 230;
pub const SYS_WAITID: u64 = 247;
pub const SYS_PSELECT6: u64 = 270;
pub const SYS_PPOLL: u64 = 271;
pub const SYS_EPOLL_PWAIT: u64 = 281;

pub const FUTEX_WAIT: u64 = 0;
pub const FUTEX_WAIT_BITSET: u64 = 9;
pub const FUTEX_CLOCK_REALTIME: u64 = 256;
pub const TIMER_ABSTIME: u64 = 1;

/// When a wait ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Timeout {
    /// Block until woken.
    Infinite,
    /// Absolute deadline on the kernel monotonic clock (ns).
    At(u64),
}

impl Timeout {
    pub fn deadline(self) -> Option<u64> {
        match self {
            Timeout::Infinite => None,
            Timeout::At(d) => Some(d),
        }
    }

    pub fn expired(self, now: u64) -> bool {
        matches!(self, Timeout::At(d) if now >= d)
    }
}

/// Validate a `struct timespec` (`tv_nsec` in `[0, 1e9)`, `tv_sec >= 0`).
pub fn timespec_ns(sec: i64, nsec: i64) -> Result<u64, i64> {
    if sec < 0 || !(0..NSEC_PER_SEC as i64).contains(&nsec) {
        return Err(-EINVAL);
    }
    Ok((sec as u64)
        .saturating_mul(NSEC_PER_SEC)
        .saturating_add(nsec as u64))
}

/// Validate a `struct timeval` for `select` (`tv_usec` in `[0, 1e6)`).
pub fn timeval_ns(sec: i64, usec: i64) -> Result<u64, i64> {
    if sec < 0 || !(0..1_000_000).contains(&usec) {
        return Err(-EINVAL);
    }
    Ok((sec as u64)
        .saturating_mul(NSEC_PER_SEC)
        .saturating_add(usec as u64 * 1_000))
}

/// `select` timeout like Linux `kern_select`: `tv_usec` is folded into
/// seconds (`sec + usec / 1e6`, `usec % 1e6`), so `tv_usec >= 1e6` is valid;
/// EINVAL only if the folded value is negative.
pub fn select_timeval_ns(sec: i64, usec: i64) -> Result<u64, i64> {
    let s = sec.saturating_add(usec / 1_000_000);
    let u = usec % 1_000_000;
    if s < 0 || u < 0 {
        return Err(-EINVAL);
    }
    Ok((s as u64)
        .saturating_mul(NSEC_PER_SEC)
        .saturating_add(u as u64 * 1_000))
}

pub fn ns_to_timespec(ns: u64) -> (i64, i64) {
    ((ns / NSEC_PER_SEC) as i64, (ns % NSEC_PER_SEC) as i64)
}

/// `select` reports remaining time rounded down to microseconds.
pub fn ns_to_timeval(ns: u64) -> (i64, i64) {
    (
        (ns / NSEC_PER_SEC) as i64,
        ((ns % NSEC_PER_SEC) / 1_000) as i64,
    )
}

/// `poll`/`epoll_wait` `int` millisecond timeout: negative is infinite.
pub fn ms_timeout(raw: u64) -> Option<u64> {
    let ms = raw as i64 as i32;
    (ms >= 0).then(|| ms as u64 * 1_000_000)
}

/// A relative timeout (None = infinite) armed at `now`.
pub fn relative(now: u64, ns: Option<u64>) -> Timeout {
    match ns {
        None => Timeout::Infinite,
        Some(ns) => Timeout::At(now.saturating_add(ns)),
    }
}

/// Time left until `t` (0 once expired, `u64::MAX` when infinite).
pub fn remaining(now: u64, t: Timeout) -> u64 {
    match t {
        Timeout::Infinite => u64::MAX,
        Timeout::At(d) => d.saturating_sub(now),
    }
}

/// The timeout argument of a futex wait: `FUTEX_WAIT` takes a relative
/// timespec, `FUTEX_WAIT_BITSET` an absolute one on the monotonic clock
/// (or realtime with `FUTEX_CLOCK_REALTIME`; both share one clock here).
pub fn futex_timeout(op: u64, now: u64, ts_ns: Option<u64>) -> Timeout {
    match (op & 0x7f, ts_ns) {
        (_, None) => Timeout::Infinite,
        (FUTEX_WAIT_BITSET, Some(abs)) => Timeout::At(abs),
        (_, Some(rel)) => Timeout::At(now.saturating_add(rel)),
    }
}

/// `clock_nanosleep` deadline: absolute with `TIMER_ABSTIME`, else relative.
pub fn sleep_deadline(flags: u64, now: u64, ts_ns: u64) -> Timeout {
    if flags & TIMER_ABSTIME != 0 {
        Timeout::At(ts_ns)
    } else {
        Timeout::At(now.saturating_add(ts_ns))
    }
}

/// What a wait interrupted by a caught signal returns (signal(7)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnSignal {
    /// Transparently re-issue the call after the handler (SA_RESTART).
    Restart,
    /// Fail with `-EINTR`.
    Eintr,
    /// Fail with `-EINTR` and store the unslept time in `*rem`
    /// (relative `nanosleep`/`clock_nanosleep` with a non-NULL `rem`).
    EintrWithRemaining,
}

/// Linux interruption policy for a blocked syscall `nr` when a handler runs.
/// `arg_op` is the futex op or the `clock_nanosleep` flags; `timed` is true
/// when the wait carries a timeout (a timed futex wait is
/// `-ERESTART_RESTARTBLOCK`, which becomes `EINTR` once a handler runs).
pub fn on_signal(nr: u64, arg_op: u64, timed: bool, sa_restart: bool) -> OnSignal {
    match nr {
        // Never restarted, whatever SA_RESTART says.
        SYS_POLL | SYS_PPOLL | SYS_SELECT | SYS_PSELECT6 | SYS_EPOLL_WAIT | SYS_EPOLL_PWAIT => {
            OnSignal::Eintr
        }
        SYS_NANOSLEEP => OnSignal::EintrWithRemaining,
        SYS_CLOCK_NANOSLEEP if arg_op & TIMER_ABSTIME != 0 => OnSignal::Eintr,
        SYS_CLOCK_NANOSLEEP => OnSignal::EintrWithRemaining,
        // An untimed FUTEX_WAIT is -ERESTARTSYS: restarted under SA_RESTART.
        SYS_FUTEX
            if matches!(arg_op & 0x7f, FUTEX_WAIT | FUTEX_WAIT_BITSET) && !timed && sa_restart =>
        {
            OnSignal::Restart
        }
        SYS_READ | SYS_WRITE | SYS_RECVFROM | SYS_WAIT4 | SYS_WAITID if sa_restart => {
            OnSignal::Restart
        }
        _ => OnSignal::Eintr,
    }
}

/// `alarm(2)`/`setitimer(ITIMER_REAL)` state: the next expiry and the reload
/// interval (0 = one-shot), both in nanoseconds on one monotonic clock.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RealTimer {
    pub deadline: Option<u64>,
    pub interval: u64,
}

impl RealTimer {
    /// Arm (or disarm with `value == 0`); returns the previous (left, interval).
    pub fn set(&mut self, now: u64, value: u64, interval: u64) -> (u64, u64) {
        let old = (self.left(now), self.interval);
        self.deadline = (value != 0).then(|| now.saturating_add(value));
        self.interval = if value != 0 { interval } else { 0 };
        old
    }

    /// Time left before expiry (0 when disarmed).
    pub fn left(&self, now: u64) -> u64 {
        self.deadline.map_or(0, |d| d.saturating_sub(now).max(1))
    }

    /// Consume an expiry at `now`: true when SIGALRM is due. A periodic
    /// timer is re-armed past `now` (overruns coalesce into one signal).
    pub fn fire(&mut self, now: u64) -> bool {
        match self.deadline {
            Some(d) if now >= d => {
                self.deadline = if self.interval == 0 {
                    None
                } else {
                    let missed = (now - d) / self.interval + 1;
                    Some(d.saturating_add(missed.saturating_mul(self.interval)))
                };
                true
            }
            _ => false,
        }
    }
}

/// `alarm(seconds)` return: whole seconds left, rounded to nearest (but a
/// pending alarm never reports 0), as Linux does.
pub fn alarm_secs_left(left_ns: u64) -> u64 {
    if left_ns == 0 {
        return 0;
    }
    ((left_ns + NSEC_PER_SEC / 2) / NSEC_PER_SEC).max(1)
}

/// Result of a timed wait that found nothing ready by its deadline.
pub fn timeout_result(nr: u64) -> i64 {
    match nr {
        SYS_FUTEX => -ETIMEDOUT,
        // poll/select/epoll report 0 ready; sleeps return 0.
        _ => 0,
    }
}

/// `select` `nfds`: negative is EINVAL; larger than the table is clamped.
pub fn select_nfds(nfds: i64, max_fds: usize) -> Result<usize, i64> {
    if nfds < 0 {
        return Err(-EINVAL);
    }
    Ok((nfds as usize).min(max_fds))
}

/// Bytes of an `fd_set` covering `nfds` descriptors (whole `long` words).
pub fn fdset_bytes(nfds: usize) -> usize {
    nfds.div_ceil(64) * 8
}

pub fn fdset_get(set: &[u8], fd: usize) -> bool {
    set.get(fd / 8).is_some_and(|b| b & (1 << (fd % 8)) != 0)
}

pub fn fdset_put(set: &mut [u8], fd: usize, on: bool) {
    if let Some(b) = set.get_mut(fd / 8) {
        if on {
            *b |= 1 << (fd % 8);
        } else {
            *b &= !(1 << (fd % 8));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timespec_and_timeval_validation() {
        assert_eq!(timespec_ns(1, 5), Ok(1_000_000_005));
        assert_eq!(timespec_ns(-1, 0), Err(-EINVAL));
        assert_eq!(timespec_ns(0, 1_000_000_000), Err(-EINVAL));
        assert_eq!(timespec_ns(0, -1), Err(-EINVAL));
        assert_eq!(timespec_ns(i64::MAX, 999_999_999), Ok(u64::MAX));
        assert_eq!(timeval_ns(2, 500_000), Ok(2_500_000_000));
        assert_eq!(timeval_ns(0, 1_000_000), Err(-EINVAL));
        assert_eq!(select_timeval_ns(0, 1_000_000), Ok(1_000_000_000));
        assert_eq!(select_timeval_ns(1, 2_500_000), Ok(3_500_000_000));
        assert_eq!(select_timeval_ns(0, -1), Err(-EINVAL));
        assert_eq!(select_timeval_ns(1, -1_000_000), Ok(0));
        assert_eq!(select_timeval_ns(-1, 0), Err(-EINVAL));
        assert_eq!(ns_to_timespec(3_000_000_007), (3, 7));
        assert_eq!(ns_to_timeval(3_000_001_999), (3, 1));
    }

    #[test]
    fn ms_and_relative_timeouts() {
        assert_eq!(ms_timeout(u64::MAX), None); // -1
        assert_eq!(ms_timeout(0), Some(0));
        assert_eq!(ms_timeout(250), Some(250_000_000));
        assert_eq!(ms_timeout(0xffff_ffff), None); // (int)-1 zero-extended
        let t = relative(100, Some(50));
        assert_eq!(t, Timeout::At(150));
        assert!(!t.expired(149) && t.expired(150));
        assert_eq!(remaining(120, t), 30);
        assert_eq!(remaining(200, t), 0);
        assert_eq!(relative(5, None), Timeout::Infinite);
        assert!(!Timeout::Infinite.expired(u64::MAX));
        assert_eq!(relative(u64::MAX - 1, Some(10)), Timeout::At(u64::MAX));
    }

    #[test]
    fn futex_and_sleep_deadlines() {
        assert_eq!(
            futex_timeout(FUTEX_WAIT, 1_000, Some(10)),
            Timeout::At(1_010)
        );
        assert_eq!(
            futex_timeout(FUTEX_WAIT | 128, 1_000, Some(10)),
            Timeout::At(1_010)
        );
        assert_eq!(
            futex_timeout(FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME, 1_000, Some(10)),
            Timeout::At(10)
        );
        assert_eq!(futex_timeout(FUTEX_WAIT, 1_000, None), Timeout::Infinite);
        assert_eq!(sleep_deadline(0, 100, 5), Timeout::At(105));
        assert_eq!(sleep_deadline(TIMER_ABSTIME, 100, 5), Timeout::At(5));
        assert!(sleep_deadline(TIMER_ABSTIME, 100, 5).expired(100));
    }

    #[test]
    fn signal_restart_policy_matches_signal7() {
        for nr in [
            SYS_POLL,
            SYS_PPOLL,
            SYS_SELECT,
            SYS_PSELECT6,
            SYS_EPOLL_WAIT,
            SYS_EPOLL_PWAIT,
        ] {
            assert_eq!(on_signal(nr, 0, false, true), OnSignal::Eintr);
        }
        assert_eq!(
            on_signal(SYS_NANOSLEEP, 0, false, true),
            OnSignal::EintrWithRemaining
        );
        assert_eq!(
            on_signal(SYS_CLOCK_NANOSLEEP, 0, false, true),
            OnSignal::EintrWithRemaining
        );
        assert_eq!(
            on_signal(SYS_CLOCK_NANOSLEEP, TIMER_ABSTIME, false, true),
            OnSignal::Eintr
        );
        assert_eq!(
            on_signal(SYS_FUTEX, FUTEX_WAIT, false, true),
            OnSignal::Restart
        );
        assert_eq!(
            on_signal(SYS_FUTEX, FUTEX_WAIT_BITSET | 128, false, true),
            OnSignal::Restart
        );
        assert_eq!(
            on_signal(SYS_FUTEX, FUTEX_WAIT, false, false),
            OnSignal::Eintr
        );
        assert_eq!(on_signal(SYS_READ, 0, false, true), OnSignal::Restart);
        assert_eq!(on_signal(SYS_READ, 0, false, false), OnSignal::Eintr);
        assert_eq!(on_signal(SYS_WAIT4, 0, false, true), OnSignal::Restart);
        // Timed futex waits are ERESTART_RESTARTBLOCK: EINTR after a handler.
        assert_eq!(
            on_signal(SYS_FUTEX, FUTEX_WAIT, true, true),
            OnSignal::Eintr
        );
        assert_eq!(timeout_result(SYS_FUTEX), -ETIMEDOUT);
        assert_eq!(timeout_result(SYS_POLL), 0);
    }

    #[test]
    fn fdset_helpers() {
        assert_eq!(select_nfds(-1, 1024), Err(-EINVAL));
        assert_eq!(select_nfds(5000, 1024), Ok(1024));
        assert_eq!(fdset_bytes(0), 0);
        assert_eq!(fdset_bytes(1), 8);
        assert_eq!(fdset_bytes(65), 16);
        let mut s = [0u8; 16];
        fdset_put(&mut s, 0, true);
        fdset_put(&mut s, 70, true);
        assert!(fdset_get(&s, 0) && fdset_get(&s, 70) && !fdset_get(&s, 1));
        fdset_put(&mut s, 70, false);
        assert!(!fdset_get(&s, 70));
        fdset_put(&mut s, 999, true); // out of range: ignored
        assert!(!fdset_get(&s, 999));
    }

    #[test]
    fn real_timer_one_shot_and_periodic() {
        let mut t = RealTimer::default();
        assert_eq!(t.set(100, 50, 0), (0, 0));
        assert!(!t.fire(149));
        assert_eq!(t.left(120), 30);
        assert!(t.fire(150));
        assert!(!t.fire(1_000));
        assert_eq!(t.deadline, None);
        t.set(0, 10, 10);
        assert!(t.fire(35)); // 10, 20, 30 coalesce
        assert_eq!(t.deadline, Some(40));
        assert_eq!(t.set(36, 0, 0), (4, 10));
        assert_eq!(t, RealTimer::default());
    }

    #[test]
    fn alarm_rounding() {
        assert_eq!(alarm_secs_left(0), 0);
        assert_eq!(alarm_secs_left(1), 1);
        assert_eq!(alarm_secs_left(1_400_000_000), 1);
        assert_eq!(alarm_secs_left(1_600_000_000), 2);
    }
}
