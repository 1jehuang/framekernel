// Regression for syzkaller differential mismatches (rk vs Linux errno):
// prctl PR_GET_TSC/PR_GET_TIMING/PR_TASK_PERF_EVENTS_*/PR_SET_VMA arg checks,
// getitimer/setitimer ITIMER_VIRTUAL/PROF when disarmed, wait4/waitid option
// validation before ECHILD, fcntl F_DUPFD_QUERY.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

static int bad;

static void expect(const char *what, long r, long want, int want_errno) {
  int e = r == -1 ? errno : 0;
  if (want_errno ? (r != -1 || e != want_errno) : r != want) {
    printf("FAIL %s r=%ld errno=%d want=%ld/%d\n", what, r, e, want, want_errno);
    bad = 1;
  }
}

int main(void) {
  int tsc = 7;
  expect("PR_GET_TSC", prctl(25, &tsc), 0, 0);
  expect("PR_GET_TSC value", tsc, 1, 0);
  expect("PR_GET_TSC badptr", prctl(25, (void *)8), 0, EFAULT);
  expect("PR_GET_TIMING", prctl(13, 5, 1, 2, 3), 0, 0);
  expect("PR_SET_TIMING 1", prctl(14, 1, 0, 0, 0), 0, EINVAL);
  expect("PERF_DISABLE", prctl(31, 9, 9, 9, 9), 0, 0);
  expect("PERF_ENABLE", prctl(32, 0, 0, 0, 0), 0, 0);
  expect("SET_VMA bad attr", prctl(0x53564d41, 2, 0x1000, 0x1000, 0), 0, EINVAL);
  expect("SET_VMA unaligned", prctl(0x53564d41, 0, 6, 0x10, 0), 0, EINVAL);
  expect("SET_VMA bad name", prctl(0x53564d41, 0, 0xb28, 0x1f0f, 5), 0, EFAULT);

  struct itimerval it;
  memset(&it, 0xff, sizeof it);
  expect("getitimer PROF", getitimer(ITIMER_PROF, &it), 0, 0);
  expect("PROF zero", it.it_value.tv_sec | it.it_value.tv_usec | it.it_interval.tv_sec, 0, 0);
  expect("getitimer VIRTUAL", getitimer(ITIMER_VIRTUAL, &it), 0, 0);
  memset(&it, 0, sizeof it);
  expect("setitimer VIRTUAL disarm", setitimer(ITIMER_VIRTUAL, &it, NULL), 0, 0);
  expect("getitimer 3", getitimer(3, &it), 0, EINVAL);

  int st;
  while (waitpid(-1, NULL, WNOHANG) > 0) {} /* syz_driver's seeded zombies */
  expect("wait4 WEXITED", syscall(SYS_wait4, -1, &st, 0xc, NULL), 0, EINVAL);
  expect("wait4 no child", syscall(SYS_wait4, -1, &st, WNOHANG, NULL), 0, ECHILD);
  siginfo_t si;
  expect("waitid no options", syscall(SYS_waitid, P_ALL, 0, &si, 0, NULL), 0, EINVAL);
  expect("waitid P_PID 0", syscall(SYS_waitid, P_PID, 0, &si, WEXITED, NULL), 0, EINVAL);
  expect("waitid idtype 9", syscall(SYS_waitid, 9, 0, &si, WEXITED, NULL), 0, EINVAL);
  expect("waitid no child", syscall(SYS_waitid, P_ALL, 0, &si, WEXITED, NULL), 0, ECHILD);

  int p[2];
  if (pipe(p) == 0) {
    expect("FIOCLEX", ioctl(p[0], FIOCLEX), 0, 0);
    expect("FIOCLEX set", fcntl(p[0], F_GETFD), FD_CLOEXEC, 0);
    expect("FIONCLEX", ioctl(p[0], FIONCLEX), 0, 0);
    expect("FIONCLEX clear", fcntl(p[0], F_GETFD), 0, 0);
    expect("FIOCLEX badfd", ioctl(999, FIOCLEX), 0, EBADF);
    int d = dup(p[0]);
    expect("DUPFD_QUERY same", fcntl(p[0], 1027, d), 1, 0);
    expect("DUPFD_QUERY other", fcntl(p[0], 1027, p[1]), 0, 0);
    expect("DUPFD_QUERY bad", fcntl(p[0], 1027, 999), 0, EBADF);
  }
  /* madvise past TASK_SIZE: no VMA (ENOMEM), not EINVAL; bad advice EINVAL. */
  expect("madvise high", syscall(SYS_madvise, 0x7fc0000000000000ul, 6, 0), 0, ENOMEM);
  expect("madvise high bad advice", syscall(SYS_madvise, 0x7fc0000000000000ul, 6, 77), 0, EINVAL);
  /* newfstatat: unknown AT_ flag is EINVAL before the lookup. */
  struct stat sb;
  expect("fstatat flag 0x400", syscall(SYS_newfstatat, AT_FDCWD, "/nonexistent", &sb, 0x400), 0, EINVAL);
  /* mmap: a file mapping's fd is checked before the map type. */
  expect("mmap badfd notype", (long)syscall(SYS_mmap, 0, 4096, 3, 0x40010, 999, 0), 0, EBADF);
  /* AF_UNIX sockopts: SOL_SOCKET only; other levels are EOPNOTSUPP. */
  int sv[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
    int one = 1, v = 0;
    socklen_t vl = sizeof v;
    expect("unix SO_KEEPALIVE", setsockopt(sv[0], SOL_SOCKET, SO_KEEPALIVE, &one, 4), 0, 0);
    expect("unix SO_KEEPALIVE short", setsockopt(sv[0], SOL_SOCKET, SO_KEEPALIVE, &one, 2), 0, EINVAL);
    expect("unix level 6", setsockopt(sv[0], 6, 1, &one, 4), 0, EOPNOTSUPP);
    expect("unix bad name", setsockopt(sv[0], SOL_SOCKET, 999, &one, 4), 0, ENOPROTOOPT);
    expect("unix SO_TYPE", getsockopt(sv[0], SOL_SOCKET, SO_TYPE, &v, &vl), 0, 0);
    expect("unix SO_TYPE val", v, SOCK_STREAM, 0);
    expect("unix get level 6", getsockopt(sv[0], 6, 1, &v, &vl), 0, EOPNOTSUPP);
  }
  printf(bad ? "repro errno_misc FAIL\n" : "repro errno_misc PASS\n");
  return bad;
}
