// Regression for syzkaller differential mismatches (diff-linux.sh):
// LTP clone01 (clone(CLONE_VM|SIGCHLD) returned ENOSYS), clone flag
// validation, and fcntl F_SETLEASE/F_GETLEASE/F_SETOWN_EX/F_GETOWN_EX/
// F_GETOWNER_UIDS/F_SETSIG on Linux-exact errno.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef F_GETOWNER_UIDS
#define F_GETOWNER_UIDS 17
#endif

static int bad;
#define EXPECT(call, err)                                                      \
  do {                                                                         \
    errno = 0;                                                                 \
    long r_ = (long)(call);                                                    \
    if (r_ != -1 || errno != (err)) {                                          \
      printf("FAIL %s: r=%ld errno=%d want %d\n", #call, r_, errno, err);      \
      bad = 1;                                                                 \
    }                                                                          \
  } while (0)
#define OK(call)                                                               \
  do {                                                                         \
    errno = 0;                                                                 \
    long r_ = (long)(call);                                                    \
    if (r_ < 0) {                                                              \
      printf("FAIL %s: r=%ld errno=%d\n", #call, r_, errno);                   \
      bad = 1;                                                                 \
    }                                                                          \
  } while (0)

static int child(void *arg) {
  *(volatile int *)arg = getpid();
  return 7;
}

int main(void) {
  static char stack[65536] __attribute__((aligned(16)));
  volatile int seen = 0;
  pid_t c = clone(child, stack + sizeof stack, CLONE_VM | SIGCHLD, (void *)&seen);
  int st = 0;
  if (c <= 0 || waitpid(c, &st, 0) != c || !WIFEXITED(st) ||
      WEXITSTATUS(st) != 7 || seen != c) {
    printf("FAIL clone(CLONE_VM) c=%d errno=%d st=%x seen=%d\n", c, errno, st,
           seen);
    bad = 1;
  }
  EXPECT(clone(child, stack + sizeof stack, CLONE_SIGHAND, (void *)&seen),
         EINVAL);
  EXPECT(clone(child, stack + sizeof stack, CLONE_VM | CLONE_THREAD,
               (void *)&seen),
         EINVAL);
  EXPECT(clone(child, stack + sizeof stack, CLONE_NEWNS | CLONE_FS | SIGCHLD,
               (void *)&seen),
         EINVAL);

  int p[2];
  OK(pipe(p));
  EXPECT(fcntl(p[0], F_SETLEASE, F_RDLCK), EINVAL);
  EXPECT(fcntl(p[0], F_SETSIG, 1000), EINVAL);
  OK(fcntl(p[0], F_SETSIG, SIGUSR1));
  struct f_owner_ex ex = {.type = 9, .pid = 0};
  EXPECT(fcntl(p[0], F_SETOWN_EX, &ex), EINVAL);
  EXPECT(fcntl(p[0], F_SETOWN_EX, (void *)8), EFAULT);
  ex.type = F_OWNER_PID;
  OK(fcntl(p[0], F_SETOWN_EX, &ex));
  OK(fcntl(p[0], F_GETOWN_EX, &ex));
  EXPECT(fcntl(p[0], F_GETOWN_EX, (void *)8), EFAULT);
  EXPECT(fcntl(p[0], F_GETOWNER_UIDS, (void *)8), EFAULT);

  int w = open("lease_w", O_CREAT | O_RDWR, 0644);
  OK(w);
  EXPECT(fcntl(w, F_SETLEASE, F_RDLCK), EAGAIN);
  EXPECT(fcntl(w, F_SETLEASE, 77), EINVAL);
  close(w);
  int r = open("lease_w", O_RDONLY);
  OK(r);
  OK(fcntl(r, F_SETLEASE, F_RDLCK));
  OK(fcntl(r, F_SETLEASE, F_UNLCK));
  if (fcntl(r, F_GETLEASE) != F_UNLCK) {
    printf("FAIL F_GETLEASE\n");
    bad = 1;
  }
  printf(bad ? "repro clone_fcntl FAIL\n" : "repro clone_fcntl PASS\n");
  return bad;
}
