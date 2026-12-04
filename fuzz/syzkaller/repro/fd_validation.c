// Regression for syzkaller differential mismatches (diff-linux.sh):
// fchown/fstatfs/syncfs/flock on a closed fd returned 0 instead of EBADF,
// statfs/chown on a missing path returned 0 instead of ENOENT,
// fcntl(F_GETLK) on a pipe did not report F_UNLCK,
// prctl(PR_SET_SECCOMP, 0) returned 0 instead of EINVAL.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/statfs.h>
#include <unistd.h>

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

int main(void) {
  struct statfs sf;
  EXPECT(fchown(999, 0, 0), EBADF);
  EXPECT(fstatfs(999, &sf), EBADF);
  EXPECT(syncfs(999), EBADF);
  EXPECT(flock(999, LOCK_EX), EBADF);
  EXPECT(statfs("/no/such/path", &sf), ENOENT);
  EXPECT(chown("/no/such/path", 0, 0), ENOENT);
  EXPECT(prctl(PR_SET_SECCOMP, 0, 0, 0, 0), EINVAL);
  int p[2];
  if (pipe(p) == 0) {
    struct flock fl = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
    if (fcntl(p[0], F_GETLK, &fl) != 0 || fl.l_type != F_UNLCK) {
      printf("FAIL F_GETLK pipe type=%d\n", fl.l_type);
      bad = 1;
    }
    if (syncfs(p[0]) != 0) {
      printf("FAIL syncfs(pipe) errno=%d\n", errno);
      bad = 1;
    }
  }
  printf(bad ? "repro fd_validation FAIL\n" : "repro fd_validation PASS\n");
  return bad;
}
