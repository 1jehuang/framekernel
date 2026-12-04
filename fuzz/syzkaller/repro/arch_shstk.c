// Regression for the syzkaller differential (Linux shstk_prctl on a CPU or
// kernel without user shadow stacks): ARCH_SHSTK_LOCK (0x5003) succeeds,
// ARCH_SHSTK_UNLOCK (0x5004) is ptrace-only (EINVAL), ENABLE/DISABLE of
// exactly one of SHSTK/WRSS is EOPNOTSUPP and other masks EINVAL,
// ARCH_SHSTK_STATUS reports 0 features.
#include <errno.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

static int bad;

static void expect(const char *what, long r, int want_errno) {
  int e = r == -1 ? errno : 0;
  if ((want_errno == 0 && r != 0) || (want_errno && (r != -1 || e != want_errno))) {
    printf("FAIL %s r=%ld errno=%d want=%d\n", what, r, e, want_errno);
    bad = 1;
  }
}

int main(void) {
  unsigned long st = 1;
  expect("LOCK", syscall(SYS_arch_prctl, 0x5003, 0), 0);
  expect("UNLOCK", syscall(SYS_arch_prctl, 0x5004, 0), EINVAL);
  expect("DISABLE 0", syscall(SYS_arch_prctl, 0x5002, 0), EINVAL);
  expect("DISABLE 3", syscall(SYS_arch_prctl, 0x5002, 3), EINVAL);
  expect("ENABLE 4", syscall(SYS_arch_prctl, 0x5001, 4), EINVAL);
  /* SHSTK/WRSS: EOPNOTSUPP without CPU support. On a CET host Linux could
     enable SHSTK, so only DISABLE WRSS (needs SHSTK enabled: EINVAL on CET,
     EOPNOTSUPP without) is left to the differential. */
  long r = syscall(SYS_arch_prctl, 0x5002, 1);
  if (r != 0) expect("DISABLE 1", r, EOPNOTSUPP);
  expect("STATUS", syscall(SYS_arch_prctl, 0x5005, &st), 0);
  if (st != 0) { printf("FAIL STATUS st=%lu\n", st); bad = 1; }
  expect("STATUS badptr", syscall(SYS_arch_prctl, 0x5005, (void *)8), EFAULT);
  printf(bad ? "repro arch_shstk FAIL\n" : "repro arch_shstk PASS\n");
  return bad;
}
