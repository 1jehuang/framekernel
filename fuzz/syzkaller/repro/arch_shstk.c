// Regression for the syzkaller differential: arch_prctl(ARCH_SHSTK_LOCK)
// returned EINVAL (Linux: 0), ARCH_SHSTK_STATUS reports 0 features.
#include <errno.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(void) {
  int bad = 0;
  unsigned long st = 1;
  if (syscall(SYS_arch_prctl, 0x5004, 0) != 0) {
    printf("FAIL SHSTK_LOCK errno=%d\n", errno);
    bad = 1;
  }
  if (syscall(SYS_arch_prctl, 0x5005, &st) != 0 || st != 0) {
    printf("FAIL SHSTK_STATUS errno=%d st=%lu\n", errno, st);
    bad = 1;
  }
  errno = 0;
  if (syscall(SYS_arch_prctl, 0x5005, (void *)8) != -1 || errno != EFAULT) {
    printf("FAIL SHSTK_STATUS bad ptr errno=%d\n", errno);
    bad = 1;
  }
  printf(bad ? "repro arch_shstk FAIL\n" : "repro arch_shstk PASS\n");
  return bad;
}
