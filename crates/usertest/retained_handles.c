/* One live source, one private anonymous witness page, up to 16 handles. */
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>
#define CHECK(x)                                                               \
  do {                                                                         \
    if (!(x)) {                                                                \
      dprintf(2, "RETAIN-FAIL line=%d %m\n", __LINE__);                        \
      _exit(1);                                                                \
    }                                                                          \
  } while (0)
int main(void) {
  int id[16], fd = open("/proc/rk/snapshot", O_RDONLY);
  uint64_t stats[4];
  void *addr = (void *)0xa000000000UL;
  volatile unsigned char *p =
      mmap(addr, 4096, PROT_READ | PROT_WRITE,
           MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
  CHECK(fd >= 0 && p == addr);
  *p = 1;
  /* Adopt the session and warm the snapshot path before the baseline. */
  int warm = ioctl(fd, 0x524b0001UL, 0UL);
  CHECK(warm > 0 && ioctl(fd, 0x524b0004UL, (unsigned long)warm) == 0);
  CHECK(ioctl(fd, 0x524b0005UL, stats) == 0 && stats[2] == 0);
  for (int n = 1; n <= 16; n++) {
    id[n - 1] = ioctl(fd, 0x524b0001UL, 0UL);
    CHECK(id[n - 1] > 0);
    *p = (unsigned char)(n + 1); /* Version pinned only by this handle. */
    if (!(n & (n - 1)))
      CHECK(ioctl(fd, 0x524b0005UL, stats) == 0 && stats[2] == (unsigned)n);
  }
  for (int n = 15; n >= 0; n--) {
    CHECK(ioctl(fd, 0x524b0004UL, (unsigned long)id[n]) == 0);
    if (!(n & (n - 1)))
      CHECK(ioctl(fd, 0x524b0005UL, stats) == 0 && stats[2] == (unsigned)n);
  }
  puts("RETAIN-PASS");
  return 0;
}
