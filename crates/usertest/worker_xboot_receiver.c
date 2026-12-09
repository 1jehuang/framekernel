/* Receiver never forks or execs a worker. Only imported state can answer. */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>
#define CHECK(x)                                                               \
  do {                                                                         \
    if (!(x)) {                                                                \
      dprintf(2, "RECEIVER-FAIL line=%d errno=%d\n", __LINE__, errno);         \
      return 1;                                                                \
    }                                                                          \
  } while (0)
int main(void) {
#ifdef XBOOT_SCALE
  dprintf(1, "WORKER-XBOOT-READY\n");
  CHECK(access("/workspace/part-1023", F_OK) < 0 && errno == ENOENT);
#endif
  int fd = open("/xboot/in.img", O_RDONLY),
      sc = open("/proc/rk/snapshot", O_RDONLY);
  CHECK(fd >= 0 && sc >= 0);
  off_t n = lseek(fd, 0, SEEK_END);
  CHECK(n > 4096 && n <= 64L << 20);
  void *buf = malloc(n);
  CHECK(buf && pread(fd, buf, n, 0) == n);
  unsigned long im[] = {(unsigned long)buf, n - 1}, stats[4];
  CHECK(ioctl(sc, 0x524b0009UL, im) < 0 && errno == EINVAL);
  CHECK(ioctl(sc, 0x524b0005UL, stats) == 0 && !stats[2]);
  im[1]++;
  int id = ioctl(sc, 0x524b0009UL, im);
  int err = id < 0 ? errno : 0;
  dprintf(1, "XBOOT-IMPORT handle=%d errno=%d\n", id, err);
  if (access("/xboot/reject", F_OK) == 0) {
    CHECK(id < 0 && (err == EINVAL || err == EPERM));
    CHECK(ioctl(sc, 0x524b0005UL, stats) == 0 && !stats[2]);
    puts("WORKER-XBOOT-REJECTED");
    return 0;
  }
  CHECK(id > 0);
  int child = ioctl(sc, 0x524b0002UL, (unsigned long)id), status;
  CHECK(child > 0 && waitpid(child, &status, 0) == child && status == 0);
  CHECK(ioctl(sc, 0x524b0004UL, (unsigned long)id) == 0);
  puts("WORKER-XBOOT-PASS");
  return 0;
}
