/* Linux process fork shares VFS. Snapshot thaw instead calls fork_from:
 * inherited layer contents are not charged as new writes in the clone. */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/statfs.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x)                                                               \
  do {                                                                         \
    if (!(x)) {                                                                \
      dprintf(2, "QUOTA-FAIL line=%d errno=%d\n", __LINE__, errno);            \
      _exit(1);                                                                \
    }                                                                          \
  } while (0)
static unsigned long available(void) {
  struct statfs s;
  CHECK(!statfs("/tmp", &s) && s.f_bsize == 4096 && s.f_bavail == s.f_bfree);
  return s.f_bavail;
}
static int create(const char *path, unsigned blocks) {
  int fd = open(path, O_CREAT | O_EXCL | O_RDWR, 0600);
  CHECK(fd >= 0 && !ftruncate(fd, blocks * 4096));
  return fd;
}
int main(void) {
  const char *private = "/tmp/child-private";
  unsigned long base = available();
  CHECK(base >= 8);
  CHECK(!close(create("/tmp/parent-charge", 2)) && available() == base - 2);
  int sc = open("/proc/rk/snapshot", O_RDONLY);
  CHECK(sc >= 0);
  int id = ioctl(sc, 0x524b0001UL, 0UL);
  if (!id) {
    uint64_t report[2] = {available(), 0};
    CHECK(report[0] == base);
    create(private, 7); /* leave linked and open until exit */
    report[1] = available();
    CHECK(report[1] == base - 7 && !ioctl(sc, 0x524b0006UL, report));
    CHECK(!nanosleep(&(struct timespec){1, 0}, NULL));
    _exit(0);
  }
  CHECK(id > 0 && available() == base - 2);
  int pid = ioctl(sc, 0x524b0002UL, id), status;
  CHECK(pid > 0);
  struct {
    uint64_t pid, before, held;
  } msg = {(unsigned)pid, 0, 0};
  int received = 0;
  for (int i = 0; i < 500 && !received; ++i) {
    if (!ioctl(sc, 0x524b0007UL, &msg))
      received = 1;
    else
      CHECK(errno == ENOENT &&
            !nanosleep(&(struct timespec){0, 1000000}, NULL));
  }
  CHECK(received && msg.before == base && msg.held == base - 7);
  unsigned long live = available();
  CHECK(live == base - 2 && access(private, F_OK) < 0 && errno == ENOENT);
  CHECK(waitpid(pid, &status, WNOHANG) == 0); /* live AFTER parent's sample */
  CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
        !WEXITSTATUS(status));
  unsigned long reaped = available();
  CHECK(reaped == live && access(private, F_OK) < 0 && errno == ENOENT);
  CHECK(!ioctl(sc, 0x524b0004UL, id));
  CHECK(!unlink("/tmp/parent-charge") && available() == base);
  printf("EXIT-QUOTA-PASS child=%lu->%lu parent-before/live/reaped=%lu/%lu/%lu "
         "after-parent-unlink=%lu\n",
         (unsigned long)msg.before, (unsigned long)msg.held, base - 2, live,
         reaped, base);
  return 0;
}
