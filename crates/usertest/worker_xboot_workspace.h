/* Local scale fixture: 1023 immutable MiB files plus one committed MiB
 * created only inside the producer. Words encode their absolute position. */
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <stdio.h>
#include <fcntl.h>
#include <errno.h>
static int workspace_part(const char *dir, unsigned part, int create) {
  char path[256];
  if (snprintf(path, sizeof path, "%s/part-%04u", dir, part) >= (int)sizeof path)
    return -1;
  int fd = open(path, create ? O_WRONLY | O_CREAT | O_EXCL : O_RDONLY, 0600);
  if (fd < 0) return -1;
  uint64_t expected[2048], actual[2048];
  int rc = -1;
  for (unsigned block = 0; block < 64; ++block) {
    for (unsigned i = 0; i < 2048; ++i) {
      uint64_t word = ((uint64_t)part * 64 + block) * 2048 + i;
      expected[i] = (word + 1) * UINT64_C(0x9e3779b97f4a7c15);
    }
    for (size_t pos = 0; pos < sizeof expected;) {
      ssize_t n = create ? write(fd, (char *)expected + pos, sizeof expected - pos)
                         : read(fd, (char *)actual + pos, sizeof actual - pos);
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) goto done;
      pos += n;
    }
    if (!create && memcmp(actual, expected, sizeof expected)) goto done;
  }
  if (!create && read(fd, actual, 1) != 0) goto done;
  rc = 0;
done:
  return close(fd) ? -1 : rc;
}
