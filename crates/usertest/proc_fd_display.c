#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "proc-fd-display:%d: %s (errno %d)\n", __LINE__, #x, errno); return 1; } } while (0)

/* A display name is observational: the kernel must not use it as a mount token. */
int main(void) {
    char dir[] = "/tmp/rk-fd-name-XXXXXX", old[128], moved[128], link[64];
    CHECK(mkdtemp(dir));
    snprintf(old, sizeof(old), "%s/old", dir);
    snprintf(moved, sizeof(moved), "%s/moved", dir);
    CHECK(mkdir(old, 0700) == 0);
    int fd = open(old, O_PATH | O_DIRECTORY | O_CLOEXEC);
    CHECK(fd >= 0);
    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    CHECK(rename(old, moved) == 0 && mkdir(old, 0700) == 0);
    char buf[160];
    memset(buf, '?', sizeof(buf));
    CHECK(readlink(link, buf, 4) == 4);
    CHECK(memcmp(buf, moved, 4) == 0 && buf[4] == '?');
    ssize_t n = readlink(link, buf, sizeof(buf));
    CHECK(n == (ssize_t)strlen(moved));
    CHECK(memcmp(buf, moved, n) == 0 && buf[n] == '?');
    CHECK(close(fd) == 0);
    CHECK(readlink(link, buf, sizeof(buf)) == -1 && errno == ENOENT);
    CHECK(rmdir(moved) == 0 && rmdir(old) == 0 && rmdir(dir) == 0);
    return 0;
}
