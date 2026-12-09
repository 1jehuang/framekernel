/* Local Framekernel guest: two identical thaws, one before and one while
 * the original workspace holds its independent delta-byte quota in full. */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/statfs.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(e) do { if (!(e)) { fprintf(stderr, "PEER-FAIL line=%d errno=%d\n", __LINE__, errno); return 1; } } while (0)
#define COUNT 32
#define BLOCK 4096
static long long ns(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) return -1;
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}
#ifdef WORKER_PEER
#include "quota_peer_worker.h"
#else
static int reads(void) {
    struct statfs s;
    CHECK(statfs("/tmp", &s) == 0 && s.f_bavail > 0);
    unsigned long initial_free = s.f_bavail;
    int fd = open("/peer.dat", O_RDONLY);
    CHECK(fd >= 0);
    int failures = 0;
    for (int i = 0; i < COUNT; ++i) {
        unsigned char buf[BLOCK];
        long long start = ns();
        ssize_t n = pread(fd, buf, sizeof buf, i * BLOCK);
        long long end = ns();
        int ok = n == BLOCK && start >= 0 && end >= start;
        for (int j = 0; ok && j < BLOCK; ++j)
            ok = buf[j] == (unsigned char)(i * 11 + j * 13);
        failures += !ok;
        printf("PEER-READ pid=%d id=%d bytes=%zd ok=%d ns=%lld\n", getpid(), i, n, ok, end-start);
    }
    CHECK(close(fd) == 0 && statfs("/tmp", &s) == 0 && s.f_bavail == initial_free);
    printf("PEER-END pid=%d free_blocks=%lu failures=%d\n", getpid(), (unsigned long)s.f_bavail, failures);
    return failures != 0;
}
#endif
static int thaw(int sc, int id, const char *phase) {
    printf("PEER-BEGIN phase=%s\n", phase);
    int pid = ioctl(sc, 0x524b0002UL, id), status;
    CHECK(pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status));
    printf("PEER-REAP phase=%s pid=%d\n", phase, pid);
    return 0;
}
int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int sc = open("/proc/rk/snapshot", O_RDONLY);
    CHECK(sc >= 0);
    int id = ioctl(sc, 0x524b0001UL, 0);
    if (!id) return reads();
    CHECK(id > 0);
#ifndef PRESSURE_FIRST
    CHECK(thaw(sc, id, "isolated") == 0);
#endif
    struct statfs s;
    CHECK(statfs("/tmp", &s) == 0 && s.f_bavail == s.f_blocks && s.f_bsize == BLOCK);
    off_t limit = s.f_blocks * BLOCK;
#ifdef WORKER_PEER
    CHECK(limit > 0 && limit <= 4LL * 1024 * 1024 * 1024); /* sparse delta charge */
#else
    CHECK(limit > 0 && limit <= 32 * 1024 * 1024);
#endif
    int fd = open("/tmp/quota-fill", O_CREAT | O_EXCL | O_WRONLY, 0600);
    CHECK(fd >= 0 && ftruncate(fd, limit) == 0);
    for (int edge = 0; edge < 2; ++edge) {
        CHECK(statfs("/tmp", &s) == 0 && !s.f_bavail);
        CHECK(pwrite(fd, "x", 1, limit) == -1 && errno == ENOSPC);
        printf("PEER-LIMIT edge=%d pid=%d bytes=%lld free_blocks=0 denied=ENOSPC\n", edge, getpid(), (long long)limit);
        if (!edge) CHECK(thaw(sc, id, "pressure") == 0);
    }
    CHECK(ftruncate(fd, 0) == 0 && close(fd) == 0);
    CHECK(statfs("/tmp", &s) == 0 && s.f_bsize == BLOCK &&
          s.f_bavail == s.f_blocks && s.f_bavail == (unsigned long)(limit / BLOCK));
    printf("quota release: restored %lu blocks of %d bytes\n", (unsigned long)s.f_bavail, BLOCK);
    int next = open("/tmp/quota-reuse", O_CREAT | O_EXCL | O_WRONLY, 0600);
    CHECK(next >= 0 && ftruncate(next, limit) == 0);
    CHECK(statfs("/tmp", &s) == 0 && s.f_bavail == 0);
    CHECK(pwrite(next, "x", 1, limit) == -1 && errno == ENOSPC);
    CHECK(close(next) == 0 && unlink("/tmp/quota-reuse") == 0);
    CHECK(statfs("/tmp", &s) == 0 && s.f_bavail == (unsigned long)(limit / BLOCK));
    printf("quota reuse: second file reached limit; closed-file unlink restored %lu blocks\n", (unsigned long)s.f_bavail);
    int held = open("/tmp/quota-held", O_CREAT | O_EXCL | O_RDWR, 0600);
    CHECK(held >= 0 && ftruncate(held, limit) == 0);
    int other = open("/tmp/quota-held", O_RDWR);
    CHECK(other >= 0 && unlink("/tmp/quota-held") == 0);
    CHECK(open("/tmp/quota-held", O_RDONLY) == -1 && errno == ENOENT);
    int replacement = open("/tmp/quota-held", O_CREAT | O_EXCL | O_RDWR, 0600);
    char witness = 0;
    CHECK(replacement >= 0 && pread(replacement, &witness, 1, 0) == 0);
    CHECK(pwrite(replacement, "n", 1, 0) == -1 && errno == ENOSPC);
    CHECK(close(held) == 0 && statfs("/tmp", &s) == 0 && !s.f_bavail);
    CHECK(pwrite(other, "x", 1, limit) == -1 && errno == ENOSPC);
    CHECK(close(other) == 0 && statfs("/tmp", &s) == 0 && s.f_bavail == (unsigned long)(limit / BLOCK));
    printf("quota orphan: last independent close restored %lu blocks\n", (unsigned long)s.f_bavail);
    CHECK(pwrite(replacement, "n", 1, 0) == 1 && pread(replacement, &witness, 1, 0) == 1 && witness == 'n');
    CHECK(close(replacement) == 0 && unlink("/tmp/quota-held") == 0);
    CHECK(statfs("/tmp", &s) == 0 && s.f_bavail == (unsigned long)(limit / BLOCK));
    puts("quota orphan: same-name replacement spent the refund only after last close");
#ifdef PRESSURE_FIRST
    CHECK(thaw(sc, id, "isolated") == 0);
#endif
    puts("PEER-PASS");
    return 0;
}
