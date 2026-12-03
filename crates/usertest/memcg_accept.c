/* Guest acceptance for cgroup v2 memory.max: memory.current/max/events
 * files, OOM kill (SIGKILL) of a task faulting past memory.max, ENOMEM from
 * a syscall whose user copy faults past memory.max, uncharge on free, and
 * memory.max parsing. With "--require" (the rust-kernel runner) a missing
 * or read-only cgroup is a failure; without it (host bwrap validation) the
 * test skips. */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define CG "/sys/fs/cgroup/"
#define PAGE 4096L

#define CHECK(n, cond)                                                       \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "memcg_accept: check %d failed (errno %d)\n", n, \
                    errno);                                                  \
            return n;                                                        \
        }                                                                    \
    } while (0)

static int read_text(const char *name, char *buf, size_t cap) {
    int fd = open(name, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n < 0) return -1;
    buf[n] = 0;
    return 0;
}

static long read_long(const char *name) {
    char buf[64];
    if (read_text(name, buf, sizeof buf)) return -1;
    return strtol(buf, NULL, 10);
}

/* write(2) result of `text` into memory.max: 0 or -errno. */
static int set_max(const char *text) {
    int fd = open(CG "memory.max", O_WRONLY);
    if (fd < 0) return -errno;
    ssize_t n = write(fd, text, strlen(text));
    int e = errno;
    close(fd);
    return n == (ssize_t)strlen(text) ? 0 : -e;
}

static int set_max_bytes(long bytes) {
    char buf[32];
    snprintf(buf, sizeof buf, "%ld\n", bytes);
    return set_max(buf);
}

static long oom_kills(void) {
    char buf[256];
    if (read_text(CG "memory.events", buf, sizeof buf)) return -1;
    char *p = strstr(buf, "oom_kill ");
    return p ? strtol(p + 9, NULL, 10) : -1;
}

int main(int argc, char **argv) {
    int require = argc > 1 && !strcmp(argv[1], "--require");
    char buf[64];
    if (read_text(CG "memory.max", buf, sizeof buf) || set_max("max\n") != 0) {
        if (require) {
            int fd = open(CG "memory.max", O_RDONLY);
            int e1 = fd < 0 ? errno : 0;
            if (fd >= 0) close(fd);
            int w = set_max("max\n");
            fprintf(stderr, "memcg_accept: cgroup memory files unavailable (open ro errno %d, write %d)\n", e1, w);
            return 1;
        }
        printf("memcg_accept: skipped (no writable cgroup memory.max)\n");
        return 0;
    }
    CHECK(2, read_text(CG "memory.max", buf, sizeof buf) == 0 && !strcmp(buf, "max\n"));
    long base = read_long(CG "memory.current");
    CHECK(3, base > 0 && base % PAGE == 0);
    CHECK(4, set_max("bogus\n") == -EINVAL);
    long kills0 = oom_kills();
    CHECK(5, kills0 >= 0);

    /* 1. A child faulting 4096 pages under a 256-page headroom is OOM killed. */
    pid_t pid = fork();
    CHECK(6, pid >= 0);
    if (pid == 0) {
        long cur = read_long(CG "memory.current");
        if (set_max_bytes(cur + 256 * PAGE) != 0) _exit(40);
        char *p = mmap(NULL, 4096 * PAGE, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) _exit(41);
        for (long i = 0; i < 4096; i++) p[i * PAGE] = 1;
        _exit(42); /* must not be reached */
    }
    int st = 0;
    CHECK(7, waitpid(pid, &st, 0) == pid);
    CHECK(8, WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL);
    CHECK(9, oom_kills() == kills0 + 1);
    /* The dead child's frames were uncharged. */
    CHECK(10, set_max("max\n") == 0);
    CHECK(11, read_long(CG "memory.current") <= base + 16 * PAGE);

    /* 2. A syscall whose user copy faults past memory.max gets ENOMEM and
     * the caller survives. */
    static char src[64 * 4096];
    memset(src, 'x', sizeof src);
    int fd = open("/workspace/memcg-src.bin", O_RDWR | O_CREAT | O_TRUNC, 0600);
    CHECK(12, fd >= 0);
    for (size_t off = 0; off < sizeof src;) {
        ssize_t w = write(fd, src + off, sizeof src - off);
        CHECK(13, w > 0);
        off += (size_t)w;
    }
    char *dst = mmap(NULL, sizeof src, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(14, dst != MAP_FAILED);
    CHECK(15, set_max_bytes(read_long(CG "memory.current") + 4 * PAGE) == 0);
    ssize_t n = pread(fd, dst, sizeof src, 0);
    int e = errno;
    CHECK(16, set_max("max\n") == 0);
    CHECK(17, (n == -1 && e == ENOMEM) || (n > 0 && n < (ssize_t)sizeof src));
    CHECK(18, n == -1 || dst[0] == 'x');

    /* 3. Unmapping returns the charge. */
    long before = read_long(CG "memory.current");
    CHECK(19, munmap(dst, sizeof src) == 0);
    CHECK(20, read_long(CG "memory.current") < before);
    close(fd);
    unlink("/workspace/memcg-src.bin");

    /* 4. Limits round down to pages; "max" restores no limit. */
    CHECK(21, set_max("1000000\n") == 0);
    CHECK(22, read_text(CG "memory.max", buf, sizeof buf) == 0 && !strcmp(buf, "999424\n"));
    CHECK(23, set_max("max\n") == 0);
    printf("memcg_accept: memory.max OOM kill, ENOMEM, uncharge, parsing ok (oom_kill=%ld)\n",
           oom_kills());
    return 0;
}
