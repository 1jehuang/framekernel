/* Live snapshot phase 3d two-boot test (scripts/run-qemu-xboot.sh).
 *
 * Boot 1 (no /xboot/in.img): freeze self, EXPORT the sealed image and dump it
 * as hex on stdout between XBOOT-IMG / XBOOT-END markers.
 * Boot 2 (/xboot/in.img present): IMPORT + THAW it. The clone checks its
 * memory, that CLOCK_MONOTONIC resumes from the frozen view (no jump to the
 * new boot's uptime) and that CLOCK_REALTIME moved forward, then exits 42.
 * With /xboot/expect_reject present, IMPORT must fail instead (different or
 * refused host key: the image must not verify).
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define RK_FREEZE 0x524b0001UL
#define RK_THAW 0x524b0002UL
#define RK_DROP 0x524b0004UL
#define RK_EXPORT 0x524b0008UL
#define RK_IMPORT 0x524b0009UL

#define CHECK(c)                                                          \
    do {                                                                  \
        if (!(c)) {                                                       \
            fprintf(stderr, "snap_xboot: CHECK failed line %d: %s\n", __LINE__, #c); \
            return 1;                                                     \
        }                                                                 \
    } while (0)

static long raw_err(long r) { return r == -1 ? -errno : r; }
static long long ns(int clk) {
    struct timespec t;
    clock_gettime(clk, &t);
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}

static volatile unsigned long canary;
static long long frozen_mono, frozen_real;

static int clone_body(void) {
    long long m = ns(CLOCK_MONOTONIC), r = ns(CLOCK_REALTIME);
    int bad = canary != 0x5eedf00dUL;
    /* thaw resumes the frozen view: a little later, never the new uptime */
    bad |= (m < frozen_mono || m > frozen_mono + 2000000000LL) << 1;
    bad |= (r < frozen_real) << 2;
    if (bad) fprintf(stderr, "clone bad=%d mono %lld->%lld real %lld->%lld\n", bad, frozen_mono, m, frozen_real, r);
    _exit(bad ? 100 + bad : 42);
}

static int export_stage(int sc) {
    canary = 0x5eedf00dUL;
    frozen_mono = ns(CLOCK_MONOTONIC);
    frozen_real = ns(CLOCK_REALTIME);
    long id = syscall(SYS_ioctl, sc, RK_FREEZE, 0);
    if (id == 0) clone_body();
    CHECK(id > 0);
    size_t cap = 64 << 20;
    unsigned char *img = mmap(NULL, cap, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(img != MAP_FAILED);
    struct { unsigned long id, buf, len; } ex = {(unsigned long)id, (unsigned long)img, cap};
    long n = syscall(SYS_ioctl, sc, RK_EXPORT, &ex);
    CHECK(n > 4096);
    CHECK(syscall(SYS_ioctl, sc, RK_DROP, id) == 0);
    printf("XBOOT-IMG n=%ld\n", n);
    static const char hx[] = "0123456789abcdef";
    char line[2 * 2048 + 2];
    for (long off = 0; off < n; off += 2048) {
        long k = n - off < 2048 ? n - off : 2048;
        for (long i = 0; i < k; i++) {
            line[2 * i] = hx[img[off + i] >> 4];
            line[2 * i + 1] = hx[img[off + i] & 15];
        }
        line[2 * k] = '\n';
        CHECK(fwrite(line, 1, 2 * k + 1, stdout) == (size_t)(2 * k + 1));
    }
    printf("XBOOT-END\n");
    printf("[acct] snapshot xboot image bytes=%ld\n", n);
    fflush(stdout);
    return 0;
}

static int import_stage(int sc, int fd) {
    off_t n = lseek(fd, 0, SEEK_END);
    CHECK(n > 4096);
    unsigned char *img = malloc(n);
    CHECK(img != NULL);
    CHECK(pread(fd, img, n, 0) == n);
    struct { unsigned long buf, len; } im = {(unsigned long)img, (unsigned long)n};
    long id = raw_err(syscall(SYS_ioctl, sc, RK_IMPORT, &im));
    if (access("/xboot/expect_reject", F_OK) == 0) {
        CHECK(id == -EINVAL || id == -EPERM);
        printf("XBOOT-REJECTED %ld\n", id);
        return 0;
    }
    if (id <= 0) fprintf(stderr, "import -> %ld\n", id);
    CHECK(id > 0);
    int st;
    long c = syscall(SYS_ioctl, sc, RK_THAW, id);
    CHECK(c > 0 && waitpid(c, &st, 0) == c && WIFEXITED(st));
    if (WEXITSTATUS(st) != 42) fprintf(stderr, "xboot clone exit %d\n", WEXITSTATUS(st));
    CHECK(WEXITSTATUS(st) == 42);
    CHECK(syscall(SYS_ioctl, sc, RK_DROP, id) == 0);
    printf("XBOOT-THAWED\n");
    return 0;
}

int main(void) {
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    int sc = open("/proc/rk/snapshot", O_RDONLY);
    CHECK(sc >= 0);
    int fd = open("/xboot/in.img", O_RDONLY);
    int r = fd >= 0 ? import_stage(sc, fd) : export_stage(sc);
    fflush(stdout);
    return r;
}
