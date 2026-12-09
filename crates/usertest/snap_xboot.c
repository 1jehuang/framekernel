/* Live snapshot phase 3d two-boot test (scripts/run-qemu-xboot.sh).
 *
 * Boot 1 (no /xboot/in.img): freeze self, EXPORT the sealed image and dump it
 * as hex on stdout between XBOOT-IMG / XBOOT-END markers.
 * Boot 2 (/xboot/in.img present): IMPORT + THAW it. The clone checks its
 * memory, that CLOCK_MONOTONIC resumes from the frozen view (no jump to the
 * new boot's uptime) and that CLOCK_REALTIME moved forward, then exits 42.
 * With /xboot/expect_reject present, IMPORT must fail instead (different or
 * refused host key: the image must not verify).
 *
 * Open-file identity: an fd on an unlinked file (an orphan) is frozen with
 * its bytes. Boot 1 also thaws locally; on both thaws the clone must read
 * the frozen bytes (not a later write by the live process), see nlink 0
 * and a "(deleted)" /proc/self/fd link.
 *
 * Shared memory: the tree is frozen with FREEZE_TREE. The root and a forked
 * child (blocked in read) share an anonymous MAP_SHARED region and a
 * MAP_SHARED mapping of /xboot/shared.dat (staged identically on every
 * boot, unmodified before the freeze). After each thaw the root writes both
 * and wakes the child, which must see the writes, write the second pages,
 * and exit 9; the root must see the child's writes. The live tree must not
 * see a thawed tree's writes.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define RK_FREEZE 0x524b0001UL
#define RK_THAW 0x524b0002UL
#define RK_DROP 0x524b0004UL
#define RK_STATS 0x524b0005UL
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
static int orphan_fd = -1;
#define ORPHAN_LEN 9000
static unsigned char orphan_byte(int i) { return (unsigned char)(i * 7 + 3); }

#define FREEZE_TREE 1UL
#define SHARED_LEN 8192
static unsigned char file_byte(int i) { return (unsigned char)(i * 13 + 1); }
static volatile unsigned char *anon, *fmap;
static int shm_fd = -1, wake[2], ack[2];
static pid_t kid;

/* The child half: blocked in read until the root has written. */
static void kid_body(void) {
    char c;
    if (read(wake[0], &c, 1) != 1) _exit(1);
    fprintf(stderr, "xboot: peer received wake byte\n");
    unsigned char b = 0;
    int bad = anon[0] != 0x11 || fmap[0] != 0x22;
    fprintf(stderr, "xboot: peer checking mapped-file coherence\n");
    bad |= (pread(shm_fd, &b, 1, 0) != 1 || b != 0x22) << 1;
    fprintf(stderr, "xboot: peer read mapped file\n");
    anon[4096] = 0x33;
    fmap[4096] = 0x44;
    fprintf(stderr, "xboot: peer acknowledging updated pages\n");
    if (write(ack[1], "k", 1) != 1) _exit(2);
    fprintf(stderr, "xboot: peer acknowledgement written, exiting\n");
    _exit(bad ? 20 + bad : 9);
}

/* A shared write must reach a mapper that is running (current on another
 * CPU, never parked) when the write privatizes a snapshot-held frame: the
 * zap has to cover running address spaces, not only parked ones. The kid
 * spins on anon[0] without syscalls; 0 on success. */
static int running_mapper_sees_write(void) {
    int ready[2];
    if (pipe(ready) != 0) return 1;
    pid_t k = fork();
    if (k < 0) return 2;
    if (k == 0) {
        unsigned char first = anon[0];
        if (write(ready[1], &first, 1) != 1) _exit(3);
        long long end = ns(CLOCK_MONOTONIC) + 3000000000LL;
        while (anon[0] != 0x55)
            if (ns(CLOCK_MONOTONIC) > end) _exit(4);
        _exit(0);
    }
    char c;
    if (read(ready[0], &c, 1) != 1) return 5;
    usleep(20000); /* the kid is spinning on its CPU */
    anon[0] = 0x55;
    int st;
    if (waitpid(k, &st, 0) != k) return 6;
    close(ready[0]);
    close(ready[1]);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr, "running mapper status %#x\n", st);
        return 7;
    }
    return 0;
}

/* One root round over the shared tree: 0 or a failure bit set. */
static int shm_round(void) {
    char c;
    int st;
    fprintf(stderr, "xboot: exercising anonymous shared write\n");
    anon[0] = 0x11;
    fprintf(stderr, "xboot: exercising file-backed shared write\n");
    fmap[0] = 0x22;
    fprintf(stderr, "xboot: waking shared-memory peer\n");
    if (write(wake[1], "w", 1) != 1) return 1;
    fprintf(stderr, "xboot: peer notification written\n");
    if (read(ack[0], &c, 1) != 1) return 1;
    fprintf(stderr, "xboot: parent received acknowledgement\n");
    int bad = (anon[4096] != 0x33 || fmap[4096] != 0x44) << 1;
    unsigned char b = 0;
    bad |= (pread(shm_fd, &b, 1, 4096) != 1 || b != 0x44) << 2;
    fprintf(stderr, "xboot: parent checked shared pages, waiting for peer\n");
    if (waitpid(kid, &st, 0) != kid) return bad | 8;
    fprintf(stderr, "xboot: parent reaped peer\n");
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 9) {
        fprintf(stderr, "shm kid status %#x\n", st);
        bad |= 16;
    }
    return bad;
}

static int orphan_ok(void) {
    static unsigned char b[ORPHAN_LEN + 16];
    struct stat st;
    if (fstat(orphan_fd, &st) != 0 || st.st_nlink != 0 || st.st_size != ORPHAN_LEN) return 0;
    if (pread(orphan_fd, b, sizeof b, 0) != ORPHAN_LEN) return 0;
    for (int i = 0; i < ORPHAN_LEN; i++)
        if (b[i] != orphan_byte(i)) return 0;
    char lk[64], tgt[256];
    snprintf(lk, sizeof lk, "/proc/self/fd/%d", orphan_fd);
    ssize_t n = readlink(lk, tgt, sizeof tgt - 1);
    if (n < 0) return 0;
    tgt[n] = 0;
    if (strcmp(tgt, "/tmp/xorphan (deleted)") != 0) return 0;
    /* still a writable file */
    return pwrite(orphan_fd, "Z", 1, 0) == 1 && pread(orphan_fd, b, 1, 0) == 1 && b[0] == 'Z';
}

/* Reopen by path: restored anonymous pages or inherited open file
 * descriptors alone do not prove recovery of closed workspace files. */
static const unsigned char dirty[] = "pending\0workspace\n";
static const unsigned char loose[] = "untracked\0bytes\n";
static int workspace_file(const char *path, const unsigned char *want, size_t len, int prepare) {
    int fd = open(path, prepare ? O_WRONLY | O_TRUNC | O_CREAT : O_RDONLY, 0600);
    if (fd < 0) return 0;
    unsigned char bytes[64];
    int ok = prepare ? write(fd, want, len) == (ssize_t)len :
        read(fd, bytes, sizeof bytes) == (ssize_t)len && memcmp(bytes, want, len) == 0;
    return close(fd) == 0 && ok;
}

/* The importer (or live source) keeps this port occupied throughout thaw.
 * The restored tree must be able to bind the same port without SO_REUSE*,
 * and its datagram must never reach the source's queue. */
static struct sockaddr_in loop_addr(void) {
    return (struct sockaddr_in){ .sin_family = AF_INET, .sin_port = htons(22869),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
}
static int hold_port(void) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in addr = loop_addr();
    if (fd >= 0 && bind(fd, (struct sockaddr *)&addr, sizeof addr) == 0) return fd;
    if (fd >= 0) close(fd);
    return -1;
}
static int restored_loopback(void) {
    struct sockaddr_in addr = loop_addr();
    int fd = hold_port();
    char byte = 0;
    if (fd < 0) return 0;
    int ok = sendto(fd, "R", 1, 0, (struct sockaddr *)&addr, sizeof addr) == 1 &&
        recv(fd, &byte, 1, 0) == 1 && byte == 'R';
    return close(fd) == 0 && ok;
}

static int clone_body(void) {
    long long m = ns(CLOCK_MONOTONIC), r = ns(CLOCK_REALTIME);
    struct timespec raw;
    if (syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &raw) != 0) _exit(99);
    long long syscall_m = raw.tv_sec * 1000000000LL + raw.tv_nsec;
    if (!workspace_file("/xboot/tracked", dirty, sizeof dirty, 0) ||
        !workspace_file("/xboot/untracked", loose, sizeof loose, 0)) {
        fprintf(stderr, "xboot: named workspace bytes missing after thaw\n");
        _exit(98);
    }
    if (!restored_loopback()) { perror("xboot: restored loopback"); _exit(97); }
    int bad = canary != 0x5eedf00dUL;
    /* thaw resumes the frozen view: a little later, never the new uptime */
    bad |= (m < frozen_mono || m > frozen_mono + 2000000000LL) << 1;
    bad |= (syscall_m < frozen_mono || syscall_m > frozen_mono + 2000000000LL) << 5;
    fprintf(stderr, "xboot: thaw clock delta ns: libc=%lld syscall=%lld realtime=%lld\n",
            m - frozen_mono, syscall_m - frozen_mono, r - frozen_real);
    bad |= (r < frozen_real) << 2;
    bad |= !orphan_ok() << 3;
    fprintf(stderr, "xboot: clone verified named workspace files\n");
    int sr = shm_round();
    if (sr) fprintf(stderr, "clone shm_round=%#x\n", sr);
    bad |= (sr != 0) << 4;
    if (bad) fprintf(stderr, "clone bad=%d mono %lld->%lld real %lld->%lld\n", bad, frozen_mono, m, frozen_real, r);
    _exit(bad ? 100 + bad : 42);
}

static int export_stage(int sc) {
    CHECK(workspace_file("/xboot/tracked", dirty, sizeof dirty, 1));
    CHECK(workspace_file("/xboot/untracked", loose, sizeof loose, 1));
    canary = 0x5eedf00dUL;
    static unsigned char pat[ORPHAN_LEN];
    for (int i = 0; i < ORPHAN_LEN; i++) pat[i] = orphan_byte(i);
    orphan_fd = open("/tmp/xorphan", O_RDWR | O_CREAT | O_TRUNC, 0600);
    CHECK(orphan_fd >= 0);
    CHECK(write(orphan_fd, pat, ORPHAN_LEN) == ORPHAN_LEN);
    CHECK(unlink("/tmp/xorphan") == 0);
    anon = mmap(NULL, SHARED_LEN, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(anon != MAP_FAILED);
    anon[0] = 'A'; /* page 1 stays untouched (not resident) */
    shm_fd = open("/xboot/shared.dat", O_RDWR);
    CHECK(shm_fd >= 0);
    fmap = mmap(NULL, SHARED_LEN, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    CHECK(fmap != MAP_FAILED);
    CHECK(fmap[0] == file_byte(0) && fmap[SHARED_LEN - 1] == file_byte(SHARED_LEN - 1));
    CHECK(pipe(wake) == 0 && pipe(ack) == 0);
    kid = fork();
    CHECK(kid >= 0);
    if (kid == 0) kid_body();
    usleep(100000); /* the child parks in read() */
    fprintf(stderr, "xboot: freezing tree\n");
    frozen_mono = ns(CLOCK_MONOTONIC);
    frozen_real = ns(CLOCK_REALTIME);
    long id = syscall(SYS_ioctl, sc, RK_FREEZE, FREEZE_TREE);
    if (id == 0) clone_body();
    fprintf(stderr, "xboot: freeze returned %ld\n", id);
    CHECK(id > 0);
    /* The live process changes its copy; the snapshot must not see it. */
    CHECK(pwrite(orphan_fd, "LIVE", 4, 0) == 4);
    int st;
    fprintf(stderr, "xboot: thawing snapshot\n");
    int held = hold_port();
    CHECK(held >= 0);
    long c = syscall(SYS_ioctl, sc, RK_THAW, id);
    fprintf(stderr, "xboot: thaw returned %ld\n", c);
    CHECK(c > 0 && waitpid(c, &st, 0) == c && WIFEXITED(st));
    if (WEXITSTATUS(st) != 42) fprintf(stderr, "local clone exit %d\n", WEXITSTATUS(st));
    CHECK(WEXITSTATUS(st) == 42);
    char stray;
    CHECK(recv(held, &stray, 1, 0) == -1 && errno == EAGAIN);
    CHECK(close(held) == 0);
    fprintf(stderr, "xboot: live and restored loopback queues stayed separate\n");
    char four[4];
    CHECK(pread(orphan_fd, four, 4, 0) == 4 && memcmp(four, "LIVE", 4) == 0);
    /* The thawed tree's shared writes stay in the thawed tree. */
    CHECK(anon[0] == 'A' && anon[4096] == 0 && fmap[0] == file_byte(0));
    CHECK(running_mapper_sees_write() == 0);
    CHECK(shm_round() == 0);
    printf("XBOOT-LOCAL-THAWED\n");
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
    static const unsigned char base[] = "base\n";
    off_t n = lseek(fd, 0, SEEK_END);
    CHECK(n > 4096);
    unsigned char *img = malloc(n);
    CHECK(img != NULL);
    CHECK(pread(fd, img, n, 0) == n);
    struct { unsigned long buf, len; } im = {(unsigned long)img, (unsigned long)n};
    int reject = access("/xboot/expect_reject", F_OK) == 0;
    unsigned long stats[4];
    CHECK(syscall(SYS_ioctl, sc, RK_STATS, stats) == 0 && stats[2] == 0);
    if (!reject) {
        /* The fresh receiver must reject an incomplete copy without publishing
         * a handle or changing its live namespace. Retry the intact image. */
        im.len--;
        CHECK(raw_err(syscall(SYS_ioctl, sc, RK_IMPORT, &im)) == -EINVAL);
        CHECK(syscall(SYS_ioctl, sc, RK_STATS, stats) == 0 && stats[2] == 0);
        CHECK(workspace_file("/xboot/tracked", base, sizeof base - 1, 0));
        CHECK(access("/xboot/untracked", F_OK) == -1 && errno == ENOENT);
        printf("XBOOT-TRUNCATED-UNPUBLISHED\n");
        im.len++;
    }
    long id = raw_err(syscall(SYS_ioctl, sc, RK_IMPORT, &im));
    CHECK(workspace_file("/xboot/tracked", base, sizeof base - 1, 0));
    CHECK(access("/xboot/untracked", F_OK) == -1 && errno == ENOENT);
    if (reject) {
        CHECK(id == -EINVAL || id == -EPERM);
        CHECK(syscall(SYS_ioctl, sc, RK_STATS, stats) == 0 && stats[2] == 0);
        printf("XBOOT-REJECTED %ld\n", id);
        return 0;
    }
    if (id <= 0) fprintf(stderr, "import -> %ld\n", id);
    CHECK(id > 0);
    CHECK(syscall(SYS_ioctl, sc, RK_STATS, stats) == 0 && stats[2] == 1);
    int st;
    fprintf(stderr, "xboot: thawing snapshot\n");
    int held = hold_port();
    CHECK(held >= 0);
    long c = syscall(SYS_ioctl, sc, RK_THAW, id);
    fprintf(stderr, "xboot: thaw returned %ld\n", c);
    CHECK(c > 0 && waitpid(c, &st, 0) == c && WIFEXITED(st));
    if (WEXITSTATUS(st) != 42) fprintf(stderr, "xboot clone exit %d\n", WEXITSTATUS(st));
    CHECK(WEXITSTATUS(st) == 42);
    char stray;
    CHECK(recv(held, &stray, 1, 0) == -1 && errno == EAGAIN);
    CHECK(close(held) == 0);
    fprintf(stderr, "xboot: live and restored loopback queues stayed separate\n");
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
