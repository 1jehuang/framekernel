/* Guest acceptance for cgroup v2 memory.max: memory.current/max/events
 * files, memcg OOM kill (SIGKILL) of a task faulting past memory.max from
 * user mode or from a syscall's usercopy (Linux charges in the fault and
 * OOM-kills there), the control-plane quota acting as the parent cgroup's
 * memory.max, uncharge on free, and
 * memory.max parsing. With "--require" (the rust-kernel runner) a missing
 * or read-only cgroup is a failure; without it (host bwrap validation) the
 * test skips. */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <netinet/in.h>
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

static void *gate_thread(void *arg) {
    char c;
    (void)read(*(int *)arg, &c, 1);
    return NULL;
}

static void *nop_thread(void *arg) { return arg; }

/* Fork up to `depth` levels, 4 children each, until fork fails; every task
 * reaps its children. Returns 0 iff a fork failed only with EAGAIN and
 * pids.current never exceeded pids.max. */
static int bomb(int depth) {
    pid_t kids[4];
    int n = 0, bad = 0;
    if (read_long(CG "pids.current") > read_long(CG "pids.max")) return 1;
    for (; depth > 0 && n < 4; n++) {
        pid_t k = fork();
        if (k == 0) _exit(bomb(depth - 1));
        if (k < 0) {
            bad |= errno != EAGAIN;
            break;
        }
        kids[n] = k;
    }
    for (int i = 0; i < n; i++) {
        int st;
        if (waitpid(kids[i], &st, 0) != kids[i] || !WIFEXITED(st) || WEXITSTATUS(st)) bad = 1;
    }
    return bad;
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

    /* 2. A syscall whose usercopy faults past memory.max takes the Linux
     * memcg OOM path: the caller is SIGKILLed before returning to user mode
     * (copy_to_user into an untouched buffer: read; copy_from_user from an
     * untouched buffer: write). */
    static char src[64 * 4096];
    memset(src, 'x', sizeof src);
    int fd = open("/workspace/memcg-src.bin", O_RDWR | O_CREAT | O_TRUNC, 0600);
    CHECK(12, fd >= 0);
    for (size_t off = 0; off < sizeof src;) {
        ssize_t w = write(fd, src + off, sizeof src - off);
        CHECK(13, w > 0);
        off += (size_t)w;
    }
    for (int mode = 0; mode < 2; mode++) {
        long kills = oom_kills();
        pid = fork();
        CHECK(14, pid >= 0);
        if (pid == 0) {
            char *buf2 = mmap(NULL, sizeof src, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (buf2 == MAP_FAILED) _exit(41);
            if (set_max_bytes(read_long(CG "memory.current") + 4 * PAGE) != 0) _exit(40);
            if (mode == 0)
                (void)pread(fd, buf2, sizeof src, 0);
            else
                (void)pwrite(fd, buf2, sizeof src, 0);
            _exit(42); /* must not be reached */
        }
        CHECK(15, waitpid(pid, &st, 0) == pid);
        CHECK(16, WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL);
        CHECK(17, oom_kills() == kills + 1);
        CHECK(18, set_max("max\n") == 0);
    }

    /* 2b. Fork copy-on-write at memory.max: fork itself charges no data
     * page, so it succeeds at the limit; the child's first write to each
     * shared page charges the CoW copy, and past memory.max that is a memcg
     * OOM kill, whether the write is from user mode (mode 0) or a syscall's
     * copy_to_user (mode 1, pread). The parent's pages stay intact.
     * Mode 1 repeats: the usercopy OOM mark is per CPU, and one left behind
     * by the killed grandchild used to OOM-kill the waiting middle process
     * when it next returned from a syscall on that CPU (smp4 flake). */
    for (int it = 0; it < 9; it++) {
        int mode = it ? 1 : 0;
        long kills = oom_kills();
        pid = fork();
        CHECK(80, pid >= 0);
        if (pid == 0) {
            long n = 256;
            char *p = mmap(NULL, n * PAGE, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (p == MAP_FAILED) _exit(41);
            for (long i = 0; i < n; i++) p[i * PAGE] = 'a';
            if (set_max_bytes(read_long(CG "memory.current") + 16 * PAGE) != 0) _exit(40);
            pid_t g = fork();
            if (g < 0) _exit(43);
            if (g == 0) {
                if (mode == 0)
                    for (long i = 0; i < n; i++) p[i * PAGE] = 'b';
                else
                    for (long i = 0; i < n; i++) (void)pread(fd, p + i * PAGE, PAGE, 0);
                _exit(42); /* must not be reached */
            }
            int gs = 0;
            if (waitpid(g, &gs, 0) != g) _exit(44);
            if (!WIFSIGNALED(gs) || WTERMSIG(gs) != SIGKILL) _exit(45);
            for (long i = 0; i < n; i++)
                if (p[i * PAGE] != 'a') _exit(46);
            _exit(0);
        }
        CHECK(81, waitpid(pid, &st, 0) == pid);
        if (!WIFEXITED(st) || WEXITSTATUS(st) != 0)
            fprintf(stderr, "memcg_accept: cow case mode %d status %#x\n", mode, st);
        CHECK(82, WIFEXITED(st) && WEXITSTATUS(st) == 0);
        CHECK(83, oom_kills() == kills + 1);
        CHECK(84, set_max("max\n") == 0);
    }

    /* 3. Unmapping returns the charge. */
    char *dst = mmap(NULL, sizeof src, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(19, dst != MAP_FAILED);
    CHECK(19, pread(fd, dst, 4096, 0) == 4096 && dst[0] == 'x');
    memset(dst, 1, sizeof src);
    long before = read_long(CG "memory.current");
    CHECK(20, munmap(dst, sizeof src) == 0);
    CHECK(20, read_long(CG "memory.current") <= before - 64 * PAGE);
    close(fd);
    unlink("/workspace/memcg-src.bin");

    /* 4. The control-plane quota is the parent cgroup's memory.max: the
     * tenant may write "max" (and reads back its own value), yet a child
     * faulting 512 MiB is OOM killed at the 64 MiB quota. */
    CHECK(24, set_max("max\n") == 0);
    CHECK(25, read_text(CG "memory.max", buf, sizeof buf) == 0 && !strcmp(buf, "max\n"));
    long kills = oom_kills();
    pid = fork();
    CHECK(26, pid >= 0);
    if (pid == 0) {
        /* 512 MiB: the 64 MiB headroom is relative to the global charge,
         * which drifts down while earlier tenants' frames are released
         * (large images such as the Jcode rootfs). Still must OOM kill. */
        long pages = 131072;
        char *p = mmap(NULL, pages * PAGE, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) _exit(41);
        for (long i = 0; i < pages; i++) p[i * PAGE] = 1;
        _exit(42);
    }
    CHECK(27, waitpid(pid, &st, 0) == pid);
    if (require) CHECK(28, WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL && oom_kills() == kills + 1);

    /* 5. Limits round down to pages; "max" restores no limit. */
    CHECK(21, set_max("1000000\n") == 0);
    CHECK(22, read_text(CG "memory.max", buf, sizeof buf) == 0 && !strcmp(buf, "999424\n"));
    CHECK(23, set_max("max\n") == 0);

    /* 6. pids.max (rust-kernel only): forks are charged at creation and
     * fail with EAGAIN at the limit, a zombie stays charged until reaped,
     * reaping releases every charge, and "max" stays under the ceiling. */
    if (require) {
        long base = read_long(CG "pids.current");
        CHECK(30, base >= 0);
        int fd = open(CG "pids.max", O_WRONLY);
        CHECK(31, fd >= 0);
        snprintf(buf, sizeof buf, "%ld\n", base + 5);
        CHECK(31, write(fd, buf, strlen(buf)) == (ssize_t)strlen(buf));
        close(fd);
        int gate[2];
        CHECK(32, pipe(gate) == 0);
        pid_t kids[16];
        int n = 0;
        for (; n < 16; n++) {
            pid_t k = fork();
            if (k == 0) {
                char c;
                close(gate[1]);
                (void)read(gate[0], &c, 1);
                _exit(0);
            }
            if (k < 0) break;
            kids[n] = k;
        }
        CHECK(33, n == 5 && errno == EAGAIN);
        CHECK(34, read_long(CG "pids.current") == base + 5);
        close(gate[1]);
        close(gate[0]);
        /* Exited but unreaped: still charged. */
        CHECK(35, waitpid(kids[0], &st, 0) == kids[0]);
        CHECK(36, read_long(CG "pids.current") == base + 4);
        for (int i = 1; i < n; i++) CHECK(37, waitpid(kids[i], &st, 0) == kids[i]);
        CHECK(38, read_long(CG "pids.current") == base);
        fd = open(CG "pids.max", O_WRONLY);
        CHECK(39, fd >= 0 && write(fd, "max\n", 4) == 4);
        close(fd);
        long max = read_long(CG "pids.max");
        CHECK(39, max > base + 5 && max <= 4096);
        pid = fork();
        if (pid == 0) _exit(0);
        CHECK(40, pid > 0 && waitpid(pid, &st, 0) == pid);

        /* Threads are tasks: CLONE_THREAD is charged and an exited thread
         * releases its charge (200 spawn/join cycles under a limit of 2). */
        fd = open(CG "pids.max", O_WRONLY);
        snprintf(buf, sizeof buf, "%ld\n", base + 2);
        CHECK(41, fd >= 0 && write(fd, buf, strlen(buf)) == (ssize_t)strlen(buf));
        close(fd);
        CHECK(42, pipe(gate) == 0);
        pthread_t th[3];
        CHECK(43, pthread_create(&th[0], NULL, gate_thread, &gate[0]) == 0);
        CHECK(43, pthread_create(&th[1], NULL, gate_thread, &gate[0]) == 0);
        CHECK(44, pthread_create(&th[2], NULL, gate_thread, &gate[0]) == EAGAIN);
        CHECK(45, read_long(CG "pids.current") == base + 2);
        close(gate[1]);
        CHECK(46, pthread_join(th[0], NULL) == 0 && pthread_join(th[1], NULL) == 0);
        close(gate[0]);
        for (int i = 0; i < 200; i++) {
            pthread_t t;
            CHECK(47, pthread_create(&t, NULL, nop_thread, NULL) == 0);
            CHECK(47, pthread_join(t, NULL) == 0);
        }
        CHECK(48, read_long(CG "pids.current") == base);

        /* Fork bomb: every task forks until EAGAIN; the tenant stays at
         * pids.max and everything is released once the tree is reaped. */
        fd = open(CG "pids.max", O_WRONLY);
        snprintf(buf, sizeof buf, "%ld\n", base + 64);
        CHECK(49, fd >= 0 && write(fd, buf, strlen(buf)) == (ssize_t)strlen(buf));
        close(fd);
        pid = fork();
        CHECK(50, pid >= 0);
        if (pid == 0) _exit(bomb(6));
        CHECK(51, waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
        CHECK(52, read_long(CG "pids.current") == base);
        fd = open(CG "pids.max", O_WRONLY);
        CHECK(54, fd >= 0 && write(fd, "max\n", 4) == 4);
        close(fd);
        printf("memcg_accept: pids.max fork/thread/fork-bomb charging ok\n");
    }
    /* fs.file-max: tenant kernel objects (pipes, eventfds, sockets) are
     * charged at creation (ENFILE at the limit) and released on close/exit.
     * Only where the tenant may set its own limit (rust-kernel). */
    int fm = open("/proc/sys/fs/file-max", O_WRONLY);
    if (fm >= 0) {
        char nr[64];
        long a0 = read_long("/proc/sys/fs/file-nr");
        CHECK(60, a0 >= 0);
        char lim[32];
        snprintf(lim, sizeof lim, "%ld\n", a0 + 10);
        CHECK(61, write(fm, lim, strlen(lim)) == (ssize_t)strlen(lim));
        close(fm);
        int p[8][2], np = 0;
        while (np < 8 && pipe(p[np]) == 0) np++;
        CHECK(62, np == 5 && errno == ENFILE);
        CHECK(63, read_long("/proc/sys/fs/file-nr") == a0 + 10);
        int sv[2];
        CHECK(64, eventfd(0, 0) < 0 && errno == ENFILE);
        CHECK(64, socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0 && errno == ENFILE);
        CHECK(64, socket(AF_INET, SOCK_STREAM, 0) < 0 && errno == ENFILE);
        /* A dup shares the object: no new charge. */
        int d = dup(p[0][0]);
        CHECK(65, d >= 0 && read_long("/proc/sys/fs/file-nr") == a0 + 10);
        close(d);
        for (int i = 0; i < np; i++) { close(p[i][0]); close(p[i][1]); }
        CHECK(66, read_long("/proc/sys/fs/file-nr") == a0);
        /* A child's objects die with it (exit releases every charge). */
        pid_t c = fork();
        CHECK(67, c >= 0);
        if (c == 0) {
            int q[2];
            for (int i = 0; i < 4; i++) if (pipe(q) != 0) _exit(1);
            _exit(read_long("/proc/sys/fs/file-nr") == a0 + 8 ? 0 : 2);
        }
        int cst;
        CHECK(67, waitpid(c, &cst, 0) == c && WIFEXITED(cst) && WEXITSTATUS(cst) == 0);
        CHECK(68, read_long("/proc/sys/fs/file-nr") == a0);
        /* The tenant cannot lift the control-plane ceiling. */
        fm = open("/proc/sys/fs/file-max", O_WRONLY);
        CHECK(69, fm >= 0 && write(fm, "100000000\n", 10) == 10);
        close(fm);
        CHECK(69, read_text("/proc/sys/fs/file-max", nr, sizeof nr) == 0 && atol(nr) < 100000000 && atol(nr) > a0);
        printf("memcg_accept: fs.file-max kernel-object charging ok (ENFILE, dup, close, exit)\n");
    }
    /* CoW disk delta: statfs reports the sandbox's block and inode quota;
     * zero-byte names are charged (ENOSPC at f_files) and released. */
    {
        struct statfs sf;
        CHECK(70, statfs("/tmp", &sf) == 0 && sf.f_files == 2048 && sf.f_ffree <= sf.f_files);
        long ffree0 = (long)sf.f_ffree;
        CHECK(70, sf.f_blocks > 0 && sf.f_bfree <= sf.f_blocks);
        CHECK(71, mkdir("/tmp/dq", 0755) == 0);
        char nm[64];
        int made = 0;
        for (;;) {
            snprintf(nm, sizeof nm, "/tmp/dq/f%d", made);
            int f = open(nm, O_CREAT | O_WRONLY | O_EXCL, 0644);
            if (f < 0) break;
            close(f);
            made++;
        }
        CHECK(72, errno == ENOSPC && made == ffree0 - 1);
        CHECK(73, mkdir("/tmp/dq2", 0755) < 0 && errno == ENOSPC);
        CHECK(73, statfs("/tmp", &sf) == 0 && sf.f_ffree == 0);
        /* Rename churn at the ceiling neither fails nor leaks. */
        for (int i = 0; i < 50; i++)
            CHECK(74, rename(i % 2 ? "/tmp/dq/g" : "/tmp/dq/f0", i % 2 ? "/tmp/dq/f0" : "/tmp/dq/g") == 0);
        for (int i = 0; i < made; i++) {
            snprintf(nm, sizeof nm, "/tmp/dq/f%d", i);
            CHECK(75, unlink(nm) == 0);
        }
        CHECK(75, rmdir("/tmp/dq") == 0);
        CHECK(76, statfs("/tmp", &sf) == 0 && (long)sf.f_ffree == ffree0);
        printf("memcg_accept: CoW delta inode quota ok (statfs, ENOSPC, rename churn, release)\n");
    }
    printf("memcg_accept: memory.max OOM kill (fault, read, write, quota), uncharge, parsing ok (oom_kill=%ld)\n",
           oom_kills());
    return 0;
}
