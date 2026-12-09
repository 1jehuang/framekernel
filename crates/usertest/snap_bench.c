/* Live-snapshot benchmark of a Jcode-style workspace (matched 4-way bench).
 *
 * Workspace: DIR/src (200 small .rs files), DIR/.git (a real `git init` +
 * commit of src when git exists), DIR/target/debug/{deps,.fingerprint}
 * (blobs filling SIZE_MB, like a warm cargo target dir). Process tree: the
 * root R, a shell-like child S holding 16 target files open, and its worker
 * W with RSS_MB of touched anonymous memory; S and W block on a pipe.
 *
 * "First command" (identical on every system): `git status --porcelain`
 * (when git exists) plus a cargo-style freshness walk that stats every file
 * under target/ and reads every .fingerprint file.
 *
 *   snap_bench rk   SIZE_MB RSS_MB SAMPLES TAG [DIR]
 *     rust-kernel: /proc/rk/snapshot FREEZE(tree) / THAW / THAW. Per sample:
 *       freeze  FREEZE ioctl (whole tree)
 *       thaw    first THAW (root clone pid back)
 *       fork    second THAW of the same snapshot while the first clone runs
 *       first_cmd  THAW start -> clone posted its first-command result
 *       cmd     the first command alone, inside the clone
 *   snap_bench hold SIZE_MB RSS_MB TAG TRIGGER [DIR]
 *     External checkpointers (Firecracker, runsc, CRIU): build, print
 *     "[TAG] ready", wait for TRIGGER ("-" = a line on stdin, else poll the
 *     path every 1 ms), run the first command once, print
 *     "[TAG] restored cmd_ns=N ok=1", exit. The host times freeze/thaw/fork.
 *
 * Output lines: "[TAG] snap_<SIZE>m_<metric> sample=I rc=0 ns=N" (the
 * baseline-runner format, so scripts/snap-table.py reads all systems alike).
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define RK_FREEZE 0x524b0001UL
#define RK_THAW 0x524b0002UL
#define RK_DROP 0x524b0004UL
#define RK_STATS 0x524b0005UL
#define RK_POST 0x524b0006UL
#define RK_COLLECT 0x524b0007UL
#define FREEZE_TREE 1UL

static const char *dir = "/workspace/snapws";
static int have_git;
static int ctl[2]; /* R holds ctl[1]; S and W block reading ctl[0] */

static long now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000000L + t.tv_nsec;
}

static void die(const char *what) {
    fprintf(stderr, "snap_bench: %s: %s\n", what, strerror(errno));
    exit(2);
}

static void mkdirp(const char *p) {
    char b[512];
    snprintf(b, sizeof b, "%s", p);
    for (char *s = b + 1; *s; s++)
        if (*s == '/') {
            *s = 0;
            mkdir(b, 0755);
            *s = '/';
        }
    if (mkdir(b, 0755) != 0 && errno != EEXIST) die(p);
}

static void put(const char *path, const char *buf, size_t len) {
    int f = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (f < 0) die(path);
    while (len) {
        ssize_t w = write(f, buf, len);
        if (w <= 0) die(path);
        buf += w;
        len -= (size_t)w;
    }
    close(f);
}

static int run(char *const argv[]) {
    pid_t p = fork();
    if (p < 0) return -1;
    if (p == 0) {
        int n = open("/dev/null", O_RDWR);
        if (n >= 0) {
            dup2(n, 1);
            dup2(n, 2);
        }
        execv(argv[0], argv);
        _exit(127);
    }
    int st;
    if (waitpid(p, &st, 0) != p) return -1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128;
}

static const char *git_bin(void) {
    static const char *c[] = {"/usr/bin/git", "/bin/git", 0};
    for (int i = 0; c[i]; i++)
        if (access(c[i], X_OK) == 0) return c[i];
    return 0;
}

/* Deterministic, non-constant content (no accidental dedup/zero pages). */
static void fill(char *b, size_t n, unsigned seed) {
    uint64_t x = 0x9e3779b97f4a7c15ULL ^ seed;
    for (size_t i = 0; i + 8 <= n; i += 8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        memcpy(b + i, &x, 8);
    }
}

static void build_workspace(long size_mb) {
    char p[512];
    snprintf(p, sizeof p, "%s/src", dir);
    mkdirp(p);
    snprintf(p, sizeof p, "%s/target/debug/deps", dir);
    mkdirp(p);
    snprintf(p, sizeof p, "%s/target/debug/.fingerprint", dir);
    mkdirp(p);
    char src[512];
    for (int i = 0; i < 200; i++) {
        int n = snprintf(src, sizeof src, "pub fn f%d(x: u64) -> u64 { x.wrapping_mul(%d) }\n", i, i * 7 + 1);
        snprintf(p, sizeof p, "%s/src/m%03d.rs", dir, i);
        put(p, src, (size_t)n);
    }
    snprintf(p, sizeof p, "%s/Cargo.toml", dir);
    const char *toml = "[package]\nname = \"ws\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
    put(p, toml, strlen(toml));
    snprintf(p, sizeof p, "%s/.gitignore", dir);
    put(p, "/target\n", 8);
    const char *git = git_bin();
    have_git = git != 0;
    if (have_git) {
        char *a1[] = {(char *)git, "-C", (char *)dir, "init", "-q", 0};
        char *a2[] = {(char *)git, "-C", (char *)dir, "add", "-A", 0};
        /* Detached maintenance would add an adopted child to the snapshot. */
        char *a3[] = {(char *)git, "-C", (char *)dir, "-c", "maintenance.auto=false",
                      "-c", "gc.auto=0", "-c", "user.name=b", "-c", "user.email=b@b",
                      "commit", "-qm", "ws", 0};
        if (run(a1) || run(a2) || run(a3)) {
            fprintf(stderr, "snap_bench: git setup failed\n");
            exit(2);
        }
    }
    /* target/: 8 MiB rlibs filling size_mb (minus ~1 MiB of sources). */
    const size_t blob = 8u << 20;
    char *b = malloc(blob);
    if (!b) die("malloc");
    long left = size_mb << 20;
    for (int i = 0; left > 0; i++) {
        size_t n = left < (long)blob ? (size_t)left : blob;
        fill(b, n, (unsigned)i);
        snprintf(p, sizeof p, "%s/target/debug/deps/libdep%04d-%08x.rlib", dir, i, i * 2654435761u);
        put(p, b, n);
        int m = snprintf(src, sizeof src, "%016x\n", i * 2654435761u);
        snprintf(p, sizeof p, "%s/target/debug/.fingerprint/dep%04d", dir, i);
        put(p, src, (size_t)m);
        left -= (long)n;
    }
    free(b);
}

/* Freshness walk: stat every target file, read every fingerprint. */
static long walk(const char *d, int read_all) {
    DIR *h = opendir(d);
    if (!h) return -1;
    long n = 0;
    struct dirent *e;
    char p[1024], buf[64];
    while ((e = readdir(h))) {
        if (e->d_name[0] == '.' && (!e->d_name[1] || (e->d_name[1] == '.' && !e->d_name[2]))) continue;
        snprintf(p, sizeof p, "%s/%s", d, e->d_name);
        struct stat st;
        if (lstat(p, &st) != 0) {
            closedir(h);
            return -1;
        }
        n++;
        if (S_ISDIR(st.st_mode)) {
            long r = walk(p, read_all || strcmp(e->d_name, ".fingerprint") == 0);
            if (r < 0) {
                closedir(h);
                return -1;
            }
            n += r;
        } else if (read_all) {
            int f = open(p, O_RDONLY);
            if (f < 0 || read(f, buf, sizeof buf) <= 0) {
                closedir(h);
                return -1;
            }
            close(f);
        }
    }
    closedir(h);
    return n;
}

enum { GIT_FAILED = 1, WALK_FAILED = 2, REAP_FAILED = 4 };
static int first_command(void) {
    if (have_git) {
        const char *git = git_bin();
        char *a[] = {(char *)git, "-C", (char *)dir, "status", "--porcelain", 0};
        if (!git || run(a) != 0) return GIT_FAILED;
    }
    char p[512];
    snprintf(p, sizeof p, "%s/target", dir);
    return walk(p, 0) > 0 ? 0 : WALK_FAILED;
}

/* S (and its child W) hold workspace fds and RSS, then block on ctl[0]. */
static pid_t spawn_tree(long rss_mb) {
    int ready[2];
    if (pipe(ready) != 0) die("RSS ready pipe");
    if (pipe(ctl) != 0) die("pipe");
    pid_t s = fork();
    if (s < 0) die("fork");
    if (s == 0) {
        close(ready[0]);
        close(ctl[1]);
        char p[512];
        for (int i = 0; i < 16; i++) {
            snprintf(p, sizeof p, "%s/src/m%03d.rs", dir, i);
            if (open(p, O_RDONLY) < 0) _exit(3);
        }
        pid_t w = fork();
        if (w == 0) {
            size_t n = (size_t)rss_mb << 20;
            volatile char *m = n ? mmap(0, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) : 0;
            if (n && m == MAP_FAILED) _exit(4);
            for (size_t i = 0; i < n; i += 4096) m[i] = (char)(i >> 12 | 1);
            if (write(ready[1], "R", 1) != 1) _exit(4);
            close(ready[1]);
            char c;
            while (read(ctl[0], &c, 1) > 0) {}
            _exit(0);
        }
        close(ready[1]);
        char c;
        while (read(ctl[0], &c, 1) > 0) {}
        int st;
        _exit(w > 0 && waitpid(w, &st, 0) == w && WIFEXITED(st) && !WEXITSTATUS(st) ? 0 : 5);
    }
    close(ctl[0]);
    close(ready[1]);
    char ack;
    ssize_t got;
    do { got = read(ready[0], &ack, 1); } while (got < 0 && errno == EINTR);
    close(ready[0]);
    if (got != 1 || ack != 'R') {
        fprintf(stderr, "snap_bench: worker did not acknowledge RSS setup\n");
        exit(2);
    }
    return s;
}

static int end_tree(pid_t s) {
    /* A thawed clone's S has a new pid: reap whatever children remain. */
    (void)s;
    close(ctl[1]);
    int st, ok = 1, n = 0;
    pid_t p;
    while ((p = wait(&st)) > 0) {
        n++;
        ok &= WIFEXITED(st) && WEXITSTATUS(st) == 0;
    }
    return ok && n == 1;
}

static void emit(const char *tag, long size_mb, const char *metric, int i, long ns) {
    printf("[%s] snap_%ldm_%s sample=%d rc=0 ns=%ld\n", tag, size_mb, metric, i, ns);
    fflush(stdout);
}

static int rk_mode(long size_mb, long rss_mb, int samples, const char *tag) {
    int sc = open("/proc/rk/snapshot", O_RDONLY);
    if (sc < 0) die("/proc/rk/snapshot");
    pid_t s = spawn_tree(rss_mb);
    printf("[%s] snap_%ldm ready git=%d rss_mb=%ld samples=%d\n", tag, size_mb, have_git, rss_mb, samples);
    fflush(stdout);
    for (int i = 0; i <= samples; i++) { /* sample 0 is warm-up, not emitted */
        long t0 = now_ns();
        long id = syscall(SYS_ioctl, sc, RK_FREEZE, FREEZE_TREE);
        long t1 = now_ns();
        if (id == 0) { /* thawed clone of R: no stdio; post the result */
            long c0 = now_ns();
            int failure = first_command();
            uint64_t cmd_ns = (uint64_t)(now_ns() - c0);
            if (!end_tree(s)) failure |= REAP_FAILED;
            uint64_t msg[2] = {cmd_ns, (uint64_t)(1 + failure)};
            syscall(SYS_ioctl, sc, RK_POST, msg);
            _exit(failure ? 43 : 42);
        }
        if (id < 0) die("RK_FREEZE");
        long t2 = now_ns();
        long c1 = syscall(SYS_ioctl, sc, RK_THAW, id);
        long t3 = now_ns();
        long c2 = syscall(SYS_ioctl, sc, RK_THAW, id);
        long t4 = now_ns();
        if (c1 <= 0 || c2 <= 0) die("RK_THAW");
        struct { uint64_t pid; uint64_t r[2]; } m1 = {(uint64_t)c1, {0, 0}}, m2 = {(uint64_t)c2, {0, 0}};
        long r;
        while ((r = syscall(SYS_ioctl, sc, RK_COLLECT, &m1)) != 0 && errno == ENOENT) {}
        long t5 = now_ns();
        if (r != 0) die("RK_COLLECT");
        while ((r = syscall(SYS_ioctl, sc, RK_COLLECT, &m2)) != 0 && errno == ENOENT) {}
        if (r != 0) die("RK_COLLECT");
        int st1, st2;
        if (waitpid(c1, &st1, 0) != c1 || waitpid(c2, &st2, 0) != c2) die("waitpid clone");
        if (m1.r[1] != 1 || m2.r[1] != 1 || !WIFEXITED(st1) || WEXITSTATUS(st1) != 42 || !WIFEXITED(st2) || WEXITSTATUS(st2) != 42) {
            fprintf(stderr, "snap_bench: clone failure (git=1 walk=2 reap=4): masks=%ld,%ld wait=%#x,%#x\n",
                    (long)m1.r[1] - 1, (long)m2.r[1] - 1, st1, st2);
            return 1;
        }
        if (syscall(SYS_ioctl, sc, RK_DROP, id) != 0) die("RK_DROP");
        if (i == 0) continue;
        emit(tag, size_mb, "freeze", i - 1, t1 - t0);
        emit(tag, size_mb, "thaw", i - 1, t3 - t2);
        emit(tag, size_mb, "fork", i - 1, t4 - t3);
        emit(tag, size_mb, "first_cmd", i - 1, t5 - t2);
        emit(tag, size_mb, "cmd", i - 1, (long)m1.r[0]);
    }
    uint64_t k[4] = {0};
    syscall(SYS_ioctl, sc, RK_STATS, k);
    printf("[%s] snap_%ldm kernel last_freeze_ns=%lu last_thaw_ns=%lu thaw_pml4_ns=%lu\n", tag, size_mb,
           (unsigned long)k[0], (unsigned long)k[1], (unsigned long)k[3]);
    printf("[%s] snap_%ldm done\n", tag, size_mb);
    fflush(stdout);
    return end_tree(s) ? 0 : 1;
}

static int hold_mode(long size_mb, long rss_mb, const char *tag, const char *trigger) {
    pid_t s = spawn_tree(rss_mb);
    printf("[%s] snap_%ldm ready git=%d rss_mb=%ld\n", tag, size_mb, have_git, rss_mb);
    fflush(stdout);
    if (strcmp(trigger, "-") == 0) {
        char c;
        while (read(0, &c, 1) == 1 && c != '\n') {}
    } else {
        struct timespec ms = {0, 1000000};
        while (access(trigger, F_OK) != 0) nanosleep(&ms, 0);
    }
    long c0 = now_ns();
    int failure = first_command();
    int ok = end_tree(s) && !failure;
    printf("[%s] snap_%ldm restored cmd_ns=%ld ok=%d\n", tag, size_mb, now_ns() - c0, ok);
    fflush(stdout);
    return ok ? 0 : 1;
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    /* PID 1 in a microVM (Firecracker): workspace on tmpfs, like rk's
       in-memory VFS and gVisor's overlay, so it lives in the VM snapshot and
       concurrent restores never share a writable disk. */
    int pid1 = getpid() == 1 && access("/.snapvm", F_OK) == 0; /* not runsc's pid 1 */
    if (pid1) {
        mkdir("/proc", 0755);
        mount("proc", "/proc", "proc", 0, 0);
        mkdir("/ws", 0755);
        if (mount("tmpfs", "/ws", "tmpfs", 0, "size=90%") != 0) die("mount /ws");
        dir = "/ws/snapws";
    }
    int rc = 2;
    if (argc >= 6 && strcmp(argv[1], "rk") == 0) {
        if (argc > 6) dir = argv[6];
        long size = atol(argv[2]);
        build_workspace(size);
        rc = rk_mode(size, atol(argv[3]), atoi(argv[4]), argv[5]);
    } else if (argc >= 6 && strcmp(argv[1], "hold") == 0) {
        if (argc > 6 && !pid1) dir = argv[6];
        long size = atol(argv[2]);
        build_workspace(size);
        rc = hold_mode(size, atol(argv[3]), argv[4], argv[5]);
    } else {
        fprintf(stderr,
                "usage: snap_bench rk SIZE_MB RSS_MB SAMPLES TAG [DIR]\n"
                "       snap_bench hold SIZE_MB RSS_MB TAG TRIGGER [DIR]\n");
    }
    if (pid1) {
        sync();
        reboot(RB_AUTOBOOT); /* reboot=k: Firecracker exits */
    }
    return rc;
}
