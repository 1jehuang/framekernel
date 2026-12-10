// LTP-style Linux syscall conformance suite (static, no LTP harness needed).
//
// Each case mirrors the assertions of the named LTP syscalls test (open01,
// dup201, futex_wake01, ...) for the Jcode + justrust hot paths, and runs in
// its own forked child with a 10 s alarm so a crash or hang fails only that
// case. Output, one line per case, parsed by scripts/run-qemu-ltp.sh:
//     LTP <case> PASS
//     LTP <case> FAIL <line>: <expr> (errno=N)
//     LTP <case> XFAIL ...        (listed in the expected-failures file)
//     LTP <case> XPASS            (listed, but passed: drop it from the list)
// then `LTP summary pass=P fail=F xfail=X xpass=Y total=T`.
// Exit status 0 iff there are no unexpected failures.
//
// usage: ltp_conform [expected-failures-file] [case...]
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <time.h>
#include <unistd.h>
#include <setjmp.h>
#include <sys/resource.h>
#include <sys/sysinfo.h>

static char failmsg[256];
#define CHECK(c)                                                                      \
    do {                                                                              \
        if (!(c)) {                                                                   \
            snprintf(failmsg, sizeof failmsg, "%d: %s (errno=%d)", __LINE__, #c, errno); \
            return 1;                                                                 \
        }                                                                             \
    } while (0)
// Syscall must fail with exactly this errno.
#define FAILS(call, e) CHECK((errno = 0, (call) == -1 && errno == (e)))

static char tmpdir[64];
static void mkpath(char *out, const char *name) { snprintf(out, 128, "%s/%s", tmpdir, name); }

// ---------------------------------------------------------------- files
static int t_open01(void) {
    char p[128];
    mkpath(p, "o1");
    int fd = open(p, O_CREAT | O_RDWR | O_EXCL, 0640);
    CHECK(fd >= 0);
    struct stat st;
    CHECK(fstat(fd, &st) == 0);
    CHECK(S_ISREG(st.st_mode) && (st.st_mode & 0777) == (0640 & ~022 & 0777));
    FAILS(open(p, O_CREAT | O_EXCL | O_RDWR, 0600), EEXIST);
    CHECK(write(fd, "abc", 3) == 3);
    close(fd);
    fd = open(p, O_RDONLY | O_TRUNC);  // O_TRUNC on RDONLY still truncates on Linux
    CHECK(fd >= 0);
    CHECK(fstat(fd, &st) == 0 && st.st_size == 0);
    FAILS(write(fd, "x", 1), EBADF);
    close(fd);
    return 0;
}
static int t_open02(void) {
    char p[128];
    mkpath(p, "nonexist/x");
    FAILS(open(p, O_RDONLY), ENOENT);
    mkpath(p, "o2");
    int fd = open(p, O_CREAT | O_WRONLY, 0600);
    CHECK(fd >= 0);
    close(fd);
    char q[160];
    snprintf(q, sizeof q, "%s/sub", p);
    FAILS(open(q, O_RDONLY), ENOTDIR);
    FAILS(open(p, O_RDONLY | O_DIRECTORY), ENOTDIR);
    FAILS(open(tmpdir, O_WRONLY), EISDIR);
    FAILS(open("", O_RDONLY), ENOENT);
    FAILS(open((char *)1, O_RDONLY), EFAULT);
    return 0;
}
static int t_open_cloexec(void) {
    char p[128];
    mkpath(p, "oc");
    int fd = open(p, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    CHECK(fd >= 0);
    CHECK(fcntl(fd, F_GETFD) == FD_CLOEXEC);
    int fl = fcntl(fd, F_GETFL);
    CHECK((fl & O_ACCMODE) == O_RDWR);
    close(fd);
    fd = open(p, O_WRONLY | O_APPEND);
    CHECK(fd >= 0 && (fcntl(fd, F_GETFL) & O_APPEND));
    CHECK(write(fd, "ab", 2) == 2);
    CHECK(lseek(fd, 0, SEEK_SET) == 0);
    CHECK(write(fd, "cd", 2) == 2);  // O_APPEND ignores the seek
    CHECK(lseek(fd, 0, SEEK_CUR) == 4);
    close(fd);
    return 0;
}
static int t_openat01(void) {
    int dfd = open(tmpdir, O_RDONLY | O_DIRECTORY);
    CHECK(dfd >= 0);
    int fd = openat(dfd, "oa", O_CREAT | O_RDWR, 0600);
    CHECK(fd >= 0);
    FAILS(openat(fd, "x", O_RDONLY), ENOTDIR);
    FAILS(openat(9999, "x", O_RDONLY), EBADF);
    char p[128];
    mkpath(p, "oa");
    int fd2 = openat(9999, p, O_RDONLY);  // absolute path ignores dirfd
    CHECK(fd2 >= 0);
    close(fd2);
    CHECK(fchdir(dfd) == 0);
    fd2 = openat(AT_FDCWD, "oa", O_RDONLY);
    CHECK(fd2 >= 0);
    close(fd2);
    close(fd);
    close(dfd);
    return 0;
}
static int t_stat01(void) {
    char p[128];
    mkpath(p, "s1");
    int fd = open(p, O_CREAT | O_RDWR, 0600);
    CHECK(fd >= 0 && write(fd, "hello", 5) == 5);
    struct stat a, b;
    CHECK(stat(p, &a) == 0 && fstat(fd, &b) == 0);
    CHECK(a.st_ino == b.st_ino && a.st_dev == b.st_dev && a.st_size == 5);
    CHECK(a.st_nlink == 1 && a.st_uid == getuid() && a.st_blksize > 0);
    struct stat d;
    CHECK(stat(tmpdir, &d) == 0 && S_ISDIR(d.st_mode));
    FAILS(stat("/nonexistent/zz", &a), ENOENT);
    FAILS(stat(p, (struct stat *)1), EFAULT);
    FAILS(fstat(-1, &a), EBADF);
    char s[128];
    mkpath(s, "s1link");
    CHECK(symlink(p, s) == 0);
    CHECK(lstat(s, &a) == 0 && S_ISLNK(a.st_mode) && a.st_size == (off_t)strlen(p));
    CHECK(stat(s, &a) == 0 && S_ISREG(a.st_mode));
    CHECK(fstatat(AT_FDCWD, s, &a, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(a.st_mode));
    close(fd);
    return 0;
}
static int t_statx01(void) {
    char p[128];
    mkpath(p, "sx");
    int fd = open(p, O_CREAT | O_RDWR, 0600);
    CHECK(fd >= 0 && write(fd, "1234567", 7) == 7);
    struct statx sx;
    memset(&sx, 0xff, sizeof sx);
    CHECK(statx(AT_FDCWD, p, 0, STATX_BASIC_STATS, &sx) == 0);
    CHECK((sx.stx_mask & STATX_BASIC_STATS) == STATX_BASIC_STATS);
    CHECK(sx.stx_size == 7 && S_ISREG(sx.stx_mode) && sx.stx_nlink == 1);
    struct stat st;
    CHECK(fstat(fd, &st) == 0 && st.st_ino == sx.stx_ino);
    CHECK(statx(fd, "", AT_EMPTY_PATH, STATX_SIZE, &sx) == 0 && sx.stx_size == 7);
    FAILS(statx(AT_FDCWD, p, 0x80000000, STATX_BASIC_STATS, &sx), EINVAL);
    FAILS(statx(AT_FDCWD, "/nonexistent/q", 0, STATX_BASIC_STATS, &sx), ENOENT);
    close(fd);
    return 0;
}
static int t_readlink01(void) {
    char p[128], l[128], buf[256];
    mkpath(p, "rl-target");
    mkpath(l, "rl");
    CHECK(symlink(p, l) == 0);
    ssize_t n = readlink(l, buf, sizeof buf);
    CHECK(n == (ssize_t)strlen(p) && memcmp(buf, p, n) == 0);
    CHECK(readlink(l, buf, 3) == 3);  // truncates, no NUL, no error
    FAILS(readlink(l, buf, 0), EINVAL);
    int fd = open(tmpdir, O_RDONLY);
    FAILS(readlink(tmpdir, buf, sizeof buf), EINVAL);  // not a symlink
    CHECK(readlinkat(fd, "rl", buf, sizeof buf) == (ssize_t)strlen(p));
    close(fd);
    FAILS(readlink("/nonexistent/x", buf, sizeof buf), ENOENT);
    n = readlink("/proc/self/exe", buf, sizeof buf);
    CHECK(n > 0 && buf[0] == '/');
    FAILS(symlink(p, l), EEXIST);
    return 0;
}
static int t_getdents01(void) {
    char d[128], p[160];
    mkpath(d, "gd");
    CHECK(mkdir(d, 0755) == 0);
    for (int i = 0; i < 40; i++) {
        snprintf(p, sizeof p, "%.480s/f%02d", d, i);
        int fd = open(p, O_CREAT | O_WRONLY, 0600);
        CHECK(fd >= 0);
        close(fd);
    }
    int fd = open(d, O_RDONLY | O_DIRECTORY);
    CHECK(fd >= 0);
    char buf[512];  // small buffer forces multiple calls
    int seen = 0, dot = 0, dotdot = 0;
    for (;;) {
        long n = syscall(SYS_getdents64, fd, buf, sizeof buf);
        CHECK(n >= 0);
        if (n == 0) break;
        for (long off = 0; off < n;) {
            struct {
                uint64_t ino;
                int64_t off;
                unsigned short reclen;
                unsigned char type;
                char name[];
            } *e = (void *)(buf + off);
            CHECK(e->reclen % 8 == 0 && e->reclen > 0 && e->ino != 0);
            if (!strcmp(e->name, ".")) dot++;
            else if (!strcmp(e->name, "..")) dotdot++;
            else {
                CHECK(e->type == DT_REG && e->name[0] == 'f');
                seen++;
            }
            off += e->reclen;
        }
    }
    CHECK(seen == 40 && dot == 1 && dotdot == 1);
    close(fd);
    return 0;
}
static int t_getdents02(void) {
    char buf[256];
    FAILS(syscall(SYS_getdents64, -1, buf, sizeof buf), EBADF);
    char p[128];
    mkpath(p, "gd2");
    int fd = open(p, O_CREAT | O_RDWR, 0600);
    FAILS(syscall(SYS_getdents64, fd, buf, sizeof buf), ENOTDIR);
    close(fd);
    fd = open(tmpdir, O_RDONLY | O_DIRECTORY);
    FAILS(syscall(SYS_getdents64, fd, buf, 1), EINVAL);
    FAILS(syscall(SYS_getdents64, fd, (void *)1, sizeof buf), EFAULT);
    close(fd);
    return 0;
}
static int t_fcntl01(void) {
    int fds[2];
    CHECK(pipe(fds) == 0);
    int d = fcntl(fds[0], F_DUPFD, 50);
    CHECK(d == 50);
    CHECK(fcntl(fds[0], F_DUPFD, 50) == 51);
    int c = fcntl(fds[0], F_DUPFD_CLOEXEC, 10);
    CHECK(c >= 10 && fcntl(c, F_GETFD) == FD_CLOEXEC);
    CHECK(fcntl(d, F_GETFD) == 0);
    CHECK(fcntl(d, F_SETFD, FD_CLOEXEC) == 0 && fcntl(d, F_GETFD) == FD_CLOEXEC);
    CHECK(fcntl(fds[0], F_SETFL, O_NONBLOCK) == 0);
    CHECK(fcntl(d, F_GETFL) & O_NONBLOCK);  // status flags are shared by dups
    char b;
    FAILS(read(d, &b, 1), EAGAIN);
    FAILS(fcntl(-1, F_GETFD), EBADF);
    FAILS(fcntl(fds[0], 0x7fff), EINVAL);
    FAILS(fcntl(fds[0], F_DUPFD, -1), EINVAL);
    return 0;
}
static int t_fcntl_lock(void) {
    char p[128];
    mkpath(p, "lk");
    int fd = open(p, O_CREAT | O_RDWR, 0600);
    CHECK(fd >= 0);
    struct flock fl = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 10};
    CHECK(fcntl(fd, F_SETLK, &fl) == 0);
    pid_t c = fork();
    if (c == 0) {
        int f2 = open(p, O_RDWR);
        struct flock g = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 10};
        int r = fcntl(f2, F_SETLK, &g);
        int bad = !(r == -1 && (errno == EAGAIN || errno == EACCES));
        struct flock q = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 10};
        bad |= fcntl(f2, F_GETLK, &q) != 0 || q.l_type != F_WRLCK || q.l_pid != getppid();
        _exit(bad);
    }
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    /* F_SETLKW blocks until the holder unlocks. */
    c = fork();
    if (c == 0) {
        int f2 = open(p, O_RDWR);
        struct flock g = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 5, .l_len = 1};
        _exit(fcntl(f2, F_SETLKW, &g) != 0);
    }
    usleep(20000);
    CHECK(waitpid(c, &st, WNOHANG) == 0);  // still blocked
    fl.l_type = F_UNLCK;
    CHECK(fcntl(fd, F_SETLK, &fl) == 0);
    CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    /* Lock type must match the open mode; bad type is EINVAL. */
    int ro = open(p, O_RDONLY);
    struct flock w = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
    FAILS(fcntl(ro, F_SETLK, &w), EBADF);
    w.l_type = 9;
    FAILS(fcntl(ro, F_SETLK, &w), EINVAL);
    close(ro);
    close(fd);
    return 0;
}
static int t_dup01(void) {
    int fd = dup(1);
    CHECK(fd > 2);
    CHECK(fcntl(fd, F_GETFD) == 0);
    FAILS(dup(-1), EBADF);
    FAILS(dup(9999), EBADF);
    CHECK(dup2(fd, 40) == 40);
    CHECK(dup2(40, 40) == 40);  // same fd: no-op, returns it
    FAILS(dup2(9999, 41), EBADF);
    FAILS(dup3(40, 40, 0), EINVAL);
    CHECK(dup3(40, 42, O_CLOEXEC) == 42 && fcntl(42, F_GETFD) == FD_CLOEXEC);
    FAILS(dup3(40, 43, 0x1234), EINVAL);
    char p[128];
    mkpath(p, "dupoff");
    int a = open(p, O_CREAT | O_RDWR, 0600);
    int b = dup(a);
    CHECK(write(a, "xyz", 3) == 3);
    CHECK(lseek(b, 0, SEEK_CUR) == 3);  // shared file offset
    return 0;
}
static int t_pipe01(void) {
    int p[2];
    CHECK(pipe(p) == 0);
    CHECK(write(p[1], "hello", 5) == 5);
    char buf[16];
    CHECK(read(p[0], buf, sizeof buf) == 5 && !memcmp(buf, "hello", 5));
    FAILS(write(p[0], "x", 1), EBADF);
    FAILS(read(p[1], buf, 1), EBADF);
    FAILS(lseek(p[0], 0, SEEK_SET), ESPIPE);
    close(p[1]);
    CHECK(read(p[0], buf, 1) == 0);  // EOF after writer closes
    close(p[0]);
    CHECK(pipe2(p, O_CLOEXEC | O_NONBLOCK) == 0);
    CHECK(fcntl(p[0], F_GETFD) == FD_CLOEXEC && (fcntl(p[1], F_GETFL) & O_NONBLOCK));
    FAILS(read(p[0], buf, 1), EAGAIN);
    FAILS(pipe2(p, 0x4), EINVAL);
    FAILS(pipe((int *)1), EFAULT);
    return 0;
}
static int t_pipe_sigpipe(void) {
    int p[2];
    CHECK(pipe(p) == 0);
    close(p[0]);
    signal(SIGPIPE, SIG_IGN);
    FAILS(write(p[1], "x", 1), EPIPE);
    signal(SIGPIPE, SIG_DFL);
    pid_t c = fork();
    if (c == 0) {
        write(p[1], "x", 1);
        _exit(0);
    }
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFSIGNALED(st) && WTERMSIG(st) == SIGPIPE);
    return 0;
}
static int t_pipe_capacity(void) {
    int p[2];
    CHECK(pipe2(p, O_NONBLOCK) == 0);
    static char buf[1 << 17];
    ssize_t total = 0, n;
    while ((n = write(p[1], buf, 4096)) > 0) total += n;
    CHECK(n == -1 && errno == EAGAIN);
    CHECK(total == 65536);
    CHECK(fcntl(p[1], F_GETPIPE_SZ) == 65536);
    return 0;
}
static int t_poll01(void) {
    int p[2];
    CHECK(pipe(p) == 0);
    struct pollfd f[2] = {{p[0], POLLIN, 0}, {p[1], POLLOUT, 0}};
    CHECK(poll(f, 2, 0) == 1 && f[0].revents == 0 && f[1].revents == POLLOUT);
    CHECK(write(p[1], "a", 1) == 1);
    CHECK(poll(f, 2, 0) == 2 && f[0].revents == POLLIN);
    close(p[1]);
    f[1].fd = -1;  // negative fd: ignored, revents 0
    char c;
    read(p[0], &c, 1);
    CHECK(poll(f, 2, 0) == 1 && (f[0].revents & POLLHUP) && f[1].revents == 0);
    struct pollfd bad = {9999, POLLIN, 0};
    CHECK(poll(&bad, 1, 0) == 1 && bad.revents == POLLNVAL);
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    int q[2];
    pipe(q);
    struct pollfd w = {q[0], POLLIN, 0};
    CHECK(poll(&w, 1, 50) == 0);
    clock_gettime(CLOCK_MONOTONIC, &b);
    long ms = (b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000;
    CHECK(ms >= 49 && ms < 2000);
    FAILS(poll((struct pollfd *)1, 1, 0), EFAULT);
    return 0;
}
static int t_ppoll01(void) {
    int p[2];
    CHECK(pipe(p) == 0);
    struct pollfd f = {p[0], POLLIN, 0};
    struct timespec ts = {0, 1000000};
    CHECK(ppoll(&f, 1, &ts, NULL) == 0);
    struct timespec badts = {0, 2000000000L};
    FAILS(ppoll(&f, 1, &badts, NULL), EINVAL);
    return 0;
}
static int t_epoll01(void) {
    int ep = epoll_create1(EPOLL_CLOEXEC);
    CHECK(ep >= 0 && fcntl(ep, F_GETFD) == FD_CLOEXEC);
    FAILS(epoll_create1(0x1), EINVAL);
    FAILS(epoll_create(0), EINVAL);
    int p[2];
    CHECK(pipe(p) == 0);
    struct epoll_event ev = {.events = EPOLLIN, .data.u64 = 0xabcdef};
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, p[0], &ev) == 0);
    FAILS(epoll_ctl(ep, EPOLL_CTL_ADD, p[0], &ev), EEXIST);
    FAILS(epoll_ctl(ep, EPOLL_CTL_MOD, p[1], &ev), ENOENT);
    FAILS(epoll_ctl(ep, EPOLL_CTL_DEL, p[1], &ev), ENOENT);
    FAILS(epoll_ctl(ep, EPOLL_CTL_ADD, ep, &ev), EINVAL);
    FAILS(epoll_ctl(ep, EPOLL_CTL_ADD, 9999, &ev), EBADF);
    char path[128];
    mkpath(path, "epreg");
    int rf = open(path, O_CREAT | O_RDWR, 0600);
    FAILS(epoll_ctl(ep, EPOLL_CTL_ADD, rf, &ev), EPERM);
    struct epoll_event out[4];
    CHECK(epoll_wait(ep, out, 4, 0) == 0);
    CHECK(write(p[1], "x", 1) == 1);
    CHECK(epoll_wait(ep, out, 4, 0) == 1 && out[0].events == EPOLLIN && out[0].data.u64 == 0xabcdef);
    FAILS(epoll_wait(ep, out, 0, 0), EINVAL);
    FAILS(epoll_wait(p[0], out, 4, 0), EINVAL);
    return 0;
}
static int t_epoll_et(void) {
    int ep = epoll_create1(0);
    int p[2];
    CHECK(pipe(p) == 0);
    struct epoll_event ev = {.events = EPOLLIN | EPOLLET, .data.fd = p[0]};
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, p[0], &ev) == 0);
    struct epoll_event out[2];
    CHECK(write(p[1], "ab", 2) == 2);
    CHECK(epoll_wait(ep, out, 2, 0) == 1);
    CHECK(epoll_wait(ep, out, 2, 0) == 0);  // edge already reported
    CHECK(write(p[1], "c", 1) == 1);
    CHECK(epoll_wait(ep, out, 2, 0) == 1);
    ev.events = EPOLLIN | EPOLLONESHOT;
    CHECK(epoll_ctl(ep, EPOLL_CTL_MOD, p[0], &ev) == 0);
    CHECK(epoll_wait(ep, out, 2, 0) == 1);
    CHECK(epoll_wait(ep, out, 2, 0) == 0);  // disarmed
    close(p[1]);
    ev.events = EPOLLIN;
    CHECK(epoll_ctl(ep, EPOLL_CTL_MOD, p[0], &ev) == 0);
    CHECK(epoll_wait(ep, out, 2, 0) == 1 && (out[0].events & EPOLLHUP));
    return 0;
}
static int t_epoll_pwait_timeout(void) {
    int ep = epoll_create1(0);
    struct epoll_event out;
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    CHECK(epoll_pwait(ep, &out, 1, 30, NULL) == 0);
    clock_gettime(CLOCK_MONOTONIC, &b);
    long ms = (b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000;
    CHECK(ms >= 29 && ms < 2000);
    return 0;
}

// ---------------------------------------------------------------- futex
static long futex(int *u, int op, int v, const struct timespec *t, int *u2, int v3) {
    return syscall(SYS_futex, u, op, v, t, u2, v3);
}
static int t_futex_wait01(void) {
    int f = 1;
    FAILS(futex(&f, FUTEX_WAIT_PRIVATE, 2, NULL, NULL, 0), EAGAIN);
    struct timespec t = {0, 20000000};
    FAILS(futex(&f, FUTEX_WAIT_PRIVATE, 1, &t, NULL, 0), ETIMEDOUT);
    struct timespec bad = {0, -1};
    FAILS(futex(&f, FUTEX_WAIT_PRIVATE, 1, &bad, NULL, 0), EINVAL);
    FAILS(futex((int *)8, FUTEX_WAIT_PRIVATE, 1, &t, NULL, 0), EFAULT);
    FAILS(futex((int *)((char *)&f + 1), FUTEX_WAIT_PRIVATE, 1, &t, NULL, 0), EINVAL);
    CHECK(futex(&f, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0) == 0);
    FAILS(futex(&f, 99, 1, NULL, NULL, 0), ENOSYS);
    return 0;
}
static int t_futex_wake_shared(void) {
    int *f = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(f != MAP_FAILED);
    *f = 0;
    pid_t c = fork();
    if (c == 0) {
        while (__atomic_load_n(f, __ATOMIC_SEQ_CST) == 0) futex(f, FUTEX_WAIT, 0, NULL, NULL, 0);
        _exit(*f == 7 ? 0 : 1);
    }
    usleep(20000);
    __atomic_store_n(f, 7, __ATOMIC_SEQ_CST);
    futex(f, FUTEX_WAKE, 1, NULL, NULL, 0);
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    return 0;
}
// Linux get_futex_key: a non-PRIVATE futex on a MAP_SHARED page is keyed by
// the page, so a waiter blocks until another process's FUTEX_WAKE (which
// returns 1); FUTEX_*_PRIVATE and MAP_PRIVATE (CoW) pages are keyed by
// (mm, address) and never cross processes.
static double mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1e3 + ts.tv_nsec / 1e6;
}
// Child: retry `op` on `f` every 5 ms for `ms`; exit 0 iff it ever woke one
// waiter (want=1) or never woke anyone (want=0).
static void waker(int *f, int op, int want, int ms) {
    for (int i = 0; i < ms / 5; i++) {
        long n = futex(f, op, 1, NULL, NULL, 0);
        if (n != 0) _exit(want == 1 && n == 1 ? 0 : 2);
        usleep(5000);
    }
    _exit(want == 0 ? 0 : 3);
}
static int xproc_wait(int *f, int wait_op, int wake_op, int want) {
    *f = 0;
    pid_t c = fork();
    if (c == 0) waker(f, wake_op, want, want ? 3000 : 150);
    struct timespec t = {want ? 5 : 0, want ? 0 : 400000000};
    double t0 = mono_ms();
    errno = 0;
    long r = futex(f, wait_op, 0, &t, NULL, 0);
    int e = errno;
    double dt = mono_ms() - t0;
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    if (want) {
        CHECK(r == 0 && dt < 4000);
    } else {
        CHECK(r == -1 && e == ETIMEDOUT && dt >= 350);
    }
    return 0;
}
static int t_futex_xproc_shared(void) {
    int *f = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(f != MAP_FAILED);
    return xproc_wait(f, FUTEX_WAIT, FUTEX_WAKE, 1);
}
static int t_futex_xproc_private(void) {
    int *f = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(f != MAP_FAILED);
    return xproc_wait(f, FUTEX_WAIT_PRIVATE, FUTEX_WAKE_PRIVATE, 0);
}
static int t_futex_xproc_cow(void) {
    int *f = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(f != MAP_FAILED);
    return xproc_wait(f, FUTEX_WAIT, FUTEX_WAKE, 0);
}
// VMA race stress: threads of one mm mmap/fault/mprotect/munmap at once (on
// several CPUs once CLONE_VM threads run in parallel). Every page a thread
// maps fresh must read zero (no foreign bytes from a frame another thread
// freed), keep exactly what it wrote across mprotect, and concurrent mmaps
// must never overlap. Threads also race first-touch faults and MAP_FIXED
// replacement on one shared region, whose words must only ever hold zero or
// a whole value some thread stored there.
#define VMA_T 4
#define VMA_ITERS 150
#define VMA_PAGES 8
#define VMA_SHARED 16
static char *vma_shared;
static volatile int vma_go;
static void *vma_worker(void *arg) {
    long id = (long)arg;
    long pg = sysconf(_SC_PAGESIZE);
    while (!__atomic_load_n(&vma_go, __ATOMIC_ACQUIRE)) sched_yield();
    unsigned seed = (unsigned)id * 2654435761u + 1;
    for (int it = 0; it < VMA_ITERS; it++) {
        size_t len = (size_t)pg * VMA_PAGES;
        unsigned char *m = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m == MAP_FAILED) return (void *)1;
        for (size_t i = 0; i < len; i += 64)
            if (m[i]) return (void *)2;  // foreign bytes in a fresh page
        unsigned char tag = (unsigned char)(id * 61 + it) | 1;
        memset(m, tag, len);
        if (mprotect(m + pg, (size_t)pg * 2, PROT_READ)) return (void *)3;
        for (size_t i = 0; i < len; i += 32)
            if (m[i] != tag) return (void *)4;  // lost or foreign data
        if (mprotect(m + pg, (size_t)pg * 2, PROT_READ | PROT_WRITE)) return (void *)5;
        m[pg + 7] = tag ^ 0xff;
        if (m[pg + 7] != (unsigned char)(tag ^ 0xff) || m[pg + 8] != tag) return (void *)6;
        // Partial munmap splits the VMA; the rest must stay intact.
        if (munmap(m + pg * 4, (size_t)pg * 2)) return (void *)7;
        if (m[pg * 6] != tag || m[pg * 3] != tag) return (void *)8;
        if (munmap(m, len)) return (void *)9;
        // Shared region: race first-touch faults and MAP_FIXED replacement.
        seed = seed * 1103515245u + 12345u;
        int p = (int)((seed >> 8) % VMA_SHARED);
        uint32_t *w = (uint32_t *)(vma_shared + (size_t)p * pg);
        uint32_t v = __atomic_load_n(&w[id], __ATOMIC_RELAXED);
        if (v != 0 && (v >> 16) != (uint32_t)(0xA000 + id)) return (void *)10;
        __atomic_store_n(&w[id], ((uint32_t)(0xA000 + id) << 16) | (uint32_t)it, __ATOMIC_RELAXED);
        for (int t = 0; t < VMA_T; t++) {
            uint32_t o = __atomic_load_n(&w[t], __ATOMIC_RELAXED);
            if (o != 0 && (o >> 16) != (uint32_t)(0xA000 + t)) return (void *)11;
        }
        if ((seed >> 4) % 8 == 0) {
            // Replace the page under the other threads: fresh zero page.
            void *r = mmap(w, pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
            if (r != (void *)w) return (void *)12;
        }
    }
    return NULL;
}
static int t_vma_mt(void) {
    long pg = sysconf(_SC_PAGESIZE);
    vma_shared = mmap(NULL, (size_t)pg * VMA_SHARED, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(vma_shared != MAP_FAILED);
    pthread_t th[VMA_T];
    vma_go = 0;
    for (long i = 0; i < VMA_T; i++) CHECK(pthread_create(&th[i], NULL, vma_worker, (void *)i) == 0);
    __atomic_store_n(&vma_go, 1, __ATOMIC_RELEASE);
    long bad = 0;
    for (int i = 0; i < VMA_T; i++) {
        void *r;
        CHECK(pthread_join(th[i], &r) == 0);
        if (r && !bad) bad = (long)r;
    }
    errno = (int)bad;  // worker failure code, reported as errno
    CHECK(bad == 0);
    CHECK(munmap(vma_shared, (size_t)pg * VMA_SHARED) == 0);
    return 0;
}
static volatile int mt_done;
static void *mt_sibling(void *a) {
    (void)a;
    while (!mt_done) usleep(2000);
    return NULL;
}
// The waiter is one thread of a multi-threaded process (a sibling keeps
// running), so it parks per-thread rather than blocking the whole process.
static int t_futex_xproc_mt(void) {
    int *f = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(f != MAP_FAILED);
    pthread_t th;
    mt_done = 0;
    CHECK(pthread_create(&th, NULL, mt_sibling, NULL) == 0);
    int r = xproc_wait(f, FUTEX_WAIT, FUTEX_WAKE, 1);
    mt_done = 1;
    pthread_join(th, NULL);
    return r;
}
static int t_futex_bitset(void) {
    int f = 0;
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    now.tv_nsec += 10000000;
    if (now.tv_nsec >= 1000000000) now.tv_sec++, now.tv_nsec -= 1000000000;
    FAILS(futex(&f, FUTEX_WAIT_BITSET_PRIVATE, 0, &now, NULL, FUTEX_BITSET_MATCH_ANY), ETIMEDOUT);
    FAILS(futex(&f, FUTEX_WAIT_BITSET_PRIVATE, 0, &now, NULL, 0), EINVAL);
    return 0;
}

// ---------------------------------------------------------------- process
static int t_fork01(void) {
    int x = 5;
    pid_t parent = getpid();
    pid_t c = fork();
    CHECK(c >= 0);
    if (c == 0) {
        x = 9;
        _exit(getppid() == parent ? 42 : 1);
    }
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 42);
    CHECK(x == 5);
    FAILS(waitpid(c, &st, 0), ECHILD);
    return 0;
}
/* parent -> child -> grandchild: waitpid at each level (Linux: each
 * process reaps exactly its own children; status and pid exact). */
static int t_fork_nested(void) {
    pid_t c = fork();
    CHECK(c >= 0);
    if (c == 0) {
        pid_t me = getpid();
        pid_t g = fork();
        if (g == 0) _exit(getppid() == me ? 7 : 1);
        int st = -1;
        errno = 0;
        pid_t r = waitpid(g, &st, 0);
        if (r != g || !WIFEXITED(st) || WEXITSTATUS(st) != 7) _exit(100 + (r < 0 ? errno : r == 0 ? 60 : 61));
        errno = 0;
        if (waitpid(g, &st, 0) != -1 || errno != ECHILD) _exit(99);
        _exit(42);
    }
    int st = -1;
    pid_t r = waitpid(c, &st, 0);
    if (r != c || !WIFEXITED(st) || WEXITSTATUS(st) != 42) {
        snprintf(failmsg, sizeof failmsg, "r=%d c=%d errno=%d st=%#x exit=%d", r, c, errno, st,
                 WIFEXITED(st) ? WEXITSTATUS(st) : -1);
        return 1;
    }
    return 0;
}
static int t_vfork01(void) {
    volatile int x = 0;
    pid_t c = vfork();
    if (c == 0) {
        x = 1;  // shares memory with the parent until _exit
        _exit(3);
    }
    int st;
    CHECK(c > 0 && waitpid(c, &st, 0) == c && WEXITSTATUS(st) == 3 && x == 1);
    return 0;
}
static int clone_fn(void *arg) {
    *(volatile int *)arg = getpid();
    return 0;
}
static int t_clone01(void) {
    static char stack[65536] __attribute__((aligned(16)));
    volatile int seen = 0;
    pid_t c = clone(clone_fn, stack + sizeof stack, CLONE_VM | SIGCHLD, (void *)&seen);
    CHECK(c > 0);
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    CHECK(seen == c);
    FAILS(clone(clone_fn, stack + sizeof stack, CLONE_SIGHAND, (void *)&seen), EINVAL);  // needs CLONE_VM
    return 0;
}
static int t_clone_thread(void) {
    static char stack[65536] __attribute__((aligned(16)));
    static volatile int tid_slot = 1;
    volatile int seen = 0;
    long r = clone(clone_fn, stack + sizeof stack,
                   CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM |
                       CLONE_CHILD_CLEARTID | CLONE_PARENT_SETTID,
                   (void *)&seen, &tid_slot, NULL, &tid_slot);
    CHECK(r > 0);
    while (__atomic_load_n(&tid_slot, __ATOMIC_SEQ_CST) != 0)
        futex((int *)&tid_slot, FUTEX_WAIT, tid_slot, NULL, NULL, 0);
    CHECK(seen == getpid());  // a thread reports the group's pid
    return 0;
}
static int t_execve01(void) {
    pid_t c = fork();
    if (c == 0) {
        char *argv[] = {"/proc/self/exe", "--exec-probe", "a b", NULL};
        char *envp[] = {"LTPX=1", NULL};
        execve("/proc/self/exe", argv, envp);
        _exit(127);
    }
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 77);
    char *argv[] = {"x", NULL};
    FAILS(execve("/nonexistent/bin", argv, NULL), ENOENT);
    FAILS(execve(tmpdir, argv, NULL), EACCES);
    char p[128];
    mkpath(p, "notelf");
    int fd = open(p, O_CREAT | O_WRONLY, 0755);
    write(fd, "\x7f" "ELFgarbage-not-an-elf-image..........", 36);
    close(fd);
    FAILS(execve(p, argv, NULL), ENOEXEC);
    mkpath(p, "noexec");
    fd = open(p, O_CREAT | O_WRONLY, 0644);
    close(fd);
    FAILS(execve(p, argv, NULL), EACCES);
    return 0;
}
static int t_wait401(void) {
    pid_t c = fork();
    if (c == 0) _exit(5);
    int st;
    struct rusage ru;
    CHECK(wait4(c, &st, 0, &ru) == c && WIFEXITED(st) && WEXITSTATUS(st) == 5);
    FAILS(wait4(-1, &st, WNOHANG, NULL), ECHILD);
    c = fork();
    if (c == 0) {
        pause();
        _exit(0);
    }
    CHECK(wait4(c, &st, WNOHANG, NULL) == 0);
    kill(c, SIGKILL);
    CHECK(wait4(c, &st, 0, NULL) == c && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL);
    return 0;
}
static int t_waitid01(void) {
    pid_t c = fork();
    if (c == 0) _exit(9);
    siginfo_t si;
    memset(&si, 0, sizeof si);
    CHECK(waitid(P_PID, c, &si, WEXITED) == 0);
    CHECK(si.si_pid == c && si.si_signo == SIGCHLD && si.si_code == CLD_EXITED && si.si_status == 9);
    FAILS(waitid(P_ALL, 0, &si, 0), EINVAL);
    return 0;
}
static int t_getpid01(void) {
    CHECK(getpid() > 0 && getppid() > 0);
    CHECK(syscall(SYS_gettid) == getpid());
    CHECK(getpgrp() > 0 && getsid(0) > 0);
    FAILS(getpgid(999999), ESRCH);
    return 0;
}
static int t_kill01(void) {
    FAILS(kill(999999, SIGTERM), ESRCH);
    FAILS(kill(getpid(), 99), EINVAL);
    CHECK(kill(getpid(), 0) == 0);
    pid_t c = fork();
    if (c == 0) {
        for (;;) pause();
    }
    CHECK(kill(c, SIGTERM) == 0);
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM);
    return 0;
}

// ---------------------------------------------------------------- memory
static int t_mmap01(void) {
    char *p = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED && ((uintptr_t)p & 4095) == 0);
    CHECK(p[0] == 0 && p[8191] == 0);
    p[100] = 1;
    CHECK(munmap(p, 8192) == 0);
    FAILS((long)mmap(NULL, 0, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0), EINVAL);
    FAILS((long)mmap(NULL, 4096, PROT_READ, MAP_ANONYMOUS, -1, 0), EINVAL);  // neither SHARED nor PRIVATE
    FAILS((long)mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, 9999, 0), EBADF);
    FAILS((long)mmap((void *)0x10001, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0), EINVAL);
    FAILS(munmap((void *)0x10001, 4096), EINVAL);
    char path[128];
    mkpath(path, "mm");
    int fd = open(path, O_CREAT | O_RDWR, 0600);
    CHECK(write(fd, "filedata", 8) == 8);
    char *m = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
    CHECK(m != MAP_FAILED && !memcmp(m, "filedata", 8) && m[8] == 0);
    FAILS((long)mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 1), EINVAL);
    int ro = open(path, O_RDONLY);
    FAILS((long)mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, ro, 0), EACCES);
    return 0;
}
// ftruncate03/04 + P3.1: a huge grow must fail cleanly (or, on a sparse host
// filesystem, succeed) and never take the kernel down. Host Linux returns 0
// (sparse ext4/tmpfs) or EFBIG past s_maxbytes; a quota-bounded tenant fs
// returns ENOSPC/EDQUOT. Either way the size is unchanged on failure.
static int ft_grow_ok(int fd, off_t len) {
    errno = 0;
    int r = ftruncate(fd, len);
    struct stat st;
    if (fstat(fd, &st)) return 0;
    if (r == 0) return st.st_size == len && ftruncate(fd, 5) == 0;
    return (errno == EFBIG || errno == ENOSPC || errno == EDQUOT) && st.st_size == 5;
}
static int t_ftruncate_quota(void) {
    char path[128];
    mkpath(path, "ftq");
    int fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0600);
    CHECK(fd >= 0 && write(fd, "hello", 5) == 5);
    FAILS(ftruncate(fd, -1), EINVAL);
    CHECK(ft_grow_ok(fd, (off_t)1 << 40));
    CHECK(ft_grow_ok(fd, (off_t)INT64_MAX));
    CHECK(ft_grow_ok(fd, (off_t)INT64_MAX - 4095));
    // Still usable: a modest grow zero-fills, a shrink keeps the prefix.
    CHECK(ftruncate(fd, 8192) == 0);
    char buf[16];
    CHECK(pread(fd, buf, 8, 4096) == 8 && !memcmp(buf, "\0\0\0\0\0\0\0\0", 8));
    CHECK(ftruncate(fd, 3) == 0 && pread(fd, buf, 16, 0) == 3 && !memcmp(buf, "hel", 3));
    int ro = open(path, O_RDONLY);
    FAILS(ftruncate(ro, 1 << 20), EINVAL);
    close(ro);
    close(fd);
    return 0;
}
static int t_mmap_shared(void) {
    char path[128];
    mkpath(path, "mms");
    int fd = open(path, O_CREAT | O_RDWR, 0600);
    CHECK(ftruncate(fd, 4096) == 0);
    char *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(m != MAP_FAILED);
    memcpy(m, "shared!", 7);
    CHECK(msync(m, 4096, MS_SYNC) == 0);
    char buf[8];
    CHECK(pread(fd, buf, 7, 0) == 7 && !memcmp(buf, "shared!", 7));
    CHECK(pwrite(fd, "W", 1, 0) == 1 && m[0] == 'W');
    return 0;
}
// Two processes, separate opens: stores are seen by pread in the other and
// pwrite is seen by the other's mapping, both ways; a child that stores and
// exits without msync still reaches the file; msync then exec'd cat sees it.
static int t_mmap_shared_file_xproc(void) {
    char path[128];
    mkpath(path, "mmx");
    int fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0600);
    CHECK(fd >= 0 && ftruncate(fd, 2 * 4096) == 0);
    char *m = mmap(NULL, 2 * 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(m != MAP_FAILED);
    int go[2], done[2];
    CHECK(pipe(go) == 0 && pipe(done) == 0);
    pid_t c = fork();
    CHECK(c >= 0);
    if (c == 0) {
        int f2 = open(path, O_RDWR);
        char *n = mmap(NULL, 2 * 4096, PROT_READ | PROT_WRITE, MAP_SHARED, f2, 0);
        char b[4] = {0}, x;
        if (n == MAP_FAILED) _exit(1);
        n[4096] = 'k';                            /* child store */
        if (write(done[1], "x", 1) != 1 || read(go[0], &x, 1) != 1) _exit(2);
        if (n[0] != 'p') _exit(3);                /* parent's store */
        if (pread(f2, b, 1, 1) != 1 || b[0] != 'w') _exit(4); /* parent's pwrite */
        n[100] = 'z';                             /* no msync, then exit */
        _exit(0);
    }
    char x, b[2] = {0};
    CHECK(read(done[0], &x, 1) == 1);
    CHECK(pread(fd, b, 1, 4096) == 1 && b[0] == 'k');
    m[0] = 'p';
    CHECK(pwrite(fd, "w", 1, 1) == 1 && m[1] == 'w');
    CHECK(write(go[1], "x", 1) == 1);
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    CHECK(m[100] == 'z' && pread(fd, b, 1, 100) == 1 && b[0] == 'z');
    memcpy(m + 200, "viacat\n", 7);
    CHECK(msync(m, 4096, MS_SYNC) == 0);
    int p[2];
    CHECK(pipe(p) == 0);
    pid_t k = fork();
    CHECK(k >= 0);
    if (k == 0) {
        dup2(p[1], 1);
        execl("/proc/self/exe", "ltp_conform", "--cat-at", path, (char *)0);
        _exit(127);
    }
    close(p[1]);
    char out[16] = {0};
    CHECK(read(p[0], out, sizeof out) == 7 && !memcmp(out, "viacat\n", 7));
    CHECK(waitpid(k, &st, 0) == k && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    /* munmap writes back; the size never changes through a mapping. */
    m[4097] = 'u';
    CHECK(munmap(m, 2 * 4096) == 0);
    struct stat sb;
    CHECK(pread(fd, b, 1, 4097) == 1 && b[0] == 'u' && fstat(fd, &sb) == 0 && sb.st_size == 8192);
    close(fd);
    return 0;
}
// A shared file page wholly past EOF is SIGBUS/BUS_ADRERR with si_addr
// the faulting address; the partial last page reads zeros past EOF; a
// syscall touching the page fails EFAULT; ftruncate growth makes it valid.
static sigjmp_buf bus_jb;
static volatile siginfo_t bus_si;
static void bus_handler(int sig, siginfo_t *si, void *uc) {
    (void)uc;
    bus_si.si_signo = sig;
    bus_si.si_code = si->si_code;
    bus_si.si_addr = si->si_addr;
    siglongjmp(bus_jb, 1);
}
static int t_mmap_sigbus(void) {
    char path[128];
    mkpath(path, "mmbus");
    int fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0600);
    CHECK(fd >= 0 && write(fd, "eof", 3) == 3);
    char *m = mmap(NULL, 2 * 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(m != MAP_FAILED);
    CHECK(m[0] == 'e' && m[3] == 0 && m[4095] == 0);
    struct sigaction sa = {0}, old;
    sa.sa_sigaction = bus_handler;
    sa.sa_flags = SA_SIGINFO;
    CHECK(sigaction(SIGBUS, &sa, &old) == 0);
    volatile char *p = m + 4096 + 5;
    if (sigsetjmp(bus_jb, 1) == 0) {
        (void)*p;
        CHECK(!"no SIGBUS on read past EOF");
    }
    CHECK(bus_si.si_signo == SIGBUS && bus_si.si_code == BUS_ADRERR && bus_si.si_addr == (void *)p);
    bus_si.si_signo = 0;
    if (sigsetjmp(bus_jb, 1) == 0) {
        *p = 1;
        CHECK(!"no SIGBUS on write past EOF");
    }
    CHECK(bus_si.si_signo == SIGBUS && bus_si.si_addr == (void *)p);
    FAILS(write(1, m + 4096, 1), EFAULT);
    CHECK(sigaction(SIGBUS, &old, NULL) == 0);
    CHECK(ftruncate(fd, 2 * 4096) == 0 && m[4096 + 5] == 0);
    m[4096] = 'g';
    char b;
    CHECK(pread(fd, &b, 1, 4096) == 1 && b == 'g');
    /* default action: killed by SIGBUS */
    CHECK(ftruncate(fd, 3) == 0);
    pid_t c = fork();
    CHECK(c >= 0);
    if (c == 0) {
        (void)*(volatile char *)(m + 4096);
        _exit(0);
    }
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFSIGNALED(st) && WTERMSIG(st) == SIGBUS);
    CHECK(munmap(m, 2 * 4096) == 0);
    close(fd);
    return 0;
}
// msync argument checks (Linux mm/msync.c).
static int t_msync_args(void) {
    char *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(m != MAP_FAILED);
    CHECK(msync(m, 4096, MS_ASYNC) == 0 && msync(m, 4096, MS_INVALIDATE) == 0);
    FAILS(msync(m + 1, 4096, MS_SYNC), EINVAL);
    FAILS(msync(m, 4096, MS_SYNC | MS_ASYNC), EINVAL);
    FAILS(msync(m, 4096, 8), EINVAL);
    CHECK(munmap(m, 4096) == 0);
    FAILS(msync(m, 4096, MS_SYNC), ENOMEM);
    return 0;
}
// MAP_SHARED|MAP_ANONYMOUS survives fork as one object: pages touched before
// the fork, pages first touched by the child and pages first touched by the
// parent after the fork are all the same frames in both processes.
static int t_mmap_shared_anon(void) {
    char *a = mmap(NULL, 3 * 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(a != MAP_FAILED);
    a[0] = 1;
    int go[2], done[2];
    CHECK(pipe(go) == 0 && pipe(done) == 0);
    pid_t c = fork();
    CHECK(c >= 0);
    if (c == 0) {
        char x;
        a[0] = 'c';            /* pre-fork page */
        a[4096] = 'd';         /* first touched by the child */
        if (write(done[1], "x", 1) != 1 || read(go[0], &x, 1) != 1) _exit(1);
        _exit(a[8192] == 'p' ? 0 : 2); /* first touched by the parent */
    }
    char x;
    CHECK(read(done[0], &x, 1) == 1);
    CHECK(a[0] == 'c' && a[4096] == 'd');
    a[8192] = 'p';
    CHECK(write(go[1], "x", 1) == 1);
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    a[4096] = 'e';
    CHECK(a[0] == 'c' && a[4096] == 'e' && a[8192] == 'p');
    CHECK(munmap(a, 3 * 4096) == 0);
    return 0;
}
// munmap (whole or part) in one process leaves the other's view intact, and
// mprotect splits keep sharing.
static int sr_start[2];
static long long sr_now(void) { struct timespec t; if(clock_gettime(CLOCK_MONOTONIC,&t)) return -1; return (long long)t.tv_sec*1000000000+t.tv_nsec; }
static long long sr_begin, sr_end;
static void *sr_sleep(void *unused) { (void)unused; struct timespec delay={1,0}; sr_begin=sr_now(); if(write(sr_start[1],"s",1)!=1 || nanosleep(&delay,NULL)) return (void*)1; sr_end=sr_now(); return NULL; }
static int t_sibling_sleep_pipe(void) { int msg[2],st; char c; pthread_t t; void *res; CHECK(pipe(sr_start)==0 && pipe(msg)==0); pid_t w=fork(); CHECK(w>=0); if(!w) { close(sr_start[1]); close(msg[0]); if(read(sr_start[0],&c,1)!=1 || usleep(100000) || write(msg[1],"x",1)!=1) _exit(1); _exit(0); } close(msg[1]); CHECK(pthread_create(&t,NULL,sr_sleep,NULL)==0); CHECK(read(msg[0],&c,1)==1 && c=='x'); long long seen=sr_now(); CHECK(pthread_join(t,&res)==0 && res==NULL); CHECK(waitpid(w,&st,0)==w && st==0); printf("SIBLING-CLOCK read_ns=%lld sleep_ns=%lld\n",seen-sr_begin,sr_end-sr_begin); CHECK(sr_begin>=0 && seen>=sr_begin && seen-sr_begin<1000000000LL && sr_end-sr_begin>=1000000000LL); return 0; }
static int t_mmap_shared_anon_unmap(void) {
    unsigned char *a = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(a != MAP_FAILED);
    for (unsigned i = 0; i < 8192; i++) a[i] = (unsigned char)(i * 31 + i / 256);
    pid_t c = fork();
    CHECK(c >= 0);
    if (c == 0) {
        if (munmap(a, 4096) != 0) _exit(1);
        if (mprotect(a + 4096, 4096, PROT_READ) != 0) _exit(2);
        if (mprotect(a + 4096, 4096, PROT_READ | PROT_WRITE) != 0) _exit(3);
        for (unsigned i = 4096; i < 8192; i++) a[i] ^= 0xff;
        _exit(0);
    }
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    for (unsigned i = 0; i < 8192; i++)
        CHECK(a[i] == (unsigned char)((i * 31 + i / 256) ^ (i < 4096 ? 0 : 0xff)));
    /* The parent drops its mapping while a second child still uses it. */
    int go[2];
    CHECK(pipe(go) == 0);
    c = fork();
    CHECK(c >= 0);
    if (c == 0) {
        char y;
        if (read(go[0], &y, 1) != 1) _exit(1);
        for (unsigned i = 0; i < 8192; i++)
            if (a[i] != (unsigned char)((i * 31 + i / 256) ^ (i < 4096 ? 0 : 0xff))) _exit(2);
        ((volatile unsigned char *)a)[1] = 9;
        _exit(((volatile unsigned char *)a)[1] == 9 ? 0 : 3);
    }
    CHECK(munmap(a, 2 * 4096) == 0);
    CHECK(write(go[1], "x", 1) == 1);
    CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    return 0;
}
static int t_mmap_fixed_noreplace(void) {
    char *p = mmap(NULL, 3 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED);
    FAILS((long)mmap(p + 4096, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0), EEXIST);
    char *q = mmap(p + 4096, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    CHECK(q == p + 4096);
    return 0;
}
static sigjmp_buf jb;
static volatile int segv_code;
static void segv_handler(int s, siginfo_t *si, void *u) {
    (void)s, (void)u;
    segv_code = si->si_code;
    siglongjmp(jb, 1);
}
static int t_mprotect01(void) {
    char *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    p[0] = 1;
    CHECK(mprotect(p, 4096, PROT_READ) == 0);
    struct sigaction sa = {.sa_sigaction = segv_handler, .sa_flags = SA_SIGINFO};
    sigaction(SIGSEGV, &sa, NULL);
    if (sigsetjmp(jb, 1) == 0) {
        *(volatile char *)p = 2;
        snprintf(failmsg, sizeof failmsg, "write to PROT_READ page succeeded");
        return 1;
    }
    CHECK(segv_code == SEGV_ACCERR && p[0] == 1);
    segv_code = 0;
    if (sigsetjmp(jb, 1) == 0) {
        *(volatile char *)8 = 2;
        return 1;
    }
    CHECK(segv_code == SEGV_MAPERR);
    CHECK(mprotect(p, 4096, PROT_READ | PROT_WRITE) == 0);
    p[0] = 3;
    FAILS(mprotect(p + 1, 4096, PROT_READ), EINVAL);
    FAILS(mprotect(p, 4096, 0x1000), EINVAL);
    munmap(p, 4096);
    FAILS(mprotect(p, 4096, PROT_READ), ENOMEM);
    return 0;
}
static int t_madvise01(void) {
    char *p = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memset(p, 0x5a, 8192);
    CHECK(madvise(p, 8192, MADV_DONTNEED) == 0);
    CHECK(p[0] == 0 && p[8191] == 0);
    CHECK(madvise(p, 8192, MADV_WILLNEED) == 0);
    CHECK(madvise(p, 8192, MADV_NORMAL) == 0);
    CHECK(madvise(p, 8192, MADV_SEQUENTIAL) == 0);
    FAILS(madvise(p + 1, 4096, MADV_NORMAL), EINVAL);
    FAILS(madvise(p, 4096, 12345), EINVAL);
    munmap(p, 8192);
    FAILS(madvise(p, 4096, MADV_NORMAL), ENOMEM);
    return 0;
}
static int t_brk01(void) {
    void *cur = (void *)syscall(SYS_brk, 0);
    CHECK(cur != NULL);
    void *want = (char *)cur + 65536;
    CHECK((void *)syscall(SYS_brk, want) == want);
    memset(cur, 7, 65536);
    CHECK((void *)syscall(SYS_brk, cur) == cur);
    // A failed brk returns the old break instead of an error.
    CHECK((void *)syscall(SYS_brk, (void *)0x10) == cur);
    return 0;
}
static int t_mremap01(void) {
    char *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    p[0] = 'q';
    char *q = mremap(p, 4096, 3 * 4096, MREMAP_MAYMOVE);
    CHECK(q != MAP_FAILED && q[0] == 'q' && q[3 * 4096 - 1] == 0);
    FAILS((long)mremap(q + 1, 4096, 8192, MREMAP_MAYMOVE), EINVAL);
    return 0;
}

// ---------------------------------------------------------------- signals
static volatile int got;
static void h_usr(int s) { got = s; }
static int t_rt_sigaction01(void) {
    struct sigaction sa = {.sa_handler = h_usr}, old;
    sigemptyset(&sa.sa_mask);
    CHECK(sigaction(SIGUSR1, &sa, NULL) == 0);
    CHECK(sigaction(SIGUSR1, NULL, &old) == 0 && old.sa_handler == h_usr);
    raise(SIGUSR1);
    CHECK(got == SIGUSR1);
    FAILS(sigaction(SIGKILL, &sa, NULL), EINVAL);
    FAILS(sigaction(SIGSTOP, &sa, NULL), EINVAL);
    FAILS(sigaction(0, &sa, NULL), EINVAL);
    FAILS(sigaction(65, &sa, NULL), EINVAL);
    FAILS(syscall(SYS_rt_sigaction, SIGUSR1, &sa, NULL, 4), EINVAL);  // sigsetsize != 8
    CHECK(sigaction(SIGKILL, NULL, &old) == 0);
    return 0;
}
static int t_rt_sigprocmask01(void) {
    sigset_t s, o;
    sigemptyset(&s);
    sigaddset(&s, SIGUSR2);
    struct sigaction sa = {.sa_handler = h_usr};
    sigaction(SIGUSR2, &sa, NULL);
    got = 0;
    CHECK(sigprocmask(SIG_BLOCK, &s, &o) == 0);
    raise(SIGUSR2);
    CHECK(got == 0);
    sigset_t pend;
    CHECK(sigpending(&pend) == 0 && sigismember(&pend, SIGUSR2));
    CHECK(sigprocmask(SIG_UNBLOCK, &s, NULL) == 0);
    CHECK(got == SIGUSR2);
    sigaddset(&s, SIGKILL);
    CHECK(sigprocmask(SIG_SETMASK, &s, NULL) == 0);
    CHECK(sigprocmask(SIG_SETMASK, NULL, &o) == 0 && !sigismember(&o, SIGKILL));
    FAILS(sigprocmask(77, &s, NULL), EINVAL);
    FAILS(syscall(SYS_rt_sigprocmask, SIG_BLOCK, &s, NULL, 16), EINVAL);
    return 0;
}
static volatile int info_ok;
static void h_info(int s, siginfo_t *si, void *u) {
    (void)u;
    info_ok = s == SIGUSR1 && si->si_signo == SIGUSR1 && si->si_code == SI_QUEUE && si->si_value.sival_int == 99 &&
              si->si_pid == getpid();
}
static int t_rt_sigqueueinfo(void) {
    struct sigaction sa = {.sa_sigaction = h_info, .sa_flags = SA_SIGINFO};
    sigaction(SIGUSR1, &sa, NULL);
    union sigval v = {.sival_int = 99};
    CHECK(sigqueue(getpid(), SIGUSR1, v) == 0);
    CHECK(info_ok);
    return 0;
}
static int t_sigchld_ign(void) {
    signal(SIGCHLD, SIG_IGN);  // children are reaped automatically
    pid_t c = fork();
    if (c == 0) _exit(0);
    int st;
    errno = 0;
    CHECK(waitpid(c, &st, 0) == -1 && errno == ECHILD);
    return 0;
}
// Synchronous CPU exceptions: #UD -> SIGILL/ILL_ILLOPN, #DE -> SIGFPE/FPE_INTDIV,
// both with si_addr = faulting RIP (Linux arch/x86/kernel/traps.c).
static void do_ud2(void) { __asm__ volatile("ud2"); }
static void do_idiv0(void) {
    volatile int z = 0;
    int r;
    __asm__ volatile("cltd; idivl %1" : "=a"(r) : "r"(z), "a"(1) : "edx");
    (void)r;
}
static int fault_sig_of(void (*fn)(void)) {
    pid_t c = fork();
    if (c == 0) {
        fn();
        _exit(0);
    }
    int st;
    if (waitpid(c, &st, 0) != c || !WIFSIGNALED(st)) return -1;
    return WTERMSIG(st);
}
static int t_sig_ud2(void) {
    CHECK(fault_sig_of(do_ud2) == SIGILL);
    return 0;
}
static int t_sig_idiv0(void) {
    CHECK(fault_sig_of(do_idiv0) == SIGFPE);
    return 0;
}
static volatile int got_sig, got_code;
static void info_handler(int sig, siginfo_t *si, void *uc) {
    got_sig = sig;
    got_code = si->si_code;
    _exit(si->si_signo == sig && si->si_addr != NULL ? 40 + si->si_code : 1);
    (void)uc;
}
static int handled_code(int sig, void (*fn)(void)) {
    pid_t c = fork();
    if (c == 0) {
        struct sigaction sa = {.sa_sigaction = info_handler, .sa_flags = SA_SIGINFO};
        sigaction(sig, &sa, NULL);
        fn();
        _exit(2);
    }
    int st;
    if (waitpid(c, &st, 0) != c || !WIFEXITED(st)) return -1;
    return WEXITSTATUS(st) - 40;
}
static int t_sig_ud2_info(void) {
    CHECK(handled_code(SIGILL, do_ud2) == ILL_ILLOPN);
    return 0;
}
static int t_sig_idiv0_info(void) {
    CHECK(handled_code(SIGFPE, do_idiv0) == FPE_INTDIV);
    return 0;
}
static char *alt_lo, *alt_hi;
static volatile int on_alt;
static void h_onstack(int sig) {
    char c;
    (void)sig;
    on_alt = (&c >= alt_lo && &c < alt_hi) ? 1 : 2;
}
static int t_sigaltstack01(void) {
    stack_t ss = {.ss_sp = malloc(SIGSTKSZ), .ss_size = SIGSTKSZ}, old;
    CHECK(sigaltstack(&ss, &old) == 0 && (old.ss_flags & SS_DISABLE));
    ss.ss_size = 100;
    FAILS(sigaltstack(&ss, NULL), ENOMEM);
    ss.ss_flags = 0x77;
    ss.ss_size = SIGSTKSZ;
    FAILS(sigaltstack(&ss, NULL), EINVAL);
    /* SA_ONSTACK handler runs on the alternate stack. */
    ss.ss_flags = 0;
    CHECK(sigaltstack(&ss, NULL) == 0);
    struct sigaction sa = {.sa_handler = h_onstack, .sa_flags = SA_ONSTACK};
    sigaction(SIGUSR2, &sa, NULL);
    alt_lo = (char *)ss.ss_sp;
    alt_hi = alt_lo + ss.ss_size;
    on_alt = 0;
    raise(SIGUSR2);
    CHECK(on_alt == 1);
    CHECK(sigaltstack(NULL, &old) == 0 && old.ss_flags == 0 && old.ss_size == SIGSTKSZ);
    ss.ss_flags = SS_DISABLE;
    CHECK(sigaltstack(&ss, NULL) == 0);
    return 0;
}
static int t_sigsuspend01(void) {
    struct sigaction sa = {.sa_handler = h_usr};
    sigaction(SIGALRM, &sa, NULL);
    sigset_t block, wait;
    sigemptyset(&block);
    sigaddset(&block, SIGALRM);
    sigprocmask(SIG_BLOCK, &block, NULL);
    got = 0;
    struct itimerval it = {.it_value = {0, 20000}};
    CHECK(setitimer(ITIMER_REAL, &it, NULL) == 0);
    sigemptyset(&wait);
    FAILS(sigsuspend(&wait), EINTR);
    CHECK(got == SIGALRM);
    sigset_t now;
    CHECK(sigprocmask(SIG_BLOCK, NULL, &now) == 0 && sigismember(&now, SIGALRM));
    sigprocmask(SIG_UNBLOCK, &block, NULL);
    return 0;
}
static int t_eintr_read(void) {
    struct sigaction sa = {.sa_handler = h_usr};  // no SA_RESTART
    sigaction(SIGALRM, &sa, NULL);
    int p[2];
    pipe(p);
    alarm(1);
    char c;
    FAILS(read(p[0], &c, 1), EINTR);
    return 0;
}
static int t_kill_default_core(void) {
    pid_t c = fork();
    if (c == 0) {
        *(volatile int *)0 = 1;
        _exit(0);
    }
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV);
    return 0;
}

// ---------------------------------------------------------------- misc
static int t_prctl01(void) {
    CHECK(prctl(PR_SET_NAME, "ltp-name") == 0);
    char n[16] = {0};
    CHECK(prctl(PR_GET_NAME, n) == 0 && !strcmp(n, "ltp-name"));
    CHECK(prctl(PR_SET_PDEATHSIG, SIGTERM) == 0);
    int s = 0;
    CHECK(prctl(PR_GET_PDEATHSIG, &s) == 0 && s == SIGTERM);
    FAILS(prctl(PR_SET_PDEATHSIG, 999), EINVAL);
    CHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 && prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1);
    CHECK(prctl(PR_GET_DUMPABLE) >= 0);
    FAILS(prctl(0x7fffff), EINVAL);
    char comm[32] = {0};
    int fd = open("/proc/self/comm", O_RDONLY);
    CHECK(fd >= 0 && read(fd, comm, sizeof comm) > 0 && !strncmp(comm, "ltp-name\n", 9));
    return 0;
}
static int t_getrandom01(void) {
    unsigned char a[64] = {0}, b[64] = {0};
    CHECK(getrandom(a, sizeof a, 0) == 64 && getrandom(b, sizeof b, GRND_NONBLOCK) == 64);
    CHECK(memcmp(a, b, 64) != 0);
    CHECK(getrandom(a, 0, 0) == 0);
    unsigned char guarded[259];
    for (size_t want = 256; want <= 257; ++want) {
        memset(guarded, 0xa5, sizeof guarded);
        ssize_t n = getrandom(guarded + 1, want, 0);
        CHECK(n > 0 && (size_t)n <= want && (want != 256 || n == 256));
        CHECK(guarded[0] == 0xa5);
        for (size_t j = 1 + (size_t)n; j < sizeof guarded; ++j)
            CHECK(guarded[j] == 0xa5);
    }
    FAILS(getrandom(a, 8, 0x40), EINVAL);
    FAILS(getrandom((void *)1, 8, 0), EFAULT);
    return 0;
}
static int t_named_dgram_fault(void) {
    int tx = socket(AF_UNIX, SOCK_DGRAM, 0), rx = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    CHECK(tx >= 0 && rx >= 0);
    struct sockaddr_un src = {.sun_family = AF_UNIX}, dst = {.sun_family = AF_UNIX}, from = {0};
    snprintf(src.sun_path + 1, sizeof(src.sun_path) - 1, "rk-src-%d", getpid());
    snprintf(dst.sun_path + 1, sizeof(dst.sun_path) - 1, "rk-dst-%d", getpid());
    socklen_t sl = sizeof(sa_family_t) + 1 + strlen(src.sun_path + 1);
    socklen_t dl = sizeof(sa_family_t) + 1 + strlen(dst.sun_path + 1), fl = sizeof(from);
    CHECK(bind(tx, (void *)&src, sl) == 0 && bind(rx, (void *)&dst, dl) == 0);
    FAILS(syscall(SYS_sendto, tx, (void *)-1, 3, 0, &dst, dl), EFAULT);
    char buf[8] = {0};
    FAILS(recv(rx, buf, sizeof(buf), 0), EAGAIN);
    CHECK(sendto(tx, "abc", 3, 0, (void *)&dst, dl) == 3);
    CHECK(recvfrom(rx, buf, sizeof(buf), 0, (void *)&from, &fl) == 3);
    CHECK(!memcmp(buf, "abc", 3) && fl == sl && !memcmp(&from, &src, sl));
    close(rx); close(tx);
    return 0;
}

static int t_getrandom_fork(void) {
    int p[2];
    pipe(p);
    pid_t c = fork();
    unsigned char x[16];
    getrandom(x, 16, 0);
    if (c == 0) {
        write(p[1], x, 16);
        _exit(0);
    }
    unsigned char y[16];
    CHECK(read(p[0], y, 16) == 16);
    waitpid(c, NULL, 0);
    CHECK(memcmp(x, y, 16) != 0);
    return 0;
}
static int t_uname01(void) {
    struct utsname u;
    CHECK(uname(&u) == 0);
    CHECK(!strcmp(u.sysname, "Linux") && !strcmp(u.machine, "x86_64"));
    int maj = 0, min = 0;
    CHECK(sscanf(u.release, "%d.%d", &maj, &min) == 2 && (maj > 3 || (maj == 3 && min >= 17)));
    FAILS(uname((struct utsname *)1), EFAULT);
    return 0;
}
static int t_socket01(void) {
    int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    CHECK(s >= 0 && fcntl(s, F_GETFD) == FD_CLOEXEC && (fcntl(s, F_GETFL) & O_NONBLOCK));
    FAILS(socket(9999, SOCK_STREAM, 0), EAFNOSUPPORT);
    FAILS(socket(AF_UNIX, 77, 0), EINVAL);
    FAILS(socket(AF_INET, SOCK_STREAM, 99), EPROTONOSUPPORT);
    int t = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(t >= 0);
    int one = 1, v = 0;
    socklen_t l = sizeof v;
    CHECK(setsockopt(t, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) == 0);
    CHECK(getsockopt(t, SOL_SOCKET, SO_TYPE, &v, &l) == 0 && v == SOCK_STREAM);
    FAILS(listen(9999, 1), EBADF);
    int fd = open(tmpdir, O_RDONLY);
    FAILS(listen(fd, 1), ENOTSOCK);
    return 0;
}
static int t_socketpair01(void) {
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    CHECK(write(sv[0], "ping", 4) == 4);
    char b[8];
    CHECK(read(sv[1], b, 8) == 4 && !memcmp(b, "ping", 4));
    CHECK(shutdown(sv[0], SHUT_WR) == 0);
    CHECK(read(sv[1], b, 8) == 0);
    FAILS(socketpair(AF_INET, SOCK_STREAM, 0, sv), EOPNOTSUPP);
    return 0;
}
static int t_unix_bind_connect(void) {
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    snprintf(a.sun_path, sizeof a.sun_path, "%s/sock", tmpdir);
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(bind(s, (void *)&a, sizeof a) == 0);
    FAILS(bind(socket(AF_UNIX, SOCK_STREAM, 0), (void *)&a, sizeof a), EADDRINUSE);
    CHECK(listen(s, 4) == 0);
    int c = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(connect(c, (void *)&a, sizeof a) == 0);
    int x = accept4(s, NULL, NULL, SOCK_CLOEXEC);
    CHECK(x >= 0 && fcntl(x, F_GETFD) == FD_CLOEXEC);
    CHECK(write(c, "hi", 2) == 2);
    char b[4];
    CHECK(read(x, b, 4) == 2);
    struct sockaddr_un bad = {.sun_family = AF_UNIX};
    snprintf(bad.sun_path, sizeof bad.sun_path, "%s/nosock", tmpdir);
    FAILS(connect(socket(AF_UNIX, SOCK_STREAM, 0), (void *)&bad, sizeof bad), ENOENT);
    return 0;
}
static int t_inet_loopback(void) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    CHECK(bind(s, (void *)&a, sizeof a) == 0 && listen(s, 4) == 0);
    socklen_t l = sizeof a;
    CHECK(getsockname(s, (void *)&a, &l) == 0 && a.sin_port != 0);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(connect(c, (void *)&a, sizeof a) == 0);
    int x = accept(s, NULL, NULL);
    CHECK(x >= 0 && write(c, "tcp", 3) == 3);
    char b[4];
    CHECK(read(x, b, 4) == 3);
    return 0;
}
static int t_clock_gettime01(void) {
    struct timespec a, b;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &a) == 0 && clock_gettime(CLOCK_MONOTONIC, &b) == 0);
    CHECK(b.tv_sec > a.tv_sec || (b.tv_sec == a.tv_sec && b.tv_nsec >= a.tv_nsec));
    CHECK(clock_gettime(CLOCK_REALTIME, &a) == 0 && a.tv_sec > 1600000000);
    CHECK(clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &a) == 0);
    CHECK(clock_gettime(CLOCK_BOOTTIME, &a) == 0);
    FAILS(syscall(SYS_clock_gettime, 9999, &a), EINVAL);
    CHECK(clock_getres(CLOCK_MONOTONIC, &a) == 0 && a.tv_sec == 0 && a.tv_nsec > 0);
    struct timespec req = {0, 1000000000L};
    FAILS(nanosleep(&req, NULL), EINVAL);
    return 0;
}
static int t_rlimit01(void) {
    struct rlimit r;
    CHECK(getrlimit(RLIMIT_NOFILE, &r) == 0 && r.rlim_cur > 0 && r.rlim_cur <= r.rlim_max);
    struct rlimit lower = {64, r.rlim_max};
    CHECK(setrlimit(RLIMIT_NOFILE, &lower) == 0);
    int n = 0, fd;
    while ((fd = dup(0)) >= 0 && n < 80) n++;
    CHECK(fd == -1 && errno == EMFILE && n < 64);
    struct rlimit bad = {10, 5};
    FAILS(setrlimit(RLIMIT_NOFILE, &bad), EINVAL);
    FAILS(getrlimit(9999, &r), EINVAL);
    return 0;
}
static int t_chdir01(void) {
    char d[128], buf[256];
    mkpath(d, "cd");
    CHECK(mkdir(d, 0755) == 0);
    FAILS(mkdir(d, 0755), EEXIST);
    CHECK(chdir(d) == 0 && getcwd(buf, sizeof buf) && !strcmp(buf, d));
    FAILS(getcwd(buf, 2) == NULL ? -1 : 0, ERANGE);
    FAILS(chdir("/nonexistent/x"), ENOENT);
    char f[160];
    snprintf(f, sizeof f, "%s/f", d);
    close(open(f, O_CREAT | O_WRONLY, 0600));
    FAILS(rmdir(d), ENOTEMPTY);
    FAILS(chdir(f), ENOTDIR);
    return 0;
}
static int t_rename01(void) {
    char a[128], b[128], d[128];
    mkpath(a, "ra");
    mkpath(b, "rb");
    mkpath(d, "rd");
    close(open(a, O_CREAT | O_WRONLY, 0600));
    CHECK(rename(a, b) == 0);
    FAILS(access(a, F_OK), ENOENT);
    CHECK(access(b, R_OK) == 0);
    CHECK(mkdir(d, 0755) == 0);
    FAILS(rename(b, d), EISDIR);
    FAILS(rename(d, b), ENOTDIR);
    char sub[160];
    snprintf(sub, sizeof sub, "%s/x", d);
    FAILS(rename(d, sub), EINVAL);
    FAILS(renameat2(AT_FDCWD, b, AT_FDCWD, b, 0x80), EINVAL);
    close(open(a, O_CREAT | O_WRONLY, 0600));
    FAILS(renameat2(AT_FDCWD, a, AT_FDCWD, b, RENAME_NOREPLACE), EEXIST);
    CHECK(unlink(a) == 0);
    FAILS(unlink(d), EISDIR);
    return 0;
}
/* st_ino: stable across stat calls and rewrites, same through fstat, shared
 * by a hard link, carried by rename (rename-over gives the target the
 * source's number), and never reused by a new file at a vacated name. */
static int t_stat_ino(void) {
    char a[128], b[128], l[128];
    struct stat s1, s2, sl, sb;
    mkpath(a, "ia");
    mkpath(b, "ib");
    mkpath(l, "il");
    unlink(a), unlink(b), unlink(l);
    int fd = open(a, O_CREAT | O_RDWR, 0600);
    CHECK(fd >= 0);
    CHECK(write(fd, "x", 1) == 1);
    CHECK(stat(a, &s1) == 0 && stat(a, &s2) == 0);
    CHECK(s1.st_ino == s2.st_ino && s1.st_ino != 0);
    CHECK(fstat(fd, &s2) == 0 && s2.st_ino == s1.st_ino);
    CHECK(pwrite(fd, "yy", 2, 0) == 2);
    close(fd);
    CHECK(stat(a, &s2) == 0 && s2.st_ino == s1.st_ino);
    close(open(b, O_CREAT | O_WRONLY, 0600));
    CHECK(stat(b, &sb) == 0 && sb.st_ino != s1.st_ino);
    CHECK(link(a, l) == 0);
    CHECK(stat(l, &sl) == 0 && sl.st_ino == s1.st_ino);
    CHECK(lstat(l, &sl) == 0 && sl.st_ino == s1.st_ino);
    CHECK(rename(l, b) == 0);
    CHECK(stat(b, &s2) == 0 && s2.st_ino == s1.st_ino && s2.st_ino != sb.st_ino);
    CHECK(unlink(a) == 0);
    CHECK(stat(b, &s2) == 0 && s2.st_ino == s1.st_ino);
    close(open(a, O_CREAT | O_WRONLY, 0600));
    close(open(l, O_CREAT | O_WRONLY, 0600));
    CHECK(stat(a, &s2) == 0 && s2.st_ino != s1.st_ino);
    CHECK(stat(l, &sl) == 0 && sl.st_ino != s1.st_ino && sl.st_ino != s2.st_ino);
    unlink(a), unlink(b), unlink(l);
    return 0;
}
/* link01-style: a hard link names the same inode. st_nlink counts names,
 * writes through either name (also via an fd held open on the other) are
 * visible through both, unlink/rename-over drop one name, and the data
 * lives until the last name goes. */
/* ---- open-file identity: an fd names the inode, not the path ---- */
static int t_unlink_open(void) {
    char a[128], buf[8] = {0};
    struct stat st;
    mkpath(a, "uo");
    unlink(a);
    int fd = open(a, O_CREAT | O_RDWR, 0600);
    CHECK(fd >= 0 && write(fd, "abc", 3) == 3);
    CHECK(unlink(a) == 0);
    FAILS(stat(a, &st), ENOENT);
    CHECK(fstat(fd, &st) == 0 && st.st_nlink == 0 && st.st_size == 3);
    CHECK(pwrite(fd, "XYZW", 4, 1) == 4);
    CHECK(pread(fd, buf, 5, 0) == 5 && memcmp(buf, "aXYZW", 5) == 0);
    /* a new file at the same path is a different inode */
    int f2 = open(a, O_CREAT | O_RDWR, 0600);
    struct stat s2;
    CHECK(f2 >= 0 && fstat(f2, &s2) == 0 && s2.st_size == 0 && s2.st_nlink == 1);
    CHECK(pread(fd, buf, 5, 0) == 5 && memcmp(buf, "aXYZW", 5) == 0);
    close(f2);
    unlink(a);
    close(fd);
    return 0;
}

static int t_rename_open(void) {
    char a[128], b[128], buf[8] = {0};
    struct stat sa, sb;
    mkpath(a, "ro_a");
    mkpath(b, "ro_b");
    unlink(a), unlink(b);
    int fd = open(a, O_CREAT | O_RDWR, 0600);
    CHECK(fd >= 0 && write(fd, "one", 3) == 3 && fstat(fd, &sa) == 0);
    CHECK(rename(a, b) == 0);
    CHECK(fstat(fd, &sb) == 0 && sb.st_ino == sa.st_ino && sb.st_nlink == 1);
    CHECK(write(fd, "two", 3) == 3);
    int fb = open(b, O_RDONLY);
    CHECK(fb >= 0 && read(fb, buf, 6) == 6 && memcmp(buf, "onetwo", 6) == 0);
    close(fb);
    /* renaming another file over b orphans our inode */
    close(open(a, O_CREAT | O_WRONLY, 0600));
    CHECK(rename(a, b) == 0);
    CHECK(fstat(fd, &sb) == 0 && sb.st_nlink == 0 && sb.st_size == 6);
    CHECK(stat(b, &sa) == 0 && sa.st_size == 0 && sa.st_ino != sb.st_ino);
    unlink(b);
    close(fd);
    return 0;
}

static long bfree_of(const char *d) {
    struct statfs sf;
    if (statfs(d, &sf) != 0) return -1;
    return (long)sf.f_bfree;
}

static int t_unlink_quota(void) {
    char a[128];
    static char blk[65536];
    mkpath(a, "uq");
    unlink(a);
    memset(blk, 'q', sizeof blk);
    struct statfs sf;
    CHECK(statfs(tmpdir, &sf) == 0);
    /* Exact block accounting is a tmpfs property (rk reports TMPFS_MAGIC);
     * btrfs/ext4 statfs lags behind writes and frees, so skip there. */
    if (sf.f_type != 0x01021994) return 0;
    long before = bfree_of(tmpdir);
    CHECK(before > 0);
    int fd = open(a, O_CREAT | O_RDWR, 0600);
    CHECK(fd >= 0);
    for (int i = 0; i < 64; i++) CHECK(write(fd, blk, sizeof blk) == (ssize_t)sizeof blk);
    long full = bfree_of(tmpdir);
    CHECK(before - full >= 768); /* 4 MiB = 1024 4K blocks charged */
    CHECK(unlink(a) == 0);
    long orphan = bfree_of(tmpdir);
    CHECK(before - orphan >= 768); /* still charged while open */
    close(fd);
    long after = bfree_of(tmpdir);
    CHECK(before - after < 256); /* released at last close */
    return 0;
}

/* O_TMPFILE (Linux open(2)): an unnamed regular file in a directory, nlink
 * 0, named later by linkat(AT_EMPTY_PATH) or the /proc/self/fd magic link
 * (AT_SYMLINK_FOLLOW) unless opened O_EXCL. AT_EMPTY_PATH by an
 * unprivileged caller is ENOENT on Linux (CAP_DAC_READ_SEARCH). */
static int t_tmpfile(void) {
    char buf[8] = {0}, a[128], b[128], c[128], missing[128], link[64], tgt[256];
    struct stat st, sa;
    mkpath(a, "tmpa");
    mkpath(b, "tmpb");
    mkpath(c, "tmpc");
    mkpath(missing, "tmpnodir");
    unlink(a);
    unlink(b);
    unlink(c);
    rmdir(missing);
    errno = 0;
    CHECK(open(tmpdir, O_TMPFILE | O_RDONLY, 0600) == -1 && errno == EINVAL);
    errno = 0;
    CHECK(open(tmpdir, 020000000 | O_RDWR, 0600) == -1 && errno == EINVAL);
    errno = 0;
    CHECK(open(tmpdir, O_TMPFILE | O_CREAT | O_RDWR, 0600) == -1 && errno == EINVAL);
    errno = 0;
    CHECK(open(missing, O_TMPFILE | O_RDWR, 0600) == -1 && errno == ENOENT);
    int f = open(a, O_CREAT | O_RDWR, 0600);
    CHECK(f >= 0);
    close(f);
    errno = 0;
    CHECK(open(a, O_TMPFILE | O_RDWR, 0600) == -1 && errno == ENOTDIR);
    unlink(a);

    int fd = open(tmpdir, O_TMPFILE | O_RDWR, 0640);
    CHECK(fd >= 0);
    CHECK(fstat(fd, &st) == 0 && st.st_nlink == 0 && S_ISREG(st.st_mode) && st.st_size == 0);
    CHECK((st.st_mode & 0777) == 0640);
    CHECK(write(fd, "tmp", 3) == 3 && pread(fd, buf, 3, 0) == 3 && memcmp(buf, "tmp", 3) == 0);
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, tgt, sizeof tgt - 1);
    CHECK(n > 0);
    tgt[n] = 0;
    CHECK(strstr(tgt, " (deleted)") != NULL && strncmp(tgt, tmpdir, strlen(tmpdir)) == 0);
    /* not a name in the directory */
    DIR *d = opendir(tmpdir);
    CHECK(d != NULL);
    for (struct dirent *e; (e = readdir(d));) CHECK(e->d_name[0] != '#');
    closedir(d);
    /* name it through the magic link */
    CHECK(linkat(AT_FDCWD, link, AT_FDCWD, a, AT_SYMLINK_FOLLOW) == 0);
    CHECK(stat(a, &sa) == 0 && sa.st_ino == st.st_ino && sa.st_nlink == 1 && sa.st_size == 3);
    CHECK(fstat(fd, &st) == 0 && st.st_nlink == 1);
    /* now an ordinary file: the fd writes reach the name */
    CHECK(pwrite(fd, "X", 1, 0) == 1);
    f = open(a, O_RDONLY);
    CHECK(f >= 0 && read(f, buf, 3) == 3 && memcmp(buf, "Xmp", 3) == 0);
    close(f);
    /* AT_EMPTY_PATH: root may link by fd (another hard link here) */
    errno = 0;
    int r = linkat(fd, "", AT_FDCWD, b, AT_EMPTY_PATH);
    if (geteuid() == 0) CHECK(r == 0);
    else CHECK(r == 0 || errno == ENOENT);
    /* existing name: EEXIST */
    errno = 0;
    CHECK(linkat(AT_FDCWD, link, AT_FDCWD, a, AT_SYMLINK_FOLLOW) == -1 && errno == EEXIST);
    close(fd);
    unlink(a);
    unlink(b);

    /* O_EXCL: never linkable */
    fd = open(tmpdir, O_TMPFILE | O_WRONLY | O_EXCL, 0600);
    CHECK(fd >= 0);
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    errno = 0;
    CHECK(linkat(AT_FDCWD, link, AT_FDCWD, c, AT_SYMLINK_FOLLOW) == -1 && errno == ENOENT);
    CHECK(access(c, F_OK) == -1);
    close(fd);
    /* an unlinked ordinary file cannot be relinked either */
    fd = open(a, O_CREAT | O_RDWR, 0600);
    CHECK(fd >= 0 && unlink(a) == 0);
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    errno = 0;
    CHECK(linkat(AT_FDCWD, link, AT_FDCWD, c, AT_SYMLINK_FOLLOW) == -1 && errno == ENOENT);
    close(fd);
    /* a tmpfile closed unnamed leaves nothing behind */
    fd = open(tmpdir, O_TMPFILE | O_RDWR, 0600);
    CHECK(fd >= 0 && write(fd, "gone", 4) == 4);
    close(fd);
    d = opendir(tmpdir);
    CHECK(d != NULL);
    for (struct dirent *e; (e = readdir(d));) CHECK(e->d_name[0] != '#');
    closedir(d);
    return 0;
}

static int t_proc_fd_deleted(void) {
    char a[128], link[64], tgt[256];
    mkpath(a, "pfd");
    unlink(a);
    int fd = open(a, O_CREAT | O_RDWR, 0600);
    CHECK(fd >= 0);
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, tgt, sizeof tgt - 1);
    CHECK(n > 0);
    tgt[n] = 0;
    CHECK(strcmp(tgt, a) == 0);
    CHECK(unlink(a) == 0);
    n = readlink(link, tgt, sizeof tgt - 1);
    CHECK(n > 0);
    tgt[n] = 0;
    char want[160];
    snprintf(want, sizeof want, "%s (deleted)", a);
    CHECK(strcmp(tgt, want) == 0);
    close(fd);
    return 0;
}

static int t_link_hard(void) {
    char a[128], b[128], c[128], d[128];
    struct stat sa, sb;
    char buf[16] = {0};
    mkpath(a, "ha");
    mkpath(b, "hb");
    mkpath(c, "hc");
    mkpath(d, "hd");
    unlink(a), unlink(b), unlink(c), rmdir(d);
    int fd = open(a, O_CREAT | O_RDWR, 0640);
    CHECK(fd >= 0 && write(fd, "one", 3) == 3);
    CHECK(fstat(fd, &sa) == 0 && sa.st_nlink == 1);
    CHECK(link(a, b) == 0);
    FAILS(link(a, b), EEXIST);
    FAILS(link(c, d), ENOENT);
    CHECK(mkdir(d, 0755) == 0);
    FAILS(link(d, c), EPERM);
    CHECK(rmdir(d) == 0);
    CHECK(stat(a, &sa) == 0 && stat(b, &sb) == 0);
    CHECK(sa.st_nlink == 2 && sb.st_nlink == 2 && sa.st_ino == sb.st_ino);
    CHECK(fstat(fd, &sa) == 0 && sa.st_nlink == 2);
    CHECK((sb.st_mode & 07777) == 0640 && sb.st_size == 3);
    /* write via the open fd on a, read via b without closing */
    CHECK(pwrite(fd, "TWO", 3, 0) == 3);
    int fb = open(b, O_RDWR);
    CHECK(fb >= 0 && pread(fb, buf, 3, 0) == 3 && memcmp(buf, "TWO", 3) == 0);
    /* write via b, read via a */
    CHECK(pwrite(fb, "33", 2, 3) == 2);
    close(fb);
    CHECK(pread(fd, buf, 5, 0) == 5 && memcmp(buf, "TWO33", 5) == 0);
    CHECK(chmod(b, 0600) == 0);
    CHECK(stat(a, &sa) == 0 && (sa.st_mode & 07777) == 0600);
    /* third name, then rename-over and unlink drop names */
    CHECK(link(b, c) == 0);
    CHECK(stat(a, &sa) == 0 && sa.st_nlink == 3);
    FAILS(renameat2(AT_FDCWD, c, AT_FDCWD, a, RENAME_NOREPLACE), EEXIST);
    CHECK(rename(c, a) == 0); /* same inode: no-op */
    CHECK(stat(c, &sb) == 0 && sb.st_ino == sa.st_ino && sb.st_nlink == 3);
    CHECK(stat(a, &sb) == 0 && sb.st_ino == sa.st_ino && sb.st_nlink == 3);
    close(open(d, O_CREAT | O_WRONLY, 0600));
    CHECK(rename(d, c) == 0);
    CHECK(stat(a, &sa) == 0 && sa.st_nlink == 2);
    CHECK(stat(c, &sb) == 0 && sb.st_nlink == 1 && sb.st_ino != sa.st_ino);
    CHECK(unlink(a) == 0);
    CHECK(stat(b, &sb) == 0 && sb.st_nlink == 1 && sb.st_size == 5);
    CHECK(fstat(fd, &sa) == 0 && sa.st_nlink == 1);
    int fr = open(b, O_RDONLY);
    CHECK(fr >= 0 && read(fr, buf, 5) == 5 && memcmp(buf, "TWO33", 5) == 0);
    close(fr);
    close(fd);
    unlink(b), unlink(c);
    return 0;
}
static int t_rw_iov(void) {
    char p[128];
    mkpath(p, "iov");
    int fd = open(p, O_CREAT | O_RDWR, 0600);
    struct iovec v[2] = {{"abc", 3}, {"defg", 4}};
    CHECK(writev(fd, v, 2) == 7);
    char x[3], y[4];
    struct iovec r[2] = {{x, 3}, {y, 4}};
    CHECK(preadv(fd, r, 2, 0) == 7 && !memcmp(x, "abc", 3) && !memcmp(y, "defg", 4));
    FAILS(writev(fd, v, -1), EINVAL);
    FAILS(pread(fd, x, 1, -1), EINVAL);
    FAILS(lseek(fd, -1, SEEK_SET), EINVAL);
    FAILS(lseek(fd, 0, 99), EINVAL);
    CHECK(lseek(fd, 100, SEEK_SET) == 100 && write(fd, "z", 1) == 1);
    struct stat st;
    CHECK(fstat(fd, &st) == 0 && st.st_size == 101);
    CHECK(pread(fd, x, 1, 50) == 1 && x[0] == 0);  // hole reads as zero
    CHECK(lseek(fd, 0, SEEK_SET) == 0);
    FAILS(read(fd, (void *)1, 4), EFAULT);
    return 0;
}
static int t_access_faccessat(void) {
    char p[128];
    mkpath(p, "acc");
    close(open(p, O_CREAT | O_WRONLY, 0600));
    CHECK(access(p, R_OK | W_OK) == 0);
    FAILS(access(p, 0x40), EINVAL);
    FAILS(access("/nonexistent/z", F_OK), ENOENT);
    CHECK(syscall(SYS_faccessat2, AT_FDCWD, p, R_OK, AT_EACCESS) == 0);
    return 0;
}
static int t_proc_self(void) {
    char buf[4096];
    int fd = open("/proc/self/stat", O_RDONLY);
    CHECK(fd >= 0);
    ssize_t n = read(fd, buf, sizeof buf - 1);
    CHECK(n > 0);
    buf[n] = 0;
    CHECK(atoi(buf) == getpid());
    /* Field 4 (after "pid (comm) S") is the parent pid. */
    char *rp = strrchr(buf, ')');
    CHECK(rp && rp[1] == ' ' && atoi(rp + 4) == getppid());
    close(fd);
    fd = open("/proc/self/maps", O_RDONLY);
    CHECK(fd >= 0 && (n = read(fd, buf, sizeof buf - 1)) > 0);
    buf[n] = 0;
    CHECK(strstr(buf, "[stack]") != NULL);
    close(fd);
    DIR *d = opendir("/proc/self/fd");
    CHECK(d != NULL);
    int saw0 = 0;
    struct dirent *e;
    while ((e = readdir(d))) saw0 |= !strcmp(e->d_name, "0");
    CHECK(saw0);
    return 0;
}

// ------------------------------------------- /proc + cgroup v2 (cargo/rustc/std)
// What `strace -f cargo build` on Linux shows Rust std, cargo, rustc and
// jemalloc reading: /proc/self/{cgroup,statm,status,maps,exe}, the own
// cgroup's cpu.max (+ cgroup.controllers), /sys/devices/system/cpu/online,
// /proc/sys/vm/overcommit_memory, THP `enabled`.
static int slurp(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t n = 0;
    ssize_t r;
    while (n < cap - 1 && (r = read(fd, buf + n, cap - 1 - n)) > 0) n += r;
    close(fd);
    buf[n] = 0;
    return (int)n;
}
static int put(const char *path, const char *s) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t r = write(fd, s, strlen(s));
    int e = errno;
    close(fd);
    errno = e;
    return r < 0 ? -1 : 0;
}
// Own cgroup v2 directory, resolved the way std's available_parallelism does.
static int own_cgroup(char *out, size_t cap) {
    char buf[1024];
    if (slurp("/proc/self/cgroup", buf, sizeof buf) <= 0 || strncmp(buf, "0::/", 4)) return -1;
    char *nl = strchr(buf, '\n');
    if (nl) *nl = 0;
    snprintf(out, cap, "/sys/fs/cgroup%.400s", strcmp(buf + 3, "/") ? buf + 3 : "");
    return 0;
}
static long field(const char *buf, const char *key) {
    const char *p = strstr(buf, key);
    return p ? strtol(p + strlen(key), NULL, 10) : -1;
}
static void burn_ms(long ms) {
    struct timespec a, b;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &a);
    do clock_gettime(CLOCK_THREAD_CPUTIME_ID, &b);
    while ((b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000 < ms);
}
static int t_proc_cgroup(void) {
    char buf[1024], cg[512], p[600];
    CHECK(slurp("/proc/self/cgroup", buf, sizeof buf) > 0);
    CHECK(!strncmp(buf, "0::/", 4) && strchr(buf, '\n') == buf + strlen(buf) - 1);  // v2 only
    CHECK(own_cgroup(cg, sizeof cg) == 0);
    snprintf(p, sizeof p, "%.480s/cgroup.controllers", cg);
    CHECK(slurp(p, buf, sizeof buf) >= 0);
    return 0;
}
static int t_cg_cpu_max(void) {
    char cg[512], p[600], buf[128];
    CHECK(own_cgroup(cg, sizeof cg) == 0);
    // std walks up to the root; the first cpu.max found must parse.
    for (;;) {
        snprintf(p, sizeof p, "%.480s/cpu.max", cg);
        if (slurp(p, buf, sizeof buf) > 0) break;
        char *s = strrchr(cg, '/');
        CHECK(s && strcmp(cg, "/sys/fs/cgroup"));
        *s = 0;
    }
    char q[32];
    long period;
    CHECK(sscanf(buf, "%31s %ld\n", q, &period) == 2 && period > 0);
    CHECK(!strcmp(q, "max") || atol(q) > 0);
    return 0;
}
static int t_cg_cpu_stat(void) {
    char cg[512], p[600], a[1024], b[1024];
    CHECK(own_cgroup(cg, sizeof cg) == 0);
    snprintf(p, sizeof p, "%.480s/cpu.stat", cg);
    CHECK(slurp(p, a, sizeof a) > 0);
    CHECK(!strncmp(a, "usage_usec ", 11));
    long u0 = field(a, "usage_usec "), us0 = field(a, "user_usec "), sy0 = field(a, "system_usec ");
    CHECK(u0 >= 0 && us0 >= 0 && sy0 >= 0);
    burn_ms(60);
    CHECK(slurp(p, b, sizeof b) > 0);
    long u1 = field(b, "usage_usec "), us1 = field(b, "user_usec "), sy1 = field(b, "system_usec ");
    CHECK(u1 - u0 >= 40000);         // 60 ms of user CPU is accounted
    // user/system are tick-sampled then scaled to usage: monotonic, and
    // together they carry the burnt time (no exact split is guaranteed).
    CHECK(us1 >= us0 && sy1 >= sy0 && (us1 - us0) + (sy1 - sy0) >= 30000);
    CHECK(us1 + sy1 <= u1 + 1000 + u1 / 50 && us1 + sy1 + 1000 + u1 / 50 >= u1);  // split sums to usage
    return 0;
}
static int t_cg_cpu_weight(void) {
    char cg[512], p[600], buf[64];
    CHECK(own_cgroup(cg, sizeof cg) == 0);
    snprintf(p, sizeof p, "%.480s/cpu.weight", cg);
    if (slurp(p, buf, sizeof buf) < 0) return 0;  // host: cpu controller not delegated here
    long w = atol(buf);
    CHECK(w >= 1 && w <= 10000 && buf[strlen(buf) - 1] == '\n');
    if (access(p, W_OK)) return 0;
    CHECK(put(p, "250\n") == 0);
    CHECK(slurp(p, buf, sizeof buf) > 0 && atol(buf) == 250);
    FAILS(put(p, "0"), ERANGE);
    FAILS(put(p, "10001"), ERANGE);
    FAILS(put(p, "abc"), EINVAL);
    snprintf(buf, sizeof buf, "%ld\n", w);
    CHECK(put(p, buf) == 0);
    return 0;
}
static int in_list(const char *buf, long id) {
    for (const char *s = buf; *s;) {
        if (strtol(s, NULL, 10) == id) return 1;
        s = strchr(s, '\n');
        if (!s) break;
        s++;
    }
    return 0;
}
static int t_cg_procs(void) {
    char cg[512], p[600], buf[8192];
    CHECK(own_cgroup(cg, sizeof cg) == 0);
    snprintf(p, sizeof p, "%.480s/cgroup.procs", cg);
    CHECK(slurp(p, buf, sizeof buf) > 0 && in_list(buf, getpid()));
    snprintf(p, sizeof p, "%.480s/cgroup.threads", cg);
    CHECK(slurp(p, buf, sizeof buf) > 0 && in_list(buf, syscall(SYS_gettid)));
    pid_t c = fork();
    if (c == 0) {
        pause();
        _exit(0);
    }
    snprintf(p, sizeof p, "%.480s/cgroup.procs", cg);
    CHECK(slurp(p, buf, sizeof buf) > 0 && in_list(buf, c));  // children inherit the cgroup
    int ok = 0;
    if (!access(p, W_OK)) {
        // Moving a task into the cgroup it is in already is a no-op success.
        snprintf(buf, sizeof buf, "%d\n", c);
        ok = put(p, buf) == 0;
        if (ok) {
            FAILS(put(p, "abc"), EINVAL);
            FAILS(put(p, "2147483000"), ESRCH);
        }
    }
    kill(c, SIGKILL);
    waitpid(c, NULL, 0);
    CHECK(slurp(p, buf, sizeof buf) > 0 && !in_list(buf, c));  // reaped tasks leave
    CHECK(ok || access(p, W_OK));
    return 0;
}
static int t_proc_statm(void) {
    char buf[256];
    CHECK(slurp("/proc/self/statm", buf, sizeof buf) > 0);
    long v[7];
    CHECK(sscanf(buf, "%ld %ld %ld %ld %ld %ld %ld", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6]) == 7);
    CHECK(v[0] > 0 && v[1] > 0 && v[1] <= v[0] && v[2] <= v[1]);
    // Touching 1 MiB of fresh anon memory raises resident by >= 256 pages.
    char *m = mmap(NULL, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(m != MAP_FAILED);
    memset(m, 1, 1 << 20);
    long w[2];
    CHECK(slurp("/proc/self/statm", buf, sizeof buf) > 0 && sscanf(buf, "%ld %ld", &w[0], &w[1]) == 2);
    CHECK(w[0] - v[0] >= 256 && w[1] - v[1] >= 240);
    munmap(m, 1 << 20);
    return 0;
}
static int t_proc_status(void) {
    char buf[4096], want[64];
    CHECK(slurp("/proc/self/status", buf, sizeof buf) > 0);
    CHECK(!strncmp(buf, "Name:\t", 6));
    snprintf(want, sizeof want, "\nPid:\t%d\n", getpid());
    CHECK(strstr(buf, want) != NULL);
    snprintf(want, sizeof want, "\nPPid:\t%d\n", getppid());
    CHECK(strstr(buf, want) != NULL);
    snprintf(want, sizeof want, "\nTgid:\t%d\n", getpid());
    CHECK(strstr(buf, want) != NULL);
    CHECK(strstr(buf, "\nState:\tR (running)\n") != NULL);
    CHECK(field(buf, "\nThreads:\t") == 1);
    CHECK(field(buf, "\nVmRSS:\t") > 0 && strstr(buf, "\nVmPeak:\t") && strstr(buf, "\nVmSize:\t"));
    CHECK(strstr(buf, "\nUid:\t") && strstr(buf, "\nGid:\t") && strstr(buf, "\nSigBlk:\t"));
    CHECK(strstr(buf, "\nCpus_allowed_list:\t") != NULL);
    return 0;
}
static int t_nproc(void) {
    char buf[65536];
    CHECK(slurp("/proc/cpuinfo", buf, sizeof buf) > 0);
    int n = 0;
    for (char *s = buf; (s = strstr(s, "processor\t: ")); s++) n++;
    long onln = sysconf(_SC_NPROCESSORS_ONLN);  // glibc: /sys/devices/system/cpu/online
    CHECK(n >= 1 && onln == n);
    CHECK(slurp("/sys/devices/system/cpu/online", buf, sizeof buf) > 0);
    int lo, hi = -1;
    int k = sscanf(buf, "%d-%d", &lo, &hi);
    CHECK(lo == 0 && (k == 2 ? hi + 1 : 1) == n);
    cpu_set_t set;
    CHECK(sched_getaffinity(0, sizeof set, &set) == 0 && CPU_COUNT(&set) >= 1 && CPU_COUNT(&set) <= n);
    return 0;
}
static int t_meminfo(void) {
    char buf[8192];
    CHECK(slurp("/proc/meminfo", buf, sizeof buf) > 0);
    CHECK(!strncmp(buf, "MemTotal:", 9) && strstr(buf, " kB\n"));
    long tot = field(buf, "MemTotal:"), fr = field(buf, "\nMemFree:"), av = field(buf, "\nMemAvailable:");
    CHECK(tot > 0 && fr > 0 && av > 0 && fr <= tot && av <= tot);
    struct sysinfo si;
    CHECK(sysinfo(&si) == 0 && si.mem_unit >= 1);
    CHECK((long)(si.totalram * si.mem_unit / 1024) == tot);
    CHECK(si.freeram * si.mem_unit / 1024 <= (unsigned long)tot && si.procs >= 1);
    return 0;
}
static int t_mountinfo(void) {
    char buf[16384];
    CHECK(slurp("/proc/self/mountinfo", buf, sizeof buf) > 0);
    int root = 0, proc = 0;
    for (char *l = buf; l && *l; l = strchr(l, '\n') ? strchr(l, '\n') + 1 : NULL) {
        int id, parent;
        char mp[256];
        CHECK(sscanf(l, "%d %d %*s %*s %255s", &id, &parent, mp) == 3);
        char *sep = strstr(l, " - "), *nl = strchr(l, '\n');
        CHECK(sep && (!nl || sep < nl));
        root |= !strcmp(mp, "/");
        proc |= !strcmp(mp, "/proc");
    }
    CHECK(root && proc);
    return 0;
}
static int t_proc_tunables(void) {
    char buf[128];
    CHECK(slurp("/proc/sys/vm/overcommit_memory", buf, sizeof buf) > 0 && strchr("012", buf[0]) && buf[1] == '\n');
    CHECK(slurp("/sys/kernel/mm/transparent_hugepage/enabled", buf, sizeof buf) > 0 && strchr(buf, '[') && strchr(buf, ']'));
    return 0;
}

struct tcase {
    const char *name;
    int (*fn)(void);
};

// ---- Jcode worker surface: errno conformance (open/stat/exec/clone/futex/
// signals) and exec/thread/signal semantics. Each errno is Linux x86_64's.
static int t_worker_open_errno(void) {
    char p[128], q[128], l[300];
    mkpath(p, "wo_f");
    unlink(p);
    int fd = open(p, O_CREAT | O_EXCL | O_WRONLY, 0600);
    CHECK(fd >= 0);
    FAILS(open(p, O_CREAT | O_EXCL | O_WRONLY, 0600), EEXIST);
    memset(l, 'a', sizeof l - 1);
    l[sizeof l - 1] = 0;
    FAILS(open(l, O_RDONLY), ENAMETOOLONG);
    mkpath(q, "wo_loop");
    unlink(q);
    CHECK(symlink(q, q) == 0);
    FAILS(open(q, O_RDONLY), ELOOP);
    mkpath(q, "wo_ln");
    unlink(q);
    CHECK(symlink(p, q) == 0);
    FAILS(open(q, O_RDONLY | O_NOFOLLOW), ELOOP);
    FAILS(openat(12345, "x", O_RDONLY), EBADF);
    FAILS(openat(fd, "x", O_RDONLY), ENOTDIR);
    CHECK(openat(fd, p, O_RDONLY) >= 0);  // absolute path ignores dirfd
    FAILS(open(p, O_RDONLY | O_DIRECTORY), ENOTDIR);
    FAILS(open(tmpdir, O_RDWR), EISDIR);
    close(fd);
    return 0;
}
static int t_worker_stat_errno(void) {
    char p[128], q[160], l[300];
    struct stat st;
    struct statx sx;
    mkpath(p, "ws_f");
    int fd = open(p, O_CREAT | O_WRONLY, 0600);
    CHECK(fd >= 0);
    snprintf(q, sizeof q, "%s/below", p);
    FAILS(stat(q, &st), ENOTDIR);
    memset(l, 'b', sizeof l - 1);
    l[sizeof l - 1] = 0;
    FAILS(stat(l, &st), ENAMETOOLONG);
    FAILS(fstatat(AT_FDCWD, p, &st, 0x4000000), EINVAL);
    FAILS(fstatat(12345, "x", &st, 0), EBADF);
    FAILS(statx(AT_FDCWD, p, 0x80000000, STATX_BASIC_STATS, &sx), EINVAL);
    FAILS(statx(AT_FDCWD, p, AT_STATX_FORCE_SYNC | AT_STATX_DONT_SYNC, STATX_BASIC_STATS, &sx), EINVAL);
    FAILS(statx(fd, "", 0, STATX_BASIC_STATS, &sx), ENOENT);
    CHECK(statx(fd, "", AT_EMPTY_PATH, STATX_BASIC_STATS, &sx) == 0 && S_ISREG(sx.stx_mode));
    FAILS(statx(AT_FDCWD, p, 0, STATX_BASIC_STATS, (struct statx *)8), EFAULT);
    FAILS(statx(AT_FDCWD, (char *)8, 0, STATX_BASIC_STATS, &sx), EFAULT);
    close(fd);
    return 0;
}
// Exec semantics probe (re-executed image): caught handlers reset to SIG_DFL,
// ignored signals stay ignored, the blocked mask is inherited, and the pid
// is the thread group's (argv[2]) even when a non-leader thread exec'd.
static int exec_sig_probe(const char *pid) {
    struct sigaction sa;
    sigset_t m;
    if (sigaction(SIGUSR1, NULL, &sa) || sa.sa_handler != SIG_DFL) return 1;
    if (sigaction(SIGUSR2, NULL, &sa) || sa.sa_handler != SIG_IGN) return 2;
    if (sigprocmask(SIG_SETMASK, NULL, &m) || !sigismember(&m, SIGHUP)) return 3;
    if (getpid() != atoi(pid) || syscall(SYS_gettid) != getpid()) return 4;
    return 77;
}
static void *exec_from_thread(void *pid) {
    char *argv[] = {"/proc/self/exe", "--exec-sig-probe", pid, NULL};
    execve("/proc/self/exe", argv, NULL);
    _exit(127);
}
static int t_worker_exec_semantics(void) {
    pid_t c = fork();
    if (c == 0) {
        char pid[16];
        snprintf(pid, sizeof pid, "%d", getpid());
        signal(SIGUSR1, h_usr);
        signal(SIGUSR2, SIG_IGN);
        sigset_t m;
        sigemptyset(&m);
        sigaddset(&m, SIGHUP);
        sigprocmask(SIG_BLOCK, &m, NULL);
        pthread_t t;
        if (pthread_create(&t, NULL, exec_from_thread, pid)) _exit(126);
        for (;;) pause();  // exec from the sibling must kill this thread
    }
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 77);
    char *argv[] = {"x", NULL};
    FAILS(syscall(SYS_execve, "/proc/self/exe", 8L, 0L), EFAULT);
    FAILS(syscall(SYS_execve, 8L, argv, 0L), EFAULT);
    char p[128], q[160];
    mkpath(p, "we_f");
    close(open(p, O_CREAT | O_WRONLY, 0755));
    snprintf(q, sizeof q, "%s/x", p);
    FAILS(execve(q, argv, NULL), ENOTDIR);
    return 0;
}
static int t_worker_clone_errno(void) {
    static char stack[65536] __attribute__((aligned(16)));
    int seen = 0;
    FAILS(clone(clone_fn, stack + sizeof stack, CLONE_VM | CLONE_THREAD, &seen), EINVAL);  // THREAD needs SIGHAND
    FAILS(clone(clone_fn, stack + sizeof stack, CLONE_FS | CLONE_NEWNS | SIGCHLD, &seen), EINVAL);
    FAILS(clone(clone_fn, stack + sizeof stack, CLONE_VM | CLONE_SIGHAND | CLONE_THREAD | CLONE_NEWUSER, &seen), EINVAL);
    return 0;
}
static int t_worker_futex_errno(void) {
    int f = 1, g = 0;
    FAILS(futex((int *)((char *)&f + 1), FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0), EINVAL);
    FAILS(futex(&f, FUTEX_CMP_REQUEUE_PRIVATE, 1, (void *)1, &g, 2), EAGAIN);  // *uaddr != val3
    CHECK(futex(&f, FUTEX_CMP_REQUEUE_PRIVATE, 1, (void *)1, &g, 1) == 0);
    struct timespec t = {0, 1000000};
    FAILS(futex(&f, FUTEX_WAIT_BITSET_PRIVATE, 1, &t, NULL, 0), EINVAL);  // empty bitset
    FAILS(futex(&f, FUTEX_WAKE_BITSET_PRIVATE, 1, NULL, NULL, 0), EINVAL);
    return 0;
}
static volatile long sig_tid;
static void h_tid(int s) { (void)s; sig_tid = syscall(SYS_gettid); }
static volatile int target_ready, target_done;
static void *sig_target(void *a) {
    (void)a;
    __atomic_store_n(&target_ready, (int)syscall(SYS_gettid), __ATOMIC_SEQ_CST);
    while (!sig_tid) usleep(1000);
    target_done = 1;
    return NULL;
}
static int t_worker_signal_errno(void) {
    sigset_t m;
    sigemptyset(&m);
    FAILS(sigprocmask(99, &m, NULL), EINVAL);
    FAILS(syscall(SYS_tgkill, getpid(), 999999, 0), ESRCH);
    FAILS(syscall(SYS_tgkill, -1, getpid(), SIGUSR1), EINVAL);
    FAILS(syscall(SYS_tgkill, getpid(), getpid(), 65), EINVAL);
    FAILS(syscall(SYS_tkill, 0, SIGUSR1), EINVAL);
    pid_t c = fork();
    if (c == 0) { for (;;) pause(); }
    siginfo_t si = {.si_code = SI_USER};
    FAILS(syscall(SYS_rt_sigqueueinfo, c, SIGUSR1, &si), EPERM);  // may not forge SI_USER for another process
    kill(c, SIGKILL);
    waitpid(c, NULL, 0);
    // tgkill targets exactly that thread.
    signal(SIGUSR1, h_tid);
    pthread_t t;
    CHECK(pthread_create(&t, NULL, sig_target, NULL) == 0);
    while (!__atomic_load_n(&target_ready, __ATOMIC_SEQ_CST)) usleep(1000);
    long tid = target_ready;
    CHECK(syscall(SYS_tgkill, getpid(), tid, SIGUSR1) == 0);
    pthread_join(t, NULL);
    CHECK(target_done && sig_tid == tid);
    return 0;
}
static const struct tcase cases[] = {
    {"open01", t_open01},
    {"open02", t_open02},
    {"open_cloexec", t_open_cloexec},
    {"openat01", t_openat01},
    {"stat01", t_stat01},
    {"statx01", t_statx01},
    {"readlink01", t_readlink01},
    {"getdents01", t_getdents01},
    {"getdents02", t_getdents02},
    {"fcntl01", t_fcntl01},
    {"fcntl_lock", t_fcntl_lock},
    {"dup01", t_dup01},
    {"pipe01", t_pipe01},
    {"pipe_sigpipe", t_pipe_sigpipe},
    {"pipe_capacity", t_pipe_capacity},
    {"poll01", t_poll01},
    {"ppoll01", t_ppoll01},
    {"epoll01", t_epoll01},
    {"epoll_et", t_epoll_et},
    {"epoll_pwait_timeout", t_epoll_pwait_timeout},
    {"futex_wait01", t_futex_wait01},
    {"futex_wake_shared", t_futex_wake_shared},
    {"futex_xproc_shared", t_futex_xproc_shared},
    {"futex_xproc_private", t_futex_xproc_private},
    {"futex_xproc_cow", t_futex_xproc_cow},
    {"futex_xproc_mt", t_futex_xproc_mt},
    {"vma_mt", t_vma_mt},
    {"futex_bitset", t_futex_bitset},
    {"fork01", t_fork01},
    {"fork_nested", t_fork_nested},
    {"vfork01", t_vfork01},
    {"clone01", t_clone01},
    {"clone_thread", t_clone_thread},
    {"execve01", t_execve01},
    {"wait401", t_wait401},
    {"waitid01", t_waitid01},
    {"getpid01", t_getpid01},
    {"kill01", t_kill01},
    {"mmap01", t_mmap01},
    {"ftruncate_quota", t_ftruncate_quota},
    {"mmap_shared", t_mmap_shared},
    {"mmap_shared_file_xproc", t_mmap_shared_file_xproc},
    {"msync_args", t_msync_args},
    {"mmap_sigbus", t_mmap_sigbus},
    {"mmap_shared_anon", t_mmap_shared_anon},
    {"sibling_sleep_pipe", t_sibling_sleep_pipe},
    {"mmap_shared_anon_unmap", t_mmap_shared_anon_unmap},
    {"mmap_fixed_noreplace", t_mmap_fixed_noreplace},
    {"mprotect01", t_mprotect01},
    {"madvise01", t_madvise01},
    {"brk01", t_brk01},
    {"mremap01", t_mremap01},
    {"rt_sigaction01", t_rt_sigaction01},
    {"rt_sigprocmask01", t_rt_sigprocmask01},
    {"rt_sigqueueinfo01", t_rt_sigqueueinfo},
    {"sigchld_ign", t_sigchld_ign},
    {"sig_ud2", t_sig_ud2},
    {"sig_idiv0", t_sig_idiv0},
    {"sig_ud2_info", t_sig_ud2_info},
    {"sig_idiv0_info", t_sig_idiv0_info},
    {"sigaltstack01", t_sigaltstack01},
    {"sigsuspend01", t_sigsuspend01},
    {"eintr_read", t_eintr_read},
    {"sigsegv_default", t_kill_default_core},
    {"prctl01", t_prctl01},
    {"getrandom01", t_getrandom01},
    {"getrandom_fork", t_getrandom_fork},
    {"named_dgram_fault", t_named_dgram_fault},
    {"uname01", t_uname01},
    {"socket01", t_socket01},
    {"socketpair01", t_socketpair01},
    {"unix_bind_connect", t_unix_bind_connect},
    {"inet_loopback", t_inet_loopback},
    {"clock_gettime01", t_clock_gettime01},
    {"rlimit01", t_rlimit01},
    {"chdir01", t_chdir01},
    {"rename01", t_rename01},
    {"stat_ino", t_stat_ino},
    {"link_hard", t_link_hard},
    {"unlink_open", t_unlink_open},
    {"rename_open", t_rename_open},
    {"unlink_quota", t_unlink_quota},
    {"tmpfile", t_tmpfile},
    {"proc_fd_deleted", t_proc_fd_deleted},
    {"rw_iov", t_rw_iov},
    {"access01", t_access_faccessat},
    {"proc_self", t_proc_self},
    {"proc_cgroup", t_proc_cgroup},
    {"cg_cpu_max", t_cg_cpu_max},
    {"cg_cpu_stat", t_cg_cpu_stat},
    {"cg_cpu_weight", t_cg_cpu_weight},
    {"cg_procs", t_cg_procs},
    {"proc_statm", t_proc_statm},
    {"proc_status", t_proc_status},
    {"nproc", t_nproc},
    {"meminfo", t_meminfo},
    {"mountinfo", t_mountinfo},
    {"proc_tunables", t_proc_tunables},
    {"worker_open_errno", t_worker_open_errno},
    {"worker_stat_errno", t_worker_stat_errno},
    {"worker_exec_semantics", t_worker_exec_semantics},
    {"worker_clone_errno", t_worker_clone_errno},
    {"worker_futex_errno", t_worker_futex_errno},
    {"worker_signal_errno", t_worker_signal_errno},
};

static char xfail[16384];
static int is_xfail(const char *n) {
    size_t l = strlen(n);
    for (char *p = xfail; (p = strstr(p, n)); p += l)
        if ((p == xfail || p[-1] == '\n') && (p[l] == '\n' || p[l] == ' ' || p[l] == '\t' || p[l] == 0 || p[l] == '#'))
            return 1;
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--list-cases")) {
        for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) puts(cases[i].name);
        return 0;
    }
    if (argc == 3 && !strcmp(argv[1], "--cat-at")) { /* 7 bytes at offset 200 */
        char b[7];
        int fd = open(argv[2], O_RDONLY);
        return fd >= 0 && pread(fd, b, 7, 200) == 7 && write(1, b, 7) == 7 ? 0 : 1;
    }
    if (argc == 3 && !strcmp(argv[1], "--exec-sig-probe")) return exec_sig_probe(argv[2]);
    if (argc > 1 && !strcmp(argv[1], "--exec-probe"))
        return argc == 3 && !strcmp(argv[2], "a b") && getenv("LTPX") && !strcmp(getenv("LTPX"), "1") ? 77 : 1;
    for (int a = 2; a < argc; ++a) {
        size_t i = 0;
        while (i < sizeof cases / sizeof *cases && strcmp(argv[a], cases[i].name)) ++i;
        if (i == sizeof cases / sizeof *cases) {
            fprintf(stderr, "unknown LTP case: %s\n", argv[a]);
            return 2;
        }
        for (int j = 2; j < a; ++j) if (!strcmp(argv[j], argv[a])) {
            fprintf(stderr, "duplicate LTP case: %s\n", argv[a]);
            return 2;
        }
    }
    if (argc > 1) {
        int fd = open(argv[1], O_RDONLY);
        size_t n = 0;
        if (fd < 0) { perror("open LTP xfail list"); return 2; }
        while (n < sizeof xfail) {
            ssize_t r = read(fd, xfail + n, sizeof xfail - n);
            if (r < 0 && errno == EINTR) continue;
            if (r < 0) { perror("read LTP xfail list"); close(fd); return 2; }
            if (!r) break;
            n += (size_t)r;
        }
        close(fd);
        if (n == sizeof xfail || memchr(xfail, '\0', n)) {
            fprintf(stderr, "invalid LTP xfail list: oversized or contains NUL\n");
            return 2;
        }
        printf("LTP xfail-list %s fd=%d bytes=%zu errno=0\n", argv[1], fd, n);
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    umask(022);
    const char *base = getenv("TMPDIR");
    int pass = 0, fail = 0, xf = 0, xp = 0, total = 0;
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        const struct tcase *t = &cases[i];
        if (argc > 2) {
            int want = 0;
            for (int a = 2; a < argc; a++) want |= !strcmp(argv[a], t->name);
            if (!want) continue;
        }
        total++;
        snprintf(tmpdir, sizeof tmpdir, "%s/ltp-%s", base ? base : "/tmp", t->name);
        mkdir(tmpdir, 0755);
        int mp[2];
        pipe(mp);  // the runner itself avoids pipe2 flags (pipe01 tests them)
        fcntl(mp[0], F_SETFL, O_NONBLOCK);
        pid_t c = fork();
        if (c == 0) {
            setpgid(0, 0);
            close(mp[0]);
            alarm(10);
            int r = t->fn();
            if (r) write(mp[1], failmsg, strlen(failmsg));
            _exit(r);
        }
        setpgid(c, c);
        close(mp[1]);
        // Watchdog independent of alarm(): poll for exit, then kill the
        // case's whole process group (forked helpers may hold pipes/locks).
        int st = 0, timed_out = 1;
        for (int ms = 0; ms < 15000; ms += 5) {
            if (waitpid(c, &st, WNOHANG) == c) { timed_out = 0; break; }
            struct timespec d = {0, 5000000};
            nanosleep(&d, NULL);
        }
        kill(-c, SIGKILL);
        if (timed_out) { kill(c, SIGKILL); waitpid(c, &st, 0); }
        while (waitpid(-1, NULL, WNOHANG) > 0) {}
        char msg[256] = {0};
        ssize_t n = read(mp[0], msg, sizeof msg - 1);
        if (n < 0) msg[0] = 0;
        close(mp[0]);
        if (timed_out) snprintf(msg, sizeof msg, "timeout (15 s watchdog)");
        int ok = WIFEXITED(st) && WEXITSTATUS(st) == 0;
        if (!ok && !msg[0]) {
            if (WIFSIGNALED(st)) snprintf(msg, sizeof msg, "killed by signal %d", WTERMSIG(st));
            else snprintf(msg, sizeof msg, "exit %d", WEXITSTATUS(st));
        }
        int x = is_xfail(t->name);
        const char *verdict = ok ? (x ? "XPASS" : "PASS") : (x ? "XFAIL" : "FAIL");
        if (ok) x ? xp++ : pass++;
        else x ? xf++ : fail++;
        printf("LTP %-22s %s%s%s\n", t->name, verdict, ok ? "" : " ", ok ? "" : msg);
    }
    printf("LTP summary pass=%d fail=%d xfail=%d xpass=%d total=%d\n", pass, fail, xf, xp, total);
    return fail ? 1 : 0;
}
