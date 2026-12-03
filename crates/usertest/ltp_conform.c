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
#include <sched.h>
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
        snprintf(p, sizeof p, "%s/f%02d", d, i);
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
    int *anon = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    pid_t c = fork();
    if (c == 0) {
        *anon = 1234;
        _exit(0);
    }
    waitpid(c, NULL, 0);
    CHECK(*anon == 1234);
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
    FAILS(getrandom(a, 8, 0x40), EINVAL);
    FAILS(getrandom((void *)1, 8, 0), EFAULT);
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

struct tcase {
    const char *name;
    int (*fn)(void);
};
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
    {"mmap_shared", t_mmap_shared},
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
    {"uname01", t_uname01},
    {"socket01", t_socket01},
    {"socketpair01", t_socketpair01},
    {"unix_bind_connect", t_unix_bind_connect},
    {"inet_loopback", t_inet_loopback},
    {"clock_gettime01", t_clock_gettime01},
    {"rlimit01", t_rlimit01},
    {"chdir01", t_chdir01},
    {"rename01", t_rename01},
    {"rw_iov", t_rw_iov},
    {"access01", t_access_faccessat},
    {"proc_self", t_proc_self},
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
    if (argc > 1 && !strcmp(argv[1], "--exec-probe"))
        return argc == 3 && !strcmp(argv[2], "a b") && getenv("LTPX") && !strcmp(getenv("LTPX"), "1") ? 77 : 1;
    if (argc > 1) {
        int fd = open(argv[1], O_RDONLY);
        size_t n = 0;
        ssize_t r = 0;
        if (fd >= 0) {
            while (n < sizeof xfail - 1 && (r = read(fd, xfail + n, sizeof xfail - 1 - n)) > 0)
                n += r;
            close(fd);
        }
        printf("LTP xfail-list %s fd=%d bytes=%zu errno=%d\n", argv[1], fd, n, fd < 0 || r < 0 ? errno : 0);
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
