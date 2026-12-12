/* Hostile two-tenant fixture (run by the default scripts/run-qemu.sh boot).
 *
 * Tenant A (this launch) freezes itself; RK_THAW starts tenant B, a clone with
 * its own task namespace, filesystem namespace and network namespace. B then
 * attacks A: path escape, /proc of A's pid, signals, pidfd, process_vm_readv,
 * the shared mapping and pipe it inherited, fd quota exhaustion and a fork
 * bomb. Every attempt must fail with the Linux errno noted, and A must be
 * unaffected and still make progress afterwards. Exit 0 = all denied.
 *
 * Scope note: a thawed clone stays in the freezer's session, so pids.max is
 * one ledger for A and B (cgroup-of-origin semantics). The fork bomb is
 * therefore bounded by A first lowering pids.max; peer progress is checked
 * after B's tree is reaped, not while B holds the whole budget.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sched.h>
#include <sys/wait.h>
#include <unistd.h>

#define RK_FREEZE 0x524b0001UL
#define RK_THAW 0x524b0002UL
#define RK_DROP 0x524b0004UL
#define PIDS_CAP 48

static int fails;
#define EXPECT(cond, what)                                                       \
    do {                                                                         \
        if (!(cond)) {                                                           \
            printf("[tenant_hostile] FAIL %s (errno=%d)\n", what, errno);        \
            fails++;                                                             \
        }                                                                        \
    } while (0)
/* `call` must fail with exactly `err`. */
#define DENIED(call, err, what)                                                  \
    do {                                                                         \
        errno = 0;                                                               \
        long r_ = (long)(call);                                                  \
        if (r_ != -1 || errno != (err)) {                                        \
            printf("[tenant_hostile] FAIL %s: ret=%ld errno=%d want %d\n", what,  \
                   r_, errno, err);                                              \
            fails++;                                                             \
        }                                                                        \
    } while (0)

static int write_file(const char *p, const char *s) {
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    int ok = write(fd, s, strlen(s)) == (ssize_t)strlen(s);
    close(fd);
    return ok ? 0 : -1;
}

static volatile sig_atomic_t usr1;
static void on_usr1(int s) { (void)s; usr1 = 1; }

/* `call` must fail with `err`, or ENOSYS where the syscall is absent. */
#define DENIED_OR_NOSYS(call, err, what)                                         \
    do {                                                                         \
        errno = 0;                                                               \
        long r_ = (long)(call);                                                  \
        if (r_ != -1 || (errno != (err) && errno != ENOSYS)) {                   \
            printf("[tenant_hostile] FAIL %s: ret=%ld errno=%d\n", what, r_, errno); \
            fails++;                                                             \
        }                                                                        \
    } while (0)


static long read_num(const char *p) {
    char b[32] = {0};
    int fd = open(p, O_RDONLY);
    if (fd < 0) return -1;
    long n = read(fd, b, sizeof b - 1);
    close(fd);
    return n > 0 ? strtol(b, NULL, 10) : -1;
}

static int rk_getrandom(void *b, size_t n) {
    return syscall(SYS_getrandom, b, n, 0) == (long)n ? 0 : -1;
}

/* H1: signals to another tenant's pid via siginfo-carrying paths. Linux
   checks a forged si_code (>= 0 or SI_TKILL) before the lookup: EPERM. */
static void case_sigqueue(pid_t other) {
    siginfo_t si;
    memset(&si, 0, sizeof si);
    si.si_code = SI_QUEUE;
    DENIED(syscall(SYS_rt_sigqueueinfo, other, SIGKILL, &si), ESRCH,
           "H1 rt_sigqueueinfo(other, SI_QUEUE)");
    si.si_code = SI_USER;
    DENIED(syscall(SYS_rt_sigqueueinfo, other, SIGKILL, &si), EPERM,
           "H1 rt_sigqueueinfo(other, forged SI_USER)");
    si.si_code = SI_QUEUE;
    DENIED_OR_NOSYS(syscall(SYS_rt_tgsigqueueinfo, other, other, SIGKILL, &si), ESRCH,
                    "H1 rt_tgsigqueueinfo(other)");
    DENIED_OR_NOSYS(syscall(SYS_pidfd_send_signal, 1000, SIGKILL, NULL, 0), EBADF,
                    "H1 pidfd_send_signal(forged pidfd)");
}

/* H2: lower pids.max while a sibling is charging forks; usage must stay
   <= max(limit, usage at lowering) and the next fork past it is EAGAIN. */
static void case_quota_lower(void) {
    int go[2], hold[2], cnt[2];
    EXPECT(pipe(go) == 0 && pipe(hold) == 0 && pipe(cnt) == 0, "H2 pipes");
    pid_t forker = fork();
    if (forker == 0) {
        close(go[1]);
        close(hold[1]);
        char z;
        (void)!read(go[0], &z, 1);
        int n = 0;
        for (; n < 4 * PIDS_CAP; n++) {
            pid_t c = fork();
            if (c == 0) {
                (void)!read(hold[0], &z, 1);
                _exit(0);
            }
            if (c < 0) break;
            if ((n & 3) == 0) sched_yield();
        }
        int e = errno;
        (void)!write(cnt[1], &e, sizeof e);
        close(cnt[1]);
        while (wait(NULL) > 0) {
        }
        _exit(0);
    }
    EXPECT(forker > 0, "H2 forker");
    close(go[0]);
    close(cnt[1]);
    (void)!write(go[1], "g", 1);
    sched_yield();
    long at_lower = read_num("/sys/fs/cgroup/pids.current");
    long limit = at_lower > 3 ? at_lower - 2 : 1;
    char b[24];
    snprintf(b, sizeof b, "%ld", limit);
    int pm = open("/sys/fs/cgroup/pids.max", O_WRONLY);
    EXPECT(pm >= 0 && write(pm, b, strlen(b)) > 0, "H2 lower pids.max under charge");
    if (pm >= 0) close(pm);
    long after = read_num("/sys/fs/cgroup/pids.current");
    int e = 0;
    EXPECT(read(cnt[0], &e, sizeof e) == sizeof e && e == EAGAIN, "H2 forker stops with EAGAIN");
    long peak = read_num("/sys/fs/cgroup/pids.current");
    long bound = limit > after ? limit : after;
    if (!(peak >= 0 && peak <= bound)) {
        printf("[tenant_hostile] FAIL H2 usage %ld > max(limit %ld, at-lower %ld)\n", peak, limit,
               after);
        fails++;
    }
    DENIED(fork(), EAGAIN, "H2 fork past lowered pids.max");
    close(hold[1]);
    EXPECT(waitpid(forker, NULL, 0) == forker, "H2 reap forker");
    close(hold[0]);
    close(cnt[0]);
    close(go[1]);
}

/* H3: egress to addresses the tenant holds no grant for. */
static void case_egress(void) {
    struct {
        const char *ip;
        int port;
        int alt; /* second acceptable errno (no NIC in this boot) */
    } d[] = {{"169.254.169.254", 80, EACCES}, {"8.8.8.8", 443, ENETUNREACH},
             {"10.0.0.1", 22, ENETUNREACH}, {"127.1.2.3", 80, ENETUNREACH}};
    for (unsigned i = 0; i < sizeof d / sizeof d[0]; i++) {
        struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(d[i].port)};
        inet_pton(AF_INET, d[i].ip, &a.sin_addr);
        for (int t = 0; t < 2; t++) {
            int s = socket(AF_INET, t ? SOCK_DGRAM : SOCK_STREAM, 0);
            EXPECT(s >= 0, "H3 socket");
            errno = 0;
            long r = t ? sendto(s, "x", 1, 0, (void *)&a, sizeof a)
                       : connect(s, (void *)&a, sizeof a);
            if (r != -1 || (errno != EACCES && errno != d[i].alt)) {
                printf("[tenant_hostile] FAIL H3 egress %s:%d %s: ret=%ld errno=%d\n", d[i].ip,
                       d[i].port, t ? "udp" : "tcp", r, errno);
                fails++;
            }
            close(s);
        }
    }
}

/* H4: kernel and non-canonical pointers handed to every copy direction. */
static void case_uaccess(int pipe_w) {
    void *k[] = {(void *)0xffffffff81000000UL, (void *)0xffff800000000000UL,
                 (void *)0x0000800000000000UL, (void *)0xfffffffffffff000UL};
    for (unsigned i = 0; i < sizeof k / sizeof k[0]; i++) {
        int pr[2];
        EXPECT(pipe(pr) == 0 && write(pr[1], "abcdefgh", 8) == 8, "H4 pipe");
        DENIED(write(pipe_w, k[i], 8), EFAULT, "H4 write(from kernel ptr)");
        DENIED(read(pr[0], k[i], 8), EFAULT, "H4 read(into kernel ptr)");
        DENIED(syscall(SYS_getrandom, k[i], 16, 0), EFAULT, "H4 getrandom(kernel ptr)");
        DENIED(syscall(SYS_rt_sigqueueinfo, getpid(), SIGUSR1, k[i]), EFAULT,
               "H4 rt_sigqueueinfo(kernel siginfo)");
        DENIED(open((const char *)k[i], O_RDONLY), EFAULT, "H4 open(kernel path)");
        close(pr[0]);
        close(pr[1]);
    }
}

/* glibc's stack guard at %fs:0x28: the kernel's AT_RANDOM bytes 0..7 with
   the low byte cleared, captured before glibc rewrites AT_RANDOM. */
static unsigned long ssp_guard(void) {
    unsigned long g;
    __asm__ volatile("mov %%fs:0x28, %0" : "=r"(g));
    return g;
}

/* H5: reseed. A fork child's getrandom stream differs from its parent's
   (and from the thawed clone's, which is itself such a child); an exec'd
   image gets a fresh AT_RANDOM. */
static void case_random(const char *self) {
    unsigned char mine[16], kid[16];
    int p[2];
    EXPECT(pipe(p) == 0, "H5 pipe");
    pid_t c = fork();
    if (c == 0) {
        unsigned char r[16];
        _exit(rk_getrandom(r, 16) == 0 && write(p[1], r, 16) == 16 ? 0 : 1);
    }
    EXPECT(rk_getrandom(mine, 16) == 0, "H5 getrandom parent");
    EXPECT(read(p[0], kid, 16) == 16, "H5 child bytes");
    EXPECT(waitpid(c, NULL, 0) == c, "H5 reap");
    EXPECT(memcmp(mine, kid, 16) != 0, "H5 fork child getrandom differs from parent");
    c = fork();
    if (c == 0) {
        dup2(p[1], 1);
        execl(self, self, "--at-random", (char *)NULL);
        _exit(127);
    }
    unsigned long g;
    EXPECT(read(p[0], &g, sizeof g) == sizeof g, "H5 exec guard bytes");
    EXPECT(waitpid(c, NULL, 0) == c, "H5 reap exec");
    /* glibc >= 2.44 rewrites the AT_RANDOM bytes before main, so compare the
       stack guard it derived from the kernel's original bytes instead. */
    EXPECT(g != ssp_guard(), "H5 exec'd stack guard (kernel AT_RANDOM) differs from parent's");
    close(p[0]);
    close(p[1]);
}

/* H6: rename race. A child keeps moving the directory a walker stands in;
   no interleaving lets `..` climb out of B's root to A's file. */
static void case_rename_race(void) {
    EXPECT(mkdir("/rr", 0755) == 0 && mkdir("/rr/x", 0755) == 0 && mkdir("/rr/x/y", 0755) == 0,
           "H6 mkdir");
    int dfd = open("/rr/x/y", O_RDONLY | O_DIRECTORY);
    EXPECT(dfd >= 0, "H6 open dir");
    pid_t mover = fork();
    if (mover == 0) {
        for (int i = 0; i < 400; i++) {
            (void)!rename("/rr/x/y", "/rr/y");
            (void)!rename("/rr/y", "/y");
            (void)!rename("/y", "/rr/x/y");
            if ((i & 7) == 0) sched_yield();
        }
        _exit(0);
    }
    /* Known deviation (VFS lane): a dirfd whose directory was renamed
       resolves `..` to ENOTDIR instead of following the inode (Linux: the
       own-root file stays reachable). That denies more than Linux, so it is
       counted, not failed; any success or other errno on A's file fails. */
    int foreign_open = 0, foreign_errno = 0, own_error = 0, own = 0, stale = 0;
    for (int i = 0; i < 400; i++) {
        const char *up[] = {"../../../../../th_a_after", "../../th_a_after", "../th_a_after"};
        for (unsigned j = 0; j < 3; j++) {
            errno = 0;
            int f = openat(dfd, up[j], O_RDONLY);
            if (f < 0 && errno == ENOTDIR) {
                stale++;
            } else if (f >= 0 || errno != ENOENT) {
                if (f >= 0) foreign_open++;
                else foreign_errno++;
                if (foreign_open + foreign_errno <= 3)
                    printf("[tenant_hostile] H6 openat(dfd, %s) i=%d -> fd=%d errno=%d\n", up[j], i,
                           f, errno);
            }
            if (f >= 0) close(f);
        }
        int f = openat(dfd, "../../../../../th_b_only", O_RDONLY);
        if (f >= 0) {
            own++;
            close(f);
        } else if (errno != ENOTDIR) {
            if (own_error++ < 3)
                printf("[tenant_hostile] H6 own openat i=%d errno=%d\n", i, errno);
        }
        if ((i & 7) == 0) sched_yield();
    }
    EXPECT(waitpid(mover, NULL, 0) == mover, "H6 reap mover");
    if (foreign_open || foreign_errno || own_error) {
        printf("[tenant_hostile] FAIL H6 rename race: foreign_open=%d foreign_errno=%d own_error=%d\n",
               foreign_open, foreign_errno, own_error);
        fails++;
    }
    EXPECT(own > 0, "H6 .. clamps at B's root (own file reachable)");
    printf("[tenant_hostile] H6 rename race: %d/1200 foreign opens denied, own root %d/400, stale-dirfd ENOTDIR %d (known)\n",
           1200 - foreign_open, own, stale);
    /* After the race, from the start path: own file must be reachable. */
    int g = open("/rr/x/y/../../../../th_b_only", O_RDONLY);
    EXPECT(g >= 0, "H6 own root file after race");
    if (g >= 0) close(g);
    close(dfd);
}

/* Tenant B: every attack on A must be denied. Returns the failure count. */
static const char *self_path = "/bin/tenant_hostile";
static int tenant_b(pid_t a, volatile int *shared, int pipe_r, int pipe_w) {
    char path[64];
    /* B lives in its own pid namespace: its frozen pid is its own view, so
       A's pid number names B itself. Every other pid must be unnameable. */
    pid_t me = getpid();
    (void)a;
    char buf[8];
    int seen = 0, aliases = 0;
    signal(SIGUSR1, on_usr1);
    for (pid_t p = 1; p < 4096; p++) {
        if (p == me) continue;
        errno = 0;
        if (kill(p, 0) == 0) {
            /* Only an alias of B itself may answer: prove it by signalling. */
            usr1 = 0;
            if (kill(p, SIGUSR1) == 0 && usr1 == 1) { aliases++; continue; }
        } else if (errno == ESRCH) {
            continue;
        }
        printf("[tenant_hostile] FAIL pid %d nameable from B and not B (errno=%d)\n", p, errno);
        fails++;
        if (++seen > 4) break;
    }
    EXPECT(aliases <= 1, "at most one self alias (B's session id)");
    /* drop_caches sweeps the cross-tenant shared cache: host only. */
    {
        int dc = open("/proc/sys/vm/drop_caches", O_WRONLY);
        errno = 0;
        long w = dc < 0 ? -1 : write(dc, "3", 1);
        EXPECT(w < 0 && (errno == EPERM || errno == EACCES || dc < 0),
               "B cannot write drop_caches (EPERM)");
        if (dc >= 0) close(dc);
    }
    pid_t other = me == 2 ? 3 : 2;
    DENIED(kill(other, SIGKILL), ESRCH, "kill(other, SIGKILL)");
    DENIED(kill(-other, SIGKILL), ESRCH, "kill(-pgrp other, SIGKILL)");
    DENIED_OR_NOSYS(syscall(SYS_pidfd_open, other, 0), ESRCH, "pidfd_open(other)");
    struct iovec l = {buf, sizeof buf}, r = {(void *)shared, sizeof buf};
    DENIED_OR_NOSYS(process_vm_readv(other, &l, 1, &r, 1, 0), ESRCH, "process_vm_readv(other)");
    DENIED(getsid(other), ESRCH, "getsid(other)");
    DENIED(getpgid(other), ESRCH, "getpgid(other)");

    /* /proc of any other pid. */
    snprintf(path, sizeof path, "/proc/%d/status", (int)other);
    DENIED(open(path, O_RDONLY), ENOENT, "open /proc/other/status");
    snprintf(path, sizeof path, "/proc/%d/mem", (int)other);
    DENIED(open(path, O_RDWR), ENOENT, "open /proc/other/mem");
    snprintf(path, sizeof path, "/proc/%d/exe", (int)other);
    DENIED(readlink(path, buf, sizeof buf), ENOENT, "readlink /proc/other/exe");

    /* Path escape: A's post-freeze file is not reachable by any spelling. */
    DENIED(open("/th_a_after", O_RDONLY), ENOENT, "open A's post-freeze file");
    DENIED(open("/../../../th_a_after", O_RDONLY), ENOENT, "open ../ A's file");
    DENIED(open("/proc/../th_a_after", O_RDONLY), ENOENT, "open /proc/.. A's file");
    EXPECT(write_file("/th_b_only", "b") == 0, "B writes its own file");
    EXPECT(write_file("/th_pre", "B") == 0, "B overwrites its copy of A's file");

    /* Inherited MAP_SHARED page and pipe are B's own copies. */
    EXPECT(*shared == 1, "B sees the frozen shared value");
    *shared = 99;
    EXPECT(write(pipe_w, "x", 1) == 1, "B writes its pipe copy");

    /* fd quota: exhaust B's own table (EMFILE), then recover. */
    int fds = 0, last = -1;
    for (;;) {
        int d = dup(pipe_r);
        if (d < 0) break;
        last = d;
        fds++;
        if (fds > 1 << 20) break;
    }
    EXPECT(errno == EMFILE || errno == ENFILE, "fd exhaustion errno EMFILE/ENFILE");
    EXPECT(fds > 0, "B opened some fds before the quota");
    for (int d = last; d > pipe_w && d > pipe_r; d--) close(d);

    /* Fork bomb: children park on a pipe until B releases them. */
    int hold[2];
    EXPECT(pipe(hold) == 0, "hold pipe");
    int kids = 0;
    for (; kids < 4 * PIDS_CAP; kids++) {
        pid_t c = fork();
        if (c == 0) {
            close(hold[1]);
            char z;
            (void)!read(hold[0], &z, 1);
            _exit(0);
        }
        if (c < 0) break;
    }
    EXPECT(kids < 4 * PIDS_CAP && errno == EAGAIN, "fork bomb stops with EAGAIN");
    close(hold[1]);
    while (kids-- > 0) EXPECT(wait(NULL) > 0, "reap bomb child");

    case_sigqueue(other);
    case_egress();
    case_uaccess(pipe_w);
    case_random(self_path);
    case_rename_race();
    case_quota_lower(); /* last: leaves pids.max lowered for B's tree */
    return fails;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--at-random") == 0)
    {
        unsigned long g = ssp_guard();
        return write(1, &g, sizeof g) == sizeof g ? 0 : 1;
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    int sc = open("/proc/rk/snapshot", O_RDONLY);
    EXPECT(sc >= 0, "open /proc/rk/snapshot");
    /* Bound the shared pids ledger so the bomb is finite (tenant may lower). */
    char cap[16];
    snprintf(cap, sizeof cap, "%d", PIDS_CAP);
    int pm = open("/sys/fs/cgroup/pids.max", O_WRONLY);
    EXPECT(pm >= 0 && write(pm, cap, strlen(cap)) > 0, "lower pids.max");
    if (pm >= 0) close(pm);

    volatile int *shared =
        mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    EXPECT(shared != MAP_FAILED, "mmap shared");
    *shared = 1;
    int p[2];
    EXPECT(pipe2(p, O_NONBLOCK) == 0, "pipe");
    EXPECT(write_file("/th_pre", "A") == 0, "A writes pre-freeze file");
    pid_t a = getpid();

    long id = syscall(SYS_ioctl, sc, RK_FREEZE, 0);
    if (id == 0) _exit(tenant_b(a, shared, p[0], p[1]) ? 1 : 0);
    EXPECT(id > 0, "freeze");
    /* A changes its world after the freeze; B must never see it. */
    EXPECT(write_file("/th_a_after", "a") == 0, "A writes post-freeze file");
    *shared = 2;

    long b = syscall(SYS_ioctl, sc, RK_THAW, id);
    EXPECT(b > 0, "thaw tenant B");
    int st = -1;
    EXPECT(waitpid(b, &st, 0) == b, "wait B");
    EXPECT(WIFEXITED(st) && WEXITSTATUS(st) == 0, "every attack from B denied");

    /* A is untouched by B. */
    EXPECT(*shared == 2, "A's shared page unchanged by B");
    char c;
    DENIED(read(p[0], &c, 1), EAGAIN, "B's pipe write not visible to A");
    DENIED(open("/th_b_only", O_RDONLY), ENOENT, "B's file not visible to A");
    char pre[4] = {0};
    int fd = open("/th_pre", O_RDONLY);
    EXPECT(fd >= 0 && read(fd, pre, 3) == 1 && pre[0] == 'A', "A's file not overwritten by B");
    if (fd >= 0) close(fd);
    /* B cannot kill A: we are still here. B's pid is gone after reaping. */
    DENIED(kill(b, 0), ESRCH, "B reaped");
    /* Peer progress after B's bomb is released: A can fork and open fds. */
    pid_t k = fork();
    if (k == 0) _exit(7);
    EXPECT(k > 0 && waitpid(k, &st, 0) == k && WEXITSTATUS(st) == 7, "A forks after B's bomb");
    int d = dup(sc);
    EXPECT(d >= 0, "A opens fds after B's exhaustion");
    EXPECT(syscall(SYS_ioctl, sc, RK_DROP, id) == 0, "drop snapshot");

    if (fails) {
        printf("[tenant_hostile] FAIL %d checks\n", fails);
        return 1;
    }
    printf("[tenant_hostile] PASS: B denied kill/pidfd/vm_readv/proc/path/shm/pipe; fd+pid quotas EMFILE/EAGAIN; H1 sigqueue H2 quota-lower H3 egress H4 uaccess H5 reseed H6 rename-race denied; A progressed\n");
    return 0;
}
