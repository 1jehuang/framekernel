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
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/uio.h>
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

/* Tenant B: every attack on A must be denied. Returns the failure count. */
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
    return fails;
}

int main(void) {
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
    printf("[tenant_hostile] PASS: B denied kill/pidfd/vm_readv/proc/path/shm/pipe; fd+pid quotas EMFILE/EAGAIN; A progressed\n");
    return 0;
}
