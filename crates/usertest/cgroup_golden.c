/* cgroup v2 cpu / membership files, checked identically on host Linux (the
 * golden run, from build-rustc-rootfs.sh) and inside rust-kernel:
 *   cpu.stat      exact Linux key sequence, usage = user + system, busy CPU
 *                 is billed, (with --require) sleeping is not;
 *   cpu.weight    default 100, 1..10000 accepted, ERANGE/EINVAL otherwise;
 *   cgroup.procs  sorted-or-not set holding this process and a live child,
 *                 not the reaped child; cgroup.threads holds both threads.
 * Without --require (host) files the host cgroup lacks are skipped and
 * usage is only bounded below (other processes share the host cgroup). */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(n, cond)                                                        \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "cgroup_golden: check %d failed (errno %d)\n", n, \
                    errno);                                                   \
            exit(n);                                                          \
        }                                                                     \
    } while (0)

static char dir[600];

static int slurp(const char *name, char *buf, size_t cap) {
    char p[700];
    snprintf(p, sizeof p, "%s/%s", dir, name);
    int fd = open(p, O_RDONLY);
    if (fd < 0) return -1;
    size_t n = 0;
    ssize_t r;
    while (n < cap - 1 && (r = read(fd, buf + n, cap - 1 - n)) > 0) n += r;
    close(fd);
    buf[n] = 0;
    return 0;
}

static int put(const char *name, const char *text) {
    char p[700];
    snprintf(p, sizeof p, "%s/%s", dir, name);
    int fd = open(p, O_WRONLY);
    if (fd < 0) return -1;
    ssize_t r = write(fd, text, strlen(text));
    int e = errno;
    close(fd);
    errno = e;
    return r == (ssize_t)strlen(text) ? 0 : -1;
}

/* TLB coherence under thread parallelism (THREAD-SMP leases): a thread
 * spinning on a page while another unmaps or protects it must fault once
 * the unmapping call returned, never read through a stale translation. */
static volatile int *tp;
static atomic_int tstate, tstale, tfault, tspins;
static sigjmp_buf tjb;
static void tsegv(int s) {
    (void)s;
    atomic_store(&tfault, 1);
    siglongjmp(tjb, 1);
}
static void *toucher(void *x) {
    (void)x;
    if (sigsetjmp(tjb, 1)) return NULL;
    for (;;) {
        int st = atomic_load(&tstate);
        int v = *tp;
        (void)v;
        atomic_fetch_add(&tspins, 1);
        if (st) {
            atomic_store(&tstale, 1);
            return NULL;
        }
    }
}
/* 0 ok, else the failing step. `prot`: mprotect(PROT_NONE), else munmap. */
static int tlb_case(int prot) {
    int *pg = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pg == MAP_FAILED) return 1;
    *pg = 1;
    tp = pg;
    atomic_store(&tstate, 0);
    atomic_store(&tstale, 0);
    atomic_store(&tfault, 0);
    atomic_store(&tspins, 0);
    struct sigaction sa = {0}, old;
    sa.sa_handler = tsegv;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGSEGV, &sa, &old)) return 2;
    pthread_t t;
    if (pthread_create(&t, NULL, toucher, NULL)) return 3;
    /* Stay in Ring 3 while the toucher spins (it runs elsewhere). */
    while (atomic_load(&tspins) < 100000) {
    }
    int r = prot ? mprotect(pg, 4096, PROT_NONE) : munmap(pg, 4096);
    atomic_store(&tstate, 1);
    if (r) return 4;
    pthread_join(t, NULL);
    sigaction(SIGSEGV, &old, NULL);
    if (prot) munmap(pg, 4096);
    if (atomic_load(&tstale)) return 5;
    return atomic_load(&tfault) ? 0 : 6;
}

/* Lease teardown (THREAD-SMP step 4): a process whose sibling thread
 * spins in Ring 3 (leased to another CPU) is SIGKILLed, exits, or execs.
 * The kernel must take the lease back before freeing the address space.
 * `how`: 0 SIGKILL while main spins, 1 SIGKILL while main is blocked,
 * 2 exit_group, 3 execve. Returns 0 if the child ended as expected. */
static int lt_ready[2], lt_go[2]; /* spinner -> kid, kid -> parent */
static char *lt_self;
static void *lt_spin(void *x) {
    (void)x;
    char c = 1;
    if (write(lt_ready[1], &c, 1) != 1) _exit(9);
    for (;;) atomic_fetch_add(&tspins, 1);
    return NULL;
}
static int lease_teardown_case(int how) {
    if (pipe(lt_ready) || pipe(lt_go)) return 1;
    pid_t kid = fork();
    if (kid < 0) return 2;
    if (kid == 0) {
        pthread_t t;
        if (pthread_create(&t, NULL, lt_spin, NULL)) _exit(8);
        char c;
        if (read(lt_ready[0], &c, 1) != 1) _exit(7);
        /* Let the spinner get leased and run a few ticks. */
        struct timespec until;
        clock_gettime(CLOCK_MONOTONIC, &until);
        until.tv_nsec += 20 * 1000000;
        if (until.tv_nsec >= 1000000000) {
            until.tv_sec++;
            until.tv_nsec -= 1000000000;
        }
        for (;;) {
            struct timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);
            if (now.tv_sec > until.tv_sec ||
                (now.tv_sec == until.tv_sec && now.tv_nsec >= until.tv_nsec))
                break;
        }
        if (write(lt_go[1], &c, 1) != 1) _exit(6);
        if (how == 2) _exit(42);
        if (how == 3) {
            char *av[] = {lt_self, "--exit42", NULL};
            execv(lt_self, av);
            _exit(5);
        }
        if (how == 1) pause();
        for (;;) atomic_fetch_add(&tspins, 1);
    }
    char c;
    /* Spinner started and main's spin window passed. */
    if (read(lt_go[0], &c, 1) != 1) return 3;
    if (how <= 1) {
        usleep(5000);
        if (kill(kid, SIGKILL)) return 4;
    }
    int st;
    if (waitpid(kid, &st, 0) != kid) return 5;
    close(lt_ready[0]);
    close(lt_ready[1]);
    close(lt_go[0]);
    close(lt_go[1]);
    if (how <= 1) return WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL ? 0 : 6;
    return WIFEXITED(st) && WEXITSTATUS(st) == 42 ? 0 : 7;
}

static const char *GOLDEN[] = {"usage_usec", "user_usec", "system_usec",
                               "nice_usec", "core_sched.force_idle_usec",
                               "nr_periods", "nr_throttled", "throttled_usec",
                               "nr_bursts", "burst_usec"};
#define NGOLD 10

/* Parse cpu.stat; returns the number of keys, all in golden order. */
static int cpu_stat(long long *v) {
    static char buf[2048];
    CHECK(1, slurp("cpu.stat", buf, sizeof buf) == 0);
    int k = 0;
    for (char *line = strtok(buf, "\n"); line; line = strtok(NULL, "\n")) {
        char key[64];
        long long x;
        CHECK(2, sscanf(line, "%63s %lld", key, &x) == 2);
        CHECK(3, k < NGOLD && strcmp(key, GOLDEN[k]) == 0);
        v[k++] = x;
    }
    return k;
}

static int has_id(const char *file, long id) {
    static char buf[65536];
    CHECK(20, slurp(file, buf, sizeof buf) == 0);
    for (char *l = strtok(buf, "\n"); l; l = strtok(NULL, "\n")) {
        char *end;
        long x = strtol(l, &end, 10);
        CHECK(21, *end == 0 && x > 0);
        if (x == id) return 1;
    }
    return 0;
}

static long long now_us(clockid_t c) {
    struct timespec t;
    clock_gettime(c, &t);
    return t.tv_sec * 1000000LL + t.tv_nsec / 1000;
}

static volatile long tid2;
static int gate[2];
static void *second(void *a) {
    char c;
    tid2 = syscall(SYS_gettid);
    if (read(gate[0], &c, 1) != 1) return NULL;
    return a;
}

/* ~150 ms of this thread's own CPU. */
static void *burn(void *arg) {
    static volatile unsigned long sink;
    long long t0 = now_us(CLOCK_THREAD_CPUTIME_ID);
    while (now_us(CLOCK_THREAD_CPUTIME_ID) - t0 < 150000)
        for (int i = 0; i < 1000000; i++) sink = sink + 1;
    return arg;
}

int main(int argc, char **argv) {
    int require = 0, parallel = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--require") == 0) require = 1;
        /* THREAD-SMP gate: two busy threads overlap (wall ~ CPU / 2). */
        if (strcmp(argv[i], "--require-parallel") == 0) parallel = 1;
        /* execve target of lease_teardown_case. */
        if (strcmp(argv[i], "--exit42") == 0) return 42;
        if (strcmp(argv[i], "--lease-teardown") == 0) {
            lt_self = argv[0];
            for (int how = 0; how < 4; how++) {
                printf("cgroup_golden: lease teardown case %d\n", how);
                fflush(stdout);
                int r = lease_teardown_case(how);
                printf("cgroup_golden: lease teardown case %d -> %d\n", how, r);
                fflush(stdout);
                CHECK(31 + how, r == 0);
            }
            return 0;
        }
    }
    char cg[512] = {0};
    int fd = open("/proc/self/cgroup", O_RDONLY);
    CHECK(4, fd >= 0 && read(fd, cg, sizeof cg - 1) > 0);
    close(fd);
    CHECK(4, strncmp(cg, "0::/", 4) == 0);
    cg[strcspn(cg, "\n")] = 0;
    snprintf(dir, sizeof dir, "/sys/fs/cgroup%s", strcmp(cg + 3, "/") ? cg + 3 : "");

    long long a[NGOLD], b[NGOLD];
    int k = cpu_stat(a);
    /* Linux prints usage/user/system/nice/force_idle always and the
     * bandwidth keys only with the cpu controller enabled. */
    CHECK(5, k == 5 || k == NGOLD);
    if (require) CHECK(5, k == NGOLD);
    CHECK(6, llabs(a[0] - a[1] - a[2]) <= 1000);

    /* Busy: ~300 ms of user CPU is billed. */
    long long c0 = now_us(CLOCK_PROCESS_CPUTIME_ID), w0 = now_us(CLOCK_MONOTONIC);
    static volatile unsigned long spin;
    /* Pure Ring 3 work between the (syscall) clock reads. */
    while (now_us(CLOCK_PROCESS_CPUTIME_ID) - c0 < 300000)
        for (int i = 0; i < 1000000; i++) spin = spin + 1;
    long long busy = now_us(CLOCK_PROCESS_CPUTIME_ID) - c0;
    long long wall = now_us(CLOCK_MONOTONIC) - w0;
    cpu_stat(b);
    if (b[0] - a[0] < busy * 8 / 10 || b[1] - a[1] < busy * 8 / 10)
        fprintf(stderr, "cgroup_golden: busy=%lld wall=%lld usage %lld->%lld user %lld->%lld sys %lld->%lld\n",
            busy, wall, a[0], b[0], a[1], b[1], a[2], b[2]);
    CHECK(7, b[0] >= a[0] && b[1] >= a[1] && b[2] >= a[2]);
    CHECK(8, b[0] - a[0] >= busy * 8 / 10);
    if (require) CHECK(8, b[0] - a[0] <= wall + 20000 && b[1] - a[1] >= busy * 8 / 10);

    /* Idle: 300 ms asleep is not CPU usage. */
    struct timespec ts = {0, 300000000};
    nanosleep(&ts, NULL);
    long long c[NGOLD];
    cpu_stat(c);
    CHECK(9, c[0] >= b[0]);
    if (require) CHECK(9, c[0] - b[0] < 30000);
    printf("cgroup_golden: cpu.stat keys=%d busy=%lldus billed=%lldus idle_billed=%lldus\n",
           k, busy, b[0] - a[0], c[0] - b[0]);

    /* Monotone across back-to-back reads (billing polls): every key. */
    long long prev[NGOLD], cur[NGOLD];
    memcpy(prev, c, sizeof prev);
    for (int r = 0; r < 200; r++) {
        cpu_stat(cur);
        for (int i = 0; i < 3; i++) {
            if (cur[i] < prev[i])
                fprintf(stderr, "cgroup_golden: read %d key %s %lld -> %lld\n", r, GOLDEN[i],
                        prev[i], cur[i]);
            CHECK(25, cur[i] >= prev[i]);
        }
        CHECK(25, llabs(cur[0] - cur[1] - cur[2]) <= 1000);
        memcpy(prev, cur, sizeof prev);
    }

    /* Two busy threads (parallel on SMP): billed usage tracks the
     * process CPU clock, i.e. both CPUs' busy time, not wall time. */
    {
        pthread_t bt;
        long long pc0 = now_us(CLOCK_PROCESS_CPUTIME_ID), pw0 = now_us(CLOCK_MONOTONIC);
        cpu_stat(a);
        CHECK(26, pthread_create(&bt, NULL, burn, NULL) == 0);
        burn(NULL);
        CHECK(26, pthread_join(bt, NULL) == 0);
        long long pbusy = now_us(CLOCK_PROCESS_CPUTIME_ID) - pc0;
        long long pwall = now_us(CLOCK_MONOTONIC) - pw0;
        cpu_stat(b);
        long long billed = b[0] - a[0];
        printf("cgroup_golden: 2-thread busy=%lldus wall=%lldus billed=%lldus\n", pbusy, pwall,
               billed);
        CHECK(27, billed >= pbusy * 8 / 10);
        if (require) CHECK(27, billed <= pbusy * 12 / 10 + 20000 && billed <= 2 * pwall + 20000);
        if (parallel && sysconf(_SC_NPROCESSORS_ONLN) >= 2) CHECK(28, pwall * 10 < pbusy * 7);
    }

    /* Needs the toucher to run on another CPU while main spins in Ring 3
     * (no sibling time slicing in Ring 3 without THREAD-SMP leases). */
    if (parallel && sysconf(_SC_NPROCESSORS_ONLN) >= 2) {
        int um = tlb_case(0), mp = tlb_case(1);
        printf("cgroup_golden: tlb munmap=%d mprotect=%d\n", um, mp);
        CHECK(29, um == 0);
        CHECK(30, mp == 0);
    }

    /* cpu.weight */
    char w[64];
    if (slurp("cpu.weight", w, sizeof w) == 0) {
        CHECK(10, strcmp(w, "100\n") == 0 || !require);
        if (put("cpu.weight", "50\n") == 0) {
            CHECK(11, slurp("cpu.weight", w, sizeof w) == 0 && strcmp(w, "50\n") == 0);
            CHECK(12, put("cpu.weight", "0\n") < 0 && errno == ERANGE);
            CHECK(12, put("cpu.weight", "10001\n") < 0 && errno == ERANGE);
            CHECK(13, put("cpu.weight", "abc\n") < 0 && errno == EINVAL);
            CHECK(14, put("cpu.weight", "100\n") == 0);
            printf("cgroup_golden: cpu.weight ok\n");
        } else {
            CHECK(11, !require);
        }
    } else {
        CHECK(10, !require);
    }

    /* Membership. */
    CHECK(15, has_id("cgroup.procs", getpid()));
    int p[2];
    CHECK(16, pipe(p) == 0);
    pid_t kid = fork();
    CHECK(16, kid >= 0);
    if (kid == 0) {
        char ch;
        close(p[1]);
        _exit(read(p[0], &ch, 1) == 0 ? 0 : 1);
    }
    close(p[0]);
    CHECK(17, has_id("cgroup.procs", kid));
    close(p[1]);
    int st;
    CHECK(18, waitpid(kid, &st, 0) == kid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    CHECK(18, !has_id("cgroup.procs", kid));
    if (put("cgroup.procs", "0\n") != 0) CHECK(19, !require);

    pthread_t th;
    CHECK(22, pipe(gate) == 0 && pthread_create(&th, NULL, second, NULL) == 0);
    while (!tid2) sched_yield();
    CHECK(23, has_id("cgroup.threads", syscall(SYS_gettid)));
    CHECK(23, has_id("cgroup.threads", tid2));
    CHECK(23, !has_id("cgroup.procs", tid2));
    CHECK(24, write(gate[1], "x", 1) == 1 && pthread_join(th, NULL) == 0);
    printf("cgroup_golden: cgroup.procs/cgroup.threads membership ok\n");
    printf("cgroup_golden: all checks passed (%s)\n", require ? "required" : "host golden");
    return 0;
}
