// Linux-exact acceptance for syscalls compiler/build-script toolchains use:
// fsync family, madvise, getpgid/getsid, time, linkat. Exit 0 on success.
#define _GNU_SOURCE
#include "snapshot_image_budget.h"
#include <sys/eventfd.h>
#include <sys/signalfd.h>
#include <stdint.h>
#include <cpuid.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <spawn.h>
#include <sys/auxv.h>
#include <sys/select.h>
#include <sys/sendfile.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <stddef.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <poll.h>
#include <stdlib.h>
#include <sys/uio.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

/* Guest diagnostics: identify which blocking subtest was entered even
 * when its CHECK never returns and the QEMU watchdog stops the run. */
#define RUN_SUBTEST(expr) do { \
    fprintf(stderr, "syscall_accept: starting %s\n", #expr); \
    CHECK((expr) == 0); \
} while (0)

#define CHECK(c)                                                    \
    do {                                                            \
        if (!(c)) {                                                 \
            fprintf(stderr, "syscall_accept: line %d: %s (errno=%d)\n", \
                    __LINE__, #c, errno);                           \
            return 1;                                               \
        }                                                           \
    } while (0)

static long raw_err(long r) { return r < 0 ? -errno : r; }

// Signal fpstate: the handler sees the interrupted XMM15/YMM15 in a Linux
// _fpstate (fpx_sw_bytes magic), clobbers them, and rt_sigreturn restores.
static volatile int sig_hits, sig_avx, sig_corrupt;
static volatile unsigned sig_seen_xmm, sig_seen_ymm, sig_magic_ok, sig_masked;
static void fp_handler(int sig, siginfo_t *si, void *ctx) {
    ucontext_t *uc = ctx;
    struct _fpstate *fp = (struct _fpstate *)uc->uc_mcontext.fpregs;
    unsigned char *raw = (unsigned char *)fp;
    sig_hits++;
    sig_masked = sigismember(&uc->uc_sigmask, SIGUSR1) == 0 && si->si_signo == sig;
    sigset_t cur;
    sigprocmask(SIG_BLOCK, NULL, &cur);
    sig_masked &= sigismember(&cur, SIGUSR1) == 1;
    memcpy((void *)&sig_seen_xmm, raw + 160 + 15 * 16, 4);
    unsigned m1;
    memcpy(&m1, raw + 464, 4);
    sig_magic_ok = m1 == 0x46505853U;
    if (sig_avx && sig_magic_ok) {
        unsigned sz, m2;
        memcpy(&sz, raw + 464 + 16, 4);  // xstate_size: MAGIC2 follows
        memcpy(&m2, raw + sz, 4);
        sig_magic_ok = m2 == 0x46505845U;
        memcpy((void *)&sig_seen_ymm, raw + 576 + 15 * 16, 4);
    }
    __asm__ volatile("pcmpeqd %%xmm15, %%xmm15" ::: "xmm15");
    if (sig_avx) __asm__ volatile("vpcmpeqd %%ymm15, %%ymm15, %%ymm15" ::: "xmm15");
    if (sig_corrupt) fp->mxcsr = 0xffffffffU;  // reserved bits: must SIGSEGV
}

// Deep recursion (clang's parser needs Linux's 8 MiB demand-grown stack).
__attribute__((noinline)) static unsigned long stack_dive(int depth) {
    volatile char pad[4096];
    pad[0] = (char)depth;
    pad[4095] = (char)depth;
    if (depth == 0) return pad[0];
    return stack_dive(depth - 1) + pad[4095];
}

// Load XMM15 (and YMM15's upper half) with patterns, tgkill self, read back.
/* Spin with sentinels in every GPR (RCX/R11 included) and XMM9 while the
   kernel's timer preempts and resumes us. Returns 0 iff all survived. */
static long preempt_spin(long iters) {
    long bad;
    __asm__ volatile(
        "mov %[n], %%r12\n\t"
        "mov $0x1111, %%rcx\n\tmov $0x2222, %%r11\n\tmov $0x3333, %%rbx\n\t"
        "mov $0x4444, %%r8\n\tmov $0x5555, %%r9\n\tmov $0x6666, %%r10\n\t"
        "mov $0x7777, %%r13\n\tmov $0x8888, %%r14\n\tmov $0x9999, %%r15\n\t"
        "mov $0xaaaa, %%rsi\n\tmov $0xbbbb, %%rdi\n\tmov $0xcccc, %%rdx\n\t"
        "mov $0xdddd, %%rax\n\tmovq %%rax, %%xmm9\n\t"
        "1:\n\tdec %%r12\n\tjnz 1b\n\t"
        "cmp $0x1111, %%rcx\n\tjne 9f\n\tcmp $0x2222, %%r11\n\tjne 9f\n\t"
        "cmp $0x3333, %%rbx\n\tjne 9f\n\tcmp $0x4444, %%r8\n\tjne 9f\n\t"
        "cmp $0x5555, %%r9\n\tjne 9f\n\tcmp $0x6666, %%r10\n\tjne 9f\n\t"
        "cmp $0x7777, %%r13\n\tjne 9f\n\tcmp $0x8888, %%r14\n\tjne 9f\n\t"
        "cmp $0x9999, %%r15\n\tjne 9f\n\tcmp $0xaaaa, %%rsi\n\tjne 9f\n\t"
        "cmp $0xbbbb, %%rdi\n\tjne 9f\n\tcmp $0xcccc, %%rdx\n\tjne 9f\n\t"
        "cmp $0xdddd, %%rax\n\tjne 9f\n\tmovq %%xmm9, %%rax\n\t"
        "cmp $0xdddd, %%rax\n\tjne 9f\n\t"
        "xor %%r12, %%r12\n\tjmp 8f\n"
        "9:\n\tmov $1, %%r12\n"
        "8:\n\tmov %%r12, %[bad]"
        : [bad] "=m"(bad)
        : [n] "r"(iters)
        : "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
          "r14", "r15", "xmm9", "cc", "memory");
    return bad;
}

static int fp_roundtrip(unsigned *lo, unsigned *hi) {
    unsigned pat[8] = {0x11111111, 2, 3, 4, 0x55555555, 6, 7, 8}, out[8] = {0};
    long nr = SYS_tgkill, pid = getpid(), tid = syscall(SYS_gettid);
    if (sig_avx)
        __asm__ volatile("vmovdqu (%[p]), %%ymm15\n\tsyscall\n\tvmovdqu %%ymm15, (%[o])"
                         : "+a"(nr)
                         : [p] "r"(pat), [o] "r"(out), "D"(pid), "S"(tid), "d"(SIGUSR1)
                         : "rcx", "r11", "memory", "xmm15");
    else
        __asm__ volatile("movdqu (%[p]), %%xmm15\n\tsyscall\n\tmovdqu %%xmm15, (%[o])"
                         : "+a"(nr)
                         : [p] "r"(pat), [o] "r"(out), "D"(pid), "S"(tid), "d"(SIGUSR1)
                         : "rcx", "r11", "memory", "xmm15");
    *lo = out[0];
    *hi = out[4];
    return (int)nr;
}

static long ts_ns(const struct timespec *t) { return t->tv_sec * 1000000000L + t->tv_nsec; }

/* Live freeze/thaw (ARCHITECTURE §5.4): two clones of one snapshot see
   pre-mutation memory, distinct CSPRNG output, and a MONOTONIC clock that
   excludes the frozen interval (BOOTTIME includes it); ROLLBACK restores
   files; STATS reports [acct] timings. */
#define RK_FREEZE 0x524b0001UL
#define RK_THAW 0x524b0002UL
#define RK_ROLLBACK 0x524b0003UL
#define RK_DROP 0x524b0004UL
#define RK_STATS 0x524b0005UL
#define RK_POST 0x524b0006UL
#define RK_COLLECT 0x524b0007UL
/* getrandom is the first syscall after FREEZE returns in both the original
 * and each restored process. No intervening clock, fork, or libc PRNG call
 * can advance a copied stream or trigger a delayed reseed. */
static int snapshot_first_return_accept(void) {
    int sc = open("/proc/rk/snapshot", O_RDONLY);
    CHECK(sc >= 0);
    unsigned char first[16];
    long id = syscall(SYS_ioctl, sc, RK_FREEZE, 0);
    long n = syscall(SYS_getrandom, first, sizeof first, 0);
    if (id == 0)
        _exit(n == sizeof first && syscall(SYS_ioctl, sc, RK_POST, first) == 0 ? 0 : 1);
    CHECK(id > 0 && n == sizeof first);
    struct { unsigned long pid; unsigned char bytes[16]; } reply[2];
    for (int i = 0; i < 2; i++) {
        long pid = syscall(SYS_ioctl, sc, RK_THAW, id);
        CHECK(pid > 0);
        int st;
        siginfo_t info = {0};
        CHECK(waitid(P_PID, pid, &info, WEXITED | WNOWAIT) == 0);
        reply[i].pid = pid;
        CHECK(syscall(SYS_ioctl, sc, RK_COLLECT, &reply[i]) == 0);
        CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
        CHECK(memcmp(reply[i].bytes, first, sizeof first) != 0);
    }
    CHECK(memcmp(reply[0].bytes, reply[1].bytes, sizeof first) != 0);
    CHECK(syscall(SYS_ioctl, sc, RK_DROP, id) == 0 && close(sc) == 0);
    puts("snapshot first return: parent and both clones have distinct first draws");
    return 0;
}
static volatile long snap_mem;
static int snapshot_accept(void) {
    CHECK(raw_err(syscall(SYS_ioctl, 1, RK_FREEZE, 0)) == -ENOTTY);
    int sc = open("/proc/rk/snapshot", O_RDONLY);
    CHECK(sc >= 0);
    CHECK(raw_err(syscall(SYS_ioctl, sc, 0x524b00ffUL, 0)) == -ENOTTY); /* unknown RK op */
    {
        /* MAP_SHARED memory across freeze/thaw. Anonymous: the snapshot
         * keeps the frozen bytes (copy-on-write) while the live process and
         * its live peer keep sharing; each clone gets its own object that
         * its fork children share. File: the frozen file holds the stores
         * made before freeze, and each clone's mapping is its namespace's
         * copy of the file. */
        pid_t sh = fork();
        CHECK(sh >= 0);
        if (sh == 0) {
            int *w = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
            int ff = open("/workspace/shm.bin", O_CREAT | O_TRUNC | O_RDWR, 0644);
            if (w == MAP_FAILED || ff < 0 || ftruncate(ff, 4096) != 0) _exit(1);
            char *fm = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, ff, 0);
            if (fm == MAP_FAILED) _exit(1);
            *w = 1;
            memcpy(fm, "F1", 2);
            int go[2], ok[2];
            if (pipe(go) || pipe(ok)) _exit(1);
            pid_t peer = fork(); /* live sharer outside the snapshot */
            if (peer < 0) _exit(1);
            if (peer == 0) {
                close(go[1]);
                close(ok[0]);
                char x;
                if (read(go[0], &x, 1) != 1 || *w != 2) _exit(3);
                *w = 3;
                _exit(write(ok[1], "y", 1) == 1 ? 0 : 4);
            }
            /* Leave only the peer holding the acknowledgement writer. If it
               exits on a failed mapping assertion, read must see EOF rather
               than hanging until the host kills the whole acceptance run. */
            close(go[0]);
            close(ok[1]);
            long sid = syscall(SYS_ioctl, sc, RK_FREEZE, 0);
            if (sid == 0) { /* clone */
                int bad = (*w != 1) | (memcmp(fm, "F1", 2) != 0) << 1;
                *w = 7;
                pid_t gc = fork();
                if (gc == 0) _exit(*w == 7 ? (*w = 8, 0) : 1);
                int gs;
                bad |= (waitpid(gc, &gs, 0) != gc || !WIFEXITED(gs) || WEXITSTATUS(gs) != 0) << 2;
                bad |= (*w != 8) << 3;
                memcpy(fm, "C1", 2);
                char b[2];
                bad |= (pread(ff, b, 2, 0) != 2 || memcmp(b, "C1", 2) != 0) << 4;
                _exit(bad ? 10 + bad : 0);
            }
            if (sid <= 0) _exit(5);
            *w = 2;
            memcpy(fm, "L1", 2);
            char y;
            if (write(go[1], "x", 1) != 1 || read(ok[0], &y, 1) != 1 || *w != 3) _exit(6);
            for (int i = 0; i < 2; i++) {
                long c = syscall(SYS_ioctl, sc, RK_THAW, sid);
                int cs;
                if (c <= 0) _exit(7);
                if (waitpid(c, &cs, 0) != c || !WIFEXITED(cs)) _exit(8);
                if (WEXITSTATUS(cs) != 0) _exit(WEXITSTATUS(cs));
            }
            char b[2];
            if (*w != 3 || pread(ff, b, 2, 0) != 2 || memcmp(b, "L1", 2) != 0) _exit(9);
            syscall(SYS_ioctl, sc, RK_DROP, sid);
            waitpid(peer, NULL, 0);
            _exit(0);
        }
        int shst;
        if (!(waitpid(sh, &shst, 0) == sh && WIFEXITED(shst) && WEXITSTATUS(shst) == 0))
            printf("shm freeze status=%#x\n", shst);
        CHECK(WIFEXITED(shst) && WEXITSTATUS(shst) == 0);
    }
    int f = open("/workspace/snap.txt", O_CREAT | O_TRUNC | O_WRONLY, 0644);
    CHECK(f >= 0 && write(f, "before", 6) == 6 && close(f) == 0);
    int p[2];
    CHECK(pipe(p) == 0);
    int q[2]; /* q[1] alone reaches the clone: an external pipe end */
    CHECK(pipe(q) == 0);
    pid_t reader = fork(); /* holds the read end outside the frozen process */
    CHECK(reader >= 0);
    if (reader == 0) {
        char y = 0;
        close(q[1]);
        _exit(read(q[0], &y, 1) == 1 ? y : 1);
    }
    CHECK(close(q[0]) == 0);
    signal(SIGPIPE, SIG_IGN);
    snap_mem = 41;
    struct timespec m0, b0;
    /* BOOTTIME before MONOTONIC here and after it in the clone, so that
     * (b1-b0)-(m1-m0) >= the excluded frozen interval under any load. */
    CHECK(clock_gettime(CLOCK_BOOTTIME, &b0) == 0);
    CHECK(clock_gettime(CLOCK_MONOTONIC, &m0) == 0);
    long id = syscall(SYS_ioctl, sc, RK_FREEZE, 0);
    if (id == 0) { /* a thawed clone: no stdio, report through the pipe/exit code */
        struct timespec m1, b1, mv;
        unsigned char r[16];
        int bad = snap_mem != 41;
        bad |= (clock_gettime(CLOCK_MONOTONIC, &m1) != 0) << 1;
        bad |= (clock_gettime(CLOCK_BOOTTIME, &b1) != 0) << 1;
        bad |= (syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &mv) != 0) << 1;
        bad |= (ts_ns(&m1) < ts_ns(&m0)) << 2;               /* never backward */
        /* The >=200 ms frozen interval is excluded from MONOTONIC only.
         * Load-independent: scheduling delay before freeze or after thaw
         * advances both clocks equally (an absolute m1-m0 bound flaked). */
        bad |= ((ts_ns(&b1) - ts_ns(&b0)) - (ts_ns(&m1) - ts_ns(&m0)) < 200000000L) << 3;
        bad |= (ts_ns(&b1) - ts_ns(&b0) < 200000000L) << 4;  /* BOOTTIME includes it */
        bad |= (ts_ns(&mv) < ts_ns(&m1)) << 5;               /* vDSO and syscall agree */
        bad |= (syscall(SYS_getrandom, r, 16, 0) != 16) << 6;
        { /* fork of a thawed clone: reseeded again, clock still monotonic */
            int g[2];
            struct { unsigned char r[16]; long ns; } gm = {{0}, 0};
            pid_t gc = pipe(g) ? -1 : fork();
            if (gc == 0) {
                struct timespec m2;
                long ok = syscall(SYS_getrandom, gm.r, 16, 0) == 16 &&
                          clock_gettime(CLOCK_MONOTONIC, &m2) == 0;
                gm.ns = ok ? (long)ts_ns(&m2) : -1;
                _exit(write(g[1], &gm, sizeof gm) == (long)sizeof gm ? 0 : 1);
            }
            int gs = 0;
            bad |= (gc < 0 || read(g[0], &gm, sizeof gm) != (long)sizeof gm ||
                    waitpid(gc, &gs, 0) != gc || gs != 0) << 6;
            /* fresh stream: not the clone's past or next output (a copied,
               unreseeded generator would replay the clone's next 16 bytes) */
            unsigned char r2[16];
            bad |= (syscall(SYS_getrandom, r2, 16, 0) != 16) << 6;
            bad |= (memcmp(gm.r, r, 16) == 0 || memcmp(gm.r, r2, 16) == 0) << 6;
            bad |= (gm.ns < 0 || gm.ns < (long)ts_ns(&m1)) << 2;   /* never backward */
            close(g[0]);
            close(g[1]);
        }
        /* p: both ends frozen, so a private copy; q[1]: cut. */
        unsigned char back[16];
        bad |= (write(p[1], r, 16) != 16 || read(p[0], back, 16) != 16) << 6;
        bad |= (memcmp(r, back, 16) != 0) << 6;
        bad |= (write(q[1], "x", 1) != -1 || errno != EPIPE) << 0;
        /* Own filesystem namespace: frozen files, private writes. */
        char fb[8] = {0};
        int cf = open("/workspace/snap.txt", O_RDWR);
        bad |= (cf < 0 || read(cf, fb, 8) != 6 || memcmp(fb, "before", 6) != 0) << 7;
        bad |= (cf < 0 || pwrite(cf, "clone!", 6, 0) != 6 || close(cf) != 0) << 7;
        long pr = syscall(SYS_ioctl, sc, RK_POST, r);
        _exit(bad ? 100 + bad : pr != 0 ? 60 + (int)(-raw_err(pr) & 31) : 42);
    }
    CHECK(id > 0);
    snap_mem = 99;
    f = open("/workspace/snap.txt", O_TRUNC | O_WRONLY);
    CHECK(f >= 0 && write(f, "after!", 6) == 6 && close(f) == 0);
    struct timespec nap = {0, 200000000L};
    CHECK(nanosleep(&nap, NULL) == 0);
    long c[3];
    int code[3], st;
    for (int i = 0; i < 3; i++) CHECK((c[i] = syscall(SYS_ioctl, sc, RK_THAW, id)) > 0);
    CHECK(c[0] != c[1] && c[1] != c[2]);
    struct { unsigned long pid; unsigned char r[16]; } m[3];
    for (int i = 0; i < 3; i++) { /* collect before reaping: reaping frees it */
        m[i].pid = c[i];
        long cr;
        for (int t = 0; (cr = raw_err(syscall(SYS_ioctl, sc, RK_COLLECT, &m[i]))) == -ENOENT && t < 1000000; t++)
            sched_yield();
        CHECK(cr == 0);
        CHECK(waitpid(c[i], &st, 0) == c[i] && WIFEXITED(st));
        code[i] = WEXITSTATUS(st);
        if (code[i] != 42) fprintf(stderr, "snapshot clone exit %d\n", code[i]);
        CHECK(code[i] == 42);
    }
    CHECK(raw_err(syscall(SYS_ioctl, sc, RK_COLLECT, &m[0])) == -ENOENT); /* consumed */
    /* Uncollected posts are freed on reap: 80 > the 64-per-parent quota, and
       every clone's post still succeeds (exit 42, not ENOSPC). */
    for (int i = 0; i < 80; i++) {
        long ci = syscall(SYS_ioctl, sc, RK_THAW, id);
        CHECK(ci > 0 && waitpid(ci, &st, 0) == ci && WIFEXITED(st));
        if (WEXITSTATUS(st) != 42) fprintf(stderr, "uncollected clone %d exit %d\n", i, WEXITSTATUS(st));
        CHECK(WEXITSTATUS(st) == 42);
    }
    /* Uncollected posts are freed when their parent exits: 5 forked owners
       each leave 64 posts (320 > the 256-per-session quota) and exit
       without collecting or reaping; every post must still succeed. */
    for (int round = 0; round < 5; round++) {
        pid_t owner = fork();
        CHECK(owner >= 0);
        if (owner == 0) {
            long oid = syscall(SYS_ioctl, sc, RK_FREEZE, 0);
            if (oid == 0) {
                unsigned char z[16] = {1};
                long pr = syscall(SYS_ioctl, sc, RK_POST, z);
                _exit(pr == 0 ? 42 : 60 + (int)(-raw_err(pr) & 31));
            }
            if (oid <= 0) _exit(2);
            for (int i = 0; i < 64; i++) {
                long ci = syscall(SYS_ioctl, sc, RK_THAW, oid);
                siginfo_t si;
                if (ci <= 0) _exit(5 + (int)(-raw_err(ci) & 31));
                if (waitid(P_PID, ci, &si, WEXITED | WNOWAIT) != 0) _exit(40 + (errno & 31));
                if (si.si_status != 42) _exit(si.si_status);
            }
            _exit(syscall(SYS_ioctl, sc, RK_DROP, oid) == 0 ? 0 : 4);
        }
        CHECK(waitpid(owner, &st, 0) == owner && WIFEXITED(st));
        if (WEXITSTATUS(st) != 0) fprintf(stderr, "owner round %d exit %d\n", round, WEXITSTATUS(st));
        CHECK(WEXITSTATUS(st) == 0);
    }
    /* The owners' 320 orphaned clones were reparented here (WNOHANG: other
       tests may still have live children). */
    int nz = 0;
    while (waitpid(-1, &st, WNOHANG) > 0) nz++;
    CHECK(nz == 320);
    /* CSPRNG re-seeded per thaw: 128-bit draws all differ. */
    CHECK(memcmp(m[0].r, m[1].r, 16) && memcmp(m[1].r, m[2].r, 16) && memcmp(m[0].r, m[2].r, 16));
    /* The parent's own pipes are untouched by the clones. */
    char x;
    CHECK(write(q[1], "y", 1) == 1);
    CHECK(waitpid(reader, &st, 0) == reader && WIFEXITED(st) && WEXITSTATUS(st) == 'y');
    CHECK(write(p[1], "z", 1) == 1 && read(p[0], &x, 1) == 1 && x == 'z');
    close(q[1]);
    CHECK(snap_mem == 99);          /* parent unaffected by the clones */
    char pb[8] = {0};
    f = open("/workspace/snap.txt", O_RDONLY); /* clones' writes stayed private */
    CHECK(f >= 0 && read(f, pb, 8) == 6 && close(f) == 0 && memcmp(pb, "after!", 6) == 0);
    CHECK(syscall(SYS_ioctl, sc, RK_ROLLBACK, id) == 0);
    char buf[8] = {0};
    f = open("/workspace/snap.txt", O_RDONLY);
    CHECK(f >= 0 && read(f, buf, 8) == 6 && close(f) == 0);
    CHECK(memcmp(buf, "before", 6) == 0);
    unsigned long stats[4];
    CHECK(syscall(SYS_ioctl, sc, RK_STATS, stats) == 0);
    CHECK(stats[0] > 0 && stats[1] > 0 && stats[2] == 1);
    printf("[acct] snapshot freeze_ns=%lu thaw_ns=%lu thaw_pml4_ns=%lu\n", stats[0],
           stats[1], stats[3]);
    CHECK(raw_err(syscall(SYS_ioctl, sc, RK_THAW, id + 1000)) == -ENOENT);
    CHECK(syscall(SYS_ioctl, sc, RK_DROP, id) == 0);
    CHECK(raw_err(syscall(SYS_ioctl, sc, RK_DROP, id)) == -ENOENT);
    close(p[0]);
    close(p[1]);
    close(sc);
    return 0;
}

/* 2c: freeze a two-thread process whose worker is parked in a futex
   (pthread_cond_wait). Each clone wakes its own copy of the worker. */
static pthread_mutex_t st_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t st_cv = PTHREAD_COND_INITIALIZER;
static int st_go, st_waiting, st_out;
static volatile sig_atomic_t st_hits;
static volatile long st_hit_tid;
static long st_worker_tid;

static void st_usr1(int sig) {
    (void)sig;
    st_hit_tid = syscall(SYS_gettid);
    st_hits++;
}

/* tgkill(getpid(), worker tid): must land on this process's own worker. */
static int st_signal_worker(void) {
    int before = st_hits;
    if (syscall(SYS_tgkill, getpid(), st_worker_tid, SIGUSR1) != 0) return 0;
    for (long t = 0; st_hits == before && t < 10000000; t++) sched_yield();
    return st_hits == before + 1 && st_hit_tid == st_worker_tid;
}

static void *st_worker(void *arg) {
    (void)arg;
    pthread_mutex_lock(&st_mu);
    st_worker_tid = syscall(SYS_gettid);
    st_waiting = 1;
    while (!st_go) pthread_cond_wait(&st_cv, &st_mu);
    st_out = st_go * 2;
    pthread_mutex_unlock(&st_mu);
    return NULL;
}

static int st_release(pthread_t w, int go) {
    pthread_mutex_lock(&st_mu);
    st_go = go;
    pthread_cond_broadcast(&st_cv);
    pthread_mutex_unlock(&st_mu);
    return pthread_join(w, NULL) == 0 ? st_out : -1;
}

#define RK_EXPORT 0x524b0008UL
#define RK_IMPORT 0x524b0009UL
/* 3c: via_image round-trips the threaded snapshot through EXPORT/IMPORT
   (sibling parked in the cond futex, its registers and tid) before thawing. */
static int snapshot_threads_accept(int via_image) {
    st_go = st_waiting = st_out = st_hits = 0;
    st_worker_tid = 0;
    int sc = open("/proc/rk/snapshot", O_RDONLY);
    CHECK(sc >= 0);
    pthread_t w;
    CHECK(signal(SIGUSR1, st_usr1) != SIG_ERR);
    pid_t me = getpid();
    CHECK(me == syscall(SYS_gettid));
    CHECK(pthread_create(&w, NULL, st_worker, NULL) == 0);
    for (;;) { /* the worker holds the mutex until it sleeps in the cond */
        pthread_mutex_lock(&st_mu);
        int ready = st_waiting;
        pthread_mutex_unlock(&st_mu);
        if (ready) break;
        sched_yield();
    }
    long id = syscall(SYS_ioctl, sc, RK_FREEZE, 0);
    if (id == 0) { /* a clone: same pid/tids as frozen (its own namespace) */
        int bad = getpid() != me || syscall(SYS_gettid) != me;
        bad |= !st_signal_worker() << 1; /* hits its own worker only */
        bad |= (st_release(w, 21) != 42) << 2;
        _exit(bad ? 100 + bad : 42);
    }
    CHECK(id > 0);
    if (via_image) {
        size_t cap = 64 << 20;
        unsigned char *img = mmap(NULL, cap, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        CHECK(img != MAP_FAILED);
        struct { unsigned long id, buf, len; } ex = {(unsigned long)id, (unsigned long)img, cap};
        long n = syscall(SYS_ioctl, sc, RK_EXPORT, &ex);
        if (n <= 4096) {
            int export_errno = n < 0 ? errno : 0;
            fprintf(stderr, "thread snapshot export: result=%ld errno=%d capacity=%zu\n",
                    n, export_errno, cap);
        }
        CHECK(n > 4096);
        CHECK(syscall(SYS_ioctl, sc, RK_DROP, id) == 0);
        struct { unsigned long buf, len; } im = {(unsigned long)img, (unsigned long)n};
        id = syscall(SYS_ioctl, sc, RK_IMPORT, &im);
        CHECK(id > 0);
        munmap(img, cap);
    }
    long c[2];
    int st;
    for (int i = 0; i < 2; i++) CHECK((c[i] = syscall(SYS_ioctl, sc, RK_THAW, id)) > 0);
    for (int i = 0; i < 2; i++) {
        CHECK(waitpid(c[i], &st, 0) == c[i] && WIFEXITED(st));
        if (WEXITSTATUS(st) != 42) fprintf(stderr, "thread clone exit %d\n", WEXITSTATUS(st));
        CHECK(WEXITSTATUS(st) == 42);
    }
    CHECK(st_hits == 0);           /* the clones' tgkills never reached it */
    CHECK(st_worker_tid != me && st_worker_tid != c[0] && st_worker_tid != c[1]);
    CHECK(st_signal_worker());     /* the parent's "same" tid is its own worker */
    CHECK(st_release(w, 5) == 10); /* the parent's own worker is untouched */
    signal(SIGUSR1, SIG_DFL);
    CHECK(syscall(SYS_ioctl, sc, RK_DROP, id) == 0);
    close(sc);
    return 0;
}

/* 2d: freeze a process tree (FREEZE_TREE). The child is blocked in read()
   on a pipe from its parent, holding an unreaped zombie grandchild; an
   eventfd is shared by both. Each thawed tree keeps the frozen pids, its
   private pipes/eventfd stay connected between its members, the child
   resumes its blocked read, reaps its own copy of the zombie, and the
   clone root reaps its child by the frozen pid. */
static int tree_round(int a, int b, int e, pid_t child, unsigned long v) {
    char r = 0;
    if (write(e, &v, 8) != 8 || write(a, "x", 1) != 1) return 1;
    if (read(b, &r, 1) != 1 || r != (char)(v + 16)) return 2;
    int st;
    if (waitpid(child, &st, 0) != child) return 3;
    return WIFEXITED(st) && WEXITSTATUS(st) == 9 ? 0 : 4;
}

/* Phase 3b: freeze -> EXPORT (sealed image) -> DROP -> IMPORT -> THAW, and
   IMPORT rejects every tampered, truncated or re-tenanted image. */
static int snapshot_image_accept(void) {
    int sc = open("/proc/rk/snapshot", O_RDONLY);
    CHECK(sc >= 0);
    size_t hn = 3 * 4096 + 123;
    unsigned char *heap = mmap(NULL, hn, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(heap != MAP_FAILED);
    for (size_t i = 0; i < hn; i++) heap[i] = (unsigned char)(i * 7 + 3);
    snap_mem = 77;
    /* User GS.base is part of the image (format v3): set before freeze,
       must read back (arch_prctl and through gs:) in the imported clone. */
    static unsigned long gs_mark[2] = {0x6a5c0ffee, 0};
    CHECK(syscall(SYS_arch_prctl, 0x1001 /* ARCH_SET_GS */, gs_mark) == 0);
    long id = syscall(SYS_ioctl, sc, RK_FREEZE, 0);
    if (id == 0) { /* the imported clone */
        int bad = snap_mem != 77;
        unsigned long g = 0, w;
        __asm__ volatile("mov %%gs:0, %0" : "=r"(w));
        bad |= (syscall(SYS_arch_prctl, 0x1004 /* ARCH_GET_GS */, &g) != 0 ||
                g != (unsigned long)gs_mark || w != 0x6a5c0ffee) << 3;
        for (size_t i = 0; i < hn; i++) bad |= (heap[i] != (unsigned char)(i * 7 + 3)) << 1;
        heap[0] = 1; /* still writable */
        unsigned char r[8];
        bad |= (syscall(SYS_getrandom, r, 8, 0) != 8) << 2;
        _exit(bad ? 100 + bad : 42);
    }
    CHECK(id > 0);
    CHECK(syscall(SYS_arch_prctl, 0x1001, 0) == 0); /* importer: GS back to 0 */
    struct { unsigned long id, buf, len; } ex = {(unsigned long)id, 0, 0};
    long n = syscall(SYS_ioctl, sc, RK_EXPORT, &ex);
    CHECK(raw_err(n) == -ERANGE);
    ex.len = 64 << 20;
    unsigned char *img = mmap(NULL, ex.len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(img != MAP_FAILED);
    ex.buf = (unsigned long)img;
    n = syscall(SYS_ioctl, sc, RK_EXPORT, &ex);
    CHECK(n > 4096);
    struct { unsigned long id, buf, len; } bogus = {9999, (unsigned long)img, ex.len};
    CHECK(raw_err(syscall(SYS_ioctl, sc, RK_EXPORT, &bogus)) == -ENOENT);
    CHECK(syscall(SYS_ioctl, sc, RK_DROP, id) == 0);
    snap_mem = 5;
    memset(heap, 0, hn);
    struct { unsigned long buf, len; } im = {(unsigned long)img, (unsigned long)n};
    /* Tampering: a flipped byte anywhere (body, tenant, tag), truncation,
       a re-tenanted image, garbage: rejected before anything is mapped. */
    long offs[] = {0, 100, n / 2, n - 41, n - 33, n - 1};
    for (unsigned i = 0; i < sizeof offs / sizeof *offs; i++) {
        img[offs[i]] ^= 0x10;
        long r = raw_err(syscall(SYS_ioctl, sc, RK_IMPORT, &im));
        img[offs[i]] ^= 0x10;
        if (r != -EINVAL && r != -EPERM) fprintf(stderr, "tampered @%ld -> %ld\n", offs[i], r);
        CHECK(r == -EINVAL || r == -EPERM);
    }
    img[n - 40] ^= 1; /* relabelled tenant id: the MAC covers it */
    CHECK(raw_err(syscall(SYS_ioctl, sc, RK_IMPORT, &im)) == -EINVAL);
    img[n - 40] ^= 1;
    im.len = n - 1;
    CHECK(raw_err(syscall(SYS_ioctl, sc, RK_IMPORT, &im)) == -EINVAL);
    im.len = 10;
    CHECK(raw_err(syscall(SYS_ioctl, sc, RK_IMPORT, &im)) == -EINVAL);
    im.len = 1UL << 40;
    CHECK(raw_err(syscall(SYS_ioctl, sc, RK_IMPORT, &im)) == -EINVAL);
    im.len = n;
    long id2 = syscall(SYS_ioctl, sc, RK_IMPORT, &im);
    CHECK(id2 > 0);
    for (int k = 0; k < 2; k++) {
        int st;
        long c = syscall(SYS_ioctl, sc, RK_THAW, id2);
        CHECK(c > 0 && waitpid(c, &st, 0) == c && WIFEXITED(st));
        if (WEXITSTATUS(st) != 42) fprintf(stderr, "imported clone exit %d\n", WEXITSTATUS(st));
        CHECK(WEXITSTATUS(st) == 42);
    }
    CHECK(snap_mem == 5 && heap[1] == 0); /* importer unaffected */
    CHECK(syscall(SYS_ioctl, sc, RK_DROP, id2) == 0);
    size_t workspace = 0;
    CHECK(snapshot_image_budget(img, n, &workspace));
    printf("[acct] snapshot image bytes=%ld process=%zu workspace=%zu\n",
           n, (size_t)n - workspace, workspace);
    /* Compact workspace membership must also fit the original sealed-image gate. */
    CHECK(n < (2L << 20));
    munmap(img, ex.len);
    munmap(heap, hn);
    close(sc);
    return 0;
}

/* 3b'': a present page made PROT_NONE survives freeze -> EXPORT -> IMPORT ->
   THAW: in the clone it still faults (SIGSEGV for user access, EFAULT for
   usercopy), and mprotect back exposes the original contents. */
static int snapshot_protnone_accept(void) {
    unsigned char *g = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(g != MAP_FAILED);
    for (int i = 0; i < 4096; i++) g[4096 + i] = (unsigned char)(i * 11 + 5);
    g[0] = 9;
    CHECK(mprotect(g + 4096, 4096, PROT_NONE) == 0);
    int sc = open("/proc/rk/snapshot", O_RDONLY);
    CHECK(sc >= 0);
    long id = syscall(SYS_ioctl, sc, RK_FREEZE, 0);
    if (id == 0) { /* the imported clone */
        int bad = g[0] != 9;
        bad |= (raw_err(syscall(SYS_getcwd, g + 4096, 64)) != -EFAULT) << 1;
        for (int k = 0; k < 2; k++) {
            pid_t c = fork();
            if (c == 0) {
                if (k == 0) (void)*(volatile unsigned char *)(g + 4096);
                else *(volatile unsigned char *)(g + 4096) = 1;
                _exit(7);
            }
            int st;
            bad |= (waitpid(c, &st, 0) != c || !WIFSIGNALED(st) || WTERMSIG(st) != SIGSEGV) << 2;
        }
        bad |= (mprotect(g + 4096, 4096, PROT_READ | PROT_WRITE) != 0) << 3;
        for (int i = 0; i < 4096; i++) bad |= (g[4096 + i] != (unsigned char)(i * 11 + 5)) << 4;
        _exit(bad ? 100 + bad : 42);
    }
    CHECK(id > 0);
    unsigned long cap = 64 << 20;
    unsigned char *img = mmap(NULL, cap, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(img != MAP_FAILED);
    struct { unsigned long id, buf, len; } ex = {(unsigned long)id, (unsigned long)img, cap};
    long n = syscall(SYS_ioctl, sc, RK_EXPORT, &ex);
    CHECK(n > 0);
    CHECK(syscall(SYS_ioctl, sc, RK_DROP, id) == 0);
    struct { unsigned long buf, len; } im = {(unsigned long)img, (unsigned long)n};
    long id2 = syscall(SYS_ioctl, sc, RK_IMPORT, &im);
    CHECK(id2 > 0);
    int st;
    long c = syscall(SYS_ioctl, sc, RK_THAW, id2);
    CHECK(c > 0 && waitpid(c, &st, 0) == c && WIFEXITED(st));
    if (WEXITSTATUS(st) != 42) fprintf(stderr, "protnone clone exit %d\n", WEXITSTATUS(st));
    CHECK(WEXITSTATUS(st) == 42);
    CHECK(syscall(SYS_ioctl, sc, RK_DROP, id2) == 0);
    munmap(img, cap);
    munmap(g, 8192);
    close(sc);
    return 0;
}

/* A v4 image binds file mappings to its own frozen workspace, not to
   the importer's mutable path. Each thaw must read the original bytes. */
static int snapshot_image_file_accept(void) {
    const char *path = "/tmp/snap_file_seg";
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    CHECK(fd >= 0);
    static unsigned char page[2 * 4096];
    for (size_t i = 0; i < sizeof page; i++) page[i] = (unsigned char)(i * 13 + 1);
    CHECK(write(fd, page, sizeof page) == (ssize_t)sizeof page);
    unsigned char *m = mmap(NULL, sizeof page, PROT_READ, MAP_PRIVATE, fd, 0);
    CHECK(m != MAP_FAILED);
    CHECK(m[4097] == page[4097]);
    int sc = open("/proc/rk/snapshot", O_RDONLY);
    CHECK(sc >= 0);
    long id = syscall(SYS_ioctl, sc, RK_FREEZE, 0);
    if (id == 0) /* the imported clone */
        _exit(memcmp(m, page, sizeof page) == 0 ? 42 : 101);
    CHECK(id > 0);
    unsigned long cap = 64 << 20;
    unsigned char *img = mmap(NULL, cap, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(img != MAP_FAILED);
    struct { unsigned long id, buf, len; } ex = {(unsigned long)id, (unsigned long)img, cap};
    long n = syscall(SYS_ioctl, sc, RK_EXPORT, &ex);
    CHECK(n > 0);
    CHECK(syscall(SYS_ioctl, sc, RK_DROP, id) == 0);
    struct { unsigned long buf, len; } im = {(unsigned long)img, (unsigned long)n};
    unsigned char changed = page[4097] ^ 0xff, seen;
    for (int state = 0; state < 3; state++) {
        if (state == 1) CHECK(pwrite(fd, &changed, 1, 4097) == 1);
        if (state == 2) CHECK(unlink(path) == 0);
        long id2 = syscall(SYS_ioctl, sc, RK_IMPORT, &im);
        CHECK(id2 > 0);
        int st;
        long c = syscall(SYS_ioctl, sc, RK_THAW, id2);
        CHECK(c > 0 && waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 42);
        CHECK(syscall(SYS_ioctl, sc, RK_DROP, id2) == 0);
        CHECK(pread(fd, &seen, 1, 4097) == 1 && seen == (state ? changed : page[4097]));
        if (state == 2) CHECK(access(path, F_OK) == -1 && errno == ENOENT);
    }
    munmap(m, sizeof page);
    close(fd);
    printf("[acct] snapshot file-backed image bytes=%ld\n", n);
    munmap(img, cap);
    close(sc);
    return 0;
}

/* 3c: via_image sends the frozen tree (child blocked in read, its zombie,
   the shared pipes/eventfd) through EXPORT -> DROP -> IMPORT first. */
static int snapshot_tree_accept(int via_image) {
    int sc = open("/proc/rk/snapshot", O_RDONLY);
    CHECK(sc >= 0);
    CHECK(raw_err(syscall(SYS_ioctl, sc, RK_FREEZE, 2)) == -EINVAL);
    int a[2], b[2];
    CHECK(pipe(a) == 0 && pipe(b) == 0);
    int e = (int)syscall(SYS_eventfd2, 0, 0);
    CHECK(e >= 0);
    pid_t me = getpid();
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        pid_t z = fork();
        if (z == 0) _exit(7);
        siginfo_t si;
        char x = 0, out;
        unsigned long v = 0;
        int st, ok;
        if (z < 0 || waitid(P_PID, z, &si, WEXITED | WNOWAIT) != 0) _exit(1);
        if (write(b[1], "r", 1) != 1) _exit(1);
        if (read(a[0], &x, 1) != 1 || x != 'x') _exit(2); /* frozen here */
        if (read(e, &v, 8) != 8) _exit(3);
        ok = waitpid(z, &st, 0) == z && WIFEXITED(st) && WEXITSTATUS(st) == 7;
        out = (char)(v + (ok ? 16 : 0));
        _exit(write(b[1], &out, 1) == 1 ? 9 : 4);
    }
    char r = 0;
    CHECK(read(b[0], &r, 1) == 1 && r == 'r');
    long id = syscall(SYS_ioctl, sc, RK_FREEZE, 1);
    if (id == 0) { /* clone root: the frozen pid, and its child by frozen pid */
        int bad = getpid() != me;
        int t = tree_round(a[1], b[0], e, child, 5);
        _exit(bad ? 100 : t ? 110 + t : 42);
    }
    CHECK(id > 0);
    CHECK(tree_round(a[1], b[0], e, child, 3) == 0); /* the original tree */
    if (via_image) {
        size_t cap = 64 << 20;
        unsigned char *img = mmap(NULL, cap, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        CHECK(img != MAP_FAILED);
        struct { unsigned long id, buf, len; } ex = {(unsigned long)id, (unsigned long)img, cap};
        long n = syscall(SYS_ioctl, sc, RK_EXPORT, &ex);
        CHECK(n > 4096);
        CHECK(syscall(SYS_ioctl, sc, RK_DROP, id) == 0);
        struct { unsigned long buf, len; } im = {(unsigned long)img, (unsigned long)n};
        id = syscall(SYS_ioctl, sc, RK_IMPORT, &im);
        CHECK(id > 0);
        munmap(img, cap);
    }
    long c[2];
    int st;
    for (int i = 0; i < 2; i++) CHECK((c[i] = syscall(SYS_ioctl, sc, RK_THAW, id)) > 0);
    for (int i = 0; i < 2; i++) {
        CHECK(waitpid(c[i], &st, 0) == c[i] && WIFEXITED(st));
        if (WEXITSTATUS(st) != 42) fprintf(stderr, "tree clone exit %d\n", WEXITSTATUS(st));
        CHECK(WEXITSTATUS(st) == 42);
    }
    unsigned long v = 0;
    CHECK(fcntl(e, F_SETFL, O_NONBLOCK) == 0);
    CHECK(read(e, &v, 8) == -1 && errno == EAGAIN); /* clones' 5s stayed private */
    CHECK(syscall(SYS_ioctl, sc, RK_DROP, id) == 0);
    close(a[0]);
    close(a[1]);
    close(b[0]);
    close(b[1]);
    close(e);
    close(sc);
    return 0;
}

/* Named AF_UNIX: a path-bound stream listener with a forked client
   (blocking accept, getsockname/getpeername, EADDRINUSE, rebind after
   close), abstract SOCK_SEQPACKET record boundaries, abstract datagrams via
   sendto, and ENOENT/ECONNREFUSED for missing names. */
static int unix_named(void) {
    int status;
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    strcpy(a.sun_path, "/tmp/fk-unix.sock");
    socklen_t al = offsetof(struct sockaddr_un, sun_path) + strlen(a.sun_path) + 1;
    int ls = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(ls >= 0);
    CHECK(bind(ls, (struct sockaddr *)&a, al) == 0);
    int dup_ls = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(bind(dup_ls, (struct sockaddr *)&a, al) == -1 && errno == EADDRINUSE);
    CHECK(listen(ls, 4) == 0);
    pid_t c = fork();
    CHECK(c >= 0);
    if (c == 0) {
        int s = socket(AF_UNIX, SOCK_STREAM, 0);
        if (s < 0 || connect(s, (struct sockaddr *)&a, al) != 0) _exit(10);
        if (write(s, "ping", 4) != 4) _exit(11);
        char r[8];
        if (read(s, r, sizeof r) != 4 || memcmp(r, "pong", 4)) _exit(12);
        _exit(0);
    }
    struct sockaddr_un pa;
    socklen_t pl = sizeof pa;
    int s = accept(ls, (struct sockaddr *)&pa, &pl);
    CHECK(s >= 0 && pa.sun_family == AF_UNIX && pl == sizeof(sa_family_t));
    char buf[8];
    CHECK(read(s, buf, sizeof buf) == 4 && memcmp(buf, "ping", 4) == 0);
    CHECK(write(s, "pong", 4) == 4);
    struct sockaddr_un na;
    socklen_t nl = sizeof na;
    CHECK(getsockname(ls, (struct sockaddr *)&na, &nl) == 0 && nl == al);
    CHECK(strcmp(na.sun_path, "/tmp/fk-unix.sock") == 0);
    nl = sizeof na;
    CHECK(getsockname(s, (struct sockaddr *)&na, &nl) == 0 && strcmp(na.sun_path, a.sun_path) == 0);
    CHECK(waitpid(c, &status, 0) == c && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(read(s, buf, sizeof buf) == 0); /* client gone: EOF */
    /* Keyed listener wakes: a poll (mode 0) or blocking accept (mode 1)
     * on the listener, woken by a delayed connect from another process. */
    for (int mode = 0; mode < 2; mode++) {
        pid_t k = fork();
        CHECK(k >= 0);
        if (k == 0) {
            struct timespec nap = {0, 20 * 1000 * 1000};
            nanosleep(&nap, NULL);
            int cs = socket(AF_UNIX, SOCK_STREAM, 0);
            _exit(cs >= 0 && connect(cs, (struct sockaddr *)&a, al) == 0 ? 0 : 13);
        }
        if (mode == 0) {
            struct pollfd lp = {.fd = ls, .events = POLLIN};
            CHECK(poll(&lp, 1, -1) == 1 && (lp.revents & POLLIN));
        }
        int ks = accept(ls, NULL, NULL);
        CHECK(ks >= 0);
        close(ks);
        CHECK(waitpid(k, &status, 0) == k && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
    close(s);
    close(ls);
    /* the inode outlives the socket: stat S_IFSOCK, open ENXIO, stale
       connect ECONNREFUSED, rebind EADDRINUSE until unlinked */
    struct stat sst;
    CHECK(stat(a.sun_path, &sst) == 0 && S_ISSOCK(sst.st_mode));
    CHECK(access(a.sun_path, F_OK) == 0);
    CHECK(open(a.sun_path, O_RDONLY) == -1 && errno == ENXIO);
    int stale = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(connect(stale, (struct sockaddr *)&a, al) == -1 && errno == ECONNREFUSED);
    close(stale);
    CHECK(bind(dup_ls, (struct sockaddr *)&a, al) == -1 && errno == EADDRINUSE);
    CHECK(unlink(a.sun_path) == 0);
    CHECK(stat(a.sun_path, &sst) == -1 && errno == ENOENT);
    CHECK(bind(dup_ls, (struct sockaddr *)&a, al) == 0); /* name released */
    close(dup_ls);
    CHECK(unlink(a.sun_path) == 0);

    /* connect and shutdown live in the open file description: a dup made
       before connect is connected too, and SHUT_WR through one copy gives
       the peer EOF and the other copy EPIPE */
    {
        int l2 = socket(AF_UNIX, SOCK_STREAM, 0);
        CHECK(bind(l2, (struct sockaddr *)&a, al) == 0 && listen(l2, 1) == 0);
        int c1 = socket(AF_UNIX, SOCK_STREAM, 0);
        int c2 = dup(c1);
        CHECK(connect(c1, (struct sockaddr *)&a, al) == 0);
        int sv = accept(l2, NULL, NULL);
        CHECK(sv >= 0);
        CHECK(write(c2, "via-dup", 7) == 7);
        CHECK(read(sv, buf, sizeof buf) == 7 && memcmp(buf, "via-dup", 7) == 0);
        nl = sizeof na;
        CHECK(getpeername(c2, (struct sockaddr *)&na, &nl) == 0 && strcmp(na.sun_path, a.sun_path) == 0);
        CHECK(shutdown(c1, SHUT_WR) == 0);
        CHECK(read(sv, buf, sizeof buf) == 0);
        signal(SIGPIPE, SIG_IGN);
        CHECK(write(c2, "x", 1) == -1 && errno == EPIPE);
        signal(SIGPIPE, SIG_DFL);
        CHECK(write(sv, "back", 4) == 4); /* the other direction still works */
        CHECK(read(c2, buf, sizeof buf) == 4);
        CHECK(shutdown(c2, SHUT_RD) == 0 && read(c1, buf, sizeof buf) == 0);
        int un = socket(AF_UNIX, SOCK_STREAM, 0);
        CHECK(shutdown(un, SHUT_RDWR) == 0); /* Linux: no ENOTCONN for AF_UNIX */
        CHECK(shutdown(un, 3) == -1 && errno == EINVAL);
        close(un);
        close(sv);
        close(c1);
        close(c2);
        close(l2);
        CHECK(unlink(a.sun_path) == 0);
    }

    /* abstract SEQPACKET keeps record boundaries */
    struct sockaddr_un ab = {.sun_family = AF_UNIX};
    memcpy(ab.sun_path, "\0fk-seq", 7);
    socklen_t abl = offsetof(struct sockaddr_un, sun_path) + 7;
    int sl = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK, 0);
    CHECK(sl >= 0 && bind(sl, (struct sockaddr *)&ab, abl) == 0 && listen(sl, 1) == 0);
    int cs = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK, 0);
    CHECK(connect(cs, (struct sockaddr *)&ab, abl) == 0);
    struct sockaddr_un pn;
    socklen_t pnl = sizeof pn;
    CHECK(getpeername(cs, (struct sockaddr *)&pn, &pnl) == 0 && pnl == abl);
    CHECK(memcmp(pn.sun_path, "\0fk-seq", 7) == 0);
    int ss = accept4(sl, NULL, NULL, SOCK_NONBLOCK);
    CHECK(ss >= 0);
    CHECK(accept4(sl, NULL, NULL, SOCK_NONBLOCK) == -1 && errno == EAGAIN);
    CHECK(send(cs, "ab", 2, 0) == 2 && send(cs, "cde", 3, 0) == 3);
    CHECK(recv(ss, buf, sizeof buf, 0) == 2 && recv(ss, buf, sizeof buf, 0) == 3);
    int st = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(connect(st, (struct sockaddr *)&ab, abl) == -1 && errno == ECONNREFUSED);
    close(st);
    close(cs);
    close(ss);
    close(sl);

    /* abstract datagrams */
    struct sockaddr_un db = {.sun_family = AF_UNIX};
    memcpy(db.sun_path, "\0fk-dgram", 9);
    socklen_t dbl = offsetof(struct sockaddr_un, sun_path) + 9;
    int dr = socket(AF_UNIX, SOCK_DGRAM, 0), ds = socket(AF_UNIX, SOCK_DGRAM, 0);
    CHECK(dr >= 0 && ds >= 0 && bind(dr, (struct sockaddr *)&db, dbl) == 0);
    CHECK(sendto(ds, "one", 3, 0, (struct sockaddr *)&db, dbl) == 3);
    CHECK(connect(ds, (struct sockaddr *)&db, dbl) == 0 && send(ds, "two!", 4, 0) == 4);
    /* the sender address: unnamed (length 0), then a bound name, truncated
       to the caller's buffer with the full length reported */
    struct sockaddr_un from;
    socklen_t fl = sizeof from;
    memset(&from, 0x55, sizeof from);
    CHECK(recvfrom(dr, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl) == 3 && fl == 0);
    CHECK(recv(dr, buf, sizeof buf, 0) == 4);
    struct sockaddr_un dsn = {.sun_family = AF_UNIX};
    memcpy(dsn.sun_path, "\0fk-dsrc", 8);
    CHECK(bind(ds, (struct sockaddr *)&dsn, offsetof(struct sockaddr_un, sun_path) + 8) == 0);
    CHECK(send(ds, "abc", 3, 0) == 3 && send(ds, "de", 2, 0) == 2 && send(ds, "f", 1, 0) == 1);
    fl = sizeof from;
    CHECK(recvfrom(dr, buf, sizeof buf, MSG_PEEK, (struct sockaddr *)&from, &fl) == 3);
    CHECK(fl == offsetof(struct sockaddr_un, sun_path) + 8 && from.sun_family == AF_UNIX &&
          memcmp(from.sun_path, "\0fk-dsrc", 8) == 0);
    fl = sizeof from;
    CHECK(recvfrom(dr, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl) == 3 && fl == 10);
    memset(&from, 0x55, sizeof from);
    fl = 4;
    CHECK(recvfrom(dr, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl) == 2 && fl == 10);
    CHECK(from.sun_family == AF_UNIX && from.sun_path[0] == 0 && from.sun_path[1] == 'f' &&
          (unsigned char)from.sun_path[2] == 0x55);
    struct iovec dio = {buf, sizeof buf};
    struct msghdr dm = {.msg_name = &from, .msg_namelen = sizeof from, .msg_iov = &dio,
                        .msg_iovlen = 1};
    CHECK(recvmsg(dr, &dm, 0) == 1 && dm.msg_namelen == 10 &&
          memcmp(from.sun_path, "\0fk-dsrc", 8) == 0);
    close(dr);
    close(ds);

    /* missing names */
    int m = socket(AF_UNIX, SOCK_STREAM, 0);
    strcpy(a.sun_path, "/tmp/fk-nope.sock");
    CHECK(connect(m, (struct sockaddr *)&a, al) == -1 && errno == ENOENT);
    memcpy(ab.sun_path, "\0fk-nope", 8);
    CHECK(connect(m, (struct sockaddr *)&ab, offsetof(struct sockaddr_un, sun_path) + 8) == -1 &&
          errno == ECONNREFUSED);
    close(m);
    return 0;
}

/* AF_INET over the in-kernel loopback stack: Linux errnos, a forked TCP
   client/server whose blocking accept/connect/read wake on the peer, and UDP
   datagrams with sender addresses and MSG_TRUNC. */
static int inet_accept(void) {
    CHECK(raw_err(syscall(SYS_socket, AF_INET6, SOCK_STREAM, 0)) == -EAFNOSUPPORT);
    CHECK(raw_err(syscall(SYS_socket, AF_INET, SOCK_STREAM, 17)) == -EPROTONOSUPPORT);
    CHECK(raw_err(syscall(SYS_socket, AF_INET, SOCK_STREAM | 0x100, 0)) == -EINVAL);
    CHECK(raw_err(syscall(SYS_bind, 0, 0, 0)) == -ENOTSOCK);

    int ls = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(ls >= 0);
    struct stat st;
    CHECK(fstat(ls, &st) == 0 && S_ISSOCK(st.st_mode));
    int one = 1, v = -1;
    socklen_t vl = sizeof v;
    CHECK(setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) == 0);
    CHECK(getsockopt(ls, SOL_SOCKET, SO_TYPE, &v, &vl) == 0 && v == SOCK_STREAM && vl == 4);
    CHECK(getsockopt(ls, SOL_SOCKET, SO_ERROR, &v, &vl) == 0 && v == 0);
    CHECK(raw_err(syscall(SYS_setsockopt, ls, SOL_SOCKET, 9999, &one, 4)) == -ENOPROTOOPT);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    CHECK(bind(ls, (struct sockaddr *)&a, sizeof a) == 0);
    socklen_t al = sizeof a;
    CHECK(getsockname(ls, (struct sockaddr *)&a, &al) == 0 && al == sizeof a);
    CHECK(ntohs(a.sin_port) >= 32768);
    CHECK(listen(ls, 4) == 0);
    CHECK(getpeername(ls, (struct sockaddr *)&a, &al) == -1 && errno == ENOTCONN);

    /* Non-blocking accept with nothing queued; refused connect. */
    int fl = fcntl(ls, F_GETFL);
    CHECK(fcntl(ls, F_SETFL, fl | O_NONBLOCK) == 0 && (fcntl(ls, F_GETFL) & O_NONBLOCK));
    CHECK(accept(ls, NULL, NULL) == -1 && errno == EAGAIN);
    CHECK(fcntl(ls, F_SETFL, fl) == 0);
    struct sockaddr_in dead = a;
    dead.sin_port = htons(ntohs(a.sin_port) == 9 ? 10 : 9);
    int rc = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(connect(rc, (struct sockaddr *)&dead, sizeof dead) == -1 && errno == ECONNREFUSED);
    close(rc);

    pid_t kid = fork();
    CHECK(kid >= 0);
    if (kid == 0) {
        struct timespec nap = {0, 20 * 1000 * 1000};
        nanosleep(&nap, NULL); /* parent blocks in accept first */
        int c = socket(AF_INET, SOCK_STREAM, 0);
        if (c < 0 || connect(c, (struct sockaddr *)&a, sizeof a) != 0) _exit(10);
        int nd = 1;
        if (setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &nd, sizeof nd) != 0) _exit(11);
        nanosleep(&nap, NULL); /* parent blocks in read */
        if (write(c, "ping", 4) != 4) _exit(12);
        char r[8];
        if (read(c, r, sizeof r) != 4 || memcmp(r, "pong", 4) != 0) _exit(13);
        if (shutdown(c, SHUT_WR) != 0) _exit(14);
        if (read(c, r, sizeof r) != 0) _exit(15);
        close(c);
        _exit(0);
    }
    struct sockaddr_in peer;
    socklen_t pl = sizeof peer;
    int cs = accept4(ls, (struct sockaddr *)&peer, &pl, SOCK_CLOEXEC);
    CHECK(cs >= 0 && pl == sizeof peer && peer.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    char r[8];
    CHECK(read(cs, r, sizeof r) == 4 && memcmp(r, "ping", 4) == 0);
    struct pollfd pfd = {.fd = cs, .events = POLLOUT};
    CHECK(poll(&pfd, 1, 0) == 1 && (pfd.revents & POLLOUT));
    CHECK(send(cs, "pong", 4, MSG_NOSIGNAL) == 4);
    CHECK(recv(cs, r, sizeof r, 0) == 0); /* client's FIN */
    CHECK(close(cs) == 0);
    int status;
    CHECK(waitpid(kid, &status, 0) == kid && WIFEXITED(status));
    CHECK(WEXITSTATUS(status) == 0);
    CHECK(close(ls) == 0);

    /* A blocking write larger than the TCP buffers waits for the reader and
       sends everything; SIGPIPE on a shut-down socket. */
    {
        int l2 = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in b = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        socklen_t bl = sizeof b;
        CHECK(l2 >= 0 && bind(l2, (struct sockaddr *)&b, bl) == 0 && listen(l2, 1) == 0);
        CHECK(getsockname(l2, (struct sockaddr *)&b, &bl) == 0);
        enum { BIG = 1 << 20 };
        pid_t w = fork();
        CHECK(w >= 0);
        if (w == 0) {
            int c = socket(AF_INET, SOCK_STREAM, 0);
            if (c < 0 || connect(c, (struct sockaddr *)&b, sizeof b) != 0) _exit(20);
            char *big = malloc(BIG);
            if (!big) _exit(21);
            for (int i = 0; i < BIG; i++) big[i] = (char)(i * 7);
            if (write(c, big, BIG) != BIG) _exit(22);
            close(c);
            _exit(0);
        }
        int s = accept(l2, NULL, NULL);
        CHECK(s >= 0);
        struct timespec nap = {0, 30 * 1000 * 1000};
        nanosleep(&nap, NULL); /* writer fills the buffers and blocks */
        static char got[BIG];
        long tot = 0, n;
        while ((n = read(s, got + tot, BIG - tot)) > 0) tot += n;
        CHECK(n == 0 && tot == BIG);
        for (int i = 0; i < BIG; i++) CHECK(got[i] == (char)(i * 7));
        CHECK(waitpid(w, &status, 0) == w && WIFEXITED(status) && WEXITSTATUS(status) == 0);
        CHECK(shutdown(s, SHUT_WR) == 0);
        CHECK(send(s, "x", 1, MSG_NOSIGNAL) == -1 && errno == EPIPE);
        pid_t k = fork();
        CHECK(k >= 0);
        if (k == 0) {
            signal(SIGPIPE, SIG_DFL);
            (void)!write(s, "x", 1);
            _exit(30); /* not reached: SIGPIPE kills */
        }
        CHECK(waitpid(k, &status, 0) == k && WIFSIGNALED(status) && WTERMSIG(status) == SIGPIPE);
        close(s);
        close(l2);
    }

    /* Pipes: `yes | head -1` ends (the writer blocks on the full pipe, then
       dies of SIGPIPE when the last reader, inherited by fork and dup'd,
       closes); SIG_IGN gives EPIPE and poll reports POLLERR. */
    {
        int pp[2];
        CHECK(pipe(pp) == 0);
        pid_t y = fork();
        CHECK(y >= 0);
        if (y == 0) {
            signal(SIGPIPE, SIG_DFL);
            close(pp[0]);
            char line[256];
            memset(line, 'y', sizeof line);
            for (;;)
                if (write(pp[1], line, sizeof line) < 0) _exit(40);
        }
        close(pp[1]);
        int rd2 = dup(pp[0]);
        CHECK(rd2 >= 0);
        pid_t h = fork(); /* inherits both read ends, reads a while */
        CHECK(h >= 0);
        if (h == 0) {
            char c;
            _exit(read(rd2, &c, 1) == 1 ? 0 : 41);
        }
        CHECK(waitpid(h, &status, 0) == h && WIFEXITED(status) && WEXITSTATUS(status) == 0);
        struct timespec nap = {0, 20 * 1000 * 1000};
        nanosleep(&nap, NULL); /* writer fills 64 KiB and blocks */
        char c;
        CHECK(read(pp[0], &c, 1) == 1 && c == 'y');
        close(pp[0]);
        close(rd2);
        CHECK(waitpid(y, &status, 0) == y && WIFSIGNALED(status) && WTERMSIG(status) == SIGPIPE);

        CHECK(pipe(pp) == 0);
        close(pp[0]);
        signal(SIGPIPE, SIG_IGN);
        struct pollfd pf = {.fd = pp[1], .events = POLLOUT};
        CHECK(poll(&pf, 1, 0) == 1 && (pf.revents & POLLERR));
        CHECK(write(pp[1], "x", 1) == -1 && errno == EPIPE); /* SIGPIPE ignored */
        close(pp[1]);
    }

    /* Keyed pipe wakes (pipe_wake.rs): an untimed poll blocked on pipes is
     * woken by the other end's write or close from another process (another
     * CPU under -smp 4), including a two-pipe poll woken by its second fd. */
    for (int mode = 0; mode < 4; mode++) {
        int a[2], b[2], status;
        CHECK(pipe(a) == 0 && pipe(b) == 0);
        pid_t w = fork();
        if (w == 0) {
            struct timespec nap = {0, 20 * 1000 * 1000};
            nanosleep(&nap, NULL);
            if (mode == 0) _exit(write(a[1], "p", 1) == 1 ? 0 : 1);
            if (mode == 1) { close(a[1]); _exit(0); }
            if (mode == 2) { close(a[0]); _exit(0); }
            _exit(write(b[1], "q", 1) == 1 ? 0 : 1);
        }
        if (mode == 1) close(a[1]);
        if (mode == 2) close(a[0]);
        struct pollfd pf[2] = {
            {.fd = mode == 2 ? a[1] : a[0], .events = mode == 2 ? 0 : POLLIN},
            {.fd = b[0], .events = POLLIN},
        };
        if (mode == 2) { /* fill so POLLOUT is not ready until the reader goes */
            fcntl(a[1], F_SETFL, O_NONBLOCK);
            char blk[4096] = {0};
            while (write(a[1], blk, sizeof blk) > 0) {}
            pf[0].events = POLLOUT;
        }
        signal(SIGPIPE, SIG_IGN);
        int n = poll(pf, mode == 3 ? 2 : 1, -1);
        CHECK(n == 1);
        if (mode == 0) CHECK(pf[0].revents & POLLIN);
        if (mode == 1) CHECK(pf[0].revents & POLLHUP);
        if (mode == 2) CHECK(pf[0].revents & POLLERR);
        if (mode == 3) CHECK(pf[1].revents & POLLIN);
        CHECK(waitpid(w, &status, 0) == w && WIFEXITED(status) && WEXITSTATUS(status) == 0);
        for (int i = 0; i < 2; i++) { close(a[i]); close(b[i]); }
    }

    /* SMP deadline latency: a 20 ms nanosleep on another CPU while this
     * task's poll is armed for 2 s must not oversleep to the BSP's later
     * timer (kick_bsp_for_deadline). */
    for (int round = 0; round < 3; round++) {
        int a[2], status;
        CHECK(pipe(a) == 0);
        pid_t w = fork();
        if (w == 0) {
            struct timespec t0, t1, nap = {0, 20 * 1000 * 1000};
            clock_gettime(CLOCK_MONOTONIC, &t0);
            nanosleep(&nap, NULL);
            clock_gettime(CLOCK_MONOTONIC, &t1);
            long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
            (void)!write(a[1], "d", 1);
            _exit(ms < 500 ? 0 : 1);
        }
        close(a[1]);
        struct pollfd pf = {.fd = a[0], .events = POLLIN};
        CHECK(poll(&pf, 1, 2000) == 1);
        CHECK(waitpid(w, &status, 0) == w && WIFEXITED(status));
        if (WEXITSTATUS(status) != 0)
            fprintf(stderr, "syscall_accept: AP nanosleep overslept (round %d)\n", round);
        CHECK(WEXITSTATUS(status) == 0);
        close(a[0]);
    }

    /* Keyed eventfd wake: poll on an eventfd woken by another process. */
    {
        int efd = eventfd(0, 0), status;
        CHECK(efd >= 0);
        pid_t w = fork();
        if (w == 0) {
            struct timespec nap = {0, 20 * 1000 * 1000};
            nanosleep(&nap, NULL);
            uint64_t one = 1;
            _exit(write(efd, &one, 8) == 8 ? 0 : 1);
        }
        struct pollfd pf = {.fd = efd, .events = POLLIN};
        CHECK(poll(&pf, 1, -1) == 1 && (pf.revents & POLLIN));
        CHECK(waitpid(w, &status, 0) == w && WIFEXITED(status) && WEXITSTATUS(status) == 0);
        close(efd);
    }

    /* Keyed socketpair wakes: poll woken by the peer's write, then HUP. */
    for (int mode = 0; mode < 2; mode++) {
        int sv[2], status;
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
        pid_t w = fork();
        if (w == 0) {
            struct timespec nap = {0, 20 * 1000 * 1000};
            close(sv[0]);
            nanosleep(&nap, NULL);
            if (mode == 0) _exit(write(sv[1], "s", 1) == 1 ? 0 : 1);
            _exit(0);
        }
        close(sv[1]);
        struct pollfd pf = {.fd = sv[0], .events = POLLIN};
        CHECK(poll(&pf, 1, -1) == 1);
        CHECK(pf.revents & (mode == 0 ? POLLIN : POLLHUP));
        CHECK(waitpid(w, &status, 0) == w && WIFEXITED(status) && WEXITSTATUS(status) == 0);
        close(sv[0]);
    }

    /* Keyed signalfd wakes: a blocking read (mode 0) or poll (mode 1) on a
     * signalfd, woken by a delayed kill from another process. */
    for (int mode = 0; mode < 2; mode++) {
        sigset_t ss, old;
        sigemptyset(&ss);
        sigaddset(&ss, SIGUSR1);
        CHECK(sigprocmask(SIG_BLOCK, &ss, &old) == 0);
        int sfd = signalfd(-1, &ss, SFD_CLOEXEC);
        CHECK(sfd >= 0);
        pid_t parent = getpid(), w = fork();
        int status;
        if (w == 0) {
            struct timespec nap = {0, 20 * 1000 * 1000};
            nanosleep(&nap, NULL);
            _exit(kill(parent, SIGUSR1) == 0 ? 0 : 1);
        }
        if (mode == 1) {
            struct pollfd pf = {.fd = sfd, .events = POLLIN};
            CHECK(poll(&pf, 1, -1) == 1 && (pf.revents & POLLIN));
        }
        struct signalfd_siginfo si;
        CHECK(read(sfd, &si, sizeof si) == sizeof si && si.ssi_signo == SIGUSR1);
        CHECK(waitpid(w, &status, 0) == w && WIFEXITED(status) && WEXITSTATUS(status) == 0);
        close(sfd);
        CHECK(sigprocmask(SIG_SETMASK, &old, NULL) == 0);
    }

    /* UDP */
    int u1 = socket(AF_INET, SOCK_DGRAM, 0), u2 = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(u1 >= 0 && u2 >= 0);
    struct sockaddr_in b1 = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    CHECK(bind(u1, (struct sockaddr *)&b1, sizeof b1) == 0);
    al = sizeof b1;
    CHECK(getsockname(u1, (struct sockaddr *)&b1, &al) == 0 && b1.sin_port != 0);
    CHECK(send(u2, "x", 1, 0) == -1 && errno == EDESTADDRREQ);
    CHECK(sendto(u2, "datagram", 8, 0, (struct sockaddr *)&b1, sizeof b1) == 8);
    struct sockaddr_in from;
    socklen_t fl2 = sizeof from;
    CHECK(recvfrom(u1, r, 4, MSG_TRUNC, (struct sockaddr *)&from, &fl2) == 8);
    CHECK(memcmp(r, "data", 4) == 0 && from.sin_port != 0);
    CHECK(recvfrom(u1, r, sizeof r, MSG_DONTWAIT, NULL, NULL) == -1 && errno == EAGAIN);
    CHECK(sendto(u1, "back", 4, 0, (struct sockaddr *)&from, fl2) == 4);
    CHECK(recv(u2, r, sizeof r, 0) == 4 && memcmp(r, "back", 4) == 0);
    /* sendmmsg (glibc's DNS stub sends A + AAAA this way): msg_len filled */
    CHECK(connect(u2, (struct sockaddr *)&b1, sizeof b1) == 0);
    struct iovec mi[2] = {{"query-a", 7}, {"aaaa", 4}};
    struct mmsghdr mm[2];
    memset(mm, 0, sizeof mm);
    mm[0].msg_hdr.msg_iov = &mi[0];
    mm[0].msg_hdr.msg_iovlen = 1;
    mm[1].msg_hdr.msg_iov = &mi[1];
    mm[1].msg_hdr.msg_iovlen = 1;
    CHECK(sendmmsg(u2, mm, 2, MSG_NOSIGNAL) == 2 && mm[0].msg_len == 7 && mm[1].msg_len == 4);
    CHECK(recv(u1, r, sizeof r, 0) == 7 && memcmp(r, "query-a", 7) == 0);
    CHECK(recv(u1, r, sizeof r, 0) == 4 && memcmp(r, "aaaa", 4) == 0);
    CHECK(sendmmsg(u2, mm, 0, 0) == 0);
    one = 1;
    CHECK(setsockopt(u2, SOL_IP, IP_RECVERR, &one, sizeof one) == 0);
    CHECK(raw_err(syscall(SYS_sendmmsg, u2, (void *)8, 1, 0)) == -EFAULT);
    CHECK(raw_err(syscall(SYS_sendmmsg, 1000, mm, 1, 0)) == -EBADF);
    close(u1);
    close(u2);
    return 0;
}

/* Both consumers request 19 bytes of a single 31-byte write. Either may
   win, but only the winner gets the prefix and the other gets the tail. */
static int pipe_splice_race_accept(void) {
    static const char data[] = "0123456789abcdefghijklmnopqrstu";
    int src[2], dst[2][2], ready[2];
    pid_t kids[2];
    CHECK(pipe(src) == 0 && pipe(ready) == 0);
    CHECK(pipe(dst[0]) == 0 && pipe(dst[1]) == 0);
    for (int i = 0; i < 2; i++) {
        kids[i] = fork();
        CHECK(kids[i] >= 0);
        if (!kids[i]) {
            close(src[1]);
            if (write(ready[1], "r", 1) != 1) _exit(1);
            ssize_t n = splice(src[0], NULL, dst[i][1], NULL, 19, 0);
            _exit(n == 19 || n == 12 ? (int)n : 1);
        }
    }
    char buf[32];
    close(ready[1]);
    for (int i = 0; i < 2; i++) CHECK(read(ready[0], buf, 1) == 1);
    close(ready[0]);
    CHECK(write(src[1], data, sizeof data - 1) == sizeof data - 1);
    close(src[1]);
    int total = 0, counts[2];
    for (int i = 0; i < 2; i++) {
        int st;
        CHECK(waitpid(kids[i], &st, 0) == kids[i] && WIFEXITED(st));
        counts[i] = WEXITSTATUS(st);
    }
    for (int i = 0; i < 2; i++) {
        int n = counts[i];
        CHECK(n == 19 || n == 12);
        CHECK(read(dst[i][0], buf, sizeof buf) == n);
        CHECK(memcmp(buf, data + (n == 19 ? 0 : 19), n) == 0);
        total += n;
        CHECK(splice(src[0], NULL, dst[i][1], NULL, 1, 0) == 0);
        close(dst[i][1]);
        CHECK(read(dst[i][0], buf, 1) == 0);
        close(dst[i][0]);
    }
    close(src[0]);
    CHECK(total == sizeof data - 1);
    return 0;
}

/* splice(2) between pipes, files and sockets; copy_file_range checks the
   descriptors before the offset pointers (EBADF before EFAULT). */
static int splice_accept(void) {
    char buf[32];
    int f = open("/tmp/splice_src", O_RDWR | O_CREAT | O_TRUNC, 0644);
    int g = open("/tmp/splice_dst", O_RDWR | O_CREAT | O_TRUNC, 0644);
    CHECK(f >= 0 && g >= 0);
    CHECK(write(f, "splice-data-0123", 16) == 16);
    int p[2];
    CHECK(pipe(p) == 0);
    /* file -> pipe with an explicit offset: fd offset untouched. */
    loff_t off = 7;
    CHECK(splice(f, &off, p[1], NULL, 4, 0) == 4 && off == 11);
    CHECK(lseek(f, 0, SEEK_CUR) == 16);
    /* pipe -> file at its fd offset. */
    CHECK(splice(p[0], NULL, g, NULL, 64, 0) == 4);
    CHECK(lseek(g, 0, SEEK_CUR) == 4);
    CHECK(pread(g, buf, 4, 0) == 4 && memcmp(buf, "data", 4) == 0);
    /* Empty pipe: SPLICE_F_NONBLOCK is EAGAIN; no writers is EOF. */
    CHECK(raw_err(splice(p[0], NULL, g, NULL, 4, SPLICE_F_NONBLOCK)) == -EAGAIN);
    /* Offsets on a pipe end are ESPIPE; no pipe at all is EINVAL. */
    CHECK(raw_err(splice(p[0], &off, g, NULL, 4, 0)) == -ESPIPE);
    CHECK(raw_err(splice(f, NULL, p[1], &off, 4, 0)) == -ESPIPE);
    CHECK(raw_err(splice(f, NULL, g, NULL, 4, 0)) == -EINVAL);
    CHECK(raw_err(splice(p[0], NULL, p[1], NULL, 4, 0)) == -EINVAL);
    CHECK(raw_err(splice(99, NULL, p[1], NULL, 4, 0)) == -EBADF);
    CHECK(raw_err(splice(p[0], NULL, g, NULL, 4, 0x100)) == -EINVAL);
    /* pipe -> read-only file fails and leaves the bytes in the pipe. */
    int ro = open("/tmp/splice_src", O_RDONLY);
    CHECK(write(p[1], "keep", 4) == 4);
    CHECK(raw_err(splice(p[0], NULL, ro, NULL, 4, 0)) == -EBADF);
    /* pipe -> socket, then the bytes are gone from the pipe. */
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    CHECK(splice(p[0], NULL, sv[0], NULL, 64, 0) == 4);
    CHECK(read(sv[1], buf, 4) == 4 && memcmp(buf, "keep", 4) == 0);
    /* A blocking splice and recvmsg wait for a writer in another process. */
    {
        pid_t kid = fork();
        CHECK(kid >= 0);
        if (kid == 0) {
            usleep(20000);
            if (write(p[1], "late", 4) != 4) _exit(1);
            usleep(20000);
            if (write(sv[1], "msg", 3) != 3) _exit(1);
            _exit(0);
        }
        CHECK(splice(p[0], NULL, sv[0], NULL, 64, 0) == 4);
        CHECK(read(sv[1], buf, 4) == 4 && memcmp(buf, "late", 4) == 0);
        struct iovec io = {buf, sizeof buf};
        struct msghdr m = {0};
        m.msg_iov = &io;
        m.msg_iovlen = 1;
        CHECK(recvmsg(sv[0], &m, 0) == 3 && memcmp(buf, "msg", 3) == 0);
        int st;
        CHECK(waitpid(kid, &st, 0) == kid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    }
    CHECK(raw_err(splice(p[0], NULL, g, NULL, 4, SPLICE_F_NONBLOCK)) == -EAGAIN);
    close(p[1]);
    CHECK(splice(p[0], NULL, g, NULL, 4, 0) == 0);
    /* copy_file_range: EBADF wins over a bad offset pointer. */
    CHECK(raw_err(syscall(SYS_copy_file_range, 99, (void *)8, g, NULL, 4, 0)) == -EBADF);
    CHECK(raw_err(syscall(SYS_copy_file_range, f, (void *)8, g, NULL, 4, 0)) == -EFAULT);
    close(sv[0]);
    close(sv[1]);
    close(p[0]);
    close(ro);
    close(f);
    close(g);
    return 0;
}

/* preadv/pwritev(2) and AF_UNIX sendmsg/recvmsg with SCM_RIGHTS, MSG_PEEK,
   MSG_DONTWAIT, MSG_CTRUNC, MSG_TRUNC and MSG_CMSG_CLOEXEC; no data or
   rights are lost when the receive buffer faults. */
static int send_fd(int s, const char *b, size_t n, int fd) {
    char ctl[CMSG_SPACE(sizeof(int))];
    memset(ctl, 0, sizeof ctl);
    struct iovec io = {(void *)b, n};
    struct msghdr m = {0};
    m.msg_iov = &io;
    m.msg_iovlen = 1;
    m.msg_control = ctl;
    m.msg_controllen = sizeof ctl;
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &fd, sizeof(int));
    return (int)sendmsg(s, &m, 0);
}

/* recvmsg into (buf, n) with room for one fd; returns bytes, sets *fd
   (-1 if none) and *flags. */
static long recv_fd(int s, void *buf, size_t n, int *fd, int *flags, int rflags, size_t ctl_len) {
    char ctl[CMSG_SPACE(sizeof(int))];
    memset(ctl, 0, sizeof ctl);
    struct iovec io = {buf, n};
    struct msghdr m = {0};
    m.msg_iov = &io;
    m.msg_iovlen = 1;
    m.msg_control = ctl_len ? ctl : NULL;
    m.msg_controllen = ctl_len;
    long r = recvmsg(s, &m, rflags);
    *fd = -1;
    *flags = m.msg_flags;
    if (r >= 0 && ctl_len) {
        struct cmsghdr *c = CMSG_FIRSTHDR(&m);
        if (c && c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS &&
            c->cmsg_len == CMSG_LEN(sizeof(int)))
            memcpy(fd, CMSG_DATA(c), sizeof(int));
    }
    return r < 0 ? -errno : r;
}

static int append_writer(int fd, unsigned writer) {
    for (unsigned i = 0; i < 64; ++i) {
        unsigned char record[4] = {writer, i, 0x72, 0x6b};
        if (write(fd, record, sizeof(record)) != sizeof(record)) return 1;
    }
    return 0;
}

static int append_visibility_accept(void) {
    char path[] = "/tmp/rk-append-XXXXXX";
    int reader = mkstemp(path), gate[2];
    CHECK(reader >= 0 && pipe(gate) == 0);
    int f = open(path, O_WRONLY | O_APPEND);
    CHECK(f >= 0);
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        close(gate[1]); close(f);
        int g = open(path, O_WRONLY | O_APPEND);
        char token;
        if (g < 0 || read(gate[0], &token, 1) != 1) _exit(2);
        _exit(append_writer(g, 1));
    }
    close(gate[0]);
    CHECK(write(gate[1], "x", 1) == 1 && append_writer(f, 0) == 0);
    int status;
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    unsigned char seen[2][64] = {{0}}, bytes[512];
    CHECK(pread(reader, bytes, sizeof(bytes), 0) == sizeof(bytes));
    for (unsigned i = 0; i < sizeof(bytes); i += 4) {
        unsigned w = bytes[i], n = bytes[i+1];
        CHECK(w < 2 && n < 64 && bytes[i+2] == 0x72 && bytes[i+3] == 0x6b && !seen[w][n]++);
    }
    CHECK(lseek(f, 3, SEEK_SET) == 3 && pwrite(f, "!", 1, 0) == 1);
    CHECK(lseek(f, 0, SEEK_CUR) == 3 && lseek(reader, 0, SEEK_END) == 513);
    CHECK(pread(reader, bytes, 1, 512) == 1 && bytes[0] == '!');
    struct iovec pv[] = {{"p", 1}, {"V", 1}}, wv[] = {{"w", 1}, {"V", 1}};
    CHECK(pwritev(f, pv, 2, 1) == 2 && lseek(f, 0, SEEK_CUR) == 3);
    CHECK(writev(f, wv, 2) == 2 && lseek(f, 0, SEEK_CUR) == 517);

    /* reader is O_RDWR without O_APPEND: append here is per call. */
    struct iovec pos[] = {{"P", 1}, {"2", 1}}, cur[] = {{"C", 1}, {"2", 1}};
    CHECK(lseek(reader, 7, SEEK_SET) == 7);
    CHECK(syscall(SYS_pwritev2, reader, pos, 2, 1L, 0L, RWF_APPEND) == 2);
    CHECK(lseek(reader, 0, SEEK_CUR) == 7);
    CHECK(syscall(SYS_pwritev2, reader, cur, 2, -1L, 0L, RWF_APPEND) == 2);
    CHECK(lseek(reader, 0, SEEK_CUR) == 521 && lseek(f, 0, SEEK_CUR) == 517);
    CHECK(pread(reader, bytes, 10, 512) == 9 && !memcmp(bytes, "!pVwVP2C2", 9));
    int transfer[2], alias = dup(f);
    CHECK(alias >= 0 && pipe(transfer) == 0 && write(transfer[1], "@", 1) == 1);
    off_t from = 0, to = 0;
    int readonly = open(path, O_RDONLY | O_APPEND);
    CHECK(readonly >= 0 && raw_err(sendfile(readonly, reader, &from, 1)) == -EBADF);
    CHECK(raw_err(splice(transfer[0], NULL, readonly, &to, 1, 0)) == -EBADF && close(readonly) == 0);
    CHECK(raw_err(sendfile(alias, reader, &from, 0)) == -EINVAL);
    CHECK(raw_err(sendfile(alias, reader, &from, 1)) == -EINVAL);
    CHECK(raw_err(copy_file_range(reader, &from, alias, &to, 0, 0)) == -EBADF);
    CHECK(raw_err(copy_file_range(reader, &from, alias, &to, 1, 0)) == -EBADF);
    CHECK(splice(transfer[0], NULL, alias, &to, 0, 0) == 0);
    CHECK(raw_err(splice(transfer[0], NULL, alias, &to, 1, 0)) == -EINVAL);
    CHECK(from == 0 && to == 0 && lseek(f, 0, SEEK_CUR) == 517);
    CHECK(lseek(reader, 0, SEEK_END) == 521 && pread(reader, bytes, 1, 520) == 1 && bytes[0] == '2');
    CHECK(fcntl(f, F_SETFL, 0) == 0);
    CHECK(splice(transfer[0], NULL, alias, &to, 1, SPLICE_F_NONBLOCK) == 1 && to == 1);
    CHECK(pread(reader, bytes, 1, 0) == 1 && bytes[0] == '@');
    CHECK(close(alias) == 0 && close(transfer[0]) == 0 && close(transfer[1]) == 0);
    puts("append transfer: rejected outputs retained offsets and pipe payload");
    CHECK(close(reader) == 0 && close(f) == 0 && close(gate[1]) == 0 && unlink(path) == 0);
    puts("append visibility: 128 distinct records and positional cursor preserved");
    return 0;
}

/* The pipes order operations. Neither writer closes or syncs its file. */
static int preclose_visibility_accept(void) {
    char path[] = "/tmp/rk-preclose-XXXXXX", buf[8], token;
    int f = mkstemp(path), ready[2], done[2];
    CHECK(f >= 0 && pipe(ready) == 0 && pipe(done) == 0);
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        close(ready[1]); close(done[0]); close(f);
        int g = open(path, O_RDWR);
        if (g < 0 || read(ready[0], &token, 1) != 1) _exit(10);
        if (pread(g, buf, 8, 0) != 8 || memcmp(buf, "abcdefgh", 8)) _exit(11);
        if (pwrite(g, "XY", 2, 2) != 2 || write(done[1], "x", 1) != 1) _exit(12);
        if (read(ready[0], &token, 1) != 1 || pread(g, buf, 8, 0) != 8 ||
            memcmp(buf, "abX123gh", 8)) _exit(13);
        _exit(0);
    }
    close(ready[0]); close(done[1]);
    CHECK(write(f, "abcdefgh", 8) == 8 && write(ready[1], "x", 1) == 1);
    CHECK(read(done[0], &token, 1) == 1);
    CHECK(pread(f, buf, 8, 0) == 8 && !memcmp(buf, "abXYefgh", 8));
    CHECK(pwrite(f, "123", 3, 3) == 3 && write(ready[1], "x", 1) == 1);
    int status;
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(close(f) == 0 && close(ready[1]) == 0 && close(done[0]) == 0 && unlink(path) == 0);
    puts("pre-close peer visibility: overlapping independent writes preserved");
    return 0;
}

static int msg_iov_accept(void) {
    unsigned char *none = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(none != MAP_FAILED);
    char a[16], b[16];

    /* preadv/pwritev: positional, file offset untouched. */
    int f = open("/tmp/preadv_file", O_RDWR | O_CREAT | O_TRUNC, 0644);
    CHECK(f >= 0);
    CHECK(write(f, "0123456789abcdef", 16) == 16);
    CHECK(lseek(f, 2, SEEK_SET) == 2);
    struct iovec w[2] = {{"XY", 2}, {"ZW", 2}};
    CHECK(pwritev(f, w, 2, 4) == 4);
    memset(a, 0, sizeof a);
    memset(b, 0, sizeof b);
    struct iovec r[2] = {{a, 3}, {b, 5}};
    CHECK(preadv(f, r, 2, 3) == 8 && memcmp(a, "3XY", 3) == 0 && memcmp(b, "ZW89a", 5) == 0);
    CHECK(lseek(f, 0, SEEK_CUR) == 2);
    struct iovec tail[1] = {{a, 16}};
    CHECK(preadv(f, tail, 1, 14) == 2 && memcmp(a, "ef", 2) == 0);
    CHECK(preadv(f, tail, 1, 99) == 0);
    CHECK(raw_err(syscall(SYS_preadv, f, r, 2, -1L, 0)) == -EINVAL);
    /* preadv2 with offset -1 reads at (and advances) the file position. */
    struct iovec one[1] = {{a, 2}};
    CHECK(syscall(SYS_preadv2, f, one, 1, -1L, 0, 0) == 2 && memcmp(a, "23", 2) == 0);
    CHECK(lseek(f, 0, SEEK_CUR) == 4);
    /* A fault in the second segment returns the first segment's count. */
    struct iovec rf[2] = {{a, 3}, {none, 4}};
    CHECK(preadv(f, rf, 2, 0) == 3 && memcmp(a, "012", 3) == 0);
    struct iovec wf[2] = {{"QQ", 2}, {none, 4}};
    CHECK(pwritev(f, wf, 2, 0) == 2);
    CHECK(pread(f, a, 4, 0) == 4 && memcmp(a, "QQ23", 4) == 0);
    struct iovec bad[1] = {{none, 4}};
    CHECK(raw_err(preadv(f, bad, 1, 0)) == -EFAULT);
    CHECK(raw_err(preadv(f, (struct iovec *)none, 1, 0)) == -EFAULT);
    close(f);
    int pf[2];
    CHECK(pipe(pf) == 0);
    CHECK(raw_err(preadv(pf[0], r, 2, 0)) == -ESPIPE);
    CHECK(raw_err(pwritev(pf[1], w, 2, 0)) == -ESPIPE);

    /* SCM_RIGHTS over SOCK_STREAM: pass the pipe's write end. */
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    int fd, fl;
    CHECK(recv_fd(sv[0], a, 4, &fd, &fl, MSG_DONTWAIT, CMSG_SPACE(4)) == -EAGAIN);
    CHECK(send_fd(sv[1], "fd!", 3, pf[1]) == 3);
    close(pf[1]);
    /* A faulting receive keeps both the bytes and the descriptor queued. */
    CHECK(recv_fd(sv[0], none, 3, &fd, &fl, 0, CMSG_SPACE(4)) == -EFAULT);
    /* MSG_PEEK sees the bytes and a duplicate of the descriptor. */
    CHECK(recv_fd(sv[0], a, 3, &fd, &fl, MSG_PEEK, CMSG_SPACE(4)) == 3 && fd >= 0);
    close(fd);
    CHECK(recv_fd(sv[0], a, 3, &fd, &fl, MSG_CMSG_CLOEXEC, CMSG_SPACE(4)) == 3);
    CHECK(memcmp(a, "fd!", 3) == 0 && fd >= 0 && fl == 0);
    CHECK(fcntl(fd, F_GETFD) == FD_CLOEXEC);
    CHECK(write(fd, "via", 3) == 3 && read(pf[0], b, 3) == 3 && memcmp(b, "via", 3) == 0);
    close(fd);
    CHECK(read(pf[0], b, 3) == 0); /* last writer gone: EOF */
    close(pf[0]);

    /* No control buffer: the descriptor is dropped with MSG_CTRUNC and
       releases its pipe reference. */
    CHECK(pipe(pf) == 0);
    CHECK(send_fd(sv[1], "c", 1, pf[1]) == 1);
    close(pf[1]);
    CHECK(recv_fd(sv[0], a, 1, &fd, &fl, 0, 0) == 1 && fd == -1 && (fl & MSG_CTRUNC));
    CHECK(read(pf[0], b, 1) == 0);
    close(pf[0]);
    CHECK(send_fd(sv[1], "x", 1, 999) == -1 && errno == EBADF);
    /* Stream bytes cross sends; a scatter list gets them in order. */
    CHECK(write(sv[1], "hello", 5) == 5 && write(sv[1], "world", 5) == 5);
    {
        struct iovec io[2] = {{a, 3}, {b, 7}};
        struct msghdr m = {0};
        m.msg_iov = io;
        m.msg_iovlen = 2;
        CHECK(recvmsg(sv[0], &m, 0) == 10 && memcmp(a, "hel", 3) == 0 && memcmp(b, "loworld", 7) == 0);
    }
    close(sv[0]);
    close(sv[1]);

    /* SOCK_SEQPACKET: records, MSG_TRUNC, gather send. */
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv) == 0);
    {
        struct iovec io[2] = {{"rec", 3}, {"ord", 3}};
        struct msghdr m = {0};
        m.msg_iov = io;
        m.msg_iovlen = 2;
        CHECK(sendmsg(sv[1], &m, 0) == 6);
        CHECK(write(sv[1], "next", 4) == 4);
        CHECK(recv_fd(sv[0], a, 4, &fd, &fl, 0, 0) == 4 && memcmp(a, "reco", 4) == 0 && (fl & MSG_TRUNC));
        CHECK(recv_fd(sv[0], a, 16, &fd, &fl, 0, 0) == 4 && memcmp(a, "next", 4) == 0 && fl == 0);
    }
    close(sv[0]);
    close(sv[1]);
    munmap(none, 4096);
    return 0;
}

/* Read-only file mmaps go through the cross-tenant shared page cache.
 * Mapping a stream of fresh files (each unlinked after use) must keep
 * memory bounded: 4096 x 64 KiB = 256 MiB of distinct pages exceeds the
 * 256 MiB QEMU guest, so leaked cache frames would exhaust RAM. Contents
 * are checked so a recycled frame or reused cache key is caught. */
static int mmap_fresh_files_accept(void) {
    enum { FILES = 4096, PAGES = 16 };
    static unsigned long buf[PAGES * 4096 / sizeof(unsigned long)];
    const size_t words = 4096 / sizeof(unsigned long);
    for (unsigned long n = 0; n < FILES; n++) {
        for (unsigned long p = 0; p < PAGES; p++) buf[p * words] = n * PAGES + p + 1;
        int fd = open("/workspace/mf.bin", O_CREAT | O_TRUNC | O_RDWR, 0644);
        CHECK(fd >= 0);
        CHECK(write(fd, buf, sizeof buf) == (ssize_t)sizeof buf);
        unsigned long *m = mmap(0, sizeof buf, PROT_READ, MAP_PRIVATE, fd, 0);
        CHECK(m != MAP_FAILED);
        CHECK(close(fd) == 0);
        CHECK(unlink("/workspace/mf.bin") == 0);
        for (unsigned long p = 0; p < PAGES; p++) CHECK(m[p * words] == n * PAGES + p + 1);
        CHECK(munmap(m, sizeof buf) == 0);
    }
    return 0;
}

/* P0.4 SMP raced-unmap injection: one thread pwrite()s from / pread()s into
   a 2-page region while another thread munmaps, remaps (fresh 'B'-filled
   anonymous pages) and write-protects it. Every syscall must return a full or
   partial count or -EFAULT (never another errno, never a kernel panic), and
   any byte copied out of the region must be 'B' or 0: never another frame's
   contents. Runs under QEMU -smp 2. */
#define RACE_LEN 8192
static volatile int race_stop;
static volatile long race_mut_iters;
static unsigned char *race_region;

static void *race_mutator(void *arg) {
    (void)arg;
    for (int i = 0; i < 3000 && !race_stop; i++) {
        munmap(race_region, RACE_LEN);
        void *m = mmap(race_region, RACE_LEN, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (m == MAP_FAILED) {
            race_stop = 1;
            return (void *)1;
        }
        memset(m, 'B', RACE_LEN);
        if (i & 1)
            mprotect(m, RACE_LEN, PROT_READ);
        race_mut_iters = i + 1;
    }
    race_stop = 1;
    return NULL;
}

static int raced_unmap_accept(void) {
    void *m = mmap(NULL, RACE_LEN, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(m != MAP_FAILED);
    race_region = m;
    memset(m, 'B', RACE_LEN);
    int fd = open("/tmp/raced_unmap", O_CREAT | O_TRUNC | O_RDWR, 0644);
    CHECK(fd >= 0);
    static unsigned char seed[RACE_LEN];
    memset(seed, 'B', sizeof seed);
    CHECK(pwrite(fd, seed, sizeof seed, 0) == (ssize_t)sizeof seed);
    pthread_t t;
    race_stop = 0;
    CHECK(pthread_create(&t, NULL, race_mutator, NULL) == 0);
    fprintf(stderr, "syscall_accept: raced unmap start\n");
    static unsigned char back[RACE_LEN];
    long ok = 0, efault = 0, iters = 0;
    while (!race_stop) {
        if (++iters > 2000000) {
            fprintf(stderr, "syscall_accept: raced unmap mutator never finished (iters=%ld mutator=%ld)\n",
                    iters, race_mut_iters);
            return 1;
        }
        ssize_t w = pwrite(fd, race_region, RACE_LEN, RACE_LEN);
        if (w < 0) {
            CHECK(errno == EFAULT);
            efault++;
        } else {
            CHECK(w <= RACE_LEN);
            ok++;
            CHECK(pread(fd, back, (size_t)w, RACE_LEN) == w);
            for (ssize_t k = 0; k < w; k++)
                CHECK(back[k] == 'B' || back[k] == 0);
        }
        if ((iters & 63) == 0)
            sched_yield();
        ssize_t r = pread(fd, race_region, RACE_LEN, 0);
        if (r < 0)
            CHECK(errno == EFAULT);
        else
            CHECK(r <= RACE_LEN);
    }
    void *ret;
    CHECK(pthread_join(t, &ret) == 0);
    CHECK(ret == NULL);
    munmap(race_region, RACE_LEN);
    close(fd);
    unlink("/tmp/raced_unmap");
    printf("syscall_accept: raced unmap iters=%ld ok=%ld efault=%ld\n", iters, ok, efault);
    return 0;
}

/* P1.3 hostile test: abstract AF_UNIX names are per namespace. A thawed
   clone runs in its own namespace (another tenant's workspace) and must not
   reach, probe or squat the freezer's abstract names; its own bind of the
   same name succeeds and stays invisible to the freezer. */
static int tenant_unix_isolation(void) {
    int sc = open("/proc/rk/snapshot", O_RDONLY);
    CHECK(sc >= 0);
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    memcpy(a.sun_path, "\0rk-tenant-secret", 17);
    socklen_t al = offsetof(struct sockaddr_un, sun_path) + 17;
    int ls = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(ls >= 0 && bind(ls, (struct sockaddr *)&a, al) == 0 && listen(ls, 4) == 0);
    struct sockaddr_un d = {.sun_family = AF_UNIX};
    memcpy(d.sun_path, "\0rk-tenant-dgram", 16);
    socklen_t dl = offsetof(struct sockaddr_un, sun_path) + 16;
    int ds = socket(AF_UNIX, SOCK_DGRAM, 0);
    CHECK(ds >= 0 && bind(ds, (struct sockaddr *)&d, dl) == 0);
    long id = syscall(SYS_ioctl, sc, RK_FREEZE, 0);
    if (id == 0) { /* thawed clone: another namespace */
        int bad = 0;
        int s = socket(AF_UNIX, SOCK_STREAM, 0);
        bad |= (s < 0 || connect(s, (struct sockaddr *)&a, al) != -1 || errno != ECONNREFUSED) << 0;
        int u = socket(AF_UNIX, SOCK_DGRAM, 0);
        bad |= (u < 0 || sendto(u, "x", 1, 0, (struct sockaddr *)&d, dl) != -1) << 1;
        int mine = socket(AF_UNIX, SOCK_STREAM, 0); /* no EADDRINUSE leak */
        bad |= (mine < 0 || bind(mine, (struct sockaddr *)&a, al) != 0 || listen(mine, 1) != 0) << 2;
        int s2 = socket(AF_UNIX, SOCK_STREAM, 0);
        bad |= (s2 < 0 || connect(s2, (struct sockaddr *)&a, al) != 0) << 3; /* own name works */
        _exit(bad ? 100 + bad : 42);
    }
    CHECK(id > 0);
    long c = syscall(SYS_ioctl, sc, RK_THAW, id);
    int st;
    CHECK(c > 0 && waitpid(c, &st, 0) == c && WIFEXITED(st));
    if (WEXITSTATUS(st) != 42) fprintf(stderr, "tenant unix clone exit %d\n", WEXITSTATUS(st));
    CHECK(WEXITSTATUS(st) == 42);
    /* The freezer's names are untouched and still its own. */
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(s >= 0 && connect(s, (struct sockaddr *)&a, al) == 0);
    int cs = accept(ls, NULL, NULL);
    CHECK(cs >= 0);
    CHECK(syscall(SYS_ioctl, sc, RK_DROP, id) == 0);
    close(cs); close(s); close(ls); close(ds); close(sc);
    return 0;
}

// P1.1 hostile-path regression: `..`, repeated slashes, `*at` with dirfd and
// AT_FDCWD can never name anything above the sandbox root, with Linux errnos.
static volatile int sy_stop;
static void *sy_swapper(void *arg) {
    (void)arg;
    for (unsigned i = 0; !sy_stop; i++) {
        const char *t = (i & 1) ? "in" : "../../../../../../..";
        unlink("/workspace/sy/tmp");
        if (symlink(t, "/workspace/sy/tmp") == 0)
            rename("/workspace/sy/tmp", "/workspace/sy/sw");
    }
    return 0;
}

/* P1.1 hostile symlinks: absolute targets restart at the tenant root,
 * `..` chains clamp there, loops are ELOOP, nofollow ops see the link,
 * and a link swapped during concurrent walks never resolves elsewhere. */
static int hostile_symlinks_accept(void) {
    char b[64];
    struct stat st;
    mkdir("/workspace/sy", 0755);
    CHECK(mkdir("/workspace/sy/in", 0755) == 0 || errno == EEXIST);
    int fd = open("/workspace/sy/in/f", O_CREAT | O_TRUNC | O_WRONLY, 0644);
    CHECK(fd >= 0 && write(fd, "IN", 2) == 2);
    close(fd);
    CHECK(chdir("/workspace/sy") == 0);
    CHECK(symlink("in", "rel") == 0);
    CHECK(symlink("/workspace/sy/in/f", "abs") == 0);
    CHECK(symlink("../../../../../../../../workspace/sy/in", "up") == 0);
    CHECK(symlink("/../../..", "root") == 0);
    CHECK(symlink("lp", "lp") == 0);
    CHECK(symlink("nowhere", "dang") == 0);
    CHECK(symlink("in", "rel") == -1 && errno == EEXIST);
    CHECK(symlink("", "e") == -1 && errno == ENOENT);
    CHECK(symlink("x", "missing/e") == -1 && errno == ENOENT);
    const char *ok[] = {"rel/f", "abs", "up/f", "root/workspace/sy/in/f",
                        "rel/../in/f", "root/../../workspace/sy/rel/f",
                        "/workspace/sy/up/../in/f"};
    for (unsigned i = 0; i < sizeof ok / sizeof *ok; i++) {
        fd = open(ok[i], O_RDONLY);
        CHECK(fd >= 0 && read(fd, b, 8) == 2 && memcmp(b, "IN", 2) == 0);
        close(fd);
    }
    CHECK(open("lp", O_RDONLY) == -1 && errno == ELOOP);
    CHECK(open("lp/x", O_RDONLY) == -1 && errno == ELOOP);
    CHECK(open("abs", O_RDONLY | O_NOFOLLOW) == -1 && errno == ELOOP);
    CHECK(open("abs/x", O_RDONLY) == -1 && errno == ENOTDIR);
    CHECK(open("dang", O_RDONLY) == -1 && errno == ENOENT);
    CHECK(stat("root", &st) == 0 && S_ISDIR(st.st_mode));
    CHECK(lstat("abs", &st) == 0 && S_ISLNK(st.st_mode) &&
          st.st_size == (off_t)strlen("/workspace/sy/in/f"));
    CHECK(stat("abs", &st) == 0 && S_ISREG(st.st_mode) && st.st_size == 2);
    CHECK(readlink("up", b, sizeof b) == (ssize_t)strlen("../../../../../../../../workspace/sy/in"));
    CHECK(readlink("rel", b, 1) == 1 && b[0] == 'i');
    CHECK(readlink("in", b, sizeof b) == -1 && errno == EINVAL);
    CHECK(readlink("nope", b, sizeof b) == -1 && errno == ENOENT);
    int dfd = open("/workspace/sy/rel", O_RDONLY | O_DIRECTORY);
    CHECK(dfd >= 0);
    CHECK(readlinkat(dfd, "../abs", b, sizeof b) == (ssize_t)strlen("/workspace/sy/in/f"));
    fd = openat(dfd, "../../../../../workspace/sy/abs", O_RDONLY);
    CHECK(fd >= 0);
    close(fd);
    close(dfd);
    /* Creating through a dangling link creates its target. */
    fd = open("dang", O_CREAT | O_WRONLY, 0644);
    CHECK(fd >= 0);
    close(fd);
    CHECK(stat("nowhere", &st) == 0 && S_ISREG(st.st_mode));
    CHECK(unlink("rel") == 0 && stat("in/f", &st) == 0);
    /* Swap a link while walking through it: only "in/f" or ENOENT. */
    CHECK(symlink("in", "sw") == 0);
    pthread_t th;
    sy_stop = 0;
    CHECK(pthread_create(&th, 0, sy_swapper, 0) == 0);
    int hits = 0;
    for (int i = 0; i < 3000; i++) {
        fd = open("/workspace/sy/sw/f", O_RDONLY);
        if (fd < 0) {
            CHECK(errno == ENOENT);
            continue;
        }
        CHECK(read(fd, b, 8) == 2 && memcmp(b, "IN", 2) == 0);
        close(fd);
        hits++;
    }
    sy_stop = 1;
    pthread_join(th, 0);
    printf("hostile_symlinks: swap hits %d/3000\n", hits);
    CHECK(chdir("/") == 0);
    return 0;
}

static int hostile_paths_accept(void) {
    char cwd[256];
    int fd = open("/workspace/hp.txt", O_CREAT | O_TRUNC | O_RDWR, 0644);
    CHECK(fd >= 0 && write(fd, "hp", 2) == 2);
    close(fd);
    const char *aliases[] = {
        "/../../../../workspace/hp.txt", "//workspace///./hp.txt",
        "/workspace/../../workspace/./hp.txt", "/./../workspace/hp.txt",
    };
    for (unsigned i = 0; i < sizeof aliases / sizeof *aliases; i++) {
        char b[4] = {0};
        fd = open(aliases[i], O_RDONLY);
        CHECK(fd >= 0 && read(fd, b, 4) == 2 && memcmp(b, "hp", 2) == 0);
        close(fd);
    }
    CHECK(chdir("/workspace") == 0);
    CHECK(chdir("../../../../../..") == 0);
    CHECK(getcwd(cwd, sizeof cwd) && strcmp(cwd, "/") == 0);
    CHECK(chdir("/workspace") == 0);
    fd = open("../../../../workspace/hp.txt", O_RDONLY);
    CHECK(fd >= 0);
    close(fd);
    int dfd = open("/workspace", O_RDONLY | O_DIRECTORY);
    CHECK(dfd >= 0);
    fd = openat(dfd, "../../../../../workspace/hp.txt", O_RDONLY);
    CHECK(fd >= 0);
    close(fd);
    fd = openat(dfd, "/workspace/hp.txt", O_RDONLY); // absolute ignores dirfd
    CHECK(fd >= 0);
    int ffd = openat(AT_FDCWD, "hp.txt", O_RDONLY);
    CHECK(ffd >= 0);
    CHECK(openat(ffd, "x", O_RDONLY) == -1 && errno == ENOTDIR);
    CHECK(openat(999, "x", O_RDONLY) == -1 && errno == EBADF);
    CHECK(openat(-7, "x", O_RDONLY) == -1 && errno == EBADF);
    int afd = openat(-7, "/workspace/hp.txt", O_RDONLY); // dirfd unused
    CHECK(afd >= 0);
    close(afd);
    CHECK(mkdirat(dfd, "../../hp_root_dir", 0755) == 0);
    struct stat st;
    CHECK(stat("/hp_root_dir", &st) == 0 && S_ISDIR(st.st_mode));
    CHECK(rmdir("/../hp_root_dir") == 0);
    CHECK(open("", O_RDONLY) == -1 && errno == ENOENT);
    char name[300];
    memset(name, 'n', 256);
    strcpy(name + 256, "/..");
    CHECK(open(name, O_RDONLY) == -1 && errno == ENAMETOOLONG);
    static char big[4200];
    memset(big, '/', sizeof big - 1);
    CHECK(open(big, O_RDONLY) == -1 && errno == ENAMETOOLONG);
    big[4095] = 0; // 4095 slashes + NUL fits PATH_MAX: names "/".
    CHECK(chdir(big) == 0 && getcwd(cwd, sizeof cwd) && strcmp(cwd, "/") == 0);
    CHECK(chdir("/workspace") == 0);
    close(ffd);
    close(fd);
    close(dfd);
    CHECK(unlink("/workspace/hp.txt") == 0);
    return 0;
}

/* A pselect6 that blocks must still see the fd the caller asked about when a
   sibling thread makes it ready (curl's threaded resolver waits exactly
   like this). Then a real timeout returns 0 with the set cleared. */
static int sel_efd;
static void *sel_waker(void *arg) {
    (void)arg;
    struct timespec d = {0, 50 * 1000 * 1000};
    nanosleep(&d, NULL);
    unsigned long long one = 1;
    if (write(sel_efd, &one, 8) != 8)
        return (void *)1;
    return NULL;
}

static int select_wakeup_accept(void) {
    sel_efd = (int)syscall(SYS_eventfd2, 0, O_NONBLOCK | O_CLOEXEC);
    CHECK(sel_efd >= 0);
    pthread_t t;
    CHECK(pthread_create(&t, NULL, sel_waker, NULL) == 0);
    fd_set rd;
    FD_ZERO(&rd);
    FD_SET(sel_efd, &rd);
    struct timespec to = {5, 0}, t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int r = pselect(sel_efd + 1, &rd, NULL, NULL, &to, NULL);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    void *tr;
    CHECK(pthread_join(t, &tr) == 0 && tr == NULL);
    CHECK(r == 1 && FD_ISSET(sel_efd, &rd));
    CHECK(t1.tv_sec - t0.tv_sec < 3);
    unsigned long long v;
    CHECK(read(sel_efd, &v, 8) == 8 && v == 1);
    FD_ZERO(&rd);
    FD_SET(sel_efd, &rd);
    struct timespec short_to = {0, 20 * 1000 * 1000};
    CHECK(pselect(sel_efd + 1, &rd, NULL, NULL, &short_to, NULL) == 0);
    CHECK(!FD_ISSET(sel_efd, &rd));
    close(sel_efd);
    return 0;
}

/* Stored permission bits: O_CREAT mode under umask, chmod/fchmod/fchmodat,
   and a content rewrite keeping the mode. */
static int chmod_mode_accept(void) {
    const char *p = "/workspace/mode.sh";
    struct stat st;
    umask(022);
    unlink(p);
    int fd = open(p, O_CREAT | O_WRONLY | O_TRUNC, 0777);
    CHECK(fd >= 0);
    CHECK(fstat(fd, &st) == 0 && (st.st_mode & 07777) == 0755 && S_ISREG(st.st_mode));
    CHECK(fchmod(fd, 0640) == 0);
    CHECK(stat(p, &st) == 0 && (st.st_mode & 07777) == 0640);
    CHECK(write(fd, "#!/bin/sh\n", 10) == 10);
    close(fd);
    CHECK(stat(p, &st) == 0 && (st.st_mode & 07777) == 0640);
    CHECK(chmod(p, 0755) == 0);
    CHECK(stat(p, &st) == 0 && (st.st_mode & 07777) == 0755 && (st.st_mode & S_IXUSR));
    CHECK(syscall(SYS_fchmodat, AT_FDCWD, p, 0100644) == 0);
    CHECK(stat(p, &st) == 0 && st.st_mode == (S_IFREG | 0644));
    fd = open(p, O_WRONLY | O_TRUNC);
    CHECK(fd >= 0 && write(fd, "x", 1) == 1);
    close(fd);
    CHECK(stat(p, &st) == 0 && (st.st_mode & 07777) == 0644 && st.st_size == 1);
    /* Re-creating an existing file with O_CREAT keeps its mode. */
    fd = open(p, O_CREAT | O_WRONLY, 0777);
    CHECK(fd >= 0);
    close(fd);
    CHECK(stat(p, &st) == 0 && (st.st_mode & 07777) == 0644);
    errno = 0;
    CHECK(chmod("/workspace/no-such-mode", 0755) == -1 && errno == ENOENT);
    errno = 0;
    CHECK(fchmod(9999, 0755) == -1 && errno == EBADF);
    CHECK(unlink(p) == 0);
    return 0;
}

/* Path strings at a page edge: a NUL as the last byte before an unmapped page
   is a valid path (no over-read faults), a string running into the unmapped
   page is EFAULT, and 4096 bytes without a NUL is ENAMETOOLONG. */
static int path_page_edge_accept(void) {
    char *m = mmap(NULL, 3 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(m != MAP_FAILED);
    CHECK(munmap(m + 4096, 4096) == 0);
    char *edge = m + 4096 - 11;
    memcpy(edge, "/workspace", 11);
    CHECK(chdir(edge) == 0);
    CHECK(chdir("/") == 0);
    memcpy(m + 4096 - 10, "/workspace", 10); /* no NUL before the hole */
    CHECK(raw_err(syscall(SYS_chdir, m + 4096 - 10)) == -EFAULT);
    CHECK(raw_err(syscall(SYS_openat, AT_FDCWD, m + 4096 - 10, O_RDONLY)) == -EFAULT);
    char *big = m + 2 * 4096;
    CHECK(munmap(m, 4096) == 0);
    char *l = mmap(NULL, 2 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(l != MAP_FAILED);
    memset(l, 'a', 2 * 4096);
    l[0] = '/';
    CHECK(raw_err(syscall(SYS_openat, AT_FDCWD, l + 100, O_RDONLY)) == -ENAMETOOLONG);
    /* PATH_MAX edge, read in page-bounded chunks: 4095 bytes + NUL fits,
       4096 non-NUL bytes is ENAMETOOLONG (Linux getname). Both straddle the
       page boundary inside l. */
    memset(l, '/', 2 * 4096);
    l[100 + 4095] = 0;
    struct stat pst;
    CHECK(stat(l + 100, &pst) == 0 && S_ISDIR(pst.st_mode));
    l[100 + 4095] = '/';
    l[100 + 4096] = 0;
    CHECK(raw_err(syscall(SYS_openat, AT_FDCWD, l + 100, O_RDONLY)) == -ENAMETOOLONG);
    /* A short path straddling the boundary of two mapped pages. */
    memcpy(l + 4096 - 4, "/workspace", 11);
    CHECK(stat(l + 4096 - 4, &pst) == 0 && S_ISDIR(pst.st_mode));
    CHECK(munmap(l, 2 * 4096) == 0);
    CHECK(munmap(big, 4096) == 0);
    return 0;
}

/* Exercise the constrained O_PATH lookup used by Bubblewrap's bind setup. */
static int rooted_handle_accept(void) {
    char root[] = "/tmp/rk-rooted-XXXXXX";
    CHECK(mkdtemp(root) != NULL);
    int d = open(root, O_DIRECTORY | O_PATH | O_CLOEXEC);
    CHECK(d >= 0);
    CHECK(mkdirat(d, "inner", 0700) == 0);
    CHECK(symlinkat("/inner", d, "absolute") == 0);
    const uint64_t how[3] = { O_PATH | O_DIRECTORY | O_CLOEXEC, 0, 0x12 };
    struct stat expected, actual;
    CHECK(fstatat(d, "inner", &expected, 0) == 0);
    const char *paths[] = { "/inner", "../../inner", "absolute" };
    for (size_t i = 0; i < sizeof(paths)/sizeof(paths[0]); ++i) {
        int fd = syscall(SYS_openat2, d, paths[i], how, sizeof(how));
        if (fd < 0) {
            fprintf(stderr, "rooted_handle_accept: openat2(%s) errno=%d\n", paths[i], errno);
            return 1;
        }
        CHECK(fstat(fd, &actual) == 0);
        CHECK(actual.st_ino == expected.st_ino && actual.st_dev == expected.st_dev);
        char byte;
        CHECK(read(fd, &byte, 1) == -1 && errno == EBADF);
        int fdflags = fcntl(fd, F_GETFD);
        CHECK(fdflags >= 0 && (fdflags & FD_CLOEXEC));
        CHECK(close(fd) == 0);
    }
    /* The saved fd names the original directory, not its current pathname. */
    int anchor = syscall(SYS_openat2, d, "inner", how, sizeof(how));
    CHECK(anchor >= 0);
    CHECK(mkdirat(d, "inner/original", 0700) == 0);
    CHECK(renameat(d, "inner", d, "moved") == 0);
    CHECK(mkdirat(d, "inner", 0700) == 0);
    CHECK(mkdirat(anchor, "created", 0700) == 0);
    CHECK(fstatat(d, "moved/created", &actual, 0) == 0 && S_ISDIR(actual.st_mode));
    CHECK(fstatat(d, "inner/created", &actual, 0) == -1 && errno == ENOENT);
    CHECK(unlinkat(d, "moved/created", AT_REMOVEDIR) == 0);
    int child = syscall(SYS_openat2, anchor, "/original", how, sizeof(how));
    CHECK(child >= 0);
    CHECK(fstat(child, &actual) == 0 && fstatat(d, "moved/original", &expected, 0) == 0);
    CHECK(actual.st_ino == expected.st_ino && actual.st_dev == expected.st_dev);
    CHECK(close(child) == 0 && close(anchor) == 0);
    CHECK(unlinkat(d, "moved/original", AT_REMOVEDIR) == 0 && unlinkat(d, "moved", AT_REMOVEDIR) == 0);
    CHECK(unlinkat(d, "absolute", 0) == 0 && unlinkat(d, "inner", AT_REMOVEDIR) == 0);
    CHECK(close(d) == 0 && rmdir(root) == 0);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--snapshot-first-return"))
        return snapshot_first_return_accept();
    if (argc == 2 && !strcmp(argv[1], "--rooted-handle"))
        return rooted_handle_accept();
    if (argc == 2 && !strcmp(argv[1], "--pipe-splice-race"))
        return pipe_splice_race_accept();
    if (argc == 2 && !strcmp(argv[1], "--append-visibility"))
        return append_visibility_accept();
    if (argc == 2 && !strcmp(argv[1], "--preclose-visibility"))
        return preclose_visibility_accept();
    RUN_SUBTEST(path_page_edge_accept());
    RUN_SUBTEST(hostile_paths_accept());
    RUN_SUBTEST(hostile_symlinks_accept());
    RUN_SUBTEST(select_wakeup_accept());
    RUN_SUBTEST(chmod_mode_accept());
    int fd = open("/workspace/sa.txt", O_CREAT | O_TRUNC | O_RDWR, 0644);
    CHECK(fd >= 0);
    CHECK(write(fd, "hello", 5) == 5);
    CHECK(fsync(fd) == 0);
    CHECK(fdatasync(fd) == 0);
    CHECK(syncfs(fd) == 0);
    CHECK(sync_file_range(fd, 0, 0, SYNC_FILE_RANGE_WRITE) == 0);
    CHECK(raw_err(syscall(SYS_sync_file_range, fd, 0, 0, 8)) == -EINVAL);
    CHECK(raw_err(syscall(SYS_fsync, 999)) == -EBADF);
    CHECK(raw_err(syscall(SYS_fdatasync, -1)) == -EBADF);
    int p[2];
    CHECK(pipe(p) == 0);
    CHECK(raw_err(syscall(SYS_fsync, p[0])) == -EINVAL);

    // linkat: new name has the same contents.
    unlink("/workspace/sa2.txt");
    CHECK(linkat(AT_FDCWD, "/workspace/sa.txt", AT_FDCWD, "/workspace/sa2.txt", 0) == 0);
    CHECK(linkat(AT_FDCWD, "/workspace/sa.txt", AT_FDCWD, "/workspace/sa2.txt", 0) == -1 &&
          errno == EEXIST);
    char buf[8] = {0};
    int fd2 = open("/workspace/sa2.txt", O_RDONLY);
    CHECK(fd2 >= 0 && read(fd2, buf, 8) == 5 && memcmp(buf, "hello", 5) == 0);

    // madvise: hints succeed, DONTNEED zero-fills anon memory.
    size_t len = 4 * 4096;
    unsigned char *m = mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(m != MAP_FAILED);
    memset(m, 0xab, len);
    CHECK(madvise(m, len, MADV_WILLNEED) == 0);
    CHECK(madvise(m, len, MADV_DONTNEED) == 0);
    for (size_t i = 0; i < len; i++) CHECK(m[i] == 0);
    m[5] = 7;
    CHECK(m[5] == 7);
    CHECK(raw_err(syscall(SYS_madvise, m + 1, 4096, MADV_DONTNEED)) == -EINVAL);
    CHECK(raw_err(syscall(SYS_madvise, m, 4096, 9999)) == -EINVAL);
    CHECK(munmap(m, len) == 0);

    /* DONTNEED over [vma][hole][vma]: both VMAs zeroed, hole gives ENOMEM
       (Linux madvise_walk_vmas applies per VMA, then reports the gap). */
    unsigned char *dh = mmap(0, 48 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(dh != MAP_FAILED);
    memset(dh, 0x5a, 48 * 4096);
    CHECK(munmap(dh + 16 * 4096, 4096) == 0);
    CHECK(raw_err(syscall(SYS_madvise, dh, 48 * 4096, MADV_DONTNEED)) == -ENOMEM);
    CHECK(dh[0] == 0 && dh[15 * 4096 + 4095] == 0 && dh[17 * 4096] == 0 && dh[48 * 4096 - 1] == 0);
    CHECK(munmap(dh, 48 * 4096) == 0);

    /* MADV_POPULATE_READ/WRITE (Linux 5.14): one syscall prefaults a range
       (the side door's batch_map in Linux ABI). Errnos checked on Linux 7.2. */
    size_t pl = 32 * 4096;
    unsigned char *pp = mmap(0, pl, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(pp != MAP_FAILED);
    CHECK(madvise(pp, pl, 23 /* MADV_POPULATE_WRITE */) == 0);
    for (size_t i = 0; i < pl; i += 4096) CHECK(pp[i] == 0);
    pp[4096] = 3;
    CHECK(madvise(pp, pl, 22 /* MADV_POPULATE_READ */) == 0);
    CHECK(pp[4096] == 3);
    CHECK(raw_err(syscall(SYS_madvise, pp + 1, 4096, 23)) == -EINVAL);
    CHECK(raw_err(syscall(SYS_madvise, pp, 0, 23)) == 0);
    CHECK(mprotect(pp + 8 * 4096, 4096, PROT_NONE) == 0);
    CHECK(raw_err(syscall(SYS_madvise, pp + 8 * 4096, 4096, 22)) == -EINVAL);
    CHECK(raw_err(syscall(SYS_madvise, pp + 8 * 4096, 4096, 23)) == -EINVAL);
    CHECK(mprotect(pp + 9 * 4096, 4096, PROT_READ) == 0);
    CHECK(raw_err(syscall(SYS_madvise, pp + 9 * 4096, 4096, 23)) == -EINVAL);
    CHECK(raw_err(syscall(SYS_madvise, pp + 9 * 4096, 4096, 22)) == 0);
    CHECK(munmap(pp + 16 * 4096, 4096) == 0);
    CHECK(raw_err(syscall(SYS_madvise, pp + 10 * 4096, 8 * 4096, 23)) == -ENOMEM);
    CHECK(raw_err(syscall(SYS_madvise, pp + 16 * 4096, 4096, 22)) == -ENOMEM);
    int pfd = open("/workspace/populate.bin", O_CREAT | O_TRUNC | O_RDWR, 0600);
    CHECK(pfd >= 0 && ftruncate(pfd, 4096) == 0);
    unsigned char *pfm = mmap(0, 2 * 4096, PROT_READ, MAP_SHARED, pfd, 0);
    CHECK(pfm != MAP_FAILED);
    CHECK(raw_err(syscall(SYS_madvise, pfm, 4096, 22)) == 0);
    CHECK(raw_err(syscall(SYS_madvise, pfm, 2 * 4096, 22)) == -EFAULT);
    CHECK(munmap(pfm, 2 * 4096) == 0 && close(pfd) == 0);
    CHECK(munmap(pp, pl) == 0);

    /* mremap grow+move keeps contents (PTE move) and leaves holes zero. */
    size_t mrl = 64 * 4096;
    unsigned char *mr = mmap(0, mrl, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(mr != MAP_FAILED);
    for (size_t i = 0; i < 64; i += 2) mr[i * 4096 + 17] = (unsigned char)(i + 1);
    unsigned char *mr2 = (unsigned char *)syscall(SYS_mremap, mr, mrl, 2 * mrl, 1);
    CHECK(mr2 != MAP_FAILED && mr2 != mr);
    for (size_t i = 0; i < 64; i++)
        CHECK(mr2[i * 4096 + 17] == ((i % 2 == 0) ? (unsigned char)(i + 1) : 0));
    for (size_t i = mrl; i < 2 * mrl; i += 4096) CHECK(mr2[i] == 0);
    mr2[2 * mrl - 1] = 9;
    CHECK(munmap(mr2, 2 * mrl) == 0);

    /* uaccess demand-faults untouched pages, as Linux does, in either
     * direction: every buffer below lives on a never-touched page. */
    {
        char *u = mmap(NULL, 8 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        CHECK(u != MAP_FAILED);
        CHECK(getcwd(u, 4096) == u && u[0] == '/');
        struct timespec *ts = (struct timespec *)(u + 4096);
        CHECK(clock_gettime(CLOCK_MONOTONIC, ts) == 0);
        struct stat *st = (struct stat *)(u + 2 * 4096);
        CHECK(stat("/", st) == 0 && S_ISDIR(st->st_mode));
        int *pf = (int *)(u + 3 * 4096);
        CHECK(pipe(pf) == 0);
        CHECK(write(pf[1], u + 4 * 4096, 64) == 64);  /* source untouched: zeros */
        CHECK(read(pf[0], u + 5 * 4096 + 100, 64) == 64 && u[5 * 4096 + 100] == 0);
        close(pf[0]);
        close(pf[1]);
        CHECK(munmap(u, 8 * 4096) == 0);
    }

    // Eagerly mapped heap (brk) is zeroed in place by DONTNEED.
    unsigned char *h = sbrk(0);
    unsigned char *hp = (unsigned char *)(((unsigned long)h + 8191) & ~4095UL);
    CHECK(sbrk((hp - h) + 4096) != (void *)-1);
    memset(hp, 0x5a, 4096);
    CHECK(madvise(hp, 4096, MADV_DONTNEED) == 0);
    CHECK(hp[0] == 0 && hp[4095] == 0);

    // getpgid/getsid of self, ESRCH for others.
    pid_t me = getpid();
    (void)setsid();
    CHECK(getpgid(0) == me && getpgid(me) == me);
    CHECK(getsid(0) == me && getsid(me) == me);
    CHECK(raw_err(syscall(SYS_getpgid, 0x3fffffff)) == -ESRCH);

    // time: returns and stores seconds, monotone with clock_gettime.
    time_t t = 0;
    long r = syscall(SYS_time, &t);
    CHECK(r > 0 && r == t);
    CHECK(raw_err(syscall(SYS_time, (void *)8)) == -EFAULT);

    // (st_dev, st_ino) identifies a file: stat == fstat, distinct dirs differ.
    // clang's FileManager dedupes -I directories and headers by it.
    struct stat s1, s2, s3;
    CHECK(mkdir("/workspace/sa_d1", 0755) == 0 || errno == EEXIST);
    CHECK(mkdir("/workspace/sa_d2", 0755) == 0 || errno == EEXIST);
    CHECK(stat("/workspace/sa_d1", &s1) == 0 && stat("/workspace/sa_d2", &s2) == 0);
    CHECK(S_ISDIR(s1.st_mode) && s1.st_ino != 0);
    CHECK(s1.st_dev != s2.st_dev || s1.st_ino != s2.st_ino);
    CHECK(stat("/workspace/sa.txt", &s1) == 0 && fstat(fd, &s2) == 0);
    CHECK(s1.st_dev == s2.st_dev && s1.st_ino == s2.st_ino);
    CHECK(chdir("/workspace") == 0 && stat("./sa_d1/../sa.txt", &s3) == 0);
    CHECK(s3.st_dev == s1.st_dev && s3.st_ino == s1.st_ino);
    int dfd = open("/workspace/sa_d1", O_RDONLY | O_DIRECTORY);
    CHECK(dfd >= 0 && fstatat(dfd, "../sa.txt", &s3, 0) == 0);
    CHECK(s3.st_ino == s1.st_ino && s3.st_size == 5);
    CHECK(fstatat(dfd, "nope", &s3, 0) == -1 && errno == ENOENT);
    CHECK(fstatat(fd, "x", &s3, 0) == -1 && errno == ENOTDIR);
    CHECK(fstatat(12345, "x", &s3, 0) == -1 && errno == EBADF);

    // Spawning a missing program reports ENOENT (cc-rs printed os error 11).
    pid_t sp;
    char *sargv[] = {"no-such-cc", NULL};
    CHECK(posix_spawnp(&sp, "no-such-cc", NULL, NULL, sargv, NULL) == ENOENT);
    CHECK(posix_spawn(&sp, "/bin/no-such-cc", NULL, NULL, sargv, NULL) == ENOENT);
    CHECK(posix_spawn(&sp, "/bin/no-such-cc", NULL, NULL, sargv, NULL) == ENOENT);

    // waitid: siginfo for an exited child, WNOWAIT keeps it waitable.
    pid_t c = fork();
    if (c == 0) _exit(3);
    CHECK(c > 0);
    siginfo_t si;
    memset(&si, 0, sizeof si);
    CHECK(waitid(P_PID, c, &si, WEXITED | WNOWAIT) == 0);
    CHECK(si.si_signo == SIGCHLD && si.si_code == CLD_EXITED && si.si_pid == c &&
          si.si_status == 3);
    memset(&si, 0, sizeof si);
    CHECK(waitid(P_ALL, 0, &si, WEXITED) == 0 && si.si_pid == c && si.si_status == 3);
    CHECK(waitid(P_ALL, 0, &si, WEXITED) == -1 && errno == ECHILD);
    CHECK(waitid(P_ALL, 0, &si, 0) == -1 && errno == EINVAL);

    // Cancelling a child must wake SIGCHLD consumers as well as waitpid.
    sigset_t cmask, cold;
    sigemptyset(&cmask); sigaddset(&cmask, SIGCHLD);
    CHECK(sigprocmask(SIG_BLOCK, &cmask, &cold) == 0);
    int cfd = signalfd(-1, &cmask, SFD_CLOEXEC | SFD_NONBLOCK);
    CHECK(cfd >= 0);
    struct signalfd_siginfo cinfo;
    while (read(cfd, &cinfo, sizeof cinfo) == sizeof cinfo) {}
    CHECK(errno == EAGAIN);
    pid_t victim = fork();
    if (victim == 0) { for (;;) pause(); }
    CHECK(victim > 0 && kill(victim, SIGKILL) == 0);
    struct pollfd cw = { .fd = cfd, .events = POLLIN };
    CHECK(poll(&cw, 1, 2000) == 1 && (cw.revents & POLLIN));
    CHECK(read(cfd, &cinfo, sizeof cinfo) == sizeof cinfo && cinfo.ssi_signo == SIGCHLD);
    int cstatus;
    CHECK(waitpid(victim, &cstatus, 0) == victim && WIFSIGNALED(cstatus) && WTERMSIG(cstatus) == SIGKILL);
    close(cfd);
    CHECK(sigprocmask(SIG_SETMASK, &cold, NULL) == 0);

    // sendfile / copy_file_range between regular files.
    int sfd = open("/workspace/sa_src", O_RDWR | O_CREAT | O_TRUNC, 0644);
    CHECK(sfd >= 0 && write(sfd, "hello world", 11) == 11);
    int ofd = open("/workspace/sa_dst", O_RDWR | O_CREAT | O_TRUNC, 0644);
    CHECK(ofd >= 0);
    off_t so = 6;
    CHECK(sendfile(ofd, sfd, &so, 100) == 5 && so == 11);
    CHECK(lseek(sfd, 0, SEEK_CUR) == 11);
    CHECK(lseek(sfd, 0, SEEK_SET) == 0);
    CHECK(copy_file_range(sfd, NULL, ofd, NULL, 5, 0) == 5);
    CHECK(lseek(sfd, 0, SEEK_CUR) == 5 && lseek(ofd, 0, SEEK_CUR) == 10);
    char cb[16] = {0};
    CHECK(pread(ofd, cb, sizeof cb, 0) == 10 && memcmp(cb, "worldhello", 10) == 0);
    loff_t a = 0, b = 2;
    CHECK(copy_file_range(sfd, &a, sfd, &b, 4, 0) == -1 && errno == EINVAL);
    CHECK(copy_file_range(sfd, &a, ofd, &b, 4, 1) == -1 && errno == EINVAL);
    CHECK(copy_file_range(sfd, NULL, 999, NULL, 4, 0) == -1 && errno == EBADF);
    CHECK(sendfile(ofd, sfd, NULL, 0) == 0);
    close(sfd);
    close(ofd);

    // AT_HWCAP = CPUID.1:EDX; AT_HWCAP2 only HWCAP2_FSGSBASE, and only if
    // rdfsbase actually works (checked against arch_prctl).
    // Raw auxv (glibc's getauxval(AT_HWCAP) is rewritten to HWCAP_X86_64).
    unsigned long raw_hw = 0, raw_hw2 = ~0UL;
    {
        char **e = environ;
        while (*e) e++;
        for (unsigned long *av = (unsigned long *)(e + 1); av[0]; av += 2) {
            if (av[0] == AT_HWCAP) raw_hw = av[1];
            if (av[0] == AT_HWCAP2) raw_hw2 = av[1];
        }
    }
    unsigned ea, eb, ec, ed;
    __cpuid(1, ea, eb, ec, ed);
    CHECK(raw_hw == ed);
    unsigned long hw2 = getauxval(AT_HWCAP2);
    CHECK(raw_hw2 == hw2 && (hw2 & ~2UL) == 0);
    if (hw2 & 2) {
        unsigned long fsb, want;
        __asm__ volatile("rdfsbase %0" : "=r"(fsb));
        CHECK(syscall(SYS_arch_prctl, 0x1003, &want) == 0 && fsb == want);
    }

    {
        struct rlimit rl;
        CHECK(getrlimit(RLIMIT_STACK, &rl) == 0 && rl.rlim_cur == 8UL << 20);
        unsigned long want = 0;
        for (int d = 1; d <= 1024; d++) want += (unsigned long)(long)(char)d;
        CHECK(stack_dive(1024) == want);  // ~4 MiB of stack, demand-zero
        CHECK(rl.rlim_max == RLIM_INFINITY);
        struct rlimit bad = {2, 1}, small = {1UL << 20, RLIM_INFINITY}, got;
        CHECK(raw_err(syscall(SYS_prlimit64, 0, RLIMIT_STACK, &bad, NULL)) == -EINVAL);
        CHECK(raw_err(syscall(SYS_prlimit64, 0, 99, NULL, &got)) == -EINVAL);
        CHECK(raw_err(syscall(SYS_prlimit64, 0x7ffffff, RLIMIT_STACK, NULL, &got)) == -ESRCH);
        /* Beyond RLIMIT_STACK the grow-down fault is SIGSEGV, not growth. */
        pid_t sc = fork();
        if (sc == 0) {
            if (setrlimit(RLIMIT_STACK, &small) != 0) _exit(3);
            if (getrlimit(RLIMIT_STACK, &got) != 0 || got.rlim_cur != 1UL << 20) _exit(4);
            stack_dive(1800);  /* ~7 MiB: past the parent's 4 MiB, under 8 */
            _exit(5);
        }
        int sst;
        CHECK(waitpid(sc, &sst, 0) == sc && WIFSIGNALED(sst) && WTERMSIG(sst) == SIGSEGV);
        /* prlimit64 swaps atomically and the limit is inherited by fork. */
        CHECK(syscall(SYS_prlimit64, 0, RLIMIT_STACK, &small, &got) == 0 && got.rlim_cur == 8UL << 20);
        CHECK(getrlimit(RLIMIT_STACK, &got) == 0 && got.rlim_cur == 1UL << 20);
        CHECK(setrlimit(RLIMIT_STACK, &rl) == 0);
    }

    {
        /* PROT_NONE: no access from userspace (SIGSEGV) or usercopy (EFAULT),
         * and mprotect to RW makes the untouched pages usable. */
        unsigned char *g = mmap(NULL, 12288, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        CHECK(g != MAP_FAILED);
        int pfd[2];
        CHECK(pipe(pfd) == 0);
        CHECK(raw_err(write(pfd[1], g, 16)) == -EFAULT);
        CHECK(write(pfd[1], "protnone-ok", 11) == 11);
        CHECK(raw_err(syscall(SYS_getcwd, g + 4096, 64)) == -EFAULT);
        for (int k = 0; k < 2; k++) {
            pid_t c = fork();
            if (c == 0) {
                if (k == 0) (void)*(volatile unsigned char *)g;
                else *(volatile unsigned char *)(g + 4096) = 1;
                _exit(7);
            }
            int st;
            CHECK(waitpid(c, &st, 0) == c && WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV);
        }
        CHECK(mprotect(g, 12288, PROT_READ | PROT_WRITE) == 0);
        CHECK(read(pfd[0], g + 4096, 11) == 11 && memcmp(g + 4096, "protnone-ok", 11) == 0);
        CHECK(g[0] == 0);
        /* mprotect(PROT_NONE) on a still-untouched page also denies access. */
        CHECK(mprotect(g + 8192, 4096, PROT_NONE) == 0);
        CHECK(raw_err(write(pfd[1], g + 8192, 1)) == -EFAULT);
        /* ...and on an already-present page: no user access, no usercopy in
         * either direction, data kept (also across fork) for mprotect back. */
        CHECK(mprotect(g + 4096, 4096, PROT_NONE) == 0);
        CHECK(raw_err(write(pfd[1], g + 4096, 11)) == -EFAULT);
        CHECK(write(pfd[1], "overwrite!!", 11) == 11);
        CHECK(raw_err(read(pfd[0], g + 4096, 11)) == -EFAULT);
        for (int k = 0; k < 3; k++) {
            pid_t c = fork();
            if (c == 0) {
                if (k == 0) (void)*(volatile unsigned char *)(g + 4096);
                else if (k == 1) *(volatile unsigned char *)(g + 4096) = 1;
                else
                    _exit(mprotect(g + 4096, 4096, PROT_READ) == 0 &&
                                  memcmp(g + 4096, "protnone-ok", 11) == 0
                              ? 0
                              : 9);
                _exit(7);
            }
            int st;
            CHECK(waitpid(c, &st, 0) == c);
            if (k < 2)
                CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV);
            else
                CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
        }
        CHECK(mprotect(g + 4096, 4096, PROT_READ | PROT_WRITE) == 0);
        CHECK(memcmp(g + 4096, "protnone-ok", 11) == 0);
        /* The EFAULT read above left "overwrite!!" in the pipe (Linux). */
        char drain[11];
        CHECK(read(pfd[0], drain, 11) == 11 && memcmp(drain, "overwrite!!", 11) == 0);
        /* Partial copy: 6 bytes fit before the PROT_NONE page, so read
         * returns 6 and the rest stays queued. */
        CHECK(write(pfd[1], "abcdefghij", 10) == 10);
        CHECK(read(pfd[0], g + 8192 - 6, 10) == 6 && memcmp(g + 8192 - 6, "abcdef", 6) == 0);
        CHECK(read(pfd[0], drain, 10) == 4 && memcmp(drain, "ghij", 4) == 0);
        /* readv: a bad iovec array is EFAULT before any byte is consumed; a
         * fault in the second segment returns the first segment's count and
         * leaves the rest queued. */
        CHECK(write(pfd[1], "0123456789", 10) == 10);
        CHECK(raw_err(readv(pfd[0], (struct iovec *)(g + 8192), 2)) == -EFAULT);
        struct iovec iv[2] = {{drain, 4}, {g + 8192, 6}};
        CHECK(readv(pfd[0], iv, 2) == 4 && memcmp(drain, "0123", 4) == 0);
        CHECK(read(pfd[0], drain, 10) == 6 && memcmp(drain, "456789", 6) == 0);
        /* AF_UNIX SOCK_STREAM: same rules as pipes for read() and recv(). */
        int sv[2];
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
        CHECK(write(sv[1], "stream-abc", 10) == 10);
        CHECK(raw_err(read(sv[0], g + 8192, 10)) == -EFAULT);
        CHECK(raw_err(recv(sv[0], g + 8192, 10, 0)) == -EFAULT);
        CHECK(recv(sv[0], g + 8192 - 3, 10, 0) == 3 && memcmp(g + 8192 - 3, "str", 3) == 0);
        CHECK(read(sv[0], drain, 10) == 7 && memcmp(drain, "eam-abc", 7) == 0);
        close(sv[0]);
        close(sv[1]);
        /* SOCK_SEQPACKET: Linux dequeues a record whose copy faults. */
        CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv) == 0);
        CHECK(write(sv[1], "rec1", 4) == 4 && write(sv[1], "rec2", 4) == 4);
        CHECK(raw_err(recv(sv[0], g + 8192, 4, 0)) == -EFAULT);
        CHECK(recv(sv[0], drain, 10, 0) == 4 && memcmp(drain, "rec2", 4) == 0);
        close(sv[0]);
        close(sv[1]);
        close(pfd[0]);
        close(pfd[1]);
        CHECK(munmap(g, 12288) == 0);
    }

    {
        /* copy_out into pages whose writability changed: a private file
         * mapping read while PROT_READ (shared CAS page) then made writable,
         * and an inherited touched buffer in a fork child. Linux breaks CoW
         * in both; read() must not return EFAULT. */
        int pfd[2];
        CHECK(pipe(pfd) == 0);
        int fd = open("/bin/syscall_accept", O_RDONLY);
        CHECK(fd >= 0);
        volatile unsigned char *m = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
        CHECK(m != MAP_FAILED);
        CHECK(m[1] == 'E');
        CHECK(mprotect((void *)m, 4096, PROT_READ | PROT_WRITE) == 0);
        CHECK(write(pfd[1], "cow", 3) == 3);
        CHECK(read(pfd[0], (void *)m, 3) == 3 && m[0] == 'c' && m[2] == 'w');
        static char inherited[64] = "parent";
        pid_t c = fork();
        if (c == 0) {
            if (write(pfd[1], "child", 5) != 5) _exit(2);
            if (read(pfd[0], inherited, 5) != 5) _exit(3);
            _exit(memcmp(inherited, "child", 5) == 0 ? 0 : 4);
        }
        int st;
        CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0);
        CHECK(memcmp(inherited, "parent", 6) == 0);
        munmap((void *)m, 4096);
        close(fd);
        close(pfd[0]);
        close(pfd[1]);
    }

    {
        unsigned a1, b1, c1, d1;
        __cpuid(1, a1, b1, c1, d1);
        sig_avx = (c1 & (1u << 28)) && (c1 & (1u << 27));
        struct sigaction sa = {0}, old;
        sa.sa_sigaction = fp_handler;
        sa.sa_flags = SA_SIGINFO;
        CHECK(sigaction(SIGUSR1, &sa, NULL) == 0);
        CHECK(sigaction(SIGUSR1, NULL, &old) == 0 && old.sa_sigaction == fp_handler);
        CHECK(raw_err(syscall(SYS_rt_sigaction, SIGKILL, &sa, NULL, 8)) == -EINVAL);
        unsigned lo, hi;
        CHECK(preempt_spin(100000000) == 0);
        CHECK(fp_roundtrip(&lo, &hi) == 0);
        CHECK(sig_hits == 1);
        CHECK(sig_masked);
        CHECK(sig_magic_ok);
        CHECK(sig_seen_xmm == 0x11111111 && lo == 0x11111111);
        if (sig_avx) CHECK(sig_seen_ymm == 0x55555555 && hi == 0x55555555);
        // Blocked signals stay pending until sigprocmask unblocks them.
        sigset_t set, prev;
        sigemptyset(&set);
        sigaddset(&set, SIGUSR1);
        CHECK(sigprocmask(SIG_BLOCK, &set, &prev) == 0);
        CHECK(raise(SIGUSR1) == 0 && sig_hits == 1);
        CHECK(sigprocmask(SIG_SETMASK, &prev, NULL) == 0 && sig_hits == 2);
        // A corrupted _fpstate on rt_sigreturn kills with SIGSEGV, not the kernel.
        pid_t c = fork();
        CHECK(c >= 0);
        if (c == 0) {
            sig_corrupt = 1;
            raise(SIGUSR1);
            _exit(0);
        }
        int st;
        CHECK(waitpid(c, &st, 0) == c && WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV);
        signal(SIGUSR1, SIG_DFL);
    }

    // Clocks: vDSO present; vDSO and syscall agree; per-id semantics.
    {
        CHECK(getauxval(AT_SYSINFO_EHDR) != 0);
        struct timespec a, b, s, r, res;
        CHECK(clock_gettime(CLOCK_MONOTONIC, &a) == 0);               /* vDSO */
        CHECK(syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &s) == 0);  /* kernel */
        CHECK(clock_gettime(CLOCK_MONOTONIC, &b) == 0);
        long long na = a.tv_sec * 1000000000LL + a.tv_nsec;
        long long ns = s.tv_sec * 1000000000LL + s.tv_nsec;
        long long nb = b.tv_sec * 1000000000LL + b.tv_nsec;
        CHECK(na <= ns && ns <= nb && nb - na < 1000000000LL);
        CHECK(a.tv_nsec >= 0 && a.tv_nsec < 1000000000L);
        for (int i = 0; i < 1000; i++) {
            CHECK(clock_gettime(CLOCK_MONOTONIC, &b) == 0);
            long long n = b.tv_sec * 1000000000LL + b.tv_nsec;
            CHECK(n >= nb);
            nb = n;
        }
        CHECK(clock_gettime(CLOCK_REALTIME, &r) == 0);
        CHECK(r.tv_sec > 1700000000);  /* RTC-seeded wall clock, not boot time */
        struct timeval tv;
        CHECK(gettimeofday(&tv, NULL) == 0 && tv.tv_usec >= 0 && tv.tv_usec < 1000000);
        CHECK(tv.tv_sec >= r.tv_sec && tv.tv_sec - r.tv_sec < 5);
        time_t tt = time(NULL);
        CHECK(tt >= tv.tv_sec && tt - tv.tv_sec < 5);
        CHECK(clock_gettime(CLOCK_BOOTTIME, &b) == 0 && clock_gettime(CLOCK_MONOTONIC_RAW, &b) == 0);
        CHECK(clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &b) == 0);
        CHECK(clock_gettime((clockid_t)12, &b) == -1 && errno == EINVAL);
        CHECK(raw_err(syscall(SYS_clock_gettime, 12, &b)) == -EINVAL);
        CHECK(raw_err(syscall(SYS_clock_getres, 12, &res)) == -EINVAL);
        CHECK(clock_getres(CLOCK_MONOTONIC, &res) == 0 && res.tv_sec == 0 && res.tv_nsec == 1);
        CHECK(clock_getres(CLOCK_MONOTONIC_COARSE, &res) == 0 && res.tv_nsec >= 1000000);
        struct timeval ktv;
        CHECK(syscall(SYS_gettimeofday, &ktv, NULL) == 0 && ktv.tv_usec < 1000000);
        CHECK(ktv.tv_sec >= tv.tv_sec && ktv.tv_sec - tv.tv_sec < 5);
        /* Absolute CLOCK_REALTIME sleep wakes at the wall deadline. */
        CHECK(clock_gettime(CLOCK_REALTIME, &r) == 0);
        r.tv_nsec += 2000000;
        if (r.tv_nsec >= 1000000000L) { r.tv_sec++; r.tv_nsec -= 1000000000L; }
        CHECK(clock_nanosleep(CLOCK_REALTIME, TIMER_ABSTIME, &r, NULL) == 0);
        CHECK(clock_gettime(CLOCK_REALTIME, &s) == 0);
        CHECK(s.tv_sec > r.tv_sec || (s.tv_sec == r.tv_sec && s.tv_nsec >= r.tv_nsec));
    }

    RUN_SUBTEST(snapshot_first_return_accept());
    RUN_SUBTEST(snapshot_accept());
    RUN_SUBTEST(snapshot_threads_accept(0));
    RUN_SUBTEST(snapshot_threads_accept(1));
    RUN_SUBTEST(snapshot_tree_accept(0));
    RUN_SUBTEST(snapshot_tree_accept(1));
    RUN_SUBTEST(snapshot_image_accept());
    RUN_SUBTEST(snapshot_image_file_accept());
    RUN_SUBTEST(snapshot_protnone_accept());
    RUN_SUBTEST(mmap_fresh_files_accept());
    RUN_SUBTEST(preclose_visibility_accept());
    RUN_SUBTEST(append_visibility_accept());
    RUN_SUBTEST(msg_iov_accept());
    RUN_SUBTEST(pipe_splice_race_accept());
    RUN_SUBTEST(splice_accept());
    RUN_SUBTEST(inet_accept());
    RUN_SUBTEST(unix_named());
    RUN_SUBTEST(tenant_unix_isolation());
    RUN_SUBTEST(raced_unmap_accept());
    printf("syscall_accept: PASS\n");
    return 0;
}
