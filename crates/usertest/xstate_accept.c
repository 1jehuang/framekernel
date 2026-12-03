/* Guest acceptance for XSAVE-managed AVX state (no libc between set and check).
   1. fork copies YMM upper halves to the child,
   2. the child's own YMM writes do not leak into the parent across switches,
   3. a forked child that execs gets a zero YMM init state,
   4. an in-place exec gets a zero YMM init state (final exit status). */
#include <cpuid.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

typedef unsigned long long u64;
static const u64 P = 0x5a5a5a5a12345678ull, C = 0xc3c3c3c3deadbeefull;
static char fresh[] = "/bin/xstate_fresh";
static char *const argv_fresh[] = {fresh, 0};
static char *const envp_fresh[] = {0};

/* Load ymm15 = broadcast(v), run one raw syscall, store ymm15 upper to out. */
static long ymm_syscall(u64 v, long nr, long a1, long a2, long a3, long a4, u64 out[2]) {
    long ret;
    register long r10 __asm__("r10") = a4;
    __asm__ volatile(
        "vmovq %[v], %%xmm15\n\t"
        "vpunpcklqdq %%xmm15, %%xmm15, %%xmm15\n\t"
        "vinsertf128 $1, %%xmm15, %%ymm15, %%ymm15\n\t"
        "syscall\n\t"
        "vextractf128 $1, %%ymm15, (%[out])\n\t"
        : "=a"(ret), "+r"(r10)
        : [v] "r"(v), "0"(nr), "D"(a1), "S"(a2), "d"(a3), [out] "r"(out)
        : "rcx", "r11", "memory", "xmm15");
    return ret;
}

static void raw_exit(int code) { syscall(SYS_exit_group, code); }

int main(void) {
    unsigned a, b, c, d;
    if (!__get_cpuid(1, &a, &b, &c, &d)) return 0;
    if (!(c & bit_AVX)) return 0; /* CPU without AVX: nothing to manage */
    if (!(c & bit_OSXSAVE)) return 9; /* kernel failed to enable XSAVE */
    unsigned lo, hi;
    __asm__ volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
    if ((lo & 7) != 7) return 10;

    u64 got[2] = {0, 0};
    long pid = ymm_syscall(P, SYS_fork, 0, 0, 0, 0, got);
    if (pid < 0) return 1;
    if (pid == 0) {
        if (got[0] != P || got[1] != P) raw_exit(21); /* fork must copy */
        u64 y[2];
        for (int i = 0; i < 64; i++) {
            ymm_syscall(C, SYS_sched_yield, 0, 0, 0, 0, y);
            if (y[0] != C || y[1] != C) raw_exit(22);
        }
        raw_exit(0);
    }
    if (got[0] != P || got[1] != P) return 2;
    int status = -1;
    /* The child runs (writing C into ymm15) while the parent is parked here. */
    long w = ymm_syscall(P, SYS_wait4, pid, (long)&status, 0, 0, got);
    if (w != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
        return 30 + (WIFEXITED(status) ? WEXITSTATUS(status) % 30 : 29);
    if (got[0] != P || got[1] != P) return 3; /* survived the switch */

    pid = ymm_syscall(P, SYS_fork, 0, 0, 0, 0, got);
    if (pid < 0) return 4;
    if (pid == 0) {
        long e = ymm_syscall(P, SYS_execve, (long)fresh, (long)argv_fresh, (long)envp_fresh, 0, got);
        raw_exit(100 + (int)(-e % 100));
    }
    status = -1;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) return 5;
    if (WEXITSTATUS(status) != 0) return WEXITSTATUS(status); /* fork+exec saw stale YMM */

    /* In-place exec: the final status is the fresh image's verdict. */
    ymm_syscall(P, SYS_execve, (long)fresh, (long)argv_fresh, (long)envp_fresh, 0, got);
    return 7;
}
