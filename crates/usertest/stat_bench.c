// Path stat microbench (statx/newfstatat resolve cost A/B): SAMPLES samples of
// ITERS raw `syscall` statx(AT_FDCWD, path) and newfstatat on a regular file,
// a directory and a missing name, timed with rdtscp. Prints
// `[stat-bench] KIND sample=K cyc_per_call=X` per sample and one
// `[stat-bench] summary KIND n= iters= med= min= max= cyc_per_call` per kind.
// The same static binary runs on Linux for a baseline.
// usage: stat_bench [iters] [samples]
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static inline uint64_t tsc(void) {
    uint32_t lo, hi, aux;
    __asm__ volatile("rdtscp" : "=a"(lo), "=d"(hi), "=c"(aux)::"memory");
    return ((uint64_t)hi << 32) | lo;
}

static inline long sc5(long n, long a, long b, long c, long d, long e) {
    long r;
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    __asm__ volatile("syscall"
                     : "=a"(r)
                     : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8)
                     : "rcx", "r11", "memory");
    return r;
}

static unsigned char buf[256];

static long do_statx(const char *p) { return sc5(332, -100, (long)p, 0, 0x7ff, (long)buf); }
static long do_fstatat(const char *p) { return sc5(262, -100, (long)p, (long)buf, 0, 0); }

static int cmp(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

static int run(const char *kind, long (*f)(const char *), const char *p, long want_neg,
               long iters, int samples, uint64_t *s) {
    long r0 = f(p);
    if ((r0 < 0) != (want_neg != 0)) {
        printf("[stat-bench] %s unexpected rc=%ld\n", kind, r0);
        return 1;
    }
    for (long i = 0; i < 1000; i++)
        f(p);
    for (int k = 0; k < samples; k++) {
        uint64_t t0 = tsc();
        for (long i = 0; i < iters; i++)
            if (f(p) != r0)
                return 1;
        s[k] = (tsc() - t0) / (uint64_t)iters;
        printf("[stat-bench] %s sample=%d cyc_per_call=%llu\n", kind, k, (unsigned long long)s[k]);
    }
    qsort(s, (size_t)samples, sizeof *s, cmp);
    printf("[stat-bench] summary %s n=%d iters=%ld med=%llu min=%llu max=%llu cyc_per_call\n", kind,
           samples, iters, (unsigned long long)s[samples / 2], (unsigned long long)s[0],
           (unsigned long long)s[samples - 1]);
    return 0;
}

int main(int argc, char **argv) {
    long iters = argc > 1 ? atol(argv[1]) : 20000;
    int samples = argc > 2 ? atoi(argv[2]) : 15;
    if (iters <= 0 || samples <= 0 || samples > 1000)
        return 2;
    uint64_t *s = calloc((size_t)samples, sizeof *s);
    if (!s)
        return 3;
    mkdir("statbench.d", 0755);
    int fd = open("statbench.d/file", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0 || write(fd, "hello\n", 6) != 6)
        return 4;
    close(fd);
    int bad = 0;
    bad |= run("statx_file", do_statx, "statbench.d/file", 0, iters, samples, s);
    bad |= run("statx_dir", do_statx, "statbench.d", 0, iters, samples, s);
    bad |= run("statx_enoent", do_statx, "statbench.d/nope", 1, iters, samples, s);
    bad |= run("fstatat_file", do_fstatat, "statbench.d/file", 0, iters, samples, s);
    unlink("statbench.d/file");
    rmdir("statbench.d");
    fflush(stdout);
    return bad ? 5 : 0;
}
