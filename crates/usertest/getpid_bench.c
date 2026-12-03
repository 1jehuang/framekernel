// Raw syscall round-trip microbench (KPTI/PCID A/B): SAMPLES samples of ITERS
// back-to-back `syscall` getpid (inline asm, no libc caching), timed with
// rdtscp. Prints one `[getpid-bench] sample=K cyc_per_call=X` per sample and a
// `[getpid-bench] summary ...` line with the median/min/max. The same static
// binary runs on Linux for a baseline. usage: getpid_bench [iters] [samples]
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static inline uint64_t tsc(void) {
    uint32_t lo, hi, aux;
    __asm__ volatile("rdtscp" : "=a"(lo), "=d"(hi), "=c"(aux)::"memory");
    return ((uint64_t)hi << 32) | lo;
}

static inline long raw_getpid(void) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(39L) : "rcx", "r11", "memory");
    return r;
}

static int cmp(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

int main(int argc, char **argv) {
    long iters = argc > 1 ? atol(argv[1]) : 200000;
    int samples = argc > 2 ? atoi(argv[2]) : 15;
    if (iters <= 0 || samples <= 0 || samples > 1000)
        return 2;
    uint64_t *s = calloc((size_t)samples, sizeof *s);
    if (!s)
        return 3;
    long pid = raw_getpid();
    for (long i = 0; i < 1000; i++)
        raw_getpid(); // warm TLB/caches
    for (int k = 0; k < samples; k++) {
        uint64_t t0 = tsc();
        for (long i = 0; i < iters; i++)
            if (raw_getpid() != pid)
                return 4;
        s[k] = (tsc() - t0) / (uint64_t)iters;
        printf("[getpid-bench] sample=%d cyc_per_call=%llu\n", k, (unsigned long long)s[k]);
    }
    qsort(s, (size_t)samples, sizeof *s, cmp);
    printf("[getpid-bench] summary n=%d iters=%ld med=%llu min=%llu max=%llu cyc_per_call\n", samples,
           iters, (unsigned long long)s[samples / 2], (unsigned long long)s[0],
           (unsigned long long)s[samples - 1]);
    fflush(stdout);
    return 0;
}
