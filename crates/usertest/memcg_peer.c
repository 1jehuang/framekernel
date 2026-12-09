/* An independent tenant must charge new pages, not just reserve addresses. */
#include <stdio.h>
#include <sys/mman.h>
#define BYTES (4u << 20)
static long current(void) {
    FILE *f = fopen("/sys/fs/cgroup/memory.current", "r");
    long n = -1;
    if (f) { if (fscanf(f, "%ld", &n) != 1) n = -1; fclose(f); }
    return n;
}
int main(void) {
    volatile unsigned char *p = mmap(0, BYTES, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return 1;
    (void)current(); /* warm libc */
    long before = current();
    for (unsigned i = 0; i < BYTES; i += 4096) p[i] = 1 + i / 4096 % 251;
    for (unsigned i = 0; i < BYTES; i += 4096) if (p[i] != 1 + i / 4096 % 251) return 2;
    long peak = current();
    if (munmap((void *)p, BYTES)) return 3;
    long after = current();
    printf("MEMCG-PEER-CURRENT before=%ld peak=%ld after=%ld\n", before, peak, after);
    /* Page-table frames also count and may survive munmap. */
    if (before < 4096 || peak < before + BYTES || after < 4096 || peak - after < BYTES) return 3;
    puts("MEMCG-PEER-READBACK 1024 pages charged, validated and released");
    return 0;
}
