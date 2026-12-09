/* An independent tenant must charge new pages, not just reserve addresses. */
#include <stdio.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#define BYTES (4u << 20)
#define WEIGHT "/sys/fs/cgroup/cpu.weight"
static int weight_is(const char *expected) {
    char buf[16];
    int fd = open(WEIGHT, O_RDONLY);
    if (fd < 0) return 0;
    ssize_t n = read(fd, buf, sizeof(buf));
    return close(fd) == 0 && n == (ssize_t)strlen(expected) && !memcmp(buf, expected, n);
}
static long current(void) {
    FILE *f = fopen("/sys/fs/cgroup/memory.current", "r");
    long n = -1;
    if (f) { if (fscanf(f, "%ld", &n) != 1) n = -1; fclose(f); }
    return n;
}
int main(void) {
    /* The kernel-side service previously set 800 in this same domain. A
     * newly launched userspace session must start at the default, not 800
     * or the pressure victim's 40. */
    if (!weight_is("100\n")) return 4;
    int weight_fd = open(WEIGHT, O_WRONLY);
    if (weight_fd < 0 || write(weight_fd, "700\n", 4) != 4 || close(weight_fd)) return 4;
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
    if (!weight_is("700\n")) return 4;
    puts("MEMCG-PEER-WEIGHT new session default 100, configured 700 retained");
    puts("MEMCG-PEER-READBACK 1024 pages charged, validated and released");
    return 0;
}
