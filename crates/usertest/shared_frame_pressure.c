/* Regression for e58a47c. Pass distinct immutable files from the staged
 * toolchain, e.g. the two LLVM DSOs and librustc_driver. Hold their mappings
 * throughout the writable test: dropping cache owners cannot free these PTEs.
 * Use fresh writable output and receipt paths as argv[1] and argv[2]. */
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define PAGE 4096u
#define CACHE_PAGES 98304u
#define OUTPUT_PAGES 1024u
#define CHECK(x) do { if (!(x)) { perror(#x); return 1; } } while (0)

int main(int argc, char **argv) {
    size_t pages = 0;
    uint32_t sum = 0;
    for (int i = 3; i < argc && pages <= CACHE_PAGES; ++i) {
        int fd = open(argv[i], O_RDONLY);
        struct stat st;
        CHECK(fd >= 0 && fstat(fd, &st) == 0 && st.st_size > 0);
        size_t n = (size_t)st.st_size / PAGE;
        if (n > CACHE_PAGES + 1 - pages) n = CACHE_PAGES + 1 - pages;
        CHECK(n != 0);
        volatile const unsigned char *p = mmap(NULL, n * PAGE, PROT_READ, MAP_PRIVATE, fd, 0);
        CHECK(p != MAP_FAILED && close(fd) == 0);
        for (size_t j = 0; j < n; ++j) sum += p[j * PAGE];
        pages += n;
    }
    if (pages <= CACHE_PAGES) { fprintf(stderr, "insufficient immutable input pages\n"); return 2; }
    int fd = open(argv[1], O_CREAT | O_EXCL | O_RDWR, 0600);
    size_t bytes = OUTPUT_PAGES * PAGE;
    CHECK(fd >= 0 && ftruncate(fd, bytes) == 0);
    volatile unsigned char *w = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    volatile const unsigned char *r = mmap(NULL, bytes, PROT_READ, MAP_SHARED, fd, 0);
    CHECK(w != MAP_FAILED && r != MAP_FAILED);
    for (size_t i = 0; i < OUTPUT_PAGES; ++i) w[i * PAGE] = (unsigned char)(1 + i % 251);
    CHECK(munmap((void *)w, bytes) == 0);
    for (size_t i = 0; i < OUTPUT_PAGES; ++i) {
        if (r[i * PAGE] != 1 + i % 251) { fprintf(stderr, "stale alias at %zu\n", i); return 1; }
    }
    unsigned char last = 0;
    CHECK(pread(fd, &last, 1, bytes - PAGE) == 1 && last == 1 + (OUTPUT_PAGES - 1) % 251);
    CHECK(munmap((void *)r, bytes) == 0 && close(fd) == 0 && unlink(argv[1]) == 0);
    FILE *receipt = fopen(argv[2], "wx");
    CHECK(receipt != NULL);
    CHECK(fprintf(receipt, "pressure: immutable=%zu checksum=%u writable-aliases=%u\n", pages, sum, OUTPUT_PAGES) > 0);
    CHECK(fclose(receipt) == 0);
    printf("pressure: immutable=%zu checksum=%u writable-aliases=%u\n", pages, sum, OUTPUT_PAGES);
    return 0;
}
