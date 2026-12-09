/* dup and fork share one regular-file offset, without O_APPEND. */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(test) do { if (!(test)) { fprintf(stderr, "shared cursor: failed at line %d: %s\n", __LINE__, #test); return 1; } } while (0)
enum { COUNT = 256, RECORD = 8, TOTAL = 2 * COUNT * RECORD };

static void encode(unsigned char *r, unsigned w, unsigned i) {
    for (unsigned j = 0; j < RECORD; j++)
        r[j] = (unsigned char)(i * (2 * j + 1) + w * 101 + j);
    r[0] = w;
    r[1] = i;
}

static int emit(int fd, unsigned w) {
    for (unsigned i = 0; i < COUNT; i++) {
        unsigned char r[RECORD];
        encode(r, w, i);
        struct iovec vec[] = {{r, 3}, {r + 3, RECORD - 3}};
        CHECK(((i ^ w) & 1 ? writev(fd, vec, 2) : write(fd, r, RECORD)) == RECORD);
    }
    return 0;
}

int main(void) {
    char path[] = "/tmp/rk-shared-fd-XXXXXX", token;
    int fd = mkstemp(path), gate[2];
    CHECK(fd >= 0 && unlink(path) == 0);
    int alias = dup(fd);
    CHECK(alias >= 0 && pipe(gate) == 0);
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        close(alias);
        close(gate[1]);
        _exit(read(gate[0], &token, 1) == 1 ? emit(fd, 1) : 2);
    }
    close(gate[0]);
    CHECK(write(gate[1], "x", 1) == 1);
    close(gate[1]);
    CHECK(emit(alias, 0) == 0);
    int status;
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    struct stat st;
    CHECK(fstat(fd, &st) == 0 && st.st_size == TOTAL);
    CHECK(lseek(alias, 0, SEEK_CUR) == TOTAL && lseek(fd, 0, SEEK_CUR) == TOTAL);
    unsigned char bytes[TOTAL];
    CHECK(pread(fd, bytes, TOTAL, 0) == TOTAL);
    unsigned next[2] = {0, 0};
    for (unsigned pos = 0; pos < TOTAL; pos += RECORD) {
        unsigned w = bytes[pos];
        unsigned char expected[RECORD];
        CHECK(w < 2 && next[w] < COUNT);
        encode(expected, w, next[w]++);
        CHECK(memcmp(expected, bytes + pos, RECORD) == 0);
    }
    CHECK(next[0] == COUNT && next[1] == COUNT);
    puts("shared fd cursor: 512 ordered write/writev records, size and both offsets = 4096");
    return 0;
}
