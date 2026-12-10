#define _GNU_SOURCE
/* dup and fork share one regular-file offset, without O_APPEND. */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sendfile.h>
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

static int copy_half(int src, int out, unsigned half) {
    off_t from = half * (TOTAL / 2), to = from;
    for (unsigned i = 0; i < COUNT; i++) {
        CHECK(copy_file_range(src, &from, out, &to, RECORD, 0) == RECORD);
        CHECK(from == (off_t)(half * (TOTAL / 2) + (i + 1) * RECORD) && to == from);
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
    char dest[] = "/tmp/rk-transfer-XXXXXX";
    int out = mkstemp(dest);
    CHECK(out >= 0 && unlink(dest) == 0);
    int out_alias = dup(out);
    CHECK(out_alias >= 0 && lseek(alias, -3, SEEK_END) == TOTAL - 3);
    off_t dst_pos = 4;
    CHECK(copy_file_range(fd, NULL, out, &dst_pos, 9, 0) == 3);
    CHECK(dst_pos == 7 && lseek(alias, 0, SEEK_CUR) == TOTAL);
    CHECK(lseek(out_alias, 0, SEEK_CUR) == 0);
    CHECK(copy_file_range(alias, NULL, out_alias, &dst_pos, 9, 0) == 0 && dst_pos == 7);
    CHECK(lseek(alias, 17, SEEK_SET) == 17);
    off_t src_pos = TOTAL - 3;
    CHECK(sendfile(out_alias, fd, &src_pos, 9) == 3 && src_pos == TOTAL);
    CHECK(sendfile(out_alias, fd, &src_pos, 9) == 0 && src_pos == TOTAL);
    CHECK(lseek(out, 0, SEEK_CUR) == 3 && lseek(fd, 0, SEEK_CUR) == 17);
    unsigned char got[7];
    CHECK(pread(out, got, sizeof got, 0) == sizeof got);
    CHECK(!memcmp(got, bytes + TOTAL - 3, 3) && got[3] == 0 && !memcmp(got + 4, got, 3));
    /* Append the final two source bytes via the shared destination cursor. */
    CHECK(lseek(out_alias, 0, SEEK_END) == 7);
    src_pos = TOTAL - 2;
    CHECK(copy_file_range(fd, &src_pos, out, NULL, 9, 0) == 2 && src_pos == TOTAL);
    CHECK(lseek(out_alias, 0, SEEK_CUR) == 9 && lseek(alias, 0, SEEK_CUR) == 17);
    CHECK(copy_file_range(alias, &src_pos, out_alias, NULL, 9, 0) == 0 && src_pos == TOTAL);
    CHECK(lseek(out, 0, SEEK_CUR) == 9 && lseek(fd, 0, SEEK_CUR) == 17);
    unsigned char appended[10];
    CHECK(pread(out, appended, sizeof appended, 0) == 9);
    CHECK(!memcmp(appended, got, sizeof got) && !memcmp(appended + sizeof got, bytes + TOTAL - 2, 2));
    /* Both descriptors share f_pos: only the implicit destination moves it. */
    CHECK(lseek(out_alias, 0, SEEK_END) == 9);
    src_pos = 2;
    CHECK(copy_file_range(out, &src_pos, out_alias, NULL, 4, 0) == 4);
    CHECK(src_pos == 6);
    CHECK(lseek(out, 0, SEEK_CUR) == 13 && lseek(out_alias, 0, SEEK_CUR) == 13);
    unsigned char same_inode[14];
    CHECK(pread(out, same_inode, sizeof same_inode, 0) == 13);
    CHECK(!memcmp(same_inode, appended, 9) && !memcmp(same_inode + 9, appended + 2, 4));
    /* Refused overlapping copy must leave both offset forms and data intact. */
    CHECK(lseek(out_alias, 4, SEEK_SET) == 4);
    src_pos = 2;
    errno = 0;
    CHECK(copy_file_range(out, &src_pos, out_alias, NULL, 4, 0) == -1 && errno == EINVAL);
    CHECK(src_pos == 2 && lseek(out, 0, SEEK_CUR) == 4 && lseek(out_alias, 0, SEEK_CUR) == 4);
    /* Both implicit positions name one open description; rejection must
       neither deadlock trying to lock it twice nor advance the cursor. */
    errno = 0;
    CHECK(copy_file_range(out, NULL, out_alias, NULL, 4, 0) == -1 && errno == EINVAL);
    CHECK(lseek(out, 0, SEEK_CUR) == 4 && lseek(out_alias, 0, SEEK_CUR) == 4);
    unsigned char after_refusal[14];
    CHECK(pread(out, after_refusal, sizeof after_refusal, 0) == 13);
    CHECK(!memcmp(after_refusal, same_inode, 13));
    CHECK(ftruncate(out, 0) == 0 && lseek(out, 0, SEEK_SET) == 0);
    CHECK(pipe(gate) == 0);
    child = fork();
    CHECK(child >= 0);
    if (!child) {
        close(gate[1]);
        _exit(read(gate[0], &token, 1) == 1 ? copy_half(alias, out_alias, 1) : 2);
    }
    close(gate[0]);
    CHECK(write(gate[1], "x", 1) == 1);
    close(gate[1]);
    CHECK(copy_half(fd, out, 0) == 0);
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(fstat(out, &st) == 0 && st.st_size == TOTAL);
    CHECK(lseek(out_alias, 0, SEEK_CUR) == 0 && lseek(alias, 0, SEEK_CUR) == 17);
    unsigned char copied[TOTAL];
    CHECK(pread(out, copied, TOTAL, 0) == TOTAL && !memcmp(bytes, copied, TOTAL));
    /* A pipe has no destination cursor. A short send advances only the
       selected source position, and EOF contributes no stream bytes. */
    int stream[2];
    CHECK(pipe(stream) == 0);
    src_pos = TOTAL - 2;
    CHECK(sendfile(stream[1], fd, &src_pos, 9) == 2 && src_pos == TOTAL);
    CHECK(lseek(alias, 0, SEEK_CUR) == 17);
    unsigned char piped[5];
    CHECK(read(stream[0], piped, 2) == 2);
    CHECK(lseek(alias, -3, SEEK_END) == TOTAL - 3);
    CHECK(sendfile(stream[1], fd, NULL, 9) == 3);
    CHECK(read(stream[0], piped + 2, 3) == 3);
    CHECK(sendfile(stream[1], fd, NULL, 9) == 0);
    CHECK(lseek(alias, 0, SEEK_CUR) == TOTAL && close(stream[1]) == 0);
    unsigned char extra;
    CHECK(read(stream[0], &extra, 1) == 0 && close(stream[0]) == 0);
    CHECK(!memcmp(piped, bytes + TOTAL - 2, 2) && !memcmp(piped + 2, bytes + TOTAL - 3, 3));
    puts("sendfile pipe: explicit and implicit short copies, exact payload and EOF");
    puts("positioned fork copy: 512 transfers, 4096 exact bytes, shared cursors unchanged");
    CHECK(close(out_alias) == 0 && close(out) == 0);
    puts("short transfers: aliases advanced by 3, explicit offsets and EOF verified");
    puts("shared fd cursor: 512 ordered write/writev records, size and both offsets = 4096");
    return 0;
}
