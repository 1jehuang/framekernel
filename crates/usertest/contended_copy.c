/* Standalone Linux characterization. Run in a writable directory on the filesystem to test. */
#define _GNU_SOURCE
#include <err.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

enum { per_writer = 4096, total = 2 * per_writer };
typedef uint32_t record[2];
_Static_assert(sizeof(record) == 8, "record size");

static int scratch(void) {
    char name[] = "contended-copy-XXXXXX";
    int fd = mkstemp(name);
    if (fd < 0 || unlink(name) < 0) err(1, "scratch file");
    return fd;
}

static void send_exact(int fd, const void *p, size_t n) {
    ssize_t count = write(fd, p, n);
    if (count < 0) err(1, "write");
    if ((size_t)count != n) errx(1, "short write");
}

static void receive(int fd, void *p, size_t n) {
    unsigned char *out = p;
    while (n) {
        ssize_t count = read(fd, out, n);
        if (count < 0) err(1, "read gate");
        if (!count) errx(1, "peer disconnected");
        out += count;
        n -= (size_t)count;
    }
}

enum mode { shared_output, shared_input, both_implicit, sendfile_positioned, sendfile_implicit };
struct positions { off_t src, dst; };

static void transfer(int src, int dst, off_t pos, enum mode mode) {
    for (int i = 0; i < per_writer; ++i) {
        off_t next = pos + (off_t)sizeof(record);
        bool use_sendfile = mode == sendfile_positioned || mode == sendfile_implicit;
        ssize_t n = use_sendfile
            ? sendfile(dst, src, mode == sendfile_positioned ? &pos : NULL, sizeof(record))
            : copy_file_range(src, mode == shared_output ? &pos : NULL,
                                    dst, mode == shared_input ? &pos : NULL, sizeof(record), 0);
        if (n < 0) err(1, use_sendfile ? "sendfile" : "copy_file_range");
        if (n != sizeof(record) || (mode != both_implicit && mode != sendfile_implicit && pos != next))
            errx(1, "incomplete transfer at iteration %d", i);
    }
}

static off_t offset(int fd) {
    off_t pos = lseek(fd, 0, SEEK_CUR);
    if (pos < 0) err(1, "lseek");
    return pos;
}

int main(int argc, char **argv) {
    bool strict = argc > 1 && strcmp(argv[argc - 1], "--strict") == 0;
    if (strict) --argc;
    enum mode mode = shared_output;
    if (argc == 2 && strcmp(argv[1], "--shared-input") == 0) mode = shared_input;
    else if (argc == 2 && strcmp(argv[1], "--both-implicit") == 0) mode = both_implicit;
    else if (argc == 2 && strcmp(argv[1], "--sendfile-positioned") == 0) mode = sendfile_positioned;
    else if (argc == 2 && strcmp(argv[1], "--sendfile-implicit") == 0) mode = sendfile_implicit;
    else if (argc != 1) errx(1, "usage: %s [--shared-input|--both-implicit|--sendfile-positioned|--sendfile-implicit] [--strict]", argv[0]);
    int src = scratch(), dst = scratch(), gate[2];
    for (uint32_t id = 0; id < total; ++id) {
        record r = {id, ~id};
        send_exact(src, r, sizeof r);
    }
    bool explicit_src = mode == shared_output || mode == sendfile_positioned;
    /* Distinguish an untouched explicit source cursor from the final offset. */
    off_t start = explicit_src ? 7 : 0;
    if (lseek(src, start, SEEK_SET) != start) err(1, "set source position");
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, gate) < 0) err(1, "socketpair");
    pid_t pid = fork();
    if (pid < 0) err(1, "fork");
    char token = 1;
    struct positions child_pos;
    if (!pid) {
        close(gate[0]);
        send_exact(gate[1], &token, 1); /* ready */
        receive(gate[1], &token, 1);
        transfer(src, dst, per_writer * sizeof(record), mode);
        receive(gate[1], &token, 1); /* parent has finished copying */
        child_pos = (struct positions){offset(src), offset(dst)};
        send_exact(gate[1], &child_pos, sizeof child_pos);
        _exit(0);
    }
    close(gate[1]);
    receive(gate[0], &token, 1);
    send_exact(gate[0], &token, 1);
    transfer(src, dst, 0, mode);
    send_exact(gate[0], &token, 1);
    receive(gate[0], &child_pos, sizeof child_pos);
    int status;
    if (waitpid(pid, &status, 0) < 0) err(1, "waitpid");
    if (!WIFEXITED(status) || WEXITSTATUS(status)) errx(1, "child failed");
    struct positions parent_pos = {offset(src), offset(dst)};
    struct stat st;
    if (fstat(dst, &st) < 0) err(1, "fstat");
    unsigned char seen[total] = {0};
    unsigned unique = 0, valid = 0, torn = 0;
    for (off_t pos = 0; pos < st.st_size; pos += (off_t)sizeof(record)) {
        record r;
        ssize_t n = pread(dst, r, sizeof r, pos);
        if (n < 0) err(1, "pread");
        if (n != sizeof r || r[0] >= total || r[1] != ~r[0]) {
            ++torn;
        } else {
            ++valid;
            if (!seen[r[0]]) ++unique;
            seen[r[0]] = 1;
        }
    }
    printf("size=%jd valid=%u unique=%u missing=%u torn=%u",
           (intmax_t)st.st_size, valid, unique, total - unique, torn);
    if (mode != shared_output)
        printf(" source_parent_offset=%jd source_child_offset=%jd",
               (intmax_t)parent_pos.src, (intmax_t)child_pos.src);
    if (mode != shared_input) {
        const char *prefix = mode != shared_output ? "destination_" : "";
        printf(" %sparent_offset=%jd %schild_offset=%jd", prefix, (intmax_t)parent_pos.dst,
               prefix, (intmax_t)child_pos.dst);
    }
    putchar('\n');
    if (strict) {
        off_t bytes = (off_t)total * sizeof(record);
        off_t src_end = explicit_src ? start : bytes;
        off_t dst_end = mode == shared_input ? 0 : bytes;
        if (st.st_size != bytes || valid != total || unique != total || torn ||
            parent_pos.src != src_end || child_pos.src != src_end ||
            parent_pos.dst != dst_end || child_pos.dst != dst_end)
            errx(1, "strict transfer check failed: expected source=%jd destination=%jd",
                 (intmax_t)src_end, (intmax_t)dst_end);
    }
    return 0;
}
