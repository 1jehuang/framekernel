/* Standalone Linux characterization. Run in a writable directory on the filesystem to test. */
#define _GNU_SOURCE
#include <err.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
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

static void transfer(int src, int dst, off_t pos, bool shared_input) {
    for (int i = 0; i < per_writer; ++i) {
        off_t next = pos + (off_t)sizeof(record);
        ssize_t n = copy_file_range(src, shared_input ? NULL : &pos,
                                    dst, shared_input ? &pos : NULL, sizeof(record), 0);
        if (n < 0) err(1, "copy_file_range");
        if (n != sizeof(record) || pos != next)
            errx(1, "incomplete transfer at %s offset %jd",
                 shared_input ? "destination" : "source", (intmax_t)pos);
    }
}

static off_t offset(int fd) {
    off_t pos = lseek(fd, 0, SEEK_CUR);
    if (pos < 0) err(1, "lseek");
    return pos;
}

int main(int argc, char **argv) {
    bool shared_input = argc == 2 && strcmp(argv[1], "--shared-input") == 0;
    if (argc != 1 && !shared_input) errx(1, "usage: %s [--shared-input]", argv[0]);
    int src = scratch(), dst = scratch(), gate[2];
    for (uint32_t id = 0; id < total; ++id) {
        record r = {id, ~id};
        send_exact(src, r, sizeof r);
    }
    if (shared_input && lseek(src, 0, SEEK_SET) < 0) err(1, "rewind source");
    int shared_fd = shared_input ? src : dst;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, gate) < 0) err(1, "socketpair");
    pid_t pid = fork();
    if (pid < 0) err(1, "fork");
    char token = 1;
    off_t child_pos;
    if (!pid) {
        close(gate[0]);
        send_exact(gate[1], &token, 1); /* ready */
        receive(gate[1], &token, 1);
        transfer(src, dst, per_writer * sizeof(record), shared_input);
        receive(gate[1], &token, 1); /* parent has finished copying */
        child_pos = offset(shared_fd);
        send_exact(gate[1], &child_pos, sizeof child_pos);
        _exit(0);
    }
    close(gate[1]);
    receive(gate[0], &token, 1);
    send_exact(gate[0], &token, 1);
    transfer(src, dst, 0, shared_input);
    send_exact(gate[0], &token, 1);
    receive(gate[0], &child_pos, sizeof child_pos);
    int status;
    if (waitpid(pid, &status, 0) < 0) err(1, "waitpid");
    if (!WIFEXITED(status) || WEXITSTATUS(status)) errx(1, "child failed");
    off_t parent_pos = offset(shared_fd);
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
    printf("size=%jd valid=%u unique=%u missing=%u torn=%u %sparent_offset=%jd %schild_offset=%jd\n",
           (intmax_t)st.st_size, valid, unique, total - unique, torn,
           shared_input ? "source_" : "", (intmax_t)parent_pos,
           shared_input ? "source_" : "", (intmax_t)child_pos);
    return 0;
}
