/* Opt-in: build and run in a writable directory. The exact-cursor oracle
 * detects lost advances; native Linux is a characterization, not a baseline. */
#define _GNU_SOURCE
#include <err.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

enum { rounds = 512, chunk = 8, expected = 2 * rounds * chunk };

static int seeded(void) {
    char path[] = "reverse-copy-XXXXXX";
    static const char seed[expected] = {1};
    int fd = mkstemp(path);
    if (fd < 0 || unlink(path) < 0) err(1, "scratch file");
    ssize_t n = write(fd, seed, sizeof seed);
    if (n < 0) err(1, "seed");
    if (n != expected) errx(1, "short seed: %zd", n);
    if (lseek(fd, 0, SEEK_SET) < 0) err(1, "rewind");
    return fd;
}

static void copy(int src, int dst) {
    for (int i = 0; i < rounds; ++i) {
        ssize_t n = copy_file_range(src, NULL, dst, NULL, chunk, 0);
        if (n < 0) err(1, "copy_file_range (iteration %d)", i);
        if (n != chunk) errx(1, "iteration %d copied %zd, expected %d", i, n, chunk);
    }
}

/* Both peers announce readiness before either starts copying. */
static void ready(int fd) {
    char token = 1;
    if (write(fd, &token, 1) != 1 || read(fd, &token, 1) != 1)
        errx(1, "start gate failed");
    close(fd);
}

int main(void) {
    int a = seeded(), b = seeded(), gate[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, gate) < 0) err(1, "socketpair");
    pid_t pid = fork();
    if (pid < 0) err(1, "fork");
    alarm(15); /* Independent deadlines: alarm timers are not inherited. */
    if (pid == 0) {
        close(gate[0]);
        ready(gate[1]);
        copy(b, a);
        _exit(0);
    }
    close(gate[1]);
    ready(gate[0]);
    copy(a, b);
    int status;
    if (waitpid(pid, &status, 0) != pid) err(1, "waitpid");
    if (!WIFEXITED(status) || WEXITSTATUS(status)) errx(1, "child status %#x", status);
    off_t pa = lseek(a, 0, SEEK_CUR), pb = lseek(b, 0, SEEK_CUR);
    if (pa < 0 || pb < 0) err(1, "final lseek");
    printf("copies=%d length=%d child_exit=0 cursor_a=%jd cursor_b=%jd expected_each=%d\n",
           2 * rounds, chunk, (intmax_t)pa, (intmax_t)pb, expected);
    return pa == expected && pb == expected ? EXIT_SUCCESS : EXIT_FAILURE;
}
