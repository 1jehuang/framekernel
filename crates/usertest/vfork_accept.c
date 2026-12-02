/* Guest acceptance for the serialized vfork subset: vfork/exec/wait exit codes,
 * pipe stdout capture with EOF, posix_spawn, signal termination and ECHILD.
 * Re-executes itself with a mode argument so every exec target is in-image. */
#include <errno.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
static const char *self;

static int child_mode(const char *mode) {
    if (!strcmp(mode, "exit23")) return 23;
    if (!strcmp(mode, "echo")) {
        static const char msg[] = "ping-from-exec";
        return write(1, msg, sizeof msg - 1) == sizeof msg - 1 ? 0 : 9;
    }
    if (!strcmp(mode, "sigterm")) {
        kill(getpid(), SIGTERM);
        return 8; /* must not be reached */
    }
    return 99;
}

static int reap(pid_t pid, int *status) {
    int st = -1;
    pid_t got = waitpid(pid, &st, 0);
    if (got != pid) return -1;
    *status = st;
    return 0;
}

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "vfork_accept: check %d failed\n", n); return n; } } while (0)

int main(int argc, char **argv) {
    self = argv[0];
    if (argc > 1) return child_mode(argv[1]);
    int st;

    /* 1: vfork + _exit propagates the exact exit code. */
    pid_t c = vfork();
    if (c == 0) _exit(7);
    CHECK(1, c > 0 && reap(c, &st) == 0 && WIFEXITED(st) && WEXITSTATUS(st) == 7);

    /* 2: vfork + execve + exit code from the new image. */
    c = vfork();
    if (c == 0) {
        char *a[] = {(char *)self, "exit23", NULL};
        execve(self, a, environ);
        _exit(127);
    }
    CHECK(2, c > 0 && reap(c, &st) == 0 && WIFEXITED(st) && WEXITSTATUS(st) == 23);

    /* 3: failed exec reports to the child, which _exits 127. */
    c = vfork();
    if (c == 0) {
        char *a[] = {"/nonexistent", NULL};
        execve("/nonexistent", a, environ);
        _exit(errno == ENOENT ? 127 : 126);
    }
    CHECK(3, c > 0 && reap(c, &st) == 0 && WIFEXITED(st) && WEXITSTATUS(st) == 127);

    /* 4: stdout redirected into a pipe is captured, then EOF after close. */
    int p[2];
    CHECK(4, pipe(p) == 0);
    c = vfork();
    if (c == 0) {
        dup2(p[1], 1);
        close(p[0]);
        close(p[1]);
        char *a[] = {(char *)self, "echo", NULL};
        execve(self, a, environ);
        _exit(127);
    }
    close(p[1]);
    CHECK(5, c > 0 && reap(c, &st) == 0 && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    char buf[64];
    size_t got = 0;
    for (;;) {
        ssize_t n = read(p[0], buf + got, sizeof buf - got);
        if (n <= 0) { CHECK(6, n == 0); break; }
        got += (size_t)n;
    }
    close(p[0]);
    CHECK(7, got == 14 && !memcmp(buf, "ping-from-exec", 14));

    /* 5: posix_spawn (glibc uses CLONE_VM|CLONE_VFORK) round trip. */
    char *sa[] = {(char *)self, "exit23", NULL};
    pid_t sp;
    CHECK(8, posix_spawn(&sp, self, NULL, NULL, sa, environ) == 0);
    CHECK(9, reap(sp, &st) == 0 && WIFEXITED(st) && WEXITSTATUS(st) == 23);

    /* 6: a child killed by a default-action signal reports WIFSIGNALED. */
    c = vfork();
    if (c == 0) {
        char *a[] = {(char *)self, "sigterm", NULL};
        execve(self, a, environ);
        _exit(127);
    }
    CHECK(10, c > 0 && reap(c, &st) == 0 && WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM);

    /* 7: no children left: wait reports ECHILD. */
    errno = 0;
    CHECK(11, waitpid(-1, &st, 0) == -1 && errno == ECHILD);

    puts("vfork_accept: all checks passed");
    return 0;
}
