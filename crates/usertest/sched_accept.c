/* Guest acceptance: general scheduling and concurrency beyond serialized vfork.
 * Each check fails (non-zero exit) if children only run serialized to completion. */
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int fail(int code, const char *msg) {
    fprintf(stderr, "sched_accept: FAIL %d: %s\n", code, msg);
    return code;
}

/* 1. Two children alive at once: ping-pong over two pipes needs both running. */
static int ping_pong(void) {
    int a[2], b[2];
    if (pipe(a) || pipe(b)) return fail(10, "pipe");
    pid_t c1 = fork();
    if (c1 < 0) return fail(11, "fork c1");
    if (c1 == 0) {
        close(a[0]); close(b[1]);
        for (char i = 0; i < 50; i++) {
            char r;
            if (write(a[1], &i, 1) != 1) _exit(2);
            if (read(b[0], &r, 1) != 1 || r != (char)(i + 1)) _exit(3);
        }
        _exit(0);
    }
    pid_t c2 = fork();
    if (c2 < 0) return fail(12, "fork c2");
    if (c2 == 0) {
        close(a[1]); close(b[0]);
        for (int i = 0; i < 50; i++) {
            char r;
            if (read(a[0], &r, 1) != 1) _exit(4);
            r++;
            if (write(b[1], &r, 1) != 1) _exit(5);
        }
        _exit(0);
    }
    close(a[0]); close(a[1]); close(b[0]); close(b[1]);
    int s1, s2;
    if (waitpid(c1, &s1, 0) != c1 || waitpid(c2, &s2, 0) != c2) return fail(13, "waitpid");
    if (!WIFEXITED(s1) || WEXITSTATUS(s1) || !WIFEXITED(s2) || WEXITSTATUS(s2))
        return fail(14, "ping-pong child status");
    return 0;
}

/* 2. Parent keeps running while child is alive: streaming pipe larger than buffer. */
static int streaming(void) {
    int p[2];
    if (pipe(p)) return fail(20, "pipe");
    pid_t c = fork();
    if (c < 0) return fail(21, "fork");
    if (c == 0) {
        close(p[0]);
        static char buf[4096];
        memset(buf, 'x', sizeof buf);
        for (int i = 0; i < 64; i++) /* 256 KiB > 64 KiB pipe capacity */
            if (write(p[1], buf, sizeof buf) != (ssize_t)sizeof buf) _exit(2);
        _exit(0);
    }
    close(p[1]);
    long total = 0;
    char buf[4096];
    ssize_t n;
    while ((n = read(p[0], buf, sizeof buf)) > 0) total += n;
    close(p[0]);
    int s;
    if (waitpid(c, &s, 0) != c || !WIFEXITED(s) || WEXITSTATUS(s)) return fail(22, "child status");
    return total == 64 * 4096 ? 0 : fail(23, "short stream");
}

/* 3. Timer preemption: a busy-looping child must not starve the parent, and
 * the parent can kill it while it is still running. */
static int preemption(void) {
    pid_t c = fork();
    if (c < 0) return fail(30, "fork");
    if (c == 0) for (;;) __asm__ volatile("" ::: "memory");
    struct timespec ts = {0, 20 * 1000 * 1000};
    nanosleep(&ts, NULL);
    int s;
    if (waitpid(c, &s, WNOHANG) != 0) return fail(31, "spinning child exited early");
    if (kill(c, SIGKILL)) return fail(32, "kill");
    if (waitpid(c, &s, 0) != c || !WIFSIGNALED(s) || WTERMSIG(s) != SIGKILL)
        return fail(33, "killed child status");
    return 0;
}

/* 4. Many concurrent children reaped in any order. */
static int fan_out(void) {
    enum { N = 8 };
    int p[2];
    if (pipe(p)) return fail(40, "pipe");
    for (int i = 0; i < N; i++) {
        pid_t c = fork();
        if (c < 0) return fail(41, "fork");
        if (c == 0) {
            char g;
            close(p[1]);
            /* Block until the parent closes the gate: all N must coexist. */
            _exit(read(p[0], &g, 1) == 0 ? 10 + i : 1);
        }
    }
    close(p[0]);
    close(p[1]);
    unsigned seen = 0;
    for (int i = 0; i < N; i++) {
        int s;
        if (wait(&s) < 0 || !WIFEXITED(s) || WEXITSTATUS(s) < 10) return fail(42, "child status");
        seen |= 1u << (WEXITSTATUS(s) - 10);
    }
    return seen == (1u << N) - 1 ? 0 : fail(43, "missing child");
}

int main(void) {
    int rc;
    if ((rc = ping_pong()) || (rc = streaming()) || (rc = fan_out()) || (rc = preemption())) return rc;
    puts("sched_accept: ok");
    return 0;
}
