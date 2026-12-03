/* Guest acceptance: a session root exiting with live descendants.
 *
 * Like init exiting in a Linux pid namespace (zap_pid_ns_processes), the
 * session root's exit must kill every task still in the session, including
 * ones blocked forever, and free their address spaces. The kernel asserts
 * after each workload that no shared-frame reference survives teardown
 * (crates/kernel/src/lib.rs), which fails if any survivor's PML4 leaks.
 *
 * Survivors left behind: a FUTEX_WAIT sleeper on a MAP_SHARED word (the LTP
 * futex_wake_shared shape), a pause() sleeper, a pipe reader with the write
 * end held open by itself, and a grandchild (reparented orphan). On host
 * Linux, run under `unshare -Upf --mount-proc` to get the same semantics. */
#include <linux/futex.h>
#include <signal.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void park_futex(int *w) {
    for (;;) syscall(SYS_futex, w, FUTEX_WAIT, 0, NULL, NULL, 0);
}

int main(void) {
    int *w = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (w == MAP_FAILED) return 1;
    *w = 0;
    int ready[2];
    if (pipe(ready) != 0) return 2;

    pid_t a = fork();
    if (a < 0) return 3;
    if (a == 0) {
        (void)!write(ready[1], "a", 1);
        park_futex(w);
    }
    pid_t b = fork();
    if (b < 0) return 4;
    if (b == 0) {
        (void)!write(ready[1], "b", 1);
        for (;;) pause();
    }
    pid_t c = fork();
    if (c < 0) return 5;
    if (c == 0) {
        int p[2];
        if (pipe(p) != 0) _exit(1);
        (void)!write(ready[1], "c", 1);
        char x;
        for (;;) (void)!read(p[0], &x, 1);
    }
    pid_t d = fork();
    if (d < 0) return 6;
    if (d == 0) {
        /* Middle process exits at once: the grandchild is an orphan. */
        if (fork() == 0) {
            (void)!write(ready[1], "d", 1);
            park_futex(w);
        }
        _exit(0);
    }
    char buf[4];
    size_t got = 0;
    while (got < 4) {
        ssize_t n = read(ready[0], buf, 4 - got);
        if (n <= 0) return 7;
        got += (size_t)n;
    }
    int st;
    (void)!waitpid(d, &st, 0);
    printf("orphan_teardown: 4 survivors parked, root exiting\n");
    fflush(stdout);
    return 0;
}
