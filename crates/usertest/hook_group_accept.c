/* Run under workload-init. The peer is live and blocked when the target
 * group is killed. The grandchild is adopted by init, not this caller. */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { perror(#x); return 1; } } while (0)

int main(void) {
    int ready[2], release[2], status;
    CHECK(pipe(ready) == 0 && pipe(release) == 0);
    pid_t peer = fork();
    if (!peer) {
        char c = 'P';
        CHECK(setpgid(0, 0) == 0 && write(ready[1], &c, 1) == 1);
        CHECK(read(release[0], &c, 1) == 1 && c == 'R');
        _exit(42);
    }
    char c;
    CHECK(peer > 0 && read(ready[0], &c, 1) == 1 && c == 'P');
    pid_t leader = fork();
    if (!leader) {
        CHECK(setpgid(0, 0) == 0);
        pid_t kid = fork();
        if (!kid) {
            kid = getpid();
            CHECK(write(ready[1], &kid, sizeof kid) == sizeof kid);
            for (;;) pause();
        }
        CHECK(kid > 0);
        for (;;) pause();
    }
    pid_t kid;
    CHECK(leader > 0 && read(ready[0], &kid, sizeof kid) == sizeof kid);
    CHECK(kill(kid, 0) == 0 && kill(-leader, SIGKILL) == 0);
    CHECK(waitpid(leader, &status, 0) == leader && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    for (int i = 0; i < 200 && kill(kid, 0) == 0; ++i) usleep(10000);
    CHECK(kill(kid, 0) == -1 && errno == ESRCH);
    CHECK(write(release[1], "R", 1) == 1);
    CHECK(waitpid(peer, &status, 0) == peer && WIFEXITED(status) && WEXITSTATUS(status) == 42);
    puts("hook groups: descendant reaped, independent peer completed");
    return 0;
}
