/* Run a workload under a real reaping session root. The workload keeps
 * ownership of its direct children. Only orphans are adopted here. */
#include <errno.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    /* Also adopt on Linux when the launcher isn't namespace init. */
    if (prctl(PR_SET_CHILD_SUBREAPER, 1L, 0L, 0L, 0L) < 0) {
        perror("subreaper");
        return 125;
    }
    pid_t main_child = fork();
    if (main_child < 0) { perror("fork"); return 125; }
    if (!main_child) {
        execv(argv[1], argv + 1);
        perror(argv[1]);
        _exit(127);
    }
    for (;;) {
        int status;
        pid_t pid = waitpid(-1, &status, 0);
        if (pid < 0 && errno == EINTR) continue;
        if (pid < 0) { perror("waitpid"); return 125; }
        if (pid != main_child) continue;
        if (WIFEXITED(status)) return WEXITSTATUS(status);
        if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    }
}
