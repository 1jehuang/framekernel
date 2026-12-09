#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

/* The two O_PATH walks bubblewrap performs on opposite sides of clone.
 * No privileged writes or namespace changes are needed for this oracle. */
static int check(int ok, const char *what) {
    if (!ok) fprintf(stderr, "proc task directory: %s (errno=%d)\n", what, errno);
    return ok;
}

int main(void) {
    int proc = open("/proc", O_PATH | O_DIRECTORY), gate[2];
    if (!check(proc >= 0 && pipe(gate) == 0, "setup")) return 1;
    int me = openat(proc, "self", O_PATH | O_DIRECTORY);
    char path[64];
    snprintf(path, sizeof(path), "%d", (int)getpid());
    int by_pid = openat(proc, path, O_PATH | O_DIRECTORY);
    struct stat a, b;
    if (!check(me >= 0 && by_pid >= 0 && !fstat(me, &a) && !fstat(by_pid, &b) &&
               S_ISDIR(a.st_mode) && a.st_dev == b.st_dev && a.st_ino == b.st_ino,
               "self and numeric task identity")) return 1;
    snprintf(path, sizeof(path), "0%d", (int)getpid());
    if (!check(openat(proc, path, O_PATH) == -1 && errno == ENOENT, "zero-prefixed pid")) return 1;
    snprintf(path, sizeof(path), "+%d", (int)getpid());
    if (!check(openat(proc, path, O_PATH) == -1 && errno == ENOENT, "signed pid")) return 1;
    /* Linux follows thread-self to a distinct thread inode. An implementation
     * without thread directory handles may fail closed, never alias self. */
    int thread = openat(proc, "thread-self", O_PATH | O_DIRECTORY);
    if (!check(thread < 0 ? errno == ENOENT : (!fstat(thread, &b) && S_ISDIR(b.st_mode) &&
               (a.st_dev != b.st_dev || a.st_ino != b.st_ino)), "thread-self must not alias self")) return 1;
    if (thread >= 0) close(thread);
    int map = openat(me, "uid_map", O_RDONLY);
    if (!check(map >= 0, "own uid_map relative to task fd")) return 1;
    close(map);
    pid_t child = fork();
    if (!check(child >= 0, "fork")) return 1;
    if (!child) {
        char c;
        close(gate[1]);
        _exit(read(gate[0], &c, 1) != 0);
    }
    close(gate[0]);
    snprintf(path, sizeof(path), "%d/ns", (int)child);
    int ns = openat(proc, path, O_PATH);
    int ok = check(ns >= 0 && !fstat(ns, &b) && S_ISDIR(b.st_mode), "live child ns directory");
    if (ok) ok = check(openat(ns, "not_a_namespace", O_RDONLY) == -1 && errno == ENOENT,
                       "unknown namespace rejected");
    close(gate[1]);
    int status;
    if (!check(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status),
               "reap child")) return 1;
    return !(ok && check(openat(proc, path, O_PATH) == -1 && errno == ENOENT, "reaped child rejected"));
}
