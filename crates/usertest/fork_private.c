/* Guest acceptance: a successful spawn alone cannot distinguish fork from vfork. */
#include <sys/wait.h>
#include <unistd.h>

static volatile unsigned marker = 41;
int main(void) {
    const pid_t child = fork();
    if (child < 0) return 1;
    if (child == 0) {
        marker++;
        _exit(marker == 42 ? 17 : 2);
    }
    int status = -1;
    if (waitpid(child, &status, 0) != child) return 3;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 17) return 4;
    return marker == 41 ? 0 : 5;
}
