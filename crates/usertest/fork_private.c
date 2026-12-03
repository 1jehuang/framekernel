/* Guest acceptance: a successful spawn alone cannot distinguish fork from vfork.
 * Also the fork copy-on-write isolation contract (P2.4): user writes, kernel
 * usercopy writes (read() into a CoW page), writes after mprotect RO->RW and
 * grandchild forks never leak between parent and child. */
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile unsigned marker = 41;
static char buf[8192] __attribute__((aligned(4096))) = "parent-bytes";

static int wait_code(pid_t c) {
    int status = -1;
    if (waitpid(c, &status, 0) != c || !WIFEXITED(status)) return -1;
    return WEXITSTATUS(status);
}

int main(void) {
    const pid_t child = fork();
    if (child < 0) return 1;
    if (child == 0) {
        marker++;
        _exit(marker == 42 ? 17 : 2);
    }
    if (wait_code(child) != 17) return 4;
    if (marker != 41) return 5;
    buf[100] = 1; /* resident and dirty before the forks below */

    /* Kernel write (read()) into a CoW page in the child. */
    int p[2];
    if (pipe(p) != 0) return 6;
    pid_t c = fork();
    if (c < 0) return 7;
    if (c == 0) {
        if (read(p[0], buf, 11) != 11) _exit(2);
        _exit(memcmp(buf, "child-bytes", 11) == 0 ? 0 : 3);
    }
    if (write(p[1], "child-bytes", 11) != 11) return 8;
    if (wait_code(c) != 0) return 9;
    if (strcmp(buf, "parent-bytes") != 0) return 10;

    /* Parent writes after fork are invisible to the child. */
    int q[2];
    if (pipe(q) != 0) return 11;
    c = fork();
    if (c < 0) return 12;
    if (c == 0) {
        char go;
        if (read(q[0], &go, 1) != 1) _exit(2);
        _exit(strcmp(buf, "parent-bytes") == 0 ? 0 : 3);
    }
    memcpy(buf, "PARENT-NEW!!", 12);
    if (write(q[1], "g", 1) != 1) return 13;
    if (wait_code(c) != 0) return 14;

    /* mprotect RO then RW on a CoW page, then a write, plus a grandchild. */
    c = fork();
    if (c < 0) return 15;
    if (c == 0) {
        if (mprotect(buf, 4096, PROT_READ) != 0) _exit(2);
        if (mprotect(buf, 4096, PROT_READ | PROT_WRITE) != 0) _exit(3);
        buf[0] = 'c';
        pid_t g = fork();
        if (g < 0) _exit(4);
        if (g == 0) {
            buf[1] = 'g';
            _exit(buf[0] == 'c' ? 0 : 5);
        }
        if (wait_code(g) != 0) _exit(6);
        _exit(buf[1] == 'A' ? 0 : 7);
    }
    if (wait_code(c) != 0) return 16;
    return memcmp(buf, "PARENT-NEW!!", 12) == 0 ? 0 : 17;
}
