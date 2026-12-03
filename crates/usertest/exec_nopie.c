/* Guest acceptance for static non-PIE ET_EXEC execve.
   1. A gcc -static -no-pie image linked inside the user range loads at its
      fixed p_vaddr (no relocation) and runs (exit 42).
   2. The default-linked one (0x400000) runs too, exactly as on Linux: the
      kernel lives only in the upper half, so the whole lower half from
      mmap_min_addr up is user space.
   Exit 0: both ran. Else failure. */
#include <errno.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

static int run(char *path) {
    pid_t pid = fork();
    if (pid < 0) return -100;
    if (pid == 0) {
        char *argv[] = {path, 0};
        char *envp[] = {0};
        execve(path, argv, envp);
        _exit(errno == ENOEXEC ? 200 : 201);
    }
    int st;
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st)) return -101;
    return WEXITSTATUS(st);
}

int main(void) {
    int hi = run("/bin/nopie_hi");
    if (hi != 42) { printf("exec_nopie: high ET_EXEC status %d\n", hi); return 10; }
    int lo = run("/bin/nopie_lo");
    if (lo == 42) { puts("exec_nopie: high and low (0x400000) fixed-address ok"); return 0; }
    printf("exec_nopie: low ET_EXEC status %d\n", lo);
    return 11;
}
