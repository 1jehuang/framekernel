/* Guest acceptance for static non-PIE ET_EXEC execve.
   1. A gcc -static -no-pie image linked inside the user range loads at its
      fixed p_vaddr (no relocation) and runs (exit 42).
   2. The default-linked one (0x400000) either runs (Linux) or fails cleanly
      with ENOEXEC when that range is the kernel's (rust-kernel), never a crash.
   Exit 0: (1) ok and (2) ENOEXEC. Exit 1: (1) ok and (2) ran. Else failure. */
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
    if (lo == 200) { puts("exec_nopie: high fixed-address ok, low range ENOEXEC"); return 0; }
    if (lo == 42) { puts("exec_nopie: high and low fixed-address ok"); return 1; }
    printf("exec_nopie: low ET_EXEC status %d\n", lo);
    return 11;
}
