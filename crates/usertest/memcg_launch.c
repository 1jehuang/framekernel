// Tenant side of scripts/run-qemu-memcg-launch.sh: the control-plane memory
// quota (firmware RkMemMax, applied at launch) cannot be lifted from inside.
// The tenant may write its own memory.max (even "max"); a child that then
// touches 256 MiB must still be OOM-killed (SIGKILL) under a 64 MiB quota.
// With /xboot/expect_unlimited present (quota refused) the child must finish.
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAX "/sys/fs/cgroup/memory.max"
#define TOUCH (256ul << 20)

static int put(const char *v) {
    int fd = open(MAX, O_WRONLY);
    if (fd < 0) return -1;
    int ok = write(fd, v, strlen(v)) == (ssize_t)strlen(v);
    close(fd);
    return ok ? 0 : -1;
}

int main(void) {
#ifdef TEST_WEIGHT_ISOLATION
    const char *weight = "/sys/fs/cgroup/cpu.weight";
    int wfd = open(weight, O_WRONLY);
    if (wfd < 0 || write(wfd, "40\n", 3) != 3 || close(wfd)) return 1;
#endif
    int unlimited = access("/xboot/expect_unlimited", F_OK) == 0;
    // Attempts to lift the limit: all are accepted as the tenant's own value.
    if (put("max\n") || put("999999999999999\n") || put("max\n")) {
        printf("MEMCG-LAUNCH-FAIL memory.max write refused\n");
        return 1;
    }
    // Keep a live peer mapping across the victim's OOM and reap.
    volatile unsigned char *peer = mmap(0, 4096, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (peer == MAP_FAILED) return 1;
    *peer = 0x5a;
    pid_t pid = fork();
    if (pid < 0) return 1;
    if (pid == 0) {
        *peer = 0xa5; // private CoW, never visible to the survivor
        volatile char *p = mmap(0, TOUCH, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) _exit(3);
        for (unsigned long o = 0; o < TOUCH; o += 4096) p[o] = 1;
        _exit(0);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) != pid) return 1;
    if (unlimited) {
        int ok = WIFEXITED(st) && WEXITSTATUS(st) == 0;
        printf("MEMCG-LAUNCH-%s no quota: child status %#x\n", ok ? "UNLIMITED" : "FAIL", st);
        return !ok;
    }
    int killed = WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL;
    printf("MEMCG-LAUNCH-%s quota held after memory.max=max: child status %#x\n",
           killed ? "KILLED" : "FAIL", st);
    if (!killed) return 1;
    // Without changing the quota, dirty and read back half its capacity.
    // mmap alone would reserve addresses without consuming reclaimed frames.
    const unsigned long reuse = 32ul << 20;
    volatile unsigned char *p = mmap(0, reuse, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return 1;
    for (unsigned long o = 0; o < reuse; o += 4096) p[o] = 1 + (o / 4096) % 251;
    for (unsigned long o = 0; o < reuse; o += 4096)
        if (p[o] != 1 + (o / 4096) % 251) return 1;
    if (*peer != 0x5a || munmap((void *)p, reuse)) return 1;
#ifdef TEST_WEIGHT_ISOLATION
    char data[8];
    wfd = open(weight, O_RDONLY);
    if (wfd < 0 || read(wfd, data, sizeof(data)) != 3 || memcmp(data, "40\n", 3) || close(wfd)) return 1;
    puts("MEMCG-WEIGHT victim retained 40 after reap");
#endif
    puts("MEMCG-LAUNCH-REUSED 32 MiB after reap, peer mapping intact");
    return 0;
}
