// RSS-scaled fork cost probe (P2.4 O(1) fork claim): for each RSS size,
// touch every page, then time fork() in the parent (return to parent) and the
// full fork+_exit+waitpid round trip. Median of N runs.
// Output: "FORKRSS mb=<n> fork_us=<median> rt_us=<median>" per size.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static long long now_ns(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (long long)t.tv_sec * 1000000000LL + t.tv_nsec;
}
static int cmp(const void *a, const void *b) {
  long long x = *(const long long *)a, y = *(const long long *)b;
  return (x > y) - (x < y);
}

int main(int argc, char **argv) {
  const int runs = 15;
  for (int i = 1; i < argc; i++) {
    size_t mb = strtoul(argv[i], 0, 10), len = mb << 20;
    char *p = mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) { printf("FORKRSS mb=%zu mmap failed\n", mb); continue; }
    for (size_t o = 0; o < len; o += 4096) p[o] = (char)o;
    long long f[runs], r[runs];
    int fails = 0;
    for (int k = 0; k < runs; k++) {
      long long t0 = now_ns();
      pid_t c = fork();
      if (c == 0) _exit(0);
      if (c < 0) fails++;
      long long t1 = now_ns();
      waitpid(c, 0, 0);
      long long t2 = now_ns();
      f[k] = (t1 - t0) / 1000; r[k] = (t2 - t0) / 1000;
    }
    qsort(f, runs, sizeof f[0], cmp); qsort(r, runs, sizeof r[0], cmp);
    printf("FORKRSS mb=%zu fork_us=%lld rt_us=%lld fails=%d\n", mb, f[runs / 2], r[runs / 2], fails);
    fflush(stdout);
    munmap(p, len);
  }
  return 0;
}
