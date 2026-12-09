// RSS-scaled fork cost probe (P2.4 O(1) fork claim): for each RSS size,
// touch every page, then time fork() in the parent (return to parent) and the
// full fork+_exit+waitpid round trip. Median of N runs.
// Output: "FORKRSS mb=<n> fork_us=<median> rt_us=<median> fails=<k> n=<runs>"
// per size. An optional leading "n=<runs>" argument (default 15, max 1000) sets
// the sample count (4-way bench: n=30, identical static binary everywhere).
#include <errno.h>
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
  int runs = 15, first = 1;
  if (argc > 1 && strncmp(argv[1], "n=", 2) == 0) {
    runs = atoi(argv[1] + 2);
    if (runs < 1 || runs > 1000) runs = 15;
    first = 2;
  }
  for (int i = first; i < argc; i++) {
    size_t mb = strtoul(argv[i], 0, 10), len = mb << 20;
    char *p = mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) { printf("FORKRSS mb=%zu mmap failed\n", mb); continue; }
    for (size_t o = 0; o < len; o += 4096) p[o] = (char)o;
    long long *f = calloc(runs, sizeof *f), *r = calloc(runs, sizeof *r);
    if (!f || !r) { printf("FORKRSS mb=%zu alloc failed\n", mb); return 1; }
    int fails = 0, ok = 0;
    for (int k = 0; k < runs; k++) {
      long long t0 = now_ns();
      pid_t c = fork();
      if (c == 0) _exit(0);
      if (c < 0) { fails++; continue; } // failed forks are counted, not timed
      long long t1 = now_ns();
      int status;
      pid_t reaped;
      do { reaped = waitpid(c, &status, 0); } while (reaped < 0 && errno == EINTR);
      if (reaped != c || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fails++;
        continue;
      }
      long long t2 = now_ns();
      // Per-sample line (fork return / round trip, us) for p10/p90 + CI in forkrss-table.py.
      printf("FORKRSS_S mb=%zu i=%d fork_us=%lld rt_us=%lld\n", mb, k, (t1 - t0) / 1000, (t2 - t0) / 1000);
      f[ok] = (t1 - t0) / 1000; r[ok] = (t2 - t0) / 1000; ok++;
    }
    qsort(f, ok, sizeof f[0], cmp); qsort(r, ok, sizeof r[0], cmp);
    if (ok == 0) printf("FORKRSS mb=%zu all forks failed fails=%d n=%d\n", mb, fails, runs);
    else printf("FORKRSS mb=%zu fork_us=%lld rt_us=%lld fails=%d n=%d\n", mb, f[ok / 2], r[ok / 2], fails, runs);
    fflush(stdout);
    free(f); free(r);
    munmap(p, len);
  }
  return 0;
}
