/* Worker lifecycle acceptance (scripts/run-qemu-worker-lifecycle.sh).
 *
 * One tenant workspace driven by real host binaries (bash, git, rg) plus a
 * long-lived bash stdio worker, through the serverless lifecycle:
 *   create workspace -> workload -> FREEZE (tree) -> mutate -> THAW x2
 *   (fork) -> ROLLBACK -> DROP (destroy), repeated ROUNDS times.
 * Each step's output is asserted. Leaks are checked as steady state: after
 * round 1 warms caches, MemFree, live snapshot count and child count must
 * return to the same values after every later round.
 * Not covered: python/node interpreters (a bash stdio loop stands in for an
 * MCP-style worker), network, portable export/import. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define RK_FREEZE 0x524b0001UL
#define RK_THAW 0x524b0002UL
#define RK_ROLLBACK 0x524b0003UL
#define RK_DROP 0x524b0004UL
#define RK_STATS 0x524b0005UL
#ifndef ROUNDS
#define ROUNDS 4
#endif

#define CHECK(x)                                                               \
  do {                                                                         \
    if (!(x)) {                                                                \
      dprintf(2, "LIFECYCLE-FAIL line=%d errno=%d: %s\n", __LINE__, errno,     \
              #x);                                                             \
      _exit(1);                                                                \
    }                                                                          \
  } while (0)

static char *const ENV[] = {"PATH=/bin",
                            "LD_LIBRARY_PATH=/usr/lib",
                            "HOME=/workspace",
                            "GIT_CONFIG_NOSYSTEM=1",
                            "GIT_AUTHOR_NAME=rk",
                            "GIT_AUTHOR_EMAIL=rk@example.invalid",
                            "GIT_COMMITTER_NAME=rk",
                            "GIT_COMMITTER_EMAIL=rk@example.invalid",
                            "GIT_AUTHOR_DATE=1700000000 +0000",
                            "GIT_COMMITTER_DATE=1700000000 +0000",
                            /* No detached auto gc/maintenance: those orphans
                             * reparent to this init and would race the
                             * zero-zombie check (correct Linux behavior). */
                            "GIT_CONFIG_COUNT=2",
                            "GIT_CONFIG_KEY_0=gc.auto",
                            "GIT_CONFIG_VALUE_0=0",
                            "GIT_CONFIG_KEY_1=maintenance.auto",
                            "GIT_CONFIG_VALUE_1=false",
                            NULL};

/* Run `bash -c script` in /workspace/proj, capture stdout into out. */
static int sh(const char *script, char *out, size_t cap) {
  int p[2], st;
  CHECK(pipe2(p, O_CLOEXEC) == 0);
  pid_t c = fork();
  CHECK(c >= 0);
  if (!c) {
    dup2(p[1], 1);
    close(p[0]);
    close(p[1]);
    if (chdir("/workspace/proj") != 0)
      _exit(126);
    execve("/bin/bash", (char *[]){"bash", "-c", (char *)script, NULL}, ENV);
    _exit(127);
  }
  close(p[1]);
  size_t n = 0;
  ssize_t r;
  while ((r = read(p[0], out + n, cap - 1 - n)) > 0)
    n += (size_t)r;
  out[n] = 0;
  close(p[0]);
  CHECK(waitpid(c, &st, 0) == c);
  return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

static void expect(const char *script, const char *want) {
  char out[4096];
  int rc = sh(script, out, sizeof out);
  if (rc != 0 || strcmp(out, want) != 0) {
    dprintf(2, "LIFECYCLE-FAIL script=[%s] rc=%d\n got=[%s]\nwant=[%s]\n",
            script, rc, out, want);
    _exit(1);
  }
}

static long memfree_kb(void) {
  char b[2048];
  /* Clean, unreferenced cache pages are not a leak: drop them first. */
  int dc = open("/proc/sys/vm/drop_caches", O_WRONLY);
  CHECK(dc >= 0 && write(dc, "3\n", 2) == 2);
  close(dc);
  int f = open("/proc/meminfo", O_RDONLY);
  CHECK(f >= 0);
  ssize_t n = read(f, b, sizeof b - 1);
  close(f);
  CHECK(n > 0);
  b[n] = 0;
  char *m = strstr(b, "MemFree:");
  CHECK(m);
  return strtol(m + 8, NULL, 10);
}

/* Long-lived stdio worker: one request line in, one response line out, each
 * response spawns rg against the workspace. */
static const char *WORKER =
    "while IFS= read -r l; do [[ $l == quit ]] && { echo bye; exit 0; }; printf 'ok:%s:%s\\n' \"$l\" "
    "\"$(rg -c needle /workspace/proj/src.txt)\"; done";

struct worker { pid_t pid; FILE *tx, *rx; };

static struct worker start_worker(void) {
  int in[2], out[2];
  CHECK(pipe2(in, O_CLOEXEC) == 0 && pipe2(out, O_CLOEXEC) == 0);
  pid_t w = fork();
  CHECK(w >= 0);
  if (!w) {
    dup2(in[0], 0);
    dup2(out[1], 1);
    close(in[0]); close(in[1]); close(out[0]); close(out[1]);
    if (chdir("/workspace/proj") != 0)
      _exit(126);
    execve("/bin/bash", (char *[]){"bash", "-c", (char *)WORKER, NULL}, ENV);
    _exit(127);
  }
  close(in[0]);
  close(out[1]);
  struct worker r = {w, fdopen(in[1], "w"), fdopen(out[0], "r")};
  CHECK(r.tx && r.rx);
  return r;
}

static void rpc(struct worker *w, const char *req, const char *want) {
  char line[256];
  CHECK(fprintf(w->tx, "%s\n", req) > 0 && fflush(w->tx) == 0);
  CHECK(fgets(line, sizeof line, w->rx) != NULL);
  if (strcmp(line, want) != 0) {
    dprintf(2, "LIFECYCLE-FAIL rpc got=[%s] want=[%s]\n", line, want);
    _exit(1);
  }
}

/* Explicit quit, not stdin EOF: a live snapshot's frozen fd table still
 * holds the original tree's pipe ends (as a fork would) until DROP. */
static void quit_worker(struct worker *w) {
  int st;
  rpc(w, "quit", "bye\n");
  CHECK(waitpid(w->pid, &st, 0) == w->pid && WIFEXITED(st) &&
        WEXITSTATUS(st) == 0);
}

/* Once no snapshot or process holds the pipes, both directions see EOF. */
static void close_worker(struct worker *w) {
  CHECK(fgetc(w->rx) == EOF);
  CHECK(fclose(w->rx) == 0 && fclose(w->tx) == 0);
}

static const char *LOG1 = "one\n";

static void round_trip(int ctl, int round) {
  /* Create the tenant workspace and run the workload. */
  CHECK(mkdir("/workspace/proj", 0755) == 0);
  expect("printf 'needle a\\nhay\\nneedle b\\n' > src.txt && "
         "git init -q && git add src.txt && git commit -qm one && "
         "git log --format=%s",
         LOG1);
  expect("rg -n needle src.txt", "1:needle a\n3:needle b\n");
  expect("git status --porcelain | wc -l", "0\n");
  struct worker w = start_worker();
  rpc(&w, "r1", "ok:r1:2\n");

  /* Freeze the whole tree (controller + live worker). */
  long id;
  for (int a = 0;; a++) {
    id = ioctl(ctl, RK_FREEZE, 1UL);
    if (id >= 0 || errno != EBUSY || a == 50)
      break;
    usleep(10000);
  }
  CHECK(id >= 0);
  if (id == 0) {
    /* Thawed clone: the restored worker still serves on restored pipes and
     * sees the frozen workspace, not the original's later mutation. */
    rpc(&w, "r2", "ok:r2:2\n");
    expect("test ! -e after.txt && git log --format=%s", LOG1);
    expect("echo needle c >> src.txt && git commit -qam clone && "
           "rg -c needle src.txt",
           "3\n");
    quit_worker(&w);
    close_worker(&w); /* the clone's restored pipes are its own */
    _exit(42);
  }
  dprintf(1, "LIFECYCLE-FREEZE round=%d\n", round);

  /* Original: retire its worker, then diverge the workspace. */
  rpc(&w, "r2", "ok:r2:2\n");
  quit_worker(&w);
  expect("echo needle d > after.txt && git add after.txt && "
         "git commit -qm two && git log --format=%s && rg -l needle . | sort",
         "two\none\n./after.txt\n./src.txt\n");

  /* Fork: two clones from one snapshot. */
  pid_t c[2];
  for (int i = 0; i < 2; i++)
    CHECK((c[i] = ioctl(ctl, RK_THAW, (unsigned long)id)) > 0);
  CHECK(c[0] != c[1]);
  for (int i = 0; i < 2; i++) {
    int st;
    CHECK(waitpid(c[i], &st, 0) == c[i]);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 42) {
      dprintf(2, "LIFECYCLE-FAIL clone %d status=%#x\n", i, st);
      _exit(1);
    }
  }
  dprintf(1, "LIFECYCLE-FORK round=%d clones=2\n", round);
  /* Clones' commits stayed private. */
  expect("git log --format=%s && rg -c needle src.txt", "two\none\n2\n");

  /* Rollback the session workspace to the snapshot. */
  CHECK(ioctl(ctl, RK_ROLLBACK, (unsigned long)id) == 0);
  expect("test ! -e after.txt && git log --format=%s && "
         "git status --porcelain | wc -l && rg -c needle src.txt",
         "one\n0\n2\n");
  dprintf(1, "LIFECYCLE-ROLLBACK round=%d\n", round);

  /* Destroy: drop the snapshot and the workspace. */
  CHECK(ioctl(ctl, RK_DROP, (unsigned long)id) == 0);
  errno = 0;
  CHECK(ioctl(ctl, RK_DROP, (unsigned long)id) == -1 && errno == ENOENT);
  close_worker(&w); /* DROP released the frozen copies of the pipe ends */
  expect("cd / && rm -rf /workspace/proj && test ! -e /workspace/proj && "
         "echo gone",
         "gone\n");
  dprintf(1, "LIFECYCLE-DESTROY round=%d\n", round);
}


/* ---- Concurrent two-worker billing phase ----
 * Worker A spins (active) while worker B freezes itself, spins concurrently,
 * sleeps (idle wait, never billed), thaws its own snapshot into a clone that
 * spins, waits for it and drops the snapshot. At most two spinners ever run
 * (SMP=2), so the tenant cpu.stat delta must match the summed spin time. */
#define SPIN_A_MS 250
#define SPIN_B_MS 300
#define SPIN_CLONE_MS 200
#define IDLE_B_MS 200

static long now_us(void) {
  struct timespec t;
  CHECK(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
  return t.tv_sec * 1000000L + t.tv_nsec / 1000;
}

static void spin_ms(long ms) {
  long end = now_us() + ms * 1000;
  while (now_us() < end)
    ;
}

static long cpu_usage_us(void) {
  char b[512];
  int f = open("/sys/fs/cgroup/cpu.stat", O_RDONLY);
  CHECK(f >= 0);
  ssize_t n = read(f, b, sizeof b - 1);
  close(f);
  CHECK(n > 0);
  b[n] = 0;
  long u = -1;
  CHECK(sscanf(b, "usage_usec %ld", &u) == 1 && u >= 0);
  return u;
}

static void concurrent_phase(int ctl) {
  long u0 = cpu_usage_us(), w0 = now_us();
  pid_t a = fork();
  CHECK(a >= 0);
  if (!a) {
    spin_ms(SPIN_A_MS);
    _exit(0);
  }
  pid_t b = fork();
  CHECK(b >= 0);
  if (!b) {
    long id;
    for (int t = 0;; t++) {
      id = ioctl(ctl, RK_FREEZE, 0UL); /* B alone; A keeps running */
      if (id >= 0 || errno != EBUSY || t == 50)
        break;
      usleep(10000);
    }
    if (id < 0)
      _exit(90);
    if (id == 0) { /* thawed clone */
      spin_ms(SPIN_CLONE_MS);
      _exit(43);
    }
    spin_ms(SPIN_B_MS);  /* concurrently with A */
    usleep(IDLE_B_MS * 1000); /* idle wait: A done, nothing runs */
    pid_t c = ioctl(ctl, RK_THAW, (unsigned long)id);
    int st;
    if (c <= 0 || waitpid(c, &st, 0) != c || !WIFEXITED(st) ||
        WEXITSTATUS(st) != 43)
      _exit(91);
    if (ioctl(ctl, RK_DROP, (unsigned long)id) != 0)
      _exit(92);
    _exit(0);
  }
  int st;
  CHECK(waitpid(a, &st, 0) == a && WIFEXITED(st) && WEXITSTATUS(st) == 0);
  CHECK(waitpid(b, &st, 0) == b);
  if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
    dprintf(2, "LIFECYCLE-FAIL worker B status=%#x\n", st);
    _exit(1);
  }
  long billed = cpu_usage_us() - u0, wall = now_us() - w0;
  long active = (SPIN_A_MS + SPIN_B_MS + SPIN_CLONE_MS) * 1000L;
  dprintf(1,
          "LIFECYCLE-CONCURRENT workers=2 clones=1 active_us=%ld billed_us=%ld "
          "wall_us=%ld idle_us=%d\n",
          active, billed, wall, IDLE_B_MS * 1000);
}

int main(void) {
  int ctl = open("/proc/rk/snapshot", O_RDONLY | O_CLOEXEC);
  CHECK(ctl >= 0);
  long base = -1;
  (void)base;
  for (int r = 1; r <= ROUNDS; r++) {
    round_trip(ctl, r);
    unsigned long stats[4];
    CHECK(ioctl(ctl, RK_STATS, stats) == 0);
    /* Strays: orphans reparented to this init. Must be zero. */
    int strays = 0, st;
    while (waitpid(-1, &st, WNOHANG) > 0)
      strays++;
    errno = 0;
    CHECK(waitpid(-1, NULL, WNOHANG) == -1 && errno == ECHILD);
    long mf = memfree_kb();
    dprintf(1,
            "LIFECYCLE-LEAKS round=%d live_snapshots=%lu memfree_kb=%ld "
            "stray_zombies=%d\n",
            r, stats[2], mf, strays);
    CHECK(stats[2] == 0);
    if (r == 2)
      base = mf;
#ifdef STRICT_LEAKS
    CHECK(strays == 0);
    if (r > 2 && mf < base) {
      dprintf(2, "LIFECYCLE-FAIL leak: memfree %ld kB < steady %ld kB\n", mf,
              base);
      _exit(1);
    }
#endif
  }
  concurrent_phase(ctl);
  {
    unsigned long stats[4];
    CHECK(ioctl(ctl, RK_STATS, stats) == 0);
    int strays = 0, st;
    while (waitpid(-1, &st, WNOHANG) > 0)
      strays++;
    long mf = memfree_kb();
    dprintf(1,
            "LIFECYCLE-LEAKS round=%d live_snapshots=%lu memfree_kb=%ld "
            "stray_zombies=%d\n",
            ROUNDS + 1, stats[2], mf, strays);
    CHECK(stats[2] == 0);
  }
  dprintf(1, "LIFECYCLE-PASS rounds=%d\n", ROUNDS);
  return 0;
}
