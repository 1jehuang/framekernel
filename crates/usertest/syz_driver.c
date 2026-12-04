// Differential/fuzz test driver: runs every static test program in a
// directory (syzkaller prog2c reproducers, LTP subset, syscall_accept, ...)
// one at a time, each in a fresh scratch dir, and prints a normalized record
// that scripts/diff-linux.sh compares between rust-kernel and real Linux:
//     SYZ BEGIN <name>
//     <program stdout+stderr, e.g. syzkaller "### call=N errno=E" traces>
//     SYZ END <name> exit=<code>|sig=<signo>|timeout
//     SYZFS <name> <relpath> <type> <mode> <size>     (scratch dir contents)
//     SYZ DONE ran=<n>
// Each program runs in its own session (setsid) under a wall-clock alarm, so a
// crash, hang or stray kill() only ends that program. Always exits 0: the
// verdict comes from the diff, and a kernel panic shows up on the console.
//
// usage: syz_driver <bindir> <scratch-root> [timeout-secs]
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int cmp(const void *a, const void *b) {
  return strcmp(*(char *const *)a, *(char *const *)b);
}

static void walk(const char *name, const char *root, const char *rel, int depth) {
  char path[4096];
  snprintf(path, sizeof path, "%s/%s", root, rel);
  DIR *d = opendir(path);
  if (!d || depth > 8) {
    if (d) closedir(d);
    return;
  }
  char *ents[512];
  int n = 0;
  struct dirent *e;
  while ((e = readdir(d)) && n < 512) {
    if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
    ents[n++] = strdup(e->d_name);
  }
  closedir(d);
  qsort(ents, n, sizeof *ents, cmp);
  for (int i = 0; i < n; i++) {
    char r[4096], p[8192];
    snprintf(r, sizeof r, "%s%s%s", rel, *rel ? "/" : "", ents[i]);
    snprintf(p, sizeof p, "%s/%s", root, r);
    struct stat st;
    if (lstat(p, &st) == 0) {
      char t = S_ISDIR(st.st_mode) ? 'd' : S_ISREG(st.st_mode) ? 'f'
             : S_ISLNK(st.st_mode) ? 'l' : S_ISFIFO(st.st_mode) ? 'p'
             : S_ISSOCK(st.st_mode) ? 's' : '?';
      // Directory sizes are filesystem-specific; report 0 for them.
      printf("SYZFS %s %s %c %04o %lld\n", name, r, t, st.st_mode & 07777,
             S_ISDIR(st.st_mode) ? 0LL : (long long)st.st_size);
      if (S_ISDIR(st.st_mode)) walk(name, root, r, depth + 1);
    } else {
      printf("SYZFS %s %s ! errno=%d\n", name, r, errno);
    }
    free(ents[i]);
  }
}

static void rmrf(const char *p) {
  struct stat st;
  if (lstat(p, &st) != 0) return;
  if (S_ISDIR(st.st_mode)) {
    chmod(p, 0700);
    DIR *d = opendir(p);
    if (d) {
      struct dirent *e;
      while ((e = readdir(d))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        char c[4096];
        snprintf(c, sizeof c, "%s/%s", p, e->d_name);
        rmrf(c);
      }
      closedir(d);
    }
    rmdir(p);
  } else {
    unlink(p);
  }
}

static int run(int argc, char **argv);

// As PID 1 of the reference Linux guest (diff-linux.sh initramfs): mount the
// pseudo filesystems, run the suite, then power off. Args come from the
// kernel command line after `--` (rdinit=/syz_driver -- <bindir> <scratch>).
int main(int argc, char **argv) {
  if (getpid() != 1) return run(argc, argv);
  mkdir("/proc", 0755);
  mkdir("/dev", 0755);
  mkdir("/tmp", 01777);
  mount("proc", "/proc", "proc", 0, NULL);
  mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
  int fd = open("/dev/console", O_RDWR);
  if (fd >= 0) { dup2(fd, 0); dup2(fd, 1); dup2(fd, 2); }
  printf("SYZ LINUX-INIT\n");
  run(argc, argv);
  fflush(stdout);
  sync();
  reboot(RB_POWER_OFF);
  return 0;
}

static int run(int argc, char **argv) {
  if (argc < 3) {
    fprintf(stderr, "usage: syz_driver <bindir> <scratch-root> [timeout]\n");
    return 0;
  }
  const char *bindir = argv[1], *scratch = argv[2];
  int tmo = argc > 3 ? atoi(argv[3]) : 10;
  setvbuf(stdout, NULL, _IOLBF, 0);
  mkdir(scratch, 0755);
  DIR *d = opendir(bindir);
  if (!d) {
    printf("SYZ DONE ran=0 (opendir %s errno=%d)\n", bindir, errno);
    return 0;
  }
  char *names[8192];
  int n = 0;
  struct dirent *e;
  while ((e = readdir(d)) && n < 8192)
    if (e->d_name[0] != '.') names[n++] = strdup(e->d_name);
  closedir(d);
  qsort(names, n, sizeof *names, cmp);
  for (int i = 0; i < n; i++) {
    char exe[4096], dir[4096];
    snprintf(exe, sizeof exe, "%s/%s", bindir, names[i]);
    snprintf(dir, sizeof dir, "%s/%s", scratch, names[i]);
    rmrf(dir);
    mkdir(dir, 0755);
    printf("SYZ BEGIN %s\n", names[i]);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
      setsid();
      if (chdir(dir) != 0) _exit(126);
      // Seed the paths and children syzkaller programs name but rarely create
      // (identical on both kernels): ./file0..2 regular, ./file3 a dir, and
      // two exited children so wait4/waitid have something to reap.
      for (int k = 0; k < 3; k++) {
        char p[16];
        snprintf(p, sizeof p, "./file%d", k);
        int fd = open(p, O_CREAT | O_RDWR, 0666);
        if (fd >= 0) { (void)!write(fd, "syz\n", 4); close(fd); }
      }
      mkdir("./file3", 0755);
      for (int k = 0; k < 2; k++)
        if (fork() == 0) _exit(0);
      dup2(1, 2);
      alarm(tmo);
      char *av[] = {exe, NULL};
      char *ev[] = {"PATH=/bin:/usr/bin", "HOME=/workspace", NULL};
      execve(exe, av, ev);
      _exit(127);
    }
    // Parent watchdog: poll so a child that blocks SIGALRM still ends.
    int st = 0, done = 0;
    for (int ms = 0; ms < (tmo + 5) * 1000; ms += 20) {
      pid_t r = waitpid(pid, &st, WNOHANG);
      if (r == pid) { done = 1; break; }
      if (r < 0 && errno != EINTR) break;
      struct timespec ts = {0, 20 * 1000 * 1000};
      nanosleep(&ts, NULL);
    }
    if (!done) {
      kill(-pid, SIGKILL);
      kill(pid, SIGKILL);
      waitpid(pid, &st, 0);
      printf("SYZ END %s timeout\n", names[i]);
    } else if (WIFSIGNALED(st)) {
      printf("SYZ END %s sig=%d\n", names[i], WTERMSIG(st));
    } else {
      printf("SYZ END %s exit=%d\n", names[i], WEXITSTATUS(st));
    }
    // Reap any orphans the program left in its session.
    kill(-pid, SIGKILL);
    while (waitpid(-1, NULL, WNOHANG) > 0) {
    }
    walk(names[i], dir, "", 0);
    rmrf(dir);
    fflush(stdout);
  }
  printf("SYZ DONE ran=%d\n", n);
  return 0;
}
