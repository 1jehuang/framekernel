/* P1.2 mount-namespace acceptance: Linux-exact mount/umount2/pivot_root
 * semantics plus hostile containment checks. Run from acceptance.d; also
 * runs unmodified on Linux as root (or under `unshare -r`).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
#define CHECK(c, ...)                                                        \
  do {                                                                       \
    if (!(c)) {                                                              \
      printf("FAIL %s:%d: ", __FILE__, __LINE__);                            \
      printf(__VA_ARGS__);                                                   \
      printf(" (errno=%d)\n", errno);                                        \
      fails++;                                                               \
    }                                                                        \
  } while (0)

static int put(const char *p, const char *s) {
  int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0) return -1;
  int r = write(fd, s, strlen(s)) == (ssize_t)strlen(s) ? 0 : -1;
  close(fd);
  return r;
}

static int get(const char *p, char *buf, size_t n) {
  int fd = open(p, O_RDONLY);
  if (fd < 0) return -1;
  ssize_t r = read(fd, buf, n - 1);
  close(fd);
  if (r < 0) return -1;
  buf[r] = 0;
  return (int)r;
}

static int exists(const char *p) {
  struct stat st;
  return stat(p, &st) == 0;
}

static int pivot(const char *a, const char *b) { return syscall(SYS_pivot_root, a, b); }

/* Caller owns a private mount namespace and a writable current directory. */
static void pinned_setattr(void) {
  char base[] = "setattr-XXXXXX";
  int cwd = open(".", O_RDONLY | O_DIRECTORY);
  if (cwd < 0 || !mkdtemp(base) || chdir(base)) { CHECK(0, "fixture cwd"); return; }
  CHECK(mkdir("view", 0700) == 0 && mkdir("source", 0700) == 0, "fixture dirs");
  CHECK(mount("source", "view", NULL, MS_BIND, NULL) == 0, "fixture bind");
  int fd = open("view", O_PATH | O_DIRECTORY);
  CHECK(fd >= 0, "pin original bind");
  CHECK(mount("tmpfs", "view", "tmpfs", 0, NULL) == 0, "cover original bind");
  unsigned long long attr[4] = {1, 0, 0, 0}; /* MOUNT_ATTR_RDONLY */
  CHECK(syscall(SYS_mount_setattr, fd, "", AT_EMPTY_PATH, attr, sizeof attr) == 0,
        "setattr on covered mount fd");
  CHECK(put("view/writable", "x") == 0, "covering mount remains writable");
  CHECK(umount2("view", MNT_DETACH) == 0, "detach covering mount");
  CHECK(put("view/blocked", "x") == -1 && errno == EROFS, "original mount became ro");
  CHECK(put("source/writable", "x") == 0, "source remains writable");
  close(fd);
  CHECK(syscall(SYS_mount_setattr, fd, "", AT_EMPTY_PATH, attr, sizeof attr) == -1 && errno == EBADF,
        "closed mount descriptor");
  CHECK(umount2("view", MNT_DETACH) == 0, "detach original mount");
  unlink("source/writable"); rmdir("source"); rmdir("view");
  CHECK(fchdir(cwd) == 0, "restore fixture cwd"); close(cwd); rmdir(base);
}

static void child(void) {
  /* static + 64 KiB: a real Linux host can inherit dozens of mounts, and the
   * /proc/self/mountinfo checks below must see all of it. */
  static char buf[65536];
  /* Unprivileged-style: the initial namespace is immutable. On Linux as
   * real root this would succeed, so only check under our kernel. */
  uid_t uid = getuid();
  gid_t gid = getgid();
  if (unshare(CLONE_NEWNS | CLONE_NEWUSER) != 0) {
    CHECK(0, "unshare(NEWNS|NEWUSER)");
    _exit(1);
  }
  /* bwrap's user-namespace setup: deny setgroups, then map root. */
  char m[64];
  CHECK(put("/proc/self/setgroups", "deny") == 0, "setgroups deny");
  snprintf(m, sizeof m, "0 %u 1\n", (unsigned)uid);
  CHECK(put("/proc/self/uid_map", m) == 0, "uid_map");
  snprintf(m, sizeof m, "0 %u 1\n", (unsigned)gid);
  CHECK(put("/proc/self/gid_map", m) == 0, "gid_map");
  CHECK(put("/proc/self/uid_map", m) == -1 && errno == EPERM, "uid_map is write-once");
  CHECK(getuid() == 0 && geteuid() == 0 && getgid() == 0, "root inside the user ns");
  CHECK(mount(NULL, "/", NULL, MS_SLAVE | MS_REC, NULL) == 0, "make / rslave");
  pinned_setattr();
  CHECK(mount(NULL, "/", NULL, MS_SLAVE | MS_PRIVATE, NULL) == -1 && errno == EINVAL,
        "two propagation types -> EINVAL");
  CHECK(mount("none", "/nonexistent-mnt", "tmpfs", 0, NULL) == -1 && errno == ENOENT,
        "missing target -> ENOENT");
  mkdir("/workspace/mnt-t", 0755);
  CHECK(mount("none", "/workspace/mnt-t", "ext9", 0, NULL) == -1 && errno == ENODEV,
        "unknown fstype -> ENODEV");

  /* tmpfs: fresh and empty, files vanish on umount. */
  put("/workspace/mnt-t/under", "under");
  CHECK(mount("tmpfs", "/workspace/mnt-t", "tmpfs", 0, NULL) == 0, "mount tmpfs");
  CHECK(!exists("/workspace/mnt-t/under"), "tmpfs covers existing files");
  CHECK(put("/workspace/mnt-t/f", "tmp") == 0, "write into tmpfs");
  mkdir("/workspace/mnt-t/sub", 0755);
  CHECK(mount("tmpfs", "/workspace/mnt-t/sub", "tmpfs", 0, NULL) == 0, "nested tmpfs");
  CHECK(umount2("/workspace/mnt-t", 0) == -1 && errno == EBUSY, "umount with child -> EBUSY");
  CHECK(umount2("/workspace/mnt-t", 0x80) == -1 && errno == EINVAL, "bad umount flag -> EINVAL");
  CHECK(umount2("/workspace/mnt-t", MNT_DETACH) == 0, "MNT_DETACH subtree");
  CHECK(!exists("/workspace/mnt-t/f") && get("/workspace/mnt-t/under", buf, sizeof buf) == 5,
        "after umount the covered dir is back");
  CHECK(umount2("/workspace/mnt-t", 0) == -1 && errno == EINVAL, "not a mount -> EINVAL");

  /* bind + read-only remount. */
  mkdir("/workspace/mnt-src", 0755);
  mkdir("/workspace/mnt-b", 0755);
  put("/workspace/mnt-src/a", "A");
  CHECK(mount("/workspace/mnt-src", "/workspace/mnt-b", NULL, MS_BIND, NULL) == 0, "bind");
  CHECK(get("/workspace/mnt-b/a", buf, sizeof buf) == 1 && buf[0] == 'A', "bind shows source");
  /* Empty-path mount_setattr selects this mount, not the writable source. */
  int mountfd = open("/workspace/mnt-b", O_PATH | O_DIRECTORY | O_CLOEXEC);
  CHECK(mountfd >= 0, "open bind mount as O_PATH");
  if (mountfd >= 0) {
    struct mount_attr attr = { .attr_set = MOUNT_ATTR_RDONLY };
    CHECK(syscall(SYS_mount_setattr, mountfd, "", AT_EMPTY_PATH, &attr, sizeof attr) == 0,
          "set read-only via pinned bind mount");
    CHECK(put("/workspace/mnt-b/denied", "x") == -1 && errno == EROFS,
          "pinned mount attribute rejects destination writes");
    CHECK(put("/workspace/mnt-src/allowed", "x") == 0, "source mount remains writable");
    CHECK(close(mountfd) == 0, "close mount fd");
  }
  /* Linux (fs/namespace.c, mnt_locked flags): in a user ns, a remount must keep
   * nosuid/nodev/noexec that the owning ns locked on the source mount, else
   * EPERM. bwrap and other real tools re-pass them; do the same on EPERM. */
  int ro = mount(NULL, "/workspace/mnt-b", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL);
  if (ro != 0 && errno == EPERM)
    ro = mount(NULL, "/workspace/mnt-b", NULL,
               MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
  CHECK(ro == 0, "remount ro");
  CHECK(put("/workspace/mnt-b/new", "x") == -1 && errno == EROFS, "write via ro bind -> EROFS");
  CHECK(unlink("/workspace/mnt-b/a") == -1 && errno == EROFS, "unlink via ro bind -> EROFS");
  CHECK(put("/workspace/mnt-src/b", "B") == 0, "source still writable");
  CHECK(exists("/workspace/mnt-b/b"), "bind is live, not a copy");
  CHECK(rename("/workspace/mnt-src/b", "/workspace/mnt-b/c") == -1 && errno == EXDEV,
        "rename across mounts -> EXDEV");
  /* `..` is resolved in the namespace: it cannot climb into the source's parent. */
  CHECK(!exists("/workspace/mnt-b/../mnt-src/../../.rk-mnt"), "private tmpfs store hidden");
  CHECK(!exists("/.rk-mnt") && !exists("/.rk-mnt/1"), "tmpfs backing store unreachable");

  CHECK(get("/proc/self/mountinfo", buf, sizeof buf) > 0 && strstr(buf, " /workspace/mnt-b ") &&
            strstr(buf, " ro"),
        "mountinfo lists the ro bind: %s", buf);

  /* pivot_root into a minimal root, bwrap-style. */
  mkdir("/workspace/nr", 0755);
  CHECK(mount("tmpfs", "/workspace/nr", "tmpfs", 0, NULL) == 0, "newroot tmpfs");
  mkdir("/workspace/nr/data", 0755);
  mkdir("/workspace/nr/old", 0755);
  mkdir("/workspace/nr/proc", 0755);
  CHECK(mount("/workspace/mnt-src", "/workspace/nr/data", NULL, MS_BIND, NULL) == 0,
        "bind data");
  /* Linux refuses proc without a pid namespace owned by this user ns. */
  CHECK(mount("proc", "/workspace/nr/proc", "proc", MS_NOSUID | MS_NODEV, NULL) == 0 ||
            errno == EPERM,
        "proc");
  CHECK(pivot("/workspace/mnt-src", "/workspace/nr/old") == -1 && errno == EINVAL,
        "put_old not under new_root -> EINVAL");
  CHECK(chdir("/workspace/nr") == 0, "chdir newroot");
  /* Dirfds opened before the pivot keep naming the same directories. */
  int dfd_data = open("/workspace/nr/data", O_RDONLY | O_DIRECTORY);
  int dfd_old = open("/workspace", O_RDONLY | O_DIRECTORY);
  CHECK(dfd_data >= 0 && dfd_old >= 0, "pre-pivot dirfds");
  CHECK(pivot(".", "old") == 0, "pivot_root");
  {
    char c[4] = {0};
    int f = openat(dfd_data, "a", O_RDONLY);
    CHECK(f >= 0 && read(f, c, sizeof c) == 1, "openat(pre-pivot dirfd in new root)");
    if (f >= 0) close(f);
    f = openat(dfd_old, "mnt-src/a", O_RDONLY);
    CHECK(f >= 0, "openat(pre-pivot dirfd in old root, now under put_old)");
    if (f >= 0) close(f);
    /* `..` from the old tree climbs to the new root and stops there. */
    CHECK(faccessat(dfd_old, "../../../../data/a", F_OK, 0) == 0,
          "dirfd .. chain ends at the new root");
    CHECK(faccessat(dfd_old, "../../../../workspace", F_OK, 0) == -1 && errno == ENOENT,
          "dirfd .. chain cannot reach the old root");
    CHECK(faccessat(dfd_data, "../old/workspace/mnt-src/a", F_OK, 0) == 0,
          "old root visible under put_old before detach");
    close(dfd_data);
    close(dfd_old);
  }
  CHECK(chdir("/") == 0, "chdir /");
  CHECK(umount2("/old", MNT_DETACH) == 0, "detach old root");
  CHECK(get("/data/a", buf, sizeof buf) == 1, "bind visible in new root");
  CHECK(!exists("/workspace") && !exists("/bin") && !exists("/old/bin"),
        "old root unreachable after pivot+detach");
  CHECK(!exists("/../../workspace") && !exists("/data/../../workspace"), "no .. escape");
  if (get("/proc/self/mountinfo", buf, sizeof buf) > 0)
    CHECK(!strstr(buf, " /old ") && !strstr(buf, " /workspace/nr"),
          "mountinfo has no old-root mount points: %s", buf);
  _exit(fails ? 1 : 0);
}

int main(int argc, char **argv) {
  if (argc == 2 && !strcmp(argv[1], "--pinned-setattr")) {
    pinned_setattr();
    return !!fails;
  }
  setvbuf(stdout, NULL, _IONBF, 0);
  if (mount("tmpfs", "/workspace", "tmpfs", 0, NULL) == 0) {
    /* Only real (host) root may do this: on the guest it must be EPERM. */
    umount2("/workspace", MNT_DETACH);
  } else {
    CHECK(errno == EPERM, "mount in initial ns -> EPERM");
  }
  pid_t p = fork();
  if (p == 0) child();
  int st = 0;
  waitpid(p, &st, 0);
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "child mount checks (status %d)", st);
  /* The parent's namespace never saw the child's mounts. */
  CHECK(!exists("/workspace/mnt-b/a") && !exists("/workspace/nr/data"),
        "child mounts invisible to parent ns");
  char buf[4096];
  CHECK(get("/proc/self/mountinfo", buf, sizeof buf) > 0 && !strstr(buf, "mnt-b"),
        "parent mountinfo unchanged");
  printf("mount_accept: %s\n", fails ? "FAIL" : "PASS");
  return fails ? 1 : 0;
}
