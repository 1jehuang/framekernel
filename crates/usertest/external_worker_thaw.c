/* The parent is the only client. The child freezes itself and its worker. */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>
#define CHECK(x)                                                               \
  do {                                                                         \
    if (!(x)) {                                                                \
      dprintf(2, "EXT-FAIL line=%d %m\n", __LINE__);                           \
      _exit(1);                                                                \
    }                                                                          \
  } while (0)
static void reap(int pid) {
  int st;
  CHECK(pid > 0 && waitpid(pid, &st, 0) == pid && st == 0);
}
static void token(int fd) {
  char b;
  CHECK(read(fd, &b, 1) == 1 && b == '!');
}
int main(void) {
  int in[2], out[2], go[2], done[2];
  CHECK(!pipe(in) && !pipe(out) && !pipe(go) && !pipe(done));
  int supervisor = fork();
  CHECK(supervisor >= 0);
  if (!supervisor) {
    close(in[1]);
    close(out[0]);
    close(go[1]);
    close(done[0]);
    int worker = fork();
    CHECK(worker >= 0);
    if (!worker) {
      close(go[0]);
      close(done[1]);
      CHECK(dup2(in[0], 0) == 0 && dup2(out[1], 1) == 1);
      close(in[0]);
      close(out[1]);
      execle("/bin/jcode", "jcode", "server", "exec-worker", (char *)0,
             (char *[]){"LD_LIBRARY_PATH=/usr/lib", "HOME=/workspace",
                        "JCODE_NO_TELEMETRY=1", NULL});
      _exit(127);
    }
    token(go[0]);
    close(go[0]);
    int fd = open("/proc/rk/snapshot", O_RDONLY);
    CHECK(fd >= 0);
    int id = ioctl(fd, 0x524b0001UL, 1UL);
    CHECK(id >= 0);
    if (!id) {
      /* These aliases are on the worker side, never the client's side. */
      char b;
      CHECK(read(in[0], &b, 1) == 0);
      CHECK(signal(SIGPIPE, SIG_IGN) != SIG_ERR);
      CHECK(write(out[1], "?", 1) == -1 && errno == EPIPE);
      dprintf(1, "EXT-THAW-EOF-EPIPE\n");
      reap(worker);
      dprintf(1, "EXT-RESTORED-WORKER-EXIT-0\n");
      _exit(0);
    }
    close(in[0]);
    close(out[1]);
    reap(ioctl(fd, 0x524b0002UL, (unsigned long)id));
    CHECK(!ioctl(fd, 0x524b0004UL, (unsigned long)id));
    CHECK(write(done[1], "!", 1) == 1);
    close(done[1]);
    reap(worker);
    _exit(0);
  }
  close(in[0]);
  close(out[1]);
  close(go[0]);
  close(done[1]);
  FILE *rx = fdopen(out[0], "r");
  CHECK(rx);
  for (int i = 1; i <= 2; i++) {
    char expected[256], line[512];
    snprintf(expected, sizeof expected,
             "{\"type\":\"result\",\"id\":%d,\"output\":\"    "
             "1\\tframekernel-read-peer\\n\",\"title\":null,\"metadata\":null,"
             "\"images\":[],\"error\":null}\n",
             i);
    CHECK(dprintf(in[1],
                  "{\"type\":\"call\",\"id\":%d,\"name\":\"read\",\"input\":{"
                  "\"file_path\":\"/workspace/"
                  "peer.txt\"},\"session_id\":\"quota\",\"message_id\":\"m\","
                  "\"tool_call_id\":\"t%d\",\"working_dir\":\"/workspace\"}\n",
                  i, i) > 0);
    CHECK(fgets(line, sizeof line, rx) && !strcmp(line, expected));
    dprintf(1, "EXT-RPC-%d\n", i);
    if (i == 1) {
      CHECK(write(go[1], "!", 1) == 1);
      close(go[1]);
      token(done[0]);
      close(done[0]);
    }
  }
  close(in[1]);
  CHECK(fgetc(rx) == EOF && feof(rx));
  reap(supervisor);
  dprintf(1, "EXT-PASS\n");
  return 0;
}
