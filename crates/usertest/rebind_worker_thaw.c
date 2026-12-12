#ifdef HOST_WORKER_PROBE
#include <arpa/inet.h>
#include <stdint.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/mman.h>
#endif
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
      dprintf(2, "LIVE-WORKER-FAIL line=%d %m\n", __LINE__);                   \
      _exit(1);                                                                \
    }                                                                          \
  } while (0)
static void rpc(FILE *tx, FILE *rx, int i, FILE *host) {
  char expected[256], line[512];
  snprintf(expected, sizeof expected,
           "{\"type\":\"result\",\"id\":%d,\"output\":\"    "
           "1\\tframekernel-read-peer\\n\",\"title\":null,\"metadata\":null,"
           "\"images\":[],\"error\":null}\n",
           i);

  CHECK(fprintf(tx,
                "{\"type\":\"call\",\"id\":%d,\"name\":\"read\",\"input\":{"
                "\"file_path\":\"/workspace/"
                "peer.txt\"},\"session_id\":\"quota\",\"message_id\":\"m\","
                "\"tool_call_id\":\"t%d\",\"working_dir\":\"/workspace\"}\n",
                i, i) > 0 &&
        fflush(tx) == 0);
  if (!fgets(line, sizeof line, rx)) {
    dprintf(2, "LIVE-RPC-NO-RESULT id=%d eof=%d error=%d\n", i, feof(rx),
            ferror(rx));
    _exit(2);
  }

  if (host) {
    CHECK(fputs(line, host) >= 0 && fflush(host) == 0);
  }
  CHECK(strcmp(line, expected) == 0);
  dprintf(1, "LIVE-RPC controller=%d id=%d ok\n", getpid(), i);
}
#ifdef HOST_WORKER_PROBE
// Operations and paths are fixed here. Only a numeric host challenge enters
// the workspace, and the host independently checks every raw result.
static void tool(FILE *tx, FILE *rx, FILE *host, unsigned n, const char *name,
                 const char *input) {
  CHECK(fprintf(tx, "{\"type\":\"call\",\"id\":%u,\"name\":\"%s\",\"input\":%s,"
                    "\"session_id\":\"quota\",\"message_id\":\"m\",\"tool_call_id\":\"s%u\","
                    "\"working_dir\":\"/workspace\"}\n", 2147483648u + n, name, input, n) > 0);
  CHECK(!fflush(tx));
  char line[8192];
  CHECK(fgets(line, sizeof line, rx) && strchr(line, '\n'));
  CHECK(fputs(line, host) >= 0 && !fflush(host));
}

static void tools(FILE *tx, FILE *rx, FILE *host, unsigned nonce) {
  char input[512];
  snprintf(input, sizeof input, "{\"file_path\":\"/workspace/proof.txt\",\"content\":\"start-%u\\n\"}", nonce);
  tool(tx, rx, host, 0, "write", input);
  tool(tx, rx, host, 1, "edit", "{\"file_path\":\"/workspace/proof.txt\",\"old_string\":\"start\",\"new_string\":\"edited\"}");
  tool(tx, rx, host, 2, "read", "{\"file_path\":\"/workspace/proof.txt\"}");
  snprintf(input, sizeof input, "{\"patch_text\":\"*** Begin Patch\\n*** Add File: patched.txt\\n+sealed-%u\\n*** End Patch\"}", nonce);
  tool(tx, rx, host, 3, "apply_patch", input);
  snprintf(input, sizeof input, "{\"mode\":\"grep\",\"path\":\"/workspace\",\"query\":\"sealed-%u\"}", nonce);
  tool(tx, rx, host, 4, "agentgrep", input);
  tool(tx, rx, host, 5, "bash", "{\"command\":\"read a < proof.txt && read b < patched.txt && echo $a:$b && /bin/bash /bin/mcp-probe.sh $a\",\"intent\":\"verify files\"}");
  tool(tx, rx, host, 6, "bash", "{\"command\":\"/bin/bash /bin/cli-probe.sh\",\"intent\":\"verify CLI\"}");
}

static uint64_t monotonic_ms(void) {
  struct timespec ts;
  CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
  return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int gone(int pid) {
  if (!kill(pid, 0)) return 0;
  CHECK(errno == ESRCH);
  return 1;
}

static int stop_hook(FILE *tx, FILE *rx, FILE *host, int original_peer) {
  const int timeout = original_peer != 0;
  const char *mode = timeout ? "timeout" : "cancel";
  char line[1024];
  uint64_t dispatched = monotonic_ms();
  CHECK(fprintf(tx, "{\"type\":\"run_hook\",\"id\":%u,\"command\":\"while ! test -s .peer-pid; do sleep .01; done; read peer < .peer-pid; sleep 20 </dev/null >/dev/null 2>&1 & kid=$!; echo $$ $kid $peer > .%s-pid; wait\","
              "\"working_dir\":\"/workspace\",\"timeout_ms\":%u}\n",
                timeout ? 2147483683u : 2147483680u, mode, timeout ? 1500u : 30000u) >= 0 && !fflush(tx));
  int pid = 0, kid = 0, peer = 0;
  uint64_t deadline = monotonic_ms() + 5000;
  // The original supervisor cannot see writes in the restored CoW tree.
  // A read RPC while the hook runs also witnesses concurrent dispatch.
  for (unsigned n = 0; n < 500 && monotonic_ms() < deadline; ++n) {
    unsigned id = (timeout ? 2147484200u : 2147483700u) + n;
    CHECK(fprintf(tx, "{\"type\":\"call\",\"id\":%u,\"name\":\"read\",\"input\":{"
                      "\"file_path\":\"/workspace/.%s-pid\"},\"session_id\":\"quota\","
                      "\"message_id\":\"m\",\"tool_call_id\":\"ready%u\","
                      "\"working_dir\":\"/workspace\"}\n", id, mode, n) > 0 && !fflush(tx));
    CHECK(fgets(line, sizeof line, rx) && strchr(line, '\n'));
    unsigned result = 0;
    if (sscanf(line, "{\"type\":\"result\",\"id\":%u,\"output\":\"    1\\t%d %d %d", &result, &pid, &kid, &peer) == 4) {
      CHECK(result == id && strstr(line, "\"error\":null"));
      break;
    }
    if (result != id) dprintf(2, "unexpected hook result: %s", line);
    CHECK(result == id);
    usleep(10000);
  }
  dprintf(1, "hook pid=%d kid=%d\n", pid, kid);
  CHECK(pid > 0 && kid > 0 && pid != kid && !gone(pid) && !gone(kid));
  CHECK(peer > 0 && peer != pid && peer != kid && !gone(peer));
  uint64_t start = monotonic_ms();
  if (timeout) {
    CHECK(fgets(line, sizeof line, rx) && strchr(line, '\n'));
    uint64_t elapsed = monotonic_ms() - dispatched;
    CHECK(elapsed >= 1500 && elapsed < 5000);
    CHECK(fputs(line, host) >= 0 && !fflush(host));
  } else {
    CHECK(fputs("{\"type\":\"cancel\",\"id\":2147483680}\n", tx) >= 0 && !fflush(tx));
  }
  deadline = timeout ? dispatched + 5000 : start + 2000;
  // As session root, reap the exact orphan if group termination left it
  // waitable here. Never signal either PID or consume another task's exit.
  while (monotonic_ms() < deadline && (!gone(pid) || !gone(kid))) {
    int status;
    pid_t got = waitpid(kid, &status, WNOHANG);
    if (got == kid) {
      dprintf(1, "adopted hook child status=%d\n", status);
      CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    } else {
      CHECK(got == 0 || (got < 0 && errno == ECHILD));
    }
    usleep(10000);
  }
  dprintf(1, "after hook shell gone=%d child gone=%d\n", gone(pid), gone(kid));
  CHECK(monotonic_ms() < deadline && gone(pid) && gone(kid));
  CHECK(!gone(peer));
  if (timeout) {
    CHECK(peer == original_peer);
    dprintf(1, "LIVE-TIMEOUT hook and child gone, peer alive\n");
  } else {
    dprintf(1, "cancel dispatch to reap ms=%llu peer=%d\n",
          (unsigned long long)(monotonic_ms() - start), peer);
  }
  return peer;
}

static void concurrent_cancel(FILE *tx, FILE *rx, FILE *host) {
  // Queue every read before consuming any result. Replies may be reordered.
  for (unsigned i = 0; i < 16; ++i)
    CHECK(fprintf(tx, "{\"type\":\"call\",\"id\":%u,\"name\":\"read\",\"input\":{"
                      "\"file_path\":\"/workspace/batch-%u\"},\"session_id\":\"quota\","
                      "\"message_id\":\"m\",\"tool_call_id\":\"batch%u\","
                      "\"working_dir\":\"/workspace\"}\n", 2147483664u + i, i, i) > 0);
  CHECK(!fflush(tx));
  char line[1024];
  for (int i = 0; i < 16; ++i) {
    CHECK(fgets(line, sizeof line, rx) && strchr(line, '\n'));
    CHECK(fputs(line, host) >= 0);
  }
  CHECK(!fflush(host));
  // The peer cannot complete until a post-reap request releases it.
  CHECK(fputs("{\"type\":\"run_hook\",\"id\":2147483682,\"command\":\"echo $$ > .peer-pid; while ! test -f .release-peer; do sleep .05; done; echo independent-peer-ok\","
              "\"working_dir\":\"/workspace\",\"timeout_ms\":15000}\n", tx) >= 0 && !fflush(tx));
  int peer = stop_hook(tx, rx, host, 0);
  stop_hook(tx, rx, host, peer);
  CHECK(fputs("{\"type\":\"run_hook\",\"id\":2147483681,\"command\":\"echo go > .release-peer && echo cancel-followup-ok\","
              "\"working_dir\":\"/workspace\",\"timeout_ms\":5000}\n", tx) >= 0 && !fflush(tx));
  for (int i = 0; i < 2; ++i) {
    CHECK(fgets(line, sizeof line, rx) && strchr(line, '\n'));
    CHECK(fputs(line, host) >= 0 && !fflush(host));
  }
  CHECK(gone(peer));
  dprintf(1, "LIVE-CANCEL hook and child gone, peer completed\n");
}

// A separate task supplies both fresh pipes and a stale alias in one message.
// The receiver waits for sender exit before installing the queued rights.
static int transferred_pipes(int stale, int a[2], int b[2]) {
  int sock[2], rights[5], status;
  CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, sock));
  union { struct cmsghdr align; unsigned char data[CMSG_SPACE(sizeof rights)]; } ctl = {0};
  char tag = 'P';
  struct iovec iov = {&tag, 1};
  struct msghdr msg = {.msg_iov=&iov, .msg_iovlen=1, .msg_control=ctl.data,
                       .msg_controllen=sizeof ctl.data};
  pid_t sender = fork();
  CHECK(sender >= 0);
  if (!sender) {
    CHECK(!close(sock[0]) && !pipe(rights) && !pipe(rights + 2));
    rights[4] = stale;
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof rights);
    memcpy(CMSG_DATA(c), rights, sizeof rights);
    CHECK(sendmsg(sock[1], &msg, 0) == 1);
    _exit(0);
  }
  CHECK(!close(sock[1]) && waitpid(sender, &status, 0) == sender && status == 0);
  tag = 0;
  CHECK(recvmsg(sock[0], &msg, 0) == 1 && tag == 'P' && !(msg.msg_flags & MSG_CTRUNC));
  struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
  CHECK(c && c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS &&
        c->cmsg_len == CMSG_LEN(sizeof rights));
  memcpy(rights, CMSG_DATA(c), sizeof rights);
  CHECK(!close(sock[0]));
  for (int i = 0; i < 5; ++i) {
    CHECK(rights[i] >= 0 && rights[i] != stale);
    for (int j = 0; j < i; ++j) CHECK(rights[i] != rights[j]);
  }
  memcpy(a, rights, 2 * sizeof(int));
  memcpy(b, rights + 2, 2 * sizeof(int));
  return rights[4];
}

// Run inside the restored controller, not its original supervisor. Wait for
// worker exit first so a quota fault cannot make RPC success timing-dependent.
static void restored_limit(void) {
  int max = open("/sys/fs/cgroup/memory.max", O_WRONLY);
  CHECK(max >= 0 && write(max, "max\n", 4) == 4 && !close(max));
  pid_t child = fork();
  CHECK(child >= 0);
  if (!child) {
    const size_t size = 520UL << 20;
    volatile unsigned char *p = mmap(NULL, size, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED);
    for (size_t i = 0; i < size; i += 4096)
      p[i] = 1;
    _exit(0);
  }
  int status;
  CHECK(waitpid(child, &status, 0) == child && WIFSIGNALED(status) &&
        WTERMSIG(status) == SIGKILL);
  const size_t reuse = 16UL << 20;
  volatile unsigned char *p = mmap(NULL, reuse, PROT_READ | PROT_WRITE,
                                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  CHECK(p != MAP_FAILED);
  for (size_t i = 0; i < reuse; i += 4096)
    p[i] = 1 + (i / 4096) % 251;
  for (size_t i = 0; i < reuse; i += 4096)
    CHECK(p[i] == 1 + (i / 4096) % 251);
  CHECK(!munmap((void *)p, reuse));
  dprintf(1, "RESTORED-LIMIT killed and reused 16 MiB\n");
}
#endif
int main(void) {
  int in[2], out[2], status;
  CHECK(pipe(in) == 0 && pipe(out) == 0);
  int worker = fork();
  CHECK(worker >= 0);
  if (!worker) {
    CHECK(dup2(in[0], 0) == 0 && dup2(out[1], 1) == 1);
    close(in[0]);
    close(in[1]);
    close(out[0]);
    close(out[1]);
    execle("/bin/jcode", "jcode", "server", "exec-worker", (char *)0,
           (char *[]){"LD_LIBRARY_PATH=/usr/lib", "HOME=/workspace",
                      "JCODE_NO_TELEMETRY=1", "PATH=/bin", "SHELL=/bin/bash", NULL});
    _exit(127);
  }
  close(in[0]);
  close(out[1]);
  FILE *tx = fdopen(in[1], "w"), *rx = fdopen(out[0], "r");
  CHECK(tx && rx);
  int fd = open("/proc/rk/snapshot", O_RDONLY), id = -1;
  CHECK(fd >= 0);
  rpc(tx, rx, 1, NULL);
  for (int n = 0; n < 8; ++n) {
    id = ioctl(fd, 0x524b0001UL, 1UL);
    if (id >= 0 || errno != EBUSY)
      break;
    usleep(10000);
  }
  CHECK(id >= 0);
  if (!id) {
    CHECK(!fclose(tx) && !fclose(rx));
    CHECK(waitpid(-1, &status, 0) > 0 && status == 0);
#ifdef HOST_WORKER_PROBE
    restored_limit();
#endif
    _exit(0);
  }
  CHECK(!kill(worker, SIGKILL) && waitpid(worker, &status, 0) == worker &&
        WIFSIGNALED(status));
  dprintf(1, "REBIND-REAP\n");
  // The original client never enters the restored tree. A new transport is
  // delegated only after both pipes exist and both worker ends are validated.
  int a[2], b[2];
#ifdef HOST_WORKER_PROBE
  int old_alias = transferred_pipes(fileno(tx), a, b);
#else
  CHECK(!pipe(a) && !pipe(b));
#endif
  struct {
    unsigned long long id;
    unsigned input, output;
  } req = {id, a[0], b[1]};
  int other = fork();
  CHECK(other >= 0);
  if (!other) {
    CHECK(ioctl(fd, 0x524b000aUL, &req) == -1 && errno == EPERM);
    _exit(0);
  }
  CHECK(waitpid(other, &status, 0) == other && status == 0);
  req.output = (unsigned)-1;
  CHECK(ioctl(fd, 0x524b000aUL, &req) == -1 && errno == EBADF);
  req.output = fileno(tx);
  CHECK(ioctl(fd, 0x524b000aUL, &req) == -1 && errno == EINVAL);
#ifdef HOST_WORKER_PROBE
  req.output = old_alias;
  CHECK(ioctl(fd, 0x524b000aUL, &req) == -1 && errno == EINVAL);
  CHECK(!close(old_alias));
  dprintf(1, "REBIND-SCM-STALE-REFUSED\n");
#endif
  req.output = a[1]; /* Correct directions, but both ends of the same pipe. */
  CHECK(ioctl(fd, 0x524b000aUL, &req) == -1 && errno == EINVAL);
  req.output = b[0]; /* A read capability cannot supply a worker output. */
  CHECK(ioctl(fd, 0x524b000aUL, &req) == -1 && errno == EBADF);
  req.input = a[1];
  req.output = b[1];
  CHECK(ioctl(fd, 0x524b000aUL, &req) == -1 && errno == EBADF);
  CHECK(waitpid(-1, &status, WNOHANG) == -1 && errno == ECHILD);
  char probe;
  CHECK(write(a[1], "I", 1) == 1 && read(a[0], &probe, 1) == 1 && probe == 'I');
  CHECK(write(b[1], "O", 1) == 1 && read(b[0], &probe, 1) == 1 && probe == 'O');
  dprintf(1, "REBIND-REFUSED-PIPES-INTACT\n");
  req.input = a[0];
  int restored = ioctl(fd, 0x524b000aUL, &req);
  CHECK(restored > 0);
  CHECK(!close(a[0]) && !close(b[1]) && !fclose(tx) && !fclose(rx));
  tx = fdopen(a[1], "w");
  rx = fdopen(b[0], "r");
  CHECK(tx && rx);
#ifdef HOST_WORKER_PROBE
  /* Only the original supervisor connects, after reap and owner-only rebind.
   * The peer cannot supply operations, paths, snapshot handles or commands. */
  int sock = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(18081),
                             .sin_addr.s_addr = htonl(0x0a000264)};
  CHECK(sock >= 0 && !connect(sock, (struct sockaddr *)&addr, sizeof addr));
  CHECK(write(sock, "RESTORED\n", 9) == 9);
  uint32_t ids[4];
  for (size_t pos = 0; pos < sizeof ids;) {
    ssize_t n = read(sock, (char *)ids + pos, sizeof ids - pos);
    CHECK(n > 0);
    pos += n;
  }
  FILE *host = fdopen(sock, "w");
  CHECK(host);
  for (unsigned j = 0; j < 4; ++j) {
    uint32_t id = ntohl(ids[j]);
    CHECK(id >= 2 && id <= INT32_MAX);
    rpc(tx, rx, (int)id, host);
  }
  tools(tx, rx, host, ntohl(ids[0]));
  concurrent_cancel(tx, rx, host);
  CHECK(!fclose(host));
#else
  rpc(tx, rx, 2, NULL);
#endif
  CHECK(!fclose(tx) && fgetc(rx) == EOF && feof(rx) && !fclose(rx));
  CHECK(waitpid(restored, &status, 0) == restored && status == 0);
  CHECK(!ioctl(fd, 0x524b0004UL, (unsigned long)id));
  dprintf(1, "REBIND-PASS\n");
  return 0;
}
