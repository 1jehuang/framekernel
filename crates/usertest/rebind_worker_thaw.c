#ifdef HOST_WORKER_PROBE
#include <arpa/inet.h>
#include <stdint.h>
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
  tool(tx, rx, host, 5, "bash", "{\"command\":\"read a < proof.txt && read b < patched.txt && echo $a:$b\",\"intent\":\"verify files\"}");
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
  CHECK(!pipe(a) && !pipe(b));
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
