/* Tests tree-internal stdio pipes only, not host-side clients, network
 * connections, durable export/import or external descriptor rebinding. */
#ifdef XBOOT_SCALE
#include "worker_xboot_workspace.h"
#endif
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#define CHECK(x)                                                               \
  do {                                                                         \
    if (!(x)) {                                                                \
      dprintf(2, "LIVE-WORKER-FAIL line=%d %m\n", __LINE__);                   \
      _exit(1);                                                                \
    }                                                                          \
  } while (0)
int main(void) {
  int in[2], out[2], status;
  CHECK(pipe(in) == 0 && pipe(out) == 0);
#ifdef FOOTPRINT_PROBE
  int probe = open("/proc/rk/snapshot", O_RDONLY);
  unsigned long stats[4];
  int warm = ioctl(probe, 0x524b0001UL, 0UL);
  CHECK(warm > 0 && ioctl(probe, 0x524b0004UL, (unsigned long)warm) == 0);
#define SAMPLE(n)                                                              \
  CHECK(ioctl(probe, 0x524b0005UL, stats) == 0 && stats[2] == (n))
  SAMPLE(0);
#endif
#ifdef XBOOT_SCALE
  CHECK(workspace_part("/workspace", 1023, 1) == 0);
#endif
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
                      "JCODE_NO_TELEMETRY=1", NULL});
    _exit(127);
  }
  close(in[0]);
  close(out[1]);
  FILE *tx = fdopen(in[1], "w"), *rx = fdopen(out[0], "r");
  CHECK(tx && rx);
  int fd = open("/proc/rk/snapshot", O_RDONLY), id = -1;
  CHECK(fd >= 0);
  for (int i = 1; i <= 2; ++i) {
#ifdef XBOOT_SCALE
    if (i == 2) {
      for (unsigned p = 0; p < 1024; ++p)
        CHECK(workspace_part("/workspace", p, 0) == 0);
      dprintf(1, "WORKER-XBOOT-BYTES preseeded=1072693248 snapshot=1048576\n");
    }
#endif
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

    CHECK(strcmp(line, expected) == 0);
    dprintf(1, "LIVE-RPC controller=%d id=%d ok\n", getpid(), i);
#ifdef FOOTPRINT_PROBE
    {
#else
    if (i == 1) {
#endif
#ifdef FOOTPRINT_PROBE
      if (i == 1)
        SAMPLE(0);
#endif
      /* A completed RPC does not imply every worker thread is parked. */
      for (unsigned attempt = 1;; ++attempt) {
        id = ioctl(fd, 0x524b0001UL, 1UL);
        if (id >= 0 || errno != EBUSY)
          break;
        if (attempt == 8) {
          dprintf(2, "freeze EBUSY persisted for %u attempts\n", attempt);
          _exit(1);
        }
        dprintf(1, "freeze EBUSY attempt=%u retrying\n", attempt);
        CHECK(usleep(10000) == 0);
      }
      CHECK(id >= 0);
#ifdef FOOTPRINT_PROBE
      CHECK(id > 0);
      if (i == 2) {
        CHECK(kill(worker, SIGKILL) == 0 &&
              waitpid(worker, &status, 0) == worker && WIFSIGNALED(status));
      }
      SAMPLE(1);
      CHECK(ioctl(probe, 0x524b0004UL, (unsigned long)id) == 0);
      SAMPLE(0);
      if (i == 1)
        continue;
      puts("FOOTPRINT-PASS");
      return 0;
#endif
      dprintf(1, "LIVE-FREEZE controller=%d snapshot=%d\n", getpid(), id);
      if (id)
        break;
    }
  }
  if (id)
    CHECK(kill(worker, SIGKILL) == 0);
  CHECK(fclose(tx) == 0);
  if (!id)
    CHECK(fgetc(rx) == EOF && feof(rx));
  CHECK(fclose(rx) == 0);
  int pid = waitpid(-1, &status, 0);
  CHECK(pid > 0 && (id ? WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL
                       : status == 0));
  if (!id) {
    /* Virtual PIDs may be preserved. Original death before THAW, rather
     * than numeric PID inequality, proves this is the restored worker. */
    dprintf(1, "LIVE-RESTORED worker=%d original=%d\n", pid, worker);
    _exit(0);
  }
  CHECK(pid == worker);
  dprintf(1, "LIVE-REAP original=%d\n",
          worker); /* Reap the original before thaw can service RPC 2. */
#ifdef PORTABLE_PROBE
  /* Allocate after FREEZE so the export buffer is not part of the image. */
  size_t cap = 256UL << 20;
  void *buf = mmap(NULL, cap, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  CHECK(buf != MAP_FAILED);
  unsigned long ex[] = {(unsigned long)id, (unsigned long)buf, cap};
  int n = ioctl(fd, 0x524b0008UL, ex);
  if (n < 0) {
    int err = errno;
    dprintf(1, "PORTABLE-EXPORT errno=%d\n", err);
    return 1;
  }
  CHECK(n > 0 && (size_t)n <= cap);
#ifdef CROSS_BOOT_EXPORT
  CHECK(ioctl(fd, 0x524b0004UL, (unsigned long)id) == 0);
  /* Diagnose the same sealed bytes before transfer. Never thaw here. */
  unsigned long probe[] = {(unsigned long)buf, (unsigned long)n};
  int local = ioctl(fd, 0x524b0009UL, probe);
  dprintf(1, "XBOOT-LOCAL-IMPORT handle=%d errno=%d\n", local,
          local < 0 ? errno : 0);
  CHECK(local > 0 && ioctl(fd, 0x524b0004UL, (unsigned long)local) == 0);
  printf("XBOOT-IMG n=%d\n", n);
  for (int off = 0; off < n;) {
    char line[4097];
    int k = n - off < 2048 ? n - off : 2048;
    for (int j = 0; j < k; ++j) {
      unsigned char b = ((unsigned char *)buf)[off + j];
      line[2*j] = "0123456789abcdef"[b >> 4];
      line[2*j+1] = "0123456789abcdef"[b & 15];
    }
    line[2*k] = '\n';
    CHECK(fwrite(line, 1, 2*k+1, stdout) == (size_t)(2*k+1));
    off += k;
  }
  puts("XBOOT-END");
  return fflush(stdout) != 0;
#endif
  unsigned long im[] = {(unsigned long)buf, (unsigned long)n};
  dprintf(1, "PORTABLE-EXPORT sealed_bytes=%d\n", n);
  int imported = ioctl(fd, 0x524b0009UL, im);
  dprintf(1, "PORTABLE-IMPORT handle=%d errno=%d\n", imported,
          imported < 0 ? errno : 0);
  CHECK(imported > 0 && imported != id);
  CHECK(ioctl(fd, 0x524b0004UL, (unsigned long)id) == 0);
  dprintf(1, "PORTABLE-DROP source=%d thaw_handle=%d\n", id, imported);
  id = imported;
#endif
  int restored = ioctl(fd, 0x524b0002UL, (unsigned long)id);
  CHECK(restored > 0);
  CHECK(waitpid(restored, &status, 0) == restored && status == 0 &&
        ioctl(fd, 0x524b0004UL, (unsigned long)id) == 0);
#ifdef PORTABLE_PROBE
  puts("PORTABLE-PASS");
#else
  dprintf(1, "LIVE-WORKER-PASS original=%d restored_controller=%d\n", worker,
          restored);
#endif
  return 0;
}
