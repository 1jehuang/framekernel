/* Single runnable worker at a time: BOOTTIME brackets real Ring 3 work and
 * separately measures suspension. cpu.stat is the shared, cumulative ledger. */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static long clock_us(int clk) {
    struct timespec t;
    if (syscall(SYS_clock_gettime, clk, &t)) _exit(90);
    return t.tv_sec * 1000000L + t.tv_nsec / 1000;
}
static long usage(void) {
    char buf[512]; long n;
    int fd = open("/sys/fs/cgroup/cpu.stat", O_RDONLY);
    ssize_t len = read(fd, buf, sizeof(buf)-1);
    if (len <= 0 || close(fd)) _exit(91);
    buf[len] = 0;
    if (sscanf(buf, "usage_usec %ld", &n) != 1) _exit(92);
    return n;
}
static void busy(const char *who) {
    long u = usage(), w = clock_us(CLOCK_BOOTTIME);
    do { for (volatile int i=0; i<100000; i++) {} }
    while (clock_us(CLOCK_BOOTTIME)-w < 150000);
    w = clock_us(CLOCK_BOOTTIME)-w; u = usage()-u;
    dprintf(1,"BILL busy %s wall_us=%ld usage_us=%ld\n",who,w,u);
    if (u < w*7/10 || u > w*13/10) _exit(93);
}
int main(void) {
    int fd=open("/proc/rk/snapshot",O_RDONLY);
    busy("parent");
    long base=usage(), start=clock_us(CLOCK_BOOTTIME);
    long id=ioctl(fd,0x524b0001UL,0UL);
    if (id < 0) return 1;
    if (!id) {
        long w=clock_us(CLOCK_BOOTTIME)-start, u=usage()-base;
        dprintf(1,"BILL thaw elapsed_us=%ld ledger_delta_us=%ld\n",w,u);
        if (w<950000 || u<0 || u>=100000) _exit(2);
        busy("restored"); _exit(0);
    }
    struct timespec delay={1,0};
    if (nanosleep(&delay,NULL)) return 3;
    long u=usage()-base;
    dprintf(1,"BILL parent idle_delta_us=%ld\n",u);
    if (u<0 || u>=100000) return 4;
    long pid=ioctl(fd,0x524b0002UL,id); int status;
    if (pid<=0 || waitpid(pid,&status,0)!=pid || status) return 5;
    long total=usage()-base;
    dprintf(1,"BILL parent after reap delta_us=%ld\n",total);
    if (total<100000 || total>=300000 || ioctl(fd,0x524b0004UL,id)) return 6;
    puts("THAW-BILL-PASS"); return 0;
}
