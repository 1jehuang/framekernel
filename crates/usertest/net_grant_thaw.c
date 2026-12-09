/* Ring 3 contract: fork inherits an exact launch grant; thaw cannot replay it. */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static int check_udp(unsigned port, int allowed) {
    struct sockaddr_in ep = {.sin_family = AF_INET, .sin_port = htons(port)};
    if (inet_pton(AF_INET, "10.0.2.2", &ep.sin_addr) != 1) return 0;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return 0;
    int rc = connect(fd, (struct sockaddr *)&ep, sizeof(ep));
    int ok = allowed ? rc == 0 : rc < 0 && errno == EACCES;
    return close(fd) == 0 && ok;
}

static int reaped(long pid) {
    int status;
    return pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

int main(void) {
    if (!check_udp(18080, 1) || !check_udp(18081, 0)) return 1;
    pid_t child = fork();
    if (child == 0) _exit(check_udp(18080, 1) && check_udp(18081, 0) ? 0 : 2);
    if (!reaped(child)) return 3;
    int snap = open("/proc/rk/snapshot", O_RDONLY);
    if (snap < 0) return 4;
    if (prctl(PR_GET_NO_NEW_PRIVS, 0L, 0L, 0L, 0L) != 0) return 8;
    long id = ioctl(snap, 0x524b0001UL, 0UL); /* RK_FREEZE */
    if (id == 0) {
        if (!check_udp(18080, 0) || prctl(PR_GET_NO_NEW_PRIVS, 0L, 0L, 0L, 0L) != 1) _exit(5);
        if (prctl(PR_SET_NO_NEW_PRIVS, 0L, 0L, 0L, 0L) != -1 || errno != EINVAL) _exit(10);
        _exit(prctl(PR_GET_NO_NEW_PRIVS, 0L, 0L, 0L, 0L) == 1 ? 0 : 11);
    }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) != 0) return 9;
    if (id < 0 || !reaped(ioctl(snap, 0x524b0002UL, id))) return 6;
    if (!check_udp(18080, 1) || ioctl(snap, 0x524b0004UL, id) != 0) return 7;
    puts("THAW authority: restored no_new_privs remained set after prctl clear returned EINVAL");
    puts("NET grant: fork inherited endpoint, thaw denied it, source retained it");
    return 0;
}
