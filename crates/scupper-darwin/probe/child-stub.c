/* Foreground handoff adversaries. All modes have a hard lifetime. */
#define _DARWIN_C_SOURCE 1
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/sys_domain.h>
#include <sys/un.h>

#ifndef STUB_MODE
#define STUB_MODE 1
#endif
int main(int argc, char **argv) {
    alarm(30);
    if (argc != 3 || strcmp(argv[1], "-f") || !getenv("WG_TUN_FD") ||
        strcmp(getenv("WG_TUN_FD"), "3")) return 2;
#if STUB_MODE != 4 && STUB_MODE != 3 && STUB_MODE != 5
    close(3);
#endif
#if STUB_MODE == 1 || STUB_MODE == 3
    int fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    struct ctl_info info = {0};
    strlcpy(info.ctl_name, "com.apple.net.utun_control", sizeof(info.ctl_name));
    if (fd < 0 || ioctl(fd, CTLIOCGINFO, &info)) return 3;
    struct sockaddr_ctl ctl = {.sc_len = sizeof(ctl), .sc_family = AF_SYSTEM,
        .ss_sysaddr = AF_SYS_CONTROL, .sc_id = info.ctl_id};
    if (connect(fd, (struct sockaddr *)&ctl, sizeof(ctl))) return 4;
#if STUB_MODE == 3
    if (dup2(fd, 200) != 200) return 8;
    close(fd);
#endif
#endif
    struct sockaddr_un address = {.sun_len = sizeof(address), .sun_family = AF_UNIX};
    if (snprintf(address.sun_path, sizeof(address.sun_path), "/var/run/wireguard/%s.sock",
#if STUB_MODE == 5
        "utun999999")
#else
        argv[2])
#endif
        >= (int)sizeof(address.sun_path)) return 5;
    int listener = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listener < 0 || bind(listener, (struct sockaddr *)&address, sizeof(address))) return 6;
#if STUB_MODE == 4
    /* A protected socket inode and the correct live shared utun, without listen. */
    close(listener);
#else
    if (listen(listener, 4)) return 7;
#endif
#if STUB_MODE == 3
    /* fd 3 matches, fd 200 is a stable mismatch. Other listed sockets race
       through close/socket/file replacement; no race can authorize identity. */
    int churn[128];
    for (int i = 0; i < 128; ++i) churn[i] = socket(AF_UNIX, SOCK_STREAM, 0);
    for (;;) {
        for (int i = 0; i < 128; ++i) {
            if (churn[i] >= 0) close(churn[i]);
            int file = open("/dev/null", O_RDONLY);
            if (file >= 0) close(file);
            churn[i] = socket(AF_UNIX, SOCK_STREAM, 0);
        }
    }
#else
    sleep(25);
#endif
    return 0;
}
