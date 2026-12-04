/* Disposable UAPI peer. Reports counts only; input is erased without rendering. */
#define _DARWIN_C_SOURCE 1
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <libproc.h>
#ifndef UAPI_MODE
#define UAPI_MODE "errno"
#endif
/* macOS has no explicit_bzero; a volatile store loop is not elided. */
static void erase(void *p, size_t n) {
    volatile unsigned char *b = p;
    while (n--) *b++ = 0;
}
static volatile sig_atomic_t reexec;
static unsigned connections, received, closed_count, executions, queue_full;
static int backlog_errno;
static const char *report_path;
static void wake_exec(int sig) { (void)sig; reexec = 1; }
static void report(void) {
    if (!report_path) return;
    FILE *out = fopen(report_path, "w");
    if (!out) _exit(70);
    fprintf(out, "{\"connections\":%u,\"bytes\":%u,\"closed\":%u,\"executions\":%u,\"queue_full\":%u,\"backlog_errno\":%d}\n",
            connections, received, closed_count, executions, queue_full, backlog_errno);
    if (fflush(out) || fsync(fileno(out))) _exit(71);
    fclose(out);
}
static int send_bytes(int fd, const char *bytes, size_t len) {
    while (len) {
        ssize_t n = write(fd, bytes, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        bytes += n; len -= (size_t)n;
    }
    return 0;
}
static void wait_close(int fd) {
    char bytes[1024];
    for (;;) {
        ssize_t n = read(fd, bytes, sizeof(bytes));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        received += (unsigned)n;
        erase(bytes, sizeof(bytes));
    }
    erase(bytes, sizeof(bytes));
    closed_count++;
    report();
}
int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    signal(SIGUSR1, wake_exec);
    report_path = getenv("SCUPPER_UAPI_REPORT");
    const char *mode = UAPI_MODE;
    int listener = -1;
    struct sockaddr_un address = {0};
    address.sun_family = AF_UNIX;
    address.sun_len = sizeof(address);
    if (argc == 4 && (strcmp(argv[1], "--foreign") == 0 || strcmp(argv[1], "--bound") == 0 || strcmp(argv[1], "--backlog") == 0)) {
        mode = argv[1] + 2; report_path = argv[3];
        if (strlen(argv[2]) >= sizeof(address.sun_path)) return 2;
        strlcpy(address.sun_path, argv[2], sizeof(address.sun_path));
    } else if (argc == 3 && strcmp(argv[1], "--adopt") == 0) {
        listener = atoi(argv[2]); executions = 1;
    } else {
        if (argc != 3 || strcmp(argv[1], "-f") != 0) return 2;
        if (snprintf(address.sun_path, sizeof(address.sun_path), "/var/run/wireguard/%s.sock", argv[2]) >= (int)sizeof(address.sun_path)) return 2;
    }
    if (listener < 0) {
        listener = socket(AF_UNIX, SOCK_STREAM, 0);
        /* Never unlink a pre-existing socket, including a live foreign peer. */
        if (listener < 0 || bind(listener, (struct sockaddr *)&address, sizeof(address))) return 3;
        if (strcmp(mode, "bound") == 0) {
            report();
            for (;;) pause();
        }
        if (listen(listener, strcmp(mode, "backlog") == 0 ? 1 : 8)) return 3;
        if (strcmp(mode, "backlog") == 0) {
            /* Keep queued connections open and never accept. XNU refuses once full.
               A failure is still reported, so the case names it instead of timing out. */
            for (unsigned i = 0; i < 160; i++) {
                int queued = socket(AF_UNIX, SOCK_STREAM, 0);
                if (queued < 0 || fcntl(queued, F_SETFL, O_NONBLOCK)) { backlog_errno = errno; break; }
                if (connect(queued, (struct sockaddr *)&address, sizeof(address)) < 0) {
                    if (errno == ECONNREFUSED || errno == EAGAIN) queue_full = 1;
                    else backlog_errno = errno;
                    close(queued); break;
                }
                connections++;
            }
            report();
            for (;;) pause();
        }
    }
    report();
    for (;;) {
        if (reexec) {
            char number[32]; snprintf(number, sizeof(number), "%d", listener);
            char executable[PROC_PIDPATHINFO_MAXSIZE];
            if (proc_pidpath(getpid(), executable, sizeof(executable)) <= 0) return 4;
            char *args[] = {executable, "--adopt", number, NULL};
            execv(executable, args);
            return 4;
        }
        struct pollfd ready = { .fd = listener, .events = POLLIN };
        if (poll(&ready, 1, 20) <= 0) continue;
        int fd = accept(listener, NULL, NULL);
        if (fd < 0) continue;
        connections++; report();
        if (strcmp(mode, "foreign") == 0) { wait_close(fd); close(fd); continue; }
        if (strcmp(mode, "read-input") == 0) {
            /* Consume one byte, then stop reading, including buffered input. */
            char byte = 0;
            ssize_t n;
            do { n = read(fd, &byte, 1); } while (n < 0 && errno == EINTR);
            if (n > 0) received += (unsigned)n;
            erase(&byte, sizeof(byte)); report();
            /* Never reply. Closure is observed as EOF: macOS reports no POLLHUP on a unix
               stream while unread input remains, so drain the rest without counting it. */
            char rest[1024];
            for (;;) {
                ssize_t m = read(fd, rest, sizeof(rest));
                if (m < 0 && errno == EINTR) continue;
                if (m <= 0) break;
                erase(rest, sizeof(rest));
            }
            erase(rest, sizeof(rest));
            closed_count++; report(); close(fd); continue;
        }
        char input[16384] = {0};
        size_t used = 0;
        int complete = 0;
        while (used < sizeof(input)) {
            ssize_t n = read(fd, input + used, sizeof(input) - used);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            used += (size_t)n; received += (unsigned)n;
            for (size_t i = 1; i < used; ++i) if (input[i-1] == '\n' && input[i] == '\n') complete = 1;
            if (complete) break;
        }
        erase(input, sizeof(input)); report();
        if (!complete) { closed_count++; report(); close(fd); continue; }
        if (strcmp(mode, "first-line") == 0) (void)send_bytes(fd, "errno=0\n", 8);
        else if (strcmp(mode, "errno") == 0) (void)send_bytes(fd, "errno=1\n\n", 9);
        else if (strcmp(mode, "malformed") == 0) (void)send_bytes(fd, "not-errno\n\n", 11);
        else if (strcmp(mode, "oversize") == 0) {
            char bytes[16385]; memset(bytes, 'a', sizeof(bytes));
            (void)send_bytes(fd, bytes, sizeof(bytes));
        } else if (strcmp(mode, "truncated") == 0) {
            (void)send_bytes(fd, "errno=0\n", 8); close(fd); closed_count++; report(); continue;
        } else if (strcmp(mode, "slowloris") == 0) {
            const char *reply = "errno=0\n\n";
            for (size_t i = 0; i < strlen(reply); ++i) {
                if (send_bytes(fd, reply+i, 1)) break;
                usleep(400000);
            }
        } else if (strcmp(mode, "reexec") == 0) (void)send_bytes(fd, "errno=0\n\n", 9);
        /* before-reply and never send nothing after reading the full frame. */
        wait_close(fd); close(fd);
    }
}
