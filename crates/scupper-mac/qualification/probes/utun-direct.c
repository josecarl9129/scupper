#include "utun.h"
#include <stddef.h>

/* Every required row is emitted once, even when a prerequisite is unavailable.
   Observation-only rows deliberately use a different event type. */
static const char *required[] = {"spawn",
                                 "alive",
                                 "socket",
                                 "kernel_socket",
                                 "uapi",
                                 "offsets",
                                 "shared_identity",
                                 "independent_identity",
                                 "dup_identity",
                                 "uapi_peer",
                                 "child_killed",
                                 "held_after_child",
                                 "release_after_close",
                                 "holder_killed",
                                 "held_after_holder",
                                 "release_after_both",
                                 "cleanup"};
static bool seen[sizeof(required) / sizeof(required[0])];
static bool failed, unavailable;
static bool measurement_only;
static const char *phase = "real";
static bool processes_clean = true, paths_clean = true;
static void row(const char *id, int ok) {
  if (!measurement_only) {
    for (size_t i = 0; i < sizeof(required) / sizeof(required[0]); ++i)
      if (!strcmp(id, required[i]))
        seen[i] = true;
    failed |= ok == 0;
    unavailable |= ok < 0;
  }
  event(measurement_only ? "direct-measurement" : "direct-result");
  fputs(",\"id\":", stdout);
  string(id);
  fputs(",\"phase\":", stdout);
  string(phase);
  fputs(",\"status\":", stdout);
  string(ok < 0 ? "env_error" : ok ? "pass" : "fail");
  fputs(",\"raw\":{", stdout);
}
static void measurement(const char *id, int ok) {
  event("direct-measurement");
  fputs(",\"id\":", stdout);
  string(id);
  fputs(",\"phase\":", stdout);
  string(phase);
  fputs(",\"status\":", stdout);
  string(ok < 0 ? "env_error" : ok ? "pass" : "fail");
  fputs(",\"raw\":{", stdout);
}
static void missing(const char *id, const char *why) {
  row(id, -1);
  fputs("\"reason\":", stdout);
  string(why);
  fputs("}}", stdout);
}

static int log_read = -1, log_file = -1;
static size_t log_bytes, log_discarded;
static bool log_error;
static void logs(void) {
  char buf[4096];
  ssize_t n;
  while (log_read >= 0 && (n = read(log_read, buf, sizeof(buf))) > 0) {
    size_t keep = (size_t)n;
    if (keep > 65536 - log_bytes)
      keep = 65536 - log_bytes;
    if (keep && write(log_file, buf, keep) != (ssize_t)keep)
      log_error = true;
    log_bytes += keep;
    log_discarded += (size_t)n - keep;
  }
}
static int start_log(const char *tag) {
  char path[PATH_MAX];
  snprintf(path, sizeof(path), "%s/direct-%s-stderr.txt", qual_out, tag);
  log_file = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if (log_file < 0) {
    measurement("stderr-open", -1);
    printf("\"errno\":%d,\"path\":", errno);
    string(path);
    fputs("}}", stdout);
    return -1;
  }
  int p[2];
  high_pipe(p);
  log_read = p[0];
  if (fcntl(log_read, F_SETFL, O_NONBLOCK)) {
    close(p[0]);
    close(p[1]);
    close(log_file);
    log_read = log_file = -1;
    return -1;
  }
  log_bytes = log_discarded = 0;
  log_error = false;
  return p[1];
}
static void finish_log(void) {
  logs();
  measurement("stderr-capture", !log_error);
  printf("\"bytes\":%zu,\"discarded\":%zu,\"cap\":65536,\"write_error\":%s}}",
         log_bytes, log_discarded, log_error ? "true" : "false");
  if (log_read >= 0)
    close(log_read);
  if (log_file >= 0)
    close(log_file);
  log_read = log_file = -1;
}
static void tick(void) {
  logs();
  pause_ms(50);
}
static bool live(pid_t pid) {
  struct proc_bsdinfo p = {0};
  return pid > 1 &&
         proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &p, sizeof(p)) ==
             (int)sizeof(p) &&
         p.pbi_status != 5; /* SZOMB */
}
static bool stop(pid_t pid) {
  if (pid <= 1)
    return false;
  errno = 0;
  int rc = kill(pid, SIGKILL), error = errno, status = 0;
  pid_t w = 0;
  int wait_error = 0;
  uint64_t until = millis() + 2000;
  do {
    logs();
    w = waitpid(pid, &status, WNOHANG);
    wait_error = w < 0 ? errno : 0;
    if (w == pid || (w < 0 && wait_error == ECHILD && !live(pid)))
      break;
    tick();
  } while (millis() < until);
  measurement("stop", rc == 0 && !live(pid));
  printf("\"pid\":%d,\"kill_rc\":%d,\"kill_errno\":%d,\"wait_rc\":%d,"
         "\"wait_status\":%d,\"alive\":%s}}",
         pid, rc, error, w, status, live(pid) ? "true" : "false");
  /* An orphaned wireguard-go is reaped by launchd. Require disappearance. */
  if (w < 0 && wait_error == ECHILD) {
    while (kill(pid, 0) == 0 && millis() < until)
      tick();
    bool gone = kill(pid, 0) < 0 && errno == ESRCH;
    processes_clean &= gone;
    return rc == 0 && gone;
  }
  processes_clean &= w == pid;
  return rc == 0 && w == pid && WIFSIGNALED(status) &&
         WTERMSIG(status) == SIGKILL;
}

/* No exec wrapper: these actions are applied directly to pinned wireguard-go.
   Record all API return codes, including destruction of initialized objects. */
static pid_t direct(const char *path, int fd, const char *name, int errfd,
                    bool required_spawn) {
  posix_spawnattr_t attr;
  posix_spawn_file_actions_t actions;
  int codes[20] = {0}, used = 0;
  bool attr_ok = false, actions_ok = false;
  pid_t pid = -1;
  sigset_t empty, defaults;
#define STEP(call)                                                             \
  do {                                                                         \
    int code = (call);                                                         \
    codes[used++] = code;                                                      \
    if (code)                                                                  \
      goto done;                                                               \
  } while (0)
  STEP(sigemptyset(&empty));
  STEP(sigfillset(&defaults));
  STEP(sigdelset(&defaults, SIGKILL));
  STEP(sigdelset(&defaults, SIGSTOP));
  STEP(posix_spawnattr_init(&attr));
  attr_ok = true;
  STEP(posix_spawn_file_actions_init(&actions));
  actions_ok = true;
  STEP(posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGDEF |
                                           POSIX_SPAWN_SETSIGMASK |
                                           POSIX_SPAWN_CLOEXEC_DEFAULT));
  STEP(posix_spawnattr_setsigdefault(&attr, &defaults));
  STEP(posix_spawnattr_setsigmask(&attr, &empty));
  STEP(posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0));
  STEP(posix_spawn_file_actions_addopen(&actions, 1, "/dev/null", O_WRONLY, 0));
  STEP(posix_spawn_file_actions_adddup2(&actions, errfd, 2));
  STEP(posix_spawn_file_actions_adddup2(&actions, fd, 3));
  char *env[] = {"PATH=/usr/bin:/bin", "WG_TUN_FD=3", "LOG_LEVEL=verbose",
                 NULL};
  char *args[] = {(char *)path, "-f", (char *)name, NULL};
  STEP(posix_spawn(&pid, path, &actions, &attr, args, env));
done:
  if (actions_ok)
    codes[used++] = posix_spawn_file_actions_destroy(&actions);
  if (attr_ok)
    codes[used++] = posix_spawnattr_destroy(&attr);
  bool ok = pid > 1;
  for (int i = 0; i < used; ++i)
    ok &= codes[i] == 0;
  if (pid > 1)
    journal_child(pid, "child");
  if (required_spawn)
    row("spawn", ok ? 1 : -1);
  else
    measurement("spawn", ok ? 1 : -1);
  printf("\"pid\":%d,\"source_fd\":%d,\"source_getfd\":%d,\"return_codes\":[",
         pid, fd, fcntl(fd, F_GETFD));
  for (int i = 0; i < used; ++i)
    printf("%s%d", i ? "," : "", codes[i]);
  fputs("],\"child_fd3_getfd\":\"not observable\",\"reason\":", stdout);
  string(ok ? "" : "posix_spawn setup or execution failed");
  fputs("}}", stdout);
#undef STEP
  return pid;
}
static bool info(pid_t pid, int fd, struct socket_fdinfo *p) {
  memset(p, 0, sizeof(*p));
  errno = 0;
  int n = proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, p, sizeof(*p));
  int error = errno;
  measurement("socket-info", n == (int)sizeof(*p) ? 1 : -1);
  printf("\"pid\":%d,\"fd\":%d,\"returned\":%d,\"errno\":%d,\"family\":%d,"
         "\"kind\":%d,\"soi_so\":%" PRIu64 ",\"kcsi_unit\":%u}}",
         pid, fd, n, error, p->psi.soi_family, p->psi.soi_kind, p->psi.soi_so,
         p->psi.soi_proto.pri_kern_ctl.kcsi_unit);
  return n == (int)sizeof(*p);
}
static unsigned unit_of(const char *name) {
  return (unsigned)strtoul(
      name + 4, NULL, 10); /* interface suffix; control unit is suffix + 1 */
}
static void path_for(char path[128], const char *name) {
  snprintf(path, 128, "/var/run/wireguard/%s.sock", name);
}
static bool reserve_path(const char *name) {
  char path[128];
  path_for(path, name);
  struct stat st;
  if (!lstat(path, &st) || errno != ENOENT) {
    measurement("path-reservation", -1);
    printf("\"errno\":%d,\"reason\":\"socket path unavailable\",\"path\":",
           errno);
    string(path);
    fputs("}}", stdout);
    return false;
  }
  resource("socket", path);
  return true;
}
static void remove_path(const char *name) {
  char path[128];
  path_for(path, name);
  if (unlink(path) && errno != ENOENT) {
    paths_clean = false;
    measurement("unlink", -1);
    printf("\"errno\":%d,\"path\":", errno);
    string(path);
    fputs("}}", stdout);
  }
}
static int connect_uapi(const char *name) {
  struct sockaddr_un sa = {.sun_len = sizeof(sa), .sun_family = AF_UNIX};
  snprintf(sa.sun_path, sizeof(sa.sun_path), "/var/run/wireguard/%s.sock",
           name);
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd >= 0 && !connect(fd, (struct sockaddr *)&sa, sizeof(sa)))
    return fd;
  int error = errno;
  if (fd >= 0)
    close(fd);
  errno = error;
  return -1;
}
static void examine(pid_t pid, const char *name, unsigned unit, uint64_t own,
                    bool own_observed) {
  uint64_t start = millis(), appeared = 0;
  int api = -1, status = 0;
  bool alive = true;
  while (millis() - start < 5000) {
    if (api < 0) {
      api = connect_uapi(name);
      if (api >= 0)
        appeared = millis() - start;
    }
    if (millis() - start <= 3000)
      alive &= live(pid);
    if (millis() - start >= 3000 && api >= 0)
      break;
    tick();
  }
  alive &= live(pid);
  row("alive", alive);
  printf("\"pid\":%d,\"alive\":%s,\"observed_ms\":%" PRIu64 "}}", pid,
         alive ? "true" : "false", millis() - start);
  row("socket", api >= 0);
  printf("\"fd\":%d,\"appeared_ms\":%" PRIu64 ",\"name\":", api, appeared);
  string(name);
  fputs("}}", stdout);
  int n = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
  /* Allocate headroom for descriptors opened between the two observations. */
  size_t capacity = n > 0 ? (size_t)n + 128 * sizeof(struct proc_fdinfo) : 0;
  struct proc_fdinfo *fds = capacity ? calloc(1, capacity) : NULL;
  errno = 0;
  n = fds ? proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, (int)capacity) : -1;
  int fd_error = errno, matches = 0;
  bool same = true, observed = n > 0 && (size_t)n < capacity;
  measurement("child-fds", observed ? 1 : -1);
  printf("\"returned\":%d,\"errno\":%d,\"capacity\":%zu,\"fds\":[", n, fd_error,
         capacity);
  for (int i = 0; i < n / (int)sizeof(*fds); ++i)
    printf("%s{\"fd\":%d,\"type\":%u}", i ? "," : "", fds[i].proc_fd,
           fds[i].proc_fdtype);
  fputs("]}}", stdout);
  for (int i = 0; i < n / (int)sizeof(*fds); ++i) {
    if (fds[i].proc_fdtype != PROX_FDTYPE_SOCKET)
      continue;
    struct socket_fdinfo p;
    if (!info(pid, fds[i].proc_fd, &p)) {
      observed = false;
      continue;
    }
    if (p.psi.soi_family == AF_SYSTEM && p.psi.soi_kind == SOCKINFO_KERN_CTL &&
        p.psi.soi_proto.pri_kern_ctl.kcsi_unit == unit + 1 &&
        !strcmp(p.psi.soi_proto.pri_kern_ctl.kcsi_name,
                "com.apple.net.utun_control")) {
      ++matches;
      same &= p.psi.soi_so != 0 && p.psi.soi_so == own;
    }
  }
  free(fds);
  row("kernel_socket", observed ? matches > 0 : -1);
  printf(
      "\"matches\":%d,\"unit\":%u,\"observed\":%s,\"reason\":\"fd census\"}}",
      matches, unit, observed ? "true" : "false");
  row("shared_identity",
      observed && own_observed ? matches > 0 && same && own != 0 : -1);
  printf("\"matches\":%d,\"all_equal_nonzero\":%s,\"own\":%" PRIu64
         ",\"reason\":\"socket census\"}}",
         matches, same ? "true" : "false", own);
  if (api < 0) {
    missing("uapi", "UAPI socket unavailable");
    missing("uapi_peer", "UAPI socket unavailable");
    return;
  }
  pid_t peer = -1;
  socklen_t len = sizeof(peer);
  errno = 0;
  int rc = getsockopt(api, SOL_LOCAL, LOCAL_PEERPID, &peer, &len),
      error = errno;
  row("uapi_peer", rc ? -1 : len == sizeof(peer) && peer == pid);
  printf("\"rc\":%d,\"errno\":%d,\"peer\":%d,\"pid\":%d,\"length\":%u,"
         "\"expected_length\":%zu,\"reason\":\"LOCAL_PEERPID\"}}",
         rc, error, peer, pid, len, sizeof(peer));
  struct timeval timeout = {.tv_sec = 1};
  if (setsockopt(api, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
      setsockopt(api, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout))) {
    missing("uapi", "socket timeout setup failed");
    close(api);
    return;
  }
  char reply[16384] = {0};
  size_t used = 0;
  errno = 0;
  ssize_t sent = write(api, "get=1\n\n", 7), last = 0;
  error = errno;
  while (sent == 7 && used < sizeof(reply) - 1) {
    last = read(api, reply + used, sizeof(reply) - used - 1);
    if (last <= 0)
      break;
    used += (size_t)last;
    if (used >= 2 && !strcmp(reply + used - 2, "\n\n"))
      break;
  }
  status = used >= 9 && !strcmp(reply + used - 9, "errno=0\n\n");
  row("uapi", status);
  printf("\"sent\":%zd,\"last_read\":%zd,\"errno\":%d,\"write_errno\":%d,"
         "\"reply\":",
         sent, last, errno, error);
  string(reply);
  fputs("}}", stdout);
  close(api);
}
static void occupied(const char *id, const char *name, unsigned unit,
                     pid_t pid) {
  char other[IFNAMSIZ] = {0};
  errno = 0;
  int test = utun(unit + 1, other), error = errno;
  bool present = if_nametoindex(name) != 0, alive = pid <= 1 || live(pid);
  row(id, present && test < 0 && error == EBUSY && alive);
  printf("\"present\":%s,\"connect_rc\":%d,\"errno\":%d,\"child_alive\":%s}}",
         present ? "true" : "false", test, error, alive ? "true" : "false");
  if (test >= 0)
    close(test);
}
static void released(const char *id, const char *name, unsigned unit,
                     bool killed) {
  uint64_t start = millis();
  int test = -1, error = 0;
  bool present;
  bool require_free = !strcmp(id, "release_after_both");
  do {
    char other[IFNAMSIZ] = {0};
    test = utun(unit + 1, other);
    error = errno;
    if (test >= 0)
      close(test);
    present = if_nametoindex(name) != 0;
    if (test >= 0 || (!require_free && !present))
      break;
    tick();
  } while (millis() - start < 5000);
  row(id, require_free ? killed && test >= 0 : test >= 0 || !present);
  printf("\"connect_rc\":%d,\"errno\":%d,\"present\":%s,\"elapsed_ms\":%" PRIu64
         ",\"poll_ms\":50,\"child_killed\":%s}}",
         test, error, present ? "true" : "false", millis() - start,
         killed ? "true" : "false");
}

/* Self-spawned modes are gated and journaled by spawn.h before doing work. */
struct holder_report {
  pid_t pid;
  int error;
  unsigned unit;
  char name[IFNAMSIZ];
};
static int holder(char **argv) {
  await_gate();
  qual_out = argv[2];
  qual_self = argv[0];
  struct holder_report r = {.pid = -1};
  int fd = utun(0, r.name);
  if (fd >= 0) {
    r.unit = unit_of(r.name);
    if (reserve_path(r.name))
      r.pid = direct(argv[3], fd, r.name, 5, false);
    r.error = errno;
  } else
    r.error = errno;
  if (write(3, &r, sizeof(r)) != (ssize_t)sizeof(r)) {
    stop(r.pid);
    if (fd >= 0)
      close(fd);
    return 2;
  }
  /* Parent keeps a gate open until it has read the report. EOF is recovery. */
  char c;
  if (read(6, &c, 1) <= 0) {
    stop(r.pid);
    if (fd >= 0)
      close(fd);
    if (r.pid > 1)
      remove_path(r.name);
    return 0;
  }
  for (;;)
    pause();
}
static pid_t self_mode(char *const args[], int fd3, int fd5, int fd6) {
  /* spawn_with_env supplies the durable exec gate at fd 4. Pass extra sources
     through dup2 actions using an explicit gated self-spawn below. */
  int gate[2];
  high_pipe(gate);
  posix_spawnattr_t attr;
  posix_spawn_file_actions_t actions;
  bool a = false, b = false;
  pid_t pid = -1;
  int rc = posix_spawnattr_init(&attr);
  if (!rc) {
    a = true;
    rc = posix_spawn_file_actions_init(&actions);
  }
  if (!rc) {
    b = true;
    rc = posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT);
  }
  if (!rc)
    rc = posix_spawn_file_actions_adddup2(&actions, fd3, 3);
  if (!rc)
    rc = posix_spawn_file_actions_adddup2(&actions, gate[0], 4);
  if (!rc && fd5 >= 0)
    rc = posix_spawn_file_actions_adddup2(&actions, fd5, 5);
  if (!rc && fd6 >= 0)
    rc = posix_spawn_file_actions_adddup2(&actions, fd6, 6);
  for (int i = 0; !rc && i < 3; ++i)
    rc = posix_spawn_file_actions_addopen(&actions, i, "/dev/null",
                                          i ? O_WRONLY : O_RDONLY, 0);
  char *env[] = {"PATH=/usr/bin:/bin", NULL};
  if (!rc)
    rc = posix_spawn(&pid, args[0], &actions, &attr, args, env);
  int destroy_actions = b ? posix_spawn_file_actions_destroy(&actions) : 0;
  int destroy_attr = a ? posix_spawnattr_destroy(&attr) : 0;
  close(gate[0]);
  if (pid > 1) {
    journal_child(pid, "child");
    if (write(gate[1], "x", 1) != 1) {
      stop(pid);
      pid = -1;
    }
  }
  close(gate[1]);
  measurement("self-spawn", !rc && !destroy_actions && !destroy_attr ? 1 : -1);
  printf("\"rc\":%d,\"destroy_actions\":%d,\"destroy_attr\":%d,\"pid\":%d}}",
         rc, destroy_actions, destroy_attr, pid);
  return pid;
}
static void holder_lifetime(const char *wg) {
  int p[2], gate[2];
  high_pipe(p);
  high_pipe(gate);
  int errfd = start_log("holder");
  if (errfd < 0) {
    close(p[0]);
    close(p[1]);
    close(gate[0]);
    close(gate[1]);
    return;
  }
  char *args[] = {(char *)qual_self, "--direct-holder", (char *)qual_out,
                  (char *)wg, NULL};
  pid_t h = self_mode(args, p[1], errfd, gate[0]);
  close(p[1]);
  close(errfd);
  close(gate[0]);
  struct holder_report r = {.pid = -1};
  struct pollfd wait = {.fd = p[0], .events = POLLIN};
  if (h > 1 && poll(&wait, 1, 8000) > 0 &&
      read(p[0], &r, sizeof(r)) == (ssize_t)sizeof(r) && r.pid > 1) {
    journal_child(r.pid, "child");
    measurement("holder-report", 1);
    printf("\"holder\":%d,\"pid\":%d,\"name\":", h, r.pid);
    string(r.name);
    printf(",\"unit\":%u,\"errno\":%d}}", r.unit, r.error);
    /* Leave the holder blocked on its parent pipe, then kill it. */
    uint64_t until = millis() + 3000;
    while (millis() < until && live(r.pid))
      tick();
    bool killed = stop(h);
    row("holder_killed", killed);
    printf("\"killed\":%s}}", killed ? "true" : "false");
    occupied("held_after_holder", r.name, r.unit, r.pid);
    bool child_killed = stop(r.pid);
    released("release_after_both", r.name, r.unit, child_killed);
    remove_path(r.name);
  } else {
    close(gate[1]);
    gate[1] = -1;
    /* EOF lets a live holder kill and reap its child before it exits. */
    uint64_t until = millis() + 2500;
    int status;
    while (h > 1 && waitpid(h, &status, WNOHANG) == 0 && millis() < until)
      tick();
    if (live(h))
      stop(h);
  }
  close(p[0]);
  if (gate[1] >= 0)
    close(gate[1]);
  finish_log();
}

static int accept_helper(void) {
  await_gate();
  char c;
  /* No call on the inherited listener precedes this explicit grant. */
  if (read(5, &c, 1) != 1)
    return 2;
  int fd = accept(3, NULL, NULL);
  if (fd < 0)
    return 2;
  if (write(6, "a", 1) != 1) {
    close(fd);
    return 2;
  }
  read(5, &c, 1);
  close(fd);
  return 0;
}
static void peers(unsigned mode) {
  char path[PATH_MAX];
  snprintf(path, sizeof(path), "%s/peer-%u.sock", qual_out, mode);
  struct sockaddr_un sa = {.sun_len = sizeof(sa), .sun_family = AF_UNIX};
  if (strlen(path) >= sizeof(sa.sun_path)) {
    measurement("listener-peer", -1);
    printf("\"mode\":%u,\"reason\":\"UNIX path too long\"}}", mode);
    return;
  }
  strcpy(sa.sun_path, path);
  int low = socket(AF_UNIX, SOCK_STREAM, 0), listener = -1, client = -1,
      accepted = -1;
  int gate[2] = {-1, -1}, ack[2] = {-1, -1};
  pid_t pid = -1;
  if (low < 0) {
    measurement("listener-peer", -1);
    printf("\"mode\":%u,\"errno\":%d}}", mode, errno);
    return;
  }
  listener = high_fd(low);
  close(low);
  resource("socket", path);
  int rc = bind(listener, (struct sockaddr *)&sa, sizeof(sa));
  bool bound = rc == 0;
  if (!rc)
    rc = listen(listener, 4);
  if (rc)
    goto done;
  if (mode) {
    high_pipe(gate);
    high_pipe(ack);
    char *args[] = {(char *)qual_self, "--direct-accept", NULL};
    pid = self_mode(args, listener, gate[0], ack[1]);
    close(gate[0]);
    gate[0] = -1;
    close(ack[1]);
    ack[1] = -1;
    if (pid < 0) {
      rc = -1;
      goto done;
    }
    if (mode == 1 && write(gate[1], "x", 1) != 1) {
      rc = -1;
      goto done;
    }
  }
  client = socket(AF_UNIX, SOCK_STREAM, 0);
  rc = client < 0 ? -1 : connect(client, (struct sockaddr *)&sa, sizeof(sa));
  if (rc)
    goto done;
  pid_t before = -1, after = -1;
  socklen_t len = sizeof(before);
  errno = 0;
  int before_rc = getsockopt(client, SOL_LOCAL, LOCAL_PEERPID, &before, &len),
      before_error = errno;
  if (mode == 2 && write(gate[1], "x", 1) != 1) {
    rc = -1;
    goto done;
  }
  if (!mode)
    accepted = accept(listener, NULL, NULL);
  else {
    struct pollfd p = {.fd = ack[0], .events = POLLIN};
    char c;
    if (poll(&p, 1, 2000) <= 0 || read(ack[0], &c, 1) != 1) {
      rc = -1;
      goto done;
    }
  }
  len = sizeof(after);
  errno = 0;
  int after_rc = getsockopt(client, SOL_LOCAL, LOCAL_PEERPID, &after, &len),
      after_error = errno;
  measurement("listener-peer", before_rc || after_rc ? -1 : 1);
  printf("\"mode\":%u,\"creator\":%d,\"acceptor\":%d,\"before_accept\":%d,"
         "\"before_rc\":%d,\"before_errno\":%d,\"after_accept\":%d,\"after_"
         "rc\":%d,\"after_errno\":%d}}",
         mode, getpid(), mode ? pid : getpid(), before, before_rc, before_error,
         after, after_rc, after_error);
done:
  if (rc) {
    measurement("listener-peer", -1);
    printf("\"mode\":%u,\"rc\":%d,\"errno\":%d}}", mode, rc, errno);
  }
  if (gate[1] >= 0)
    close(gate[1]);
  if (pid > 1)
    stop(pid);
  if (listener >= 0)
    close(listener);
  if (accepted >= 0)
    close(accepted);
  if (client >= 0)
    close(client);
  for (unsigned i = 0; i < 2; ++i) {
    if (gate[i] >= 0 && i != 1)
      close(gate[i]);
    if (ack[i] >= 0)
      close(ack[i]);
  }
  if (bound)
    unlink(path);
}
static void adoption(const char *wg, const char *arg, const char *tag) {
  char name[IFNAMSIZ] = {0};
  int fd = utun(0, name);
  if (fd < 0) {
    measurement(tag, -1);
    printf("\"errno\":%d}}", errno);
    return;
  }
  char selected[IFNAMSIZ];
  if (!strcmp(tag, "adopt-wrong")) {
    unsigned suffix = 250;
    do {
      snprintf(selected, sizeof(selected), "utun%u", suffix++);
    } while (if_nametoindex(selected));
    arg = selected;
  }
  bool real_owned = reserve_path(name), arg_owned = false;
  if (real_owned)
    arg_owned = reserve_path(arg);
  int errfd = real_owned && arg_owned ? start_log(tag) : -1;
  pid_t pid = errfd >= 0 ? direct(wg, fd, arg, errfd, false) : -1;
  if (errfd >= 0)
    close(errfd);
  char real_path[128], arg_path[128];
  path_for(real_path, name);
  path_for(arg_path, arg);
  uint64_t start = millis();
  bool real_seen = false, arg_seen = false, alive = true;
  do {
    struct stat st;
    real_seen |= !lstat(real_path, &st) && S_ISSOCK(st.st_mode);
    arg_seen |= !lstat(arg_path, &st) && S_ISSOCK(st.st_mode);
    alive &= live(pid);
    tick();
  } while (pid > 1 && millis() - start < 5000);
  measurement(tag, pid > 1 ? 1 : -1);
  fputs("\"argv_name\":", stdout);
  string(arg);
  fputs(",\"real_name\":", stdout);
  string(name);
  printf(",\"pid\":%d,\"alive\":%s,\"real_socket\":%s,\"argv_socket\":%s,"
         "\"elapsed_ms\":%" PRIu64 "}}",
         pid, alive ? "true" : "false", real_seen ? "true" : "false",
         arg_seen ? "true" : "false", millis() - start);
  if (pid > 1) {
    struct socket_fdinfo own;
    bool own_ok = info(getpid(), fd, &own);
    measurement_only = true;
    examine(pid, arg_seen ? arg : name, unit_of(name), own.psi.soi_so, own_ok);
    measurement_only = false;
    stop(pid);
  }
  close(fd);
  if (real_owned)
    remove_path(name);
  if (arg_owned)
    remove_path(arg);
  if (errfd >= 0)
    finish_log();
}
int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);
  if (argc == 4 && !strcmp(argv[1], "--direct-holder"))
    return holder(argv);
  if (argc == 2 && !strcmp(argv[1], "--direct-accept"))
    return accept_helper();
  begin(argc, argv);
  if (argc != 3)
    return 2;
  struct output before = RUN("/sbin/ifconfig", "-l");
  size_t socket_offset = offsetof(struct socket_info, soi_so);
  size_t fd_offset = offsetof(struct socket_fdinfo, psi) + socket_offset;
  row("offsets", socket_offset == 136 && fd_offset == 160);
  printf("\"socket_info\":%zu,\"socket_fdinfo\":%zu}}", socket_offset,
         fd_offset);
  char name[IFNAMSIZ] = {0}, second_name[IFNAMSIZ] = {0};
  int fd = utun(0, name), second = -1, duplicate = -1, errfd = -1;
  pid_t pid = -1;
  bool owned = false;
  if (fd >= 0) {
    unsigned unit = unit_of(name);
    struct socket_fdinfo own = {0}, independent = {0}, copied = {0};
    bool own_ok = info(getpid(), fd, &own);
    second = utun(0, second_name);
    bool second_ok = second >= 0 && info(getpid(), second, &independent);
    row("independent_identity",
        own_ok && second_ok
            ? own.psi.soi_so != 0 && independent.psi.soi_so != 0 &&
                  own.psi.soi_so != independent.psi.soi_so
            : -1);
    printf("\"own\":%" PRIu64 ",\"other\":%" PRIu64
           ",\"reason\":\"simultaneous independent utun\"}}",
           own.psi.soi_so, independent.psi.soi_so);
    duplicate = dup(fd);
    bool dup_ok = duplicate >= 0 && info(getpid(), duplicate, &copied);
    row("dup_identity",
        own_ok && dup_ok
            ? own.psi.soi_so != 0 && own.psi.soi_so == copied.psi.soi_so
            : -1);
    printf("\"own\":%" PRIu64 ",\"duplicate\":%" PRIu64
           ",\"reason\":\"dup observation\"}}",
           own.psi.soi_so, copied.psi.soi_so);
    if (duplicate >= 0)
      close(duplicate);
    if (second >= 0)
      close(second);
    owned = reserve_path(name);
    errfd = owned ? start_log("real") : -1;
    pid = errfd >= 0 ? direct(argv[2], fd, name, errfd, true) : -1;
    if (errfd >= 0)
      close(errfd);
    if (pid > 1) {
      examine(pid, name, unit, own.psi.soi_so, own_ok);
      bool killed = stop(pid);
      row("child_killed", killed);
      printf("\"killed\":%s}}", killed ? "true" : "false");
      occupied("held_after_child", name, unit, -1);
    }
    close(fd);
    released("release_after_close", name, unit, true);
    if (owned)
      remove_path(name);
    if (errfd >= 0)
      finish_log();
  }
  phase = "adopt-generic";
  adoption(argv[2], "utun", phase);
  phase = "adopt-wrong";
  adoption(argv[2], "utun250", phase);
  phase = "listener-peer";
  for (unsigned i = 0; i < 3; ++i)
    peers(i);
  phase = "holder";
  holder_lifetime(argv[2]);
  phase = "cleanup";
  struct output after = RUN("/sbin/ifconfig", "-l");
  /* Compare the full interface set: ordering of ifconfig -l is stable for
     existing interfaces, but compare tokens so reordering alone is harmless. */
  bool clean = true;
  char *save = NULL;
  for (char *p = strtok_r(after.out, " \t\r\n", &save); p;
       p = strtok_r(NULL, " \t\r\n", &save)) {
    if (strncmp(p, "utun", 4))
      continue;
    char baseline[65536];
    strcpy(baseline, before.out);
    char *qsave = NULL;
    bool found = false;
    for (char *q = strtok_r(baseline, " \t\r\n", &qsave); q;
         q = strtok_r(NULL, " \t\r\n", &qsave))
      found |= !strcmp(p, q);
    clean &= found;
  }
  row("cleanup",
      before.status || after.status || before.timeout || after.timeout
          ? -1
          : clean && processes_clean && paths_clean);
  printf(
      "\"no_added_utun\":%s,\"before_rc\":%d,\"after_rc\":%d,\"processes_"
      "clean\":%s,\"paths_clean\":%s,\"reason\":\"ifconfig -l comparison\"}}",
      clean ? "true" : "false", before.status, after.status,
      processes_clean ? "true" : "false", paths_clean ? "true" : "false");
  for (size_t i = 0; i < sizeof(required) / sizeof(required[0]); ++i)
    if (!seen[i])
      missing(required[i],
              "prerequisite unavailable; see preceding observations");
  event("direct-verdict");
  fputs(",\"verdict\":", stdout);
  string(failed        ? "contract_violation"
         : unavailable ? "inconclusive"
                       : "assumption_holds");
  putchar('}');
  return end();
}
