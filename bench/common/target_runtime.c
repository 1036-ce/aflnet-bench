/* Benchmark-only integration, linked identically into both build variants.
 * The container and per-fuzzer mount/network namespaces provide isolation.
 * Keep gcov's absolute build paths accessible after FTP authentication.
 */
#include <stdlib.h>
#include <unistd.h>
#include <sys/wait.h>
#include <errno.h>
#include <string.h>
#include <signal.h>
#include <pthread.h>
#include <sys/prctl.h>
#include <fcntl.h>
#include <stdatomic.h>

static pid_t required_callee = -1;
static atomic_int callee_stopping;

#ifdef AFLNET_COVERAGE_STOP
static volatile sig_atomic_t cooperative_stop_requested;
#endif

/* ProFTPD's capability changes are per-thread. Keep its exit handlers and
 * credential changes on the server thread, at an ordinary signal checkpoint. */
void aflnet_bench_poll_stop(void) {
#ifdef AFLNET_COVERAGE_STOP
  if (cooperative_stop_requested) {
    cooperative_stop_requested = 0;
    exit(0);
  }
#endif
}

/* Kamailio waits for all children on shutdown, including our unregistered
 * pjsua child. Stop it before that wait; PDEATHSIG alone would deadlock. */
void aflnet_bench_stop_callee(void) {
  atomic_store(&callee_stopping, 1);
  if (required_callee > 0) (void)kill(required_callee, SIGTERM);
}

static _Noreturn void infrastructure_failure(void) {
  int fd = open("/opt/aflnet-state/infrastructure-error", O_WRONLY | O_CREAT | O_APPEND, 0666);
  if (fd >= 0) {
    const char message[] = "Target reset or required callee failed\n";
    (void)write(fd, message, sizeof(message) - 1);
    close(fd);
  }
  _exit(125);
}

static void openssl_console_stdin(void) {
  int descriptors[2];
  /* s_server selects stdin before reading TLS. AFLNet leaves .cur_input empty,
   * and the replay harness supplies /dev/null; either gives immediate EOF and
   * makes this version close the connection. Keep an empty pipe open for this
   * iteration so only network input becomes readable. Create it after the AFL
   * forkserver fork, and let process exit close the deliberately retained writer.
   */
  if (pipe(descriptors) != 0) infrastructure_failure();
  if (fcntl(descriptors[1], F_SETFD, FD_CLOEXEC) < 0 ||
      dup2(descriptors[0], STDIN_FILENO) < 0) infrastructure_failure();
  if (descriptors[0] != STDIN_FILENO) close(descriptors[0]);
}

static void *watch_callee(void *argument) {
  pid_t child = (pid_t)(long)argument;
  int status;
  while (waitpid(child, &status, 0) < 0) {
    if (errno == EINTR) continue;
    /* The server's own SIGCHLD/wait handler may reap the stopped child. */
    if (errno == ECHILD && atomic_load(&callee_stopping)) return NULL;
    infrastructure_failure();
  }
  if (atomic_load(&callee_stopping)) return NULL;
  /* A required callee must live for the lifetime of this server iteration. */
  infrastructure_failure();
}

extern int __real_main(int argc, char **argv, char **envp);
int __wrap_main(int argc, char **argv, char **envp) {
  const char *target = getenv("AFLNET_BENCH_TARGET");
  if (target && strcmp(target, "exim") == 0) {
    int daemon = 0;
    for (int i = 1; i < argc; ++i)
      if (strcmp(argv[i], "-bd") == 0 || strcmp(argv[i], "-bdf") == 0) daemon = 1;
    /* Delivery re-execs (-Mc) share this iteration's spool; never reset it. */
    if (!daemon) return __real_main(argc, argv, envp);
    /* Keep the forkserver outside the iteration group. Coverage already
     * starts a new session, so its daemon may already be the group leader. */
    if (getpgrp() != getpid() && setpgid(0, 0) != 0) infrastructure_failure();
  }
  if (target) {
    pid_t reset_parent = getpid();
    pid_t pid = fork();
    int status;
    if (pid == 0) {
      if (prctl(PR_SET_PDEATHSIG, SIGTERM) != 0 || getppid() != reset_parent) _exit(123);
      execl("/usr/bin/python3", "python3", "/opt/aflnet/bench/common/adapter.py",
            "reset", target, (char *)NULL);
      _exit(123);
    }
    if (pid < 0) infrastructure_failure();
    while (waitpid(pid, &status, 0) < 0) if (errno != EINTR) infrastructure_failure();
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) infrastructure_failure();
    if (chdir("/opt/aflnet-state") != 0) infrastructure_failure();
    if (strcmp(target, "openssl") == 0) openssl_console_stdin();
    if (strcmp(target, "kamailio") == 0) {
      pthread_t watcher;
      pid_t parent = getpid();
      const char *variant = getenv("AFLNET_BENCH_VARIANT");
      pid = fork();
      if (pid == 0) {
        if (prctl(PR_SET_PDEATHSIG, SIGTERM) != 0 || getppid() != parent) _exit(124);
        execl("/usr/bin/python3", "python3", "/opt/aflnet/bench/common/adapter.py", "callee",
              variant ? variant : "fuzz", (char *)NULL);
        _exit(124);
      }
      if (pid < 0) infrastructure_failure();
      required_callee = pid;
      if (pthread_create(&watcher, NULL, watch_callee, (void *)(long)pid) != 0) infrastructure_failure();
      pthread_detach(watcher);
    }
  }
  return __real_main(argc, argv, envp);
}

int __wrap_chroot(const char *path) {
  (void)path;
  return 0;
}

#ifdef AFLNET_COVERAGE_STOP
#include <pthread.h>
#include <signal.h>
#include <dirent.h>
#include <sys/resource.h>
#include <stdio.h>

/* A signal handler only writes to a pipe. exit()/gcov runs in a normal thread,
 * never in the signal handler. Use a realtime signal untouched by the targets.
 */
static int stop_pipe[2] = {-1, -1};
extern int __real_close(int fd);

int __wrap_close(int fd) {
  if (fd >= 0 && (fd == stop_pipe[0] || fd == stop_pipe[1])) return 0;
  return __real_close(fd);
}

void __wrap_closefrom(int low) {
  DIR *directory = opendir("/proc/self/fd");
  struct dirent *entry;
  if (!directory) infrastructure_failure();
  while ((entry = readdir(directory)) != NULL) {
    char *end;
    long fd = strtol(entry->d_name, &end, 10);
    if (*end == '\0' && fd >= low && fd != dirfd(directory)) __wrap_close((int)fd);
  }
  closedir(directory);
}
static void stop_signal(int number) {
  char byte = 1;
  (void)number;
  (void)write(stop_pipe[1], &byte, 1);
}
static void *stop_thread(void *unused) {
  char byte;
  (void)unused;
  if (read(stop_pipe[0], &byte, 1) == 1) exit(0);
  return NULL;
}
static void start_stop_thread(void) {
  pthread_t thread;
  struct sigaction action = {0};
  struct rlimit limit;
  int descriptors[2];
  int minimum = 1024;
  if (getrlimit(RLIMIT_NOFILE, &limit) != 0) {
    perror("AFLNet coverage getrlimit(RLIMIT_NOFILE)");
    _exit(120);
  }
  if (limit.rlim_cur <= 1025) minimum = limit.rlim_cur > 65 ? 64 : 3;
  if (pipe(descriptors) != 0) {
    perror("AFLNet coverage pipe");
    _exit(120);
  }
  /* dnsmasq closes 0..1023; other targets call closefrom or close loops.
   * Prefer high descriptors when the existing soft limit permits them. With
   * Docker's common 1024 limit use lower descriptors; link wrappers still
   * protect these from close/closefrom without raising the process limit.
   * CLOEXEC also prevents leaking them into configuration helpers/sidecars.
   */
  stop_pipe[0] = fcntl(descriptors[0], F_DUPFD_CLOEXEC, minimum);
  if (stop_pipe[0] < 0) {
    perror("AFLNet coverage duplicate pipe reader");
    _exit(120);
  }
  stop_pipe[1] = fcntl(descriptors[1], F_DUPFD_CLOEXEC, minimum);
  if (stop_pipe[1] < 0) {
    perror("AFLNet coverage duplicate pipe writer");
    _exit(120);
  }
  __real_close(descriptors[0]);
  __real_close(descriptors[1]);
  action.sa_handler = stop_signal;
  sigemptyset(&action.sa_mask);
  if (sigaction(SIGRTMIN + 4, &action, NULL) != 0 ||
      pthread_create(&thread, NULL, stop_thread, NULL) != 0) _exit(121);
  pthread_detach(thread);
}
static void child_stop_thread(void) {
  __real_close(stop_pipe[0]);
  __real_close(stop_pipe[1]);
  start_stop_thread();
}
static void cooperative_stop_signal(int number) {
  (void)number;
  cooperative_stop_requested = 1;
}
__attribute__((constructor)) static void coverage_setup(void) {
  const char *target = getenv("AFLNET_BENCH_TARGET");
  if (target && strcmp(target, "proftpd") == 0) {
    struct sigaction action = {0};
    action.sa_handler = cooperative_stop_signal;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGRTMIN + 4, &action, NULL) != 0) _exit(121);
    return;
  }
  start_stop_thread();
  if (pthread_atfork(NULL, NULL, child_stop_thread) != 0) _exit(122);
}
#endif
