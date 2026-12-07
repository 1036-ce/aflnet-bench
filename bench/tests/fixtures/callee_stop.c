/* Ordinary child-process lifecycle check; no sockets, target or fuzzer. */
#include "../../common/target_runtime.c"

int __real_main(int argc, char **argv, char **envp) {
  (void)argc; (void)argv; (void)envp;
  return 0;
}

/* Never write the benchmark's absolute infrastructure marker on the host. */
int __wrap_open(const char *path, int flags, ...) {
  (void)path; (void)flags;
  errno = ENOENT;
  return -1;
}

int main(int argc, char **argv) {
  int ready[2];
  pthread_t watcher;
  int unexpected = argc > 1 && strcmp(argv[1], "unexpected") == 0;
  alarm(4);
  if (pipe(ready) != 0) return 1;
  pid_t parent = getpid();
  required_callee = fork();
  if (required_callee == 0) {
    char byte = 1;
    close(ready[0]);
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() != parent) _exit(2);
    signal(SIGTERM, SIG_DFL);
    if (write(ready[1], &byte, 1) != 1) _exit(2);
    if (unexpected) _exit(0);
    for (;;) pause();
  }
  if (required_callee < 0) return 3;
  close(ready[1]);
  char byte;
  if (read(ready[0], &byte, 1) != 1) return 4;
  close(ready[0]);
  if (pthread_create(&watcher, NULL, watch_callee, (void *)(long)required_callee) != 0) return 5;
  if (!unexpected) {
    aflnet_bench_stop_callee();
    /* Compete with the watcher as Kamailio's wait/SIGCHLD handlers do. */
    int status;
    while (waitpid(required_callee, &status, 0) < 0) {
      if (errno == EINTR) continue;
      if (errno == ECHILD) break;
      return 6;
    }
  }
  pthread_join(watcher, NULL);
  return unexpected ? 7 : 0;
}
