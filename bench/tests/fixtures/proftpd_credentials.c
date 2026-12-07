/* Credential/coverage lifecycle probe; no sockets, target or fuzzer. */
#define _DEFAULT_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <sys/capability.h>

extern void aflnet_bench_poll_stop(void) __attribute__((weak));

/* The fixture runs main directly, without the target's reset wrapper. */
int __real_main(int argc, char **argv, char **envp) {
  (void)argc; (void)argv; (void)envp;
  return 0;
}

static void cleanup_credentials(void) {
  /* A single-threaded process can handle EPERM. Different per-thread
   * capabilities instead make glibc abort when setxid results disagree. */
  if (seteuid(1000) != 0 && errno != EPERM) _exit(2);
}

int main(int argc, char **argv) {
  cap_t capabilities;
  (void)argv;
  alarm(5);
  if (argc > 1) {
    if (getuid() != 0) return 77;
    capabilities = cap_from_text("cap_net_bind_service,cap_chown=p");
    if (!capabilities || cap_set_proc(capabilities) != 0) return 3;
    cap_free(capabilities);
    if (atexit(cleanup_credentials) != 0) return 4;
  }
  puts("ready");
  fflush(stdout);
  for (;;) {
    if (aflnet_bench_poll_stop) aflnet_bench_poll_stop();
    usleep(1000);
  }
}
