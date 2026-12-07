/* Only pipes and signals; never creates a socket or starts a target. */
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static volatile sig_atomic_t stopping;
static int race;

static void stop_signal(int signo) {
  (void)signo;
  stopping = 1;
}

static void pr_signals_handle(void) {
  if (stopping) _exit(0);
  /* Inject shutdown immediately after the pending-signal check. */
  if (race) {
    race = 0;
    raise(SIGTERM);
  }
}

/* Extracted from the patched, pinned src/inet.c by the test. */
#include "passive_wait.inc"

int main(int argc, char **argv) {
  int descriptors[2];
  struct sigaction action = {0};
  char byte;
  if (argc != 2 || pipe(descriptors) != 0) return 1;
  alarm(4);
  action.sa_handler = stop_signal;
  action.sa_flags = SA_RESTART;
  sigemptyset(&action.sa_mask);
  if (sigaction(SIGTERM, &action, NULL) != 0) return 2;
  if (strcmp(argv[1], "ready") == 0) {
    if (write(descriptors[1], "x", 1) != 1) return 3;
    if (wait_for_passive_connection(descriptors[0]) != 1) return 4;
    return read(descriptors[0], &byte, 1) == 1 && byte == 'x' ? 0 : 5;
  }
  race = strcmp(argv[1], "race") == 0;
  puts("ready");
  fflush(stdout);
  if (strcmp(argv[1], "baseline") == 0) {
    /* Control: the old blocking syscall restarts and cannot process shutdown. */
    while (read(descriptors[0], &byte, 1) < 0 && errno == EINTR) pr_signals_handle();
  } else {
    wait_for_passive_connection(descriptors[0]);
  }
  return 6;
}
