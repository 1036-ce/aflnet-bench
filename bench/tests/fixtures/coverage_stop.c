#define _DEFAULT_SOURCE
#include <stdio.h>
#include <unistd.h>

/* No network target: exercise the same close patterns as the old servers. */
int main(int argc, char **argv) {
  (void)argv;
  if (argc > 1) closefrom(3);
  else for (int fd = 3; fd < 1024; ++fd) close(fd);
  puts("ready");
  fflush(stdout);
  for (;;) pause();
}
