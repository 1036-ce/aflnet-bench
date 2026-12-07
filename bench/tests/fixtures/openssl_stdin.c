/* Exercise only stdin readiness, without any target, socket or fuzzer. */
#include "../../common/target_runtime.c"
#include <poll.h>
#include <sys/stat.h>

int __real_main(int argc, char **argv, char **envp) {
  (void)argc; (void)argv; (void)envp;
  return 0;
}

/* Never create the benchmark's absolute infrastructure marker on the host. */
int __wrap_open(const char *path, int flags, ...) {
  (void)path; (void)flags;
  errno = ENOENT;
  return -1;
}

int main(void) {
  struct pollfd input = { .fd = STDIN_FILENO, .events = POLLIN };
  struct stat status;
  char byte;
  /* Both an empty .cur_input file and /dev/null are immediately at EOF. */
  if (poll(&input, 1, 0) != 1 || read(STDIN_FILENO, &byte, 1) != 0) return 1;
  openssl_console_stdin();
  if (fstat(STDIN_FILENO, &status) != 0 || !S_ISFIFO(status.st_mode)) return 2;
  /* No data, EOF, hangup or error: s_server can wait for its network fd. */
  input.revents = 0;
  if (poll(&input, 1, 100) != 0 || input.revents != 0) return 3;
  return 0;
}
