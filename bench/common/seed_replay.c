/* Telemetry around the immutable image's original replay implementation.
 * Network operations and response parsing still use its original aflnet.o.
 */
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/socket.h>
#include "alloc-inl.h"
#include "aflnet.h"

static unsigned long long attempted, sent, bytes_sent, response_bytes, zero_length;
static int connected, receive_eof, send_error, receive_error, connect_errno;
static int datagram;
static int configured_source_port, actual_source_port, source_bind_errno, bound_fd = -1;
static int recorded_send(int, struct timeval, char *, unsigned int);
static int recorded_recv(int, struct timeval, int, char **, unsigned int *);
static int replay_log(FILE *stream, const char *format, ...) {
  /* Keep headers/codes; avoid logging the potentially large raw response body. */
  if (strcmp(format, "%c") == 0) return 1;
  va_list args;
  va_start(args, format);
  int result = vfprintf(stream, format, args);
  va_end(args);
  return result;
}

#define main original_replay_main
#define fprintf replay_log
#define net_send recorded_send
#define net_recv recorded_recv
#include "aflnet-replay.c"
#undef net_recv
#undef net_send
#undef fprintf
#undef main

static int recorded_send(int fd, struct timeval timeout, char *data, unsigned int size) {
  ++attempted;
  int result = net_send(fd, timeout, data, size);
  if (!size) ++zero_length;
  else if (result == (int)size) ++sent;
  if (result != (int)size) send_error = 1;
  return result;
}
static int recorded_recv(int fd, struct timeval timeout, int poll_wait, char **data, unsigned int *size) {
  int result = net_recv(fd, timeout, poll_wait, data, size);
  response_bytes = *size;
  if (result) receive_error = 1;
  return result;
}
ssize_t __real_send(int, const void *, size_t, int);
ssize_t __wrap_send(int fd, const void *data, size_t size, int flags) {
  ssize_t result = __real_send(fd, data, size, flags);
  if (result > 0) bytes_sent += result;
  return result;
}
int __real_connect(int, const struct sockaddr *, socklen_t);
int __wrap_connect(int fd, const struct sockaddr *address, socklen_t size) {
  if (configured_source_port && bound_fd != fd) {
    struct sockaddr_in local = {0};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    local.sin_port = htons(configured_source_port);
    if (bind(fd, (struct sockaddr *)&local, sizeof(local)) != 0) {
      source_bind_errno = connect_errno = errno;
      return -1;
    }
    bound_fd = fd;
  }
  int result = __real_connect(fd, address, size);
  if (!result) {
    struct sockaddr_in local;
    socklen_t length = sizeof(local);
    connected = 1;
    connect_errno = 0;
    if (getsockname(fd, (struct sockaddr *)&local, &length) == 0) actual_source_port = ntohs(local.sin_port);
  }
  else connect_errno = errno;
  return result;
}
ssize_t __real_recv(int, void *, size_t, int);
ssize_t __wrap_recv(int fd, void *data, size_t size, int flags) {
  ssize_t result = __real_recv(fd, data, size, flags);
  if (!result && !datagram) receive_eof = 1;
  return result;
}
static void save_telemetry(void) {
  const char *path = getenv("AFLNET_SEED_TELEMETRY");
  if (!path) return;
  FILE *file = fopen(path, "w");
  if (!file) return;
  fprintf(file, "{\"connected\":%s,\"messages_attempted\":%llu,\"messages_sent\":%llu,"
          "\"bytes_sent\":%llu,\"response_bytes\":%llu,\"zero_length_messages\":%llu,"
          "\"receive_eof\":%s,\"send_error\":%s,\"receive_error\":%s,\"connect_errno\":%d,"
          "\"configured_source_port\":%d,\"source_port\":%d,\"source_bind_errno\":%d}\n",
          connected ? "true" : "false", attempted, sent, bytes_sent, response_bytes, zero_length,
          receive_eof ? "true" : "false", send_error ? "true" : "false",
          receive_error ? "true" : "false", connect_errno, configured_source_port, actual_source_port, source_bind_errno);
  fclose(file);
}
int main(int argc, char **argv) {
  if (argc > 2) datagram = !strcmp(argv[2], "DNS") || !strcmp(argv[2], "DTLS12") || !strcmp(argv[2], "SIP");
  const char *source = getenv("AFLNET_SEED_SOURCE_PORT");
  if (source) configured_source_port = atoi(source);
  if (atexit(save_telemetry) != 0) return 125;
  return original_replay_main(argc, argv);
}
