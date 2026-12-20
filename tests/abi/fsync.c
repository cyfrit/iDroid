// SPDX-License-Identifier: GPL-3.0-or-later

// fsync(2) is of a file: a pipe or a socket has nothing to write out.

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/stat.h>

#include "abi.h"

#define CALL(key, fd)                                    \
  do {                                                   \
    int r = fsync(fd);                                   \
    REC(key, "r=%d errno=%d", r, r < 0 ? errno : 0);     \
  } while (0)

int main(void) {
  char dir[] = "/tmp/fsync.XXXXXX";
  if (!mkdtemp(dir) || chdir(dir)) return 1;
  int file = open("file", O_CREAT | O_RDWR, 0644);
  int pair[2], socks[2];
  if (file < 0 || pipe(pair) || socketpair(AF_UNIX, SOCK_STREAM, 0, socks) || mkfifo("fifo", 0644)) return 1;
  int fifo = open("fifo", O_RDWR);
  int folder = open(".", O_RDONLY);
  int closed = dup(file);
  if (fifo < 0 || folder < 0 || closed < 0 || close(closed)) return 1;
  CALL("a file", file);
  CALL("a directory", folder);
  CALL("a pipe's read end", pair[0]);
  CALL("a pipe's write end", pair[1]);
  CALL("a socket", socks[0]);
  CALL("a named pipe", fifo);
  CALL("a closed descriptor", closed);
  CALL("no descriptor", -1);
  unlink("fifo");
  unlink("file");
  chdir("/");
  rmdir(dir);
  ABI_END();
  return 0;
}
