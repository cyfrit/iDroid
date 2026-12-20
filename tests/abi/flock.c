// SPDX-License-Identifier: GPL-3.0-or-later

// flock(2)'s operation, read a bit at a time, and what can be locked at all.

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/file.h>
#include <sys/socket.h>

#include "abi.h"

static int other;  // the same file, opened again: its lock is another's

#define CALL(key, fd, op)                                \
  do {                                                   \
    int r = flock((fd), (op));                           \
    REC(key, "r=%d errno=%d", r, r < 0 ? errno : 0);     \
  } while (0)

// What the first descriptor holds, by what the second can still take without waiting.
static const char* held(void) {
  const char* what = "exclusive";
  if (flock(other, LOCK_EX | LOCK_NB) == 0) what = "nothing";
  else if (flock(other, LOCK_SH | LOCK_NB) == 0) what = "shared";
  flock(other, LOCK_UN);
  return what;
}

int main(void) {
  char dir[] = "/tmp/flock.XXXXXX";
  if (!mkdtemp(dir) || chdir(dir)) return 1;
  int file = open("file", O_CREAT | O_RDWR, 0644);
  other = open("file", O_RDWR);
  int pair[2], socks[2];
  if (file < 0 || other < 0 || pipe(pair) || socketpair(AF_UNIX, SOCK_STREAM, 0, socks)) return 1;
  int folder = open(".", O_RDONLY);
  int closed = dup(file);
  if (folder < 0 || closed < 0 || close(closed)) return 1;

  CALL("no operation", file, 0);
  CALL("LOCK_NB alone", file, LOCK_NB);
  CALL("a bit that is no operation", file, 16);
  REC("held after those", "%s", held());
  CALL("shared", file, LOCK_SH);
  REC("held after shared", "%s", held());
  CALL("shared and exclusive", file, LOCK_SH | LOCK_EX);
  REC("held after shared and exclusive", "%s", held());
  CALL("unlock and exclusive", file, LOCK_UN | LOCK_EX);
  REC("held after unlock and exclusive", "%s", held());
  CALL("shared and another bit", file, LOCK_SH | 16);
  REC("held after shared and another bit", "%s", held());
  CALL("exclusive, not waiting", file, LOCK_EX | LOCK_NB);
  CALL("the other, not waiting", other, LOCK_SH | LOCK_NB);
  CALL("unlock", file, LOCK_UN);
  CALL("unlock again", file, LOCK_UN);

  CALL("a directory", folder, LOCK_SH);
  CALL("a pipe", pair[0], LOCK_SH);
  CALL("a pipe, no operation", pair[0], 0);
  CALL("a socket", socks[0], LOCK_EX);
  CALL("a closed descriptor", closed, LOCK_SH);
  CALL("a closed descriptor, no operation", closed, 0);
  unlink("file");
  chdir("/");
  rmdir(dir);
  ABI_END();
  return 0;
}
