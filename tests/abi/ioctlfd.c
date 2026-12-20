// SPDX-License-Identifier: GPL-3.0-or-later

// ioctl(2) on a descriptor that is not open is EBADF whatever is asked, and a request the
// descriptor's object does not have is ENOTTY: TIOCPTYGRANT is a pty master's alone.

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/ttycom.h>

#include "abi.h"

#define NO_REQUEST _IO('~', 1)  // no driver's

static void all(const char* what, int fd) {
  static const struct { const char* name; unsigned long req; } reqs[] = {
    {"TIOCPTYGRANT", TIOCPTYGRANT}, {"a request of nobody's", NO_REQUEST},
  };
  for (unsigned i = 0; i < sizeof reqs / sizeof *reqs; i++) {
    char key[64];
    snprintf(key, sizeof key, "%s of %s", reqs[i].name, what);
    int r = ioctl(fd, reqs[i].req, 0);
    REC(key, "r=%d errno=%d", r, r < 0 ? errno : 0);
  }
}

int main(void) {
  char path[] = "/tmp/ioctlfd.XXXXXX";
  int file = mkstemp(path);
  int pair[2];
  if (file < 0 || unlink(path) || pipe(pair)) return 1;
  int master = posix_openpt(O_RDWR | O_NOCTTY);
  char dir[] = "/tmp/ioctlfd.XXXXXX";
  if (!mkdtemp(dir)) return 1;
  int folder = open(dir, O_RDONLY | O_SYMLINK);  // open, and not for reading through
  if (folder < 0 || rmdir(dir)) return 1;
  int closed = dup(file);  // closed last: nothing opened after it takes its number
  if (master < 0 || closed < 0 || close(closed)) return 1;
  all("a pty's master", master);
  all("a file", file);
  all("a pipe", pair[0]);
  all("a directory opened with O_SYMLINK", folder);
  all("a closed descriptor", closed);
  all("no descriptor", -1);
  ABI_END();
  return 0;
}
