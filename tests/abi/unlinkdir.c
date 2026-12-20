// SPDX-License-Identifier: GPL-3.0-or-later

// unlink(2) of a directory, and what else is no file to unlink.

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>

#include "abi.h"

static const char* there(const char* name) {
  struct stat st;
  return lstat(name, &st) == 0 ? "yes" : "no";
}

#define REC_R(key, call)                                 \
  do {                                                   \
    int r = (call);                                      \
    REC(key, "r=%d errno=%d", r, r < 0 ? errno : 0);     \
  } while (0)

int main(void) {
  char dir[] = "/tmp/unlinkdir.XXXXXX";
  if (!mkdtemp(dir) || chdir(dir)) return 1;
  int fd = open("file", O_CREAT | O_WRONLY, 0644);
  if (fd < 0 || close(fd) || mkdir("empty", 0755) || mkdir("full", 0755) || symlink("empty", "link")) return 1;
  fd = open("full/inside", O_CREAT | O_WRONLY, 0644);
  if (fd < 0 || close(fd)) return 1;

  REC_R("unlink an empty directory", unlink("empty"));
  REC("it is still there", "%s", there("empty"));
  REC_R("unlink a directory that holds a file", unlink("full"));
  REC_R("unlinkat an empty directory", unlinkat(AT_FDCWD, "empty", 0));
  REC_R("unlink a link to a directory", unlink("link"));
  REC("the directory it named is still there", "%s", there("empty"));
  REC_R("rmdir a file", rmdir("file"));
  REC_R("unlinkat a file as a directory", unlinkat(AT_FDCWD, "file", AT_REMOVEDIR));
  REC_R("unlinkat an empty directory as one", unlinkat(AT_FDCWD, "empty", AT_REMOVEDIR));
  REC_R("unlink no name", unlink("absent"));
  unlink("full/inside");
  rmdir("full");
  unlink("file");
  chdir("/");
  rmdir(dir);
  ABI_END();
  return 0;
}
