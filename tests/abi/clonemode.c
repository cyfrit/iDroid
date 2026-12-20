// SPDX-License-Identifier: GPL-3.0-or-later

// A clone keeps its source's mode: clonefile is no creation, so the caller's umask takes
// nothing from it (ditto copies files so, cp -c too).
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/clonefile.h>
#include <sys/stat.h>
#include <unistd.h>

#include "abi.h"

static void mode_of(const char* key, const char* name) {
  struct stat st;
  if (stat(name, &st)) REC(key, "errno=%d", errno);
  else REC(key, "%o", st.st_mode & 07777);
}

int main(void) {
  char dir[] = "/tmp/clonemode.XXXXXX";
  if (!mkdtemp(dir) || chdir(dir)) return 1;
  umask(0);
  int fd = open("file", O_CREAT | O_WRONLY, 0755);
  if (fd < 0 || close(fd) || mkdir("tree", 0755)) return 1;
  fd = open("tree/inner", O_CREAT | O_WRONLY, 0640);
  if (fd < 0 || close(fd)) return 1;
  umask(077);
  int r = clonefile("file", "file-clone", 0);
  REC("clonefile of a file under umask 077", "r=%d errno=%d", r, r ? errno : 0);
  mode_of("the file's clone", "file-clone");
  r = clonefile("tree", "tree-clone", 0);
  REC("clonefile of a directory under umask 077", "r=%d errno=%d", r, r ? errno : 0);
  mode_of("the directory's clone", "tree-clone");
  mode_of("the file in it", "tree-clone/inner");
  umask(022);
  unlink("tree-clone/inner");
  rmdir("tree-clone");
  unlink("tree/inner");
  rmdir("tree");
  unlink("file-clone");
  unlink("file");
  chdir("/");
  rmdir(dir);
  ABI_END();
  return 0;
}
