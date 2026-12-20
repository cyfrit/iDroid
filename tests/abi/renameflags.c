// SPDX-License-Identifier: GPL-3.0-or-later

// renameatx_np(2): a flag it does not have is refused, and nothing is renamed.

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>

#include "abi.h"

static void make(const char* name) {
  int fd = open(name, O_CREAT | O_WRONLY, 0644);
  if (fd < 0) exit(1);
  close(fd);
}

static const char* there(const char* name) {
  struct stat st;
  return lstat(name, &st) == 0 ? "yes" : "no";
}

// Each call starts from "a" there and "b" not, and says what it left.
static void call(const char* key, unsigned flags) {
  unlink("b");
  make("a");
  int r = renameatx_np(AT_FDCWD, "a", AT_FDCWD, "b", flags);
  int e = r < 0 ? errno : 0;  // before there() looks for a name and sets errno itself
  REC(key, "r=%d errno=%d a=%s b=%s", r, e, there("a"), there("b"));
}

int main(void) {
  char dir[] = "/tmp/renameflags.XXXXXX";
  if (!mkdtemp(dir) || chdir(dir)) return 1;
  call("no flags", 0);
  call("RENAME_EXCL", RENAME_EXCL);
  call("RENAME_NOFOLLOW_ANY", RENAME_NOFOLLOW_ANY);
  call("the reserved 0x8", 0x8);
  call("0x40", 0x40);
  call("0x100", 0x100);
  call("0x80000000", 0x80000000u);
  call("RENAME_EXCL and 0x100", RENAME_EXCL | 0x100);
  // An unknown flag is refused before the paths are looked at: neither is there.
  unlink("a");
  unlink("b");
  int r = renameatx_np(AT_FDCWD, "a", AT_FDCWD, "b", 0x100);
  REC("0x100 of a name that is not there", "r=%d errno=%d", r, r < 0 ? errno : 0);
  r = renameatx_np(AT_FDCWD, "a", AT_FDCWD, "b", 0);
  REC("no flags of a name that is not there", "r=%d errno=%d", r, r < 0 ? errno : 0);
  chdir("/");
  rmdir(dir);
  ABI_END();
  return 0;
}
