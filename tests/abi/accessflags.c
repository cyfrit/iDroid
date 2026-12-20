// SPDX-License-Identifier: GPL-3.0-or-later

// faccessat(2)'s flags: AT_SYMLINK_NOFOLLOW asks about a link itself, and a bit that is no
// flag of the call's is refused.

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>

#include "abi.h"

#define CALL(key, name, mode, flags)                     \
  do {                                                   \
    int r = faccessat(AT_FDCWD, (name), (mode), (flags)); \
    REC(key, "r=%d errno=%d", r, r < 0 ? errno : 0);     \
  } while (0)

int main(void) {
  char dir[] = "/tmp/accessflags.XXXXXX";
  if (!mkdtemp(dir) || chdir(dir)) return 1;
  int fd = open("file", O_CREAT | O_WRONLY, 0644);
  if (fd < 0 || close(fd) || symlink("file", "link") || symlink("nothing", "dangling")) return 1;
  if (mkdir("dir", 0755) || symlink("dir", "dirlink")) return 1;

  CALL("a link to nothing", "dangling", F_OK, 0);
  CALL("a link to nothing, itself", "dangling", F_OK, AT_SYMLINK_NOFOLLOW);
  CALL("a link to nothing, itself, to read", "dangling", R_OK, AT_SYMLINK_NOFOLLOW);
  CALL("a link to nothing, itself, to write and run", "dangling", W_OK | X_OK, AT_SYMLINK_NOFOLLOW);
  CALL("a link to nothing, itself, with AT_EACCESS", "dangling", F_OK, AT_SYMLINK_NOFOLLOW | AT_EACCESS);
  CALL("a link to a file, itself, to run", "link", X_OK, AT_SYMLINK_NOFOLLOW);
  CALL("a link to a file, to run", "link", X_OK, 0);
  CALL("a file, itself, to run", "file", X_OK, AT_SYMLINK_NOFOLLOW);
  CALL("a file, itself", "file", F_OK, AT_SYMLINK_NOFOLLOW);
  CALL("no name, itself", "absent", F_OK, AT_SYMLINK_NOFOLLOW);

  // A name that ends in a slash names a directory: the link is followed for it, whatever
  // AT_SYMLINK_NOFOLLOW says of a last link.
  CALL("a link to nothing and a slash, itself", "dangling/", F_OK, AT_SYMLINK_NOFOLLOW);
  CALL("a link to a file and a slash, itself", "link/", F_OK, AT_SYMLINK_NOFOLLOW);
  CALL("a link to a directory and a slash, itself", "dirlink/", F_OK, AT_SYMLINK_NOFOLLOW);
  CALL("a link to a directory, itself", "dirlink", F_OK, AT_SYMLINK_NOFOLLOW);
  CALL("a link to a file and a slash", "link/", F_OK, 0);
  CALL("a file and a slash", "file/", F_OK, 0);
  CALL("a directory and a slash", "dir/", F_OK, 0);

  static const int flags[] = {AT_SYMLINK_FOLLOW, AT_REMOVEDIR, 0x100, AT_REALDEV, AT_FDONLY, 0x1000, 0x4000, 0x10000};
  for (unsigned i = 0; i < sizeof flags / sizeof *flags; i++) {
    char key[64];
    snprintf(key, sizeof key, "flag %#x", flags[i]);
    CALL(key, "file", F_OK, flags[i]);
    snprintf(key, sizeof key, "flag %#x of no name", flags[i]);
    CALL(key, "absent", F_OK, flags[i]);
  }
  unlink("dirlink");
  rmdir("dir");
  unlink("dangling");
  unlink("link");
  unlink("file");
  chdir("/");
  rmdir(dir);
  ABI_END();
  return 0;
}
