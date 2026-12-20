// SPDX-License-Identifier: GPL-3.0-or-later

// The flags of fstatat(2), fchmodat(2) and fchownat(2): a bit that is no flag of the call's
// is refused, before the name is looked at.

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>

#include "abi.h"

static int call(int which, const char* name, int flags) {
  struct stat st;
  switch (which) {
    case 0: return fstatat(AT_FDCWD, name, &st, flags);
    case 1: return fchmodat(AT_FDCWD, name, 0644, flags);
    default: return fchownat(AT_FDCWD, name, (uid_t)-1, (gid_t)-1, flags);
  }
}

int main(void) {
  char dir[] = "/tmp/atflags.XXXXXX";
  if (!mkdtemp(dir) || chdir(dir)) return 1;
  int fd = open("file", O_CREAT | O_WRONLY, 0644);
  if (fd < 0 || close(fd)) return 1;
  static const char* const calls[] = {"fstatat", "fchmodat", "fchownat"};
  static const int flags[] = {0, AT_EACCESS, AT_SYMLINK_NOFOLLOW, AT_SYMLINK_FOLLOW, AT_REMOVEDIR, 0x100,
                              0x1000, 0x4000, 0x10000, 0x40000000};
  for (int which = 0; which < 3; which++) {
    for (unsigned i = 0; i < sizeof flags / sizeof *flags; i++) {
      char key[64];
      snprintf(key, sizeof key, "%s flag %#x", calls[which], flags[i]);
      int r = call(which, "file", flags[i]);
      REC(key, "r=%d errno=%d", r, r < 0 ? errno : 0);
      snprintf(key, sizeof key, "%s flag %#x of no name", calls[which], flags[i]);
      r = call(which, "absent", flags[i]);
      REC(key, "r=%d errno=%d", r, r < 0 ? errno : 0);
    }
  }
  // What tells the two sets of flags apart: AT_REALDEV is fstatat's alone, and so is
  // AT_FDONLY, which is recorded of the other two only (with it fstatat reads the
  // descriptor, and AT_FDCWD is none).
  for (int which = 0; which < 3; which++) {
    char key[64];
    snprintf(key, sizeof key, "%s AT_REALDEV", calls[which]);
    int r = call(which, "file", AT_REALDEV);
    REC(key, "r=%d errno=%d", r, r < 0 ? errno : 0);
    if (!which) continue;
    snprintf(key, sizeof key, "%s AT_FDONLY", calls[which]);
    r = call(which, "file", AT_FDONLY);
    REC(key, "r=%d errno=%d", r, r < 0 ? errno : 0);
  }
  unlink("file");
  chdir("/");
  rmdir(dir);
  ABI_END();
  return 0;
}
