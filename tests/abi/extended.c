// SPDX-License-Identifier: GPL-3.0-or-later

// mkdir_extended, mkfifo_extended and umask_extended: the calls of mkdirx_np, mkfifox_np and
// umaskx_np, which carry an owner, a group and a kauth_filesec (an ACL) beside what mkdir,
// mkfifo and umask take. Finder makes each folder it copies with mkdir_extended. The
// kauth_filesec's layout and the call numbers are XNU's (bsd/sys/kauth.h,
// bsd/kern/syscalls.master).
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "abi.h"

// syscall(2) is deprecated on macOS; the _np wrappers take a filesec_t, which cannot carry
// one that is not valid.
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

enum { sys_umask_extended = 278, sys_mkfifo_extended = 291, sys_mkdir_extended = 292 };
#define NOBODY 0xffffff9bu  // KAUTH_UID_NONE / KAUTH_GID_NONE: no owner given

struct filesec {
  uint32_t magic;
  uint8_t owner[16], group[16];
  uint32_t count, flags;
  uint8_t entries[24 * 2];
};

static void make(struct filesec* f, uint32_t magic, uint32_t count) {
  memset(f, 0, sizeof *f);
  f->magic = magic;
  f->count = count;
}

#define CALL(key, expr)                                \
  do {                                                 \
    long r = (expr);                                   \
    REC(key, "r=%ld errno=%d", r, r < 0 ? errno : 0);  \
  } while (0)

static void mode_of(const char* key, const char* name) {
  struct stat st;
  if (stat(name, &st)) REC(key, "errno=%d", errno);
  else REC(key, "%s %o, the caller's: %s", S_ISDIR(st.st_mode) ? "dir" : S_ISFIFO(st.st_mode) ? "fifo" : "other",
           st.st_mode & 07777, st.st_uid == geteuid() ? "yes" : "no");
}

int main(void) {
  char dir[] = "/tmp/extended.XXXXXX";
  if (!mkdtemp(dir) || chdir(dir)) return 1;
  umask(022);
  struct filesec f;
  void* none = mmap(NULL, 16384, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
  if (none == MAP_FAILED) return 1;

  CALL("mkdir_extended, no filesec", syscall(sys_mkdir_extended, "a", NOBODY, NOBODY, 0755, NULL));
  mode_of("its mode", "a");
  CALL("mkdir_extended, an existing name", syscall(sys_mkdir_extended, "a", NOBODY, NOBODY, 0755, NULL));
  make(&f, 0x012cc16d, 0xffffffff);
  CALL("mkdir_extended, a filesec without an ACL", syscall(sys_mkdir_extended, "c", NOBODY, NOBODY, 0777, &f));
  mode_of("its mode under umask 022", "c");
  make(&f, 0x012cc16d, 0);
  CALL("mkdir_extended, an empty ACL", syscall(sys_mkdir_extended, "d", NOBODY, NOBODY, 0755, &f));
  make(&f, 0x012cc16e, 0xffffffff);
  CALL("mkdir_extended, another magic", syscall(sys_mkdir_extended, "e", NOBODY, NOBODY, 0755, &f));
  CALL("mkdir_extended, another magic, an existing name", syscall(sys_mkdir_extended, "a", NOBODY, NOBODY, 0755, &f));
  mode_of("not made with another magic", "e");
  make(&f, 0x012cc16d, 129);
  CALL("mkdir_extended, 129 entries", syscall(sys_mkdir_extended, "f", NOBODY, NOBODY, 0755, &f));
  CALL("mkdir_extended, a filesec that cannot be read", syscall(sys_mkdir_extended, "g", NOBODY, NOBODY, 0755, none));

  CALL("mkfifo_extended, no filesec", syscall(sys_mkfifo_extended, "p", NOBODY, NOBODY, 0666, NULL));
  mode_of("the fifo's mode", "p");
  make(&f, 0x012cc16d, 0xffffffff);
  CALL("mkfifo_extended, a filesec without an ACL", syscall(sys_mkfifo_extended, "q", NOBODY, NOBODY, 0644, &f));
  make(&f, 0x012cc16e, 0xffffffff);
  CALL("mkfifo_extended, another magic", syscall(sys_mkfifo_extended, "r", NOBODY, NOBODY, 0644, &f));

  REC("umask_extended's old mask", "%lo", (long)syscall(sys_umask_extended, 027, NULL));
  REC("and the mask it set", "%o", umask(022));
  make(&f, 0x012cc16d, 0xffffffff);
  REC("umask_extended with a filesec, its old mask", "%lo", (long)syscall(sys_umask_extended, 027, &f));
  umask(022);
  make(&f, 0x012cc16e, 0xffffffff);
  REC("umask_extended, another magic, its old mask", "%lo", (long)syscall(sys_umask_extended, 077, &f));
  REC("the mask after another magic", "%o", umask(022));

  const char* made[] = {"a", "c", "d"};
  for (unsigned i = 0; i < sizeof made / sizeof *made; ++i) rmdir(made[i]);
  unlink("p");
  unlink("q");
  chdir("/");
  rmdir(dir);
  ABI_END();
  return 0;
}
