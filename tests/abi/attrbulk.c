// SPDX-License-Identifier: GPL-3.0-or-later

// getattrlistbulk on a nonempty directory: returned attributes, names and the extended
// common attributes XNU always enables for bulk listings, plus errors for requests that
// are refused before the directory offset moves.
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/stat.h>
#include <unistd.h>

#include "abi.h"

struct BulkRecord {
  uint32_t length;
  attribute_set_t returned;
  attrreference_t name;
  uint64_t fileid;
  attrreference_t fullpath;
  attrreference_t relpath;
  uint64_t linkid;
};

static unsigned char g_buf[4096];

// Runs one bulk listing and returns its entry count or -errno. Only ask() resets the
// directory offset, so the invalid requests and the final count can prove nothing was
// consumed by a refused request.
static int ask_raw(int dirfd, attrgroup_t common, attrgroup_t vol, attrgroup_t fork,
                   unsigned long options) {
  struct attrlist al = {0};
  al.bitmapcount = ATTR_BIT_MAP_COUNT;
  al.commonattr = common;
  al.volattr = vol;
  al.forkattr = fork;
  memset(g_buf, 0xAA, sizeof g_buf);
  errno = 0;
  int n = getattrlistbulk(dirfd, &al, g_buf, sizeof g_buf, options);
  return n < 0 ? -errno : n;
}

static int ask(int dirfd, attrgroup_t common, attrgroup_t vol, attrgroup_t fork,
               unsigned long options) {
  lseek(dirfd, 0, SEEK_SET);
  return ask_raw(dirfd, common, vol, fork, options);
}

int main(void) {
  char dir[] = "/tmp/abi-attrbulk-XXXXXX";
  if (!mkdtemp(dir)) {
    REC("temporary directory", "failed");
    ABI_END();
    return 0;
  }
  char path[PATH_MAX];
  snprintf(path, sizeof path, "%s/entry", dir);
  int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0644);
  if (fd < 0) {
    REC("entry file", "failed");
    rmdir(dir);
    ABI_END();
    return 0;
  }
  close(fd);
  int dirfd = open(dir, O_RDONLY | O_DIRECTORY);
  if (dirfd < 0) {
    REC("directory open", "failed");
    unlink(path);
    rmdir(dir);
    ABI_END();
    return 0;
  }

  const attrgroup_t common =
      ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_FILEID | ATTR_CMN_FULLPATH;
  const attrgroup_t fork = ATTR_CMNEXT_RELPATH | ATTR_CMNEXT_LINKID;
  int n = ask(dirfd, common, 0, fork, FSOPT_ATTR_CMN_EXTENDED);
  REC("bulk extended count", "%d", n);
  if (n > 0 && n <= (int)sizeof g_buf) {
    struct BulkRecord r;
    memcpy(&r, g_buf, sizeof r);
    REC("bulk returned common", "%#x", r.returned.commonattr);
    REC("bulk returned fork", "%#x", r.returned.forkattr);
    const char* name =
        (const char*)g_buf + offsetof(struct BulkRecord, name) + r.name.attr_dataoffset;
    const char* rel =
        (const char*)g_buf + offsetof(struct BulkRecord, relpath) + r.relpath.attr_dataoffset;
    REC("bulk name", "%s", name);
    REC("bulk linkid equals fileid", "%d", r.linkid == r.fileid);
    REC("bulk linkid nonzero", "%d", r.linkid != 0);
    size_t rl = strlen(rel), nl = strlen(name);
    REC("bulk relpath absolute", "%d", rel[0] == '/');
    REC("bulk relpath ends with name", "%d",
        rl > nl && rel[rl - nl - 1] == '/' && !strcmp(rel + rl - nl, name));
    REC("bulk relpath length", "%d", (int)r.relpath.attr_length == (int)rl + 1);
  }

  // Bulk listings enable extended common attributes even when the caller did not ask.
  n = ask(dirfd, common, 0, fork, 0);
  REC("bulk without extended option count", "%d", n);
  if (n > 0) {
    struct BulkRecord r;
    memcpy(&r, g_buf, sizeof r);
    REC("bulk without extended option fork", "%#x", r.returned.forkattr);
  }

  // Incompatible requests fail before any directory entry is consumed.
  lseek(dirfd, 0, SEEK_SET);
  REC("bulk missing returned attrs", "%d",
      ask_raw(dirfd, ATTR_CMN_NAME, 0, fork, FSOPT_ATTR_CMN_EXTENDED));
  REC("bulk missing name", "%d",
      ask_raw(dirfd, ATTR_CMN_RETURNED_ATTRS, 0, fork, FSOPT_ATTR_CMN_EXTENDED));
  REC("bulk volume group", "%d",
      ask_raw(dirfd, common, ATTR_VOL_INFO, 0, FSOPT_ATTR_CMN_EXTENDED));
  REC("bulk entries after invalid requests", "%d",
      ask_raw(dirfd, common, 0, fork, FSOPT_ATTR_CMN_EXTENDED));

  close(dirfd);
  unlink(path);
  rmdir(dir);
  ABI_END();
  return 0;
}
