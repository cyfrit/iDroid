// SPDX-License-Identifier: GPL-3.0-or-later

// getattrlist's extended common attributes, which XNU carries in the fork group when
// FSOPT_ATTR_CMN_EXTENDED is set: ATTR_CMNEXT_RELPATH (the path within the mount) and
// ATTR_CMNEXT_LINKID, and the option checks that guard the fork group.
#include <errno.h>
#include <stddef.h>
#include <string.h>
#include <sys/attr.h>
#include <unistd.h>

#include "abi.h"

static unsigned char g_buf[4096];

struct CmnextResult {
  uint32_t length;
  attribute_set_t returned;
  struct timespec chg;
  uint64_t fileid;
  attrreference_t fullpath;
  attrreference_t relpath;
  uint64_t linkid;
};

static int ask(const char* path, attrgroup_t common, attrgroup_t fork, unsigned long options) {
  struct attrlist al = {0};
  al.bitmapcount = ATTR_BIT_MAP_COUNT;
  al.commonattr = common;
  al.forkattr = fork;
  memset(g_buf, 0xAA, sizeof g_buf);
  errno = 0;
  if (getattrlist(path, &al, g_buf, sizeof g_buf, options) != 0) return -errno;
  uint32_t len;
  memcpy(&len, g_buf, 4);
  return (int)len;
}

int main(void) {
  const char* path = "/usr/bin";

  const attrgroup_t common = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_CHGTIME | ATTR_CMN_FILEID | ATTR_CMN_FULLPATH;
  const attrgroup_t fork = ATTR_CMNEXT_RELPATH | ATTR_CMNEXT_LINKID;
  int len = ask(path, common, fork, FSOPT_ATTR_CMN_EXTENDED);
  REC("extended call", "%s", len < 0 ? "failed" : "ok");
  if (len >= 0) {
    if ((size_t)len < sizeof(struct CmnextResult)) {
      REC("buffer", "%d bytes, shorter than fixed part", len);
    } else {
      struct CmnextResult r;
      memcpy(&r, g_buf, sizeof r);
      REC("returned common", "%#x", r.returned.commonattr);
      REC("returned fork", "%#x", r.returned.forkattr);
      REC("linkid equals fileid", "%d", r.linkid == r.fileid);
      REC("linkid nonzero", "%d", r.linkid != 0);
      const char* full =
          (const char*)g_buf + offsetof(struct CmnextResult, fullpath) + r.fullpath.attr_dataoffset;
      const char* rel =
          (const char*)g_buf + offsetof(struct CmnextResult, relpath) + r.relpath.attr_dataoffset;
      REC("relpath equals fullpath", "%d", strcmp(rel, full) == 0);
      REC("relpath absolute", "%d", rel[0] == '/');
      REC("relpath length", "%d", (int)r.relpath.attr_length == (int)strlen(rel) + 1);
    }
  }
  REC("relpath without extended option", "%d", ask(path, 0, ATTR_CMNEXT_RELPATH, 0));
  REC("fork totalsize with extended option", "%d", ask(path, 0, ATTR_FORK_TOTALSIZE, FSOPT_ATTR_CMN_EXTENDED));

  ABI_END();
  return 0;
}
