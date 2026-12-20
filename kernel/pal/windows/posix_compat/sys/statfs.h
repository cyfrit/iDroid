// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "pal/windows/win_posix_api.h"
#ifndef IDROID_WIN_PAL_IMPL
struct statfs {
  uint64_t f_type;
  uint64_t f_bsize;
  uint64_t f_blocks;
  uint64_t f_bfree;
  uint64_t f_bavail;
  uint64_t f_files;
  uint64_t f_ffree;
  struct { int val[2]; } f_fsid;
  uint64_t f_namelen;
  uint64_t f_frsize;
  uint64_t f_flags;
  uint64_t f_spare[4];
};
static_assert(sizeof(struct statfs) == sizeof(struct idroid_statfs));
inline int statfs(const char* p, struct statfs* b) { return idroid_win_statfs(p, reinterpret_cast<struct idroid_statfs*>(b)); }
inline int fstatfs(int fd, struct statfs* b) { return idroid_win_fstatfs(fd, reinterpret_cast<struct idroid_statfs*>(b)); }
#endif
