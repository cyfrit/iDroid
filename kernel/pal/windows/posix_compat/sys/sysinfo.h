// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "pal/windows/win_posix_api.h"
#ifndef IDROID_WIN_PAL_IMPL
struct sysinfo {
  int64_t uptime;
  uint64_t loads[3];
  uint64_t totalram;
  uint64_t freeram;
  uint64_t sharedram;
  uint64_t bufferram;
  uint64_t totalswap;
  uint64_t freeswap;
  uint16_t procs;
  uint16_t pad;
  uint64_t totalhigh;
  uint64_t freehigh;
  uint32_t mem_unit;
};
static_assert(sizeof(struct sysinfo) == sizeof(struct idroid_sysinfo));
inline int sysinfo(struct sysinfo* b) { return idroid_win_sysinfo(reinterpret_cast<struct idroid_sysinfo*>(b)); }
#endif
