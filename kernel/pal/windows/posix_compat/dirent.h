// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "pal/windows/win_posix_api.h"
#ifndef DT_UNKNOWN
#define DT_UNKNOWN 0
#define DT_FIFO    1
#define DT_CHR     2
#define DT_DIR     4
#define DT_BLK     6
#define DT_REG     8
#define DT_LNK     10
#define DT_SOCK    12
#endif
#ifndef IDROID_WIN_PAL_IMPL
#define dirent    idroid_dirent
#define dirent64  idroid_dirent
#define DIR       idroid_DIR
#define opendir   idroid_win_opendir
#define fdopendir idroid_win_fdopendir
#define readdir   idroid_win_readdir
#define readdir64 idroid_win_readdir
#define closedir  idroid_win_closedir
#define rewinddir idroid_win_rewinddir
inline int dirfd(DIR* d) { return d ? *reinterpret_cast<int*>(d) : -1; }
#endif
