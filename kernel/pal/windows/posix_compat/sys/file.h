// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "pal/windows/win_posix_api.h"
#ifndef LOCK_SH
#define LOCK_SH 1
#define LOCK_EX 2
#define LOCK_NB 4
#define LOCK_UN 8
#endif
#ifndef IDROID_WIN_PAL_IMPL
inline int flock(int fd, int op) { return idroid_win_flock(fd, op); }
#endif
