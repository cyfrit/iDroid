// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "pal/windows/win_posix_api.h"
#define EFD_SEMAPHORE 1
#define EFD_NONBLOCK  04000
#define EFD_CLOEXEC   02000000
typedef uint64_t eventfd_t;
#ifndef IDROID_WIN_PAL_IMPL
inline int eventfd(unsigned int initval, int flags) { return idroid_win_eventfd(initval, flags); }
#endif
