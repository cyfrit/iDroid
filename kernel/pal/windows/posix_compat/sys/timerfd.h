// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <ctime>
#include "pal/windows/win_posix_api.h"
#define TFD_NONBLOCK      04000
#define TFD_CLOEXEC       02000000
#define TFD_TIMER_ABSTIME 1
#ifndef IDROID_WIN_PAL_IMPL
#define itimerspec idroid_itimerspec
inline int timerfd_create(int clk, int fl) { return idroid_win_timerfd_create(clk, fl); }
inline int timerfd_settime(int fd, int fl, const struct itimerspec* nv, struct itimerspec* ov) { return idroid_win_timerfd_settime(fd, fl, nv, ov); }
inline int timerfd_gettime(int fd, struct itimerspec* cv) { return idroid_win_timerfd_gettime(fd, cv); }
#endif
