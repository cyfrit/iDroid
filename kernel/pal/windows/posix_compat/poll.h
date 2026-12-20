// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "pal/windows/win_posix_api.h"
#define POLLIN     0x001
#define POLLPRI    0x002
#define POLLOUT    0x004
#define POLLERR    0x008
#define POLLHUP    0x010
#define POLLNVAL   0x020
#define POLLRDHUP  0x2000
typedef unsigned long nfds_t;
#ifndef IDROID_WIN_PAL_IMPL
#define pollfd idroid_pollfd
inline int poll(struct pollfd* fds, nfds_t nfds, int timeout) { return idroid_win_poll(fds, nfds, timeout); }
#endif
