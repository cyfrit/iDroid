// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "pal/windows/win_posix_api.h"
#define EPOLL_CLOEXEC 02000000
#define EPOLLIN       0x001
#define EPOLLPRI      0x002
#define EPOLLOUT      0x004
#define EPOLLERR      0x008
#define EPOLLHUP      0x010
#define EPOLLRDHUP    0x2000
#define EPOLLONESHOT  (1U << 30)
#define EPOLLET       (1U << 31)
#define EPOLL_CTL_ADD 1
#define EPOLL_CTL_DEL 2
#define EPOLL_CTL_MOD 3
#ifndef IDROID_WIN_PAL_IMPL
#define epoll_event idroid_epoll_event
inline int epoll_create1(int f) { return idroid_win_epoll_create1(f); }
inline int epoll_ctl(int ep, int op, int fd, struct epoll_event* ev) { return idroid_win_epoll_ctl(ep, op, fd, ev); }
inline int epoll_wait(int ep, struct epoll_event* ev, int max, int to) { return idroid_win_epoll_wait(ep, ev, max, to); }
#endif
