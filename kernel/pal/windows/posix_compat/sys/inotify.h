// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "pal/windows/win_posix_api.h"
#define IN_CLOEXEC       02000000
#define IN_NONBLOCK      04000
#define IN_MODIFY        0x00000002
#define IN_ATTRIB        0x00000004
#define IN_CLOSE_WRITE   0x00000008
#define IN_MOVED_FROM    0x00000040
#define IN_MOVED_TO      0x00000080
#define IN_CREATE        0x00000100
#define IN_DELETE        0x00000200
#define IN_DELETE_SELF   0x00000400
#define IN_MOVE_SELF     0x00000800
#define IN_ALL_EVENTS    0x00000FFF
#define IN_Q_OVERFLOW    0x00004000
struct inotify_event { int wd; uint32_t mask; uint32_t cookie; uint32_t len; char name[]; };
#ifndef IDROID_WIN_PAL_IMPL
inline int inotify_init1(int f) { return idroid_win_inotify_init1(f); }
inline int inotify_add_watch(int fd, const char* p, uint32_t m) { return idroid_win_inotify_add_watch(fd, p, m); }
inline int inotify_rm_watch(int fd, int wd) { return idroid_win_inotify_rm_watch(fd, wd); }
#endif
