// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include_next <sys/time.h>
#include "pal/windows/win_posix_api.h"
#define ITIMER_REAL    0
#define ITIMER_VIRTUAL 1
#define ITIMER_PROF    2
struct itimerval {
  struct timeval it_interval;
  struct timeval it_value;
};
#ifndef IDROID_WIN_PAL_IMPL
inline int getitimer(int, struct itimerval* v) { if (v) __builtin_memset(v, 0, sizeof(*v)); return 0; }
inline int setitimer(int, const struct itimerval*, struct itimerval* o) { if (o) __builtin_memset(o, 0, sizeof(*o)); return 0; }
inline int utimes(const char* path, const struct timeval tv[2]) {
  if (!tv) return idroid_win_utimensat(-100, path, nullptr, 0);
  struct timespec ts[2] = {
      {static_cast<time_t>(tv[0].tv_sec), static_cast<long>(tv[0].tv_usec) * 1000L},
      {static_cast<time_t>(tv[1].tv_sec), static_cast<long>(tv[1].tv_usec) * 1000L},
  };
  return idroid_win_utimensat(-100, path, ts, 0);
}
inline int futimes(int fd, const struct timeval tv[2]) {
  if (!tv) return idroid_win_futimens(fd, nullptr);
  struct timespec ts[2] = {
      {static_cast<time_t>(tv[0].tv_sec), static_cast<long>(tv[0].tv_usec) * 1000L},
      {static_cast<time_t>(tv[1].tv_sec), static_cast<long>(tv[1].tv_usec) * 1000L},
  };
  return idroid_win_futimens(fd, ts);
}
#endif
