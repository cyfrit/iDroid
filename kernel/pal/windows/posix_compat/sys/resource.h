// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <sys/types.h>
#include <sys/time.h>
#include "pal/windows/win_posix_api.h"
#define RLIMIT_CPU     0
#define RLIMIT_FSIZE   1
#define RLIMIT_DATA    2
#define RLIMIT_STACK   3
#define RLIMIT_CORE    4
#define RLIMIT_RSS     5
#define RLIMIT_NPROC   6
#define RLIMIT_NOFILE  7
#define RLIMIT_MEMLOCK 8
#define RLIMIT_AS      9
#define RLIMIT_NICE    13
#define RLIM_INFINITY  (~0ULL)
#define PRIO_PROCESS   0
#define PRIO_PGRP      1
#define PRIO_USER      2
#define RUSAGE_SELF     0
#define RUSAGE_CHILDREN (-1)
#define RUSAGE_THREAD   1
struct rusage {
  struct timeval ru_utime;
  struct timeval ru_stime;
  long ru_maxrss;
  long ru_ixrss, ru_idrss, ru_isrss;
  long ru_minflt, ru_majflt, ru_nswap;
  long ru_inblock, ru_oublock;
  long ru_msgsnd, ru_msgrcv, ru_nsignals;
  long ru_nvcsw, ru_nivcsw;
};
#ifndef IDROID_WIN_PAL_IMPL
#define rlimit idroid_rlimit
inline int getrlimit(int r, struct rlimit* l) { return idroid_win_getrlimit(r, l); }
inline int setrlimit(int r, const struct rlimit* l) { return idroid_win_setrlimit(r, l); }
inline int getpriority(int w, id_t who) { return idroid_win_getpriority(w, who); }
inline int setpriority(int w, id_t who, int p) { return idroid_win_setpriority(w, who, p); }
inline int getrusage(int, struct rusage* u) { if (u) __builtin_memset(u, 0, sizeof(*u)); return 0; }
#endif
