// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include_next <sched.h>
#include <cstdint>
#include <cstring>
#ifndef CPU_SETSIZE
#define CPU_SETSIZE 1024
typedef struct { uint64_t __bits[CPU_SETSIZE / 64]; } cpu_set_t;
#define CPU_ZERO(set) memset((set), 0, sizeof(cpu_set_t))
#define CPU_SET(cpu, set) do { if ((unsigned)(cpu) < CPU_SETSIZE) (set)->__bits[(cpu) / 64] |= (1ULL << ((cpu) % 64)); } while (0)
#define CPU_CLR(cpu, set) do { if ((unsigned)(cpu) < CPU_SETSIZE) (set)->__bits[(cpu) / 64] &= ~(1ULL << ((cpu) % 64)); } while (0)
#define CPU_ISSET(cpu, set) (((unsigned)(cpu) < CPU_SETSIZE) ? ((((set)->__bits[(cpu) / 64] >> ((cpu) % 64)) & 1ULL) != 0) : 0)
inline int CPU_COUNT(const cpu_set_t* set) {
  int c = 0;
  for (int i = 0; i < CPU_SETSIZE / 64; ++i) c += __builtin_popcountll(set->__bits[i]);
  return c;
}
inline int sched_getaffinity(int, size_t, cpu_set_t* set) {
  if (set) {
    CPU_ZERO(set);
    long n = idroid_win_sysconf(84);
    if (n <= 0) n = 4;
    for (long i = 0; i < n && i < CPU_SETSIZE; ++i) CPU_SET(i, set);
  }
  return 0;
}
inline int sched_setaffinity(int, size_t, const cpu_set_t*) { return 0; }
#endif
