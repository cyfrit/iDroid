// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <sys/types.h>
#include <signal.h>
#include "pal/windows/win_posix_api.h"
#define WNOHANG    1
#define WUNTRACED  2
#define WEXITED    4
#define WCONTINUED 8
#define WNOWAIT    0x01000000
#define WEXITSTATUS(s) (((s) & 0xff00) >> 8)
#define WTERMSIG(s)    ((s) & 0x7f)
#define WIFEXITED(s)   (WTERMSIG(s) == 0)
#define WIFSIGNALED(s) (((signed char)(((s) & 0x7f) + 1) >> 1) > 0)
#define WIFSTOPPED(s)  (((s) & 0xff) == 0x7f)
#define WSTOPSIG(s)    WEXITSTATUS(s)
#define WIFCONTINUED(s) ((s) == 0xffff)
#define CLD_EXITED 1
#define CLD_KILLED 2
#define CLD_DUMPED 3
typedef enum { P_ALL = 0, P_PID = 1, P_PGID = 2 } idtype_t;
#ifndef IDROID_WIN_PAL_IMPL
inline pid_t waitpid(pid_t pid, int* st, int opt) { return idroid_win_waitpid(pid, st, opt); }
inline int waitid(idtype_t idtype, id_t id, siginfo_t* infop, int options) {
  int st = 0;
  pid_t r = idroid_win_waitpid(idtype == P_PID ? static_cast<int>(id) : -1, &st, options & WNOHANG);
  if (r < 0) return -1;
  if (infop) {
    __builtin_memset(infop, 0, sizeof(*infop));
    if (r > 0) {
      infop->si_pid = r;
      infop->si_code = WIFEXITED(st) ? CLD_EXITED : CLD_KILLED;
      infop->si_status = WIFEXITED(st) ? WEXITSTATUS(st) : WTERMSIG(st);
    }
  }
  return 0;
}
#endif
