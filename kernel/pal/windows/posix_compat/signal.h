// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include_next <signal.h>
#include <sys/types.h>
#include <cstdint>
#include <ctime>
#include <cerrno>
#include "pal/windows/win_posix_api.h"

#ifndef SIGHUP
#define SIGHUP    1
#define SIGQUIT   3
#define SIGTRAP   5
#define SIGBUS    7
#define SIGKILL   9
#define SIGUSR1   10
#define SIGUSR2   12
#define SIGPIPE   13
#define SIGALRM   14
#define SIGCHLD   17
#define SIGCONT   18
#define SIGSTOP   19
#define SIGTSTP   20
#define SIGTTIN   21
#define SIGTTOU   22
#define SIGURG    23
#define SIGXCPU   24
#define SIGXFSZ   25
#define SIGVTALRM 26
#define SIGPROF   27
#define SIGWINCH  28
#define SIGIO     29
#define SIGPWR    30
#define SIGSYS    31
#endif

#ifndef SA_SIGINFO
#define SA_NOCLDSTOP 0x00000001
#define SA_NOCLDWAIT 0x00000002
#define SA_SIGINFO   0x00000004
#define SA_ONSTACK   0x08000000
#define SA_RESTART   0x10000000
#define SA_NODEFER   0x40000000
#define SA_RESETHAND 0x80000000
#endif

#ifndef SIG_BLOCK
#define SIG_BLOCK   0
#define SIG_UNBLOCK 1
#define SIG_SETMASK 2
#endif

#ifndef SEGV_MAPERR
#define SEGV_MAPERR 1
#define SEGV_ACCERR 2
#define BUS_ADRALN  1
#define BUS_ADRERR  2
#define ILL_ILLOPC  1
#define TRAP_BRKPT  1
#define SI_USER     0
#endif

#ifndef SS_ONSTACK
#define SS_ONSTACK 1
#define SS_DISABLE 2
#endif

#ifndef _IDROID_WIN_SIG_DEFINED
#define _IDROID_WIN_SIG_DEFINED
typedef uint64_t sigset_t;
typedef struct {
  int si_signo;
  int si_errno;
  int si_code;
  int si_syscall;
  pid_t si_pid;
  uid_t si_uid;
  void* si_addr;
  int si_status;
} siginfo_t;

struct sigaction {
  void (*sa_handler)(int);
  void (*sa_sigaction)(int, siginfo_t*, void*);
  sigset_t sa_mask;
  int sa_flags;
};

typedef struct {
  void* ss_sp;
  int ss_flags;
  size_t ss_size;
} stack_t;

inline int sigemptyset(sigset_t* s) { if (s) *s = 0; return 0; }
inline int sigfillset(sigset_t* s) { if (s) *s = ~0ULL; return 0; }
inline int sigaddset(sigset_t* s, int sig) { if (s && sig > 0 && sig <= 64) *s |= (1ULL << (sig - 1)); return 0; }
inline int sigdelset(sigset_t* s, int sig) { if (s && sig > 0 && sig <= 64) *s &= ~(1ULL << (sig - 1)); return 0; }
inline int sigismember(const sigset_t* s, int sig) { return (s && sig > 0 && sig <= 64) ? (((*s) >> (sig - 1)) & 1) : 0; }
inline int sigaction(int, const struct sigaction*, struct sigaction*) { return 0; }
inline int sigprocmask(int, const sigset_t*, sigset_t*) { return 0; }
#undef pthread_sigmask
inline int pthread_sigmask(int, const sigset_t*, sigset_t*) { return 0; }
inline int sigaltstack(const stack_t*, stack_t*) { return 0; }
inline int sigpending(sigset_t* s) { if (s) *s = 0; return 0; }
inline int sigsuspend(const sigset_t*) { idroid_win_pause(); errno = EINTR; return -1; }
inline int sigtimedwait(const sigset_t*, siginfo_t*, const struct timespec* to) {
  if (to) idroid_win_nanosleep(to, nullptr);
  errno = EAGAIN;
  return -1;
}
inline int kill(pid_t pid, int sig) { return idroid_win_kill(pid, sig); }
#endif
