// SPDX-License-Identifier: GPL-3.0-or-later
// xcrun -sdk macosx clang -arch arm64 spikes/mac-waitid-probe.c -o waitid-probe
// Run as a standalone Mac guest in its own process group.
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { printf("FAIL line=%d errno=%d\n", __LINE__, errno); return 1; } ++checks; } while (0)

int main(void) {
  int checks = 0, status, gate[2];
  siginfo_t info = {0};
  const int observe = WEXITED | WNOWAIT;
  if (getpgrp() == 1 || pipe(gate)) return 2;
  pid_t p = fork();
  if (!p) {
    char c;
    close(gate[1]);
    if (read(gate[0], &c, 1) != 0) _exit(1);
    _exit(39);
  }
  CHECK(p > 0);
  close(gate[0]);
  CHECK(waitid(P_PGID, 1, &info, observe | WNOHANG) < 0 && errno == ECHILD);
  CHECK(waitid(P_PGID, 0, &info, observe | WNOHANG) < 0 && errno == ECHILD);
  CHECK(waitid(P_PID, p, &info, 0) < 0 && errno == EINVAL);
  info.si_pid = 123;
  CHECK(waitid(P_PID, p, &info, WNOHANG) == 0 && info.si_pid == 123);
  info.si_pid = 0;
  CHECK(waitid(P_PID, p, &info, observe | WNOHANG) == 0 && !info.si_pid);
  close(gate[1]);
  CHECK(waitid(P_PID, p, &info, observe) == 0 && info.si_pid == p && info.si_status == 39 &&
        info.si_code == CLD_EXITED && info.si_signo == SIGCHLD);
  CHECK(waitid(P_PGID, getpgrp(), &info, observe | WNOHANG) == 0 && info.si_pid == p);
  CHECK(waitid(P_ALL, 0, &info, observe | WNOHANG) == 0 && info.si_pid == p);
  CHECK(waitpid(p, &status, 0) == p && WIFEXITED(status) && WEXITSTATUS(status) == 39);
  CHECK(waitid(P_PID, p, &info, WEXITED | WNOHANG) < 0 && errno == ECHILD);

  p = fork();
  if (!p) _exit(0x123456);
  CHECK(p > 0);
  CHECK(waitid(P_PID, p, (siginfo_t*)1, WEXITED) < 0 && errno == EFAULT);
  CHECK(waitid(P_PID, p, &info, WEXITED) == 0 && info.si_pid == p && info.si_status == 0x123456);
  CHECK(waitpid(p, &status, WNOHANG) < 0 && errno == ECHILD);
  printf("OK checks=%d\n", checks);
  return 0;
}
