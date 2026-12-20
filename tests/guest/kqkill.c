// SPDX-License-Identifier: GPL-3.0-or-later
// A child killed with SIGKILL (by pid, then through its process group) never says
// it exits. Its parent must still see NOTE_EXIT promptly, without waiting for an
// unrelated process event or the once-a-second look for dead children.
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <sys/event.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static double now_ms(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec * 1e3 + t.tv_nsec / 1e6;
}

// A failure after the fork: the child (paused, holding the runner's output) is killed by
// its pid and reaped, so the test ends with its message instead of leaving it behind.
static int fail(pid_t child, const char* what) {
  printf("%s\n", what);
  fflush(stdout);
  kill(child, SIGKILL);
  int status;
  while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
  return 1;
}

int main(void) {
  int q = kqueue();
  if (q < 0) {
    puts("kqueue failed");
    return 1;
  }
  for (int group = 0; group < 2; ++group) {
    double worst = 0;
    for (int i = 0; i < 20; ++i) {
      int ready[2];
      if (pipe(ready)) {
        puts("pipe failed");
        return 1;
      }
      fflush(stdout);
      pid_t child = fork();
      if (child < 0) {
        puts("fork failed");
        return 1;
      }
      if (!child) {
        // Its own process group, for the group kill; it says whether it has one.
        int ok = setpgid(0, 0) == 0;
        write(ready[1], ok ? "x" : "e", 1);
        if (!ok) _exit(1);
        for (;;) pause();
      }
      char b = 0;
      close(ready[1]);
      ssize_t n = read(ready[0], &b, 1);
      close(ready[0]);
      if (n != 1) return fail(child, "the child did not start");
      if (b != 'x') return fail(child, "the child could not make its own process group");
      struct kevent e;
      EV_SET(&e, child, EVFILT_PROC, EV_ADD, NOTE_EXIT, 0, NULL);
      if (kevent(q, &e, 1, NULL, 0, NULL)) return fail(child, "EVFILT_PROC registration failed");
      double start = now_ms();
      if (kill(group ? -child : child, SIGKILL)) return fail(child, "kill failed");
      struct timespec timeout = {3, 0};
      if (kevent(q, NULL, 0, &e, 1, &timeout) != 1 || e.ident != (uintptr_t)child ||
          !(e.fflags & NOTE_EXIT))
        return fail(child, group ? "no exit event for a killed group" : "no exit event for a killed process");
      double took = now_ms() - start;
      if (took > worst) worst = took;
      int status;
      if (waitpid(child, &status, 0) != child || !WIFSIGNALED(status)) {
        puts("the killed child was not reaped as signaled");
        return 1;
      }
    }
    printf("%s kill to exit event, worst of 20: %.1f ms\n", group ? "group" : "pid", worst);
    if (worst > 500) return 1;
  }
  puts("done");
  return 0;
}
