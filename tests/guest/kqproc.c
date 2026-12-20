// SPDX-License-Identifier: GPL-3.0-or-later
// A persistent signal watch and successive one-shot process watches share a queue.
// Require both events in either order, even if the child exits before we start waiting.
#include <signal.h>
#include <stdio.h>
#include <sys/event.h>
#include <sys/wait.h>
#include <unistd.h>

static int round_trip(int q) {
  int gate[2];
  if (pipe(gate)) return 1;
  pid_t child = fork();
  if (child < 0) return 1;
  if (!child) {
    close(gate[1]);
    char b;
    if (read(gate[0], &b, 1) != 1) _exit(1);
    _exit(kill(getppid(), SIGUSR1) != 0);
  }
  close(gate[0]);
  struct kevent e;
  EV_SET(&e, child, EVFILT_PROC, EV_ADD | EV_ONESHOT, NOTE_EXIT, 0, NULL);
  int failed = kevent(q, &e, 1, NULL, 0, NULL) != 0 || write(gate[1], "x", 1) != 1;
  close(gate[1]);
  int seen = 0;
  for (int j = 0; !failed && j < 2; ++j) {
    struct timespec timeout = {2, 0};
    if (kevent(q, NULL, 0, &e, 1, &timeout) != 1) break;
    if (e.filter == EVFILT_SIGNAL && e.ident == SIGUSR1 && e.data == 1) seen |= 1;
    if (e.filter == EVFILT_PROC && e.ident == (uintptr_t)child && (e.fflags & NOTE_EXIT)) seen |= 2;
  }
  int status;
  return waitpid(child, &status, 0) != child || status || seen != 3;
}

int main(void) {
  if (signal(SIGUSR1, SIG_IGN) == SIG_ERR) return 1;
  int q = kqueue();
  struct kevent e;
  EV_SET(&e, SIGUSR1, EVFILT_SIGNAL, EV_ADD, 0, 0, NULL);
  if (kevent(q, &e, 1, NULL, 0, NULL)) return 1;
  for (int i = 0; i < 50; ++i) {
    if (round_trip(q)) {
      printf("missing signal or child exit in round %d\n", i);
      return 1;
    }
  }
  puts("done");
  return 0;
}
