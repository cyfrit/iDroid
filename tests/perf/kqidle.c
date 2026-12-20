// SPDX-License-Identifier: GPL-3.0-or-later
// A group of idle signal watchers. Keep them asleep while another guest process forks.
#include <signal.h>
#include <stdio.h>
#include <sys/event.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
  enum { count = 8 };
  int ready[2], gate[2];
  if (pipe(ready) || pipe(gate) || signal(SIGUSR1, SIG_IGN) == SIG_ERR) return 1;
  char b;
  for (int i = 0; i < count; ++i) {
    pid_t pid = fork();
    if (pid < 0) return 1;
    if (pid) continue;
    close(ready[0]);
    close(gate[1]);
    int q = kqueue();
    struct kevent e;
    EV_SET(&e, SIGUSR1, EVFILT_SIGNAL, EV_ADD, 0, 0, NULL);
    if (kevent(q, &e, 1, NULL, 0, NULL)) _exit(1);
    // Half also watch a live process unrelated to the workload.
    if (i % 2) {
      EV_SET(&e, getppid(), EVFILT_PROC, EV_ADD, NOTE_EXIT, 0, NULL);
      if (kevent(q, &e, 1, NULL, 0, NULL)) _exit(1);
    }
    if (write(ready[1], "x", 1) != 1) _exit(1);
    close(ready[1]);
    if (read(gate[0], &b, 1) != 0 || kill(getpid(), SIGUSR1)) _exit(1);
    struct timespec t = {3, 0};
    _exit(kevent(q, NULL, 0, &e, 1, &t) != 1 || e.filter != EVFILT_SIGNAL || e.data != 1);
  }
  close(ready[1]);
  close(gate[0]);
  for (int i = 0; i < count; ++i)
    if (read(ready[0], &b, 1) != 1) return 1;
  puts("ready");
  fflush(stdout);
  if (read(0, &b, 1) != 1) return 1;
  close(gate[1]);
  for (int i = 0; i < count; ++i) {
    int status;
    if (wait(&status) < 0 || status) return 1;
  }
  puts("done");
}
