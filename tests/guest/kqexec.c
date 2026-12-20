// SPDX-License-Identifier: GPL-3.0-or-later
// Watch one PID through fork, exec and exit. Release each step only after the
// previous event arrives so event coalescing cannot hide a missed wake.
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/wait.h>
#include <unistd.h>

static int advance(int gate) {
  char b;
  return read(gate, &b, 1) == 1;
}

int main(int argc, char** argv) {
  if (argc == 3 && !strcmp(argv[1], "after-exec")) return !advance(atoi(argv[2]));
  signal(SIGPIPE, SIG_IGN);
  int gate[2];
  if (pipe(gate)) return 1;
  pid_t target = fork();
  if (target < 0) return 1;
  if (!target) {
    close(gate[1]);
    if (!advance(gate[0])) _exit(1);
    pid_t child = fork();
    if (!child) _exit(0);
    int status;
    if (child < 0 || waitpid(child, &status, 0) != child || status || !advance(gate[0])) _exit(1);
    char fd[32];
    snprintf(fd, sizeof fd, "%d", gate[0]);
    char* args[] = {argv[0], "after-exec", fd, NULL};
    execv(argv[0], args);
    _exit(1);
  }
  close(gate[0]);
  int q = kqueue();
  struct kevent e;
  EV_SET(&e, target, EVFILT_PROC, EV_ADD | EV_CLEAR, NOTE_FORK | NOTE_EXEC | NOTE_EXIT, 0, NULL);
  int failed = kevent(q, &e, 1, NULL, 0, NULL) != 0;
  const unsigned expected[] = {NOTE_FORK, NOTE_EXEC, NOTE_EXIT};
  for (int i = 0; !failed && i < 3; ++i) {
    struct timespec timeout = {3, 0};
    if (write(gate[1], "x", 1) != 1 || kevent(q, NULL, 0, &e, 1, &timeout) != 1 ||
        e.filter != EVFILT_PROC || e.ident != (uintptr_t)target || !(e.fflags & expected[i])) {
      printf("missing process event at step %d\n", i);
      failed = 1;
    }
  }
  close(gate[1]);
  int status;
  if (waitpid(target, &status, 0) != target || status || failed) return 1;
  puts("done");
  return 0;
}
