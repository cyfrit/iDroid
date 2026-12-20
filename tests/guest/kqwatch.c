// SPDX-License-Identifier: GPL-3.0-or-later
// Processes that are not a target's parent watch it with EVFILT_PROC NOTE_EXIT: two sibling
// observers and the parent itself. Each observer deletes and re-adds its watch, keeps a second
// watch on another queue, and leaves a deleted one on a third. Unrelated children come and go,
// and a signal arrives through an EVFILT_SIGNAL watch, before the target ends: none of that
// may look like the target's exit. Then every live watch must fire once, the deleted one never.
// Every step is handshaken through pipes with a time limit.
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <sys/event.h>
#include <sys/wait.h>
#include <unistd.h>

enum { kRounds = 10, kObservers = 2, kChurn = 12, kTargetStatus = 3 };

// One byte from fd within ms milliseconds: the byte, or -1 on timeout, EOF or error.
static int read_byte(int fd, int ms) {
  struct pollfd p = {fd, POLLIN, 0};
  for (;;) {
    int n = poll(&p, 1, ms);
    if (n < 0 && errno == EINTR) continue;
    if (n != 1) return -1;
    unsigned char b;
    ssize_t r = read(fd, &b, 1);
    if (r < 0 && errno == EINTR) continue;
    return r == 1 ? b : -1;
  }
}

static int put(int fd, char c) { return write(fd, &c, 1) == 1 ? 0 : -1; }

static int watch(int q, pid_t pid, int flags, unsigned fflags) {
  struct kevent e;
  EV_SET(&e, pid, EVFILT_PROC, flags, fflags, 0, NULL);
  return kevent(q, &e, 1, NULL, 0, NULL);
}

// Number of pending events on q right now (at most 4 read), or -1.
static int pending(int q, struct kevent* out) {
  struct timespec zero = {0, 0};
  return kevent(q, NULL, 0, out, 4, &zero);
}

// The one event on q within two seconds: 0 if it is the target's exit, else a step number.
static int await_exit(int q, pid_t target, int step) {
  struct kevent e;
  struct timespec two = {2, 0};
  if (kevent(q, NULL, 0, &e, 1, &two) != 1) return step;
  if (e.filter != EVFILT_PROC || e.ident != (uintptr_t)target || !(e.fflags & NOTE_EXIT)) return step + 1;
  return 0;
}

// An observer: the target is its sibling. Its exit status is the first step that failed.
static int observe(pid_t target, int in, int out) {
  struct kevent ev[4];
  int q = kqueue(), spare = kqueue(), dropped = kqueue();
  if (q < 0 || spare < 0 || dropped < 0) return 10;
  struct kevent e;
  EV_SET(&e, SIGUSR1, EVFILT_SIGNAL, EV_ADD, 0, 0, NULL);
  if (kevent(q, &e, 1, NULL, 0, NULL)) return 11;
  // Registered, unregistered, registered again; another queue keeps its own; a third drops it.
  if (watch(q, target, EV_ADD, NOTE_EXIT)) return 12;
  if (watch(q, target, EV_DELETE, 0)) return 13;
  if (watch(q, target, EV_ADD, NOTE_EXIT)) return 14;
  if (watch(spare, target, EV_ADD | EV_ONESHOT, NOTE_EXIT)) return 15;
  if (watch(dropped, target, EV_ADD, NOTE_EXIT)) return 16;
  if (watch(dropped, target, EV_DELETE, 0)) return 17;
  if (watch(q, target, EV_DELETE, 0)) return 18;  // and once more, after another queue's
  if (watch(q, target, EV_ADD, NOTE_EXIT)) return 19;
  if (put(out, 'r')) return 20;
  // The parent has forked and reaped unrelated children: the target is still alive.
  if (read_byte(in, 5000) != 'c') return 21;
  if (pending(q, ev) != 0 || pending(spare, ev) != 0 || pending(dropped, ev) != 0) return 22;
  if (put(out, 'k')) return 28;
  // The parent has sent SIGUSR1 (ignored, so only the watch sees it).
  if (read_byte(in, 5000) != 's') return 23;
  struct timespec two = {2, 0};
  if (kevent(q, NULL, 0, &e, 1, &two) != 1) return 24;
  if (e.filter != EVFILT_SIGNAL || e.ident != SIGUSR1 || e.data != 1) return 25;
  if (pending(q, ev) != 0 || pending(spare, ev) != 0) return 26;
  if (put(out, 'w')) return 27;
  // The target is released now.
  int bad = await_exit(q, target, 30);
  if (bad) return bad;
  if ((bad = await_exit(spare, target, 32))) return bad;
  // Nothing more: one exit per watch, nothing for the deleted one, no further signal.
  if (pending(q, ev) != 0) return 34;
  if (pending(spare, ev) != 0) return 35;
  if (pending(dropped, ev) != 0) return 36;
  return put(out, 'x') ? 37 : 0;
}

static int round_trip(int round) {
  int gate[2];
  if (pipe(gate)) return 1;
  pid_t target = fork();
  if (target < 0) return 1;
  if (!target) {
    close(gate[1]);
    _exit(read_byte(gate[0], 10000) == 'g' ? kTargetStatus : 99);
  }
  close(gate[0]);

  pid_t obs[kObservers];
  int to[kObservers], from[kObservers], made = 0, failed = 0;
  for (; made < kObservers; ++made) {
    int a[2], b[2];
    if (pipe(a) || pipe(b)) { failed = 2; break; }
    pid_t pid = fork();
    if (pid < 0) { failed = 2; break; }
    if (!pid) {
      close(gate[1]);
      close(a[1]);
      close(b[0]);
      int step = observe(target, a[0], b[1]);
      if (step) printf("observer %d failed at step %d in round %d\n", made, step, round);
      fflush(stdout);
      _exit(step);
    }
    close(a[0]);
    close(b[1]);
    obs[made] = pid;
    to[made] = a[1];
    from[made] = b[0];
  }

  // The parent watches too, with the status only a parent is given.
  int q = kqueue();
  if (!failed && (q < 0 || watch(q, target, EV_ADD | EV_ONESHOT, NOTE_EXIT | NOTE_EXITSTATUS))) failed = 3;
  for (int i = 0; !failed && i < made; ++i)
    if (read_byte(from[i], 5000) != 'r') failed = 4;

  // Unrelated children: each exit wakes every watcher, none of them is the target.
  for (int i = 0; !failed && i < kChurn; ++i) {
    pid_t c = fork();
    if (c < 0) { failed = 5; break; }
    if (!c) _exit(i & 1);
    int st;
    if (waitpid(c, &st, 0) != c || !WIFEXITED(st) || WEXITSTATUS(st) != (i & 1)) failed = 5;
  }
  struct kevent ev[4];
  if (!failed && pending(q, ev) != 0) failed = 6;
  for (int i = 0; !failed && i < made; ++i)
    if (put(to[i], 'c')) failed = 7;
  for (int i = 0; !failed && i < made; ++i)
    if (read_byte(from[i], 5000) != 'k') failed = 18;
  for (int i = 0; !failed && i < made; ++i)
    if (kill(obs[i], SIGUSR1) || put(to[i], 's')) failed = 8;
  for (int i = 0; !failed && i < made; ++i)
    if (read_byte(from[i], 5000) != 'w') failed = 9;

  // Release the target, with more unrelated children ending around its exit.
  if (!failed && put(gate[1], 'g')) failed = 10;
  for (int i = 0; !failed && i < kChurn / 2; ++i) {
    pid_t c = fork();
    if (c < 0) { failed = 11; break; }
    if (!c) _exit(0);
    int st;
    if (waitpid(c, &st, 0) != c) failed = 11;
  }
  if (!failed) {
    struct timespec two = {2, 0};
    if (kevent(q, NULL, 0, ev, 1, &two) != 1 || ev[0].filter != EVFILT_PROC ||
        ev[0].ident != (uintptr_t)target || !(ev[0].fflags & NOTE_EXIT))
      failed = 12;
    else {
      int status = (int)ev[0].data;
      if (!WIFEXITED(status) || WEXITSTATUS(status) != kTargetStatus) failed = 13;
    }
  }
  for (int i = 0; !failed && i < made; ++i)
    if (read_byte(from[i], 5000) != 'x') failed = 14;

  // Clean up whatever happened: nothing is left running.
  close(gate[1]);
  if (failed) {
    kill(target, SIGKILL);
    for (int i = 0; i < made; ++i) kill(obs[i], SIGKILL);
  }
  int st;
  if (waitpid(target, &st, 0) != target || (!failed && (!WIFEXITED(st) || WEXITSTATUS(st) != kTargetStatus)))
    failed = failed ? failed : 15;
  for (int i = 0; i < made; ++i) {
    if (waitpid(obs[i], &st, 0) != obs[i]) failed = failed ? failed : 16;
    else if (!failed && (!WIFEXITED(st) || WEXITSTATUS(st))) failed = 17;
    close(to[i]);
    close(from[i]);
  }
  if (q >= 0) close(q);
  if (failed) printf("parent failed at step %d in round %d\n", failed, round);
  return failed;
}

int main(void) {
  // Observers see SIGUSR1 through their watch only; a closed pipe must not kill anyone.
  if (signal(SIGUSR1, SIG_IGN) == SIG_ERR || signal(SIGPIPE, SIG_IGN) == SIG_ERR) return 1;
  for (int round = 0; round < kRounds; ++round)
    if (round_trip(round)) return 1;
  puts("done");
  return 0;
}
