// SPDX-License-Identifier: GPL-3.0-or-later
#include <sys/event.h>
#include <sys/socket.h>

#include "abi.h"

static int next(int q, int filter) {
  struct kevent event;
  struct timespec wait = {1, 0};
  int n = kevent(q, NULL, 0, &event, 1, &wait);
  return n == 1 && event.filter == filter && !(event.flags & EV_ERROR) && event.data > 0;
}

// Leave the socket ready. Only an explicit change to this filter should
// report it again, even if no new bytes arrive between calls.
static void check(const char *key, int filter) {
  int s[2], q = kqueue();
  if (q < 0 || socketpair(AF_UNIX, SOCK_STREAM, 0, s) || write(s[1], "abc", 3) != 3) return;
  struct kevent change, event;
  struct timespec now = {0};
  int results[5];
  int flags[] = {EV_ADD | EV_CLEAR, EV_ADD | EV_CLEAR, EV_ADD, EV_ENABLE, EV_DISABLE, EV_ENABLE};
  for (int i = 0, j = 0; i < 6; i++) {
    EV_SET(&change, s[0], filter, flags[i], 0, 0, NULL);
    if (kevent(q, &change, 1, NULL, 0, NULL)) return;
    if (flags[i] != EV_DISABLE) results[j++] = next(q, filter);
  }
  REC(key, "initial %d re-add %d plain-add %d enable %d re-enable %d extra %d", results[0],
      results[1], results[2], results[3], results[4], kevent(q, NULL, 0, &event, 1, &now));
  close(q);
  close(s[0]);
  close(s[1]);
}

// Re-add with different delivery flags and a new cookie. Leave the socket
// ready to see whether the next wait delivers a second event.
static void mode(const char *key, int filter, int initial, int update) {
  int s[2], q = kqueue();
  if (q < 0 || socketpair(AF_UNIX, SOCK_STREAM, 0, s)) return;
  struct kevent change, event;
  struct timespec wait = {1, 0}, quiet = {0, 50000000};
  EV_SET(&change, s[0], filter, EV_ADD | initial, 0, 0, NULL);
  if (kevent(q, &change, 1, NULL, 0, NULL)) return;
  EV_SET(&change, s[0], filter, EV_ADD | update, 0, 0, &change);
  if (kevent(q, &change, 1, NULL, 0, NULL) || write(s[1], "abc", 3) != 3) return;
  if (kevent(q, NULL, 0, &event, 1, &wait) != 1) return;
  int flags = event.flags & (EV_CLEAR | EV_ONESHOT | EV_DISPATCH);
  int updated = event.udata == &change;
  REC(key, "flags %#x updated %d repeat %d", flags, updated, kevent(q, NULL, 0, &event, 1, &quiet));
  close(q);
  close(s[0]);
  close(s[1]);
}

int main(void) {
  check("read", EVFILT_READ);
  check("write", EVFILT_WRITE);
  mode("read-clear", EVFILT_READ, EV_CLEAR, 0);
  mode("write-level", EVFILT_WRITE, 0, EV_CLEAR);
  mode("read-oneshot", EVFILT_READ, EV_ONESHOT, EV_CLEAR);
  mode("write-dispatch", EVFILT_WRITE, EV_DISPATCH, 0);
  ABI_END();
  return 0;
}
