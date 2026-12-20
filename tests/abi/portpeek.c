// SPDX-License-Identifier: GPL-3.0-or-later

// mach_port_peek: what it tells of a queued message without taking it (the head, or the one
// with a given sequence number: its size, id and trailer), and what it answers where there
// is none. Chromium's WaitableEvent asks its port this way whether it has been signalled.
#include <mach/mach.h>
#include <string.h>
#include <unistd.h>

#include "abi.h"

static mach_port_t self;

// A message of `body` bytes after the header, or with one port descriptor (a send right
// made from `port` itself) when `with_port`.
static kern_return_t send(mach_port_t port, mach_msg_id_t id, mach_msg_size_t body, int with_port) {
  struct {
    mach_msg_header_t h;
    mach_msg_body_t b;
    mach_msg_port_descriptor_t p;
    char pad[16];
  } m = {{0}};
  m.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MAKE_SEND, 0);
  m.h.msgh_remote_port = port;
  m.h.msgh_id = id;
  if (with_port) {
    m.h.msgh_bits |= MACH_MSGH_BITS_COMPLEX;
    m.b.msgh_descriptor_count = 1;
    m.p.name = port;
    m.p.disposition = MACH_MSG_TYPE_MAKE_SEND;
    m.p.type = MACH_MSG_PORT_DESCRIPTOR;
    m.h.msgh_size = sizeof m.h + sizeof m.b + sizeof m.p;
  } else {
    m.h.msgh_size = sizeof m.h + body;
  }
  return mach_msg(&m.h, MACH_SEND_MSG | MACH_SEND_TIMEOUT, m.h.msgh_size, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);
}

// One peek: what it answers and, when it found a message, what it says of it. The sender
// is this process, and the trailer is compared with it rather than recorded.
static void peek(const char* key, mach_port_t port, mach_msg_trailer_type_t type, mach_port_seqno_t seqno,
                 mach_msg_type_number_t cnt) {
  mach_msg_max_trailer_t t;
  memset(&t, 0xa5, sizeof t);
  mach_msg_size_t size = 0xdeadbeef;
  mach_msg_id_t id = -1;
  kern_return_t kr = mach_port_peek(self, port, type, &seqno, &size, &id, (mach_msg_trailer_info_t)&t, &cnt);
  if (kr) {
    REC(key, "kr=%d", kr);
    return;
  }
  char more[96] = "";
  if (cnt >= sizeof(mach_msg_security_trailer_t))
    snprintf(more, sizeof more, ", sender ours %d", t.msgh_sender.val[0] == geteuid() && t.msgh_sender.val[1] == getegid());
  if (cnt >= sizeof(mach_msg_audit_trailer_t))
    snprintf(more + strlen(more), sizeof more - strlen(more), ", audit pid ours %d euid ours %d",
             (pid_t)t.msgh_audit.val[5] == getpid(), t.msgh_audit.val[1] == geteuid());
  REC(key, "kr=0 seqno=%u size=%u id=%d cnt=%u, trailer type=%u size=%u seqno=%u%s", seqno, size, id, cnt,
      t.msgh_trailer_type, t.msgh_trailer_size, cnt >= 12 ? t.msgh_seqno : 0, more);
}

#define AUDIT MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT)
#define MAX_TRAILER ((mach_msg_type_number_t)sizeof(mach_msg_max_trailer_t))

// Names that hold no receive right; XNU may raise a guard exception for them, so they are
// asked in a child of their own.
static void no_receive_right(void) {
  self = mach_task_self();  // a child's task port is not the parent's name on XNU
  mach_port_t dead, pset;
  mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &dead);
  mach_port_insert_right(self, dead, dead, MACH_MSG_TYPE_MAKE_SEND);
  mach_port_mod_refs(self, dead, MACH_PORT_RIGHT_RECEIVE, -1);
  mach_port_allocate(self, MACH_PORT_RIGHT_PORT_SET, &pset);
  peek("MACH_PORT_NULL", MACH_PORT_NULL, AUDIT, 0, MAX_TRAILER);
  peek("MACH_PORT_DEAD", MACH_PORT_DEAD, AUDIT, 0, MAX_TRAILER);
  peek("a dead name", dead, AUDIT, 0, MAX_TRAILER);
  peek("a port set", pset, AUDIT, 0, MAX_TRAILER);
  mach_port_mod_refs(self, pset, MACH_PORT_RIGHT_PORT_SET, -1);
  peek("a name no longer in the space", pset, AUDIT, 0, MAX_TRAILER);
}

int main(void) {
  self = mach_task_self();
  mach_port_t port;
  mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &port);

  peek("empty", port, AUDIT, 0, MAX_TRAILER);
  peek("empty, seqno 1", port, AUDIT, 1, MAX_TRAILER);

  REC("send 8 bytes", "kr=%#x", send(port, 1000, 8, 0));
  REC("send a port", "kr=%#x", send(port, 1001, 0, 1));
  REC("send a header", "kr=%#x", send(port, 1002, 0, 0));

  peek("head", port, AUDIT, 0, MAX_TRAILER);
  peek("head again", port, AUDIT, 0, MAX_TRAILER);
  peek("seqno 1", port, AUDIT, 1, MAX_TRAILER);
  peek("seqno 2", port, AUDIT, 2, MAX_TRAILER);
  peek("seqno 3", port, AUDIT, 3, MAX_TRAILER);

  // What may be asked for of the trailer, and in how much room.
  peek("null trailer", port, MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_NULL), 0, MAX_TRAILER);
  peek("seqno trailer", port, MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_SEQNO), 0, MAX_TRAILER);
  peek("sender trailer", port, MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_SENDER), 0, MAX_TRAILER);
  peek("context trailer", port, MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_CTX), 0, MAX_TRAILER);
  peek("audit trailer in its size", port, AUDIT, 0, sizeof(mach_msg_audit_trailer_t));
  peek("audit trailer in less", port, AUDIT, 0, sizeof(mach_msg_audit_trailer_t) - 1);
  peek("null trailer in nothing", port, MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_NULL), 0, 0);

  // The head taken: the next is the head now, by its own sequence number.
  struct {
    mach_msg_header_t h;
    char body[64];
    mach_msg_max_trailer_t t;
  } r;
  memset(&r, 0, sizeof r);
  kern_return_t kr = mach_msg(&r.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT | MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT),
                              0, sizeof r, port, 0, MACH_PORT_NULL);
  mach_msg_audit_trailer_t* rt = (mach_msg_audit_trailer_t*)((char*)&r.h + r.h.msgh_size);
  if (kr || r.h.msgh_size > sizeof r.h + sizeof r.body) REC("receive", "kr=%#x", kr);
  else REC("receive", "kr=%#x id=%d size=%u, trailer size=%u seqno=%u sender ours %d", kr, r.h.msgh_id, r.h.msgh_size,
      rt->msgh_trailer_size, rt->msgh_seqno, rt->msgh_sender.val[0] == geteuid() && rt->msgh_sender.val[1] == getegid());
  peek("head after a receive", port, AUDIT, 0, MAX_TRAILER);
  peek("seqno 1 after a receive", port, AUDIT, 1, MAX_TRAILER);
  peek("seqno 2 after a receive", port, AUDIT, 2, MAX_TRAILER);
  peek("seqno 3 after a receive", port, AUDIT, 3, MAX_TRAILER);

  abi_child("names without a receive right", no_receive_right);
  ABI_END();
  return 0;
}
