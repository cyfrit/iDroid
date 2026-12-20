// SPDX-License-Identifier: GPL-3.0-or-later

// The task's own port is pinned: references to its send right come and go, but the name
// stays, and messages to it still go. Every Chromium process drops one reference at start
// (as dyld's does) and more later; Electron's helpers lost their task port here.
#include "abi.h"
#include <mach/mach.h>
#include <stdio.h>

static void after(const char* key) {
  mach_port_t self = mach_task_self();
  mach_port_type_t type = 0;
  kern_return_t kt = mach_port_type(self, self, &type);
  struct task_basic_info info;
  mach_msg_type_number_t count = TASK_BASIC_INFO_COUNT;
  kern_return_t ki = task_info(self, TASK_BASIC_INFO, (task_info_t)&info, &count);
  REC(key, "type kr=%#x send %d, task_info %#x", kt, !!(type & MACH_PORT_TYPE_SEND), ki);
}

// Down to exactly one send reference to the task's own port, so that a MOVE_SEND that
// follows moves the last one (as in tests/abi/porttask.c), and how many there are then.
static void one_reference(const char* key) {
  mach_port_t self = mach_task_self();
  mach_port_urefs_t urefs = 0;
  mach_port_get_refs(self, self, MACH_PORT_RIGHT_SEND, &urefs);
  if (urefs > 1) mach_port_mod_refs(self, self, MACH_PORT_RIGHT_SEND, -(mach_port_delta_t)(urefs - 1));
  urefs = 0;
  kern_return_t kr = mach_port_get_refs(self, self, MACH_PORT_RIGHT_SEND, &urefs);
  REC(key, "kr=%#x %u", kr, urefs);
}

int main(void) {
  mach_port_t self = mach_task_self();
  after("at start");
  REC("mod_refs -1", "%#x", mach_port_mod_refs(self, self, MACH_PORT_RIGHT_SEND, -1));
  after("after one");
  kern_return_t last = 0;
  for (int i = 0; i < 8 && !last; i++) last = mach_port_mod_refs(self, self, MACH_PORT_RIGHT_SEND, -1);
  REC("mod_refs -1 until refused", "%#x", last);
  after("after many");
  REC("deallocate", "%#x", mach_port_deallocate(self, self));
  after("after deallocate");
  REC("task_self_trap names it", "%d", task_self_trap() == self);
  after("after task_self_trap");

  // Sending it away with MOVE_SEND, as a port descriptor and as the reply port. With a
  // reference to spare, one moves like any send right: the receiver gets a send right to
  // this task, and the name stays. The last one is refused on XNU (the right is pinned),
  // and the name stays either way.
  mach_port_t rcv;
  mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &rcv);
  mach_port_insert_right(self, rcv, rcv, MACH_MSG_TYPE_MAKE_SEND);
  for (int last = 0; last < 2; last++) {
    char key[96];
    one_reference(last ? "last reference, references" : "spare reference, references");
    if (!last) mach_port_mod_refs(self, self, MACH_PORT_RIGHT_SEND, 1);
    struct {
      mach_msg_header_t h;
      mach_msg_body_t b;
      mach_msg_port_descriptor_t d;
    } m = {0};
    m.h.msgh_bits = MACH_MSGH_BITS_COMPLEX | MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
    m.h.msgh_size = sizeof m;
    m.h.msgh_remote_port = rcv;
    m.b.msgh_descriptor_count = 1;
    m.d.name = self;
    m.d.disposition = MACH_MSG_TYPE_MOVE_SEND;
    m.d.type = MACH_MSG_PORT_DESCRIPTOR;
    snprintf(key, sizeof key, "%s, move it in a descriptor", last ? "last reference" : "spare reference");
    REC(key, "%#x", mach_msg(&m.h, MACH_SEND_MSG, sizeof m, 0, 0, 0, 0));
    snprintf(key, sizeof key, "%s, after moving it in a descriptor", last ? "last reference" : "spare reference");
    after(key);
    struct {
      mach_msg_header_t h;
      mach_msg_body_t b;
      mach_msg_port_descriptor_t d;
      mach_msg_trailer_t t;
    } r = {0};
    // What was sent (if it was) is taken off the queue and recorded before the references are
    // counted again: XNU refused the last reference's move, so its receive times out.
    kern_return_t kr = mach_msg(&r.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof r, rcv, 0, 0);
    if (last) {
      int send = -1, task = -1;
      if (!kr) {
        mach_port_type_t type = 0;
        mach_port_type(self, r.d.name, &type);
        send = !!(type & MACH_PORT_TYPE_SEND);
        struct task_basic_info info;
        mach_msg_type_number_t count = TASK_BASIC_INFO_COUNT;
        task = task_info(r.d.name, TASK_BASIC_INFO, (task_info_t)&info, &count);
      }
      REC("last reference, received", "%#x send %d task_info %#x", kr, send, task);
    } else {
      REC("spare reference, received", "%#x", kr);
      if (!kr) {
        mach_port_type_t type = 0;
        mach_port_type(self, r.d.name, &type);
        REC("spare reference, received right is a send right", "%d", !!(type & MACH_PORT_TYPE_SEND));
        struct task_basic_info info;
        mach_msg_type_number_t count = TASK_BASIC_INFO_COUNT;
        REC("spare reference, received right is this task", "%#x",
            task_info(r.d.name, TASK_BASIC_INFO, (task_info_t)&info, &count));
      }
    }

    one_reference(last ? "last reference, references again" : "spare reference, references again");
    if (!last) mach_port_mod_refs(self, self, MACH_PORT_RIGHT_SEND, 1);
    struct {
      mach_msg_header_t h;
    } m2 = {0};
    m2.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MOVE_SEND);
    m2.h.msgh_size = sizeof m2;
    m2.h.msgh_remote_port = rcv;
    m2.h.msgh_local_port = self;
    snprintf(key, sizeof key, "%s, move it as the reply port", last ? "last reference" : "spare reference");
    REC(key, "%#x", mach_msg(&m2.h, MACH_SEND_MSG, sizeof m2, 0, 0, 0, 0));
    snprintf(key, sizeof key, "%s, after moving it as the reply port", last ? "last reference" : "spare reference");
    after(key);
    struct {
      mach_msg_header_t h;
      mach_msg_trailer_t t;
    } r2 = {0};
    mach_msg(&r2.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof r2, rcv, 0, 0);
  }
  ABI_END();
  return 0;
}
