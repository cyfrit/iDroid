// SPDX-License-Identifier: GPL-3.0-or-later

#include "sem.h"

#include "darwin.h"
#include "shm.h"
#include "signals.h"

namespace idroid::sem {

int wait(std::atomic<uint32_t>* value) {
  while (!thread_ending()) {
    uint32_t v = value->load();
    if (v > 0) {
      if (value->compare_exchange_weak(v, v - 1)) return 0;
    } else {
      shm::wait(value, 0, -1);
    }
  }
  return darwin::EINTR_;
}

int trywait(std::atomic<uint32_t>* value) {
  uint32_t v = value->load();
  while (v > 0) {
    if (value->compare_exchange_weak(v, v - 1)) return 0;
  }
  return darwin::EAGAIN_;
}

void post(std::atomic<uint32_t>* value) {
  value->fetch_add(1);
  shm::futex_wake_all(value);
}

}  // namespace idroid::sem
