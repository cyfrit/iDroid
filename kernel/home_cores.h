// SPDX-License-Identifier: GPL-3.0-or-later

// --home-cores: an opt-in experiment for the work SpringBoard does before the
// compositor has a frame to report. Only the deadline crosses process boundaries.
#pragma once

#include <sched.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <mutex>

#include "cpu_topo.h"
#include "shm.h"

namespace idroid::home_cores {

inline std::atomic<uint32_t>* until;  // in the shared arena, null unless requested
constexpr uint32_t kLimitMs = 80;

inline uint32_t now_ms() {
  using namespace std::chrono;
  return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

inline uint32_t remaining(uint32_t end, uint32_t now) {
  const uint32_t left = end - now;  // monotonic milliseconds wrap
  return end && left <= kLimitMs ? left : 0;
}

inline void begin() {
  if (!until) return;
  until->store(now_ms() + kLimitMs);
  shm::futex_wake_all(until);
}

inline void end() {
  if (until && until->load() && until->exchange(0)) shm::futex_wake_all(until);
}

inline bool choose(const cpu_topo::Info& info, const cpu_set_t& allowed, cpu_set_t* fast) {
  if (!info.heterogeneous) return false;
  CPU_AND(fast, &allowed, &info.p_mask);
  return CPU_COUNT(fast) >= 2 && !CPU_EQUAL(fast, &allowed);
}

struct Placement {
  std::mutex lock;
  const pid_t main = getpid();
  cpu_set_t saved{}, fast{};
  bool enabled = true, placed = false;

  void restore() {
    if (!placed) return;
    cpu_set_t current{};
    // Leave an intervening change of cpuset or affinity alone.
    if ((sched_getaffinity(main, sizeof current, &current) || CPU_EQUAL(&current, &fast)) &&
        sched_setaffinity(main, sizeof saved, &saved) != 0) {
      // Do not overwrite the original mask on the next touch.
      logf("home-cores: cannot restore affinity (errno %d)", errno);
      return;
    }
    placed = false;
  }
};

// Process lifetime, like the watcher. An exec in the same Linux process can
// leave host threads running, so disable the old placement on an image change.
inline std::atomic<Placement*> owner;
inline bool needs_watcher(bool selected) {
  auto* p = owner.load();
  if (!p || p->main != getpid()) return selected && gettid() == getpid();
  std::lock_guard guard(p->lock);
  p->enabled = selected;
  if (!selected) p->restore();
  return false;
}

// A child inherits its creator's affinity. End the placement before cloning
// a thread or process and keep the watcher out until creation has finished.
inline std::unique_lock<std::mutex> before_clone() {
  auto* p = owner.load();
  if (!p || p->main != gettid()) return {};
  std::unique_lock guard(p->lock);
  p->restore();
  return guard;
}

// Sleep in SpringBoard itself. No foreign TID to look up or reuse, no polling,
// and a bounded wait even on a long press that never produces a swap.
inline void* watch(void* arg) {
  auto& p = *static_cast<Placement*>(arg);
  for (;;) {
    uint32_t end = until->load();
    if (!end) {
      shm::wait_raw(until, 0, -1);
      continue;
    }
    {
      std::lock_guard guard(p.lock);
      if (p.enabled && !p.placed && remaining(end, now_ms()) && until->load() == end &&
          !sched_getaffinity(p.main, sizeof p.saved, &p.saved) &&
          choose(cpu_topo::info(), p.saved, &p.fast))
        p.placed = sched_setaffinity(p.main, sizeof p.fast, &p.fast) == 0;
    }
    while (until->load() == end) {
      uint32_t left = remaining(end, now_ms());
      if (!left) break;
      shm::wait_raw(until, end, left * 1000000LL);
    }
    std::lock_guard guard(p.lock);
    p.restore();
    until->compare_exchange_strong(end, 0);
  }
}

}  // namespace idroid::home_cores
