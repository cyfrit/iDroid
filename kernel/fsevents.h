// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

// The guest's fsevents descriptors (kernel/bsd.cpp), kept apart from the arm64 trap layer so
// tests/host can run them.
//
// <sys/fsevents.h> gives FSEVENTS_GET_CURRENT_ID as _IOR('s', 103, uint64_t), which XNU answers
// from the descriptor's watcher: bsd/vfs/vfs_fsevents.c's fseventsf_ioctl reads
// fseh->watcher->max_event_id, and that watcher exists only on the descriptor FSEVENTS_CLONE
// made (its own case calls add_watcher). The id is the watcher's newest event's time, which
// stays 0 for a watcher given none; the descriptors ikernel clones are pipes it never writes an
// event to, so they answer that 0 rather than refusing the call.
#include <atomic>
#include <cstddef>
#include <cstdint>

#include "darwin.h"

namespace idroid::fsevents {

// FSEVENTS_GET_CURRENT_ID's ioctl number: _IOR('s', 103, uint64_t).
inline constexpr uint32_t kGetCurrentId = 0x40087367u;

// The 8 bytes the call writes: the descriptor's id of its last event.
inline constexpr size_t kIdBytes = 8;

// The id a descriptor that was given no event holds.
inline constexpr uint64_t kNoEvent = 0;

// A free entry of the table below.
inline constexpr int kUnwatched = -1;

// How many descriptors are kept as watchers. A number leaves the table when its descriptor is
// closed and a duplicated descriptor carries its watch to its new number, so the table holds
// only the descriptors a process has open at once.
inline constexpr size_t kMaxWatched = 64;

// The descriptors that are fsevents watchers, each entry one descriptor number. Claimed and
// dropped by compare-exchange, so a clone racing a close takes or frees no other's entry.
struct Watchers {
  std::atomic<int> fd[kMaxWatched];

  Watchers() {
    for (std::atomic<int>& f : fd) f.store(kUnwatched, std::memory_order_relaxed);
  }

  bool has(int f) const {
    if (f < 0) return false;  // a free entry reads as kUnwatched, which no descriptor number is
    for (const std::atomic<int>& e : fd)
      if (e.load(std::memory_order_relaxed) == f) return true;
    return false;
  }

  void note(int f) {
    if (f < 0) return;
    for (std::atomic<int>& e : fd) {
      int free = kUnwatched;
      if (e.compare_exchange_strong(free, f, std::memory_order_relaxed)) return;
    }
  }

  void forget(int f) {
    for (std::atomic<int>& e : fd) {
      int held = f;
      e.compare_exchange_strong(held, kUnwatched, std::memory_order_relaxed);
    }
  }
};

inline Watchers& watchers() {
  static Watchers w;
  return w;
}

// Records that fd is a descriptor ikernel hands out as a watcher, the pipe FSEVENTS_CLONE
// returned, and that a descriptor stopped being one of them when its number was closed.
inline void note(int fd) { watchers().note(fd); }
inline void forget(int fd) { watchers().forget(fd); }
inline bool watched(int fd) { return watchers().has(fd); }

// A duplicated descriptor is the same watcher under two numbers: the new one becomes one and
// the number it took stops being whatever it was, as with the descriptors kevent and necp keep.
inline void fd_duplicated(int from, int to) {
  forget(to);
  if (watched(from)) note(to);
}

// FSEVENTS_GET_CURRENT_ID on fd: the descriptor's id of its last event, in the guest's 8 bytes
// at addr. ENOTTY where fd is not a descriptor of ours, as XNU keeps a watcher only on the one
// FSEVENTS_CLONE made, and EFAULT where those bytes cannot be written.
template <typename CopyOut>
int current_id(int fd, uint64_t addr, CopyOut&& copy_out) {
  namespace d = idroid::darwin;
  if (!watched(fd)) return d::ENOTTY_;
  if (!addr) return d::EFAULT_;
  return copy_out(addr, &kNoEvent, kIdBytes) ? 0 : d::EFAULT_;
}

}  // namespace idroid::fsevents
