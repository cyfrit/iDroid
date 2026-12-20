// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of FSEVENTS_GET_CURRENT_ID (kernel/fsevents.h), which the guest asks of the
// descriptors FSEVENTS_CLONE handed out: the ioctl number <sys/fsevents.h> gives it, the 8
// bytes it writes as the descriptor's id of its last event, ENOTTY on a descriptor that is not
// one of ours (a watcher exists only on the descriptor the clone made, and a number stops being
// one when it is closed or is taken by a duplicate), and EFAULT where those bytes cannot be
// written. Every success case starts on memory that is not zero, so an answer that wrote
// nothing fails instead of passing, and the number of bytes written is counted.
//   scripts/test-host.sh
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "../../kernel/darwin.h"
#include "../../kernel/fsevents.h"

namespace {

namespace d = idroid::darwin;
namespace f = idroid::fsevents;

using f::kGetCurrentId;
using f::kIdBytes;
using f::kNoEvent;
using f::kUnwatched;
using f::kMaxWatched;
using f::current_id;
using f::fd_duplicated;
using f::forget;
using f::note;
using f::watched;
using f::watchers;

constexpr uint64_t kHostPage = 4096;
constexpr uint64_t kBase = 0x10000000;  // page aligned
constexpr size_t kPages = 4;

uint8_t g_mem[kHostPage * kPages];
bool g_fault = false;      // as of unmapped memory: nothing is written
size_t g_written = 0;      // the bytes the last write took

int failures = 0;

void check(bool ok, const char* what) {
  if (!ok) {
    fprintf(stderr, "FAIL %s\n", what);
    ++failures;
  } else {
    printf("ok %s\n", what);
  }
}

bool copy_out(uint64_t dst, const void* src, size_t n) {
  if (g_fault || !n || dst < kBase || dst + n > kBase + sizeof g_mem) return false;
  g_written = n;
  memcpy(g_mem + (dst - kBase), src, n);
  return true;
}

// Memory that is not zero, so that answering kNoEvent proves the bytes were written.
void fill() {
  memset(g_mem, 0xFF, sizeof g_mem);
  g_written = 0;
  g_fault = false;
}

uint64_t read_id(uint64_t addr) {
  uint64_t id = 0;
  memcpy(&id, g_mem + (addr - kBase), kIdBytes);
  return id;
}

void reset() {
  for (size_t i = 0; i < kMaxWatched; ++i) watchers().fd[i].store(kUnwatched);
  fill();
}

}  // namespace

int main() {
  // _IOR('s', 103, uint64_t): the _IOR direction, the size of what it carries, the type's
  // letters, and the number -- the same encoding FSEVENTS_CLONE's 0x80187301 uses.
  check(kGetCurrentId == ((1u << 30) | ((sizeof(uint64_t) & 0x1fff) << 16) |
                         (static_cast<uint32_t>('s') << 8) | 103),
        "FSEVENTS_GET_CURRENT_ID is _IOR('s', 103, uint64_t)");
  check(kIdBytes == sizeof(uint64_t), "the call writes 8 bytes, the size of its uint64_t");

  // A descriptor the clone did not hand out is not a watcher, so it keeps ENOTTY.
  reset();
  check(!watched(30) && current_id(30, kBase + 16, copy_out) == d::ENOTTY_,
        "a descriptor that is not one of ours returns ENOTTY");
  check(current_id(-1, kBase + 16, copy_out) == d::ENOTTY_ &&
            current_id(0, kBase + 16, copy_out) == d::ENOTTY_,
        "a negative or unopened number returns ENOTTY");
  check(g_written == 0, "ENOTTY writes nothing to the guest");

  // The descriptor the clone handed out answers the id of its last event, which is the 0 a
  // watcher given none holds, in all 8 bytes.
  reset();
  note(30);
  check(watched(30), "the descriptor the clone handed out is a watcher");
  check(current_id(30, kBase + 16, copy_out) == 0 && read_id(kBase + 16) == kNoEvent,
        "a descriptor given no event answers 0");
  check(g_written == kIdBytes, "the answer writes all 8 bytes of the id");

  // The id is written whole at the end of the guest's memory, past which nothing is written.
  reset();
  note(30);
  uint64_t at_end = kBase + kPages * kHostPage - kIdBytes;
  check(current_id(30, at_end, copy_out) == 0 && read_id(at_end) == kNoEvent && g_written == kIdBytes,
        "the id is written whole at the end of the mapped memory");

  // A descriptor stopped being one of ours when its number was closed, so the number another
  // file takes there is not taken for a watcher.
  reset();
  note(30);
  forget(30);
  check(!watched(30) && current_id(30, kBase + 16, copy_out) == d::ENOTTY_,
        "a closed descriptor returns ENOTTY");

  // A duplicated descriptor is the same watcher under two numbers, and closing one leaves the
  // other; the number a duplicate took stops being whatever it was before.
  reset();
  note(7);
  fd_duplicated(7, 9);
  check(watched(7) && watched(9), "a duplicate is the same watcher under both numbers");
  fd_duplicated(30, 31);
  check(!watched(31) && !watched(30), "duplicating a descriptor that is not a watcher makes none");
  note(30);
  fd_duplicated(7, 30);
  check(watched(30) && watched(7), "the number a duplicate took becomes a watcher");
  forget(9);
  check(!watched(9) && watched(7), "closing one of a duplicate's numbers leaves the other");

  // A negative number is no descriptor, so noting it is no watch.
  reset();
  note(-1);
  check(!watched(-1), "a negative number is not noted as a watcher");

  // EFAULT where the 8 bytes cannot be written.
  reset();
  note(30);
  check(current_id(30, 0, copy_out) == d::EFAULT_, "a null address returns EFAULT");
  g_fault = true;
  check(current_id(30, kBase + 16, copy_out) == d::EFAULT_, "unmapped memory returns EFAULT");
  g_fault = false;
  check(current_id(30, kBase + kPages * kHostPage, copy_out) == d::EFAULT_,
        "an address past the mapped memory returns EFAULT");
  check(current_id(30, kBase - 1, copy_out) == d::EFAULT_, "an address below the mapped memory returns EFAULT");

  if (failures) return 1;
  printf("all fseventsidtest checks passed\n");
  return 0;
}
