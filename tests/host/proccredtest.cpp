// SPDX-License-Identifier: GPL-3.0-or-later

// Credential decision/commit races in proc.cpp. Link with --wrap for the two
// symbols below: the wrappers pause a real policy call and observe a real lock
// attempt, then forward to the implementations. No timing-based sleeps.
//   scripts/test-host.sh
#include <unistd.h>

#include <atomic>
#include <condition_variable>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <initializer_list>
#include <mutex>
#include <thread>

#include "../../kernel/cred.h"
#include "../../kernel/darwin.h"
#include "../../kernel/proc.h"
#include "../../kernel/shm.h"

using namespace idroid;

namespace idroid {
uint32_t g_log_mask = 0;
void logf(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
}
[[noreturn]] void fatal(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
  abort();
}
namespace commpage {
uint64_t absolute_time() { return 0; }
}
}  // namespace idroid

namespace {
std::mutex mutex;
std::condition_variable changed;
bool first_paused, release_first, second_reached, second_locked, second_done;
shm::Lock* process_lock;
thread_local bool capture_lock;
thread_local int role;
int failures;

void check(bool ok, const char* text) {
  printf("%s %s\n", ok ? "ok" : "FAIL", text);
  if (!ok) ++failures;
}

bool same(const proc::Cred& a, const proc::Cred& b) {
  return a.ruid == b.ruid && a.euid == b.euid && a.svuid == b.svuid &&
         a.rgid == b.rgid && a.egid == b.egid && a.svgid == b.svgid && a.sugid == b.sugid;
}

struct Operation {
  bool gid;
  cred::Which which;
  uint32_t a, b;
};

bool model(proc::Cred& cr, Operation op) {
  cred::Ids ids{op.gid ? cr.rgid : cr.ruid, op.gid ? cr.egid : cr.euid,
                op.gid ? cr.svgid : cr.svuid};
  if (!cred::set_ids(ids, op.which, op.a, op.b, cr.euid == 0)) return false;
  (op.gid ? cr.rgid : cr.ruid) = ids.real;
  (op.gid ? cr.egid : cr.euid) = ids.eff;
  (op.gid ? cr.svgid : cr.svuid) = ids.saved;
  return true;
}

void race(const proc::Cred& initial, Operation a, Operation b, const char* text) {
  proc::cred() = initial;  // no worker is running yet
  first_paused = release_first = second_reached = second_locked = second_done = false;
  bool allowed[2] = {};
  std::thread first([&] {
    role = 1;
    proc::Cred result;
    allowed[0] = proc::set_ids(a.gid, a.which, a.a, a.b, &result);
  });
  {
    std::unique_lock<std::mutex> hold(mutex);
    changed.wait(hold, [] { return first_paused; });
  }
  std::thread second([&] {
    role = 2;
    proc::Cred result;
    allowed[1] = proc::set_ids(b.gid, b.which, b.a, b.b, &result);
    std::lock_guard<std::mutex> hold(mutex);
    second_done = true;
    changed.notify_all();
  });
  {
    std::unique_lock<std::mutex> hold(mutex);
    changed.wait(hold, [] { return second_reached; });
    // A locked setter has reached its lock, so release the first setter. An
    // unlocked setter instead finishes before the first snapshot is committed.
    if (!second_locked) changed.wait(hold, [] { return second_done; });
    release_first = true;
    changed.notify_all();
  }
  first.join();
  second.join();
  const proc::Cred actual = proc::cred();
  proc::Cred ab = initial, ba = initial;
  bool a_then = model(ab, a), b_after = model(ab, b);
  bool b_then = model(ba, b), a_after = model(ba, a);
  const bool serial = (allowed[0] == a_then && allowed[1] == b_after && same(actual, ab)) ||
                      (allowed[0] == a_after && allowed[1] == b_then && same(actual, ba));
  if (!serial)
    printf("  got allowed=%d/%d uid=%u/%u/%u gid=%u/%u/%u\n", allowed[0], allowed[1],
           actual.ruid, actual.euid, actual.svuid, actual.rgid, actual.egid, actual.svgid);
  check(serial, text);
}
}  // namespace

extern "C" bool real_ids(cred::Ids&, cred::Which, uint32_t, uint32_t, bool)
    asm("__real__ZN6idroid4cred7set_idsERNS0_3IdsENS0_5WhichEjjb");
extern "C" bool wrap_ids(cred::Ids&, cred::Which, uint32_t, uint32_t, bool)
    asm("__wrap__ZN6idroid4cred7set_idsERNS0_3IdsENS0_5WhichEjjb");
extern "C" void real_lock(shm::Lock*) asm("__real__ZN6idroid3shm4Lock4lockEv");
extern "C" void wrap_lock(shm::Lock*) asm("__wrap__ZN6idroid3shm4Lock4lockEv");

extern "C" bool wrap_ids(cred::Ids& ids, cred::Which which, uint32_t a, uint32_t b, bool privileged) {
  {
    std::unique_lock<std::mutex> hold(mutex);
    if (role == 1) {
      first_paused = true;
      changed.notify_all();
      changed.wait(hold, [] { return release_first; });
    } else if (role == 2) {
      second_reached = true;
      changed.notify_all();
    }
  }
  return real_ids(ids, which, a, b, privileged);
}

extern "C" void wrap_lock(shm::Lock* lock) {
  if (capture_lock) process_lock = lock;
  if (role == 2 && lock == process_lock) {
    std::lock_guard<std::mutex> hold(mutex);
    second_reached = second_locked = true;
    changed.notify_all();
  }
  real_lock(lock);
}

int main() {
  alarm(15);  // A broken synchronization path should fail rather than hang the runner.
  shm::init();
  proc::init_first(getpid());
  proc::Cred snapshot;
  capture_lock = true;
  check(proc::cred_of_pid(proc::self_pid(), &snapshot), "capture the real process lock");
  capture_lock = false;

  const proc::Cred root{0, 0, 0, 10, 10, 10, true};
  race(root, {false, cred::kSetEffective, 501, 0}, {false, cred::kSet, 502, 0},
       "seteuid versus setuid has a serial authorization and commit result");
  race(root, {true, cred::kSetEffective, 20, 0}, {true, cred::kSet, 30, 0},
       "setegid versus setgid does not restore obsolete real/saved GIDs");
  race({501, 502, 0, 10, 10, 10, true}, {false, cred::kSetEffective, 0, 0},
       {false, cred::kSetBoth, 501, 501},
       "saved-UID restoration versus setreuid has a serial result");
  race(root, {true, cred::kSetBoth, cred::kNone, 21}, {true, cred::kSetBoth, 30, cred::kNone},
       "concurrent setregid preserves updates to opposite fields");

  // The same process lock protects credential snapshots used by fork/spawn and
  // identity assumption. A waiter must authorize against the completed update.
  proc::cred() = root;
  second_reached = second_locked = second_done = false;
  int assume_error = -1;
  real_lock(process_lock);
  std::thread waiter([&] {
    role = 2;
    assume_error = proc::assume_identity(700, 800);
    std::lock_guard<std::mutex> hold(mutex);
    second_reached = second_done = true;
    changed.notify_all();
  });
  bool ran_early;
  {
    std::unique_lock<std::mutex> hold(mutex);
    changed.wait(hold, [] { return second_reached; });
    ran_early = second_done;
    proc::cred() = {501, 501, 501, 10, 10, 10, true};
  }
  process_lock->unlock();
  waiter.join();
  check(!ran_early && assume_error == darwin::EPERM_,
        "assume_identity waits for the credential update before authorizing");

  proc::cred() = root;
  check(proc::assume_identity(0, 20) == 0, "assume a thread-local identity");
  check(proc::set_ids(false, cred::kSet, 700, 0, &snapshot) && snapshot.euid == 700 &&
            snapshot.egid == 20 && snapshot.sugid,
        "ID commit selects the assumed credential and keeps its other fields");
  check(proc::cred_of_pid(proc::self_pid(), &snapshot) && same(snapshot, root),
        "an assumed-identity update leaves the process credential unchanged");
  check(!proc::set_ids(false, cred::kSetEffective, 701, 0, &snapshot) && proc::cred().euid == 700,
        "a denied ID update leaves the selected credential unchanged");
  check(proc::assume_identity(proc::kAuthIdNone, proc::kAuthIdNone) == 0 && same(proc::cred(), root),
        "return from the assumed identity to the process credential");

  // XNU's PROC_SETTOKEN_SETUGID: only a call that changes the credential taints the process.
  proc::cred() = {0, 0, 0, 10, 10, 10, false};
  check(proc::set_ids(false, cred::kSet, 0, 0, &snapshot) && !snapshot.sugid,
        "a set-ID call that changes nothing leaves the process untainted");
  check(proc::set_ids(true, cred::kSetEffective, 20, 0, &snapshot) && snapshot.sugid && proc::cred().sugid,
        "a set-ID call that changes an id taints the process");

  // setgroups: root's list replaces the groups whole, each kept once; anyone else's is refused.
  auto groups_are = [](const proc::Cred& cr, std::initializer_list<uint32_t> want) {
    if (cr.ngroups != want.size()) return false;
    uint32_t i = 0;
    for (uint32_t gid : want)
      if (cr.groups[i++] != gid) return false;
    for (; i < 16; ++i)
      if (cr.groups[i]) return false;
    return true;
  };
  proc::cred() = {0, 0, 0, 20, 20, 20, false};
  const uint32_t admin[] = {20, 80, 80, 12, 20};
  check(proc::set_groups(admin, 5) == 0 && groups_are(proc::cred(), {20, 80, 12}),
        "setgroups keeps each group once, in order");
  check(proc::in_group(proc::cred(), 80, 20) && !proc::in_group(proc::cred(), 0, 20),
        "membership follows the groups set");
  const uint32_t staff[] = {20};
  check(proc::set_groups(staff, 1) == 0 && groups_are(proc::cred(), {20}) &&
            !proc::in_group(proc::cred(), 0, 20),
        "a shorter list leaves no entry of the longer one behind");
  check(proc::cred_of_pid(proc::self_pid(), &snapshot) && groups_are(snapshot, {20}),
        "fork's credential snapshot carries the new list");
  proc::cred().euid = 501;
  check(proc::set_groups(admin, 5) == darwin::EPERM_ && groups_are(proc::cred(), {20}),
        "setgroups by a non-root credential changes nothing");

  // A setgroups racing fork's snapshot waits for the process lock.
  proc::cred() = {0, 0, 0, 20, 20, 20, false};
  second_reached = second_locked = second_done = false;
  real_lock(process_lock);
  std::thread grouper([&] {
    role = 2;
    proc::set_groups(admin, 5);
    std::lock_guard<std::mutex> hold(mutex);
    second_reached = second_done = true;
    changed.notify_all();
  });
  {
    std::unique_lock<std::mutex> hold(mutex);
    changed.wait(hold, [] { return second_reached; });
    ran_early = second_done;
  }
  const bool unchanged_while_locked = groups_are(proc::cred(), {20}) || proc::cred().ngroups == 0;
  process_lock->unlock();
  grouper.join();
  check(!ran_early && unchanged_while_locked && groups_are(proc::cred(), {20, 80, 12}),
        "setgroups commits under the process lock");

  // Membership read without the lock while the list changes: always the old list or the new
  // one, never an entry cleared in the middle (GID 0, wheel).
  {
    proc::cred() = {0, 0, 0, 20, 20, 20, false};
    const uint32_t two[] = {20, 80}, one[] = {20};
    proc::set_groups(two, 2);
    std::atomic<bool> stop{false};
    std::thread writer([&] {
      for (int i = 0; i < 200000; ++i) proc::set_groups(i & 1 ? one : two, i & 1 ? 1 : 2);
      stop = true;
    });
    bool wheel = false, torn = false;
    while (!stop.load()) {
      wheel |= proc::in_group(proc::cred(), 0, 20);
      uint32_t list[16];
      const uint32_t n = proc::group_list(proc::cred(), list);
      torn |= !(n == 1 || (n == 2 && list[1] == 80)) || list[0] != 20;
    }
    writer.join();
    check(!wheel && !torn, "a membership read during setgroups sees one whole list");
  }

  // Sixteen groups besides the egid: getgroups and membership both keep the egid and the
  // first fifteen; after the egid changes to one of them, it is listed once.
  {
    proc::cred() = {0, 0, 0, 20, 20, 20, false};
    uint32_t full[16];
    for (uint32_t i = 0; i < 16; ++i) full[i] = 100 + i;
    proc::set_groups(full, 16);
    uint32_t list[16];
    uint32_t n = proc::group_list(proc::cred(), list);
    check(n == 16 && list[0] == 20 && list[15] == 114, "a full list keeps the egid first and 15 more");
    check(proc::in_group(proc::cred(), 114, 20) && !proc::in_group(proc::cred(), 115, 20),
          "membership counts what getgroups lists, no more");
    proc::cred().egid = 105;
    n = proc::group_list(proc::cred(), list);
    bool once = true;
    for (uint32_t i = 1; i < n; ++i) once &= list[i] != 105;
    check(n == 16 && list[0] == 105 && once && list[15] == 115 && proc::in_group(proc::cred(), 115, 105),
          "an egid among the groups is listed once, and room goes to the next");
  }

  printf("proccredtest: %s\n", failures ? "FAILED" : "all ok");
  return failures ? 1 : 0;
}
