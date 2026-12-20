// SPDX-License-Identifier: GPL-3.0-or-later

// Host test for EVFILT_SIGNAL: the ident is the signal number, the kernel sets EV_CLEAR, a
// signal posted to the watching process fires the knote with the count of signals posted
// since its last delivery (through the process watcher), and signals of another number or
// for another process leave it quiet. The process watcher reads the process table only for
// this process's EVFILT_PROC/EVFILT_SIGNAL knotes, however many other knotes it has, and not at
// all once they are gone.
#include <pthread.h>
#include <unistd.h>

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>

#include "../../kernel/darwin.h"
#include "../../kernel/ipc.h"
#include "../../kernel/kevent.h"
#include "../../kernel/proc.h"
#include "../../kernel/shm.h"
#include "../../kernel/signals.h"
#include "../../kernel/threads.h"
#include "../../kernel/trap.h"

namespace idroid {
// signals.cpp's: no thread here is being ended by thread_terminate.
bool thread_ending() { return false; }

ThreadHost* current_thread() { return nullptr; }

int create_host_thread(pthread_t* t, const pthread_attr_t* attr, void* (*main)(void*), void* arg) {
  return pthread_create(t, attr, main, arg);
}

namespace ipc {
bool peek(uint32_t, uint32_t*, uint32_t*, uint64_t) { return false; }
uint64_t receive_into(uint32_t, uint64_t, uint64_t, uint32_t, uint32_t*, uint32_t*, bool*, uint64_t) { return 0; }
uint64_t ready_hook_key(uint32_t) { return 1; }
uint64_t set_ready_hook(uint32_t, ReadyHook, uint64_t) { return 1; }
void set_ready_batch_hook(ReadyBatchHook) {}
void clear_ready_hook(uint32_t, uint64_t) {}
}  // namespace ipc

namespace proc {
// The posts of this process, by signal number, and the word the process watcher waits on.
static std::atomic<uint32_t> g_sig_events{0};
static std::atomic<uint32_t> g_posts[32];
int32_t self_pid() { return 100; }
std::atomic<uint32_t>* events_word() { return &g_sig_events; }
void post_signal(int32_t pid, int dsig) {
  if (pid == self_pid() && dsig >= 1 && dsig < 32) g_posts[dsig].fetch_add(1, std::memory_order_relaxed);
  shm::wake_all(&g_sig_events);
}
uint32_t signal_posts(int32_t pid, int dsig) {
  return pid == self_pid() && dsig >= 1 && dsig < 32 ? g_posts[dsig].load(std::memory_order_relaxed) : 0;
}
// The watch flag kevent keeps (1 set, 0 cleared, -1 never touched), and the table reads the
// process watcher makes: signal snapshots, process batches and the pids in them.
static std::atomic<int> g_watched{-1};
static std::atomic<uint32_t> g_sig_reads{0}, g_state_reads{0}, g_state_pids{0}, g_bad_pids{0};
static std::atomic<uint32_t> g_execs{0};
void set_signal_watched(bool on) { g_watched.store(on ? 1 : 0); }
uint32_t watch_signal(int32_t dsig) {
  g_watched.store(1);
  return signal_posts(self_pid(), dsig);
}
void unwatch_exit(ExitWatch*) {}
// Pid 101 is a live process whose execs the test bumps; no other pid exists.
bool event_state(int32_t pid, uint32_t* execs, uint32_t* forks, bool* exited, int32_t* status, ExitWatch**) {
  if (pid != 101) return false;
  *execs = g_execs.load();
  *forks = 0;
  *exited = false;
  *status = 0;
  return true;
}
// The batched reads kevent's process watcher uses, from the per-pid stubs above.
void event_states(EventState* st, int n) {
  g_state_reads.fetch_add(1);
  g_state_pids.fetch_add(static_cast<uint32_t>(n));
  for (int i = 0; i < n; ++i) {
    if (st[i].pid != 101) g_bad_pids.fetch_add(1);
    st[i].found = event_state(st[i].pid, &st[i].execs, &st[i].forks, &st[i].exited, &st[i].status, &st[i].watch);
  }
}
void signal_posts_all(int32_t pid, uint32_t (&out)[32]) {
  g_sig_reads.fetch_add(1);
  out[0] = 0;
  for (int s = 1; s < 32; ++s) out[s] = signal_posts(pid, s);
}
// Registration subscribes this process's watcher to the target and reads its state at once.
// As the process table's bit, a subscription is set once however many knotes name the pid;
// kevent drops it with the last of them (counted, with any for a pid never subscribed).
static std::atomic<int> g_proc_sub{0}, g_unwatches{0}, g_bad_unwatches{0};
bool watch_proc(int32_t pid, uint32_t* execs, uint32_t* forks, bool* exited, int32_t* status, ExitWatch** watch) {
  if (!event_state(pid, execs, forks, exited, status, watch)) return false;
  g_proc_sub.store(1);
  return true;
}
void unwatch_proc(int32_t pid) {
  g_unwatches.fetch_add(1);
  if (pid != 101 || !g_proc_sub.exchange(0)) g_bad_unwatches.fetch_add(1);
}
bool poll_children() { return false; }
}  // namespace proc

namespace threads {
void kevent_request(bool) {}
void workloop_request(uint64_t, int32_t) {}
}  // namespace threads

namespace trap {
bool necp_has_route_watch() { return false; }
void necp_route_event() {}
void necp_route_tick() {}
bool icmp_poll_err_is_readable(int) { return false; }
}  // namespace trap

}  // namespace idroid

namespace {

int failures;

void check(bool ok, const char* what) {
  printf("%s %s\n", ok ? "ok" : "FAIL", what);
  if (!ok) ++failures;
}

double cpu_ms(clockid_t clock) {
  struct timespec ts;
  clock_gettime(clock, &ts);
  return ts.tv_sec * 1e3 + ts.tv_nsec / 1e6;
}

void sleep_ms(int ms) {
  struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
  nanosleep(&ts, nullptr);
}

// Darwin struct kevent64_s (48 bytes) for kevent64 (syscall 369).
struct Kevent64 {
  uint64_t ident;
  int16_t filter;
  uint16_t flags;
  uint32_t fflags;
  int64_t data;
  uint64_t udata;
  uint64_t ext[2];
};

struct DarwinTimespec {
  int64_t sec;
  int64_t nsec;
};

}  // namespace

int main() {
  using namespace idroid;
  trap::Ctx ctx{};
  const auto kq_res = kevent::kqueue_create();
  check(kq_res.err == 0 && kq_res.v0 > 0, "kqueue_create succeeds");
  const uint64_t kq = kq_res.v0;

  DarwinTimespec none{0, 0};
  Kevent64 change{}, event{};
  // Collecting with no changes of its own (nchanges 0), so a collection never resubmits one.
  uint64_t args_get[8] = {kq, 0, 0, reinterpret_cast<uint64_t>(&event), 1, 0,
                          reinterpret_cast<uint64_t>(&none), 0};
  uint64_t args_add[8] = {kq, reinterpret_cast<uint64_t>(&change), 1, reinterpret_cast<uint64_t>(&event), 0, 0,
                          reinterpret_cast<uint64_t>(&none), 0};

  // 1. EVFILT_SIGNAL with the signal number as its ident registers (EV_ADD = 0x1).
  change = {};
  change.ident = 15;  // SIGTERM
  change.filter = -6;
  change.flags = 0x1;
  check(kevent::kevent(ctx, 369, args_add).err == 0, "EVFILT_SIGNAL registers");
  sleep_ms(100);  // the process watcher picks the new watch up

  // 2. Nothing fires until a signal is posted.
  check(kevent::kevent(ctx, 369, args_get).v0 == 0, "no event before any signal");

  // 3. One posted SIGTERM delivers its count, with EV_CLEAR set by the kernel.
  proc::post_signal(100, 15);
  sleep_ms(100);
  auto got = kevent::kevent(ctx, 369, args_get);
  check(got.v0 == 1 && event.ident == 15 && event.filter == -6 && event.data == 1 &&
            (event.flags & 0x20) != 0,
        "a posted SIGTERM delivers data 1 with EV_CLEAR");

  // 4. Two signals before the next collection deliver both (XNU kn_hook32).
  proc::post_signal(100, 15);
  proc::post_signal(100, 15);
  sleep_ms(100);
  got = kevent::kevent(ctx, 369, args_get);
  check(got.v0 == 1 && event.data == 2, "signals posted together deliver data 2");

  // 5. Another signal number leaves this knote quiet, and so does another process.
  proc::post_signal(100, 9);
  proc::post_signal(101, 15);
  sleep_ms(100);
  got = kevent::kevent(ctx, 369, args_get);
  check(got.v0 == 0, "another signal number and another process do not fire it");

  // 6. EV_DELETE retires the watch (0x2).
  change = {};
  change.ident = 15;
  change.filter = -6;
  change.flags = 0x2;
  check(kevent::kevent(ctx, 369, args_add).err == 0, "EVFILT_SIGNAL deletes");
  proc::post_signal(100, 15);
  sleep_ms(100);
  check(kevent::kevent(ctx, 369, args_get).v0 == 0, "a deleted watch no longer fires");
  check(proc::g_watched.load() == 0, "deleting the last signal watch clears the process's flag");

  // 7. With no EVFILT_PROC/SIGNAL knote left, process events read nothing from the table.
  uint32_t sig0 = proc::g_sig_reads.load(), st0 = proc::g_state_reads.load();
  for (int n = 0; n < 5; ++n) {
    shm::wake_all(&proc::g_sig_events);
    sleep_ms(20);
  }
  check(proc::g_sig_reads.load() == sig0 && proc::g_state_reads.load() == st0,
        "process events without watches read no process state");

  // 8. Many unrelated knotes around the watches: EVFILT_USER idents 1000.., with a SIGTERM
  // watch, a SIGHUP watch and an EVFILT_PROC of pid 101 registered between them.
  auto add = [&](uint64_t ident, int16_t filter, uint16_t flags, uint32_t fflags = 0) {
    change = {};
    change.ident = ident;
    change.filter = filter;
    change.flags = flags;
    change.fflags = fflags;
    return kevent::kevent(ctx, 369, args_add).err;
  };
  int errs = 0;
  for (int u = 0; u < 300; ++u) {
    errs += add(1000 + u, -10, 0x1) != 0;  // EVFILT_USER, EV_ADD
    if (u == 100) errs += add(15, -6, 0x1) != 0;
    if (u == 150) errs += add(101, -5, 0x1, 0x20000000) != 0;  // NOTE_EXEC
    if (u == 200) errs += add(1, -6, 0x1) != 0;  // SIGHUP
  }
  check(!errs && proc::g_watched.load() == 1, "unrelated knotes and three watches register");
  check(proc::g_proc_sub.load() == 1 && !proc::g_unwatches.load(),
        "an EVFILT_PROC subscribes this process's watcher to its pid");
  // Unrelated knotes on both sides of the watches come and go.
  for (int u = 50; u < 250; u += 2) errs += add(1000 + u, -10, 0x2) != 0;
  check(!errs, "unrelated knotes delete");
  sleep_ms(50);
  sig0 = proc::g_sig_reads.load();
  st0 = proc::g_state_reads.load();
  uint32_t pids0 = proc::g_state_pids.load();
  ++proc::g_execs;
  proc::post_signal(100, 15);
  proc::post_signal(100, 1);
  sleep_ms(100);
  Kevent64 evs[8]{};
  uint64_t args_many[8] = {kq, 0, 0, reinterpret_cast<uint64_t>(evs), 8, 0,
                           reinterpret_cast<uint64_t>(&none), 0};
  got = kevent::kevent(ctx, 369, args_many);
  bool term = false, hup = false, exec = false, other = false;
  for (uint64_t e = 0; e < got.v0; ++e) {
    if (evs[e].filter == -6 && evs[e].ident == 15 && evs[e].data == 1) term = true;
    else if (evs[e].filter == -6 && evs[e].ident == 1 && evs[e].data == 1) hup = true;
    else if (evs[e].filter == -5 && evs[e].ident == 101 && evs[e].fflags == 0x20000000) exec = true;
    else other = true;
  }
  check(got.v0 == 3 && term && hup && exec && !other, "watches among unrelated knotes all fire");
  uint32_t scans = proc::g_sig_reads.load() - sig0;
  check(scans > 0 && proc::g_state_reads.load() - st0 == scans &&
            proc::g_state_pids.load() - pids0 == scans && !proc::g_bad_pids.load(),
        "each scan reads the one EVFILT_PROC pid and one signal snapshot");

  // 9. Deleting one signal watch keeps the flag while another remains; the EVFILT_PROC alone
  // then needs no signal snapshot, and deleting it too ends every read.
  errs += add(15, -6, 0x2) != 0;
  check(!errs && proc::g_watched.load() == 1, "another signal watch keeps the flag");
  errs += add(1, -6, 0x2) != 0;
  check(!errs && proc::g_watched.load() == 0, "the last signal watch clears it");
  sleep_ms(50);
  sig0 = proc::g_sig_reads.load();
  st0 = proc::g_state_reads.load();
  ++proc::g_execs;
  shm::wake_all(&proc::g_sig_events);
  sleep_ms(100);
  got = kevent::kevent(ctx, 369, args_many);
  check(got.v0 == 1 && evs[0].filter == -5 && proc::g_sig_reads.load() == sig0 &&
            proc::g_state_reads.load() > st0,
        "an EVFILT_PROC alone fires without signal snapshots");
  // Another kqueue's knote on the same pid keeps the subscription when this one goes; the
  // last of them drops it, once.
  const auto kq2_res = kevent::kqueue_create();
  Kevent64 change2{};
  change2.ident = 101;
  change2.filter = -5;
  change2.flags = 0x1;
  change2.fflags = 0x20000000;
  uint64_t args_add2[8] = {kq2_res.v0, reinterpret_cast<uint64_t>(&change2), 1, reinterpret_cast<uint64_t>(&event), 0, 0,
                           reinterpret_cast<uint64_t>(&none), 0};
  errs += kq2_res.err != 0 || kevent::kevent(ctx, 369, args_add2).err != 0;
  errs += add(101, -5, 0x2) != 0;
  check(!errs && proc::g_proc_sub.load() == 1 && !proc::g_unwatches.load(),
        "another EVFILT_PROC on the pid keeps the subscription");
  change2.flags = 0x2;
  errs += kevent::kevent(ctx, 369, args_add2).err != 0;
  check(!errs && !proc::g_proc_sub.load() && proc::g_unwatches.load() == 1 && !proc::g_bad_unwatches.load(),
        "the last EVFILT_PROC on the pid drops the subscription");
  // Idents that differ only above the low 32 bits are two knotes on one pid (XNU's
  // filt_procattach looks up (int)kn_id): deleting either keeps the other's subscription.
  constexpr uint64_t kWide = 0x100000065ull;  // pid 101 in the low 32 bits
  errs += add(101, -5, 0x1, 0x20000000) != 0;
  errs += add(kWide, -5, 0x1, 0x20000000) != 0;
  check(!errs && proc::g_proc_sub.load() == 1, "an ident with high bits set watches its low 32 bits' pid");
  errs += add(101, -5, 0x2) != 0;
  check(!errs && proc::g_proc_sub.load() == 1 && proc::g_unwatches.load() == 1,
        "an EVFILT_PROC whose ident differs above 32 bits keeps the pid's subscription");
  sleep_ms(50);
  ++proc::g_execs;
  shm::wake_all(&proc::g_sig_events);
  sleep_ms(100);
  got = kevent::kevent(ctx, 369, args_many);
  check(got.v0 == 1 && evs[0].filter == -5 && evs[0].ident == kWide && evs[0].fflags == 0x20000000,
        "the remaining knote on the pid still fires");
  errs += add(kWide, -5, 0x2) != 0;
  check(!errs && !proc::g_proc_sub.load() && proc::g_unwatches.load() == 2 && !proc::g_bad_unwatches.load(),
        "deleting it too drops the subscription, once");
  sleep_ms(50);
  st0 = proc::g_state_reads.load();
  ++proc::g_execs;
  shm::wake_all(&proc::g_sig_events);
  sleep_ms(100);
  check(!errs && proc::g_state_reads.load() == st0 && kevent::kevent(ctx, 369, args_many).v0 == 0,
        "no reads once every watch is deleted");

  // 10. A process with thousands of other knotes and one signal watch: each process event costs
  // its watcher a walk of the watch list, not of every knote slot. The watcher's CPU time over
  // the same events (the process's, less this thread's own) barely grows with 15800 more
  // knotes; a walk of every slot a scan multiplied it.
  errs += add(15, -6, 0x1) != 0;
  sleep_ms(50);
  auto watcher_cpu = [&](uint32_t* scans) {
    constexpr int kEvents = 300;
    const uint32_t reads0 = proc::g_sig_reads.load();
    const double cpu0 = cpu_ms(CLOCK_PROCESS_CPUTIME_ID) - cpu_ms(CLOCK_THREAD_CPUTIME_ID);
    for (int n = 0; n < kEvents; ++n) {
      shm::wake_all(&proc::g_sig_events);
      sleep_ms(1);
    }
    sleep_ms(50);
    *scans = proc::g_sig_reads.load() - reads0;
    return cpu_ms(CLOCK_PROCESS_CPUTIME_ID) - cpu_ms(CLOCK_THREAD_CPUTIME_ID) - cpu0;
  };
  uint32_t few_scans = 0, many_scans = 0;
  const double few = watcher_cpu(&few_scans);
  int extra = 0;
  for (uint64_t u = 2000; extra < 15800 && !add(u, -10, 0x1); ++u) ++extra;
  check(!errs && extra == 15800, "a signal watch and 15800 more knotes register");
  sleep_ms(50);
  const double many = watcher_cpu(&many_scans);
  printf("  watcher CPU: %.2f ms for %u scans, %.2f ms for %u scans with 15800 more knotes\n", few,
         few_scans, many, many_scans);
  check(few_scans >= 75 && many_scans >= 75 &&
            many / many_scans < 3 * (few / few_scans) + 0.01,
        "process events cost a watcher with many knotes no knote-table walk");

  return failures ? 1 : 0;
}