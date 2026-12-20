// SPDX-License-Identifier: GPL-3.0-or-later

// Hold a fork/spawn reservation between publishing its guest and host PIDs.
// Include proc.cpp to set up that state without racing a real fork.
#include "../../kernel/proc.cpp"

#include <pthread.h>
#include <sys/mman.h>
#include <sys/wait.h>

#include <new>

namespace idroid {
bool guest_signal_is_caught(int) { return false; }
}

namespace p = idroid::proc;
static int calls;
static pid_t target;
static int signo;

// Link with --wrap=kill so even a regression cannot signal the host group.
extern "C" int __wrap_kill(pid_t pid, int sig) {
  ++calls;
  target = pid;
  signo = sig;
  return 0;
}

int main() {
  // Fail safely if this test was built without the linker wrapper.
  if (::kill(getpid(), 0) != 0 || calls != 1) return 1;
  calls = 0;
  static p::Table table{};
  p::g = &table;
  p::self().pid = 1;
  auto& child = table.procs[1];
  child.used = true;
  child.pid = 2;
  child.suspend_count = 1;

  auto send = [&](int sig) {
    idroid::trap::Ctx ctx{};
    uint64_t args[] = {static_cast<uint64_t>(child.pid), static_cast<uint64_t>(sig), 0};
    return p::kill(ctx, args).err;
  };
  constexpr int kContinue = 19;  // Darwin SIGCONT
  int probe = send(0);
  int cont = send(kContinue);
  int killed = send(9);  // Darwin SIGKILL
  if (probe || cont != idroid::darwin::ESRCH_ || killed != idroid::darwin::ESRCH_ ||
      calls || child.suspend_count != 1 || child.suspend_seq.load()) {
    fprintf(stderr, "reservation: probe=%d cont=%d kill=%d calls=%d target=%d suspended=%d\n",
            probe, cont, killed, calls, target, child.suspend_count);
    return 1;
  }

  child.host_pid = getpid();
  if (send(kContinue) || calls != 1 || target != child.host_pid || signo != SIGCONT ||
      child.suspend_count || !child.suspend_seq.load()) {
    fprintf(stderr, "published child did not resume\n");
    return 1;
  }

  // Numbers outside 0..31 are refused with EINVAL, before the pid is looked at, and nothing
  // reaches the host: a real-time number and the kernel's own suspend number included.
  calls = 0;
  const int einval = idroid::darwin::EINVAL_;
  for (int bad : {32, 33, 63, 64, 99, -1, -32, 0x7fffffff}) {
    if (send(bad) != einval) {
      fprintf(stderr, "signal %d to a live process: not EINVAL\n", bad);
      return 1;
    }
    idroid::trap::Ctx ctx{};
    uint64_t gone[] = {static_cast<uint64_t>(99999), static_cast<uint64_t>(static_cast<int64_t>(bad)), 0};
    if (p::kill(ctx, gone).err != einval) {
      fprintf(stderr, "signal %d to a missing pid: not EINVAL\n", bad);
      return 1;
    }
    // Group forms too.
    uint64_t group[] = {static_cast<uint64_t>(static_cast<int64_t>(-1)),
                        static_cast<uint64_t>(static_cast<int64_t>(bad)), 0};
    uint64_t own[] = {0, static_cast<uint64_t>(static_cast<int64_t>(bad)), 0};
    if (p::kill(ctx, group).err != einval || p::kill(ctx, own).err != einval) {
      fprintf(stderr, "signal %d to a group: not EINVAL\n", bad);
      return 1;
    }
  }
  if (calls) {
    fprintf(stderr, "a refused signal reached the host (%d calls)\n", calls);
    return 1;
  }
  // Number 0 only probes, and the last valid number is accepted; a missing pid is still ESRCH.
  idroid::trap::Ctx ctx{};
  uint64_t gone0[] = {99999, 0, 0};
  uint64_t gone31[] = {99999, 31, 0};
  if (send(0) || p::kill(ctx, gone0).err != idroid::darwin::ESRCH_ ||
      p::kill(ctx, gone31).err != idroid::darwin::ESRCH_) {
    fprintf(stderr, "valid numbers regressed\n");
    return 1;
  }
  puts("ok reserved and published child signals");

  // A kevent watcher reads its EVFILT_PROC targets in one batch (one lock hold per process
  // event, not one a knote): the batch must agree with event_state for each pid, including
  // an exited child and a pid that is gone (its status then from the knote's exit watch),
  // and leave the lock free.
  child.execs = 3;
  child.forks = 5;
  auto& dead = table.procs[2];
  dead.used = true;
  dead.pid = 7;
  dead.exited = true;
  dead.status = 0x0100;
  dead.forks = 1;
  p::ExitWatch gone_watch{nullptr, 1, 99, 0x0900};
  const int32_t pids[] = {2, 99, 7, 1, 2};
  p::EventState st[5];
  for (int i = 0; i < 5; ++i) st[i] = {pids[i], &gone_watch, 0xdead, 0xdead, -1, true, true};
  p::event_states(st, 5);
  for (int i = 0; i < 5; ++i) {
    uint32_t execs = 0, forks = 0;
    bool exited = false;
    int32_t status = -1;
    p::ExitWatch* w = &gone_watch;
    bool found = p::event_state(pids[i], &execs, &forks, &exited, &status, &w);
    if (st[i].found != found || st[i].status != status || st[i].watch != w ||
        (found && (st[i].execs != execs || st[i].forks != forks || st[i].exited != exited))) {
      fprintf(stderr, "event_states[%d] pid %d disagrees with event_state\n", i, pids[i]);
      return 1;
    }
  }
  if (st[1].found || st[1].status != 0x0900 || !st[2].exited || st[2].status != 0x0100 ||
      st[0].execs != 3 || st[4].forks != 5 || table.lock.s_.load()) {
    fprintf(stderr, "event_states batch wrong or lock held\n");
    return 1;
  }
  p::event_states(nullptr, 0);  // no EVFILT_PROC knotes: nothing read

  // EVFILT_SIGNAL: every count of a process in one read, matching signal_posts.
  dead.sig_posted[9] = 4;
  dead.sig_posted[31] = 2;
  uint32_t posts[32];
  for (auto& n : posts) n = 0xdead;
  p::signal_posts_all(7, posts);
  for (int s = 0; s < 32; ++s)
    if (posts[s] != (s ? p::signal_posts(7, s) : 0u)) {
      fprintf(stderr, "signal_posts_all[%d] = %u\n", s, posts[s]);
      return 1;
    }
  p::signal_posts_all(99, posts);
  for (uint32_t n : posts)
    if (n || table.lock.s_.load()) {
      fprintf(stderr, "signal_posts_all of a gone pid not zero\n");
      return 1;
    }
  puts("ok batched process event reads");

  // Targeted watcher wakeups: pid 1 sleeps on the table's word, any other process on its own.
  if (p::events_word() != &table.events) {
    fprintf(stderr, "pid 1 does not watch the table's word\n");
    return 1;
  }
  p::g_self = 1;
  const bool own_word = p::events_word() == &child.wake_seq;
  p::g_self = 0;
  // An EVFILT_PROC registration reads the target and subscribes this process (slot 0) in one
  // hold; a missing pid subscribes nothing.
  uint32_t execs = 0, forks = 0;
  bool exited = false;
  int32_t status = 0;
  p::ExitWatch dead_watch{nullptr, 1, 7, 0};
  p::ExitWatch* dw = &dead_watch;
  const bool watched = p::watch_proc(7, &execs, &forks, &exited, &status, &dw) && exited &&
                       status == 0x0100 && forks == 1;
  const bool missing = p::watch_proc(99, &execs, &forks, &exited, &status, &dw);
  if (!own_word || !watched || missing ||
      dead.watchers[0] != 1 || child.watchers[0] || table.lock.s_.load()) {
    fprintf(stderr, "watch_proc: own=%d watched=%d missing=%d bits=%llx\n", own_word, watched, missing,
            static_cast<unsigned long long>(dead.watchers[0]));
    return 1;
  }
  // A signal posted to a watched process wakes it alone (and pid 1, as every event).
  child.sig_watched = true;
  const uint32_t ev0 = table.events.load(), self0 = table.procs[0].wake_seq.load(),
                 child0 = child.wake_seq.load(), dead0 = dead.wake_seq.load();
  p::post_signal(2, 15);
  if (child.wake_seq.load() != child0 + 1 || table.events.load() != ev0 + 1 ||
      table.procs[0].wake_seq.load() != self0 || dead.wake_seq.load() != dead0) {
    fprintf(stderr, "post_signal woke the wrong watchers\n");
    return 1;
  }
  // A process event wakes the subscribers of the process it happens to, once each.
  {
    p::Wakes w;
    {
      idroid::shm::Hold h(table.lock);
      w.add_watchers(dead);
      w.add_watchers(dead);
      w.bump();
    }
    w.send();
  }
  if (table.procs[0].wake_seq.load() != self0 + 1 || child.wake_seq.load() != child0 + 1 ||
      dead.wake_seq.load() != dead0 || table.events.load() != ev0 + 2) {
    fprintf(stderr, "subscribers not woken once\n");
    return 1;
  }
  // Unsubscribing, and a slot taken by a new process, drop what its old occupant followed.
  p::unwatch_proc(7);
  const bool unwatched = dead.watchers[0] == 0;
  p::watch_proc(7, &execs, &forks, &exited, &status, &dw);
  child.watchers[0] = 1;
  p::reset_watch_slot(0);
  if (!unwatched || dead.watchers[0] || child.watchers[0] || table.lock.s_.load()) {
    fprintf(stderr, "subscriptions outlive unwatch or slot reuse\n");
    return 1;
  }
  puts("ok targeted process watcher wakeups");

  // SIGKILL through a process group: the victim never reports its exit, so its parent's
  // observer is woken now and treats it as exiting until it is found gone.
  child.pgid = 2;
  child.ppid = 1;
  child.parent_slot = 0;
  const uint32_t observer0 = table.procs[0].child_events.load();
  calls = 0;
  idroid::trap::Ctx kctx{};
  uint64_t group_kill[] = {static_cast<uint64_t>(static_cast<int64_t>(-2)), 9, 0};
  if (p::kill(kctx, group_kill).err || calls != 1 || target != child.host_pid || signo != SIGKILL ||
      !child.killed || table.procs[0].child_events.load() == observer0 || table.lock.s_.load()) {
    fprintf(stderr, "group SIGKILL: calls=%d killed=%d\n", calls, child.killed);
    return 1;
  }
  puts("ok group kill wakes the parent's observer");

  // A deferred wake survives another thread beginning the poster's exit. The poster bumps a
  // sleeping watcher's word under the lock (as post_signal does) while a sibling thread
  // quiesces the process to exit: the unlock must not park it before it sends the wake.
  void* mem = mmap(nullptr, sizeof(p::Table), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  if (mem == MAP_FAILED) {
    fprintf(stderr, "shared table: %s\n", strerror(errno));
    return 1;
  }
  p::g = new (mem) p::Table{};
  auto& watched_proc = p::g->procs[3];
  watched_proc.used = true;
  watched_proc.pid = 30;
  watched_proc.sig_watched = true;
  const uint32_t seq = watched_proc.wake_seq.load();
  fflush(nullptr);
  pid_t poster = fork();
  if (poster < 0) return 1;
  if (poster == 0) {
    idroid::shm::reset_after_fork();
    static std::atomic<bool> bumped{false};
    pthread_t th;
    auto post = [](void*) -> void* {
      usleep(100 * 1000);  // the watcher (this test's parent) is asleep by now
      p::Wakes w;
      {
        idroid::shm::Hold h(p::g->lock);
        p::Proc& t = *p::by_pid(30);
        t.sig_posted[15]++;
        w.add(t);
        w.bump();
        bumped.store(true);
        usleep(20 * 1000);  // the main thread begins this process's exit meanwhile
      }
      w.send();
      return nullptr;
    };
    if (pthread_create(&th, nullptr, post, nullptr)) _exit(2);
    while (!bumped.load()) usleep(100);
    idroid::shm::quiesce_others();
    _exit(0);
  }
  const bool woken = idroid::shm::wait_raw(&watched_proc.wake_seq, seq, 2000LL * 1000 * 1000);
  int poster_status = -1;
  waitpid(poster, &poster_status, 0);
  if (!woken || watched_proc.wake_seq.load() != seq + 1 || watched_proc.sig_posted[15] != 1 ||
      !WIFEXITED(poster_status) || WEXITSTATUS(poster_status)) {
    fprintf(stderr, "deferred wake across a sibling's exit: woken=%d status=%#x\n", woken, poster_status);
    return 1;
  }
  puts("ok a deferred watcher wake survives a sibling thread's exit");
  return 0;
}
