// SPDX-License-Identifier: GPL-3.0-or-later
#if defined(_WIN32)

#define IDROID_WIN_PAL_IMPL 1
#include "win_fd.h"
#include "win_posix_api.h"
#include "pal/pal.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <vector>

namespace {

using namespace idroid::win;

constexpr short kPollIn = 0x001;
constexpr short kPollPri = 0x002;
constexpr short kPollOut = 0x004;
constexpr short kPollErr = 0x008;
constexpr short kPollHup = 0x010;
constexpr short kPollNval = 0x020;

constexpr uint32_t kEpollIn = 0x001;
constexpr uint32_t kEpollPri = 0x002;
constexpr uint32_t kEpollOut = 0x004;
constexpr uint32_t kEpollErr = 0x008;
constexpr uint32_t kEpollHup = 0x010;
constexpr uint32_t kEpollRdhup = 0x2000;
constexpr uint32_t kEpollOneshot = 0x40000000u;
constexpr uint32_t kEpollEt = 0x80000000u;

constexpr int kEpollCtlAdd = 1;
constexpr int kEpollCtlDel = 2;
constexpr int kEpollCtlMod = 3;

void check_timer_expiry(FdObj* o, uint64_t now_ns) {
  if (o->kind != FdKind::TimerFd) return;
  AcquireSRWLockExclusive(&o->lock);
  if (o->timer_expire_ns != 0 && now_ns >= o->timer_expire_ns) {
    char b = 1;
    send(o->wake_tx, &b, 1, 0);
    if (o->timer_interval_ns > 0) {
      o->timer_expire_ns = now_ns + o->timer_interval_ns;
    } else {
      o->timer_expire_ns = 0;
    }
  }
  ReleaseSRWLockExclusive(&o->lock);
}

struct EpollTimerWaiter {
  const void* token;
  FdObj* ep;
  FdObj* timer_obj;
};
SRWLOCK g_timer_waiters_lock = SRWLOCK_INIT;
std::vector<EpollTimerWaiter> g_timer_waiters;

void wake_epolls_for_timer(FdObj* timer_obj) {
  AcquireSRWLockShared(&g_timer_waiters_lock);
  for (const auto& w : g_timer_waiters) {
    if (w.timer_obj == timer_obj && w.ep->wake_tx != INVALID_SOCKET) {
      char b = 1;
      send(w.ep->wake_tx, &b, 1, 0);
    }
  }
  ReleaseSRWLockShared(&g_timer_waiters_lock);
}

}  // namespace

extern "C" {

int idroid_win_poll(struct idroid_pollfd* fds, unsigned long nfds, int timeout_ms) {
  if (nfds == 0) {
    if (timeout_ms > 0) Sleep(static_cast<DWORD>(timeout_ms));
    else if (timeout_ms < 0) SleepEx(INFINITE, TRUE);
    return 0;
  }

  const uint64_t now_ns = idroid::pal::monotonic_raw_ns();
  std::vector<WSAPOLLFD> wp;
  std::vector<unsigned long> wp_idx;
  std::vector<FdObj*> refs;
  wp.reserve(nfds);
  wp_idx.reserve(nfds);
  refs.reserve(nfds);

  int immediate_ready = 0;
  int effective_timeout = timeout_ms;

  for (unsigned long i = 0; i < nfds; ++i) {
    fds[i].revents = 0;
    if (fds[i].fd < 0) continue;
    FdObj* o = fd_get(fds[i].fd);
    if (!o) {
      fds[i].revents = kPollNval;
      ++immediate_ready;
      continue;
    }
    refs.push_back(o);
    if (o->kind == FdKind::TimerFd) {
      check_timer_expiry(o, now_ns);
      AcquireSRWLockShared(&o->lock);
      uint64_t exp = o->timer_expire_ns;
      ReleaseSRWLockShared(&o->lock);
      if (exp > now_ns) {
        int rem_ms = static_cast<int>(std::min<uint64_t>((exp - now_ns + 999999ull) / 1000000ull,
                                                         0x7FFFFFFFull));
        if (effective_timeout < 0 || rem_ms < effective_timeout) effective_timeout = rem_ms;
      }
    }
    if (o->sock != INVALID_SOCKET) {
      WSAPOLLFD p{};
      p.fd = o->sock;
      p.events = 0;
      if (fds[i].events & (kPollIn | kPollPri)) p.events |= POLLRDNORM;
      if (fds[i].events & kPollOut) p.events |= POLLWRNORM;
      wp.push_back(p);
      wp_idx.push_back(i);
    } else if (o->kind == FdKind::File || o->kind == FdKind::MemFile || o->kind == FdKind::Dir) {
      // Regular files are always immediately ready in POSIX poll().
      short rev = 0;
      if (fds[i].events & kPollIn) rev |= kPollIn;
      if (fds[i].events & kPollOut) rev |= kPollOut;
      if (rev) {
        fds[i].revents = rev;
        ++immediate_ready;
      }
    }
  }

  int ready = immediate_ready;
  if (!wp.empty()) {
    int wait_ms = immediate_ready > 0 ? 0 : effective_timeout;
    int r = WSAPoll(wp.data(), static_cast<ULONG>(wp.size()), wait_ms);
    if (r > 0) {
      for (size_t k = 0; k < wp.size(); ++k) {
        if (wp[k].revents == 0) continue;
        short rev = 0;
        if (wp[k].revents & (POLLRDNORM | POLLRDBAND)) rev |= kPollIn;
        if (wp[k].revents & POLLWRNORM) rev |= kPollOut;
        if (wp[k].revents & POLLERR) rev |= kPollErr;
        if (wp[k].revents & POLLHUP) rev |= kPollHup;
        if (wp[k].revents & POLLNVAL) rev |= kPollNval;
        if (rev) {
          fds[wp_idx[k]].revents = rev;
          ++ready;
        }
      }
    } else if (r == 0) {
      // Check if any TimerFd expired during the wait.
      uint64_t after_ns = idroid::pal::monotonic_raw_ns();
      for (size_t k = 0; k < wp.size(); ++k) {
        FdObj* o = fd_get(fds[wp_idx[k]].fd);
        if (!o) continue;
        if (o->kind == FdKind::TimerFd) {
          check_timer_expiry(o, after_ns);
          WSAPOLLFD chk{o->sock, POLLRDNORM, 0};
          if (WSAPoll(&chk, 1, 0) > 0 && (chk.revents & POLLRDNORM)) {
            fds[wp_idx[k]].revents |= kPollIn;
            ++ready;
          }
        }
        o->release();
      }
    }
  } else if (immediate_ready == 0) {
    if (effective_timeout > 0) Sleep(static_cast<DWORD>(effective_timeout));
    else if (effective_timeout < 0) SleepEx(INFINITE, TRUE);
  }

  for (FdObj* o : refs) o->release();
  return ready;
}

int idroid_win_epoll_create1(int flags) {
  SOCKET pair[2];
  if (!make_loopback_pair(pair, true)) {
    errno = EMFILE;
    return -1;
  }
  auto* obj = new FdObj();
  obj->kind = FdKind::Epoll;
  obj->sock = pair[0];
  obj->wake_tx = pair[1];
  int fd = fd_install(obj, 0, (flags & 02000000 /*EPOLL_CLOEXEC*/) != 0);
  if (fd < 0) obj->release();
  return fd;
}

int idroid_win_epoll_ctl(int epfd, int op, int fd, struct idroid_epoll_event* event) {
  FdObj* ep = fd_get(epfd);
  if (!ep || ep->kind != FdKind::Epoll) {
    if (ep) ep->release();
    errno = ep ? EINVAL : EBADF;
    return -1;
  }
  AcquireSRWLockExclusive(&ep->lock);
  auto it = std::find_if(ep->epoll_items.begin(), ep->epoll_items.end(),
                         [fd](const EpollItem& item) { return item.fd == fd; });
  int ret = 0;
  if (op == kEpollCtlAdd) {
    if (it != ep->epoll_items.end()) {
      errno = EEXIST;
      ret = -1;
    } else if (!event) {
      errno = EFAULT;
      ret = -1;
    } else {
      ep->epoll_items.push_back({fd, event->events, event->data.u64, false, 0});
    }
  } else if (op == kEpollCtlMod) {
    if (it == ep->epoll_items.end()) {
      errno = ENOENT;
      ret = -1;
    } else if (!event) {
      errno = EFAULT;
      ret = -1;
    } else {
      it->events = event->events;
      it->data = event->data.u64;
      it->disabled = false;
      it->last_ready = 0;
    }
  } else if (op == kEpollCtlDel) {
    if (it == ep->epoll_items.end()) {
      errno = ENOENT;
      ret = -1;
    } else {
      ep->epoll_items.erase(it);
    }
  } else {
    errno = EINVAL;
    ret = -1;
  }
  ReleaseSRWLockExclusive(&ep->lock);
  if (ret == 0 && (op == kEpollCtlAdd || op == kEpollCtlMod) && ep->wake_tx != INVALID_SOCKET) {
    char b = 1;
    send(ep->wake_tx, &b, 1, 0);
  }
  ep->release();
  return ret;
}

int idroid_win_epoll_wait(int epfd, struct idroid_epoll_event* events, int maxevents,
                          int timeout_ms) {
  if (!events || maxevents <= 0) {
    errno = EINVAL;
    return -1;
  }
  FdObj* ep = fd_get(epfd);
  if (!ep || ep->kind != FdKind::Epoll) {
    if (ep) ep->release();
    errno = ep ? EINVAL : EBADF;
    return -1;
  }

  auto poll_to_epoll = [](short rev) -> uint32_t {
    uint32_t out = 0;
    if (rev & kPollIn) out |= kEpollIn;
    if (rev & kPollPri) out |= kEpollPri;
    if (rev & kPollOut) out |= kEpollOut;
    if (rev & kPollErr) out |= kEpollErr;
    if (rev & kPollHup) out |= (kEpollHup | kEpollRdhup);
    return out;
  };

  const uint64_t deadline_ns =
      (timeout_ms > 0) ? (idroid::pal::monotonic_raw_ns() +
                          static_cast<uint64_t>(timeout_ms) * 1000000ull)
                       : 0;

  while (true) {
    // Drain any pending epoll_ctl wake bytes before snapshotting epoll_items.
    if (ep->sock != INVALID_SOCKET) {
      char drain[64];
      while (recv(ep->sock, drain, sizeof(drain), 0) > 0) {}
    }

    std::vector<EpollItem> items;
    AcquireSRWLockShared(&ep->lock);
    items = ep->epoll_items;
    ReleaseSRWLockShared(&ep->lock);

    const uint64_t now_ns = idroid::pal::monotonic_raw_ns();
    int rem_timeout_ms = timeout_ms;
    if (timeout_ms > 0) {
      if (now_ns >= deadline_ns) {
        rem_timeout_ms = 0;
      } else {
        rem_timeout_ms = static_cast<int>(
            std::min<uint64_t>((deadline_ns - now_ns + 999999ull) / 1000000ull, 0x7FFFFFFFull));
      }
    }

    std::vector<WSAPOLLFD> wp;
    std::vector<size_t> wp_item_idx;
    std::vector<FdObj*> refs;
    std::vector<FdObj*> timer_refs;
    wp.reserve(items.size() + 1);
    wp_item_idx.reserve(items.size());
    refs.reserve(items.size());

    // Resolve FdObj refs and register any watched TimerFds BEFORE reading their
    // deadlines so a concurrent timerfd_settime() cannot miss waking this waiter.
    std::vector<FdObj*> item_objs(items.size(), nullptr);
    for (size_t i = 0; i < items.size(); ++i) {
      if (items[i].disabled) continue;
      FdObj* o = fd_get(items[i].fd);
      if (!o) continue;
      refs.push_back(o);
      item_objs[i] = o;
      if (o->kind == FdKind::TimerFd) timer_refs.push_back(o);
    }

    const void* waiter_token = &wp;
    if (!timer_refs.empty()) {
      AcquireSRWLockExclusive(&g_timer_waiters_lock);
      for (FdObj* to : timer_refs) {
        g_timer_waiters.push_back({waiter_token, ep, to});
      }
      ReleaseSRWLockExclusive(&g_timer_waiters_lock);
    }
    struct TimerWaiterGuard {
      const void* token;
      bool active;
      void unregister() {
        if (!active) return;
        active = false;
        AcquireSRWLockExclusive(&g_timer_waiters_lock);
        g_timer_waiters.erase(
            std::remove_if(g_timer_waiters.begin(), g_timer_waiters.end(),
                           [this](const EpollTimerWaiter& w) { return w.token == token; }),
            g_timer_waiters.end());
        ReleaseSRWLockExclusive(&g_timer_waiters_lock);
      }
      ~TimerWaiterGuard() { unregister(); }
    } timer_guard{waiter_token, !timer_refs.empty()};

    bool has_suppressed_et = false;
    int effective_timeout = rem_timeout_ms;

    // Immediate non-socket (regular file / memfile) or pre-expired events.
    std::vector<std::pair<size_t, uint32_t>> ready_list;

    for (size_t i = 0; i < items.size(); ++i) {
      FdObj* o = item_objs[i];
      if (!o) continue;

      if (o->kind == FdKind::TimerFd) {
        check_timer_expiry(o, now_ns);
        AcquireSRWLockShared(&o->lock);
        uint64_t exp = o->timer_expire_ns;
        ReleaseSRWLockShared(&o->lock);
        if (exp > now_ns) {
          int t_ms = static_cast<int>(
              std::min<uint64_t>((exp - now_ns + 999999ull) / 1000000ull, 0x7FFFFFFFull));
          if (effective_timeout < 0 || t_ms < effective_timeout) effective_timeout = t_ms;
        }
      }

      uint32_t want = items[i].events;
      if (o->sock != INVALID_SOCKET) {
        if ((want & kEpollEt) && items[i].last_ready != 0) {
          WSAPOLLFD probe{};
          probe.fd = o->sock;
          if (want & (kEpollIn | kEpollRdhup)) probe.events |= POLLRDNORM;
          if (want & kEpollPri) probe.events |= POLLRDBAND;
          if (want & kEpollOut) probe.events |= POLLWRNORM;
          short prev = 0;
          if (WSAPoll(&probe, 1, 0) > 0) {
            if (probe.revents & (POLLRDNORM | POLLRDBAND)) prev |= kPollIn;
            if (probe.revents & POLLWRNORM) prev |= kPollOut;
            if (probe.revents & POLLERR) prev |= kPollErr;
            if (probe.revents & POLLHUP) prev |= kPollHup;
          }
          uint32_t now_ready = poll_to_epoll(prev);
          items[i].last_ready &= now_ready;
          want &= ~items[i].last_ready;
          if (items[i].last_ready != 0) has_suppressed_et = true;
        }
        SHORT ev = 0;
        if (want & (kEpollIn | kEpollRdhup)) ev |= POLLRDNORM;
        if (want & kEpollPri) ev |= POLLRDBAND;
        if (want & kEpollOut) ev |= POLLWRNORM;
        if (ev == 0 && (items[i].events & kEpollEt)) continue;
        WSAPOLLFD p{};
        p.fd = o->sock;
        p.events = ev;
        wp.push_back(p);
        wp_item_idx.push_back(i);
      } else if (o->kind == FdKind::File || o->kind == FdKind::MemFile || o->kind == FdKind::Dir) {
        uint32_t rev = 0;
        if (want & kEpollIn) rev |= kEpollIn;
        if (want & kEpollOut) rev |= kEpollOut;
        if (items[i].events & kEpollEt) rev &= ~items[i].last_ready;
        if (rev) ready_list.push_back({i, rev});
      }
    }

    // Always append the epoll's own wake socket so WSAPoll blocks cleanly even when 0 user fds
    // are active, and wakes immediately on epoll_ctl(ADD/MOD) from another thread!
    const size_t wake_slot = wp.size();
    if (ep->sock != INVALID_SOCKET) {
      WSAPOLLFD wake_p{};
      wake_p.fd = ep->sock;
      wake_p.events = POLLRDNORM;
      wp.push_back(wake_p);
    }

    int wait_ms = !ready_list.empty() ? 0 : effective_timeout;
    if (has_suppressed_et && (wait_ms < 0 || wait_ms > 20)) wait_ms = 20;

    int r = wp.empty() ? 0 : WSAPoll(wp.data(), static_cast<ULONG>(wp.size()), wait_ms);
    timer_guard.unregister();
    bool woke_by_ctl = (r > 0 && ep->sock != INVALID_SOCKET && wp[wake_slot].revents != 0);

    if (r > 0) {
      for (size_t k = 0; k < wp_item_idx.size(); ++k) {
        if (wp[k].revents == 0) continue;
        short prev = 0;
        if (wp[k].revents & (POLLRDNORM | POLLRDBAND)) prev |= kPollIn;
        if (wp[k].revents & POLLWRNORM) prev |= kPollOut;
        if (wp[k].revents & POLLERR) prev |= kPollErr;
        if (wp[k].revents & POLLHUP) prev |= kPollHup;
        uint32_t rev = poll_to_epoll(prev);
        size_t idx = wp_item_idx[k];
        if (items[idx].events & kEpollEt) rev &= ~items[idx].last_ready;
        if (rev) ready_list.push_back({idx, rev});
      }
    } else if (r == 0) {
      // Check if any TimerFd expired during the wait.
      uint64_t after_ns = idroid::pal::monotonic_raw_ns();
      for (size_t k = 0; k < wp_item_idx.size(); ++k) {
        size_t idx = wp_item_idx[k];
        FdObj* o = fd_get(items[idx].fd);
        if (!o) continue;
        if (o->kind == FdKind::TimerFd) {
          check_timer_expiry(o, after_ns);
          WSAPOLLFD chk{o->sock, POLLRDNORM, 0};
          if (WSAPoll(&chk, 1, 0) > 0 && (chk.revents & POLLRDNORM)) {
            uint32_t rev = kEpollIn;
            if (items[idx].events & kEpollEt) rev &= ~items[idx].last_ready;
            if (rev) ready_list.push_back({idx, rev});
          }
        }
        o->release();
      }
    }

    for (FdObj* o : refs) o->release();

    // Persist lowered EPOLLET last_ready bits and apply triggered events.
    if (!ready_list.empty()) {
      int out_n = 0;
      AcquireSRWLockExclusive(&ep->lock);
      for (const auto& [idx, rev] : ready_list) {
        if (out_n >= maxevents) break;
        events[out_n].events = rev;
        events[out_n].data.u64 = items[idx].data;
        ++out_n;
        for (auto& cur : ep->epoll_items) {
          if (cur.fd == items[idx].fd && cur.data == items[idx].data) {
            if (cur.events & kEpollOneshot) cur.disabled = true;
            if (cur.events & kEpollEt) cur.last_ready = items[idx].last_ready | rev;
            break;
          }
        }
      }
      ReleaseSRWLockExclusive(&ep->lock);
      ep->release();
      return out_n;
    }

    if (has_suppressed_et) {
      AcquireSRWLockExclusive(&ep->lock);
      for (const auto& snap : items) {
        if (!(snap.events & kEpollEt)) continue;
        for (auto& cur : ep->epoll_items) {
          if (cur.fd == snap.fd && cur.data == snap.data) {
            cur.last_ready &= snap.last_ready;
            break;
          }
        }
      }
      ReleaseSRWLockExclusive(&ep->lock);
    }

    if (timeout_ms == 0) {
      ep->release();
      return 0;
    }
    if (timeout_ms > 0 && idroid::pal::monotonic_raw_ns() >= deadline_ns) {
      ep->release();
      return 0;
    }
    // Otherwise (woke_by_ctl, suppressed ET periodic check, or early timer wake): continue waiting.
    (void)woke_by_ctl;
  }
}

int idroid_win_eventfd(unsigned int initval, int flags) {
  SOCKET pair[2];
  if (!make_loopback_pair(pair, true)) {
    errno = EMFILE;
    return -1;
  }
  auto* obj = new FdObj();
  obj->kind = FdKind::EventFd;
  obj->sock = pair[0];
  obj->wake_tx = pair[1];
  obj->counter = initval;
  obj->semaphore_mode = (flags & 1 /*EFD_SEMAPHORE*/) != 0;
  obj->open_flags = 2 | ((flags & 04000 /*EFD_NONBLOCK*/) ? 04000 : 0);
  if (initval > 0) {
    char b = 1;
    send(obj->wake_tx, &b, 1, 0);
  }
  int fd = fd_install(obj, 0, (flags & 02000000 /*EFD_CLOEXEC*/) != 0);
  if (fd < 0) obj->release();
  return fd;
}

int idroid_win_timerfd_create(int clockid, int flags) {
  (void)clockid;
  SOCKET pair[2];
  if (!make_loopback_pair(pair, true)) {
    errno = EMFILE;
    return -1;
  }
  auto* obj = new FdObj();
  obj->kind = FdKind::TimerFd;
  obj->sock = pair[0];
  obj->wake_tx = pair[1];
  obj->open_flags = 2 | ((flags & 04000 /*TFD_NONBLOCK*/) ? 04000 : 0);
  int fd = fd_install(obj, 0, (flags & 02000000 /*TFD_CLOEXEC*/) != 0);
  if (fd < 0) obj->release();
  return fd;
}

int idroid_win_timerfd_settime(int fd, int flags, const struct idroid_itimerspec* new_value,
                               struct idroid_itimerspec* old_value) {
  if (!new_value) { errno = EFAULT; return -1; }
  FdObj* o = fd_get(fd);
  if (!o || o->kind != FdKind::TimerFd) {
    if (o) o->release();
    errno = o ? EINVAL : EBADF;
    return -1;
  }
  if (old_value) memset(old_value, 0, sizeof(*old_value));
  auto ts_to_ns = [](const struct timespec& t) -> uint64_t {
    if (t.tv_sec <= 0 && t.tv_nsec <= 0) return 0;
    if (t.tv_sec >= 9000000000LL) return 9000000000000000000ULL;
    return static_cast<uint64_t>(t.tv_sec) * 1000000000ull +
           static_cast<uint64_t>(std::max<long>(0, t.tv_nsec));
  };
  uint64_t val_ns = ts_to_ns(new_value->it_value);
  uint64_t int_ns = ts_to_ns(new_value->it_interval);
  AcquireSRWLockExclusive(&o->lock);
  char drain[64];
  while (recv(o->sock, drain, sizeof(drain), 0) > 0) {}
  if (val_ns == 0) {
    o->timer_expire_ns = 0;
    o->timer_interval_ns = 0;
  } else {
    uint64_t now = idroid::pal::monotonic_raw_ns();
    o->timer_expire_ns = (flags & 1 /*TFD_TIMER_ABSTIME*/) ? val_ns : (now + val_ns);
    o->timer_interval_ns = int_ns;
    if (o->timer_expire_ns <= now) {
      char b = 1;
      send(o->wake_tx, &b, 1, 0);
      o->timer_expire_ns = int_ns ? (now + int_ns) : 0;
    }
  }
  ReleaseSRWLockExclusive(&o->lock);
  if (val_ns != 0) {
    // Wake any epoll_wait currently sleeping on this timerfd so it recomputes
    // its WSAPoll timeout against the newly armed deadline.
    wake_epolls_for_timer(o);
  }
  o->release();
  return 0;
}

int idroid_win_timerfd_gettime(int fd, struct idroid_itimerspec* curr_value) {
  if (!curr_value) { errno = EFAULT; return -1; }
  memset(curr_value, 0, sizeof(*curr_value));
  FdObj* o = fd_get(fd);
  if (!o || o->kind != FdKind::TimerFd) {
    if (o) o->release();
    errno = o ? EINVAL : EBADF;
    return -1;
  }
  AcquireSRWLockShared(&o->lock);
  uint64_t now = idroid::pal::monotonic_raw_ns();
  if (o->timer_expire_ns > now) {
    uint64_t rem = o->timer_expire_ns - now;
    curr_value->it_value.tv_sec = static_cast<time_t>(rem / 1000000000ull);
    curr_value->it_value.tv_nsec = static_cast<long>(rem % 1000000000ull);
  }
  curr_value->it_interval.tv_sec = static_cast<time_t>(o->timer_interval_ns / 1000000000ull);
  curr_value->it_interval.tv_nsec = static_cast<long>(o->timer_interval_ns % 1000000000ull);
  ReleaseSRWLockShared(&o->lock);
  o->release();
  return 0;
}

int idroid_win_inotify_init1(int flags) {
  SOCKET pair[2];
  if (!make_loopback_pair(pair, true)) {
    errno = EMFILE;
    return -1;
  }
  auto* obj = new FdObj();
  obj->kind = FdKind::Inotify;
  obj->sock = pair[0];
  obj->wake_tx = pair[1];
  int fd = fd_install(obj, 0, (flags & 02000000) != 0);
  if (fd < 0) obj->release();
  return fd;
}

int idroid_win_inotify_add_watch(int, const char*, uint32_t) {
  static std::atomic<int> wd{1};
  return wd.fetch_add(1, std::memory_order_relaxed);
}

int idroid_win_inotify_rm_watch(int, int) { return 0; }

}  // extern "C"

#endif  // _WIN32
