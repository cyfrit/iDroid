// SPDX-License-Identifier: GPL-3.0-or-later
#if defined(_WIN32)

#include "win_shm.h"
#include "win_fd.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <unordered_map>

namespace idroid::win {
namespace {

using FnWaitOnAddress = BOOL(WINAPI*)(volatile VOID*, PVOID, SIZE_T, DWORD);
using FnWakeByAddressSingle = VOID(WINAPI*)(PVOID);
using FnWakeByAddressAll = VOID(WINAPI*)(PVOID);

FnWaitOnAddress g_WaitOnAddress = nullptr;
FnWakeByAddressSingle g_WakeByAddressSingle = nullptr;
FnWakeByAddressAll g_WakeByAddressAll = nullptr;

void resolve_synch_apis() {
  static bool done = false;
  if (done) return;
  done = true;
  HMODULE mod = GetModuleHandleW(L"api-ms-win-core-synch-l1-2-0.dll");
  if (!mod) mod = LoadLibraryW(L"api-ms-win-core-synch-l1-2-0.dll");
  if (!mod) mod = GetModuleHandleW(L"kernelbase.dll");
  if (mod) {
    g_WaitOnAddress =
        reinterpret_cast<FnWaitOnAddress>(GetProcAddress(mod, "WaitOnAddress"));
    g_WakeByAddressSingle =
        reinterpret_cast<FnWakeByAddressSingle>(GetProcAddress(mod, "WakeByAddressSingle"));
    g_WakeByAddressAll =
        reinterpret_cast<FnWakeByAddressAll>(GetProcAddress(mod, "WakeByAddressAll"));
  }
}

char g_session[64] = {};
HANDLE g_shm_handle = nullptr;
uint8_t* g_shm_base = nullptr;
size_t g_shm_size = 0;

// Reserved 64 KiB header at the very start of the shared mapping (before shm::Header)
// for the cross-process futex waiter registry + Windows spawn bundles!
// NOTE: shm_map_arena returns g_shm_base + kWinShmPrefixSize so shm.cpp sees its own
// clean Header at offset 0.
constexpr size_t kWinShmPrefixSize = 256 * 1024;  // 256 KiB prefix
constexpr size_t kWaiterBuckets = 256;
constexpr size_t kBucketSlots = 16;
constexpr size_t kMaxWaiters = kWaiterBuckets * kBucketSlots;  // 4096

struct WaiterSlot {
  std::atomic<uint32_t> tid;       // 0 = free, else Win32 thread ID
  std::atomic<uint64_t> word_addr; // address being waited on
  std::atomic<uint32_t> signaled;  // 1 once a waker claimed this waiter
};

struct WinShmPrefix {
  std::atomic<uint64_t> committed_end;
  std::atomic<uint32_t> active_waiters;
  std::atomic<uint32_t> spilled_waiters;
  WaiterSlot waiters[kMaxWaiters];
};
static_assert(sizeof(WinShmPrefix) <= kWinShmPrefixSize);

inline size_t waiter_bucket(uint64_t waddr) {
  return static_cast<size_t>(((waddr >> 2) * 2654435761ull) >> 24) & (kWaiterBuckets - 1);
}

WinShmPrefix* prefix() {
  return reinterpret_cast<WinShmPrefix*>(g_shm_base);
}

struct SelfEventHolder {
  HANDLE h = nullptr;
  ~SelfEventHolder() {
    if (h) CloseHandle(h);
  }
};
thread_local SelfEventHolder t_self_event;

HANDLE get_self_event() {
  if (t_self_event.h) return t_self_event.h;
  wchar_t name[128];
  _snwprintf(name, 128, L"Local\\idroid_thr_%hs_%lu", shm_session_id(),
             static_cast<unsigned long>(GetCurrentThreadId()));
  t_self_event.h = CreateEventW(nullptr, FALSE /*auto-reset*/, FALSE, name);
  return t_self_event.h;
}

SRWLOCK g_ev_cache_lock = SRWLOCK_INIT;
std::unordered_map<uint32_t, HANDLE> g_ev_cache;

HANDLE open_thread_event(uint32_t tid) {
  AcquireSRWLockShared(&g_ev_cache_lock);
  auto it = g_ev_cache.find(tid);
  if (it != g_ev_cache.end()) {
    HANDLE h = it->second;
    ReleaseSRWLockShared(&g_ev_cache_lock);
    return h;
  }
  ReleaseSRWLockShared(&g_ev_cache_lock);

  wchar_t name[128];
  _snwprintf(name, 128, L"Local\\idroid_thr_%hs_%lu", shm_session_id(),
             static_cast<unsigned long>(tid));
  HANDLE h = OpenEventW(EVENT_MODIFY_STATE, FALSE, name);
  if (!h) return nullptr;

  AcquireSRWLockExclusive(&g_ev_cache_lock);
  auto [pos, inserted] = g_ev_cache.emplace(tid, h);
  if (!inserted) {
    CloseHandle(h);
    h = pos->second;
  } else if (g_ev_cache.size() > 2048) {
    // Bound cache size; stale handles for dead threads are harmlessly reclaimed.
    for (auto itr = g_ev_cache.begin(); itr != g_ev_cache.end();) {
      if (itr->first != tid && !shm_thread_alive(itr->first)) {
        CloseHandle(itr->second);
        itr = g_ev_cache.erase(itr);
      } else {
        ++itr;
      }
    }
  }
  ReleaseSRWLockExclusive(&g_ev_cache_lock);
  return h;
}

}  // namespace

const char* shm_session_id() {
  if (!g_session[0]) {
    snprintf(g_session, sizeof(g_session), "%lu_%llu",
             static_cast<unsigned long>(GetCurrentProcessId()),
             static_cast<unsigned long long>(GetTickCount64()));
  }
  return g_session;
}

void shm_set_session_id(const char* session_id) {
  if (session_id && *session_id) {
    snprintf(g_session, sizeof(g_session), "%s", session_id);
  }
}

void* shm_map_arena(size_t arena_size, bool create) {
  resolve_synch_apis();
  const size_t total = arena_size + kWinShmPrefixSize;
  wchar_t name[128];
  _snwprintf(name, 128, L"Local\\idroid_shm_%hs", shm_session_id());

  if (create) {
    DWORD hi = static_cast<DWORD>(static_cast<uint64_t>(total) >> 32);
    DWORD lo = static_cast<DWORD>(static_cast<uint64_t>(total) & 0xFFFFFFFFull);
    g_shm_handle = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr,
                                      PAGE_READWRITE | SEC_RESERVE, hi, lo, name);
  } else {
    g_shm_handle = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, name);
  }
  if (!g_shm_handle) return nullptr;

  void* view = MapViewOfFileEx(g_shm_handle, FILE_MAP_ALL_ACCESS, 0, 0, total,
                               reinterpret_cast<void*>(kShmFixedBase));
  if (!view && create) {
    // Fallback to OS-chosen address only if fixed 320 GiB address was occupied.
    view = MapViewOfFile(g_shm_handle, FILE_MAP_ALL_ACCESS, 0, 0, total);
  }
  if (!view) {
    CloseHandle(g_shm_handle);
    g_shm_handle = nullptr;
    return nullptr;
  }

  g_shm_base = static_cast<uint8_t*>(view);
  g_shm_size = total;

  constexpr size_t kInitialCommit = 16 * 1024 * 1024;
  if (create) {
    // Commit initial 16 MiB (prefix + shm::Header + initial tables).
    if (!VirtualAlloc(g_shm_base, kInitialCommit, MEM_COMMIT, PAGE_READWRITE)) {
      UnmapViewOfFile(g_shm_base);
      CloseHandle(g_shm_handle);
      g_shm_base = nullptr;
      g_shm_handle = nullptr;
      return nullptr;
    }
    prefix()->committed_end.store(kInitialCommit, std::memory_order_release);
  } else {
    // Ensure at least the prefix + committed region are committed in this child process's view.
    if (!VirtualAlloc(g_shm_base, kWinShmPrefixSize, MEM_COMMIT, PAGE_READWRITE)) {
      UnmapViewOfFile(g_shm_base);
      CloseHandle(g_shm_handle);
      g_shm_base = nullptr;
      g_shm_handle = nullptr;
      return nullptr;
    }
    uint64_t cur = prefix()->committed_end.load(std::memory_order_acquire);
    if (cur < kInitialCommit) cur = kInitialCommit;
    if (cur > g_shm_size) cur = g_shm_size;
    VirtualAlloc(g_shm_base, static_cast<SIZE_T>(cur), MEM_COMMIT, PAGE_READWRITE);
  }
  return g_shm_base + kWinShmPrefixSize;
}

bool shm_ensure_committed(void* addr, size_t len) {
  if (!g_shm_base || !addr || len == 0) return true;
  uint8_t* p = static_cast<uint8_t*>(addr);
  if (p < g_shm_base || p >= g_shm_base + g_shm_size) return true;
  uint64_t end_off = static_cast<uint64_t>((p - g_shm_base) + len);
  constexpr uint64_t kChunk = 4 * 1024 * 1024;
  uint64_t target = (end_off + kChunk - 1) & ~(kChunk - 1);
  if (target > g_shm_size) target = g_shm_size;

  static std::atomic<uint64_t> g_local_committed{0};
  uint64_t lcur = g_local_committed.load(std::memory_order_acquire);
  if (end_off <= lcur) return true;

  uint64_t start_off = lcur & ~(kChunk - 1);
  if (target > start_off) {
    if (!VirtualAlloc(g_shm_base + start_off, static_cast<SIZE_T>(target - start_off), MEM_COMMIT,
                      PAGE_READWRITE)) {
      return false;
    }
  }
  while (lcur < target && !g_local_committed.compare_exchange_weak(
                              lcur, target, std::memory_order_release, std::memory_order_acquire)) {
  }
  uint64_t gcur = prefix()->committed_end.load(std::memory_order_acquire);
  while (gcur < target && !prefix()->committed_end.compare_exchange_weak(
                              gcur, target, std::memory_order_release, std::memory_order_acquire)) {
  }
  return true;
}

bool shm_try_commit_fault(uint64_t fault_addr) {
  if (!g_shm_base || g_shm_size == 0) return false;
  const uint64_t base = reinterpret_cast<uint64_t>(g_shm_base);
  if (fault_addr < base || fault_addr >= base + g_shm_size) return false;
  constexpr uint64_t kChunk = 4 * 1024 * 1024;
  uint64_t off = (fault_addr - base) & ~(kChunk - 1);
  uint64_t len = (off + kChunk <= g_shm_size) ? kChunk : (g_shm_size - off);
  return VirtualAlloc(g_shm_base + off, static_cast<SIZE_T>(len), MEM_COMMIT, PAGE_READWRITE) !=
         nullptr;
}

bool shm_thread_alive(uint32_t tid) {
  if (tid == 0) return false;
  HANDLE h = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, tid);
  if (!h) {
    DWORD err = GetLastError();
    return err == ERROR_ACCESS_DENIED;
  }
  DWORD code = 0;
  bool alive = GetExitCodeThread(h, &code) && code == STILL_ACTIVE;
  CloseHandle(h);
  return alive;
}

long win_futex_wait(std::atomic<uint32_t>* word, uint32_t expect, int64_t timeout_ns,
                    bool is_private) {
  resolve_synch_apis();
  DWORD ms = INFINITE;
  if (timeout_ns >= 0) {
    uint64_t m = static_cast<uint64_t>(timeout_ns) / 1000000ull;
    if (timeout_ns > 0 && m == 0) m = 1;
    ms = m > 0xFFFFFFFEull ? 0xFFFFFFFEu : static_cast<DWORD>(m);
  }

  // Fast path: process-private futex via native Win32 WaitOnAddress.
  if (is_private || !g_shm_base ||
      reinterpret_cast<uint8_t*>(word) < g_shm_base ||
      reinterpret_cast<uint8_t*>(word) >= g_shm_base + g_shm_size) {
    if (g_WaitOnAddress) {
      uint32_t cmp = expect;
      if (!g_WaitOnAddress(word, &cmp, sizeof(uint32_t), ms)) {
        if (GetLastError() == ERROR_TIMEOUT) {
          errno = ETIMEDOUT;
          return -1;
        }
      }
      return 0;
    }
    // Fallback spin/sleep if WaitOnAddress unavailable.
    if (word->load(std::memory_order_acquire) == expect) Sleep(ms == INFINITE ? 1 : (ms < 10 ? ms : 10));
    return 0;
  }

  // Cross-process shared futex via WinShmPrefix waiter registry + per-thread Win32 Event.
  HANDLE ev = get_self_event();
  const uint32_t my_tid = GetCurrentThreadId();
  const uint64_t waddr = reinterpret_cast<uint64_t>(word);
  WinShmPrefix* px = prefix();

  // Claim a free slot in the address's hash bucket first (16 slots = 6 cache lines).
  size_t slot_idx = kMaxWaiters;
  const size_t bucket_base = waiter_bucket(waddr) * kBucketSlots;
  bool spilled = false;
  for (size_t i = 0; i < kBucketSlots; ++i) {
    size_t idx = bucket_base + i;
    uint32_t zero = 0;
    if (px->waiters[idx].tid.compare_exchange_strong(zero, my_tid, std::memory_order_acq_rel)) {
      slot_idx = idx;
      break;
    }
  }
  if (slot_idx == kMaxWaiters) {
    // Bucket full: linear probe outside the home bucket and track spill_count.
    for (size_t i = kBucketSlots; i < kMaxWaiters; ++i) {
      size_t idx = (bucket_base + i) % kMaxWaiters;
      uint32_t zero = 0;
      if (px->waiters[idx].tid.compare_exchange_strong(zero, my_tid, std::memory_order_acq_rel)) {
        slot_idx = idx;
        spilled = true;
        break;
      }
    }
  }
  if (slot_idx == kMaxWaiters) {
    // Sweep for slots orphaned by terminated processes/threads before giving up.
    for (size_t i = 0; i < kMaxWaiters; ++i) {
      size_t idx = (bucket_base + i) % kMaxWaiters;
      uint32_t old_tid = px->waiters[idx].tid.load(std::memory_order_acquire);
      if (old_tid != 0 && !shm_thread_alive(old_tid)) {
        if (px->waiters[idx].tid.compare_exchange_strong(old_tid, my_tid,
                                                         std::memory_order_acq_rel)) {
          slot_idx = idx;
          spilled = (idx < bucket_base || idx >= bucket_base + kBucketSlots);
          break;
        }
      }
    }
  }
  if (slot_idx == kMaxWaiters) {
    // Registry saturated: brief sleep and let caller recheck.
    Sleep(1);
    return 0;
  }

  WaiterSlot& slot = px->waiters[slot_idx];
  ResetEvent(ev);
  slot.signaled.store(0, std::memory_order_relaxed);
  slot.word_addr.store(waddr, std::memory_order_seq_cst);
  if (spilled) px->spilled_waiters.fetch_add(1, std::memory_order_seq_cst);
  px->active_waiters.fetch_add(1, std::memory_order_seq_cst);

  // Dekker re-check after publishing waiter slot: prevents lost wakeups.
  if (word->load(std::memory_order_seq_cst) != expect) {
    slot.word_addr.store(0, std::memory_order_release);
    if (spilled) px->spilled_waiters.fetch_sub(1, std::memory_order_acq_rel);
    px->active_waiters.fetch_sub(1, std::memory_order_acq_rel);
    slot.tid.store(0, std::memory_order_release);
    errno = EAGAIN;
    return -1;
  }

  DWORD wr = WaitForSingleObject(ev, ms);

  slot.word_addr.store(0, std::memory_order_release);
  if (spilled) px->spilled_waiters.fetch_sub(1, std::memory_order_acq_rel);
  px->active_waiters.fetch_sub(1, std::memory_order_acq_rel);
  slot.tid.store(0, std::memory_order_release);

  if (wr == WAIT_TIMEOUT) {
    errno = ETIMEDOUT;
    return -1;
  }
  return 0;
}

long win_futex_wake(std::atomic<uint32_t>* word, int count, bool is_private) {
  resolve_synch_apis();
  if (count <= 0) return 0;

  if (is_private || !g_shm_base ||
      reinterpret_cast<uint8_t*>(word) < g_shm_base ||
      reinterpret_cast<uint8_t*>(word) >= g_shm_base + g_shm_size) {
    if (count == 1 && g_WakeByAddressSingle) {
      g_WakeByAddressSingle(word);
    } else if (g_WakeByAddressAll) {
      g_WakeByAddressAll(word);
    }
    return count;
  }

  WinShmPrefix* px = prefix();
  if (px->active_waiters.load(std::memory_order_seq_cst) == 0) return 0;

  const uint64_t waddr = reinterpret_cast<uint64_t>(word);
  const size_t bucket_base = waiter_bucket(waddr) * kBucketSlots;
  const bool scan_all = px->spilled_waiters.load(std::memory_order_seq_cst) != 0;
  const size_t limit = scan_all ? kMaxWaiters : kBucketSlots;
  int woken = 0;
  for (size_t i = 0; i < limit && woken < count; ++i) {
    WaiterSlot& slot = px->waiters[(bucket_base + i) % kMaxWaiters];
    if (slot.word_addr.load(std::memory_order_acquire) != waddr) continue;
    uint32_t expected = 0;
    if (!slot.signaled.compare_exchange_strong(expected, 1, std::memory_order_acq_rel)) continue;
    uint32_t tid = slot.tid.load(std::memory_order_acquire);
    if (tid == 0) continue;
    if (HANDLE h = open_thread_event(tid)) {
      SetEvent(h);
      ++woken;
    }
  }
  return woken;
}

}  // namespace idroid::win

#endif  // _WIN32
