// SPDX-License-Identifier: GPL-3.0-or-later

// Fixed non-overwrite reservations (vm::map_anon without VM_FLAGS_ANYWHERE / VM_FLAGS_OVERWRITE,
// used by memobj::remap and Mono AOT's vm_allocate -> vm_deallocate(page1) -> vm_remap(page1, FIXED)
// sequence) must claim their guest pages atomically under vm's allocator lock before running
// memobj::on_unmap / mmap(MAP_FIXED). Checking vm::is_free and marking later lets a concurrent
// vm::allocate or fixed map_anon steal the exact same address, causing double-ownership and
// SIGSEGV (SEGV_ACCERR).
//   scripts/test-host.sh
#include <pthread.h>
#include <signal.h>
#include <sys/mman.h>
#include <unistd.h>

#include <atomic>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <unordered_set>

#include "../../kernel/identity.h"
#include "../../kernel/log.h"
#include "../../kernel/memobj.h"
#include "../../kernel/vm.h"

static std::atomic<uint64_t> g_hook_target{0};
static std::atomic<uint64_t> g_hook_stolen{0};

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

namespace identity {
bool mac() { return false; }
}  // namespace identity

namespace memobj {
bool prepare_write(uint64_t, uint64_t) { return false; }
void forget_region(uint64_t, uint64_t) {}
void on_unmap(uint64_t addr, uint64_t len) {
  // Deterministic TOCTOU probe: while vm::map_anon(VM_FLAGS_FIXED) is between its free check
  // and mmap(MAP_FIXED), simulate another thread calling vm::allocate() after g_alloc_cur was
  // rewound to `addr`. With atomic claiming, `addr` is already marked used and cannot be handed out.
  uint64_t want = g_hook_target.load(std::memory_order_acquire);
  if (want && addr == want && len == vm::kPage) {
    g_hook_target.store(0, std::memory_order_release);
    uint64_t got = vm::allocate(vm::kPage, vm::kAllocHint);
    if (got) {
      if (got == want) g_hook_stolen.store(got, std::memory_order_release);
      vm::mark(got, vm::kPage, false);
    }
  }
}
void on_protect(uint64_t, uint64_t, int) {}
void reset_local() {}
bool region(uint64_t, Region*) { return false; }
}  // namespace memobj

}  // namespace idroid

using namespace idroid;

static int failures;

static void check(bool ok, const char* what) {
  printf("%s %s\n", ok ? "ok" : "FAIL", what);
  if (!ok) ++failures;
}

static void test_claim_if_free_unit() {
  uint64_t base = vm::allocate(3 * vm::kPage, vm::kAllocHint);
  check(base != 0, "allocate 3-page test range");
  if (!base) return;
  vm::mark(base, 3 * vm::kPage, false);

  check(!vm::claim_if_free(base + 4, vm::kPage), "claim_if_free rejects unaligned address");
  check(!vm::claim_if_free(vm::kGuestLo - vm::kPage, vm::kPage),
        "claim_if_free rejects address below guest range");
  check(!vm::claim_if_free(base, UINT64_MAX), "claim_if_free rejects overflowing length");

  check(vm::claim_if_free(base, 2 * vm::kPage), "claim_if_free claims free 2-page range");
  check(!vm::is_free(base, vm::kPage) && !vm::is_free(base + vm::kPage, vm::kPage),
        "claimed pages are marked used");
  check(vm::is_free(base + 2 * vm::kPage, vm::kPage), "adjacent third page stays free");

  check(!vm::claim_if_free(base, vm::kPage), "claim_if_free rejects already-claimed page");
  check(!vm::claim_if_free(base + vm::kPage, 2 * vm::kPage),
        "claim_if_free rejects partial overlap without modifying free tail");
  check(vm::is_free(base + 2 * vm::kPage, vm::kPage),
        "failed partial-overlap claim leaves free page unmarked");

  vm::mark(base, 2 * vm::kPage, false);
  check(vm::claim_if_free(base, 3 * vm::kPage), "claim_if_free succeeds after release");
  vm::mark(base, 3 * vm::kPage, false);
}

// 1. Deterministic TOCTOU check inside vm::map_anon(VM_FLAGS_FIXED).
static void test_deterministic_fixed_claim_toctou() {
  uint64_t pair = 0;
  int kr = vm::map_anon(&pair, 2 * vm::kPage, 0, 1 /* VM_FLAGS_ANYWHERE */, PROT_READ | PROT_WRITE);
  check(kr == 0 && pair != 0, "allocate 2-page trampoline pair");
  if (kr != 0) return;

  uint64_t page1 = pair + vm::kPage;
  vm::deallocate(page1, vm::kPage);  // rewinds g_alloc_cur back to page1

  g_hook_stolen.store(0, std::memory_order_release);
  g_hook_target.store(page1, std::memory_order_release);
  uint64_t target = page1;
  kr = vm::map_anon(&target, vm::kPage, 0, 0 /* VM_FLAGS_FIXED */, PROT_NONE);
  g_hook_target.store(0, std::memory_order_release);

  check(kr == 0 && target == page1, "fixed map_anon succeeds on deallocated page1");
  check(g_hook_stolen.load(std::memory_order_acquire) == 0,
        "concurrent vm::allocate cannot steal page1 during fixed map_anon");

  vm::deallocate(pair, 2 * vm::kPage);
}

// 2. Concurrent VM_FLAGS_FIXED racers targeting the exact same free page: exactly one must win.
struct FixedRaceCtx {
  uint64_t target = 0;
  std::atomic<int> ready{0};
  std::atomic<int> go{0};
  std::atomic<int> wins{0};
  std::atomic<int> bad_err{0};
};

static void* fixed_race_worker(void* arg) {
  auto* ctx = static_cast<FixedRaceCtx*>(arg);
  ctx->ready.fetch_add(1, std::memory_order_acq_rel);
  while (ctx->go.load(std::memory_order_acquire) == 0) {}
  uint64_t addr = ctx->target;
  int kr = vm::map_anon(&addr, vm::kPage, 0, 0 /* VM_FLAGS_FIXED */, PROT_READ | PROT_WRITE);
  if (kr == 0) {
    ctx->wins.fetch_add(1, std::memory_order_acq_rel);
  } else if (kr != 3 /* KERN_NO_SPACE */) {
    ctx->bad_err.fetch_add(1, std::memory_order_acq_rel);
  }
  return nullptr;
}

static void test_concurrent_fixed_exclusivity() {
  constexpr int kThreads = 4;
  constexpr int kRounds = 400;
  int multi_wins = 0, zero_wins = 0, bad_errs = 0;

  for (int r = 0; r < kRounds; ++r) {
    uint64_t probe = 0;
    if (vm::map_anon(&probe, vm::kPage, 0, 1, PROT_READ | PROT_WRITE) != 0) {
      ++bad_errs;
      break;
    }
    vm::deallocate(probe, vm::kPage);

    FixedRaceCtx ctx;
    ctx.target = probe;
    pthread_t th[kThreads];
    for (int i = 0; i < kThreads; ++i) pthread_create(&th[i], nullptr, fixed_race_worker, &ctx);
    while (ctx.ready.load(std::memory_order_acquire) < kThreads) {}
    ctx.go.store(1, std::memory_order_release);
    for (int i = 0; i < kThreads; ++i) pthread_join(th[i], nullptr);

    int w = ctx.wins.load();
    if (w > 1) ++multi_wins;
    if (w == 0) ++zero_wins;
    bad_errs += ctx.bad_err.load();
    vm::deallocate(probe, vm::kPage);
  }
  check(multi_wins == 0 && zero_wins == 0 && bad_errs == 0,
        "exactly one fixed map_anon racer wins per round");
}

// 3. Multithreaded Mono AOT trampoline pattern stress:
//    vm_allocate(2 pages) -> deallocate(page1) -> fixed map_anon(page1, PROT_NONE)
//    Must never hand out the same page to two threads simultaneously or clobber a peer's RW page0.
struct MonoStressCtx {
  std::mutex mu;
  std::unordered_set<uint64_t> owned_pages;
  std::atomic<int> overlaps{0};
  std::atomic<int> corruptions{0};
};

static bool track_acquire(MonoStressCtx* ctx, uint64_t p) {
  std::lock_guard<std::mutex> g(ctx->mu);
  return ctx->owned_pages.insert(p).second;
}

static void track_release(MonoStressCtx* ctx, uint64_t p) {
  std::lock_guard<std::mutex> g(ctx->mu);
  ctx->owned_pages.erase(p);
}

struct MonoWorkerArg {
  MonoStressCtx* ctx;
  uint64_t tid;
};

static void* mono_stress_worker(void* arg) {
  auto* w = static_cast<MonoWorkerArg*>(arg);
  MonoStressCtx* ctx = w->ctx;
  for (uint64_t i = 0; i < 1500; ++i) {
    uint64_t base = 0;
    if (vm::map_anon(&base, 2 * vm::kPage, 0, 1 /* VM_FLAGS_ANYWHERE */, PROT_READ | PROT_WRITE) != 0)
      continue;
    uint64_t p0 = base, p1 = base + vm::kPage;
    if (!track_acquire(ctx, p0)) ctx->overlaps.fetch_add(1, std::memory_order_relaxed);
    if (!track_acquire(ctx, p1)) ctx->overlaps.fetch_add(1, std::memory_order_relaxed);

    uint64_t cookie = (w->tid << 48) ^ (i + 1) ^ 0x5A5A5A5A5A5A5A5Aull;
    *reinterpret_cast<volatile uint64_t*>(p0) = cookie;

    track_release(ctx, p1);
    vm::deallocate(p1, vm::kPage);

    uint64_t target = p1;
    int kr = vm::map_anon(&target, vm::kPage, 0, 0 /* VM_FLAGS_FIXED */, PROT_NONE);
    if (kr == 0) {
      if (!track_acquire(ctx, p1)) ctx->overlaps.fetch_add(1, std::memory_order_relaxed);
    }

    // Verify our own RW page 0 was never clobbered into PROT_NONE or overwritten by another thread.
    if (*reinterpret_cast<volatile uint64_t*>(p0) != cookie)
      ctx->corruptions.fetch_add(1, std::memory_order_relaxed);

    if (kr == 0) {
      track_release(ctx, p1);
      vm::deallocate(p1, vm::kPage);
    }
    track_release(ctx, p0);
    vm::deallocate(p0, vm::kPage);
  }
  return nullptr;
}

static void test_mono_trampoline_stress() {
  constexpr int kThreads = 4;
  MonoStressCtx ctx;
  MonoWorkerArg args[kThreads];
  pthread_t th[kThreads];
  for (int i = 0; i < kThreads; ++i) {
    args[i] = {&ctx, static_cast<uint64_t>(i + 1)};
    pthread_create(&th[i], nullptr, mono_stress_worker, &args[i]);
  }
  for (int i = 0; i < kThreads; ++i) pthread_join(th[i], nullptr);
  check(ctx.overlaps.load() == 0 && ctx.corruptions.load() == 0,
        "multithreaded Mono allocate/deallocate/fixed-remap stress has zero overlaps");
}

// A host SIGSEGV on an allocated guest page is a protection failure whatever its code
// (Android 4.19's speculative faults say SEGV_MAPERR); a free page, an address outside the
// guest, or a signal sent by kill or sigqueue is not.
static void test_fault_classification() {
  uint64_t base = vm::allocate(2 * vm::kPage, vm::kAllocHint);
  check(base != 0, "allocate 2-page range for fault classification");
  if (!base) return;
  vm::mark(base + vm::kPage, vm::kPage, false);
  check(vm::fault_is_protection(SEGV_ACCERR, base) && vm::fault_is_protection(SEGV_MAPERR, base),
        "an allocated page's fault is a protection failure, ACCERR or MAPERR");
  check(!vm::fault_is_protection(SEGV_ACCERR, base + vm::kPage) &&
            !vm::fault_is_protection(SEGV_MAPERR, base + vm::kPage),
        "a free page's fault is not");
  check(!vm::fault_is_protection(SEGV_ACCERR, 8), "an address outside the guest is not");
  check(!vm::fault_is_protection(SI_USER, base) && !vm::fault_is_protection(SI_TKILL, base) &&
            !vm::fault_is_protection(SI_QUEUE, base),
        "a signal sent by kill or sigqueue is not");
  vm::mark(base, vm::kPage, false);
  check(!vm::fault_is_protection(SEGV_ACCERR, base), "nor a page once released");
}

int main() {
  setvbuf(stdout, nullptr, _IONBF, 0);
  vm::reserve_all();
  test_claim_if_free_unit();
  test_fault_classification();
  test_deterministic_fixed_claim_toctou();
  test_concurrent_fixed_exclusivity();
  test_mono_trampoline_stress();
  printf("%s\n", failures ? "FAIL" : "done");
  return failures ? 1 : 0;
}
