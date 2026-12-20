// SPDX-License-Identifier: GPL-3.0-or-later

// Host test for vm::make_shareable and vm::share_at on sparse anonymous mappings:
// verifies populated pages preserve their contents and share future writes across aliases,
// untouched pages remain unpopulated sparse holes when /proc/self/pagemap is available, and
// concurrent same-source remaps do not lose populated data after the first thread replaces
// the source VMA with a shared memfd whose PTEs are not yet faulted in.
//   scripts/test-host.sh
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "../../kernel/identity.h"
#include "../../kernel/log.h"
#include "../../kernel/memobj.h"
#include "../../kernel/shm.h"
#include "../../kernel/vm.h"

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
static bool g_mac = false;
bool mac() { return g_mac; }
}  // namespace identity

namespace memobj {
bool prepare_write(uint64_t, uint64_t) { return false; }
void forget_region(uint64_t, uint64_t) {}
void on_unmap(uint64_t, uint64_t) {}
void on_protect(uint64_t, uint64_t, int) {}
void reset_local() {}
bool region(uint64_t, Region*) { return false; }
}  // namespace memobj

}  // namespace idroid

using namespace idroid;

static int g_fails = 0;
static void check(bool ok, const char* what) {
  printf("  %-64s %s\n", what, ok ? "ok" : "FAIL");
  if (!ok) ++g_fails;
}

static bool has_pagemap(void* page_va, size_t hpage) {
  int pm = open("/proc/self/pagemap", O_RDONLY | O_CLOEXEC);
  if (pm < 0) return false;
  uint64_t entry = 0;
  const off_t off = static_cast<off_t>((reinterpret_cast<uintptr_t>(page_va) / hpage) * sizeof(uint64_t));
  const bool ok = pread(pm, &entry, sizeof entry, off) == static_cast<ssize_t>(sizeof entry);
  close(pm);
  return ok;
}

static size_t count_resident(void* p, size_t len, size_t hpage) {
  std::vector<unsigned char> vec(len / hpage, 0);
  if (mincore(p, len, vec.data()) != 0) return len / hpage;
  size_t n = 0;
  for (unsigned char v : vec)
    if (v & 1u) ++n;
  return n;
}

// Size the file first so MAP_FIXED could still succeed after a short write.
// Limit only the child: the second half of the backing cannot be written.
static bool failed_write_preserves_source(size_t len) {
  pid_t pid = fork();
  if (pid == 0) {
    const int rw = PROT_READ | PROT_WRITE;
    void* src = mmap(nullptr, len, rw, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    int fd = static_cast<int>(syscall(SYS_memfd_create, "shareabletest", 1 /* MFD_CLOEXEC */));
    rlimit lim{};
    if (src == MAP_FAILED || fd < 0 || ftruncate(fd, len) || getrlimit(RLIMIT_FSIZE, &lim)) _exit(1);
    lim.rlim_cur = len / 2;
    if (signal(SIGXFSZ, SIG_IGN) == SIG_ERR || setrlimit(RLIMIT_FSIZE, &lim)) _exit(1);
    auto* bytes = static_cast<volatile uint8_t*>(src);
    bytes[0] = 0x5A;
    bytes[len - 1] = 0x7D;
    if (vm::make_shareable(reinterpret_cast<uint64_t>(src), len, rw, fd)) _exit(1);
    if (bytes[0] != 0x5A || bytes[len - 1] != 0x7D) _exit(1);
    bytes[len - 1] = 0xA5;  // The source must also be writable again.
    _exit(bytes[len - 1] == 0xA5 ? 0 : 1);
  }
  int status = 0;
  return pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

int main() {
  printf("shareabletest:\n");
  check(failed_write_preserves_source(vm::kPage), "short write preserves the writable source");
  check(failed_write_preserves_source(8 * vm::kPage), "failed sparse write preserves the writable source");
  // A borrowed file must have space for future writes even on untouched
  // pages. A memfd gives a deterministic block count without filling a disk.
  {
    const size_t len = 8 * vm::kPage;
    const int rw = PROT_READ | PROT_WRITE;
    int fd = static_cast<int>(syscall(SYS_memfd_create, "shareabletest", 1 /* MFD_CLOEXEC */));
    void* src = mmap(nullptr, len, rw, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    struct stat st{};
    bool ok = src != MAP_FAILED && fd >= 0 && ftruncate(fd, len) == 0 &&
              vm::make_shareable(reinterpret_cast<uint64_t>(src), len, rw, fd) &&
              fstat(fd, &st) == 0 && static_cast<size_t>(st.st_blocks) * 512 >= len;
    if (ok) {
      static_cast<volatile uint8_t*>(src)[len - 1] = 0xA5;
      uint8_t byte = 0;
      ok = pread(fd, &byte, 1, len - 1) == 1 && byte == 0xA5;
    }
    check(ok, "borrowed backing reserves untouched pages before their first write");
    if (fd >= 0) close(fd);
    if (src != MAP_FAILED) munmap(src, len);
  }
  constexpr uint64_t kLen = 32ull << 20;  // 32 MiB sparse anonymous region
  const long hpage_raw = sysconf(_SC_PAGESIZE);
  const size_t hpage = hpage_raw > 0 ? static_cast<size_t>(hpage_raw) : 4096u;

  void* src_p = mmap(nullptr, kLen, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  void* dst_p = mmap(nullptr, kLen, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  check(src_p != MAP_FAILED && dst_p != MAP_FAILED, "reserve 32 MiB source and destination ranges");
  if (src_p == MAP_FAILED || dst_p == MAP_FAILED) return 1;

#ifdef MADV_NOHUGEPAGE
  (void)madvise(src_p, kLen, MADV_NOHUGEPAGE);
#endif

  const uint64_t src = reinterpret_cast<uint64_t>(src_p);
  const uint64_t dst = reinterpret_cast<uint64_t>(dst_p);

  // Touch only 3 scattered pages out of 32 MiB.
  auto* b_src = static_cast<volatile uint8_t*>(src_p);
  b_src[0] = 0x5A;
  b_src[16 * vm::kPage + 123] = 0xC3;
  b_src[kLen - 7] = 0xE7;

  const bool pm_ok = has_pagemap(src_p, hpage);
  const size_t before_res = count_resident(src_p, kLen, hpage);

  check(vm::make_shareable(src, kLen, PROT_READ | PROT_WRITE), "make_shareable succeeds on 32 MiB sparse mapping");
  check(vm::share_at(src, kLen, dst), "share_at remaps shared memfd to alias");

  if (pm_ok) {
    const size_t after_res = count_resident(src_p, kLen, hpage);
    // Allow generous headroom above initial touched footprint while rejecting full 32 MiB population.
    check(after_res <= before_res + 64 && after_res < (kLen / hpage) / 4,
          "untouched holes stay sparse after make_shareable");
  }

  auto* b_dst = static_cast<volatile uint8_t*>(dst_p);
  check(b_dst[0] == 0x5A && b_dst[16 * vm::kPage + 123] == 0xC3 && b_dst[kLen - 7] == 0xE7 &&
            b_dst[8 * vm::kPage] == 0,
        "populated bytes and untouched zero holes match in alias");

  // Writes to both populated pages and previously untouched sparse holes propagate both ways.
  b_src[16 * vm::kPage + 123] = 0x19;
  b_dst[64 * vm::kPage + 9] = 0x8D;
  check(b_dst[16 * vm::kPage + 123] == 0x19 && b_src[64 * vm::kPage + 9] == 0x8D,
        "writes to populated and sparse pages are shared across both mappings");

  munmap(dst_p, kLen);
  munmap(src_p, kLen);

  // Concurrent same-source remaps: 4 threads simultaneously call make_shareable + share_at on the
  // same private anonymous range (simulating threads that classified the mapping before taking
  // g_share_lock). Even though the winning make_shareable replaces the source with a freshly
  // mapped shared memfd whose PTEs are not yet faulted in, losing threads must reuse the shared
  // mapping without wiping its contents.
  {
    constexpr int kThreads = 4;
    constexpr int kRounds = 40;
    constexpr uint64_t kRaceLen = 8 * vm::kPage;
    bool race_ok = true;

    for (int round = 0; round < kRounds && race_ok; ++round) {
      void* rsrc_p = mmap(nullptr, kRaceLen, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
      void* aliases[kThreads] = {};
      for (int t = 0; t < kThreads; ++t)
        aliases[t] = mmap(nullptr, kRaceLen, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
      if (rsrc_p == MAP_FAILED) {
        race_ok = false;
        break;
      }
      auto* rs = static_cast<volatile uint8_t*>(rsrc_p);
      rs[0] = 0xA1;
      rs[3 * vm::kPage + 17] = 0xB2;
      rs[7 * vm::kPage + 99] = 0xC4;

      struct Arg {
        pthread_barrier_t* bar;
        uint64_t src;
        uint64_t dst;
        uint64_t len;
        std::atomic<int>* bad;
      };
      pthread_barrier_t bar;
      pthread_barrier_init(&bar, nullptr, kThreads);
      std::atomic<int> bad{0};
      pthread_t th[kThreads];
      Arg args[kThreads];
      for (int t = 0; t < kThreads; ++t) {
        args[t] = {&bar, reinterpret_cast<uint64_t>(rsrc_p), reinterpret_cast<uint64_t>(aliases[t]), kRaceLen, &bad};
        pthread_create(
            &th[t], nullptr,
            +[](void* p) -> void* {
              auto* a = static_cast<Arg*>(p);
              pthread_barrier_wait(a->bar);
              if (!vm::make_shareable(a->src, a->len, PROT_READ | PROT_WRITE) ||
                  !vm::share_at(a->src, a->len, a->dst)) {
                a->bad->fetch_add(1);
              }
              return nullptr;
            },
            &args[t]);
      }
      for (int t = 0; t < kThreads; ++t) pthread_join(th[t], nullptr);
      pthread_barrier_destroy(&bar);

      if (bad.load() != 0 || rs[0] != 0xA1 || rs[3 * vm::kPage + 17] != 0xB2 || rs[7 * vm::kPage + 99] != 0xC4)
        race_ok = false;

      // Verify all 4 aliases share the exact same underlying memfd (a write to source reaches all 4).
      rs[5 * vm::kPage + 5] = 0x77;
      for (int t = 0; t < kThreads && race_ok; ++t) {
        auto* ad = static_cast<volatile uint8_t*>(aliases[t]);
        if (ad[0] != 0xA1 || ad[3 * vm::kPage + 17] != 0xB2 || ad[7 * vm::kPage + 99] != 0xC4 ||
            ad[5 * vm::kPage + 5] != 0x77)
          race_ok = false;
      }

      for (int t = 0; t < kThreads; ++t)
        if (aliases[t] != MAP_FAILED) munmap(aliases[t], kRaceLen);
      munmap(rsrc_p, kRaceLen);
    }
    check(race_ok, "concurrent make_shareable preserves bytes and shared backing");
  }

  // vm::map_anon / vm::allocate / vm::protect / vm::deallocate bounds & leak guards.
  {
    uint64_t addr = 0;
    check(vm::map_anon(&addr, vm::kPage, UINT64_MAX, 1 /* VM_FLAGS_ANYWHERE */, PROT_READ | PROT_WRITE) == 3,
          "map_anon with mask=UINT64_MAX returns KERN_NO_SPACE without overflow or SIGFPE");
    check(vm::map_anon(&addr, UINT64_MAX, 0, 1, PROT_READ | PROT_WRITE) == 4,
          "map_anon with size=UINT64_MAX returns KERN_INVALID_ARGUMENT");

    const uint64_t zero_a = vm::allocate(vm::kPage, vm::kAllocHint, 0);
    check(zero_a != 0 && (zero_a & (vm::kPage - 1)) == 0,
          "allocate align=0 safely defaults to kPage alignment");
    if (zero_a) vm::mark(zero_a, vm::kPage, false);

    const uint64_t bad_nonpow2 = vm::allocate(vm::kPage, vm::kAllocHint, vm::kPage * 3);
    check(bad_nonpow2 == 0, "allocate with non-power-of-two align refuses safely");
    if (bad_nonpow2) vm::mark(bad_nonpow2, vm::kPage, false);

    constexpr uint64_t kHugeAlign = 8ull << 30;  // 8 GiB > kGuestLo (4 GiB)
    const uint64_t aligned = vm::allocate(vm::kPage, vm::kAllocHint, kHugeAlign);
    check(aligned != 0 && (aligned & (kHugeAlign - 1)) == 0,
          "allocate aligns absolute guest address rather than offset from kGuestLo");
    if (aligned) vm::mark(aligned, vm::kPage, false);

    const uint64_t hi_hint = vm::allocate(vm::kPage, UINT64_MAX, vm::kPage);
    check(hi_hint != 0, "allocate handles hint=UINT64_MAX without wrap");
    if (hi_hint) vm::mark(hi_hint, vm::kPage, false);

    // Trigger MAP_FAILED deterministically via RLIMIT_AS in a forked child without leaving leaks.
    bool mmap_rollback_ok = false;
    pid_t pid = fork();
    if (pid == 0) {
      bool ok = false;
      rlimit lim{};
      if (getrlimit(RLIMIT_AS, &lim) == 0) {
        rlimit tight{1024 * 1024, lim.rlim_max};
        if (setrlimit(RLIMIT_AS, &tight) == 0) {
          const uint64_t before_bytes = vm::mapped_bytes();
          uint64_t fail_addr = 0;
          const int kr = vm::map_anon(&fail_addr, vm::kPage, 0, 1 /* VM_FLAGS_ANYWHERE */,
                                      PROT_READ | PROT_WRITE);
          ok = (kr == 3) && (vm::mapped_bytes() == before_bytes) &&
               vm::is_free(vm::kAllocHint, vm::kPage);
        }
      }
      _exit(ok ? 0 : 1);
    } else if (pid > 0) {
      int st = 0;
      if (waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0)
        mmap_rollback_ok = true;
    }
    check(mmap_rollback_ok, "map_anon mmap failure rolls back ANYWHERE bitmap pages");

    // Map a single page inside [kAllocHint, kDefaultRangeEnd) to verify protect/deallocate guards.
    uint64_t page = 0;
    for (int step = 0; step < 256; ++step) {
      uint64_t cand = vm::kAllocHint + static_cast<uint64_t>(step) * vm::kPage;
      void* mp = mmap(reinterpret_cast<void*>(cand), vm::kPage, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
      if (mp == reinterpret_cast<void*>(cand)) {
        page = cand;
        break;
      }
      if (mp != MAP_FAILED) munmap(mp, vm::kPage);
    }
    if (page) {
      // A fixed address need only clear the masked bits. A sparse high bit
      // need not imply a power-of-two alignment larger than the guest range.
      uint64_t fixed = page;
      check(vm::map_anon(&fixed, vm::kPage, 1ull << 36, 0, PROT_READ | PROT_WRITE) == 0 && fixed == page,
            "fixed map accepts a sparse high mask independent of allocator alignment");
      check(vm::map_anon(&fixed, vm::kPage, page & -page, 0x4000, PROT_READ | PROT_WRITE) == 1,
            "fixed overwrite rejects an address with a masked bit set");
      check(vm::protect(page + 4, 0, PROT_NONE) == 0,
            "zero-size protect at unaligned address is a no-op");
      auto* p = reinterpret_cast<volatile uint8_t*>(page);
      p[0] = 0x55;
      check(p[0] == 0x55, "zero-size protect leaves existing page protection intact");
      check(vm::protect(page, UINT64_MAX, PROT_READ) == 1,
            "overflowing protect size returns KERN_INVALID_ADDRESS");

      vm::mark(page, vm::kPage, true);
      check(vm::deallocate(page + 4, 0) == 0 && !vm::is_free(page, vm::kPage) && p[0] == 0x55,
            "zero-size deallocate at unaligned address does not unmap page");
      check(vm::deallocate(page, UINT64_MAX) == 0 && !vm::is_free(page, vm::kPage) && p[0] == 0x55,
            "overflowing deallocate size does not unmap page");
      vm::mark(page, vm::kPage, false);
      munmap(reinterpret_cast<void*>(page), vm::kPage);
    } else {
      check(false, "reserve test guest page for zero-size protect/deallocate");
    }

    // Verify XNU heap-tag classification (tags 1 and 11 stay in the default range)
    // and default-range wrap into [kGuestLo, kAllocHint) before spilling above kDefaultRangeEnd.
    check(!vm::is_heap_tag(1) && !vm::is_heap_tag(11) && vm::is_heap_tag(2),
          "VM_MEMORY_MALLOC (1) and VM_MEMORY_MALLOC_NANO (11) stay out of heap range");
    vm::mark(vm::kAllocHint, vm::kDefaultRangeEnd - vm::kAllocHint, true);
    uint64_t wrapped = vm::allocate(vm::kPage, vm::kAllocHint, vm::kPage);
    check(wrapped >= vm::kGuestLo && wrapped < vm::kAllocHint,
          "default-range allocate wraps into [kGuestLo, kAllocHint) before kDefaultRangeEnd+");
    if (wrapped) vm::mark(wrapped, vm::kPage, false);
    vm::mark(vm::kAllocHint, vm::kDefaultRangeEnd - vm::kAllocHint, false);

    // A large reservation without a heap tag, asked for at an address beyond the guest range
    // (Electron's V8: 16 GiB at 1 TiB), stays out of the heap range, which malloc's next
    // heap-tagged vm_allocate still finds room in.
    // Below the heap range, the app's own mappings leave no 16 GiB free: take every free GiB.
    constexpr uint64_t kGiB = 1ull << 30, kCage = 16 * kGiB;
    std::vector<uint64_t> taken;
    for (uint64_t a = vm::kGuestLo; a < vm::kHeapRangeLo; a += kGiB)
      if (vm::is_free(a, kGiB)) {
        vm::mark(a, kGiB, true);
        taken.push_back(a);
      }
    const uint64_t cage = vm::allocate(kCage, 0x10000000000ull, vm::kPage);
    for (uint64_t a : taken) vm::mark(a, kGiB, false);
    check(cage != 0 && (cage + kCage <= vm::kHeapRangeLo || cage >= vm::kHeapRangeHi),
          "a large untagged reservation is placed outside the heap range");
    uint64_t heap_addr = 0;
    check(vm::map_anon(&heap_addr, 0x970000, 0, 1 | (43u << 24) /* ANYWHERE, VM_MEMORY_... heap */,
                       PROT_READ | PROT_WRITE) == 0 &&
              heap_addr >= vm::kHeapRangeLo && heap_addr + 0x970000 <= vm::kHeapRangeHi,
          "a heap-tagged allocation after it lands in the heap range");
    if (heap_addr) {
      vm::deallocate(heap_addr, 0x970000);
      // This fixture has no whole-guest reservation yet; don't leave a
      // PROT_NONE VMA that the fresh macOS child cannot reserve over.
      munmap(reinterpret_cast<void*>(heap_addr), vm::round_up(0x970000));
    }
    // A heap-tagged request with its own hint inside the heap range (not its base) is a heap
    // request all the same: it is placed there, not refused for having spilled out.
    uint64_t hinted = vm::kHeapRangeLo + 64 * vm::kPage;
    while (!vm::is_free(hinted, 0x970000) && hinted + 0x970000 < vm::kHeapRangeHi) hinted += 0x1000000;
    const uint64_t hint = hinted;
    check(vm::map_anon(&hinted, 0x970000, 0, 1 | (43u << 24), PROT_READ | PROT_WRITE) == 0 &&
              hinted >= vm::kHeapRangeLo && hinted + 0x970000 <= vm::kHeapRangeHi,
          "a heap-tagged allocation hinted inside the heap range lands there");
    if (hinted != hint && hinted) printf("  (hinted %#llx, placed %#llx)\n", (unsigned long long)hint, (unsigned long long)hinted);
    if (hinted) {
      vm::deallocate(hinted, 0x970000);
      munmap(reinterpret_cast<void*>(hinted), vm::round_up(0x970000));
    }
    if (cage) vm::mark(cage, kCage, false);

    // Non-heap iOS map_anon keeps the kDefaultRangeEnd cap and rejects 16 GiB.
    {
      uint64_t ios_cage = 0;
      check(vm::map_anon(&ios_cage, 16ull << 30, 0, 1 /*ANYWHERE*/, PROT_NONE) == 3,
            "iOS non-heap map_anon keeps 16 GiB cap (KERN_NO_SPACE)");
    }

    // On macOS (192 GiB guest VA), non-heap map_anon uses [kHeapRangeHi, kGuestHiMac) for large
    // or overflow allocations while never invading [kDefaultRangeEnd, kHeapRangeHi).
    bool mac_ok = false;
    pid_t mac_pid = fork();
    if (mac_pid == 0) {
      // vm::deallocate keeps PROT_NONE reservations. Drop the two inherited
      // iOS test mappings before reserving a fresh macOS guest range.
      for (uint64_t addr : {heap_addr, hinted})
        if (addr && munmap(reinterpret_cast<void*>(addr), 0x970000)) _exit(1);
      identity::g_mac = true;
      vm::reserve_all();
      bool ok = vm::guest_hi() == vm::kGuestHiMac;

      uint64_t mac_cage = 0x10000000000ull;  // hint above guest_hi
      const int kr1 = vm::map_anon(&mac_cage, 16 * kGiB, 0, 1 /*ANYWHERE*/, PROT_NONE);
      ok = ok && kr1 == 0 && mac_cage >= vm::kHeapRangeHi && mac_cage + 16 * kGiB <= vm::kGuestHiMac &&
           !(mac_cage < vm::kNestingEnd && mac_cage + 16 * kGiB > vm::kNestingStart);
      if (kr1 == 0) vm::deallocate(mac_cage, 16 * kGiB);

      uint64_t aligned4g = 0;
      const uint64_t mask4g = (4 * kGiB) - 1;
      const int kr2 = vm::map_anon(&aligned4g, 4 * kGiB, mask4g, 1 /*ANYWHERE*/, PROT_NONE);
      const bool aligned4g_in_default =
          aligned4g >= vm::kGuestLo && aligned4g + 4 * kGiB <= vm::kDefaultRangeEnd;
      const bool aligned4g_in_mac_hi =
          aligned4g >= vm::kHeapRangeHi && aligned4g + 4 * kGiB <= vm::kGuestHiMac;
      ok = ok && kr2 == 0 && (aligned4g & mask4g) == 0 && (aligned4g_in_default || aligned4g_in_mac_hi);
      uint64_t aligned4g_hi = vm::kHeapRangeHi;
      const int kr2b = vm::map_anon(&aligned4g_hi, 4 * kGiB, mask4g, 1 /*ANYWHERE*/, PROT_NONE);
      ok = ok && kr2b == 0 && (aligned4g_hi & mask4g) == 0 && aligned4g_hi >= vm::kHeapRangeHi &&
           aligned4g_hi + 4 * kGiB <= vm::kGuestHiMac;
      if (kr2b == 0) vm::deallocate(aligned4g_hi, 4 * kGiB);
      if (kr2 == 0) vm::deallocate(aligned4g, 4 * kGiB);

      // Fill [kGuestLo, kDefaultRangeEnd): small non-heap spills above kHeapRangeHi (skipping
      // [kDefaultRangeEnd, kHeapRangeHi)), while heap-tagged stays in [kHeapRangeLo, kHeapRangeHi).
      vm::mark(vm::kGuestLo, vm::kDefaultRangeEnd - vm::kGuestLo, true);
      uint64_t spill = 0;
      const int kr3 = vm::map_anon(&spill, vm::kPage, 0, 1 /*ANYWHERE*/, PROT_READ | PROT_WRITE);
      ok = ok && kr3 == 0 && spill >= vm::kHeapRangeHi && spill + vm::kPage <= vm::kGuestHiMac;
      if (kr3 == 0) vm::deallocate(spill, vm::kPage);

      uint64_t heap_a = 0;
      const int kr4 = vm::map_anon(&heap_a, vm::kPage, 0, 1 | (43u << 24), PROT_READ | PROT_WRITE);
      ok = ok && kr4 == 0 && heap_a >= vm::kHeapRangeLo && heap_a + vm::kPage <= vm::kHeapRangeHi;
      if (kr4 == 0) vm::deallocate(heap_a, vm::kPage);
      vm::mark(vm::kGuestLo, vm::kDefaultRangeEnd - vm::kGuestLo, false);
      if (!ok) {
        fprintf(stderr,
                "mac_child: guest_hi=%#llx kr1=%d cage=%#llx kr2=%d aligned4g=%#llx kr3=%d spill=%#llx kr4=%d heap_a=%#llx\n",
                (unsigned long long)vm::guest_hi(), kr1, (unsigned long long)mac_cage, kr2,
                (unsigned long long)aligned4g, kr3, (unsigned long long)spill, kr4,
                (unsigned long long)heap_a);
      }

      _exit(ok ? 0 : 1);
    } else if (mac_pid > 0) {
      int st = 0;
      if (waitpid(mac_pid, &st, 0) == mac_pid && WIFEXITED(st) && WEXITSTATUS(st) == 0)
        mac_ok = true;
    }
    check(mac_ok, "macOS non-heap map_anon uses [kHeapRangeHi, kGuestHiMac) and skips heap/remote range");
  }

  printf("shareabletest: %s\n", g_fails ? "FAILED" : "all ok");
  return g_fails ? 1 : 0;
}
