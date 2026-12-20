// SPDX-License-Identifier: GPL-3.0-or-later

// The commpages: the read-write one at 0xFFFFFC000 and the read-only one at 0xFFFFF4000
// (layout version 1). Offsets from xnu osfmk/arm/cpu_capabilities.h.
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <unistd.h>

#include <atomic>
#include <cstring>
#include <ctime>
#include <initializer_list>

#include "arch/arch.h"
#include "commpage.h"
#include "cpu_topo.h"
#include "log.h"
#include "pal/pal.h"
#include "signals.h"
#include "quiescent.h"
#include "vm.h"

extern "C" __attribute__((visibility("hidden"))) uint64_t g_fast_time_boot_cnt = 0;
extern "C" __attribute__((visibility("hidden"))) uint64_t g_fast_time_mul_int = 0;
extern "C" __attribute__((visibility("hidden"))) uint64_t g_fast_time_mul_frac = 0;
extern "C" __attribute__((visibility("hidden"))) uint32_t g_fast_time_mode = 0;

namespace idroid::commpage {
namespace {

template <typename T>
void put(uint8_t* page, uint32_t off, T v) {
  memcpy(page + off, &v, sizeof v);
}

uint64_t cntvct() { return pal::virtual_counter(); }

const uint64_t host_rate = host_frequency();
#if defined(_WIN32)
// CreateProcess starts a new C++ runtime. Inherit launchd's counter origin
// before starting any guest threads so Mach deadlines survive IPC.
uint64_t boot_counter = cntvct();
#else
const uint64_t boot_counter = cntvct();
#endif

// _COMM_PAGE_CPU_QUIESCENT_COUNTER: how many times every CPU has been through the kernel.
// dispatch_once and os_once keep its value in a token whose work is done, and a later call
// turns the token into ~0, "done for everybody", once the counter has moved by four: no CPU
// can then still hold something it read before the work. Code that reads tokens itself takes
// any other value for "not done yet", so the counter has to move.
//
// Here it moves on guest traps, by one, each step at least 4 ms after the one before (quiescent.h).
// Four steps take at least 12 ms: longer than the slowest scheduler tick (10 ms, HZ=100). That each
// CPU that ran the process has been in the host's kernel by then is a rule of thumb, not a proof:
// a kernel with full dynticks may leave a CPU alone that has one thread to run.
constexpr uint32_t kQuiescentCounter = 0x180;

// The read-write commpage as ikernel sees it: the guest's own mapping is read-only. The pace lies
// behind the page, so that a fork's two sides, which share the page until one of them runs a
// program, share it too.
#if defined(_WIN32)
// Windows MapViewOfFile3 requires 64 KiB alignment. Both guest commpages (0xFFFFF4000 and
// 0xFFFFFC000) sit inside the same 64 KiB block [0xFFFFF0000, 0x1000000000), so back the
// entire 64 KiB block with one shared section and guard the two unused 16 KiB slots.
constexpr uint64_t kWinCommpageBase = 0xFFFFF0000ull;
constexpr size_t kWinCommpageBlock = 0x10000;
constexpr size_t kWinRoOff = vm::kCommpageRo - kWinCommpageBase;
constexpr size_t kWinPaceOff = 0x8000;
constexpr size_t kWinRwOff = vm::kCommpage - kWinCommpageBase;
struct Shared {
  uint8_t guard0[kWinRoOff];
  uint8_t ro_page[vm::kPage];
  quiescent::Pace pace;
  uint8_t pad_pace[vm::kPage - sizeof(quiescent::Pace)];
  uint8_t page[vm::kPage];
};
constexpr size_t kSharedSize = kWinCommpageBlock;
static_assert(offsetof(Shared, ro_page) == kWinRoOff);
static_assert(offsetof(Shared, page) == kWinRwOff);
static_assert(sizeof(Shared) == kSharedSize);
#else
struct Shared {
  uint8_t page[vm::kPage];
  quiescent::Pace pace;
};
constexpr size_t kSharedSize = 2 * vm::kPage;
static_assert(sizeof(Shared) <= kSharedSize);
#endif
// Where it is mapped, for good: a new program's page comes in the old one's place, as a thread of
// the old program may be in the middle of a step.
Shared* g_shared = nullptr;

uint64_t capabilities(int ncpu) { return arch::guest_capabilities(ncpu); }

}  // namespace

#if defined(_WIN32)
uint64_t boot_ticks() { return boot_counter; }
void inherit_boot_ticks(uint64_t ticks) { boot_counter = ticks; }
#endif

uint64_t frequency() { return kFrequency; }

const Scale host_scale = make_scale(host_rate);

uint64_t absolute_time() {
  return kFrequency + scale_ticks(cntvct() - boot_counter, host_scale);
}

void update_fast_time(bool allow) {
  g_fast_time_boot_cnt = boot_counter;
  g_fast_time_mul_int = host_scale.mul_int;
  g_fast_time_mul_frac = host_scale.mul_frac;
  const uint32_t mode = (allow && host_rate > 0) ? 1u : 0u;
  __atomic_store_n(&g_fast_time_mode, mode, __ATOMIC_RELEASE);
}

void quiescent_tick() {
  const auto now = [] { return pal::virtual_counter(); };
  auto& counter = *reinterpret_cast<std::atomic<uint64_t>*>(g_shared->page + kQuiescentCounter);
  quiescent::Claim step;
  if (quiescent::claim(counter, g_shared->pace, now(), host_rate, &step))
    quiescent::publish(counter, g_shared->pace, step, cntvct);
}

void install() {
  const int fd = static_cast<int>(syscall(SYS_memfd_create, "ikernel-commpage", 1 /*MFD_CLOEXEC*/));
#if defined(_WIN32)
  void* shared = fd >= 0 && ftruncate(fd, kSharedSize) == 0
                     ? mmap(nullptr, kSharedSize, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0)
                     : MAP_FAILED;
  if (shared == MAP_FAILED ||
      mmap(reinterpret_cast<void*>(kWinCommpageBase), kWinCommpageBlock, PROT_READ,
           MAP_SHARED | MAP_FIXED, fd, 0) == MAP_FAILED)
    fatal("commpage map failed");
  mprotect(reinterpret_cast<void*>(kWinCommpageBase), vm::kPage, PROT_NONE);
  mprotect(reinterpret_cast<void*>(kWinCommpageBase + kWinPaceOff), vm::kPage, PROT_NONE);
  close(fd);
  for (uint64_t addr : {vm::kCommpage, vm::kCommpageRo}) vm::mark(addr, vm::kPage, true);
  g_shared = static_cast<Shared*>(shared);
  g_shared->pace.store(cntvct() & ~1ull, std::memory_order_relaxed);
  auto* rw = g_shared->page;
  auto* ro = g_shared->ro_page;
#else
  void* shared = fd >= 0 && ftruncate(fd, kSharedSize) == 0
                     ? mmap(g_shared, kSharedSize, PROT_READ | PROT_WRITE, MAP_SHARED | (g_shared ? MAP_FIXED : 0), fd, 0)
                     : MAP_FAILED;
  if (shared == MAP_FAILED ||
      mmap(reinterpret_cast<void*>(vm::kCommpage), vm::kPage, PROT_READ, MAP_SHARED | MAP_FIXED, fd, 0) ==
          MAP_FAILED ||
      mmap(reinterpret_cast<void*>(vm::kCommpageRo), vm::kPage, PROT_READ | PROT_WRITE,
           MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED)
    fatal("commpage map failed");
  close(fd);
  for (uint64_t addr : {vm::kCommpage, vm::kCommpageRo}) vm::mark(addr, vm::kPage, true);
  g_shared = static_cast<Shared*>(shared);
  g_shared->pace.store(cntvct() & ~1ull, std::memory_order_relaxed);
  auto* rw = g_shared->page;
  auto* ro = reinterpret_cast<uint8_t*>(vm::kCommpageRo);
#endif
  int ncpu = static_cast<int>(sysconf(_SC_NPROCESSORS_CONF));
  uint64_t caps = capabilities(ncpu);
  struct sysinfo si;
  sysinfo(&si);
  uint64_t mem = static_cast<uint64_t>(si.totalram) * si.mem_unit;
  const cpu_topo::Info& topo = cpu_topo::info();

  for (uint8_t* p : {rw, ro}) {
    memcpy(p + 0x000, "commpage 64-bit\0", 16);
    put<uint64_t>(p, 0x010, caps);
    put<uint16_t>(p, 0x01E, 3);                        // _COMM_PAGE_THIS_VERSION
    put<uint32_t>(p, 0x020, static_cast<uint32_t>(caps));
    put<uint8_t>(p, 0x022, static_cast<uint8_t>(ncpu));
    put<uint8_t>(p, 0x024, 14);                        // user page shift 32
    put<uint8_t>(p, 0x025, 14);                        // user page shift 64
    put<uint16_t>(p, 0x026, 64);                       // cache line
    put<uint8_t>(p, 0x02F, cpu_topo::cluster_count(topo));  // _COMM_PAGE_CPU_CLUSTERS
    put<uint8_t>(p, 0x034, static_cast<uint8_t>(ncpu));
    put<uint8_t>(p, 0x035, static_cast<uint8_t>(ncpu));
    put<uint8_t>(p, 0x036, static_cast<uint8_t>(ncpu));
    put<uint8_t>(p, 0x037, 14);                        // kernel page shift
    put<uint64_t>(p, 0x038, mem);
    put<uint32_t>(p, 0x080, 0xda33d83d);               // CPUFAMILY_ARM_BLIZZARD_AVALANCHE (A15)
    put<uint32_t>(p, 0x084, 0);                        // dev firmware: no
    cpu_topo::fill_cpu_to_cluster(topo, p + 0x200, 256);  // _COMM_PAGE_CPU_TO_CLUSTER
  }
  // The A15 timebase is also used by Swift when it converts task deadlines to ticks.
  // Only let the guest read the hardware counter directly when its frequency matches.
  const bool direct = host_rate == kFrequency;
  put<uint64_t>(rw, 0x088, direct ? kFrequency - boot_counter : 0);
  put<uint8_t>(rw, 0x090, direct ? 1 : 0);  // USER_TIMEBASE_SPEC or USER_TIMEBASE_NONE
  put<uint8_t>(rw, 0x091, 0);                          // no continuous hw clock
  put<uint64_t>(rw, 0x098, 0);                         // continuous == absolute (no sleep)
  struct timespec now;
  clock_gettime(CLOCK_REALTIME, &now);
  const uint64_t wall_us = static_cast<uint64_t>(now.tv_sec) * 1000000 + now.tv_nsec / 1000;
  put<uint64_t>(rw, 0x0A0, wall_us - absolute_time() / (kFrequency / 1000000));
  put<uint8_t>(rw, 0x0C8, 0);                          // no approximate time
#if !defined(_WIN32)
  mprotect(ro, vm::kPage, PROT_READ);
#endif
#if defined(_WIN32)
  if (memcmp(reinterpret_cast<const void*>(vm::kCommpage), rw, 64) != 0) {
    fprintf(stderr, "ikernel: FATAL commpage 0x%llx != g_shared->page! first8=0x%llx vs 0x%llx\n",
            static_cast<unsigned long long>(vm::kCommpage),
            static_cast<unsigned long long>(*reinterpret_cast<const uint64_t*>(vm::kCommpage)),
            static_cast<unsigned long long>(*reinterpret_cast<const uint64_t*>(rw)));
    fflush(stderr);
  }
#endif
  update_fast_time(!(log_on(Log::kTrap) || log_on(Log::kEnter) || log_on(Log::kCaller)) &&
                   !probes_configured());
  ILOG(kLoad, "commpage caps %#llx ncpu %d mem %llu timebase %llu/%llu, host counter %llu Hz (CNTFRQ_EL0 %llu)",
       (unsigned long long)caps, ncpu, (unsigned long long)mem,
       (unsigned long long)kTimebaseNumer, (unsigned long long)kTimebaseDenom,
       (unsigned long long)host_rate, (unsigned long long)reported_frequency());
}

}  // namespace idroid::commpage
