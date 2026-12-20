// SPDX-License-Identifier: GPL-3.0-or-later
#if defined(__linux__)

#include "pal/pal.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace idroid::pal {
namespace {

uintptr_t g_guest_base = 0;
FaultCallback g_fault_cb = nullptr;

}  // namespace

uintptr_t guest_base() { return g_guest_base; }
void set_guest_base(uintptr_t base) { g_guest_base = base; }

uint64_t monotonic_raw_ns() {
  struct timespec ts{};
  clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
  return static_cast<uint64_t>(ts.tv_sec) * 1000000000ull + static_cast<uint64_t>(ts.tv_nsec);
}

uint64_t virtual_counter_hz() {
#if defined(__aarch64__)
  uint64_t f = 0;
  asm volatile("mrs %0, cntfrq_el0" : "=r"(f));
  return f;
#else
  return 24000000ull;  // Matches Apple A15 / iDroid commpage::kFrequency & cpu/src/host/counter.zig
#endif
}

uint64_t virtual_counter() {
#if defined(__aarch64__)
  uint64_t v = 0;
  asm volatile("isb; mrs %0, cntvct_el0" : "=r"(v));
  return v;
#else
  // 24 MHz = 3 / 125 ticks per nanosecond (exact match with cpu/src/host/counter.zig).
  return static_cast<uint64_t>((static_cast<__uint128_t>(monotonic_raw_ns()) * 3ull) / 125ull);
#endif
}

void init_host() {}

void* shm_map_arena(size_t arena_size, bool create) {
  (void)create;
  int fd = static_cast<int>(syscall(SYS_memfd_create, "ikernel-shared", 1 /*MFD_CLOEXEC*/));
  if (fd < 0 || ftruncate(fd, static_cast<off_t>(arena_size)) != 0) {
    if (fd >= 0) close(fd);
    return nullptr;
  }
  void* p = mmap(nullptr, arena_size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_NORESERVE, fd, 0);
  close(fd);
  return p == MAP_FAILED ? nullptr : p;
}

bool shm_ensure_committed(void*, size_t) { return true; }

bool thread_alive(uint32_t tid) {
  char path[40], buf[256];
  snprintf(path, sizeof path, "/proc/%u/stat", tid);
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return errno != ENOENT && errno != ESRCH;
  ssize_t n = read(fd, buf, sizeof buf - 1);
  close(fd);
  if (n <= 0) return false;
  buf[n] = 0;
  const char* paren = strrchr(buf, ')');
  return !(paren && paren[1] == ' ' && (paren[2] == 'Z' || paren[2] == 'X'));
}

bool reserve_guest_arena(uint64_t guest_lo, uint64_t guest_hi) {
  void* p = mmap(reinterpret_cast<void*>(guest_lo), guest_hi - guest_lo, PROT_NONE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE | MAP_NORESERVE, -1, 0);
  if (p == MAP_FAILED) return false;
  g_guest_base = 0;
  return true;
}

void register_cpu_fault_callback(FaultCallback cb) { g_fault_cb = cb; }

// Internal Linux bridge invoked by kernel/signals.cpp on SIGSEGV/SIGBUS.
bool dispatch_linux_cpu_fault(uint64_t rip, uint64_t host_fault_addr, bool is_write,
                              uint64_t* out_recovery_rip, uint64_t* out_recovery_rax) {
  return g_fault_cb ? g_fault_cb(rip, host_fault_addr, is_write, out_recovery_rip, out_recovery_rax)
                    : false;
}

}  // namespace idroid::pal

#endif  // __linux__
