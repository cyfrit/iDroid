// SPDX-License-Identifier: GPL-3.0-or-later
#if defined(_WIN32)

#define IDROID_WIN_PAL_IMPL 1
#include "pal/pal.h"
#include "pal/windows/win_fd.h"
#include "pal/windows/win_shm.h"
#include "pal/windows/win_vm.h"
#include "memobj.h"
#include "battery.h"
#include "vm.h"

#include <windows.h>
#include <mmsystem.h>
#include <cstdio>
#include <cstdlib>

// Also handle fault-contained idroid_guest_store32 / idroid_guest_cas32 probes from arch_x86_64.S.
extern "C" char idroid_guest_word_fault_lo[];
extern "C" char idroid_guest_word_fault_hi[];
extern "C" char idroid_guest_word_recover[];

namespace idroid::pal {
namespace {

uintptr_t g_guest_base = 0;
FaultCallback g_fault_cb = nullptr;
PVOID g_veh_handle = nullptr;

LONG WINAPI vectored_fault_handler(PEXCEPTION_POINTERS ep) {
  if (!ep || !ep->ExceptionRecord || !ep->ContextRecord) {
    return EXCEPTION_CONTINUE_SEARCH;
  }
  const DWORD code = ep->ExceptionRecord->ExceptionCode;
  if (code != EXCEPTION_ACCESS_VIOLATION && code != EXCEPTION_IN_PAGE_ERROR) {
    return EXCEPTION_CONTINUE_SEARCH;
  }
  const uint64_t rip = ep->ContextRecord->Rip;

  // 1. Check ikernel guest word store/CAS fault probes (arch_x86_64.S).
  const uint64_t probe_lo = reinterpret_cast<uint64_t>(idroid_guest_word_fault_lo);
  const uint64_t probe_hi = reinterpret_cast<uint64_t>(idroid_guest_word_fault_hi);
  if (rip >= probe_lo && rip < probe_hi) {
    ep->ContextRecord->Rip = reinterpret_cast<uint64_t>(idroid_guest_word_recover);
    return EXCEPTION_CONTINUE_EXECUTION;
  }

  // 2. Handle guest CoW snapshot write faults, lazy remote mappings, and make_shareable holds.
  const bool is_write = ep->ExceptionRecord->NumberParameters >= 1 &&
                        ep->ExceptionRecord->ExceptionInformation[0] == 1;
  const uint64_t fault_addr =
      ep->ExceptionRecord->NumberParameters >= 2
          ? static_cast<uint64_t>(ep->ExceptionRecord->ExceptionInformation[1])
          : 0;
  if (fault_addr != 0) {
    if (idroid::win::shm_try_commit_fault(fault_addr)) return EXCEPTION_CONTINUE_EXECUTION;
    if (is_write && idroid::win::vm_vfork_cow_on_write_fault(fault_addr))
      return EXCEPTION_CONTINUE_EXECUTION;
    if (idroid::win::vm_try_lazy_fault(fault_addr, is_write)) return EXCEPTION_CONTINUE_EXECUTION;
    if (idroid::vm::write_held(fault_addr)) return EXCEPTION_CONTINUE_EXECUTION;
    if (idroid::memobj::on_remote_fault(fault_addr)) return EXCEPTION_CONTINUE_EXECUTION;
    if (is_write && idroid::memobj::on_write_fault(fault_addr)) return EXCEPTION_CONTINUE_EXECUTION;
  }

  // A second thread can finish replacing a guest view between the CPU
  // taking a fault and this handler running. Restart only the faulting
  // native instruction, never the entire guest operation (which may
  // include a preceding store). Do not retry I/O or execute failures.
  if (code == EXCEPTION_ACCESS_VIOLATION && ep->ExceptionRecord->NumberParameters >= 2 &&
      ep->ExceptionRecord->ExceptionInformation[0] <= 1 && vm::range_in_guest(fault_addr, 1)) {
    static thread_local uint64_t retry_rip = 0, retry_addr = 0;
    MEMORY_BASIC_INFORMATION info{};
    if ((rip != retry_rip || fault_addr != retry_addr) &&
        VirtualQuery(reinterpret_cast<void*>(fault_addr), &info, sizeof info) &&
        info.State == MEM_COMMIT && (info.Protect == PAGE_READWRITE ||
          info.Protect == PAGE_WRITECOPY || (!is_write && info.Protect == PAGE_READONLY))) {
      retry_rip = rip;
      retry_addr = fault_addr;
      return EXCEPTION_CONTINUE_EXECUTION;
    }
    retry_rip = retry_addr = 0;
  }

  // 3. Check CPU engine JIT / direct-memory interpreter probes.
  if (!g_fault_cb) return EXCEPTION_CONTINUE_SEARCH;
  uint64_t rec_rip = 0;
  uint64_t rec_rax = 0;
  if (g_fault_cb(rip, fault_addr, is_write, &rec_rip, &rec_rax)) {
    ep->ContextRecord->Rip = rec_rip;
    if (rec_rax != 0) ep->ContextRecord->Rax = rec_rax;
    return EXCEPTION_CONTINUE_EXECUTION;
  }
  HMODULE self = GetModuleHandleW(nullptr);
  uintptr_t base = reinterpret_cast<uintptr_t>(self);
  fprintf(stderr,
          "ikernel: unhandled Win32 exception 0x%lx rip=0x%llx (img+0x%llx) addr=0x%llx write=%d rbp=0x%llx rsp=0x%llx\n",
          static_cast<unsigned long>(code), static_cast<unsigned long long>(rip),
          static_cast<unsigned long long>(rip >= base ? rip - base : 0),
          static_cast<unsigned long long>(fault_addr), is_write ? 1 : 0,
          static_cast<unsigned long long>(ep->ContextRecord->Rbp),
          static_cast<unsigned long long>(ep->ContextRecord->Rsp));
  uint64_t fp = ep->ContextRecord->Rbp;
  for (int f = 0; f < 6 && fp && (fp & 7) == 0; ++f) {
    uint64_t next_fp = 0, ret_ip = 0;
    SIZE_T got = 0;
    if (!ReadProcessMemory(GetCurrentProcess(), reinterpret_cast<void*>(fp), &next_fp, 8, &got) ||
        !ReadProcessMemory(GetCurrentProcess(), reinterpret_cast<void*>(fp + 8), &ret_ip, 8, &got))
      break;
    fprintf(stderr, "  host frame %d: 0x%llx (img+0x%llx)\n", f,
            static_cast<unsigned long long>(ret_ip),
            static_cast<unsigned long long>(ret_ip >= base ? ret_ip - base : 0));
    if (next_fp <= fp) break;
    fp = next_fp;
  }
  fflush(stderr);
  return EXCEPTION_CONTINUE_SEARCH;
}

}  // namespace

void init_host() {
  static bool timer_init = false;
  if (!timer_init) {
    timer_init = true;
    timeBeginPeriod(1);
    std::atexit([] { timeEndPeriod(1); });
  }
  win::fd_init();
  if (!g_veh_handle) {
    g_veh_handle = AddVectoredExceptionHandler(1, vectored_fault_handler);
  }
}

uintptr_t guest_base() { return g_guest_base; }
void set_guest_base(uintptr_t base) { g_guest_base = base; }

uint64_t monotonic_raw_ns() {
  static LARGE_INTEGER freq = [] {
    LARGE_INTEGER f{};
    QueryPerformanceFrequency(&f);
    return f;
  }();
  LARGE_INTEGER now{};
  QueryPerformanceCounter(&now);
  if (now.QuadPart <= 0 || freq.QuadPart <= 0) return 0;
  return static_cast<uint64_t>((static_cast<unsigned __int128>(now.QuadPart) * 1000000000ull) /
                               static_cast<uint64_t>(freq.QuadPart));
}

uint64_t virtual_counter_hz() { return 24000000ull; }

uint64_t virtual_counter() {
  return static_cast<uint64_t>((static_cast<unsigned __int128>(monotonic_raw_ns()) * 3ull) /
                               125ull);
}

void* shm_map_arena(size_t arena_size, bool create) {
  return win::shm_map_arena(arena_size, create);
}

bool shm_ensure_committed(void* addr, size_t len) {
  return win::shm_ensure_committed(addr, len);
}

bool thread_alive(uint32_t tid) { return win::shm_thread_alive(tid); }

bool reserve_guest_arena(uint64_t guest_lo, uint64_t guest_hi) {
  return win::vm_reserve_arena(guest_lo, guest_hi, &g_guest_base);
}

void register_cpu_fault_callback(FaultCallback cb) {
  g_fault_cb = cb;
  if (cb && !g_veh_handle) {
    g_veh_handle = AddVectoredExceptionHandler(1, vectored_fault_handler);
  }
}

}  // namespace idroid::pal

namespace idroid::battery {
void refresh_windows_power() {
  // A supplied panel provider owns the reading when enabled.
  if (enabled()) return;
  SYSTEM_POWER_STATUS status{};
  if (!GetSystemPowerStatus(&status) || status.BatteryFlag == 255 ||
      status.BatteryLifePercent > 100 || status.ACLineStatus > 1) return;
  Report r{};
  r.percent = status.BatteryLifePercent;
  r.present = (status.BatteryFlag & 128) == 0;
  r.plugged = status.ACLineStatus == 1;
  r.status = (status.BatteryFlag & 8) ? kStatusCharging :
      (r.percent == 100 ? kStatusFull : (r.plugged ? 4 : 3));
  r.charge = r.cycles = -1;
  Report previous{};
  int64_t capacity = 0;
  if (current(&previous, &capacity) && previous.percent == r.percent &&
      previous.plugged == r.plugged && previous.status == r.status &&
      previous.present == r.present) return;
  report(r);
}
}  // namespace idroid::battery

#endif  // _WIN32
