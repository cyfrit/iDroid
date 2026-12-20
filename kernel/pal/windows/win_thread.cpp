// SPDX-License-Identifier: GPL-3.0-or-later
#if defined(_WIN32)

#define IDROID_WIN_PAL_IMPL 1
#include "win_fd.h"
#include "win_posix_api.h"
#include "win_proc.h"
#include "win_shm.h"
#include "win_vm.h"
#include "pal/pal.h"

#include <bcrypt.h>

#include <atomic>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstring>

namespace {

using namespace idroid::win;

constexpr int64_t kWinToUnixEpoch = 11644473600LL;

// Linux syscall numbers used by ikernel (must match posix_compat/sys/syscall.h)
constexpr long kSysFutex = 202;
constexpr long kSysGettid = 186;
constexpr long kSysMemfdCreate = 319;
constexpr long kSysGetdents64 = 217;
constexpr long kSysRenameat2 = 316;
constexpr long kSysTgkill = 234;
constexpr long kSysTkill = 200;
constexpr long kSysCloseRange = 436;
constexpr long kSysPidfdOpen = 434;
constexpr long kSysPidfdGetfd = 438;

constexpr int kFutexWait = 0;
constexpr int kFutexWake = 1;
constexpr int kFutexPrivateFlag = 128;

}  // namespace

extern "C" {

int idroid_win_getpid(void) { return static_cast<int>(GetCurrentProcessId()); }
int idroid_win_getppid(void) { return 1; }
int idroid_win_gettid(void) { return static_cast<int>(GetCurrentThreadId()); }
uint32_t idroid_win_getuid(void) { return 0; }
uint32_t idroid_win_geteuid(void) { return 0; }
uint32_t idroid_win_getgid(void) { return 0; }
uint32_t idroid_win_getegid(void) { return 0; }

int idroid_win_fork(void) {
  errno = ENOSYS;
  return -1;
}

int idroid_win_waitpid(int pid, int* status, int options) {
  return win_waitpid(pid, status, options);
}

int idroid_win_kill(int pid, int sig) { return win_kill(pid, sig); }

int idroid_win_pause(void) {
  Sleep(INFINITE);
  errno = EINTR;
  return -1;
}

unsigned int idroid_win_sleep(unsigned int seconds) {
  Sleep(seconds * 1000u);
  return 0;
}

int idroid_win_usleep(unsigned int usec) {
  DWORD ms = (usec + 999u) / 1000u;
  Sleep(ms);
  return 0;
}

int idroid_win_clock_gettime(int clk_id, struct timespec* tp) {
  if (!tp) { errno = EFAULT; return -1; }
  // CLOCK_REALTIME = 0, CLOCK_MONOTONIC = 1, CLOCK_MONOTONIC_RAW = 4, CLOCK_BOOTTIME = 7
  if (clk_id == 0 || clk_id == 5 /*CLOCK_REALTIME_COARSE*/) {
    FILETIME ft{};
    GetSystemTimePreciseAsFileTime(&ft);
    ULARGE_INTEGER uli;
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    int64_t ticks = static_cast<int64_t>(uli.QuadPart);
    tp->tv_sec = static_cast<time_t>(ticks / 10000000LL - kWinToUnixEpoch);
    tp->tv_nsec = static_cast<long>((ticks % 10000000LL) * 100LL);
    return 0;
  }
  uint64_t ns = idroid::pal::monotonic_raw_ns();
  tp->tv_sec = static_cast<time_t>(ns / 1000000000ull);
  tp->tv_nsec = static_cast<long>(ns % 1000000000ull);
  return 0;
}

int idroid_win_nanosleep(const struct timespec* req, struct timespec* rem) {
  if (!req) { errno = EFAULT; return -1; }
  if (rem) { rem->tv_sec = 0; rem->tv_nsec = 0; }
  if (req->tv_sec < 0 || (req->tv_sec == 0 && req->tv_nsec <= 0)) return 0;
  uint64_t ns = (req->tv_sec >= 9000000000LL)
                    ? 9000000000000000000ULL
                    : static_cast<uint64_t>(req->tv_sec) * 1000000000ULL +
                          static_cast<uint64_t>(req->tv_nsec > 0 ? req->tv_nsec : 0);
  uint64_t ms64 = (ns + 999999ULL) / 1000000ULL;
  DWORD ms = ms64 > 0x7FFFFFFFULL ? 0x7FFFFFFFu : static_cast<DWORD>(ms64);
  Sleep(ms);
  return 0;
}

int idroid_win_getrlimit(int resource, struct idroid_rlimit* rlim) {
  if (!rlim) { errno = EFAULT; return -1; }
  if (resource == 7 /*RLIMIT_NOFILE*/) {
    rlim->rlim_cur = kMaxFds;
    rlim->rlim_max = kMaxFds;
    return 0;
  }
  rlim->rlim_cur = 64ull * 1024 * 1024;
  rlim->rlim_max = 64ull * 1024 * 1024;
  return 0;
}

int idroid_win_setrlimit(int resource, const struct idroid_rlimit* rlim) {
  (void)resource;
  (void)rlim;
  return 0;
}

int idroid_win_uname(struct idroid_utsname* buf) {
  if (!buf) { errno = EFAULT; return -1; }
  memset(buf, 0, sizeof(*buf));
  snprintf(buf->sysname, sizeof(buf->sysname), "Windows");
  snprintf(buf->nodename, sizeof(buf->nodename), "idroid-win64");
  snprintf(buf->release, sizeof(buf->release), "10.0");
  snprintf(buf->version, sizeof(buf->version), "NT x86_64");
  snprintf(buf->machine, sizeof(buf->machine), "x86_64");
  return 0;
}

int idroid_win_sysinfo(struct idroid_sysinfo* info) {
  if (!info) { errno = EFAULT; return -1; }
  memset(info, 0, sizeof(*info));
  MEMORYSTATUSEX ms{};
  ms.dwLength = sizeof(ms);
  GlobalMemoryStatusEx(&ms);
  info->uptime = static_cast<int64_t>(GetTickCount64() / 1000ull);
  info->totalram = ms.ullTotalPhys;
  info->freeram = ms.ullAvailPhys;
  info->totalswap = ms.ullTotalPageFile;
  info->freeswap = ms.ullAvailPageFile;
  info->mem_unit = 1;
  return 0;
}

intptr_t idroid_win_getrandom(void* buf, size_t buflen, unsigned int flags) {
  (void)flags;
  if (!buf || buflen == 0) return 0;
  NTSTATUS st = BCryptGenRandom(nullptr, static_cast<PUCHAR>(buf), static_cast<ULONG>(buflen),
                                BCRYPT_USE_SYSTEM_PREFERRED_RNG);
  if (st != 0) {
    errno = EIO;
    return -1;
  }
  return static_cast<intptr_t>(buflen);
}

int idroid_win_prctl(int option, ...) {
  // PR_SET_NAME (15): set Win32 thread description for debugger visibility.
  if (option == 15) {
    va_list ap;
    va_start(ap, option);
    const char* name = va_arg(ap, const char*);
    va_end(ap);
    if (name) {
      using FnSetDesc = HRESULT(WINAPI*)(HANDLE, PCWSTR);
      HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
      if (auto fn = k32 ? reinterpret_cast<FnSetDesc>(GetProcAddress(k32, "SetThreadDescription"))
                        : nullptr) {
        std::wstring wn = utf8_to_wide(name);
        fn(GetCurrentThread(), wn.c_str());
      }
    }
    return 0;
  }
  return 0;
}

long idroid_win_sysconf(int name) {
  // _SC_PAGESIZE (30), _SC_NPROCESSORS_ONLN (84), _SC_NPROCESSORS_CONF (83), _SC_OPEN_MAX (4)
  SYSTEM_INFO si{};
  GetSystemInfo(&si);
  switch (name) {
    case 30: return static_cast<long>(si.dwPageSize ? si.dwPageSize : 4096);
    case 83:
    case 84: return static_cast<long>(si.dwNumberOfProcessors ? si.dwNumberOfProcessors : 4);
    case 4: return kMaxFds;
    case 2: return 100;  // _SC_CLK_TCK
    default: return 4096;
  }
}

int idroid_win_getpriority(int, uint32_t) { return 0; }
int idroid_win_setpriority(int, uint32_t, int) { return 0; }

long idroid_win_syscall(long number, ...) {
  va_list ap;
  va_start(ap, number);
  long ret = -1;
  switch (number) {
    case kSysGettid:
      ret = static_cast<long>(GetCurrentThreadId());
      break;
    case kSysFutex: {
      auto* uaddr = va_arg(ap, std::atomic<uint32_t>*);
      int op = va_arg(ap, int);
      uint32_t val = va_arg(ap, uint32_t);
      const struct timespec* ts = va_arg(ap, const struct timespec*);
      bool priv = (op & kFutexPrivateFlag) != 0;
      int cmd = op & ~kFutexPrivateFlag;
      if (cmd == kFutexWait) {
        int64_t timeout_ns = -1;
        if (ts) {
          if (ts->tv_sec < 0) timeout_ns = 0;
          else if (ts->tv_sec >= 9000000000LL) timeout_ns = 9000000000000000000LL;
          else timeout_ns = static_cast<int64_t>(ts->tv_sec) * 1000000000LL + ts->tv_nsec;
        }
        ret = win_futex_wait(uaddr, val, timeout_ns, priv);
      } else if (cmd == kFutexWake) {
        ret = win_futex_wake(uaddr, static_cast<int>(val), priv);
      } else {
        errno = ENOSYS;
        ret = -1;
      }
      break;
    }
    case kSysMemfdCreate: {
      const char* name = va_arg(ap, const char*);
      unsigned int flags = va_arg(ap, unsigned int);
      ret = vm_memfd_create(name, flags);
      break;
    }
    case kSysGetdents64: {
      int fd = va_arg(ap, int);
      void* dirp = va_arg(ap, void*);
      unsigned int count = va_arg(ap, unsigned int);
      ret = static_cast<long>(idroid_win_getdents64(fd, dirp, count));
      break;
    }
    case kSysRenameat2: {
      int olddirfd = va_arg(ap, int);
      const char* oldpath = va_arg(ap, const char*);
      int newdirfd = va_arg(ap, int);
      const char* newpath = va_arg(ap, const char*);
      unsigned int flags = va_arg(ap, unsigned int);
      ret = idroid_win_renameat2(olddirfd, oldpath, newdirfd, newpath, flags);
      break;
    }
    case kSysCloseRange: {
      unsigned int first = va_arg(ap, unsigned int);
      unsigned int last = va_arg(ap, unsigned int);
      unsigned int cap = last < static_cast<unsigned int>(kMaxFds) ? last : static_cast<unsigned int>(kMaxFds - 1);
      for (unsigned int f = first; f <= cap; ++f) fd_close(static_cast<int>(f));
      ret = 0;
      break;
    }
    case kSysTgkill:
    case kSysTkill:
      // Guest thread pause/signal on x86-64 goes via arch::request_thread_pause().
      ret = 0;
      break;
    case kSysPidfdOpen:
    case kSysPidfdGetfd:
      errno = ENOSYS;
      ret = -1;
      break;
    default:
      errno = ENOSYS;
      ret = -1;
      break;
  }
  va_end(ap);
  return ret;
}

}  // extern "C"

#endif  // _WIN32
