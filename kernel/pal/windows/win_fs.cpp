// SPDX-License-Identifier: GPL-3.0-or-later
#if defined(_WIN32)

#define IDROID_WIN_PAL_IMPL 1
#include "win_fd.h"
#include "win_posix_api.h"
#include "win_vm.h"

#include <algorithm>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <cwctype>
#include <string>
#include <unordered_map>
#include <vector>

#include <winioctl.h>

namespace {

using namespace idroid::win;

constexpr int kORdonly = 0;
constexpr int kOWronly = 1;
constexpr int kORdwr = 2;
constexpr int kOAccmode = 3;
constexpr int kOCreat = 0100;
constexpr int kOExcl = 0200;
constexpr int kOTrunc = 01000;
constexpr int kOAppend = 02000;
constexpr int kONonblock = 04000;
constexpr int kODirectory = 0200000;
constexpr int kONofollow = 0400000;
constexpr int kOCloexec = 02000000;

constexpr int kAtFdcwd = -100;
constexpr int kAtSymlinkNofollow = 0x100;
constexpr int kAtRemovedir = 0x200;
constexpr int kAtEmptyPath = 0x1000;

constexpr uint32_t kSIfmt = 0170000;
constexpr uint32_t kSIfifo = 0010000;
constexpr uint32_t kSIfchr = 0020000;
constexpr uint32_t kSIfdir = 0040000;
constexpr uint32_t kSIfreg = 0100000;
constexpr uint32_t kSIflnk = 0120000;
constexpr uint32_t kSIfsock = 0140000;

constexpr uint8_t kDtUnknown = 0;
constexpr uint8_t kDtDir = 4;
constexpr uint8_t kDtReg = 8;
constexpr uint8_t kDtLnk = 10;

// Fallback symlink marker when NTFS Developer Mode is disabled.
constexpr char kSoftLinkMagic[] = "!<idroid-symlink>";
constexpr size_t kSoftLinkMagicLen = sizeof(kSoftLinkMagic) - 1;

constexpr int64_t kWinToUnixEpoch = 11644473600LL;

struct timespec filetime_to_timespec(const FILETIME& ft) {
  ULARGE_INTEGER uli;
  uli.LowPart = ft.dwLowDateTime;
  uli.HighPart = ft.dwHighDateTime;
  int64_t ticks = static_cast<int64_t>(uli.QuadPart);
  int64_t secs = ticks / 10000000LL - kWinToUnixEpoch;
  long nsec = static_cast<long>((ticks % 10000000LL) * 100LL);
  if (nsec < 0) {
    nsec += 1000000000L;
    --secs;
  }
  return {static_cast<time_t>(secs), nsec};
}

FILETIME timespec_to_filetime(const struct timespec& ts) {
  uint64_t ticks = static_cast<uint64_t>(ts.tv_sec + kWinToUnixEpoch) * 10000000ULL +
                   static_cast<uint64_t>(ts.tv_nsec) / 100ULL;
  FILETIME ft;
  ft.dwLowDateTime = static_cast<DWORD>(ticks & 0xFFFFFFFFULL);
  ft.dwHighDateTime = static_cast<DWORD>(ticks >> 32);
  return ft;
}

uint64_t hash_path_ino(const std::wstring& p) {
  uint64_t h = 14695981039346656037ULL;
  for (wchar_t c : p) {
    h ^= static_cast<uint64_t>(c);
    h *= 1099511628211ULL;
  }
  return h ? h : 1;
}

bool read_soft_symlink(const std::wstring& wpath, std::string& target_out) {
  HANDLE h = CreateFileW(wpath.c_str(), GENERIC_READ,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                         OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (h == INVALID_HANDLE_VALUE) return false;
  LARGE_INTEGER sz{};
  if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= static_cast<LONGLONG>(kSoftLinkMagicLen) ||
      sz.QuadPart > 4096) {
    CloseHandle(h);
    return false;
  }
  char buf[4096];
  DWORD got = 0;
  BOOL ok = ReadFile(h, buf, static_cast<DWORD>(sz.QuadPart), &got, nullptr);
  CloseHandle(h);
  if (!ok || got <= kSoftLinkMagicLen || memcmp(buf, kSoftLinkMagic, kSoftLinkMagicLen) != 0) {
    return false;
  }
  target_out.assign(buf + kSoftLinkMagicLen, got - kSoftLinkMagicLen);
  return true;
}

struct WinReparseDataBuffer {
  ULONG ReparseTag;
  USHORT ReparseDataLength;
  USHORT Reserved;
  union {
    struct {
      USHORT SubstituteNameOffset;
      USHORT SubstituteNameLength;
      USHORT PrintNameOffset;
      USHORT PrintNameLength;
      ULONG Flags;
      WCHAR PathBuffer[1];
    } SymbolicLinkReparseBuffer;
    struct {
      USHORT SubstituteNameOffset;
      USHORT SubstituteNameLength;
      USHORT PrintNameOffset;
      USHORT PrintNameLength;
      WCHAR PathBuffer[1];
    } MountPointReparseBuffer;
  };
};

bool read_reparse_symlink(const std::wstring& wpath, std::string& target_out) {
  HANDLE h = CreateFileW(
      wpath.c_str(), FILE_READ_ATTRIBUTES,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
      FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
  if (h == INVALID_HANDLE_VALUE) return false;
  alignas(8) uint8_t buf[16384];
  DWORD bytes = 0;
  BOOL ok = DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, nullptr, 0, buf, sizeof(buf), &bytes,
                            nullptr);
  CloseHandle(h);
  if (!ok || bytes < 16) return false;
  const auto* rdb = reinterpret_cast<const WinReparseDataBuffer*>(buf);
  const WCHAR* ptr = nullptr;
  USHORT len_bytes = 0;
  if (rdb->ReparseTag == IO_REPARSE_TAG_SYMLINK) {
    const auto& sb = rdb->SymbolicLinkReparseBuffer;
    if (sb.PrintNameLength > 0) {
      ptr = reinterpret_cast<const WCHAR*>(reinterpret_cast<const uint8_t*>(sb.PathBuffer) +
                                           sb.PrintNameOffset);
      len_bytes = sb.PrintNameLength;
    } else if (sb.SubstituteNameLength > 0) {
      ptr = reinterpret_cast<const WCHAR*>(reinterpret_cast<const uint8_t*>(sb.PathBuffer) +
                                           sb.SubstituteNameOffset);
      len_bytes = sb.SubstituteNameLength;
    }
  } else if (rdb->ReparseTag == IO_REPARSE_TAG_MOUNT_POINT) {
    const auto& mb = rdb->MountPointReparseBuffer;
    if (mb.PrintNameLength > 0) {
      ptr = reinterpret_cast<const WCHAR*>(reinterpret_cast<const uint8_t*>(mb.PathBuffer) +
                                           mb.PrintNameOffset);
      len_bytes = mb.PrintNameLength;
    } else if (mb.SubstituteNameLength > 0) {
      ptr = reinterpret_cast<const WCHAR*>(reinterpret_cast<const uint8_t*>(mb.PathBuffer) +
                                           mb.SubstituteNameOffset);
      len_bytes = mb.SubstituteNameLength;
    }
  }
  if (!ptr || len_bytes == 0) return false;
  std::wstring ws(ptr, len_bytes / sizeof(WCHAR));
  if (ws.rfind(L"\\??\\", 0) == 0 || ws.rfind(L"\\\\?\\", 0) == 0) ws = ws.substr(4);
  for (wchar_t& c : ws) {
    if (c == L'\\') c = L'/';
  }
  target_out = wide_to_utf8(ws);
  return !target_out.empty();
}

void fill_stat_from_by_handle(const BY_HANDLE_FILE_INFORMATION& info, const std::wstring& wpath,
                              bool is_symlink, int64_t symlink_len, struct idroid_stat* st) {
  memset(st, 0, sizeof(*st));
  st->st_dev = info.dwVolumeSerialNumber ? info.dwVolumeSerialNumber : 1;
  uint64_t ino = (static_cast<uint64_t>(info.nFileIndexHigh) << 32) | info.nFileIndexLow;
  st->st_ino = ino ? ino : hash_path_ino(wpath);
  st->st_nlink = info.nNumberOfLinks ? info.nNumberOfLinks : 1;
  st->st_uid = 0;
  st->st_gid = 0;
  st->st_blksize = 4096;
  if (is_symlink) {
    st->st_mode = kSIflnk | 0777;
    st->st_size = symlink_len;
  } else if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
    st->st_mode = kSIfdir | 0755;
    st->st_size = 4096;
  } else {
    st->st_mode = kSIfreg | ((info.dwFileAttributes & FILE_ATTRIBUTE_READONLY) ? 0555u : 0755u);
    st->st_size = (static_cast<int64_t>(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
  }
  st->st_blocks = (st->st_size + 511) / 512;
  st->st_atim = filetime_to_timespec(info.ftLastAccessTime);
  st->st_mtim = filetime_to_timespec(info.ftLastWriteTime);
  st->st_ctim = filetime_to_timespec(info.ftCreationTime);
}

int stat_wpath(const std::wstring& wpath, bool follow_links, struct idroid_stat* st) {
  if (wpath.empty()) {
    errno = ENOENT;
    return -1;
  }
  // Check soft symlink first when not following or when resolving.
  std::string soft_target;
  if (!follow_links && read_soft_symlink(wpath, soft_target)) {
    HANDLE h = CreateFileW(wpath.c_str(), FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
      BY_HANDLE_FILE_INFORMATION info{};
      GetFileInformationByHandle(h, &info);
      CloseHandle(h);
      fill_stat_from_by_handle(info, wpath, true, static_cast<int64_t>(soft_target.size()), st);
      return 0;
    }
  }
  DWORD flags = FILE_FLAG_BACKUP_SEMANTICS;
  if (!follow_links) flags |= FILE_FLAG_OPEN_REPARSE_POINT;
  HANDLE h = CreateFileW(wpath.c_str(), FILE_READ_ATTRIBUTES,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                         OPEN_EXISTING, flags, nullptr);
  if (h == INVALID_HANDLE_VALUE) {
    errno = win_err_to_errno(GetLastError());
    return -1;
  }
  BY_HANDLE_FILE_INFORMATION info{};
  BOOL ok = GetFileInformationByHandle(h, &info);
  DWORD err = GetLastError();
  CloseHandle(h);
  if (!ok) {
    errno = win_err_to_errno(err);
    return -1;
  }
  bool is_reparse_link = (!follow_links) && ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0);
  int64_t link_len = 0;
  if (is_reparse_link) {
    std::string tgt;
    if (read_reparse_symlink(wpath, tgt)) link_len = static_cast<int64_t>(tgt.size());
  }
  fill_stat_from_by_handle(info, wpath, is_reparse_link, link_len, st);
  return 0;
}

// Creates a read-only in-memory MemFile populated with `content` (for /proc/* virtualization).
int make_proc_memfile(const std::string& content, int flags) {
  int fd = vm_memfd_create("proc", (flags & kOCloexec) ? 1u : 0u);
  if (fd < 0) return -1;
  if (!content.empty()) {
    idroid_win_write(fd, content.data(), content.size());
    idroid_win_lseek(fd, 0, 0);
  }
  return fd;
}

std::string synth_proc_maps() {
  std::string out;
  out.reserve(65536);
  uint64_t cur = 0x10000;
  char line[160];
  VmRegionInfo info{};
  while (vm_query_region(cur, &info)) {
    char r = (info.prot & 1) ? 'r' : '-';
    char w = (info.prot & 2) ? 'w' : '-';
    char x = (info.prot & 4) ? 'x' : '-';
    char s = info.shared ? 's' : 'p';
    int n = snprintf(line, sizeof(line), "%llx-%llx %c%c%c%c %08llx 00:00 0\n",
                     static_cast<unsigned long long>(info.lo),
                     static_cast<unsigned long long>(info.hi), r, w, x, s,
                     static_cast<unsigned long long>(info.offset));
    if (n > 0) out.append(line, static_cast<size_t>(n));
    if (info.hi <= cur) break;
    cur = info.hi;
  }
  return out;
}

std::string synth_proc_stat(DWORD pid) {
  char buf[256];
  snprintf(buf, sizeof(buf),
           "%lu (ikernel) S 1 %lu %lu 0 -1 4194304 0 0 0 0 1 1 0 0 20 0 1 0 1 67108864 4096 "
           "18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n",
           static_cast<unsigned long>(pid), static_cast<unsigned long>(pid),
           static_cast<unsigned long>(pid));
  return buf;
}

int try_open_proc_virtual(const char* path, int flags) {
  if (strncmp(path, "/proc/", 6) != 0) return -2;
  if (strcmp(path, "/proc/self/maps") == 0) {
    return make_proc_memfile(synth_proc_maps(), flags);
  }
  if (strcmp(path, "/proc/self/stat") == 0) {
    return make_proc_memfile(synth_proc_stat(GetCurrentProcessId()), flags);
  }
  if (strcmp(path, "/proc/meminfo") == 0) {
    MEMORYSTATUSEX ms{};
    ms.dwLength = sizeof(ms);
    GlobalMemoryStatusEx(&ms);
    char buf[512];
    snprintf(buf, sizeof(buf),
             "MemTotal: %llu kB\nMemFree: %llu kB\nMemAvailable: %llu kB\n"
             "Buffers: 0 kB\nCached: 0 kB\nSwapTotal: %llu kB\nSwapFree: %llu kB\n",
             static_cast<unsigned long long>(ms.ullTotalPhys / 1024),
             static_cast<unsigned long long>(ms.ullAvailPhys / 1024),
             static_cast<unsigned long long>(ms.ullAvailPhys / 1024),
             static_cast<unsigned long long>(ms.ullTotalPageFile / 1024),
             static_cast<unsigned long long>(ms.ullAvailPageFile / 1024));
    return make_proc_memfile(buf, flags);
  }
  if (strcmp(path, "/proc/uptime") == 0) {
    double up = static_cast<double>(GetTickCount64()) / 1000.0;
    char buf[64];
    snprintf(buf, sizeof(buf), "%.2f %.2f\n", up, up);
    return make_proc_memfile(buf, flags);
  }
  if (strcmp(path, "/proc/cpuinfo") == 0) {
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    DWORD ncpu = si.dwNumberOfProcessors ? si.dwNumberOfProcessors : 4;
    std::string out;
    char buf[64];
    for (DWORD i = 0; i < ncpu; ++i) {
      snprintf(buf, sizeof(buf), "processor\t: %lu\n\n", static_cast<unsigned long>(i));
      out += buf;
    }
    return make_proc_memfile(out, flags);
  }
  unsigned long pid = 0;
  if (sscanf(path, "/proc/%lu/stat", &pid) == 1 && strstr(path, "/stat")) {
    return make_proc_memfile(synth_proc_stat(static_cast<DWORD>(pid)), flags);
  }
  errno = ENOENT;
  return -1;
}

uint32_t g_umask = 022;

struct idroid_DIR_impl {
  int fd;
  bool owns_fd;
  std::wstring pattern;
  HANDLE find;
  bool done;
  struct idroid_dirent cur;
};

// POSIX & OFD advisory byte-range lock manager over NTFS high-offset LockFileEx.
// Shifting lock offsets by kAdvisoryBase (2^50) makes NTFS byte-range locks purely advisory
// (never interfering with ReadFile/WriteFile on real data) while preserving true cross-process
// lock exclusion. Tracking held ranges enables POSIX/OFD upgrade (RDLCK->WRLCK), downgrade
// (WRLCK->RDLCK), re-lock idempotency, and partial/merged range unlocks required by CoreData/SQLite.
constexpr uint64_t kAdvisoryBase = 0x0004000000000000ULL;
constexpr uint64_t kAdvisoryMaxLen = 0x0001000000000000ULL;
constexpr uint64_t kFlockByteOffset = 0x0006000000000000ULL;

struct PosixLock {
  uint64_t lo;
  uint64_t hi;
  bool exclusive;
  HANDLE h;
};

SRWLOCK g_plock_mu = SRWLOCK_INIT;
std::unordered_map<std::wstring, std::vector<PosixLock>> g_plocks;

std::wstring canonical_lock_key(const std::wstring& p) {
  std::wstring k = p;
  for (wchar_t& c : k) c = static_cast<wchar_t>(towlower(c));
  return k;
}

bool win_raw_lock(HANDLE h, uint64_t lo, uint64_t hi, bool exclusive, bool nonblock) {
  if (hi <= lo) return true;
  uint64_t off = kAdvisoryBase + lo;
  uint64_t len = hi - lo;
  OVERLAPPED ov{};
  ov.Offset = static_cast<DWORD>(off & 0xFFFFFFFFULL);
  ov.OffsetHigh = static_cast<DWORD>(off >> 32);
  DWORD flags = (exclusive ? LOCKFILE_EXCLUSIVE_LOCK : 0) |
                (nonblock ? LOCKFILE_FAIL_IMMEDIATELY : 0);
  return LockFileEx(h, flags, 0, static_cast<DWORD>(len & 0xFFFFFFFFULL),
                    static_cast<DWORD>(len >> 32), &ov) != 0;
}

void win_raw_unlock(HANDLE h, uint64_t lo, uint64_t hi) {
  if (hi <= lo) return;
  uint64_t off = kAdvisoryBase + lo;
  uint64_t len = hi - lo;
  OVERLAPPED ov{};
  ov.Offset = static_cast<DWORD>(off & 0xFFFFFFFFULL);
  ov.OffsetHigh = static_cast<DWORD>(off >> 32);
  UnlockFileEx(h, 0, static_cast<DWORD>(len & 0xFFFFFFFFULL), static_cast<DWORD>(len >> 32), &ov);
}

void posix_locks_on_close(FdObj* o) {
  if (!o || o->kind != FdKind::File || o->win_path.empty()) return;
  std::wstring key = canonical_lock_key(o->win_path);
  AcquireSRWLockExclusive(&g_plock_mu);
  auto it = g_plocks.find(key);
  if (it != g_plocks.end()) {
    auto& vec = it->second;
    std::vector<PosixLock> kept;
    kept.reserve(vec.size());
    for (const auto& pl : vec) {
      if (pl.h == o->handle) {
        win_raw_unlock(pl.h, pl.lo, pl.hi);
      } else {
        kept.push_back(pl);
      }
    }
    if (kept.empty()) {
      g_plocks.erase(it);
    } else {
      vec.swap(kept);
    }
  }
  ReleaseSRWLockExclusive(&g_plock_mu);
}

}  // namespace

extern "C" {

int idroid_win_openat(int dirfd, const char* path, int flags, ...) {
  uint32_t mode = 0666;
  if (flags & kOCreat) {
    va_list ap;
    va_start(ap, flags);
    mode = va_arg(ap, unsigned int);
    va_end(ap);
  }
  (void)mode;
  if (!path || !*path) {
    errno = ENOENT;
    return -1;
  }
  // Map /dev/null cleanly to NUL
  if (strcmp(path, "/dev/null") == 0) {
    HANDLE h = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
      errno = win_err_to_errno(GetLastError());
      return -1;
    }
    auto* obj = new FdObj();
    obj->kind = FdKind::File;
    obj->handle = h;
    obj->open_flags = flags;
    obj->win_path = L"NUL";
    int fd = fd_install(obj, 0, (flags & kOCloexec) != 0);
    if (fd < 0) obj->release();
    return fd;
  }
  if (int pfd = try_open_proc_virtual(path, flags); pfd != -2) return pfd;

  std::wstring wpath = normalize_win_path(path, dirfd);
  if (wpath.empty()) {
    errno = ENOENT;
    return -1;
  }

  // Follow fallback soft-symlink if not O_NOFOLLOW
  if (!(flags & kONofollow)) {
    for (int depth = 0; depth < 16; ++depth) {
      std::string tgt;
      if (!read_soft_symlink(wpath, tgt)) break;
      if (!tgt.empty() && (tgt[0] == '/' || (tgt.size() > 1 && tgt[1] == ':'))) {
        wpath = normalize_win_path(tgt.c_str(), kAtFdcwd);
      } else {
        size_t sl = wpath.find_last_of(L'\\');
        std::wstring parent = (sl == std::wstring::npos) ? L"." : wpath.substr(0, sl);
        wpath = parent + L"\\" + utf8_to_wide(tgt.c_str());
        for (wchar_t& c : wpath) if (c == L'/') c = L'\\';
      }
    }
  }

  DWORD attrs = GetFileAttributesW(wpath.c_str());
  bool is_dir = (attrs != INVALID_FILE_ATTRIBUTES) && ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0);
  if ((flags & kODirectory) && attrs != INVALID_FILE_ATTRIBUTES && !is_dir) {
    errno = ENOTDIR;
    return -1;
  }

  int acc = flags & kOAccmode;
  DWORD access = 0;
  if (is_dir || (flags & kODirectory)) {
    access = FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
  } else {
    if (acc == kORdonly) access = GENERIC_READ;
    else if (acc == kOWronly) access = GENERIC_WRITE;
    else access = GENERIC_READ | GENERIC_WRITE;
    if (flags & kOAppend) access |= FILE_APPEND_DATA;
  }

  DWORD disp = OPEN_EXISTING;
  if (flags & kOCreat) {
    if (flags & kOExcl) disp = CREATE_NEW;
    else if (flags & kOTrunc) disp = CREATE_ALWAYS;
    else disp = OPEN_ALWAYS;
  } else if (flags & kOTrunc) {
    disp = TRUNCATE_EXISTING;
  }

  DWORD cflags = FILE_ATTRIBUTE_NORMAL | FILE_FLAG_BACKUP_SEMANTICS;
  if (flags & kONofollow) cflags |= FILE_FLAG_OPEN_REPARSE_POINT;

  HANDLE h = CreateFileW(wpath.c_str(), access,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, disp,
                         cflags, nullptr);
  if (h == INVALID_HANDLE_VALUE) {
    errno = win_err_to_errno(GetLastError());
    return -1;
  }

  // Re-check directory attribute on opened handle
  BY_HANDLE_FILE_INFORMATION fi{};
  if (GetFileInformationByHandle(h, &fi)) {
    is_dir = (fi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
  }
  if ((flags & kODirectory) && !is_dir) {
    CloseHandle(h);
    errno = ENOTDIR;
    return -1;
  }

  auto* obj = new FdObj();
  obj->kind = is_dir ? FdKind::Dir : FdKind::File;
  obj->handle = h;
  obj->open_flags = flags;
  obj->win_path = std::move(wpath);
  int fd = fd_install(obj, 0, (flags & kOCloexec) != 0);
  if (fd < 0) obj->release();
  return fd;
}

int idroid_win_open(const char* path, int flags, ...) {
  if (flags & kOCreat) {
    va_list ap;
    va_start(ap, flags);
    uint32_t mode = va_arg(ap, unsigned int);
    va_end(ap);
    return idroid_win_openat(kAtFdcwd, path, flags, mode);
  }
  return idroid_win_openat(kAtFdcwd, path, flags);
}

int idroid_win_close(int fd) {
  if (FdObj* o = fd_get(fd)) {
    posix_locks_on_close(o);
    o->release();
  }
  return fd_close(fd);
}

intptr_t idroid_win_read(int fd, void* buf, size_t count) {
  FdObj* o = fd_get(fd);
  if (!o) {
    errno = EBADF;
    return -1;
  }
  if (o->kind == FdKind::Socket || o->kind == FdKind::Pipe) {
    vm_ensure_faulted(buf, count, true);
    int r = recv(o->sock, static_cast<char*>(buf),
                 static_cast<int>(std::min<size_t>(count, 0x7FFFFFFF)), 0);
    int werr = r < 0 ? WSAGetLastError() : 0;
    o->release();
    if (r < 0) {
      errno = wsa_err_to_errno(werr);
      return -1;
    }
    return r;
  }
  if (o->kind == FdKind::EventFd) {
    if (count < 8) {
      o->release();
      errno = EINVAL;
      return -1;
    }
    while (true) {
      AcquireSRWLockExclusive(&o->lock);
      if (o->counter > 0) {
        uint64_t val = o->semaphore_mode ? 1 : o->counter;
        o->counter -= val;
        if (o->counter == 0) {
          char drain[64];
          while (recv(o->sock, drain, sizeof(drain), 0) > 0) {}
        }
        ReleaseSRWLockExclusive(&o->lock);
        memcpy(buf, &val, 8);
        o->release();
        return 8;
      }
      bool nb = (o->open_flags & kONonblock) != 0;
      ReleaseSRWLockExclusive(&o->lock);
      if (nb) {
        o->release();
        errno = EAGAIN;
        return -1;
      }
      WSAPOLLFD pfd{o->sock, POLLRDNORM, 0};
      WSAPoll(&pfd, 1, 100);
    }
  }
  if (o->kind == FdKind::TimerFd) {
    if (count < 8) {
      o->release();
      errno = EINVAL;
      return -1;
    }
    char drain[64];
    while (recv(o->sock, drain, sizeof(drain), 0) > 0) {}
    uint64_t exp = 1;
    memcpy(buf, &exp, 8);
    o->release();
    return 8;
  }
  if (o->kind == FdKind::File || o->kind == FdKind::MemFile) {
    vm_ensure_faulted(buf, count, true);
    DWORD got = 0;
    BOOL ok = ReadFile(o->handle, buf, static_cast<DWORD>(std::min<size_t>(count, 0x7FFFFFFF)),
                       &got, nullptr);
    DWORD err = GetLastError();
    o->release();
    if (!ok) {
      if (err == ERROR_BROKEN_PIPE || err == ERROR_HANDLE_EOF) return 0;
      errno = win_err_to_errno(err);
      return -1;
    }
    return static_cast<intptr_t>(got);
  }
  o->release();
  errno = EISDIR;
  return -1;
}

intptr_t idroid_win_write(int fd, const void* buf, size_t count) {
  FdObj* o = fd_get(fd);
  if (!o) {
    errno = EBADF;
    return -1;
  }
  if (o->kind == FdKind::Socket || o->kind == FdKind::Pipe) {
    vm_ensure_faulted(buf, count, false);
    int r = send(o->sock, static_cast<const char*>(buf),
                 static_cast<int>(std::min<size_t>(count, 0x7FFFFFFF)), 0);
    int werr = r < 0 ? WSAGetLastError() : 0;
    o->release();
    if (r < 0) {
      errno = wsa_err_to_errno(werr);
      return -1;
    }
    return r;
  }
  if (o->kind == FdKind::EventFd) {
    if (count < 8) {
      o->release();
      errno = EINVAL;
      return -1;
    }
    uint64_t add = 0;
    memcpy(&add, buf, 8);
    AcquireSRWLockExclusive(&o->lock);
    bool was_zero = (o->counter == 0);
    o->counter += add;
    if (was_zero && o->counter > 0) {
      char b = 1;
      send(o->wake_tx, &b, 1, 0);
    }
    ReleaseSRWLockExclusive(&o->lock);
    o->release();
    return 8;
  }
  if (o->kind == FdKind::File || o->kind == FdKind::MemFile) {
    if (o->open_flags & kOAppend) {
      LARGE_INTEGER zero{};
      SetFilePointerEx(o->handle, zero, nullptr, FILE_END);
    }
    vm_ensure_faulted(buf, count, false);
    DWORD wrote = 0;
    BOOL ok = WriteFile(o->handle, buf, static_cast<DWORD>(std::min<size_t>(count, 0x7FFFFFFF)),
                        &wrote, nullptr);
    DWORD err = GetLastError();
    o->release();
    if (!ok) {
      errno = win_err_to_errno(err);
      return -1;
    }
    return static_cast<intptr_t>(wrote);
  }
  o->release();
  errno = EBADF;
  return -1;
}

intptr_t idroid_win_pread(int fd, void* buf, size_t count, int64_t offset) {
  if (offset < 0) {
    errno = EINVAL;
    return -1;
  }
  FdObj* o = fd_get(fd);
  if (!o || (o->kind != FdKind::File && o->kind != FdKind::MemFile)) {
    if (o) o->release();
    errno = o ? ESPIPE : EBADF;
    return -1;
  }
  AcquireSRWLockExclusive(&o->lock);
  LARGE_INTEGER saved{};
  LARGE_INTEGER zero{};
  bool has_pos = SetFilePointerEx(o->handle, zero, &saved, FILE_CURRENT) != 0;
  LARGE_INTEGER target{};
  target.QuadPart = offset;
  if (!SetFilePointerEx(o->handle, target, nullptr, FILE_BEGIN)) {
    DWORD err = GetLastError();
    ReleaseSRWLockExclusive(&o->lock);
    o->release();
    errno = win_err_to_errno(err);
    return -1;
  }
  vm_ensure_faulted(buf, count, true);
  DWORD got = 0;
  BOOL ok = ReadFile(o->handle, buf, static_cast<DWORD>(std::min<size_t>(count, 0x7FFFFFFF)), &got,
                     nullptr);
  DWORD err = GetLastError();
  if (has_pos) SetFilePointerEx(o->handle, saved, nullptr, FILE_BEGIN);
  ReleaseSRWLockExclusive(&o->lock);
  o->release();
  if (!ok) {
    if (err == ERROR_HANDLE_EOF) return 0;
    errno = win_err_to_errno(err);
    return -1;
  }
  return static_cast<intptr_t>(got);
}

intptr_t idroid_win_pwrite(int fd, const void* buf, size_t count, int64_t offset) {
  if (offset < 0) {
    errno = EINVAL;
    return -1;
  }
  FdObj* o = fd_get(fd);
  if (!o || (o->kind != FdKind::File && o->kind != FdKind::MemFile)) {
    if (o) o->release();
    errno = o ? ESPIPE : EBADF;
    return -1;
  }
  AcquireSRWLockExclusive(&o->lock);
  LARGE_INTEGER saved{};
  LARGE_INTEGER zero{};
  bool has_pos = SetFilePointerEx(o->handle, zero, &saved, FILE_CURRENT) != 0;
  LARGE_INTEGER target{};
  target.QuadPart = offset;
  if (!SetFilePointerEx(o->handle, target, nullptr, FILE_BEGIN)) {
    DWORD err = GetLastError();
    ReleaseSRWLockExclusive(&o->lock);
    o->release();
    errno = win_err_to_errno(err);
    return -1;
  }
  vm_ensure_faulted(buf, count, false);
  DWORD wrote = 0;
  BOOL ok = WriteFile(o->handle, buf, static_cast<DWORD>(std::min<size_t>(count, 0x7FFFFFFF)),
                      &wrote, nullptr);
  DWORD err = GetLastError();
  if (has_pos) SetFilePointerEx(o->handle, saved, nullptr, FILE_BEGIN);
  ReleaseSRWLockExclusive(&o->lock);
  o->release();
  if (!ok) {
    errno = win_err_to_errno(err);
    return -1;
  }
  return static_cast<intptr_t>(wrote);
}

intptr_t idroid_win_readv(int fd, const struct idroid_iovec* iov, int iovcnt) {
  intptr_t total = 0;
  for (int i = 0; i < iovcnt; ++i) {
    if (iov[i].iov_len == 0) continue;
    intptr_t n = idroid_win_read(fd, iov[i].iov_base, iov[i].iov_len);
    if (n < 0) return total > 0 ? total : -1;
    total += n;
    if (static_cast<size_t>(n) < iov[i].iov_len) break;
  }
  return total;
}

intptr_t idroid_win_writev(int fd, const struct idroid_iovec* iov, int iovcnt) {
  intptr_t total = 0;
  for (int i = 0; i < iovcnt; ++i) {
    if (iov[i].iov_len == 0) continue;
    intptr_t n = idroid_win_write(fd, iov[i].iov_base, iov[i].iov_len);
    if (n < 0) return total > 0 ? total : -1;
    total += n;
    if (static_cast<size_t>(n) < iov[i].iov_len) break;
  }
  return total;
}

intptr_t idroid_win_preadv(int fd, const struct idroid_iovec* iov, int iovcnt, int64_t offset) {
  intptr_t total = 0;
  for (int i = 0; i < iovcnt; ++i) {
    if (iov[i].iov_len == 0) continue;
    intptr_t n = idroid_win_pread(fd, iov[i].iov_base, iov[i].iov_len, offset + total);
    if (n < 0) return total > 0 ? total : -1;
    total += n;
    if (static_cast<size_t>(n) < iov[i].iov_len) break;
  }
  return total;
}

intptr_t idroid_win_pwritev(int fd, const struct idroid_iovec* iov, int iovcnt, int64_t offset) {
  intptr_t total = 0;
  for (int i = 0; i < iovcnt; ++i) {
    if (iov[i].iov_len == 0) continue;
    intptr_t n = idroid_win_pwrite(fd, iov[i].iov_base, iov[i].iov_len, offset + total);
    if (n < 0) return total > 0 ? total : -1;
    total += n;
    if (static_cast<size_t>(n) < iov[i].iov_len) break;
  }
  return total;
}

int64_t idroid_win_lseek(int fd, int64_t offset, int whence) {
  FdObj* o = fd_get(fd);
  if (!o) {
    errno = EBADF;
    return -1;
  }
  if (o->kind == FdKind::Dir) {
    AcquireSRWLockExclusive(&o->lock);
    if (offset == 0 && whence == 0) {
      if (o->find_handle != INVALID_HANDLE_VALUE) {
        FindClose(o->find_handle);
        o->find_handle = INVALID_HANDLE_VALUE;
      }
      o->find_done = false;
      o->dir_pos = 0;
    }
    int64_t pos = static_cast<int64_t>(o->dir_pos);
    ReleaseSRWLockExclusive(&o->lock);
    o->release();
    return pos;
  }
  if (o->kind != FdKind::File && o->kind != FdKind::MemFile) {
    o->release();
    errno = ESPIPE;
    return -1;
  }
  DWORD method = (whence == 0) ? FILE_BEGIN : (whence == 1 ? FILE_CURRENT : FILE_END);
  LARGE_INTEGER req{}, res{};
  req.QuadPart = offset;
  BOOL ok = SetFilePointerEx(o->handle, req, &res, method);
  DWORD err = GetLastError();
  o->release();
  if (!ok) {
    errno = win_err_to_errno(err);
    return -1;
  }
  return res.QuadPart;
}

int idroid_win_ftruncate(int fd, int64_t length) {
  if (length < 0) {
    errno = EINVAL;
    return -1;
  }
  FdObj* o = fd_get(fd);
  if (!o || (o->kind != FdKind::File && o->kind != FdKind::MemFile)) {
    if (o) o->release();
    errno = EBADF;
    return -1;
  }
  AcquireSRWLockExclusive(&o->lock);
  LARGE_INTEGER saved{}, zero{}, target{};
  bool has_pos = SetFilePointerEx(o->handle, zero, &saved, FILE_CURRENT) != 0;
  target.QuadPart = length;
  BOOL ok = SetFilePointerEx(o->handle, target, nullptr, FILE_BEGIN) && SetEndOfFile(o->handle);
  DWORD err = GetLastError();
  if (has_pos) SetFilePointerEx(o->handle, saved, nullptr, FILE_BEGIN);
  if (ok) o->file_size = static_cast<uint64_t>(length);
  ReleaseSRWLockExclusive(&o->lock);
  o->release();
  if (!ok) {
    errno = win_err_to_errno(err);
    return -1;
  }
  return 0;
}

int idroid_win_truncate(const char* path, int64_t length) {
  int fd = idroid_win_open(path, kORdwr);
  if (fd < 0) return -1;
  int r = idroid_win_ftruncate(fd, length);
  int saved = errno;
  idroid_win_close(fd);
  errno = saved;
  return r;
}

int idroid_win_fsync(int fd) {
  FdObj* o = fd_get(fd);
  if (!o) {
    errno = EBADF;
    return -1;
  }
  if (o->kind == FdKind::File || o->kind == FdKind::MemFile) {
    FlushFileBuffers(o->handle);
  }
  o->release();
  return 0;
}

int idroid_win_fdatasync(int fd) { return idroid_win_fsync(fd); }

int idroid_win_dup(int oldfd) { return fd_dup(oldfd, 0, false); }
int idroid_win_dup2(int oldfd, int newfd) { return fd_dup2(oldfd, newfd, false); }
int idroid_win_dup3(int oldfd, int newfd, int flags) {
  if (oldfd == newfd) {
    errno = EINVAL;
    return -1;
  }
  return fd_dup2(oldfd, newfd, (flags & kOCloexec) != 0);
}

int idroid_win_pipe2(int pipefd[2], int flags) {
  SOCKET s[2];
  bool nb = (flags & kONonblock) != 0;
  if (!make_loopback_pair(s, nb)) {
    errno = EMFILE;
    return -1;
  }
  auto* r = new FdObj();
  r->kind = FdKind::Pipe;
  r->sock = s[0];
  r->open_flags = kORdonly | (nb ? kONonblock : 0);
  auto* w = new FdObj();
  w->kind = FdKind::Pipe;
  w->sock = s[1];
  w->open_flags = kOWronly | (nb ? kONonblock : 0);
  bool clo = (flags & kOCloexec) != 0;
  int fd0 = fd_install(r, 0, clo);
  if (fd0 < 0) {
    r->release();
    w->release();
    return -1;
  }
  int fd1 = fd_install(w, 0, clo);
  if (fd1 < 0) {
    fd_close(fd0);
    w->release();
    return -1;
  }
  pipefd[0] = fd0;
  pipefd[1] = fd1;
  return 0;
}

int idroid_win_pipe(int pipefd[2]) { return idroid_win_pipe2(pipefd, 0); }

int idroid_win_fcntl(int fd, int cmd, ...) {
  constexpr int kFDupfd = 0;
  constexpr int kFGetfd = 1;
  constexpr int kFSetfd = 2;
  constexpr int kFGetfl = 3;
  constexpr int kFSetfl = 4;
  constexpr int kFGetlk = 5;
  constexpr int kFSetlk = 6;
  constexpr int kFSetlkw = 7;
  constexpr int kFOfdGetlk = 36;
  constexpr int kFOfdSetlk = 37;
  constexpr int kFOfdSetlkw = 38;
  constexpr int kFDupfdCloexec = 1030;
  constexpr int kFSetPipeSz = 1031;
  constexpr int kFGetPipeSz = 1032;

  va_list ap;
  va_start(ap, cmd);
  int ret = 0;
  switch (cmd) {
    case kFDupfd: {
      int min_fd = va_arg(ap, int);
      ret = fd_dup(fd, min_fd, false);
      break;
    }
    case kFDupfdCloexec: {
      int min_fd = va_arg(ap, int);
      ret = fd_dup(fd, min_fd, true);
      break;
    }
    case kFGetfd: {
      FdObj* o = fd_get(fd);
      if (!o) {
        errno = EBADF;
        ret = -1;
      } else {
        o->release();
        ret = fd_get_cloexec(fd) ? 1 : 0;
      }
      break;
    }
    case kFSetfd: {
      int v = va_arg(ap, int);
      ret = fd_set_cloexec(fd, (v & 1) != 0);
      break;
    }
    case kFGetfl: {
      FdObj* o = fd_get(fd);
      if (!o) {
        errno = EBADF;
        ret = -1;
      } else {
        ret = o->open_flags;
        o->release();
      }
      break;
    }
    case kFSetfl: {
      int v = va_arg(ap, int);
      ret = fd_set_nonblock(fd, (v & kONonblock) != 0);
      break;
    }
    case kFGetlk:
    case kFOfdGetlk: {
      auto* fl = va_arg(ap, struct idroid_flock*);
      FdObj* o = fd_get(fd);
      if (!o || o->kind != FdKind::File) {
        if (o) o->release();
        errno = EBADF;
        ret = -1;
        break;
      }
      if (fl) {
        int64_t base = 0;
        if (fl->l_whence == 1 /*SEEK_CUR*/) {
          LARGE_INTEGER z{}, cur{};
          if (SetFilePointerEx(o->handle, z, &cur, FILE_CURRENT)) base = cur.QuadPart;
        } else if (fl->l_whence == 2 /*SEEK_END*/) {
          LARGE_INTEGER sz{};
          if (GetFileSizeEx(o->handle, &sz)) base = sz.QuadPart;
        }
        int64_t start = base + fl->l_start;
        if (start < 0) start = 0;
        uint64_t lo = static_cast<uint64_t>(start);
        uint64_t len = (fl->l_len > 0) ? static_cast<uint64_t>(fl->l_len) : kAdvisoryMaxLen;
        if (len > kAdvisoryMaxLen) len = kAdvisoryMaxLen;
        uint64_t hi = lo + len;
        const bool is_ofd = (cmd == kFOfdGetlk);
        const bool want_ex = (fl->l_type == 1 /*F_WRLCK*/);
        std::wstring key = canonical_lock_key(o->win_path);

        bool conflict = false;
        bool conflict_ex = false;
        uint64_t conflict_lo = lo, conflict_hi = hi;
        bool self_covers = false;

        AcquireSRWLockExclusive(&g_plock_mu);
        auto it = g_plocks.find(key);
        if (it != g_plocks.end()) {
          for (const auto& pl : it->second) {
            if (pl.hi <= lo || pl.lo >= hi) continue;
            if (!is_ofd || pl.h == o->handle) {
              self_covers = true;
            } else if (want_ex || pl.exclusive) {
              conflict = true;
              conflict_ex = pl.exclusive;
              conflict_lo = pl.lo;
              conflict_hi = pl.hi;
              break;
            }
          }
        }
        if (!conflict && !self_covers) {
          // Probe kernel NTFS lock table for cross-process conflicting locks.
          if (win_raw_lock(o->handle, lo, hi, want_ex, true)) {
            win_raw_unlock(o->handle, lo, hi);
          } else {
            conflict = true;
            conflict_ex = true;
          }
        }
        ReleaseSRWLockExclusive(&g_plock_mu);

        if (conflict) {
          fl->l_type = conflict_ex ? 1 /*F_WRLCK*/ : 0 /*F_RDLCK*/;
          fl->l_whence = 0;
          fl->l_start = static_cast<int64_t>(conflict_lo);
          fl->l_len = static_cast<int64_t>(conflict_hi - conflict_lo);
          fl->l_pid = is_ofd ? -1 : static_cast<int32_t>(GetCurrentProcessId());
        } else {
          fl->l_type = 2;  // F_UNLCK
        }
      }
      o->release();
      ret = 0;
      break;
    }
    case kFSetlk:
    case kFSetlkw:
    case kFOfdSetlk:
    case kFOfdSetlkw: {
      auto* fl = va_arg(ap, struct idroid_flock*);
      FdObj* o = fd_get(fd);
      if (!o || o->kind != FdKind::File) {
        if (o) o->release();
        errno = EBADF;
        ret = -1;
        break;
      }
      int64_t base = 0;
      if (fl && fl->l_whence == 1 /*SEEK_CUR*/) {
        LARGE_INTEGER z{}, cur{};
        if (SetFilePointerEx(o->handle, z, &cur, FILE_CURRENT)) base = cur.QuadPart;
      } else if (fl && fl->l_whence == 2 /*SEEK_END*/) {
        LARGE_INTEGER sz{};
        if (GetFileSizeEx(o->handle, &sz)) base = sz.QuadPart;
      }
      int64_t start = base + (fl ? fl->l_start : 0);
      if (start < 0) start = 0;
      uint64_t lo = static_cast<uint64_t>(start);
      uint64_t len = (fl && fl->l_len > 0) ? static_cast<uint64_t>(fl->l_len) : kAdvisoryMaxLen;
      if (len > kAdvisoryMaxLen) len = kAdvisoryMaxLen;
      uint64_t hi = lo + len;
      const int ltype = fl ? fl->l_type : 2;
      const bool nonblock = (cmd == kFSetlk || cmd == kFOfdSetlk);
      const bool is_ofd = (cmd == kFOfdSetlk || cmd == kFOfdSetlkw);
      std::wstring key = canonical_lock_key(o->win_path);

      AcquireSRWLockExclusive(&g_plock_mu);
      auto& vec = g_plocks[key];
      std::vector<PosixLock> next;
      std::vector<PosixLock> removed;
      next.reserve(vec.size() + 2);
      for (const auto& pl : vec) {
        if (pl.hi <= lo || pl.lo >= hi || (is_ofd && pl.h != o->handle)) {
          next.push_back(pl);
          continue;
        }
        win_raw_unlock(pl.h, pl.lo, pl.hi);
        removed.push_back(pl);
        if (pl.lo < lo) {
          win_raw_lock(pl.h, pl.lo, lo, pl.exclusive, true);
          next.push_back({pl.lo, lo, pl.exclusive, pl.h});
        }
        if (pl.hi > hi) {
          win_raw_lock(pl.h, hi, pl.hi, pl.exclusive, true);
          next.push_back({hi, pl.hi, pl.exclusive, pl.h});
        }
      }
      if (ltype == 2 /*F_UNLCK*/) {
        vec.swap(next);
        if (vec.empty()) g_plocks.erase(key);
        ret = 0;
      } else {
        const bool want_ex = (ltype == 1 /*F_WRLCK*/);
        if (win_raw_lock(o->handle, lo, hi, want_ex, nonblock)) {
          next.push_back({lo, hi, want_ex, o->handle});
          vec.swap(next);
          ret = 0;
        } else {
          // Restore any previously held overlapping locks on EAGAIN failure.
          for (const auto& pl : removed) {
            if (pl.lo < lo) win_raw_unlock(pl.h, pl.lo, lo);
            if (pl.hi > hi) win_raw_unlock(pl.h, hi, pl.hi);
            win_raw_lock(pl.h, pl.lo, pl.hi, pl.exclusive, true);
          }
          errno = EAGAIN;
          ret = -1;
        }
      }
      ReleaseSRWLockExclusive(&g_plock_mu);
      o->release();
      break;
    }
    case kFSetPipeSz:
      ret = va_arg(ap, int);
      break;
    case kFGetPipeSz:
      ret = 65536;
      break;
    default:
      ret = 0;
      break;
  }
  va_end(ap);
  return ret;
}

int idroid_win_flock(int fd, int operation) {
  constexpr int kLockSh = 1;
  constexpr int kLockEx = 2;
  constexpr int kLockNb = 4;
  constexpr int kLockUn = 8;
  FdObj* o = fd_get(fd);
  if (!o || o->kind != FdKind::File) {
    if (o) o->release();
    errno = EBADF;
    return -1;
  }
  OVERLAPPED ov{};
  ov.Offset = static_cast<DWORD>(kFlockByteOffset & 0xFFFFFFFFULL);
  ov.OffsetHigh = static_cast<DWORD>(kFlockByteOffset >> 32);
  BOOL ok = TRUE;
  if (operation & kLockUn) {
    ok = UnlockFileEx(o->handle, 0, 1, 0, &ov);
  } else {
    // Allow POSIX flock upgrade/downgrade on the same handle by unlocking first.
    UnlockFileEx(o->handle, 0, 1, 0, &ov);
    DWORD flags = ((operation & kLockEx) ? LOCKFILE_EXCLUSIVE_LOCK : 0) |
                  ((operation & kLockNb) ? LOCKFILE_FAIL_IMMEDIATELY : 0);
    (void)kLockSh;
    ok = LockFileEx(o->handle, flags, 0, 1, 0, &ov);
  }
  DWORD err = GetLastError();
  o->release();
  if (!ok && !(operation & kLockUn)) {
    errno = (err == ERROR_LOCK_VIOLATION) ? EWOULDBLOCK : win_err_to_errno(err);
    return -1;
  }
  return 0;
}

int idroid_win_ioctl(int fd, unsigned long request, ...) {
  constexpr unsigned long kFionread = 0x541B;
  constexpr unsigned long kFionbio = 0x5421;
  va_list ap;
  va_start(ap, request);
  FdObj* o = fd_get(fd);
  if (!o) {
    va_end(ap);
    errno = EBADF;
    return -1;
  }
  int ret = 0;
  if (request == kFionread && (o->kind == FdKind::Socket || o->kind == FdKind::Pipe)) {
    int* out = va_arg(ap, int*);
    u_long avail = 0;
    if (ioctlsocket(o->sock, FIONREAD, &avail) != 0) {
      errno = wsa_err_to_errno(WSAGetLastError());
      ret = -1;
    } else if (out) {
      *out = static_cast<int>(avail);
    }
  } else if (request == kFionbio && (o->kind == FdKind::Socket || o->kind == FdKind::Pipe)) {
    int* val = va_arg(ap, int*);
    u_long mode = (val && *val) ? 1 : 0;
    ioctlsocket(o->sock, FIONBIO, &mode);
    fd_set_nonblock(fd, mode != 0);
  } else {
    errno = ENOTTY;
    ret = -1;
  }
  va_end(ap);
  o->release();
  return ret;
}

int idroid_win_fstat(int fd, struct idroid_stat* st) {
  if (!st) {
    errno = EFAULT;
    return -1;
  }
  FdObj* o = fd_get(fd);
  if (!o) {
    errno = EBADF;
    return -1;
  }
  if (o->kind == FdKind::Socket) {
    memset(st, 0, sizeof(*st));
    st->st_mode = kSIfsock | 0777;
    st->st_ino = reinterpret_cast<uint64_t>(o);
    st->st_blksize = 4096;
    o->release();
    return 0;
  }
  if (o->kind == FdKind::Pipe || o->kind == FdKind::EventFd || o->kind == FdKind::TimerFd ||
      o->kind == FdKind::Epoll) {
    memset(st, 0, sizeof(*st));
    st->st_mode = kSIfifo | 0600;
    st->st_ino = reinterpret_cast<uint64_t>(o);
    st->st_blksize = 4096;
    o->release();
    return 0;
  }
  BY_HANDLE_FILE_INFORMATION info{};
  BOOL ok = GetFileInformationByHandle(o->handle, &info);
  DWORD err = GetLastError();
  std::wstring wp = o->win_path;
  o->release();
  if (!ok) {
    // Character devices like NUL/console
    memset(st, 0, sizeof(*st));
    st->st_mode = kSIfchr | 0666;
    st->st_blksize = 4096;
    (void)err;
    return 0;
  }
  fill_stat_from_by_handle(info, wp, false, 0, st);
  return 0;
}

int idroid_win_fstatat(int dirfd, const char* path, struct idroid_stat* st, int flags) {
  if (!st) {
    errno = EFAULT;
    return -1;
  }
  if ((flags & kAtEmptyPath) && (!path || !*path)) {
    return idroid_win_fstat(dirfd, st);
  }
  std::wstring wp = normalize_win_path(path, dirfd);
  return stat_wpath(wp, (flags & kAtSymlinkNofollow) == 0, st);
}

int idroid_win_stat(const char* path, struct idroid_stat* st) {
  return idroid_win_fstatat(kAtFdcwd, path, st, 0);
}

int idroid_win_lstat(const char* path, struct idroid_stat* st) {
  return idroid_win_fstatat(kAtFdcwd, path, st, kAtSymlinkNofollow);
}

int idroid_win_statfs(const char* path, struct idroid_statfs* buf) {
  if (!buf) {
    errno = EFAULT;
    return -1;
  }
  std::wstring wp = normalize_win_path(path, kAtFdcwd);
  ULARGE_INTEGER avail{}, total{}, free_b{};
  if (!GetDiskFreeSpaceExW(wp.c_str(), &avail, &total, &free_b)) {
    // Retry with drive root
    if (wp.size() >= 3 && wp[1] == L':') {
      std::wstring root = wp.substr(0, 3);
      GetDiskFreeSpaceExW(root.c_str(), &avail, &total, &free_b);
    }
  }
  memset(buf, 0, sizeof(*buf));
  buf->f_type = 0x5346544e;  // NTFS
  buf->f_bsize = 4096;
  buf->f_frsize = 4096;
  buf->f_blocks = total.QuadPart / 4096;
  buf->f_bfree = free_b.QuadPart / 4096;
  buf->f_bavail = avail.QuadPart / 4096;
  buf->f_files = 10000000;
  buf->f_ffree = 8000000;
  buf->f_namelen = 255;
  return 0;
}

int idroid_win_fstatfs(int fd, struct idroid_statfs* buf) {
  FdObj* o = fd_get(fd);
  if (!o) {
    errno = EBADF;
    return -1;
  }
  std::string p = wide_to_utf8(o->win_path);
  o->release();
  return idroid_win_statfs(p.empty() ? "." : p.c_str(), buf);
}

int idroid_win_faccessat(int dirfd, const char* path, int mode, int flags) {
  (void)mode;
  struct idroid_stat st{};
  return idroid_win_fstatat(dirfd, path, &st, flags);
}

int idroid_win_access(const char* path, int mode) {
  return idroid_win_faccessat(kAtFdcwd, path, mode, 0);
}

int idroid_win_unlinkat(int dirfd, const char* path, int flags) {
  std::wstring wp = normalize_win_path(path, dirfd);
  BOOL ok = (flags & kAtRemovedir) ? RemoveDirectoryW(wp.c_str()) : DeleteFileW(wp.c_str());
  if (!ok) {
    DWORD err = GetLastError();
    if (!(flags & kAtRemovedir) && err == ERROR_ACCESS_DENIED) {
      SetFileAttributesW(wp.c_str(), FILE_ATTRIBUTE_NORMAL);
      ok = DeleteFileW(wp.c_str());
      err = GetLastError();
    }
    if (!ok) {
      errno = win_err_to_errno(err);
      return -1;
    }
  }
  return 0;
}

int idroid_win_unlink(const char* path) { return idroid_win_unlinkat(kAtFdcwd, path, 0); }
int idroid_win_rmdir(const char* path) { return idroid_win_unlinkat(kAtFdcwd, path, kAtRemovedir); }

int idroid_win_mkdirat(int dirfd, const char* path, uint32_t mode) {
  (void)mode;
  std::wstring wp = normalize_win_path(path, dirfd);
  if (!CreateDirectoryW(wp.c_str(), nullptr)) {
    errno = win_err_to_errno(GetLastError());
    return -1;
  }
  return 0;
}

int idroid_win_mkdir(const char* path, uint32_t mode) {
  return idroid_win_mkdirat(kAtFdcwd, path, mode);
}

int idroid_win_renameat2(int olddirfd, const char* oldpath, int newdirfd, const char* newpath,
                         unsigned int flags) {
  std::wstring src = normalize_win_path(oldpath, olddirfd);
  std::wstring dst = normalize_win_path(newpath, newdirfd);
  if (flags & 2 /*RENAME_EXCHANGE*/) {
    std::wstring tmp = src + L".idroid_swap_" + std::to_wstring(GetCurrentProcessId()) + L"_" +
                       std::to_wstring(GetCurrentThreadId());
    if (!MoveFileExW(src.c_str(), tmp.c_str(), MOVEFILE_WRITE_THROUGH)) {
      errno = win_err_to_errno(GetLastError());
      return -1;
    }
    if (!MoveFileExW(dst.c_str(), src.c_str(), MOVEFILE_WRITE_THROUGH)) {
      DWORD e = GetLastError();
      MoveFileExW(tmp.c_str(), src.c_str(), MOVEFILE_WRITE_THROUGH);
      errno = win_err_to_errno(e);
      return -1;
    }
    if (!MoveFileExW(tmp.c_str(), dst.c_str(), MOVEFILE_WRITE_THROUGH)) {
      DWORD e = GetLastError();
      MoveFileExW(src.c_str(), dst.c_str(), MOVEFILE_WRITE_THROUGH);
      MoveFileExW(tmp.c_str(), src.c_str(), MOVEFILE_WRITE_THROUGH);
      errno = win_err_to_errno(e);
      return -1;
    }
    return 0;
  }
  DWORD mflags = MOVEFILE_WRITE_THROUGH;
  if (!(flags & 1 /*RENAME_NOREPLACE*/)) mflags |= MOVEFILE_REPLACE_EXISTING;
  if (!MoveFileExW(src.c_str(), dst.c_str(), mflags)) {
    DWORD err = GetLastError();
    if (err == ERROR_ACCESS_DENIED && (mflags & MOVEFILE_REPLACE_EXISTING)) {
      DWORD attr = GetFileAttributesW(dst.c_str());
      if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_READONLY)) {
        SetFileAttributesW(dst.c_str(), attr & ~FILE_ATTRIBUTE_READONLY);
        if (MoveFileExW(src.c_str(), dst.c_str(), mflags)) return 0;
        err = GetLastError();
      }
    }
    errno = win_err_to_errno(err);
    return -1;
  }
  return 0;
}

int idroid_win_renameat(int olddirfd, const char* oldpath, int newdirfd, const char* newpath) {
  return idroid_win_renameat2(olddirfd, oldpath, newdirfd, newpath, 0);
}

int idroid_win_rename(const char* oldpath, const char* newpath) {
  return idroid_win_renameat2(kAtFdcwd, oldpath, kAtFdcwd, newpath, 0);
}

int idroid_win_linkat(int olddirfd, const char* oldpath, int newdirfd, const char* newpath,
                      int flags) {
  (void)flags;
  std::wstring src = normalize_win_path(oldpath, olddirfd);
  std::wstring dst = normalize_win_path(newpath, newdirfd);
  if (!CreateHardLinkW(dst.c_str(), src.c_str(), nullptr)) {
    errno = win_err_to_errno(GetLastError());
    return -1;
  }
  return 0;
}

int idroid_win_link(const char* oldpath, const char* newpath) {
  return idroid_win_linkat(kAtFdcwd, oldpath, kAtFdcwd, newpath, 0);
}

int idroid_win_symlinkat(const char* target, int newdirfd, const char* linkpath) {
  if (!target || !linkpath) {
    errno = EINVAL;
    return -1;
  }
  std::wstring wlink = normalize_win_path(linkpath, newdirfd);
  std::wstring wtgt = utf8_to_wide(target);
  for (wchar_t& c : wtgt) if (c == L'/') c = L'\\';
  DWORD sflags = SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE;
  DWORD ta = GetFileAttributesW(wtgt.c_str());
  if (ta != INVALID_FILE_ATTRIBUTES && (ta & FILE_ATTRIBUTE_DIRECTORY)) {
    sflags |= SYMBOLIC_LINK_FLAG_DIRECTORY;
  }
  if (CreateSymbolicLinkW(wlink.c_str(), wtgt.c_str(), sflags)) return 0;

  // Fallback without Developer Mode: write magic soft-symlink file.
  HANDLE h = CreateFileW(wlink.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_NEW,
                         FILE_ATTRIBUTE_NORMAL, nullptr);
  if (h == INVALID_HANDLE_VALUE) {
    errno = win_err_to_errno(GetLastError());
    return -1;
  }
  std::string payload = std::string(kSoftLinkMagic, kSoftLinkMagicLen) + target;
  DWORD wrote = 0;
  BOOL ok = WriteFile(h, payload.data(), static_cast<DWORD>(payload.size()), &wrote, nullptr);
  CloseHandle(h);
  if (!ok) {
    DeleteFileW(wlink.c_str());
    errno = EIO;
    return -1;
  }
  return 0;
}

int idroid_win_symlink(const char* target, const char* linkpath) {
  return idroid_win_symlinkat(target, kAtFdcwd, linkpath);
}

intptr_t idroid_win_readlinkat(int dirfd, const char* path, char* buf, size_t bufsiz) {
  if (!path || !buf || bufsiz == 0) {
    errno = EINVAL;
    return -1;
  }
  // Virtual /proc/self/fd/<N> and /proc/self/exe resolution for F_GETPATH / path::to_guest.
  if (strncmp(path, "/proc/self/fd/", 14) == 0) {
    int qfd = atoi(path + 14);
    FdObj* o = fd_get(qfd);
    if (!o || o->win_path.empty()) {
      if (o) o->release();
      errno = ENOENT;
      return -1;
    }
    std::wstring ws = o->win_path;
    o->release();
    if (ws.rfind(L"\\\\?\\", 0) == 0) ws = ws.substr(4);
    std::string u8 = wide_to_utf8(ws);
    for (char& c : u8) if (c == '\\') c = '/';
    size_t n = std::min(bufsiz, u8.size());
    memcpy(buf, u8.data(), n);
    return static_cast<intptr_t>(n);
  }
  if (strcmp(path, "/proc/self/exe") == 0) {
    wchar_t wexe[32768];
    DWORD len = GetModuleFileNameW(nullptr, wexe, 32768);
    if (len == 0) { errno = ENOENT; return -1; }
    std::string u8 = wide_to_utf8(std::wstring(wexe, len));
    for (char& c : u8) if (c == '\\') c = '/';
    size_t n = std::min(bufsiz, u8.size());
    memcpy(buf, u8.data(), n);
    return static_cast<intptr_t>(n);
  }
  std::wstring wp = normalize_win_path(path, dirfd);
  std::string tgt;
  if (!read_soft_symlink(wp, tgt) && !read_reparse_symlink(wp, tgt)) {
    DWORD a = GetFileAttributesW(wp.c_str());
    errno = (a == INVALID_FILE_ATTRIBUTES) ? ENOENT : EINVAL;
    return -1;
  }
  size_t n = std::min(bufsiz, tgt.size());
  memcpy(buf, tgt.data(), n);
  return static_cast<intptr_t>(n);
}

intptr_t idroid_win_readlink(const char* path, char* buf, size_t bufsiz) {
  return idroid_win_readlinkat(kAtFdcwd, path, buf, bufsiz);
}

int idroid_win_chmod(const char* path, uint32_t mode) {
  std::wstring wp = normalize_win_path(path, kAtFdcwd);
  DWORD a = GetFileAttributesW(wp.c_str());
  if (a == INVALID_FILE_ATTRIBUTES) {
    errno = win_err_to_errno(GetLastError());
    return -1;
  }
  if (mode & 0222) a &= ~FILE_ATTRIBUTE_READONLY;
  else a |= FILE_ATTRIBUTE_READONLY;
  SetFileAttributesW(wp.c_str(), a);
  return 0;
}

int idroid_win_fchmod(int fd, uint32_t mode) {
  FdObj* o = fd_get(fd);
  if (!o) {
    errno = EBADF;
    return -1;
  }
  std::string p = wide_to_utf8(o->win_path);
  o->release();
  if (p.empty()) return 0;
  return idroid_win_chmod(p.c_str(), mode);
}

int idroid_win_fchmodat(int dirfd, const char* path, uint32_t mode, int flags) {
  (void)flags;
  std::wstring wp = normalize_win_path(path, dirfd);
  return idroid_win_chmod(wide_to_utf8(wp).c_str(), mode);
}

int idroid_win_chown(const char*, uint32_t, uint32_t) { return 0; }
int idroid_win_fchown(int, uint32_t, uint32_t) { return 0; }
int idroid_win_fchownat(int, const char*, uint32_t, uint32_t, int) { return 0; }

int idroid_win_futimens(int fd, const struct timespec times[2]) {
  FdObj* o = fd_get(fd);
  if (!o) {
    errno = EBADF;
    return -1;
  }
  if (o->kind == FdKind::File || o->kind == FdKind::Dir) {
    FILETIME ft_a{}, ft_m{};
    FILETIME* pa = nullptr;
    FILETIME* pm = nullptr;
    if (!times) {
      GetSystemTimeAsFileTime(&ft_a);
      ft_m = ft_a;
      pa = &ft_a;
      pm = &ft_m;
    } else {
      constexpr long kUtimeNow = ((1L << 30) - 1L);
      constexpr long kUtimeOmit = ((1L << 30) - 2L);
      if (times[0].tv_nsec == kUtimeNow) {
        GetSystemTimeAsFileTime(&ft_a);
        pa = &ft_a;
      } else if (times[0].tv_nsec != kUtimeOmit) {
        ft_a = timespec_to_filetime(times[0]);
        pa = &ft_a;
      }
      if (times[1].tv_nsec == kUtimeNow) {
        GetSystemTimeAsFileTime(&ft_m);
        pm = &ft_m;
      } else if (times[1].tv_nsec != kUtimeOmit) {
        ft_m = timespec_to_filetime(times[1]);
        pm = &ft_m;
      }
    }
    SetFileTime(o->handle, nullptr, pa, pm);
  }
  o->release();
  return 0;
}

int idroid_win_utimensat(int dirfd, const char* path, const struct timespec times[2], int flags) {
  (void)flags;
  std::wstring wp = normalize_win_path(path, dirfd);
  HANDLE h = CreateFileW(wp.c_str(), FILE_WRITE_ATTRIBUTES,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                         OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
  if (h == INVALID_HANDLE_VALUE) {
    errno = win_err_to_errno(GetLastError());
    return -1;
  }
  auto* tmp = new FdObj();
  tmp->kind = FdKind::File;
  tmp->handle = h;
  int fd = fd_install(tmp, 0, true);
  if (fd < 0) {
    tmp->release();
    return -1;
  }
  int r = idroid_win_futimens(fd, times);
  fd_close(fd);
  return r;
}

int idroid_win_chdir(const char* path) {
  std::wstring wp = normalize_win_path(path, kAtFdcwd);
  if (!SetCurrentDirectoryW(wp.c_str())) {
    errno = win_err_to_errno(GetLastError());
    return -1;
  }
  return 0;
}

int idroid_win_fchdir(int fd) {
  FdObj* o = fd_get(fd);
  if (!o || o->win_path.empty()) {
    if (o) o->release();
    errno = EBADF;
    return -1;
  }
  BOOL ok = SetCurrentDirectoryW(o->win_path.c_str());
  DWORD err = GetLastError();
  o->release();
  if (!ok) {
    errno = win_err_to_errno(err);
    return -1;
  }
  return 0;
}

char* idroid_win_getcwd(char* buf, size_t size) {
  wchar_t wbuf[32768];
  DWORD n = GetCurrentDirectoryW(32768, wbuf);
  if (n == 0) {
    errno = EIO;
    return nullptr;
  }
  std::string u8 = wide_to_utf8(std::wstring(wbuf, n));
  for (char& c : u8) if (c == '\\') c = '/';
  if (!buf) {
    buf = static_cast<char*>(malloc(u8.size() + 1));
    if (!buf) return nullptr;
    memcpy(buf, u8.c_str(), u8.size() + 1);
    return buf;
  }
  if (u8.size() + 1 > size) {
    errno = ERANGE;
    return nullptr;
  }
  memcpy(buf, u8.c_str(), u8.size() + 1);
  return buf;
}

char* idroid_win_realpath(const char* path, char* resolved) {
  std::wstring wp = normalize_win_path(path, kAtFdcwd);
  wchar_t full[32768];
  DWORD n = GetFullPathNameW(wp.c_str(), 32768, full, nullptr);
  if (n == 0 || n >= 32768) {
    errno = ENOENT;
    return nullptr;
  }
  if (GetFileAttributesW(full) == INVALID_FILE_ATTRIBUTES) {
    errno = ENOENT;
    return nullptr;
  }
  std::wstring ws(full, n);
  if (ws.rfind(L"\\\\?\\", 0) == 0) ws = ws.substr(4);
  std::string u8 = wide_to_utf8(ws);
  for (char& c : u8) if (c == '\\') c = '/';
  if (!resolved) {
    resolved = static_cast<char*>(malloc(u8.size() + 1));
    if (!resolved) return nullptr;
  }
  memcpy(resolved, u8.c_str(), u8.size() + 1);
  return resolved;
}

uint32_t idroid_win_umask(uint32_t mask) {
  uint32_t old = g_umask;
  g_umask = mask & 0777;
  return old;
}

int idroid_win_isatty(int fd) {
  FdObj* o = fd_get(fd);
  if (!o) return 0;
  DWORD mode = 0;
  int tty = (o->kind == FdKind::File && GetConsoleMode(o->handle, &mode)) ? 1 : 0;
  o->release();
  return tty;
}

// Linux linux_dirent64 layout used by bsd_fs.cpp
struct LinuxDirent64 {
  uint64_t d_ino;
  int64_t d_off;
  uint16_t d_reclen;
  uint8_t d_type;
  char d_name[];
};

intptr_t idroid_win_getdents64(int fd, void* dirp, size_t count) {
  FdObj* o = fd_get(fd);
  if (!o || o->kind != FdKind::Dir) {
    if (o) o->release();
    errno = o ? ENOTDIR : EBADF;
    return -1;
  }
  AcquireSRWLockExclusive(&o->lock);
  if (o->find_done) {
    ReleaseSRWLockExclusive(&o->lock);
    o->release();
    return 0;
  }
  uint8_t* out = static_cast<uint8_t*>(dirp);
  size_t pos = 0;
  WIN32_FIND_DATAW fd_data{};

  while (true) {
    BOOL have = FALSE;
    if (o->find_handle == INVALID_HANDLE_VALUE) {
      std::wstring pat = o->win_path;
      if (!pat.empty() && pat.back() != L'\\') pat.push_back(L'\\');
      pat.push_back(L'*');
      o->find_handle = FindFirstFileW(pat.c_str(), &fd_data);
      have = (o->find_handle != INVALID_HANDLE_VALUE);
    } else {
      have = FindNextFileW(o->find_handle, &fd_data);
    }
    if (!have) {
      o->find_done = true;
      break;
    }
    std::string name = wide_to_utf8(fd_data.cFileName);
    size_t reclen = (offsetof(LinuxDirent64, d_name) + name.size() + 1 + 7) & ~size_t{7};
    if (pos + reclen > count) {
      // Buffer full: rewind only if we couldn't emit even 1 entry.
      if (pos == 0) {
        ReleaseSRWLockExclusive(&o->lock);
        o->release();
        errno = EINVAL;
        return -1;
      }
      break;
    }
    auto* de = reinterpret_cast<LinuxDirent64*>(out + pos);
    std::wstring child_w = o->win_path + L"\\" + fd_data.cFileName;
    de->d_ino = hash_path_ino(child_w);
    de->d_off = static_cast<int64_t>(++o->dir_pos);
    de->d_reclen = static_cast<uint16_t>(reclen);
    if (fd_data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) de->d_type = kDtLnk;
    else if (fd_data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) de->d_type = kDtDir;
    else de->d_type = kDtReg;
    memcpy(de->d_name, name.c_str(), name.size() + 1);
    pos += reclen;
  }
  ReleaseSRWLockExclusive(&o->lock);
  o->release();
  return static_cast<intptr_t>(pos);
}

struct idroid_DIR* idroid_win_fdopendir(int fd) {
  FdObj* o = fd_get(fd);
  if (!o || o->kind != FdKind::Dir) {
    if (o) o->release();
    errno = o ? ENOTDIR : EBADF;
    return nullptr;
  }
  auto* d = new idroid_DIR_impl();
  d->fd = fd;
  d->owns_fd = true;
  d->pattern = o->win_path;
  if (!d->pattern.empty() && d->pattern.back() != L'\\') d->pattern.push_back(L'\\');
  d->pattern.push_back(L'*');
  d->find = INVALID_HANDLE_VALUE;
  d->done = false;
  o->release();
  return reinterpret_cast<struct idroid_DIR*>(d);
}

struct idroid_DIR* idroid_win_opendir(const char* name) {
  int fd = idroid_win_open(name, kORdonly | kODirectory | kOCloexec);
  if (fd < 0) return nullptr;
  auto* d = idroid_win_fdopendir(fd);
  if (!d) idroid_win_close(fd);
  return d;
}

struct idroid_dirent* idroid_win_readdir(struct idroid_DIR* dirp) {
  auto* d = reinterpret_cast<idroid_DIR_impl*>(dirp);
  if (!d || d->done) return nullptr;
  WIN32_FIND_DATAW fd_data{};
  BOOL have = FALSE;
  if (d->find == INVALID_HANDLE_VALUE) {
    d->find = FindFirstFileW(d->pattern.c_str(), &fd_data);
    have = (d->find != INVALID_HANDLE_VALUE);
  } else {
    have = FindNextFileW(d->find, &fd_data);
  }
  if (!have) {
    d->done = true;
    return nullptr;
  }
  std::string name = wide_to_utf8(fd_data.cFileName);
  memset(&d->cur, 0, sizeof(d->cur));
  d->cur.d_ino = hash_path_ino(d->pattern + fd_data.cFileName);
  d->cur.d_reclen = sizeof(d->cur);
  if (fd_data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) d->cur.d_type = kDtLnk;
  else if (fd_data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) d->cur.d_type = kDtDir;
  else d->cur.d_type = kDtReg;
  snprintf(d->cur.d_name, sizeof(d->cur.d_name), "%s", name.c_str());
  return &d->cur;
}

int idroid_win_closedir(struct idroid_DIR* dirp) {
  auto* d = reinterpret_cast<idroid_DIR_impl*>(dirp);
  if (!d) return -1;
  if (d->find != INVALID_HANDLE_VALUE) FindClose(d->find);
  if (d->owns_fd) idroid_win_close(d->fd);
  delete d;
  return 0;
}

void idroid_win_rewinddir(struct idroid_DIR* dirp) {
  auto* d = reinterpret_cast<idroid_DIR_impl*>(dirp);
  if (!d) return;
  if (d->find != INVALID_HANDLE_VALUE) {
    FindClose(d->find);
    d->find = INVALID_HANDLE_VALUE;
  }
  d->done = false;
}

// ---- Extended attributes via NTFS Alternate Data Streams (path:xattr.<name>) ----
static std::wstring ads_path(const std::wstring& base, const char* name) {
  std::wstring s = base + L":idroid_xa_";
  for (const char* p = name; p && *p; ++p) {
    char c = *p;
    if (c == ':' || c == '\\' || c == '/' || c == '*' || c == '?') c = '_';
    s.push_back(static_cast<wchar_t>(static_cast<unsigned char>(c)));
  }
  return s;
}

static intptr_t getxattr_w(const std::wstring& base, const char* name, void* value, size_t size) {
  std::wstring sp = ads_path(base, name);
  HANDLE h = CreateFileW(sp.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                         OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (h == INVALID_HANDLE_VALUE) {
    errno = ENODATA;
    return -1;
  }
  LARGE_INTEGER sz{};
  GetFileSizeEx(h, &sz);
  if (size == 0) {
    CloseHandle(h);
    return static_cast<intptr_t>(sz.QuadPart);
  }
  if (static_cast<size_t>(sz.QuadPart) > size) {
    CloseHandle(h);
    errno = ERANGE;
    return -1;
  }
  vm_ensure_faulted(value, static_cast<size_t>(sz.QuadPart), true);
  DWORD got = 0;
  ReadFile(h, value, static_cast<DWORD>(sz.QuadPart), &got, nullptr);
  CloseHandle(h);
  return static_cast<intptr_t>(got);
}

static int setxattr_w(const std::wstring& base, const char* name, const void* value, size_t size,
                      int flags) {
  (void)flags;
  std::wstring sp = ads_path(base, name);
  HANDLE h = CreateFileW(sp.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                         CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (h == INVALID_HANDLE_VALUE) {
    errno = win_err_to_errno(GetLastError());
    return -1;
  }
  DWORD wrote = 0;
  if (size > 0) {
    vm_ensure_faulted(value, size, false);
    WriteFile(h, value, static_cast<DWORD>(size), &wrote, nullptr);
  }
  CloseHandle(h);
  return 0;
}

static int removexattr_w(const std::wstring& base, const char* name) {
  std::wstring sp = ads_path(base, name);
  if (!DeleteFileW(sp.c_str())) {
    errno = ENODATA;
    return -1;
  }
  return 0;
}

intptr_t idroid_win_getxattr(const char* path, const char* name, void* value, size_t size) {
  return getxattr_w(normalize_win_path(path, kAtFdcwd), name, value, size);
}
intptr_t idroid_win_lgetxattr(const char* path, const char* name, void* value, size_t size) {
  return getxattr_w(normalize_win_path(path, kAtFdcwd), name, value, size);
}
intptr_t idroid_win_fgetxattr(int fd, const char* name, void* value, size_t size) {
  FdObj* o = fd_get(fd);
  if (!o) { errno = EBADF; return -1; }
  std::wstring wp = o->win_path;
  o->release();
  return getxattr_w(wp, name, value, size);
}
int idroid_win_setxattr(const char* path, const char* name, const void* value, size_t size, int flags) {
  return setxattr_w(normalize_win_path(path, kAtFdcwd), name, value, size, flags);
}
int idroid_win_lsetxattr(const char* path, const char* name, const void* value, size_t size, int flags) {
  return setxattr_w(normalize_win_path(path, kAtFdcwd), name, value, size, flags);
}
int idroid_win_fsetxattr(int fd, const char* name, const void* value, size_t size, int flags) {
  FdObj* o = fd_get(fd);
  if (!o) { errno = EBADF; return -1; }
  std::wstring wp = o->win_path;
  o->release();
  return setxattr_w(wp, name, value, size, flags);
}
int idroid_win_removexattr(const char* path, const char* name) {
  return removexattr_w(normalize_win_path(path, kAtFdcwd), name);
}
int idroid_win_lremovexattr(const char* path, const char* name) {
  return removexattr_w(normalize_win_path(path, kAtFdcwd), name);
}
int idroid_win_fremovexattr(int fd, const char* name) {
  FdObj* o = fd_get(fd);
  if (!o) { errno = EBADF; return -1; }
  std::wstring wp = o->win_path;
  o->release();
  return removexattr_w(wp, name);
}
intptr_t idroid_win_listxattr(const char*, char*, size_t) { return 0; }
intptr_t idroid_win_llistxattr(const char*, char*, size_t) { return 0; }
intptr_t idroid_win_flistxattr(int, char*, size_t) { return 0; }

// ---- VM C exports ----
void* idroid_win_mmap(void* addr, size_t len, int prot, int flags, int fd, int64_t offset) {
  return vm_mmap(addr, len, prot, flags, fd, offset);
}
int idroid_win_munmap(void* addr, size_t len) { return vm_munmap(addr, len); }
int idroid_win_mprotect(void* addr, size_t len, int prot) { return vm_mprotect(addr, len, prot); }
int idroid_win_madvise(void* addr, size_t len, int advice) { return vm_madvise(addr, len, advice); }
void* idroid_win_mremap(void* old_addr, size_t old_size, size_t new_size, int flags, ...) {
  void* new_addr = nullptr;
  if (flags & 2 /*MREMAP_FIXED*/) {
    va_list ap;
    va_start(ap, flags);
    new_addr = va_arg(ap, void*);
    va_end(ap);
  }
  return vm_mremap(old_addr, old_size, new_size, flags, new_addr);
}
int idroid_win_msync(void* addr, size_t len, int flags) {
  (void)flags;
  FlushViewOfFile(addr, len);
  return 0;
}
int idroid_win_mlock(const void* addr, size_t len) {
  return VirtualLock(const_cast<void*>(addr), len) ? 0 : -1;
}
int idroid_win_munlock(const void* addr, size_t len) {
  return VirtualUnlock(const_cast<void*>(addr), len) ? 0 : -1;
}
int idroid_win_mincore(void*, size_t len, unsigned char* vec) {
  size_t pages = (len + 4095) / 4096;
  memset(vec, 1, pages);
  return 0;
}
int idroid_win_memfd_create(const char* name, unsigned int flags) {
  return vm_memfd_create(name, flags);
}

}  // extern "C"

#endif  // _WIN32
