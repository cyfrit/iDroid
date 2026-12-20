// SPDX-License-Identifier: GPL-3.0-or-later
#if defined(_WIN32)

#include "win_fd.h"

#include <cerrno>
#include <cstring>

namespace idroid::win {
namespace {

struct Slot {
  FdObj* obj = nullptr;
  bool cloexec = false;
};

SRWLOCK g_fd_lock = SRWLOCK_INIT;
Slot g_slots[kMaxFds];
bool g_inited = false;

}  // namespace

void FdObj::release() {
  if (refs.fetch_sub(1, std::memory_order_acq_rel) != 1) return;
  if (find_handle != INVALID_HANDLE_VALUE) {
    FindClose(find_handle);
    find_handle = INVALID_HANDLE_VALUE;
  }
  if (handle != INVALID_HANDLE_VALUE && handle != nullptr) {
    // Do not close inherited standard console handles on exit if accidentally closed;
    // normal files/pipes/memfiles are always closed.
    CloseHandle(handle);
    handle = INVALID_HANDLE_VALUE;
  }
  if (sock != INVALID_SOCKET) {
    closesocket(sock);
    sock = INVALID_SOCKET;
  }
  if (wake_tx != INVALID_SOCKET) {
    closesocket(wake_tx);
    wake_tx = INVALID_SOCKET;
  }
  delete this;
}

void fd_init() {
  AcquireSRWLockExclusive(&g_fd_lock);
  if (g_inited) {
    ReleaseSRWLockExclusive(&g_fd_lock);
    return;
  }
  g_inited = true;
  WSADATA wsa{};
  WSAStartup(MAKEWORD(2, 2), &wsa);

  const DWORD std_ids[3] = {STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE};
  const int std_flags[3] = {0 /*O_RDONLY*/, 1 /*O_WRONLY*/, 1 /*O_WRONLY*/};
  for (int i = 0; i < 3; ++i) {
    HANDLE h = GetStdHandle(std_ids[i]);
    if (h != INVALID_HANDLE_VALUE && h != nullptr) {
      HANDLE dup = INVALID_HANDLE_VALUE;
      if (DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &dup, 0, FALSE,
                          DUPLICATE_SAME_ACCESS)) {
        auto* o = new FdObj();
        o->kind = FdKind::File;
        o->handle = dup;
        o->open_flags = std_flags[i];
        g_slots[i] = {o, false};
      }
    }
  }
  ReleaseSRWLockExclusive(&g_fd_lock);
}

int fd_install(FdObj* obj, int min_fd, bool cloexec) {
  if (!obj) {
    errno = EINVAL;
    return -1;
  }
  if (min_fd < 0) min_fd = 0;
  if (!g_inited) fd_init();
  AcquireSRWLockExclusive(&g_fd_lock);
  for (int i = min_fd; i < kMaxFds; ++i) {
    if (!g_slots[i].obj) {
      g_slots[i] = {obj, cloexec};
      ReleaseSRWLockExclusive(&g_fd_lock);
      return i;
    }
  }
  ReleaseSRWLockExclusive(&g_fd_lock);
  errno = EMFILE;
  return -1;
}

int fd_install_at(int target_fd, FdObj* obj, bool cloexec) {
  if (target_fd < 0 || target_fd >= kMaxFds || !obj) {
    errno = EBADF;
    return -1;
  }
  if (!g_inited) fd_init();
  FdObj* old = nullptr;
  AcquireSRWLockExclusive(&g_fd_lock);
  old = g_slots[target_fd].obj;
  g_slots[target_fd] = {obj, cloexec};
  ReleaseSRWLockExclusive(&g_fd_lock);
  if (old) old->release();
  return target_fd;
}

FdObj* fd_get(int fd) {
  if (fd < 0 || fd >= kMaxFds) return nullptr;
  if (!g_inited) fd_init();
  AcquireSRWLockShared(&g_fd_lock);
  FdObj* o = g_slots[fd].obj;
  if (o) o->retain();
  ReleaseSRWLockShared(&g_fd_lock);
  return o;
}

int fd_close(int fd) {
  if (fd < 0 || fd >= kMaxFds) {
    errno = EBADF;
    return -1;
  }
  FdObj* old = nullptr;
  AcquireSRWLockExclusive(&g_fd_lock);
  old = g_slots[fd].obj;
  g_slots[fd] = {nullptr, false};
  ReleaseSRWLockExclusive(&g_fd_lock);
  if (!old) {
    errno = EBADF;
    return -1;
  }
  old->release();
  return 0;
}

int fd_dup(int oldfd, int min_fd, bool cloexec) {
  FdObj* o = fd_get(oldfd);
  if (!o) {
    errno = EBADF;
    return -1;
  }
  int nfd = fd_install(o, min_fd, cloexec);
  if (nfd < 0) o->release();
  return nfd;
}

int fd_dup2(int oldfd, int newfd, bool cloexec) {
  if (newfd < 0 || newfd >= kMaxFds) {
    errno = EBADF;
    return -1;
  }
  FdObj* o = fd_get(oldfd);
  if (!o) {
    errno = EBADF;
    return -1;
  }
  if (oldfd == newfd) {
    o->release();
    return newfd;
  }
  return fd_install_at(newfd, o, cloexec);
}

bool fd_get_cloexec(int fd) {
  if (fd < 0 || fd >= kMaxFds) return false;
  AcquireSRWLockShared(&g_fd_lock);
  bool c = g_slots[fd].obj ? g_slots[fd].cloexec : false;
  ReleaseSRWLockShared(&g_fd_lock);
  return c;
}

int fd_set_cloexec(int fd, bool cloexec) {
  if (fd < 0 || fd >= kMaxFds) {
    errno = EBADF;
    return -1;
  }
  AcquireSRWLockExclusive(&g_fd_lock);
  if (!g_slots[fd].obj) {
    ReleaseSRWLockExclusive(&g_fd_lock);
    errno = EBADF;
    return -1;
  }
  g_slots[fd].cloexec = cloexec;
  ReleaseSRWLockExclusive(&g_fd_lock);
  return 0;
}

int fd_set_nonblock(int fd, bool nonblock) {
  FdObj* o = fd_get(fd);
  if (!o) {
    errno = EBADF;
    return -1;
  }
  constexpr int kONonblock = 04000;
  AcquireSRWLockExclusive(&o->lock);
  if (nonblock)
    o->open_flags |= kONonblock;
  else
    o->open_flags &= ~kONonblock;
  if (o->sock != INVALID_SOCKET &&
      (o->kind == FdKind::Socket || o->kind == FdKind::Pipe)) {
    u_long mode = nonblock ? 1 : 0;
    ioctlsocket(o->sock, FIONBIO, &mode);
  }
  ReleaseSRWLockExclusive(&o->lock);
  o->release();
  return 0;
}

bool fd_is_nonblock(int fd) {
  FdObj* o = fd_get(fd);
  if (!o) return false;
  constexpr int kONonblock = 04000;
  bool nb = (o->open_flags & kONonblock) != 0;
  o->release();
  return nb;
}

bool make_loopback_pair(SOCKET out[2], bool nonblock) {
  if (!g_inited) fd_init();
  out[0] = INVALID_SOCKET;
  out[1] = INVALID_SOCKET;
  SOCKET listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (listener == INVALID_SOCKET) return false;

  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  if (bind(listener, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
      listen(listener, 1) != 0) {
    closesocket(listener);
    return false;
  }
  int alen = sizeof(addr);
  if (getsockname(listener, reinterpret_cast<sockaddr*>(&addr), &alen) != 0) {
    closesocket(listener);
    return false;
  }

  SOCKET s1 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (s1 == INVALID_SOCKET) {
    closesocket(listener);
    return false;
  }
  if (connect(s1, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    closesocket(s1);
    closesocket(listener);
    return false;
  }
  SOCKET s0 = accept(listener, nullptr, nullptr);
  closesocket(listener);
  if (s0 == INVALID_SOCKET) {
    closesocket(s1);
    return false;
  }
  int one = 1;
  setsockopt(s0, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof(one));
  setsockopt(s1, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof(one));
  if (nonblock) {
    u_long nb = 1;
    ioctlsocket(s0, FIONBIO, &nb);
    ioctlsocket(s1, FIONBIO, &nb);
  }
  out[0] = s0;
  out[1] = s1;
  return true;
}

std::wstring utf8_to_wide(const char* s) {
  if (!s || !*s) return {};
  int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, nullptr, 0);
  if (n <= 1) return {};
  std::wstring out(static_cast<size_t>(n - 1), L'\0');
  MultiByteToWideChar(CP_UTF8, 0, s, -1, out.data(), n);
  return out;
}

std::string wide_to_utf8(const std::wstring& w) {
  if (w.empty()) return {};
  int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                              nullptr, 0, nullptr, nullptr);
  if (n <= 0) return {};
  std::string out(static_cast<size_t>(n), '\0');
  WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                      out.data(), n, nullptr, nullptr);
  return out;
}

std::wstring normalize_win_path(const char* path, int dirfd) {
  if (!path) return {};
  std::wstring p = utf8_to_wide(path);
  for (wchar_t& c : p) {
    if (c == L'/') c = L'\\';
  }
  bool is_abs = false;
  if (p.size() >= 2 && p[1] == L':') is_abs = true;
  if (p.size() >= 2 && p[0] == L'\\' && p[1] == L'\\') is_abs = true;

  std::wstring full;
  if (!is_abs && dirfd != -100 /*AT_FDCWD*/ && dirfd >= 0) {
    FdObj* dir = fd_get(dirfd);
    if (dir) {
      if (!dir->win_path.empty()) {
        full = dir->win_path;
        if (!full.empty() && full.back() != L'\\') full.push_back(L'\\');
        full += p;
      }
      dir->release();
    }
  }
  if (full.empty()) full = std::move(p);

  // Strip trailing backslash except root drive "C:\"
  while (full.size() > 3 && full.back() == L'\\') full.pop_back();

  // Add \\?\ extended-length prefix for long paths (>240 chars) that are absolute drive paths.
  if (full.size() >= 240 && full.size() >= 3 && full[1] == L':' && full[2] == L'\\' &&
      full.rfind(L"\\\\?\\", 0) != 0) {
    wchar_t canon[32768];
    DWORD len = GetFullPathNameW(full.c_str(), 32768, canon, nullptr);
    if (len > 0 && len < 32760) {
      full = std::wstring(L"\\\\?\\") + std::wstring(canon, len);
    }
  }
  return full;
}

int win_err_to_errno(DWORD err) {
  switch (err) {
    case ERROR_SUCCESS: return 0;
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case ERROR_INVALID_DRIVE:
    case ERROR_NO_MORE_FILES: return ENOENT;
    case ERROR_ACCESS_DENIED:
    case ERROR_SHARING_VIOLATION:
    case ERROR_LOCK_VIOLATION: return EACCES;
    case ERROR_INVALID_HANDLE: return EBADF;
    case ERROR_NOT_ENOUGH_MEMORY:
    case ERROR_OUTOFMEMORY: return ENOMEM;
    case ERROR_FILE_EXISTS:
    case ERROR_ALREADY_EXISTS: return EEXIST;
    case ERROR_DIR_NOT_EMPTY: return ENOTEMPTY;
    case ERROR_DIRECTORY: return ENOTDIR;
    case ERROR_CANNOT_MAKE:
    case ERROR_PRIVILEGE_NOT_HELD: return EPERM;
    case ERROR_BROKEN_PIPE:
    case ERROR_NO_DATA: return EPIPE;
    case ERROR_DISK_FULL: return ENOSPC;
    case ERROR_NOT_SAME_DEVICE: return EXDEV;
    case ERROR_TOO_MANY_OPEN_FILES: return EMFILE;
    case ERROR_FILENAME_EXCED_RANGE: return ENAMETOOLONG;
    case ERROR_INVALID_PARAMETER:
    case ERROR_INVALID_NAME: return EINVAL;
    case ERROR_IO_PENDING: return EAGAIN;
    default: return EIO;
  }
}

int wsa_err_to_errno(int err) {
  switch (err) {
    case 0: return 0;
    case WSAEWOULDBLOCK: return EAGAIN;
    case WSAEINPROGRESS: return EINPROGRESS;
    case WSAEALREADY: return EALREADY;
    case WSAENOTSOCK: return ENOTSOCK;
    case WSAEDESTADDRREQ: return EDESTADDRREQ;
    case WSAEMSGSIZE: return EMSGSIZE;
    case WSAEPROTOTYPE: return EPROTOTYPE;
    case WSAENOPROTOOPT: return ENOPROTOOPT;
    case WSAEPROTONOSUPPORT: return EPROTONOSUPPORT;
    case WSAEOPNOTSUPP: return EOPNOTSUPP;
    case WSAEAFNOSUPPORT: return EAFNOSUPPORT;
    case WSAEADDRINUSE: return EADDRINUSE;
    case WSAEADDRNOTAVAIL: return EADDRNOTAVAIL;
    case WSAENETDOWN: return ENETDOWN;
    case WSAENETUNREACH: return ENETUNREACH;
    case WSAECONNABORTED: return ECONNABORTED;
    case WSAECONNRESET: return ECONNRESET;
    case WSAENOBUFS: return ENOBUFS;
    case WSAEISCONN: return EISCONN;
    case WSAENOTCONN: return ENOTCONN;
    case WSAETIMEDOUT: return ETIMEDOUT;
    case WSAECONNREFUSED: return ECONNREFUSED;
    case WSAEHOSTUNREACH: return EHOSTUNREACH;
    case WSAEINTR: return EINTR;
    case WSAEBADF: return EBADF;
    case WSAEACCES: return EACCES;
    case WSAEFAULT: return EFAULT;
    case WSAEINVAL: return EINVAL;
    case WSAEMFILE: return EMFILE;
    default: return EIO;
  }
}

void fd_collect_inheritable(std::vector<InheritEntry>& out) {
  out.clear();
  AcquireSRWLockShared(&g_fd_lock);
  for (int i = 0; i < kMaxFds; ++i) {
    if (g_slots[i].obj && !g_slots[i].cloexec) {
      g_slots[i].obj->retain();
      out.push_back({i, g_slots[i].obj});
    }
  }
  ReleaseSRWLockShared(&g_fd_lock);
}

bool fd_export_handle(int fd, uint64_t* out_handle, uint8_t* out_kind, int* out_flags,
                      char* out_path, size_t path_cap) {
  FdObj* o = fd_get(fd);
  if (!o) return false;
  bool ok = false;
  if ((o->kind == FdKind::File || o->kind == FdKind::Dir || o->kind == FdKind::MemFile) &&
      o->handle != INVALID_HANDLE_VALUE && o->handle != nullptr) {
    if (out_handle) *out_handle = reinterpret_cast<uint64_t>(o->handle);
    if (out_kind) *out_kind = static_cast<uint8_t>(o->kind);
    if (out_flags) *out_flags = o->open_flags;
    if (out_path && path_cap > 0) {
      std::string u8 = wide_to_utf8(o->win_path);
      snprintf(out_path, path_cap, "%s", u8.c_str());
    }
    ok = true;
  }
  o->release();
  return ok;
}

}  // namespace idroid::win

extern "C" int idroid_win_wrap_section(void* section_handle, uint64_t size) {
  if (!section_handle || section_handle == INVALID_HANDLE_VALUE) {
    errno = EINVAL;
    return -1;
  }
  auto* obj = new idroid::win::FdObj();
  obj->kind = idroid::win::FdKind::Section;
  obj->handle = static_cast<HANDLE>(section_handle);
  obj->open_flags = 2;  // O_RDWR
  obj->file_size = size;
  int fd = idroid::win::fd_install(obj, 0, true /*cloexec*/);
  if (fd < 0) obj->release();
  return fd;
}

#endif  // _WIN32
