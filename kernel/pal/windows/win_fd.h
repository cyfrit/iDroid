// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#if defined(_WIN32)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

namespace idroid::win {

enum class FdKind : uint8_t {
  None = 0,
  File,
  Dir,
  Socket,
  Pipe,      // Loopback TCP socket endpoint (WSAPoll-compatible!)
  EventFd,   // Atomic counter + loopback wake socketpair
  TimerFd,   // Deadline/interval + loopback wake socketpair
  Epoll,     // Epoll interest table
  MemFile,   // Pagefile-backed HANDLE (memfd_create)
  Section,   // Pure Win32 section HANDLE (CreateFileMappingW / DuplicateHandle, e.g. GPU BAR2/RAM)
  Inotify,   // Lightweight inotify stub/fd
};

struct EpollItem {
  int fd;
  uint32_t events;
  uint64_t data;
  bool disabled = false;    // EPOLLONESHOT fired until re-armed by EPOLL_CTL_MOD
  uint32_t last_ready = 0;  // last observed ready mask for EPOLLET edge detection
};

struct FdObj {
  std::atomic<uint32_t> refs{1};
  FdKind kind = FdKind::None;

  HANDLE handle = INVALID_HANDLE_VALUE;   // File, Dir, MemFile
  SOCKET sock = INVALID_SOCKET;           // Socket, Pipe, or wake read-end (EventFd/TimerFd)
  SOCKET wake_tx = INVALID_SOCKET;        // Wake write-end (EventFd/TimerFd)

  int domain = 0;                         // AF_INET / AF_INET6 / AF_UNIX
  int sock_type = 0;                      // SOCK_STREAM / SOCK_DGRAM / SOCK_SEQPACKET
  int sock_proto = 0;

  int open_flags = 0;                     // O_RDONLY / O_WRONLY / O_RDWR / O_APPEND / O_NONBLOCK
  uint64_t file_size = 0;                 // MemFile logical size
  std::wstring win_path;                  // Full Win32 path (for openat / fstat / realpath)
  std::string unix_path;                  // Bound AF_UNIX path (if any)

  // EventFd / TimerFd state
  SRWLOCK lock = SRWLOCK_INIT;
  uint64_t counter = 0;
  bool semaphore_mode = false;
  uint64_t timer_expire_ns = 0;
  uint64_t timer_interval_ns = 0;

  // Dir enumeration cursor (for getdents64)
  HANDLE find_handle = INVALID_HANDLE_VALUE;
  bool find_done = false;
  uint64_t dir_pos = 0;

  // Epoll interest list
  std::vector<EpollItem> epoll_items;

  void retain() { refs.fetch_add(1, std::memory_order_relaxed); }
  void release();
};

inline constexpr int kMaxFds = 32768;

// Initializes Winsock2 and seeds fds 0/1/2 from Win32 std handles.
void fd_init();

// Allocates the lowest available fd >= min_fd, taking ownership of one ref on `obj`.
int fd_install(FdObj* obj, int min_fd = 0, bool cloexec = false);
// Installs `obj` at exact `target_fd` (closing any previous entry).
int fd_install_at(int target_fd, FdObj* obj, bool cloexec = false);
// Looks up `fd` and increments refcount; caller must call `obj->release()`.
FdObj* fd_get(int fd);
// Closes `fd` (removes slot and drops one ref).
int fd_close(int fd);
// Duplicates `oldfd` to lowest >= min_fd.
int fd_dup(int oldfd, int min_fd, bool cloexec);
// Duplicates `oldfd` to `newfd`.
int fd_dup2(int oldfd, int newfd, bool cloexec);

bool fd_get_cloexec(int fd);
int fd_set_cloexec(int fd, bool cloexec);
int fd_set_nonblock(int fd, bool nonblock);
bool fd_is_nonblock(int fd);

// Creates a connected loopback TCP socketpair (non-blocking optional).
bool make_loopback_pair(SOCKET out[2], bool nonblock);

// Path conversion helpers: UTF-8 POSIX/host path <-> extended Win32 wide path.
std::wstring utf8_to_wide(const char* s);
std::string wide_to_utf8(const std::wstring& w);
std::wstring normalize_win_path(const char* path, int dirfd = -100 /*AT_FDCWD*/);

// Maps GetLastError() / WSAGetLastError() to POSIX errno.
int win_err_to_errno(DWORD err);
int wsa_err_to_errno(int err);

// Snapshot all non-cloexec fds for Windows child process inheritance.
struct InheritEntry {
  int fd;
  FdObj* obj;
};
void fd_collect_inheritable(std::vector<InheritEntry>& out);

// Exports raw Win32 handle metadata of `fd` for cross-process fileport DuplicateHandle.
bool fd_export_handle(int fd, uint64_t* out_handle, uint8_t* out_kind, int* out_flags,
                      char* out_path, size_t path_cap);

}  // namespace idroid::win

#endif  // _WIN32
