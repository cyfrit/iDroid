// SPDX-License-Identifier: GPL-3.0-or-later
#if defined(_WIN32)

#include "win_proc.h"
#include "win_fd.h"
#include "win_shm.h"
#include "win_vm.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <unordered_map>
#include <vector>

namespace idroid::win {
namespace {

SRWLOCK g_child_lock = SRWLOCK_INIT;
std::unordered_map<uint32_t, HANDLE> g_children;
std::unordered_map<uint32_t, int> g_exited_children;

}  // namespace

void win_register_child(uint32_t win_pid, void* proc_handle) {
  AcquireSRWLockExclusive(&g_child_lock);
  g_children[win_pid] = static_cast<HANDLE>(proc_handle);
  ReleaseSRWLockExclusive(&g_child_lock);
}

void win_register_exited_child(uint32_t fake_host_pid, int posix_status) {
  AcquireSRWLockExclusive(&g_child_lock);
  g_exited_children[fake_host_pid] = posix_status;
  ReleaseSRWLockExclusive(&g_child_lock);
}

int win_spawn_child_process(WinSpawnBundle* bundle) {
  if (!bundle) {
    errno = EINVAL;
    return -1;
  }
  wchar_t exe_path[32768];
  DWORD n = GetModuleFileNameW(nullptr, exe_path, 32768);
  if (n == 0 || n >= 32768) {
    errno = EIO;
    return -1;
  }

  wchar_t cmdline[32768 + 256];
  _snwprintf(cmdline, 32768 + 256, L"\"%ls\" --win-child %hs %llx", exe_path, shm_session_id(),
             static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(bundle)));

  STARTUPINFOW si{};
  si.cb = sizeof(si);
  HANDLE h_err = GetStdHandle(STD_ERROR_HANDLE);
  HANDLE h_out = GetStdHandle(STD_OUTPUT_HANDLE);
  HANDLE h_in = GetStdHandle(STD_INPUT_HANDLE);
  if (h_err && h_err != INVALID_HANDLE_VALUE) {
    SetHandleInformation(h_err, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = h_in;
    si.hStdOutput = h_out;
    si.hStdError = h_err;
  }
  PROCESS_INFORMATION pi{};
  bundle->ready.store(0, std::memory_order_release);

  if (!CreateProcessW(exe_path, cmdline, nullptr, nullptr,
                      (si.dwFlags & STARTF_USESTDHANDLES) ? TRUE : FALSE, CREATE_SUSPENDED, nullptr,
                      nullptr, &si, &pi)) {
    errno = win_err_to_errno(GetLastError());
    return -1;
  }

  // Collect inheritable non-cloexec fds plus any cloexec fd explicitly referenced by
  // DUP2 (type 2) or INHERIT (type 3) file actions.
  std::vector<InheritEntry> inherit;
  fd_collect_inheritable(inherit);
  for (int i = 0; i < bundle->n_actions; ++i) {
    const WinSpawnAction& act = bundle->actions[i];
    if (act.type != 2 && act.type != 3) continue;
    bool already = false;
    for (const auto& e : inherit) {
      if (e.fd == act.fd) {
        already = true;
        break;
      }
    }
    if (!already) {
      if (FdObj* obj = fd_get(act.fd)) {
        inherit.push_back({act.fd, obj});
      }
    }
  }
  int out_n = 0;
  for (auto& e : inherit) {
    if (out_n >= 256) {
      e.obj->release();
      continue;
    }
    WinSpawnFd& dst = bundle->fds[out_n];
    memset(&dst, 0, sizeof(dst));
    dst.guest_fd = e.fd;
    dst.kind = static_cast<uint8_t>(e.obj->kind);
    dst.open_flags = e.obj->open_flags;
    dst.domain = e.obj->domain;
    dst.sock_type = e.obj->sock_type;
    dst.sock_proto = e.obj->sock_proto;
    std::string u8 = wide_to_utf8(e.obj->win_path);
    snprintf(dst.win_path, sizeof(dst.win_path), "%s", u8.c_str());

    bool ok = false;
    if ((e.obj->kind == FdKind::File || e.obj->kind == FdKind::Dir ||
         e.obj->kind == FdKind::MemFile) &&
        e.obj->handle != INVALID_HANDLE_VALUE && e.obj->handle != nullptr) {
      HANDLE dup = nullptr;
      if (DuplicateHandle(GetCurrentProcess(), e.obj->handle, pi.hProcess, &dup, 0, FALSE,
                          DUPLICATE_SAME_ACCESS)) {
        dst.raw_handle = reinterpret_cast<uint64_t>(dup);
        ok = true;
      }
    } else if ((e.obj->kind == FdKind::Socket || e.obj->kind == FdKind::Pipe) &&
               e.obj->sock != INVALID_SOCKET) {
      WSAPROTOCOL_INFOW proto{};
      static_assert(sizeof(proto) <= sizeof(dst.wsa_proto));
      if (WSADuplicateSocketW(e.obj->sock, pi.dwProcessId, &proto) == 0) {
        memcpy(dst.wsa_proto, &proto, sizeof(proto));
        dst.has_wsa_proto = true;
        ok = true;
      }
    }
    e.obj->release();
    if (ok) ++out_n;
  }
  bundle->n_fds = out_n;
  bundle->ready.store(1, std::memory_order_release);

  win_register_child(pi.dwProcessId, pi.hProcess);
  ResumeThread(pi.hThread);
  CloseHandle(pi.hThread);
  return static_cast<int>(pi.dwProcessId);
}

void win_restore_child_fds(const WinSpawnBundle* bundle) {
  if (!bundle) return;
  fd_init();
  for (int i = 0; i < bundle->n_fds; ++i) {
    const WinSpawnFd& src = bundle->fds[i];
    auto* obj = new FdObj();
    obj->kind = static_cast<FdKind>(src.kind);
    obj->open_flags = src.open_flags;
    obj->domain = src.domain;
    obj->sock_type = src.sock_type;
    obj->sock_proto = src.sock_proto;
    obj->win_path = utf8_to_wide(src.win_path);
    if (src.has_wsa_proto) {
      WSAPROTOCOL_INFOW proto{};
      memcpy(&proto, src.wsa_proto, sizeof(proto));
      obj->sock = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &proto, 0,
                             WSA_FLAG_OVERLAPPED);
      if (obj->sock == INVALID_SOCKET) {
        obj->release();
        continue;
      }
      if (src.open_flags & 04000 /*O_NONBLOCK*/) {
        u_long nb = 1;
        ioctlsocket(obj->sock, FIONBIO, &nb);
      }
    } else if (src.raw_handle != 0) {
      obj->handle = reinterpret_cast<HANDLE>(src.raw_handle);
    } else {
      obj->release();
      continue;
    }
    fd_install_at(src.guest_fd, obj, false);
  }
}

int win_waitpid(int pid, int* status, int options) {
  constexpr int kWnohang = 1;
  // First check synthetic already-exited vfork children.
  {
    AcquireSRWLockExclusive(&g_child_lock);
    if (pid > 0) {
      auto eit = g_exited_children.find(static_cast<uint32_t>(pid));
      if (eit != g_exited_children.end()) {
        int st = eit->second;
        g_exited_children.erase(eit);
        ReleaseSRWLockExclusive(&g_child_lock);
        if (status) *status = st;
        return pid;
      }
    } else if (!g_exited_children.empty()) {
      auto eit = g_exited_children.begin();
      int rpid = static_cast<int>(eit->first);
      int st = eit->second;
      g_exited_children.erase(eit);
      ReleaseSRWLockExclusive(&g_child_lock);
      if (status) *status = st;
      return rpid;
    }
    ReleaseSRWLockExclusive(&g_child_lock);
  }
  HANDLE h = nullptr;
  uint32_t target_pid = 0;

  AcquireSRWLockShared(&g_child_lock);
  if (pid > 0) {
    auto it = g_children.find(static_cast<uint32_t>(pid));
    if (it != g_children.end()) {
      target_pid = it->first;
      h = it->second;
    }
  } else {
    // pid == -1 or 0: poll any child handle
    for (auto& kv : g_children) {
      if (WaitForSingleObject(kv.second, 0) == WAIT_OBJECT_0) {
        target_pid = kv.first;
        h = kv.second;
        break;
      }
    }
    if (!h && !(options & kWnohang) && !g_children.empty()) {
      std::vector<HANDLE> handles;
      std::vector<uint32_t> pids;
      handles.reserve(std::min<size_t>(g_children.size(), MAXIMUM_WAIT_OBJECTS));
      pids.reserve(handles.capacity());
      for (auto& kv : g_children) {
        if (handles.size() >= MAXIMUM_WAIT_OBJECTS) break;
        handles.push_back(kv.second);
        pids.push_back(kv.first);
      }
      ReleaseSRWLockShared(&g_child_lock);
      DWORD r = WaitForMultipleObjects(static_cast<DWORD>(handles.size()), handles.data(), FALSE,
                                       INFINITE);
      if (r >= WAIT_OBJECT_0 && r < WAIT_OBJECT_0 + handles.size()) {
        size_t idx = r - WAIT_OBJECT_0;
        target_pid = pids[idx];
        h = handles[idx];
        goto reap;
      }
      errno = ECHILD;
      return -1;
    }
  }
  ReleaseSRWLockShared(&g_child_lock);

  if (!h) {
    if (pid <= 0) {
      AcquireSRWLockShared(&g_child_lock);
      bool empty = g_children.empty();
      ReleaseSRWLockShared(&g_child_lock);
      if (!empty && (options & kWnohang)) return 0;
    }
    errno = ECHILD;
    return -1;
  }

  {
    DWORD r = WaitForSingleObject(h, (options & kWnohang) ? 0 : INFINITE);
    if (r == WAIT_TIMEOUT) return 0;
    if (r != WAIT_OBJECT_0) {
      errno = ECHILD;
      return -1;
    }
  }

reap:
  DWORD exit_code = 0;
  GetExitCodeProcess(h, &exit_code);
  AcquireSRWLockExclusive(&g_child_lock);
  g_children.erase(target_pid);
  ReleaseSRWLockExclusive(&g_child_lock);
  CloseHandle(h);
  if (status) {
    // Encode exit status in standard POSIX wait format: (code & 0xff) << 8,
    // or signal termination if terminated with 0x80000000 | sig or Win32 NTSTATUS crash.
    if (exit_code == 0xC0000005u || exit_code == 0xC00000FDu) {
      *status = 11;  // SIGSEGV
    } else if (exit_code == 0xC000001Du) {
      *status = 4;  // SIGILL
    } else if (exit_code == 0xC0000094u || exit_code == 0xC0000095u) {
      *status = 8;  // SIGFPE
    } else if ((exit_code & 0xFF000000u) == 0x80000000u) {
      *status = static_cast<int>(exit_code & 0x7Fu);
    } else if ((exit_code & 0xC0000000u) == 0xC0000000u) {
      fprintf(stderr, "ikernel: child host pid %u crashed with NTSTATUS 0x%08lx\n",
              static_cast<unsigned>(target_pid), static_cast<unsigned long>(exit_code));
      *status = 6;  // SIGABRT
    } else {
      *status = static_cast<int>((exit_code & 0xFFu) << 8);
    }
  }
  return static_cast<int>(target_pid);
}

int win_kill(int pid, int sig) {
  if (pid <= 0) {
    errno = ESRCH;
    return -1;
  }
  // Only fatal termination signals should TerminateProcess; control/ignore signals
  // (SIGCONT=18, SIGCHLD=17, SIGWINCH=28, SIGURG=23, etc.) must NOT kill the child!
  const bool is_fatal = (sig == 2 /*SIGINT*/ || sig == 3 /*SIGQUIT*/ || sig == 4 /*SIGILL*/ ||
                         sig == 5 /*SIGTRAP*/ || sig == 6 /*SIGABRT*/ || sig == 7 /*SIGBUS*/ ||
                         sig == 8 /*SIGFPE*/ || sig == 9 /*SIGKILL*/ || sig == 11 /*SIGSEGV*/ ||
                         sig == 15 /*SIGTERM*/ || sig == 31 /*SIGSYS*/);
  DWORD access = is_fatal ? PROCESS_TERMINATE : PROCESS_QUERY_LIMITED_INFORMATION;
  HANDLE h = OpenProcess(access, FALSE, static_cast<DWORD>(pid));
  if (!h) {
    errno = ESRCH;
    return -1;
  }
  if (!is_fatal) {
    DWORD code = 0;
    bool alive = GetExitCodeProcess(h, &code) && code == STILL_ACTIVE;
    CloseHandle(h);
    if (!alive) {
      errno = ESRCH;
      return -1;
    }
    return 0;
  }
  BOOL ok = TerminateProcess(h, 0x80000000u | static_cast<UINT>(sig & 0x7F));
  DWORD err = GetLastError();
  CloseHandle(h);
  if (!ok) {
    errno = win_err_to_errno(err);
    return -1;
  }
  return 0;
}

uint64_t win_escrow_handle_to_process(uint32_t escrow_win_pid, uint64_t raw_handle) {
  if (raw_handle == 0 || escrow_win_pid == 0) return 0;
  HANDLE dst_proc = (escrow_win_pid == GetCurrentProcessId())
                        ? GetCurrentProcess()
                        : OpenProcess(PROCESS_DUP_HANDLE, FALSE, escrow_win_pid);
  if (!dst_proc) return 0;
  HANDLE dup = nullptr;
  BOOL ok = DuplicateHandle(GetCurrentProcess(), reinterpret_cast<HANDLE>(raw_handle), dst_proc,
                            &dup, 0, FALSE, DUPLICATE_SAME_ACCESS);
  if (dst_proc != GetCurrentProcess()) CloseHandle(dst_proc);
  return ok ? reinterpret_cast<uint64_t>(dup) : 0;
}

void win_close_escrow_handle(uint32_t escrow_win_pid, uint64_t escrow_handle) {
  if (escrow_handle == 0 || escrow_win_pid == 0) return;
  if (escrow_win_pid == GetCurrentProcessId()) {
    CloseHandle(reinterpret_cast<HANDLE>(escrow_handle));
    return;
  }
  HANDLE src_proc = OpenProcess(PROCESS_DUP_HANDLE, FALSE, escrow_win_pid);
  if (!src_proc) return;
  DuplicateHandle(src_proc, reinterpret_cast<HANDLE>(escrow_handle), nullptr, nullptr, 0, FALSE,
                  DUPLICATE_CLOSE_SOURCE);
  CloseHandle(src_proc);
}

int win_dup_fd_from_process(uint32_t owner_win_pid, uint64_t raw_handle, uint8_t kind,
                            int open_flags, const char* win_path_utf8) {
  if (raw_handle == 0) {
    errno = EBADF;
    return -1;
  }
  HANDLE src_proc = (owner_win_pid == GetCurrentProcessId())
                        ? GetCurrentProcess()
                        : OpenProcess(PROCESS_DUP_HANDLE, FALSE, owner_win_pid);
  if (!src_proc) {
    errno = win_err_to_errno(GetLastError());
    return -1;
  }
  HANDLE dup = nullptr;
  BOOL ok = DuplicateHandle(src_proc, reinterpret_cast<HANDLE>(raw_handle), GetCurrentProcess(),
                            &dup, 0, FALSE, DUPLICATE_SAME_ACCESS);
  DWORD err = GetLastError();
  if (src_proc != GetCurrentProcess()) CloseHandle(src_proc);
  if (!ok) {
    errno = win_err_to_errno(err);
    return -1;
  }
  auto* obj = new FdObj();
  obj->kind = static_cast<FdKind>(kind);
  obj->handle = dup;
  obj->open_flags = open_flags;
  if (win_path_utf8 && *win_path_utf8) obj->win_path = utf8_to_wide(win_path_utf8);
  int fd = fd_install(obj, 0, true);
  if (fd < 0) obj->release();
  return fd;
}

}  // namespace idroid::win

#include "win_posix_api.h"

extern "C" {

intptr_t idroid_win_process_vm_readv(int pid, const struct idroid_iovec* local_iov,
                                     unsigned long liovcnt, const struct idroid_iovec* remote_iov,
                                     unsigned long riovcnt, unsigned long flags) {
  (void)flags;
  if (pid <= 0 || !local_iov || !remote_iov) {
    errno = EINVAL;
    return -1;
  }
  HANDLE h = (static_cast<DWORD>(pid) == GetCurrentProcessId())
                 ? GetCurrentProcess()
                 : OpenProcess(PROCESS_VM_READ, FALSE, static_cast<DWORD>(pid));
  if (!h) {
    errno = idroid::win::win_err_to_errno(GetLastError());
    return -1;
  }
  const bool close_h = (h != GetCurrentProcess());
  intptr_t total = 0;
  unsigned long li = 0, ri = 0;
  size_t loff = 0, roff = 0;
  while (li < liovcnt && ri < riovcnt) {
    size_t lrem = local_iov[li].iov_len - loff;
    size_t rrem = remote_iov[ri].iov_len - roff;
    size_t chunk = lrem < rrem ? lrem : rrem;
    if (chunk > 0) {
      const void* rptr = static_cast<const uint8_t*>(remote_iov[ri].iov_base) + roff;
      void* lptr = static_cast<uint8_t*>(local_iov[li].iov_base) + loff;
      idroid::win::vm_ensure_faulted(lptr, chunk, true);
      if (!close_h) idroid::win::vm_ensure_faulted(rptr, chunk, false);
      SIZE_T got = 0;
      if (!ReadProcessMemory(h, rptr, lptr, chunk, &got)) {
        if (got > 0) {
          total += static_cast<intptr_t>(got);
          if (close_h) CloseHandle(h);
          return total;
        }
        if (close_h) CloseHandle(h);
        if (total > 0) return total;
        errno = EFAULT;
        return -1;
      }
      total += static_cast<intptr_t>(got);
      loff += got;
      roff += got;
      if (got < chunk) break;
    }
    if (loff == local_iov[li].iov_len) { ++li; loff = 0; }
    if (roff == remote_iov[ri].iov_len) { ++ri; roff = 0; }
  }
  if (close_h) CloseHandle(h);
  return total;
}

intptr_t idroid_win_process_vm_writev(int pid, const struct idroid_iovec* local_iov,
                                      unsigned long liovcnt, const struct idroid_iovec* remote_iov,
                                      unsigned long riovcnt, unsigned long flags) {
  (void)flags;
  if (pid <= 0 || !local_iov || !remote_iov) {
    errno = EINVAL;
    return -1;
  }
  HANDLE h = (static_cast<DWORD>(pid) == GetCurrentProcessId())
                 ? GetCurrentProcess()
                 : OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_OPERATION, FALSE,
                               static_cast<DWORD>(pid));
  if (!h) {
    errno = idroid::win::win_err_to_errno(GetLastError());
    return -1;
  }
  const bool close_h = (h != GetCurrentProcess());
  intptr_t total = 0;
  unsigned long li = 0, ri = 0;
  size_t loff = 0, roff = 0;
  while (li < liovcnt && ri < riovcnt) {
    size_t lrem = local_iov[li].iov_len - loff;
    size_t rrem = remote_iov[ri].iov_len - roff;
    size_t chunk = lrem < rrem ? lrem : rrem;
    if (chunk > 0) {
      void* rptr = static_cast<uint8_t*>(remote_iov[ri].iov_base) + roff;
      const void* lptr = static_cast<const uint8_t*>(local_iov[li].iov_base) + loff;
      idroid::win::vm_ensure_faulted(lptr, chunk, false);
      if (!close_h) idroid::win::vm_ensure_faulted(rptr, chunk, true);
      SIZE_T wrote = 0;
      if (!WriteProcessMemory(h, rptr, lptr, chunk, &wrote)) {
        if (wrote > 0) {
          total += static_cast<intptr_t>(wrote);
          if (close_h) CloseHandle(h);
          return total;
        }
        if (close_h) CloseHandle(h);
        if (total > 0) return total;
        errno = EFAULT;
        return -1;
      }
      total += static_cast<intptr_t>(wrote);
      loff += wrote;
      roff += wrote;
      if (wrote < chunk) break;
    }
    if (loff == local_iov[li].iov_len) { ++li; loff = 0; }
    if (roff == remote_iov[ri].iov_len) { ++ri; roff = 0; }
  }
  if (close_h) CloseHandle(h);
  return total;
}

}  // extern "C"

#endif  // _WIN32
