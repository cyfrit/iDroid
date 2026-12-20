// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#if defined(_WIN32)

#include <cstdint>
#include <atomic>

namespace idroid::win {

// Shared spawn descriptor allocated in shm::g and passed by fixed shm address
// to a newly spawned child ikernel.exe (--win-child <session> <bundle_hex>).
struct WinSpawnFd {
  int guest_fd;
  uint8_t kind;          // FdKind
  uint8_t cloexec;
  int open_flags;
  int domain;
  int sock_type;
  int sock_proto;
  uint64_t raw_handle;   // Duplicated Win32 HANDLE in child process (for File/Dir/MemFile)
  uint8_t wsa_proto[628]; // WSAPROTOCOL_INFOW bytes (for Socket/Pipe)
  bool has_wsa_proto;
  char win_path[512];    // UTF-8 host path
};

struct WinSpawnAction {
  int type;        // 0=OPEN, 1=CLOSE, 2=DUP2, 3=INHERIT, 5=CHDIR
  int fd;
  int newfd;       // for DUP2
  int oflag;       // for OPEN (Darwin flags)
  uint16_t mode;   // for OPEN
  char path[512];  // for OPEN / CHDIR
};

struct WinSpawnBundle {
  uint32_t magic;        // 0x5753504E "WSPN"
  int proc_slot;         // index into proc::Table
  int guest_pid;
  int task_id;
  uint32_t spawn_flags;
  uint32_t sigdefault;
  uint32_t sigmask;
  bool want_setpgroup;
  int32_t spawn_pgroup;
  char root_path[512];
  char scratch_path[512];
  char cwd[512];
  char program[512];
  int argc;
  int envc;
  char arg_blob[32768];  // NUL-separated argv strings
  char env_blob[32768];  // NUL-separated envp strings
  uint32_t log_mask;
  char log_only[128];
  int panel_port;
  int refresh_hz;
  uint64_t boot_ticks;
  unsigned panel_width;
  unsigned panel_height;
  unsigned panel_ppi;
  bool macos_ssv;
  uint64_t gpu_shared_addr;
  int n_fds;
  WinSpawnFd fds[256];
  int n_actions;
  WinSpawnAction actions[64];
  std::atomic<uint32_t> ready;  // parent sets 1 once handles are duplicated into child
};

// Launches a child ikernel.exe running the given WinSpawnBundle in shm.
// Returns child Win32 PID (>0) on success, or -1 with errno set.
int win_spawn_child_process(WinSpawnBundle* bundle);

// Reaps or polls a Win32 child process handle (implements waitpid).
int win_waitpid(int pid, int* status, int options);

// Sends a signal to a Win32 process (SIGTERM/SIGKILL -> TerminateProcess; 0 -> probe alive).
int win_kill(int pid, int sig);

// Tracks a Win32 child HANDLE for waitpid().
void win_register_child(uint32_t win_pid, void* proc_handle);

// Records an already-exited synthetic vfork child so win_waitpid() reaps it cleanly.
void win_register_exited_child(uint32_t fake_host_pid, int posix_status);

// Restores inherited fds from a WinSpawnBundle in the child process.
void win_restore_child_fds(const WinSpawnBundle* bundle);

// Cross-process Win32 handle escrow helpers for fileport::keep / copy / drop on Windows.
// Duplicates `raw_handle` into `escrow_win_pid` (PID 1) so the handle stays alive even after
// the sending process exits (e.g. launchd_cache_loader -> launchd).
uint64_t win_escrow_handle_to_process(uint32_t escrow_win_pid, uint64_t raw_handle);
void win_close_escrow_handle(uint32_t escrow_win_pid, uint64_t escrow_handle);
// Duplicates `raw_handle` from `owner_win_pid` into the current process and returns a new local fd.
int win_dup_fd_from_process(uint32_t owner_win_pid, uint64_t raw_handle, uint8_t kind,
                            int open_flags, const char* win_path_utf8);

// Exports raw Win32 handle metadata of `fd` without exposing <windows.h> to kernel/*.cpp.
bool fd_export_handle(int fd, uint64_t* out_handle, uint8_t* out_kind, int* out_flags,
                      char* out_path, size_t path_cap);

}  // namespace idroid::win

#endif  // _WIN32
