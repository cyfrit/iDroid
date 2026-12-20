// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#if defined(_WIN32)

#include <atomic>
#include <cstddef>
#include <cstdint>

namespace idroid::win {

// Fixed virtual address for the shared kernel arena across parent & child ikernel.exe.
// Placed at 320 GiB: above kGuestHiMax (192 GiB) and ikernel.exe image base (256 GiB),
// well below Windows system DLLs (~128 TiB).
inline constexpr uint64_t kShmFixedBase = 0x0000005000000000ull;

// Session identifier shared with child processes via --win-child <session> <slot>.
const char* shm_session_id();
void shm_set_session_id(const char* session_id);

// Maps the 8 GiB SEC_RESERVE shared arena at kShmFixedBase.
// If `create == true`, creates the named mapping and commits the initial header region.
// If `create == false`, opens the existing named mapping created by the parent.
void* shm_map_arena(size_t arena_size, bool create);

// Ensures [addr, addr + len) inside the shared arena is committed (MEM_COMMIT).
bool shm_ensure_committed(void* addr, size_t len);

// VEH helper: if `fault_addr` is inside the reserved shared arena, commit its 4 MiB chunk
// in the current process and return true so execution resumes seamlessly.
bool shm_try_commit_fault(uint64_t fault_addr);

// Returns true if the Win32 thread `tid` (in any process) is still alive.
bool shm_thread_alive(uint32_t tid);

// Native Linux-compatible futex operations:
// - Private futexes use Win8+ WaitOnAddress / WakeByAddressSingle / WakeByAddressAll.
// - Shared futexes use a cross-process waiter table in shm + per-thread named Win32 Events.
long win_futex_wait(std::atomic<uint32_t>* word, uint32_t expect, int64_t timeout_ns,
                    bool is_private);
long win_futex_wake(std::atomic<uint32_t>* word, int count, bool is_private);

}  // namespace idroid::win

#endif  // _WIN32
