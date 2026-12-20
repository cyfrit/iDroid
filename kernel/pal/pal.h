// SPDX-License-Identifier: GPL-3.0-or-later
//
// Host OS Platform Abstraction Layer (PAL).
// Isolates Linux and Windows host OS primitives (address space base, monotonic
// 24 MHz counter, CPU relaxation, and OS fault trapping) behind a narrow header.
#pragma once

#include <cstddef>
#include <cstdint>

namespace idroid::pal {

// Base offset added to every guest virtual address to form a host pointer.
// - Linux (arm64 & x86-64): 0 (guest VA == host VA via fixed mmap reservation).
// - Windows (x86-64): OS-chosen VirtualAlloc reservation base.
uintptr_t guest_base();
void set_guest_base(uintptr_t base);

inline void* guest_to_host(uint64_t guest_va) {
  return reinterpret_cast<void*>(guest_base() + static_cast<uintptr_t>(guest_va));
}

inline uint64_t host_to_guest(const void* host_ptr) {
  return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(host_ptr) - guest_base());
}

// Monotonic raw host timestamp in nanoseconds.
uint64_t monotonic_raw_ns();

// Architectural virtual counter & frequency (24 MHz on x86-64; hardware CNTVCT/CNTFRQ on arm64).
uint64_t virtual_counter();
uint64_t virtual_counter_hz();

// Spin-loop CPU pause hint.
inline void cpu_relax() {
#if defined(__aarch64__)
  asm volatile("yield" ::: "memory");
#elif defined(__x86_64__) || defined(_M_X64)
  asm volatile("pause" ::: "memory");
#else
  asm volatile("" ::: "memory");
#endif
}

// One-time host OS runtime initialization (Winsock2, FD table on Windows; no-op on Linux).
void init_host();

// Shared kernel arena mapping & lazy commit across host processes.
void* shm_map_arena(size_t arena_size, bool create);
bool shm_ensure_committed(void* addr, size_t len);
bool thread_alive(uint32_t tid);

// Reserves the linear guest virtual address arena [0, size) (or [lo, hi) on Linux).
// On Windows, attempts exact identity placement at guest_lo (guest_base == 0), falling back
// to OS-chosen reservation base via set_guest_base().
// Returns true on success.
bool reserve_guest_arena(uint64_t guest_lo, uint64_t guest_hi);

// Fault callback signature used by Windows VEH / Linux SIGSEGV bridge for x86-64 JIT/interpreter.
using FaultCallback = bool (*)(uint64_t rip, uint64_t host_fault_addr, bool is_write,
                               uint64_t* out_recovery_rip, uint64_t* out_recovery_rax);

// Registers the OS-level hardware access-violation / SIGSEGV fault handler hook.
void register_cpu_fault_callback(FaultCallback cb);

}  // namespace idroid::pal
