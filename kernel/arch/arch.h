// SPDX-License-Identifier: GPL-3.0-or-later
//
// Host CPU Architecture HAL.
// Separates native arm64 execution (seccomp + fast-svc + entry.S) from translated
// x86-64 execution (libidroid_cpu.a JIT/interpreter on Linux and Windows).
#pragma once

#include <cstddef>
#include <cstdint>

namespace idroid {
struct ThreadHost;
}

namespace idroid::arch {

// True when guest AArch64 code runs via translation/interpretation rather than natively.
inline constexpr bool is_emulated() {
#if defined(__aarch64__)
  return false;
#else
  return true;
#endif
}

// Notify CPU engine that guest executable code in [guest_addr, guest_addr + len) changed.
void on_code_write(uint64_t guest_addr, size_t len);

// Notify CPU engine that the whole guest address space was reset (execve).
void on_code_invalidate_all();

// Fork synchronization for the CPU backend (before fork and in both parent/child after).
void on_before_fork();
void on_after_fork(bool child);

// Cross-process shared dyld_shared_cache JIT cache hooks.
void on_global_cache_init(const uint64_t* lo_hi_pairs, uint32_t range_count,
                          int metal_flag, const char* win_section_name);
void on_global_cache_attach(const char* win_section_name);
void on_global_cache_set_enabled(bool enabled);

// Notify CPU engine when guest VA upper bound changes (96 GiB iOS vs 192 GiB macOS).
void on_guest_range_changed(uint64_t guest_lo, uint64_t guest_hi);

// Request an executing guest thread to pause promptly (for Mach thread_suspend / async signals).
void request_thread_pause(ThreadHost* th);

// Cleanup per-thread CPU engine resources when a guest thread retires.
void on_thread_retire(ThreadHost* th);
// Reclaim per-thread JIT/decode memory when a workqueue thread parks idle.
void on_thread_park(ThreadHost* th);

// Darwin commpage cpu_capabilities64 bitmask matching this execution backend's ISA support.
uint64_t guest_capabilities(int ncpu);

enum class Feature {
  Crc32, Atomics, Fhm, Sha3, Sha512, Fcma, Lse2, Fp16, DotProd, Jscvt,
  Lrcpc, Ilrcpc, FlagM, FlagM2, Frint, I8mm, Bf16, Dit, Dpb, Dpb2, Sb, Bti, PAuth,
};
bool has_feature(Feature f);

// One-time process initialization for CPU execution backend (e.g., fault handler registration).
void init_cpu_backend();

}  // namespace idroid::arch
