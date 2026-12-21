// SPDX-License-Identifier: GPL-3.0-or-later
//
// Narrow C ABI boundary for iDroid's cross-platform AArch64 execution engine
// (interpreter + x86-64 JIT, supporting both Linux and Windows hosts).
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum IdroidCpuMode {
  IDROID_CPU_MODE_JIT = 0,
  IDROID_CPU_MODE_INTERPRETER = 1,
} IdroidCpuMode;

typedef enum IdroidCpuExitKind {
  IDROID_CPU_EXIT_NONE = 0,
  IDROID_CPU_EXIT_SVC = 1,
  IDROID_CPU_EXIT_PREEMPTED = 2,
  IDROID_CPU_EXIT_FAULT_TRANSLATION = 3,
  IDROID_CPU_EXIT_FAULT_PERMISSION = 4,
  IDROID_CPU_EXIT_FAULT_ALIGNMENT = 5,
  IDROID_CPU_EXIT_FAULT_PAC = 6,
  IDROID_CPU_EXIT_BREAKPOINT = 7,
  IDROID_CPU_EXIT_UNDEFINED = 8,
} IdroidCpuExitKind;

typedef enum IdroidCpuAccess {
  IDROID_CPU_ACCESS_READ = 1,
  IDROID_CPU_ACCESS_WRITE = 2,
  IDROID_CPU_ACCESS_EXECUTE = 4,
} IdroidCpuAccess;

// Architectural AArch64 EL0 register state.
// Exposed directly by idroid_cpu_regs() so kernel trap/signal/thread_state
// code reads and mutates guest state in place with zero copy.
typedef struct IdroidCpuRegs {
  uint64_t x[31];
  uint64_t sp;
  uint64_t pc;
  uint32_t nzcv;       // PSTATE.{N,Z,C,V} in bits 31:28
  uint32_t _pad0;
  uint64_t v[64];      // 32 x 128-bit NEON registers (little-endian lo, hi pairs)
  uint32_t fpcr;
  uint32_t fpsr;
  uint64_t tpidr_el0;
  uint64_t tpidrro_el0;
} IdroidCpuRegs;

typedef struct IdroidCpuExit {
  uint32_t kind;        // IdroidCpuExitKind
  uint32_t access;      // IdroidCpuAccess (for faults)
  uint64_t fault_addr;  // faulting guest VA (for faults)
  uint32_t imm;         // svc/brk immediate or undefined instruction word
  uint32_t _pad;
} IdroidCpuExit;

typedef uint64_t (*IdroidClockNsFn)(void* ctx, uint32_t clock_id);

typedef struct IdroidCpuConfig {
  uint32_t mode;           // IdroidCpuMode
  uint32_t direct_memory;  // 1 = direct linear host VA (host = direct_base + guest_va)
  uint64_t direct_base;    // 0 on Linux fixed reservation; OS-reserved arena base on Windows
  uint64_t guest_lo;       // inclusive guest VA lower bound (e.g., 0x1_0000_0000)
  uint64_t guest_hi;       // exclusive guest VA upper bound (e.g., 0x18_0000_0000)
  IdroidClockNsFn clock_ns_fn;  // optional monotonic ns provider (NULL = built-in host clock)
  void* clock_ctx;
} IdroidCpuConfig;

typedef struct IdroidCpuEngine IdroidCpuEngine;

// Engine lifecycle.
IdroidCpuEngine* idroid_cpu_create(const IdroidCpuConfig* cfg);
void idroid_cpu_destroy(IdroidCpuEngine* engine);

// Direct pointer to architectural registers (valid for engine lifetime).
IdroidCpuRegs* idroid_cpu_regs(IdroidCpuEngine* engine);

// Execute guest instructions until an architectural exit.
IdroidCpuExit idroid_cpu_run(IdroidCpuEngine* engine);

// Thread-safe preemption request (Mach thread_suspend, async signals, dump).
void idroid_cpu_request_pause(IdroidCpuEngine* engine);

// Update guest VA bounds dynamically (e.g., 96 GiB iOS vs 192 GiB macOS).
void idroid_cpu_set_guest_range(IdroidCpuEngine* engine, uint64_t guest_lo, uint64_t guest_hi);

// Clear per-engine decoded/translated caches immediately.
typedef uint32_t (*IdroidCpuSvcFn)(void* ctx, uint64_t expected_pc);
void idroid_cpu_set_svc_callback(IdroidCpuEngine* engine, IdroidCpuSvcFn fn, void* ctx);
void idroid_cpu_flush_local(IdroidCpuEngine* engine);
// Drop decoded/translated caches and release physical backing pages to host OS (idle worker park).
void idroid_cpu_shrink_local(IdroidCpuEngine* engine);

// Process-wide code cache invalidation (safe from any thread).
void idroid_cpu_invalidate_range(uint64_t guest_addr, uint64_t len);
void idroid_cpu_invalidate_all(void);

// Fork synchronization for process-wide code cache and invalidation ring.
// Call idroid_cpu_before_fork() right before fork(), and idroid_cpu_after_fork(is_child)
// in both parent (0) and child (1) immediately after fork().
void idroid_cpu_before_fork(void);
void idroid_cpu_after_fork(int is_child);

// Cross-process shared dyld_shared_cache JIT cache.
// Call idroid_cpu_global_cache_init() after mapping dyld_shared_cache in the first process
// (Linux children inherit the MAP_SHARED mapping across fork; Windows children call
// idroid_cpu_global_cache_attach() with the boot-instance section name before exec).
int idroid_cpu_global_cache_init(const uint64_t* lo_hi_pairs,
                                 uint32_t range_count,
                                 int metal_flag,
                                 const char* win_section_name);
int idroid_cpu_global_cache_attach(const char* win_section_name);
void idroid_cpu_global_cache_set_enabled(int enabled);

// Software-MMU mapping API (only used when direct_memory == 0).
int idroid_cpu_map(IdroidCpuEngine* engine, uint64_t guest_addr, void* host_ptr, size_t size, uint32_t prot);
int idroid_cpu_unmap(IdroidCpuEngine* engine, uint64_t guest_addr, size_t size);
int idroid_cpu_protect(IdroidCpuEngine* engine, uint64_t guest_addr, size_t size, uint32_t prot);

// OS-agnostic hardware fault recovery helper for direct_memory mode.
// Call from Linux SIGSEGV/SIGBUS handler or Windows VEH handler.
// If `rip` belongs to a guest memory access (JIT block or interpreter direct probe):
//   - populates recovery state on `engine` (for JIT faults),
//   - sets *out_recovery_rip (and *out_recovery_rax if non-null),
//   - returns true; caller updates RIP/RAX in the host context and resumes execution.
// Otherwise returns false (genuine host crash).
bool idroid_cpu_handle_fault(IdroidCpuEngine* engine,
                             uint64_t rip,
                             uint64_t host_fault_addr,
                             bool is_write,
                             uint64_t* out_recovery_rip,
                             uint64_t* out_recovery_rax);

void idroid_aot_set_app_hash(uint64_t app_hash);

#ifdef __cplusplus
}
#endif
