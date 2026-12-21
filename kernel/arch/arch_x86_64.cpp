// SPDX-License-Identifier: GPL-3.0-or-later
#if defined(__x86_64__) || defined(_M_X64)

#include "arch.h"
#include "guest_ctx.h"
#include "idroid_cpu.h"
#include "log.h"
#include "pal/pal.h"
#include "proc.h"
#include "signals.h"
#include "trap.h"
#include "vm.h"
#if defined(_WIN32)
#include "pal/windows/win_vm.h"
#endif

#include <csetjmp>
#include <cstdlib>
#include <cstring>

namespace idroid {
extern void x86_64_handle_guest_fault(ThreadHost* th, GuestContext* ctx, const IdroidCpuExit& exit);
extern void x86_64_handle_guest_trap(ThreadHost* th, GuestContext* ctx, const IdroidCpuExit& exit);
extern void x86_64_before_guest_run(ThreadHost* th, GuestContext* ctx);
}  // namespace idroid

namespace idroid::arch {
namespace {

thread_local IdroidCpuEngine* t_engine = nullptr;
thread_local bool t_in_loop = false;
thread_local jmp_buf t_exec_jmp;
thread_local uint64_t t_exec_regs[11];

uint32_t selected_cpu_mode() {
  static const uint32_t mode = []() -> uint32_t {
    const char* env = getenv("IDROID_CPU");
    if (env && strcmp(env, "interp") == 0) return IDROID_CPU_MODE_INTERPRETER;
    return IDROID_CPU_MODE_JIT;
  }();
  return mode;
}

uint64_t clock_ns_bridge(void*, uint32_t) { return pal::monotonic_raw_ns(); }

uint32_t in_place_svc_bridge(void* ctx_ptr, uint64_t expected_pc) {
  auto* th = static_cast<ThreadHost*>(ctx_ptr);
  GuestContext* ctx = &th->fast_uc;
  idroid_fast_svc_dispatch(th, ctx);
  x86_64_before_guest_run(th, ctx);
  return (ctx->r->pc == expected_pc) ? 1u : 0u;
}

bool cpu_fault_bridge(uint64_t rip, uint64_t host_fault_addr, bool is_write,
                      uint64_t* out_recovery_rip, uint64_t* out_recovery_rax) {
  return idroid_cpu_handle_fault(t_engine, rip, host_fault_addr, is_write, out_recovery_rip,
                                 out_recovery_rax);
}

IdroidCpuEngine* ensure_engine(ThreadHost* th) {
  if (th->cpu_engine) {
    t_engine = th->cpu_engine;
    return th->cpu_engine;
  }
  IdroidCpuConfig cfg{};
  cfg.mode = selected_cpu_mode();
  cfg.direct_memory = 1;
  cfg.direct_base = static_cast<uint64_t>(pal::guest_base());
  cfg.guest_lo = vm::kGuestLo;
  cfg.guest_hi = vm::guest_hi();
  cfg.clock_ns_fn = clock_ns_bridge;
  cfg.clock_ctx = nullptr;
  IdroidCpuEngine* eng = idroid_cpu_create(&cfg);
  if (!eng) fatal("idroid_cpu_create failed");
  th->cpu_engine = eng;
  th->fast_uc.r = idroid_cpu_regs(eng);
  idroid_cpu_set_svc_callback(eng, in_place_svc_bridge, th);
  t_engine = eng;
  return eng;
}

void load_initial_regs(ThreadHost* th, IdroidCpuEngine* eng, const uint64_t regs[11]) {
  IdroidCpuRegs* r = idroid_cpu_regs(eng);
  memset(r, 0, sizeof(*r));
  for (int i = 0; i < 8; ++i) r->x[i] = regs[i];
  r->sp = regs[8];
  r->pc = regs[9];
  r->x[18] = regs[10];
  r->tpidrro_el0 = regs[10];
  r->tpidr_el0 = 0;
  th->fast_uc.r = r;
  th->fast_uc.fault_address = 0;
  th->fast_uc.pstate_shadow = 0;
}

}  // namespace

void on_code_write(uint64_t guest_addr, size_t len) {
  if (len == 0) return;
  const uint64_t hi = vm::guest_hi();
  if (guest_addr >= hi || guest_addr + len <= vm::kGuestLo) return;
  idroid_cpu_invalidate_range(guest_addr, len);
}

void on_code_invalidate_all() { idroid_cpu_invalidate_all(); }

void on_before_fork() { idroid_cpu_before_fork(); }

void on_after_fork(bool child) { idroid_cpu_after_fork(child ? 1 : 0); }

void on_global_cache_init(const uint64_t* lo_hi_pairs, uint32_t range_count,
                          int metal_flag, const char* win_section_name) {
  idroid_cpu_global_cache_init(lo_hi_pairs, range_count, metal_flag, win_section_name);
}

void on_global_cache_attach(const char* win_section_name) {
  idroid_cpu_global_cache_attach(win_section_name);
}

void on_global_cache_set_enabled(bool enabled) {
  idroid_cpu_global_cache_set_enabled(enabled ? 1 : 0);
}

void on_guest_range_changed(uint64_t guest_lo, uint64_t guest_hi) {
  if (t_engine) idroid_cpu_set_guest_range(t_engine, guest_lo, guest_hi);
}

void request_thread_pause(ThreadHost* th) {
  if (!th) return;
  IdroidCpuEngine* eng = __atomic_load_n(&th->cpu_engine, __ATOMIC_ACQUIRE);
  if (eng) idroid_cpu_request_pause(eng);
}

void on_thread_retire(ThreadHost* th) {
  if (!th) return;
  IdroidCpuEngine* eng = __atomic_exchange_n(&th->cpu_engine, nullptr, __ATOMIC_ACQ_REL);
  if (eng) {
    if (t_engine == eng) t_engine = nullptr;
    idroid_cpu_destroy(eng);
  }
  th->fast_uc.r = nullptr;
}

void on_thread_park(ThreadHost* th) {
  if (!th) return;
  IdroidCpuEngine* eng = __atomic_load_n(&th->cpu_engine, __ATOMIC_ACQUIRE);
  if (eng) idroid_cpu_shrink_local(eng);
}

uint64_t guest_capabilities(int ncpu) {
  // Advertise the exact AArch64 EL0 capabilities implemented by libidroid_cpu.a
  // (NEON, FP16, FMA, AES, LSE, LSE2, CRC32, SHA512, SHA3, FCMA, FLAGM/FLAGM2,
  // DotProd, RDM, SB, FRINT, LRCPC/ILRCPC, JSCVT, PACA, DCPOP, DIT).
  uint64_t c = 0x100 /*AdvSIMD*/ | 0x400 /*Vfp*/ | 0x1000 /*Event*/ | 0x2000 /*FMA*/ |
               0x20 /*Cache64*/ | 0x80 /*FastThreadLocalStorage*/ | 0x800 /*UCNormalMemory*/ |
               0x8 /*FP16*/ | 0x200 /*AdvSIMDHP*/ | 0x4000 /*FHM*/ |
               0x01000000ull /*AES*/ | 0x02000000ull /*LSE*/ | 0x04000000ull /*CRC32*/ |
               0x80000000ull /*SHA512*/ | 0x100000000ull /*SHA3*/ | 0x200000000ull /*FCMA*/ |
               0x10000000000ull /*FLAGM*/ | 0x20000000000ull /*FLAGM2*/ |
               0x40000000000ull /*DotProd*/ | 0x80000000000ull /*RDM*/ |
               0x200000000000ull /*SB*/ | 0x400000000000ull /*FRINT*/ |
               0x1000000000000ull /*LRCPC*/ | 0x2000000000000ull /*ILRCPC*/ |
               0x4000000000000ull /*JSCVT*/ | 0x8000000000000ull /*PACA*/ |
               0x10000000000000ull /*DCPOP*/ | 0x40000000000000ull /*LSE2*/ |
               0x200000000000000ull /*DIT*/;
  c |= static_cast<uint64_t>(ncpu & 0xFF) << 16;
  if (ncpu == 1) c |= 0x8000;
  return c;
}

bool has_feature(Feature f) {
  switch (f) {
    case Feature::Bti:
    case Feature::I8mm:
    case Feature::Bf16:
      return false;
    default:
      return true;
  }
}

void init_cpu_backend() { pal::register_cpu_fault_callback(cpu_fault_bridge); }

}  // namespace idroid::arch

extern "C" void idroid_enter_guest_state(const uint64_t* state) {
  using namespace idroid;
  // state: arm_thread_state64 (x0..x28, fp(29), lr(30), sp(31), pc(32), cpsr(33))
  uint64_t regs[11];
  for (int i = 0; i < 8; ++i) regs[i] = state[i];
  regs[8] = state[31];
  regs[9] = state[32];
  regs[10] = state[18];
  if (arch::t_in_loop) {
    idroid_enter_guest_regs(regs);
  }
  ThreadHost* th = current_thread();
  if (!th) th = thread_prepare();
  IdroidCpuEngine* eng = arch::ensure_engine(th);
  idroid_cpu_set_guest_range(eng, vm::kGuestLo, vm::guest_hi());
  idroid_cpu_flush_local(eng);
  arch::t_in_loop = true;
  if (setjmp(arch::t_exec_jmp) != 0) {
    // execve() redirected here via t_exec_regs
    arch::load_initial_regs(th, eng, arch::t_exec_regs);
  } else {
    IdroidCpuRegs* r = idroid_cpu_regs(eng);
    memset(r, 0, sizeof(*r));
    for (int i = 0; i < 31; ++i) r->x[i] = state[i];
    r->sp = state[31];
    r->pc = state[32];
    r->nzcv = static_cast<uint32_t>(state[33] & 0xf0000000ull);
    r->tpidrro_el0 = state[18];
    th->fast_uc.r = r;
    th->fast_uc.pstate_shadow = r->nzcv;
  }
  GuestContext* ctx = &th->fast_uc;
  while (true) {
    x86_64_before_guest_run(th, ctx);
    IdroidCpuExit ex = idroid_cpu_run(eng);
    if (ex.kind == IDROID_CPU_EXIT_NONE) continue;
    x86_64_handle_guest_trap(th, ctx, ex);
  }
}

extern "C" void idroid_enter_guest_regs(const uint64_t* regs) {
  using namespace idroid;
  // Handle execve() from inside an active guest loop without growing the host stack.
  if (arch::t_in_loop) {
    memcpy(arch::t_exec_regs, regs, sizeof(arch::t_exec_regs));
    longjmp(arch::t_exec_jmp, 1);
  }

  memcpy(arch::t_exec_regs, regs, sizeof(arch::t_exec_regs));
  if (setjmp(arch::t_exec_jmp) != 0) {
    // Returned here from execve(): reload fresh image regs into the existing engine.
  }

  arch::t_in_loop = true;
  ThreadHost* th = current_thread();
  if (!th) th = thread_prepare();
  IdroidCpuEngine* eng = arch::ensure_engine(th);
  idroid_cpu_set_guest_range(eng, vm::kGuestLo, vm::guest_hi());
  idroid_cpu_flush_local(eng);
  arch::load_initial_regs(th, eng, arch::t_exec_regs);

  GuestContext* ctx = &th->fast_uc;
#if defined(_WIN32)
  bool retried_read = false;
#endif
  while (true) {
    x86_64_before_guest_run(th, ctx);
    const IdroidCpuExit exit = idroid_cpu_run(eng);
#if defined(_WIN32)
    // A concurrent view replacement may briefly unmap a readable page.
    // Retry one read only if the mapping is readable again. Never replay
    // a store or allow repeated faults to spin.
    if (!retried_read && exit.kind == IDROID_CPU_EXIT_FAULT_PERMISSION &&
        exit.access == IDROID_CPU_ACCESS_READ && vm::range_in_guest(exit.fault_addr, 1)) {
      win::VmRegionInfo region{};
      if (win::vm_query_region(exit.fault_addr, &region) && region.lo <= exit.fault_addr &&
          (region.prot & 1)) {
        retried_read = true;
        ILOG(kVm, "retry guest read at %#llx", (unsigned long long)exit.fault_addr);
        continue;
      }
    }
    retried_read = false;
#endif
    switch (exit.kind) {
      case IDROID_CPU_EXIT_SVC:
        idroid_fast_svc_dispatch(th, ctx);
        break;
      case IDROID_CPU_EXIT_PREEMPTED:
        break;
      case IDROID_CPU_EXIT_FAULT_TRANSLATION:
      case IDROID_CPU_EXIT_FAULT_PERMISSION:
      case IDROID_CPU_EXIT_FAULT_ALIGNMENT:
      case IDROID_CPU_EXIT_FAULT_PAC:
        x86_64_handle_guest_fault(th, ctx, exit);
        break;
      case IDROID_CPU_EXIT_BREAKPOINT:
      case IDROID_CPU_EXIT_UNDEFINED:
        x86_64_handle_guest_trap(th, ctx, exit);
        break;
      case IDROID_CPU_EXIT_NONE:
      default:
        break;
    }
  }
}

#endif  // __x86_64__
