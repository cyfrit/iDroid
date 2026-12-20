// SPDX-License-Identifier: GPL-3.0-or-later
//
// Unified guest AArch64 architectural register context.
// - On arm64 hosts: aliases ucontext_t (zero overhead, preserves entry.S layout).
// - On x86-64 hosts (Linux & Windows): wraps IdroidCpuRegs* from libidroid_cpu.a.
#pragma once

#include <cstdint>
#include <cstring>

#if defined(__aarch64__)
#include <ucontext.h>
#else
#include "idroid_cpu.h"
#endif

namespace idroid {

#if defined(__aarch64__)

using GuestContext = ucontext_t;

inline uint64_t* guest_x(GuestContext* ctx) {
  return reinterpret_cast<uint64_t*>(ctx->uc_mcontext.regs);
}
inline const uint64_t* guest_x(const GuestContext* ctx) {
  return reinterpret_cast<const uint64_t*>(ctx->uc_mcontext.regs);
}
inline uint64_t& guest_sp(GuestContext* ctx) { return ctx->uc_mcontext.sp; }
inline uint64_t guest_sp(const GuestContext* ctx) { return ctx->uc_mcontext.sp; }
inline uint64_t& guest_pc(GuestContext* ctx) { return ctx->uc_mcontext.pc; }
inline uint64_t guest_pc(const GuestContext* ctx) { return ctx->uc_mcontext.pc; }
inline uint64_t& guest_pstate(GuestContext* ctx) { return ctx->uc_mcontext.pstate; }
inline uint64_t guest_pstate(const GuestContext* ctx) { return ctx->uc_mcontext.pstate; }
inline uint64_t& guest_fault_addr(GuestContext* ctx) { return ctx->uc_mcontext.fault_address; }
inline uint64_t guest_fault_addr(const GuestContext* ctx) { return ctx->uc_mcontext.fault_address; }
inline void guest_sync_tpidrro(GuestContext*, uint64_t) {}

#else

// On x86-64, GuestContext binds directly to the live IdroidCpuRegs of a thread's
// IdroidCpuEngine (or an embedded fallback storage before the engine attaches).
struct GuestContext {
  IdroidCpuRegs* r = nullptr;
  uint64_t fault_address = 0;
  uint64_t pstate_shadow = 0;  // preserves full 64-bit view; bits 31:28 mirrored to r->nzcv
  IdroidCpuRegs inline_storage{};

  IdroidCpuRegs* regs() { return r ? r : &inline_storage; }
  const IdroidCpuRegs* regs() const { return r ? r : &inline_storage; }
};

inline uint64_t* guest_x(GuestContext* ctx) { return ctx->regs()->x; }
inline const uint64_t* guest_x(const GuestContext* ctx) { return ctx->regs()->x; }
inline uint64_t& guest_sp(GuestContext* ctx) { return ctx->regs()->sp; }
inline uint64_t guest_sp(const GuestContext* ctx) { return ctx->regs()->sp; }
inline uint64_t& guest_pc(GuestContext* ctx) { return ctx->regs()->pc; }
inline uint64_t guest_pc(const GuestContext* ctx) { return ctx->regs()->pc; }

// PSTATE proxy: keeps NZCV bits [31:28] synchronized with IdroidCpuRegs::nzcv.
inline uint64_t guest_pstate_get(const GuestContext* ctx) {
  return (ctx->pstate_shadow & ~0xf0000000ull) | (static_cast<uint64_t>(ctx->regs()->nzcv) & 0xf0000000ull);
}
inline void guest_pstate_set(GuestContext* ctx, uint64_t v) {
  ctx->pstate_shadow = v;
  ctx->regs()->nzcv = static_cast<uint32_t>(v & 0xf0000000ull);
}
inline void guest_pstate_or(GuestContext* ctx, uint64_t mask) {
  guest_pstate_set(ctx, guest_pstate_get(ctx) | mask);
}
inline void guest_pstate_and(GuestContext* ctx, uint64_t mask) {
  guest_pstate_set(ctx, guest_pstate_get(ctx) & mask);
}
inline uint64_t& guest_fault_addr(GuestContext* ctx) { return ctx->fault_address; }
inline uint64_t guest_fault_addr(const GuestContext* ctx) { return ctx->fault_address; }
inline void guest_sync_tpidrro(GuestContext* ctx, uint64_t tsd) {
  ctx->regs()->tpidrro_el0 = tsd;
}

#endif

#if defined(__aarch64__)
inline uint64_t guest_pstate_get(const GuestContext* ctx) { return ctx->uc_mcontext.pstate; }
inline void guest_pstate_set(GuestContext* ctx, uint64_t v) { ctx->uc_mcontext.pstate = v; }
inline void guest_pstate_or(GuestContext* ctx, uint64_t mask) { ctx->uc_mcontext.pstate |= mask; }
inline void guest_pstate_and(GuestContext* ctx, uint64_t mask) { ctx->uc_mcontext.pstate &= mask; }
#endif

}  // namespace idroid
