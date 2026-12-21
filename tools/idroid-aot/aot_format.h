// SPDX-License-Identifier: GPL-3.0-or-later
// Shared binary format & C-ABI execution state between `idroid-aot` (LLVM-18
// full-function SSA AOT compiler) and `ikernel` (`cpu/src/interpreter/aot.zig`).
#pragma once
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define IDROID_AOT_MAGIC   0x314144494f524449ULL  // "IDROIDA1"
#define IDROID_AOT_VERSION 2u

#define IDROID_AOT_FLAG_PKU_SHIELD (1u << 0)
#define IDROID_AOT_FLAG_AVX512     (1u << 1)

// Fixed C-ABI register & runtime bridge frame passed in RDI to every AOT function.
// Layout is verified by static_assert in C++ and comptime assert in Zig.
typedef struct AotState {
    uint64_t x[31];             // 0x000..0x0F7 (248 B)
    uint64_t sp;                // 0x0F8 (8 B)
    uint64_t pc;                // 0x100 (8 B)
    uint32_t nzcv;              // 0x108 (4 B) bits 31:28 = N,Z,C,V
    int32_t  budget;            // 0x10C (4 B) signed instruction/call budget
    uint64_t v[32][2];          // 0x110..0x30F (512 B, 16-byte aligned!)
    uint64_t tpidr_el0;         // 0x310 (8 B)
    uint64_t tpidrro_el0;       // 0x318 (8 B)
    // Runtime PIC helper callbacks populated by ikernel on every thread:
    uint64_t fn_call_fallback;  // 0x320: u64 (*)(AotState*, u64 target_pc, u64 expected_lr)
    uint64_t fn_step_one;       // 0x328: u64 (*)(AotState*, u64 pc) -> next_pc (0 on stop/exit)
    uint64_t fn_hle_dispatch;   // 0x330: u32 (*)(AotState*, u32 kind)
    uint64_t machine_ptr;       // 0x338: *Machine
    uint64_t aot_hash_ptr;      // 0x340: *const AotSlot
    uint64_t aot_hash_mask;     // 0x348: hash_size - 1
    uint64_t aot_code_base;     // 0x350: base VA of executable AOT code section
    uint32_t aot_hash_shift;    // 0x358: 64 - log2(hash_size)
    uint32_t pku_jit_pkru;      // 0x35C: PKRU value for guest execution
    uint64_t aot_stats_calls;   // 0x360: optional fast counter
    uint64_t aot_l1_ptr;              // 0x368
} AotState;

#define AOT_OFF_X(i)            ((i) * 8)
#define AOT_OFF_SP              0x0F8
#define AOT_OFF_PC              0x100
#define AOT_OFF_NZCV            0x108
#define AOT_OFF_BUDGET          0x10C
#define AOT_OFF_V(i)            (0x110 + (i) * 16)
#define AOT_OFF_TPIDR           0x310
#define AOT_OFF_TPIDRRO         0x318
#define AOT_OFF_FN_CALL_FB      0x320
#define AOT_OFF_FN_STEP_ONE     0x328
#define AOT_OFF_FN_HLE          0x330
#define AOT_OFF_MACHINE         0x338
#define AOT_OFF_HASH_PTR        0x340
#define AOT_OFF_HASH_MASK       0x348
#define AOT_OFF_CODE_BASE       0x350
#define AOT_OFF_HASH_SHIFT      0x358
#define AOT_OFF_PKU_PKRU        0x35C
#define AOT_OFF_FN_CLOCK        0x360
#define AOT_OFF_L1_PTR          0x368
#define AOT_L1_MASK             8191u
#define AOT_OBJC_IC_OFF         0x20000
#define AOT_OBJC_IC_MASK        2047u
#define AOT_ST_BIAS             128

typedef struct AotSlot {
    uint64_t guest_pc;   // 0 = empty slot
    uint32_t code_off;   // byte offset from code_base
    uint32_t code_size;  // byte size of compiled function
} AotSlot;

typedef struct AotHeader {
    uint64_t magic;
    uint32_t version;
    uint32_t flags;
    uint64_t dsc_uuid_lo;
    uint64_t dsc_uuid_hi;
    uint64_t ro_lo;
    uint64_t ro_hi;
    uint64_t func_count;
    uint64_t hash_size;      // power of 2
    uint64_t hash_offset;    // byte offset in file to AotSlot[hash_size]
    uint64_t code_offset;    // 4096-aligned byte offset in file to .text + .rodata
    uint64_t code_bytes;     // total bytes of .text + .rodata
    uint64_t arm64_bytes;    // total original ARM64 bytes compiled
    uint64_t total_insns;    // total ARM64 instructions lifted
    uint64_t fallback_insns; // ARM64 instructions routed through fn_step_one
    uint64_t reserved[8];
} AotHeader;

#ifdef __cplusplus
static_assert(offsetof(AotState, sp) == AOT_OFF_SP);
static_assert(offsetof(AotState, pc) == AOT_OFF_PC);
static_assert(offsetof(AotState, nzcv) == AOT_OFF_NZCV);
static_assert(offsetof(AotState, budget) == AOT_OFF_BUDGET);
static_assert(offsetof(AotState, v) == 0x110);
static_assert(offsetof(AotState, fn_call_fallback) == AOT_OFF_FN_CALL_FB);
static_assert(offsetof(AotState, fn_step_one) == AOT_OFF_FN_STEP_ONE);
static_assert(offsetof(AotState, aot_hash_ptr) == AOT_OFF_HASH_PTR);
static_assert(offsetof(AotState, aot_code_base) == AOT_OFF_CODE_BASE);
static_assert(offsetof(AotState, aot_l1_ptr) == AOT_OFF_L1_PTR);
static_assert(sizeof(AotSlot) == 16);

static inline uint64_t idroid_call_aot_fastcc(const void* fn_ptr, AotState* st) {
    uint64_t next_pc, out_x0, out_sp;
    const void* st_biased = reinterpret_cast<const char*>(st) + AOT_ST_BIAS;
    uint64_t in_sp = st->sp;
    uint64_t in_x0 = st->x[0];
    uint64_t in_x1 = st->x[1];
    uint64_t in_x2 = st->x[2];
    uint64_t in_x3 = st->x[3];
    register uint64_t r8_reg asm("r8") = in_x2;
    register uint64_t r9_reg asm("r9") = in_x3;
    asm volatile(
        "callq *%[fn]"
        : "=a"(next_pc), "=d"(out_x0), "=c"(out_sp),
          "+D"(st_biased), "+S"(in_sp), "+r"(r8_reg), "+r"(r9_reg)
        : [fn] "r"(fn_ptr), "d"(in_x0), "c"(in_x1)
        : "r10", "r11", "memory", "cc",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
          "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15"
    );
    st->x[0] = out_x0;
    st->sp = out_sp;
    return next_pc;
}
}
#endif
