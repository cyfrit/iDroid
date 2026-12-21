// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "aot_format.h"
#include "macho_dsc.hpp"
#include <llvm/IR/IRBuilder.h>
#include <llvm/IR/LLVMContext.h>
#include <llvm/IR/Module.h>
#include <cstdint>
#include <unordered_map>
#include <unordered_set>
#include <string>
#include <unordered_set>

namespace idroid_aot {

struct LiftStats {
    uint64_t funcs_lifted = 0;
    uint64_t funcs_skipped = 0;
    uint64_t funcs_loop_skipped = 0;
    uint64_t total_insns = 0;
    uint64_t lifted_insns = 0;
    uint64_t fallback_insns = 0;
    uint64_t direct_aot_calls = 0;
    uint64_t direct_hle_calls = 0;
    std::unordered_map<uint32_t, std::pair<uint64_t, uint32_t>> fallback_hist;
    std::unordered_set<uint64_t> loop_skipped_pcs;
    uint64_t arm64_bytes = 0;
};

struct LiftConfig {
    bool pku_shield = true;
    bool enable_inline_hle = true;
};

struct NzcvInfo {
    std::unordered_set<uint64_t> nzcv_in;
    std::unordered_set<uint64_t> nzcv_out;
    // Bitmask (bits 1..3) of x1..x3 that a function may read before writing (defaults to 0x0e if unknown).
    std::unordered_map<uint64_t, uint8_t> reg_in_mask;
};

// Whole-DSC static analysis identifying functions that read incoming NZCV or
// whose callers read NZCV after BL (e.g. libsystem_kernel syscalls, Clang outlined helpers).
void analyze_dsc_nzcv(
    const DyldSharedCache& dsc,
    const std::vector<FuncInfo>& funcs,
    NzcvInfo& out);

// Symbol name for an AOT-compiled ARM64 function at `guest_pc`.
inline std::string aot_slow_sym_name(uint64_t guest_pc) {
    char buf[32];
    snprintf(buf, sizeof buf, "aot_slow_%012llx", (unsigned long long)guest_pc);
    return buf;
}

inline std::string aot_sym_name(uint64_t guest_pc) {
    char buf[32];
    snprintf(buf, sizeof buf, "aot_%012llx", static_cast<unsigned long long>(guest_pc));
    return buf;
}

// Lifts one complete ARM64 function `[fi.start, fi.end)` into `mod`.
// Returns nullptr if skipped (e.g. unreadable or empty).
llvm::Function* lift_arm64_function(
    llvm::Module& mod,
    const DyldSharedCache& dsc,
    const FuncInfo& fi,
    const std::unordered_set<uint64_t>& aot_targets,
    const LiftConfig& cfg,
    LiftStats& stats,
    const std::string& sym_override = "",
    const NzcvInfo* nzcv_info = nullptr);

// Emits native LLVM-IR HLE thunks into `mod` for all HLE targets in `dsc.hle_map`
// (objc_msgSend/Super2/cache_getImp, objc_retain_xN/release_xN, objc_opt_*, claimARV, platform mem*).
void emit_aot_hle_thunks(
    llvm::Module& mod,
    const DyldSharedCache& dsc,
    const LiftConfig& cfg,
    std::vector<uint64_t>& emitted_pcs);

}  // namespace idroid_aot
