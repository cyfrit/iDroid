#include <llvm/IR/InlineAsm.h>
// SPDX-License-Identifier: GPL-3.0-or-later
// Native LLVM-18 IR HLE thunks linked directly inside the AOT image:
//  - _objc_retain_xN (26) / _objc_release_xN (26) with hardware LOCK CMPXCHG
//  - _objc_msgSend / _objc_msgSendSuper2 / _cache_getImp (36x3=108) with direct O(1) AOT IMP tail-call!
//  - _objc_opt_class / _objc_opt_isKindOfClass / _objc_claimAutoreleasedReturnValue
//  - __platform_memmove / __platform_bzero / __platform_memset (Zen 4 AVX-512 / FSRM!)
#include "arm64_lifter.hpp"
#include <llvm/IR/IRBuilder.h>
#include <llvm/IR/Intrinsics.h>

namespace idroid_aot {

void emit_aot_hle_thunks(
    llvm::Module& mod,
    const DyldSharedCache& dsc,
    const LiftConfig& cfg,
    std::vector<uint64_t>& emitted_pcs) {
    (void)cfg;
    llvm::LLVMContext& ctx = mod.getContext();
    llvm::Type* i8_ty = llvm::Type::getInt8Ty(ctx);
    llvm::Type* i16_ty = llvm::Type::getInt16Ty(ctx);
    llvm::Type* i32_ty = llvm::Type::getInt32Ty(ctx);
    llvm::Type* i64_ty = llvm::Type::getInt64Ty(ctx);
    llvm::Type* ptr_ty = llvm::PointerType::getUnqual(ctx);
    llvm::StructType* aot_ret_ty = llvm::StructType::get(ctx, {i64_ty, i64_ty, i64_ty});
    llvm::FunctionType* aot_fn_ty = llvm::FunctionType::get(
        aot_ret_ty, {ptr_ty, i64_ty, i64_ty, i64_ty, i64_ty, i64_ty}, false);

    auto fld = [&](llvm::IRBuilder<>& B, llvm::Value* st, int32_t off) {
        return B.CreateInBoundsGEP(i8_ty, st, B.getInt64(int64_t(off) - AOT_ST_BIAS));
    };
    auto st_raw = [&](llvm::IRBuilder<>& B, llvm::Value* st) {
        return B.CreateInBoundsGEP(i8_ty, st, B.getInt64(-AOT_ST_BIAS));
    };
    auto strip_tbi = [&](llvm::IRBuilder<>& B, llvm::Value* a) {
        return B.CreateLShr(B.CreateShl(a, uint64_t(8)), uint64_t(8));
    };
    auto pack_ret = [&](llvm::IRBuilder<>& B, llvm::Value* next_pc, llvm::Value* rx0, llvm::Value* rsp) -> llvm::Value* {
        llvm::Value* v = llvm::PoisonValue::get(aot_ret_ty);
        v = B.CreateInsertValue(v, next_pc, 0);
        v = B.CreateInsertValue(v, rx0, 1);
        v = B.CreateInsertValue(v, rsp, 2);
        return v;
    };
    auto ret_lr_val = [&](llvm::IRBuilder<>& B, llvm::Value* st, llvm::Value* rx0, llvm::Value* rsp) {
        llvm::Value* lr = B.CreateLoad(i64_ty, fld(B, st, AOT_OFF_X(30)));
        B.CreateRet(pack_ret(B, lr, rx0, rsp));
    };
    llvm::FunctionType* fb_call_ty = llvm::FunctionType::get(i64_ty, {ptr_ty, i64_ty, i64_ty}, false);
    auto emit_hle_fallback = [&](llvm::IRBuilder<>& B, llvm::Function* fn, uint64_t pc) {
        llvm::FunctionCallee slow_fn = mod.getOrInsertFunction(aot_slow_sym_name(pc), aot_fn_ty);
        if (auto* sf = llvm::dyn_cast<llvm::Function>(slow_fn.getCallee())) {
            sf->setCallingConv(llvm::CallingConv::Fast);
            sf->setDSOLocal(true);
        }
        auto* ci = B.CreateCall(slow_fn, {fn->getArg(0), fn->getArg(1), fn->getArg(2), fn->getArg(3), fn->getArg(4), fn->getArg(5)});
        ci->setCallingConv(llvm::CallingConv::Fast);
        ci->setTailCallKind(llvm::CallInst::TCK_MustTail);
        B.CreateRet(ci);
    };
    auto call_aot_from_c = [&](llvm::IRBuilder<>& B, llvm::Value* st, llvm::Value* fn_addr) -> llvm::Value* {
        llvm::Value* v_sp = B.CreateLoad(i64_ty, fld(B, st, AOT_OFF_SP));
        llvm::Value* v_x0 = B.CreateLoad(i64_ty, fld(B, st, AOT_OFF_X(0)));
        llvm::Value* v_x1 = B.CreateLoad(i64_ty, fld(B, st, AOT_OFF_X(1)));
        llvm::Value* v_x2 = B.CreateLoad(i64_ty, fld(B, st, AOT_OFF_X(2)));
        llvm::Value* v_x3 = B.CreateLoad(i64_ty, fld(B, st, AOT_OFF_X(3)));
        auto* ci = B.CreateCall(aot_fn_ty, B.CreateIntToPtr(fn_addr, ptr_ty), {st, v_sp, v_x0, v_x1, v_x2, v_x3});
        ci->setCallingConv(llvm::CallingConv::Fast);
        B.CreateStore(B.CreateExtractValue(ci, 1), fld(B, st, AOT_OFF_X(0)));
        B.CreateStore(B.CreateExtractValue(ci, 2), fld(B, st, AOT_OFF_SP));
        return B.CreateExtractValue(ci, 0);
    };


    // Emit ONE shared O(1) indirect dispatcher with 16KB L1D pos/neg cache (3-cycle hit, zero 64MB LLC miss!)
    {
        llvm::FunctionType* disp_ty = llvm::FunctionType::get(i64_ty, {ptr_ty, i64_ty, i64_ty}, false);
        llvm::Function* dfn = llvm::Function::Create(disp_ty, llvm::Function::ExternalLinkage, "__idroid_aot_dispatch_indirect", &mod);
        dfn->setDSOLocal(true);
        dfn->addFnAttr(llvm::Attribute::NoUnwind);
        dfn->addFnAttr(llvm::Attribute::NoInline);
        dfn->addParamAttr(0, llvm::Attribute::NoAlias);
        dfn->addParamAttr(0, llvm::Attribute::NonNull);
        llvm::Value* st = dfn->getArg(0);
        llvm::Value* target = dfn->getArg(1);
        llvm::Value* ret_pc = dfn->getArg(2);

        llvm::BasicBlock* entry = llvm::BasicBlock::Create(ctx, "entry", dfn);
        llvm::BasicBlock* l1_chk = llvm::BasicBlock::Create(ctx, "l1_chk", dfn);
        llvm::BasicBlock* l1_hit = llvm::BasicBlock::Create(ctx, "l1_hit", dfn);
        llvm::BasicBlock* l1_call = llvm::BasicBlock::Create(ctx, "l1_call", dfn);
        llvm::BasicBlock* hash_init = llvm::BasicBlock::Create(ctx, "hash_init", dfn);
        llvm::BasicBlock* probe = llvm::BasicBlock::Create(ctx, "probe", dfn);
        llvm::BasicBlock* next_bb = llvm::BasicBlock::Create(ctx, "next", dfn);
        llvm::BasicBlock* hit_bb = llvm::BasicBlock::Create(ctx, "hit", dfn);
        llvm::BasicBlock* neg_bb = llvm::BasicBlock::Create(ctx, "neg", dfn);
        llvm::BasicBlock* miss_bb = llvm::BasicBlock::Create(ctx, "miss", dfn);

        llvm::IRBuilder<> B(entry);
        auto fld0 = [&](int32_t off) { return B.CreateInBoundsGEP(i8_ty, st, B.getInt64(int64_t(off) - AOT_ST_BIAS)); };
        llvm::Value* aligned = B.CreateICmpEQ(B.CreateAnd(target, B.getInt64(3)), B.getInt64(0));
        B.CreateCondBr(B.CreateAnd(aligned, B.CreateICmpNE(target, B.getInt64(0))), l1_chk, miss_bb);

        // Fast 3-cycle 16KB L1D direct-mapped pos/neg cache lookup
        B.SetInsertPoint(l1_chk);
        llvm::Value* l1_base = B.CreateIntToPtr(B.CreateLoad(i64_ty, fld0(AOT_OFF_L1_PTR)), ptr_ty);
        llvm::Value* l1_idx = B.CreateAnd(B.CreateXor(B.CreateLShr(target, uint64_t(2)), B.CreateLShr(target, uint64_t(15))), B.getInt64(AOT_L1_MASK));
        llvm::Value* l1_ent = B.CreateInBoundsGEP(i8_ty, l1_base, B.CreateShl(l1_idx, uint64_t(4)));
        llvm::Value* l1_pc = B.CreateLoad(i64_ty, l1_ent);
        B.CreateCondBr(B.CreateICmpEQ(l1_pc, target), l1_hit, hash_init);

        B.SetInsertPoint(l1_hit);
        llvm::Value* l1_fn = B.CreateLoad(i64_ty, B.CreateInBoundsGEP(i8_ty, l1_ent, B.getInt64(8)));
        B.CreateCondBr(B.CreateICmpNE(l1_fn, B.getInt64(0)), l1_call, miss_bb);

        B.SetInsertPoint(l1_call);
        B.CreateRet(call_aot_from_c(B, st, l1_fn));

        // L1D miss: probe 64MB AotSlot hash table once and populate L1D entry (positive or negative)
        B.SetInsertPoint(hash_init);
        llvm::Value* hptr = B.CreateIntToPtr(B.CreateLoad(i64_ty, fld0(AOT_OFF_HASH_PTR)), ptr_ty);
        llvm::Value* hmask = B.CreateLoad(i64_ty, fld0(AOT_OFF_HASH_MASK));
        llvm::Value* hsh = B.CreateZExt(B.CreateLoad(i32_ty, fld0(AOT_OFF_HASH_SHIFT)), i64_ty);
        llvm::Value* idx0 = B.CreateLShr(B.CreateMul(B.CreateLShr(target, uint64_t(2)), B.getInt64(0x9e3779b97f4a7c15ull)), hsh);
        B.CreateBr(probe);

        B.SetInsertPoint(probe);
        auto* idx_phi = B.CreatePHI(i64_ty, 2);
        idx_phi->addIncoming(idx0, hash_init);
        llvm::Value* slot_ptr = B.CreateInBoundsGEP(i8_ty, hptr, B.CreateShl(idx_phi, uint64_t(4)));
        llvm::Value* slot_pc = B.CreateLoad(i64_ty, slot_ptr);
        B.CreateCondBr(B.CreateICmpEQ(slot_pc, target), hit_bb, next_bb);

        B.SetInsertPoint(next_bb);
        llvm::Value* idx_next = B.CreateAnd(B.CreateAdd(idx_phi, B.getInt64(1)), hmask);
        idx_phi->addIncoming(idx_next, next_bb);
        B.CreateCondBr(B.CreateICmpEQ(slot_pc, B.getInt64(0)), neg_bb, probe);

        B.SetInsertPoint(hit_bb);
        llvm::Value* code_off = B.CreateZExt(B.CreateLoad(i32_ty, B.CreateInBoundsGEP(i8_ty, slot_ptr, B.getInt64(8))), i64_ty);
        llvm::Value* cbase = B.CreateLoad(i64_ty, fld0(AOT_OFF_CODE_BASE));
        llvm::Value* fn_addr = B.CreateAdd(cbase, code_off);
        B.CreateStore(target, l1_ent);
        B.CreateStore(fn_addr, B.CreateInBoundsGEP(i8_ty, l1_ent, B.getInt64(8)));
        B.CreateRet(call_aot_from_c(B, st, fn_addr));

        B.SetInsertPoint(neg_bb);
        B.CreateStore(target, l1_ent);
        B.CreateStore(B.getInt64(0), B.CreateInBoundsGEP(i8_ty, l1_ent, B.getInt64(8)));
        B.CreateBr(miss_bb);

        B.SetInsertPoint(miss_bb);
        llvm::Value* fptr = B.CreateIntToPtr(B.CreateLoad(i64_ty, fld0(AOT_OFF_FN_CALL_FB)), ptr_ty);
        auto* mc = B.CreateCall(disp_ty, fptr, {st_raw(B, st), target, ret_pc});
        mc->setTailCallKind(llvm::CallInst::TCK_MustTail);
        B.CreateRet(mc);
    }

    // Shared cold fallback helper: __idroid_aot_call_fallback(st_biased, target_pc, ret_pc)
    {
        llvm::FunctionType* fb_ty = llvm::FunctionType::get(i64_ty, {ptr_ty, i64_ty, i64_ty}, false);
        llvm::Function* ffn = llvm::Function::Create(fb_ty, llvm::Function::ExternalLinkage, "__idroid_aot_call_fallback", &mod);
        ffn->setDSOLocal(true);
        ffn->addFnAttr(llvm::Attribute::NoUnwind);
        ffn->addFnAttr(llvm::Attribute::Cold);
        llvm::BasicBlock* entry = llvm::BasicBlock::Create(ctx, "entry", ffn);
        llvm::IRBuilder<> B(entry);
        llvm::Value* st = ffn->getArg(0);
        llvm::Value* fptr = B.CreateIntToPtr(B.CreateLoad(i64_ty, fld(B, st, AOT_OFF_FN_CALL_FB)), ptr_ty);
        auto* ci = B.CreateCall(fb_ty, fptr, {st_raw(B, st), ffn->getArg(1), ffn->getArg(2)});
        ci->setTailCallKind(llvm::CallInst::TCK_MustTail);
        B.CreateRet(ci);
    }

    // Shared cold step_one helper: __idroid_aot_step_one(st_biased, pc)
    {
        llvm::FunctionType* s1_ty = llvm::FunctionType::get(i64_ty, {ptr_ty, i64_ty}, false);
        llvm::Function* sfn = llvm::Function::Create(s1_ty, llvm::Function::ExternalLinkage, "__idroid_aot_step_one", &mod);
        sfn->setDSOLocal(true);
        sfn->addFnAttr(llvm::Attribute::NoUnwind);
        sfn->addFnAttr(llvm::Attribute::Cold);
        llvm::BasicBlock* entry = llvm::BasicBlock::Create(ctx, "entry", sfn);
        llvm::IRBuilder<> B(entry);
        llvm::Value* st = sfn->getArg(0);
        llvm::Value* fptr = B.CreateIntToPtr(B.CreateLoad(i64_ty, fld(B, st, AOT_OFF_FN_STEP_ONE)), ptr_ty);
        auto* ci = B.CreateCall(s1_ty, fptr, {st_raw(B, st), sfn->getArg(1)});
        ci->setTailCallKind(llvm::CallInst::TCK_MustTail);
        B.CreateRet(ci);
    }

    // Shared cold in-place budget poll helper: __idroid_aot_poll_budget(st_biased) -> u32 (1=continue in-place, 0=unwind)
    {
        llvm::FunctionType* pb_ty = llvm::FunctionType::get(i32_ty, {ptr_ty}, false);
        llvm::Function* pfn = llvm::Function::Create(pb_ty, llvm::Function::ExternalLinkage, "__idroid_aot_poll_budget", &mod);
        pfn->setCallingConv(llvm::CallingConv::PreserveMost);
        pfn->setDSOLocal(true);
        pfn->addFnAttr(llvm::Attribute::NoUnwind);
        pfn->addFnAttr(llvm::Attribute::Cold);
        llvm::BasicBlock* entry = llvm::BasicBlock::Create(ctx, "entry", pfn);
        llvm::IRBuilder<> B(entry);
        llvm::Value* st = pfn->getArg(0);
        llvm::Value* fptr = B.CreateIntToPtr(B.CreateLoad(i64_ty, fld(B, st, AOT_OFF_FN_HLE)), ptr_ty);
        auto* ci = B.CreateCall(pb_ty, fptr, {st_raw(B, st)});
        B.CreateRet(ci);
    }

    // Shared ZERO-WRPKRU CNTVCT_EL0 counter reader: calls libc/vDSO clock_gettime(CLOCK_MONOTONIC_RAW=4, &ts)!
    {
        llvm::FunctionType* rc_ty = llvm::FunctionType::get(i64_ty, {ptr_ty}, false);
        llvm::Function* rfn = llvm::Function::Create(rc_ty, llvm::Function::ExternalLinkage, "__idroid_aot_read_cntvct", &mod);
        rfn->setDSOLocal(true);
        rfn->addFnAttr(llvm::Attribute::NoUnwind);
        llvm::BasicBlock* entry = llvm::BasicBlock::Create(ctx, "entry", rfn);
        llvm::IRBuilder<> B(entry);
        llvm::Value* st = rfn->getArg(0);
        llvm::Value* ts = B.CreateAlloca(llvm::ArrayType::get(i64_ty, 2));
        llvm::FunctionType* cg_ty = llvm::FunctionType::get(i32_ty, {i32_ty, ptr_ty}, false);
        llvm::Value* cg_ptr = B.CreateIntToPtr(B.CreateLoad(i64_ty, fld(B, st, AOT_OFF_FN_CLOCK)), ptr_ty);
        B.CreateCall(cg_ty, cg_ptr, {B.getInt32(4), ts}); // CLOCK_MONOTONIC_RAW = 4
        llvm::Value* sec = B.CreateLoad(i64_ty, ts);
        llvm::Value* nsec = B.CreateLoad(i64_ty, B.CreateInBoundsGEP(i8_ty, ts, B.getInt64(8)));
        // 1e9 * 3 / 125 == 24_000_000 exact! Zero i128 division!
        llvm::Value* ticks = B.CreateAdd(
            B.CreateMul(sec, B.getInt64(24000000ull)),
            B.CreateUDiv(B.CreateMul(nsec, B.getInt64(3ull)), B.getInt64(125ull)));
        B.CreateRet(ticks);
    }

    for (const auto& [pc, h] : dsc.hle_map) {
        // All HLE kinds 1..19 are emitted natively in LLVM-18 IR!

        auto *fn = llvm::cast<llvm::Function>(mod.getOrInsertFunction(aot_sym_name(pc), aot_fn_ty).getCallee());
        fn->setCallingConv(llvm::CallingConv::Fast);
        fn->setDSOLocal(true);
        fn->addFnAttr(llvm::Attribute::NoUnwind);
        fn->addParamAttr(0, llvm::Attribute::NoAlias);
        fn->addParamAttr(0, llvm::Attribute::NonNull);
        llvm::Value* st = fn->getArg(0);
        llvm::Value* arg_sp = fn->getArg(1);
        llvm::Value* arg_x0 = fn->getArg(2);
        llvm::Value* arg_x1 = fn->getArg(3);
        llvm::Value* arg_x2 = fn->getArg(4);
        llvm::Value* arg_x3 = fn->getArg(5);
        auto get_arg_x = [&](llvm::IRBuilder<>& B, uint32_t r) -> llvm::Value* {
            if (r == 0) return arg_x0;
            if (r == 1) return arg_x1;
            if (r == 2) return arg_x2;
            if (r == 3) return arg_x3;
            return B.CreateLoad(i64_ty, fld(B, st, AOT_OFF_X(r)));
        };
        llvm::BasicBlock* entry = llvm::BasicBlock::Create(ctx, "entry", fn);
        llvm::IRBuilder<> B(entry);

        if (h.kind == 10 || h.kind == 11) {
            // _objc_retain_xN (10) / _objc_release_xN (11)
            bool is_release = (h.kind == 11);
            uint32_t rn = static_cast<uint32_t>(h.aux & 31u);
            llvm::Value* obj = get_arg_x(B, rn);
            llvm::Value* out_x0 = is_release ? arg_x0 : obj;
            llvm::Value* nil_or_tag = B.CreateICmpSLE(obj, B.getInt64(0));
            llvm::BasicBlock* fast_ret = llvm::BasicBlock::Create(ctx, "ret", fn);
            llvm::BasicBlock* check_bb = llvm::BasicBlock::Create(ctx, "chk", fn);
            llvm::BasicBlock* fb_bb = llvm::BasicBlock::Create(ctx, "fb", fn);
            B.CreateCondBr(nil_or_tag, fast_ret, check_bb);

            B.SetInsertPoint(fast_ret);
            ret_lr_val(B, st, out_x0, arg_sp);

            B.SetInsertPoint(fb_bb);
            emit_hle_fallback(B, fn, pc);

            B.SetInsertPoint(check_bb);
            llvm::Value* obj_ptr = B.CreateIntToPtr(strip_tbi(B, obj), ptr_ty);
            llvm::BasicBlock* retry = llvm::BasicBlock::Create(ctx, "retry", fn);
            B.CreateBr(retry);

            B.SetInsertPoint(retry);
            llvm::Value* isa = B.CreateLoad(i64_ty, obj_ptr);
            llvm::Value* cls_va = B.CreateAnd(isa, B.getInt64(0x000007fffffffff8ull));
            llvm::BasicBlock* cls_ok = llvm::BasicBlock::Create(ctx, "clsok", fn);
            B.CreateCondBr(B.CreateICmpNE(cls_va, B.getInt64(0)), cls_ok, fb_bb);
            B.SetInsertPoint(cls_ok);
            llvm::Value* bits_ptr = B.CreateIntToPtr(B.CreateAdd(cls_va, B.getInt64(32)), ptr_ty);
            llvm::Value* bits = B.CreateLoad(i64_ty, bits_ptr);
            llvm::Value* ok_rr = B.CreateICmpNE(B.CreateAnd(bits, B.getInt64(4)), B.getInt64(0));
            llvm::Value* ok_np = B.CreateICmpNE(B.CreateAnd(isa, B.getInt64(1)), B.getInt64(0));
            llvm::Value* rc = B.CreateLShr(isa, uint64_t(55));
            llvm::Value* ok_rc = is_release ? B.CreateICmpUGT(rc, B.getInt64(2)) : B.CreateICmpNE(rc, B.getInt64(0));
            llvm::Value* all_ok = B.CreateAnd(B.CreateAnd(ok_rr, ok_np), ok_rc);
            llvm::BasicBlock* cas_bb = llvm::BasicBlock::Create(ctx, "cas", fn);
            B.CreateCondBr(all_ok, cas_bb, fb_bb);

            B.SetInsertPoint(cas_bb);
            llvm::Value* delta = B.getInt64(0x0100000000000000ull);
            llvm::Value* new_isa = nullptr;
            if (!is_release) {
                auto* ov = B.CreateBinaryIntrinsic(llvm::Intrinsic::uadd_with_overflow, isa, delta);
                new_isa = B.CreateExtractValue(ov, 0);
                llvm::BasicBlock* do_cas = llvm::BasicBlock::Create(ctx, "docas", fn);
                B.CreateCondBr(B.CreateExtractValue(ov, 1), fb_bb, do_cas);
                B.SetInsertPoint(do_cas);
            } else {
                new_isa = B.CreateSub(isa, delta);
            }
            auto* cx = B.CreateAtomicCmpXchg(obj_ptr, isa, new_isa, llvm::Align(8),
                                             llvm::AtomicOrdering::SequentiallyConsistent,
                                             llvm::AtomicOrdering::Acquire);
            B.CreateCondBr(B.CreateExtractValue(cx, 1), fast_ret, retry);
            emitted_pcs.push_back(pc);
        } else if (h.kind == 1 || h.kind == 2 || h.kind == 3) {
            // __platform_memmove (1) / __platform_bzero (2) / __platform_memset (3)
            llvm::Value* dst_va = arg_x0;
            llvm::Value* len = (h.kind == 2) ? arg_x1 : arg_x2;
            llvm::Value* too_big = B.CreateICmpUGT(len, B.getInt64(64 * 1024 * 1024));
            llvm::BasicBlock* go_bb = llvm::BasicBlock::Create(ctx, "go", fn);
            llvm::BasicBlock* fb_bb = llvm::BasicBlock::Create(ctx, "fb", fn);
            B.CreateCondBr(too_big, fb_bb, go_bb);
            B.SetInsertPoint(fb_bb);
            emit_hle_fallback(B, fn, pc);
            B.SetInsertPoint(go_bb);
            llvm::Value* dst_s = strip_tbi(B, dst_va);
            if (h.kind == 1) {
                llvm::Value* src_s = strip_tbi(B, arg_x1);
                llvm::Value* diff = B.CreateSub(dst_s, src_s);
                llvm::Value* ov = B.CreateAnd(B.CreateICmpNE(diff, B.getInt64(0)), B.CreateICmpULT(diff, len));
                llvm::BasicBlock* fwd = llvm::BasicBlock::Create(ctx, "fwd", fn);
                B.CreateCondBr(ov, fb_bb, fwd);
                B.SetInsertPoint(fwd);
                auto* asm_ty = llvm::FunctionType::get(llvm::Type::getVoidTy(ctx), {ptr_ty, ptr_ty, i64_ty}, false);
                auto* ia = llvm::InlineAsm::get(asm_ty, "rep movsb", "{di},{si},{cx},~{di},~{si},~{cx},~{memory}", true);
                B.CreateCall(asm_ty, ia, {B.CreateIntToPtr(dst_s, ptr_ty), B.CreateIntToPtr(src_s, ptr_ty), len});
            } else {
                llvm::Value* val = (h.kind == 2) ? B.getInt8(0) : B.CreateTrunc(arg_x1, i8_ty);
                auto* asm_ty = llvm::FunctionType::get(llvm::Type::getVoidTy(ctx), {ptr_ty, i8_ty, i64_ty}, false);
                auto* ia = llvm::InlineAsm::get(asm_ty, "rep stosb", "{di},{al},{cx},~{di},~{cx},~{memory}", true);
                B.CreateCall(asm_ty, ia, {B.CreateIntToPtr(dst_s, ptr_ty), val, len});
            }
            ret_lr_val(B, st, arg_x0, arg_sp);
            emitted_pcs.push_back(pc);
        } else if (h.kind == 5 || h.kind == 16) {
            // Aligned cache lines never straddle a page. Mask bytes preceding
            // the string, then stop at the first NUL or matching byte.
            auto *raw = arg_x0;
            auto *s = strip_tbi(B, raw);
            auto *first = B.CreateAnd(s, B.getInt64(~63ull));
            auto *valid = B.CreateShl(B.getInt64(~0ull), B.CreateAnd(s, B.getInt64(63)));
            auto *line_ty = llvm::FixedVectorType::get(i8_ty, 64);
            auto *needle = B.CreateVectorSplat(64, B.CreateTrunc(arg_x1, i8_ty));
            auto *lp = llvm::BasicBlock::Create(ctx, "scan", fn);
            auto *done = llvm::BasicBlock::Create(ctx, "found", fn);
            B.CreateBr(lp);
            B.SetInsertPoint(lp);
            auto *line = B.CreatePHI(i64_ty, 2);
            auto *mask = B.CreatePHI(i64_ty, 2);
            line->addIncoming(first, entry);
            mask->addIncoming(valid, entry);
            auto *bytes = B.CreateAlignedLoad(line_ty, B.CreateIntToPtr(line, ptr_ty), llvm::Align(64));
            auto *zeros = B.CreateBitCast(B.CreateICmpEQ(bytes, llvm::Constant::getNullValue(line_ty)), i64_ty);
            auto *hits = B.CreateBitCast(B.CreateICmpEQ(bytes, needle), i64_ty);
            auto *stop = B.CreateAnd(mask, h.kind == 5 ? zeros : B.CreateOr(zeros, hits));
            line->addIncoming(B.CreateAdd(line, B.getInt64(64)), lp);
            mask->addIncoming(B.getInt64(~0ull), lp);
            B.CreateCondBr(B.CreateICmpEQ(stop, B.getInt64(0)), lp, done);
            B.SetInsertPoint(done);
            auto *bit = B.CreateIntrinsic(llvm::Intrinsic::cttz, {i64_ty}, {stop, B.getTrue()});
            auto *distance = B.CreateSub(B.CreateAdd(line, bit), s);
            auto *found = B.CreateTrunc(B.CreateLShr(hits, bit), B.getInt1Ty());
            auto *result = h.kind == 5 ? distance : B.CreateSelect(found, B.CreateAdd(raw, distance), B.getInt64(0));
            ret_lr_val(B, st, result, arg_sp);
            emitted_pcs.push_back(pc);
        } else if (h.kind == 4) {
            // __platform_memcmp(a, b, n)
            llvm::Value* a0 = strip_tbi(B, arg_x0);
            llvm::Value* b0 = strip_tbi(B, arg_x1);
            llvm::Value* n = arg_x2;
            llvm::BasicBlock* lp = llvm::BasicBlock::Create(ctx, "lp", fn);
            llvm::BasicBlock* step = llvm::BasicBlock::Create(ctx, "step", fn);
            llvm::BasicBlock* eq = llvm::BasicBlock::Create(ctx, "eq", fn);
            llvm::BasicBlock* diff = llvm::BasicBlock::Create(ctx, "diff", fn);
            B.CreateCondBr(B.CreateICmpEQ(n, B.getInt64(0)), eq, lp);
            B.SetInsertPoint(lp);
            auto* i_phi = B.CreatePHI(i64_ty, 2);
            i_phi->addIncoming(B.getInt64(0), entry);
            llvm::Value* ca = B.CreateZExt(B.CreateLoad(i8_ty, B.CreateIntToPtr(B.CreateAdd(a0, i_phi), ptr_ty)), i32_ty);
            llvm::Value* cb = B.CreateZExt(B.CreateLoad(i8_ty, B.CreateIntToPtr(B.CreateAdd(b0, i_phi), ptr_ty)), i32_ty);
            llvm::Value* d = B.CreateSub(ca, cb);
            B.CreateCondBr(B.CreateICmpNE(d, B.getInt32(0)), diff, step);
            B.SetInsertPoint(step);
            llvm::Value* ni = B.CreateAdd(i_phi, B.getInt64(1));
            i_phi->addIncoming(ni, step);
            B.CreateCondBr(B.CreateICmpEQ(ni, n), eq, lp);
            B.SetInsertPoint(diff);
            ret_lr_val(B, st, B.CreateSExt(d, i64_ty), arg_sp);
            B.SetInsertPoint(eq);
            ret_lr_val(B, st, B.getInt64(0), arg_sp);
            emitted_pcs.push_back(pc);
        } else if (h.kind == 6) {
            // __platform_strcmp(a, b)
            llvm::Value* a0 = strip_tbi(B, arg_x0);
            llvm::Value* b0 = strip_tbi(B, arg_x1);
            llvm::BasicBlock* lp = llvm::BasicBlock::Create(ctx, "lp", fn);
            llvm::BasicBlock* step = llvm::BasicBlock::Create(ctx, "step", fn);
            llvm::BasicBlock* done = llvm::BasicBlock::Create(ctx, "done", fn);
            B.CreateBr(lp);
            B.SetInsertPoint(lp);
            auto* i_phi = B.CreatePHI(i64_ty, 2);
            i_phi->addIncoming(B.getInt64(0), entry);
            llvm::Value* ca = B.CreateZExt(B.CreateLoad(i8_ty, B.CreateIntToPtr(B.CreateAdd(a0, i_phi), ptr_ty)), i32_ty);
            llvm::Value* cb = B.CreateZExt(B.CreateLoad(i8_ty, B.CreateIntToPtr(B.CreateAdd(b0, i_phi), ptr_ty)), i32_ty);
            llvm::Value* d = B.CreateSub(ca, cb);
            llvm::Value* stop = B.CreateOr(B.CreateICmpNE(d, B.getInt32(0)), B.CreateICmpEQ(ca, B.getInt32(0)));
            B.CreateCondBr(stop, done, step);
            B.SetInsertPoint(step);
            llvm::Value* ni = B.CreateAdd(i_phi, B.getInt64(1));
            i_phi->addIncoming(ni, step);
            B.CreateBr(lp);
            B.SetInsertPoint(done);
            ret_lr_val(B, st, B.CreateSExt(d, i64_ty), arg_sp);
            emitted_pcs.push_back(pc);
        } else if (h.kind == 15) {
            // __platform_memchr(s, c, n)
            llvm::Value* s_raw = arg_x0;
            llvm::Value* s0 = strip_tbi(B, s_raw);
            llvm::Value* c = B.CreateTrunc(arg_x1, i8_ty);
            llvm::Value* n = arg_x2;
            llvm::BasicBlock* lp = llvm::BasicBlock::Create(ctx, "lp", fn);
            llvm::BasicBlock* step = llvm::BasicBlock::Create(ctx, "step", fn);
            llvm::BasicBlock* found = llvm::BasicBlock::Create(ctx, "found", fn);
            llvm::BasicBlock* notf = llvm::BasicBlock::Create(ctx, "notf", fn);
            B.CreateCondBr(B.CreateICmpEQ(n, B.getInt64(0)), notf, lp);
            B.SetInsertPoint(lp);
            auto* i_phi = B.CreatePHI(i64_ty, 2);
            i_phi->addIncoming(B.getInt64(0), entry);
            llvm::Value* ch = B.CreateLoad(i8_ty, B.CreateIntToPtr(B.CreateAdd(s0, i_phi), ptr_ty));
            B.CreateCondBr(B.CreateICmpEQ(ch, c), found, step);
            B.SetInsertPoint(step);
            llvm::Value* ni = B.CreateAdd(i_phi, B.getInt64(1));
            i_phi->addIncoming(ni, step);
            B.CreateCondBr(B.CreateICmpEQ(ni, n), notf, lp);
            B.SetInsertPoint(found);
            ret_lr_val(B, st, B.CreateAdd(s_raw, i_phi), arg_sp);
            B.SetInsertPoint(notf);
            ret_lr_val(B, st, B.getInt64(0), arg_sp);
            emitted_pcs.push_back(pc);
        } else if (h.kind == 12) {
            // _objc_opt_class
            llvm::Value* obj = arg_x0;
            llvm::BasicBlock* ret_bb = llvm::BasicBlock::Create(ctx, "ret", fn);
            llvm::BasicBlock* chk_bb = llvm::BasicBlock::Create(ctx, "chk", fn);
            llvm::BasicBlock* fb_bb = llvm::BasicBlock::Create(ctx, "fb", fn);
            B.CreateCondBr(B.CreateICmpEQ(obj, B.getInt64(0)), ret_bb, chk_bb);
            B.SetInsertPoint(ret_bb); ret_lr_val(B, st, obj, arg_sp);
            B.SetInsertPoint(fb_bb); emit_hle_fallback(B, fn, pc);
            B.SetInsertPoint(chk_bb);
            llvm::BasicBlock* deref = llvm::BasicBlock::Create(ctx, "deref", fn);
            B.CreateCondBr(B.CreateICmpSLT(obj, B.getInt64(0)), fb_bb, deref);
            B.SetInsertPoint(deref);
            llvm::Value* isa = B.CreateLoad(i64_ty, B.CreateIntToPtr(strip_tbi(B, obj), ptr_ty));
            llvm::Value* cls = B.CreateAnd(isa, B.getInt64(0x007ffffffffffff8ull));
            llvm::Value* w16 = B.CreateLoad(i16_ty, B.CreateIntToPtr(B.CreateAdd(cls, B.getInt64(30)), ptr_ty));
            llvm::BasicBlock* ok_bb = llvm::BasicBlock::Create(ctx, "ok", fn);
            B.CreateCondBr(B.CreateICmpSGE(w16, B.getInt16(0)), fb_bb, ok_bb);
            B.SetInsertPoint(ok_bb);
            llvm::Value* is_meta = B.CreateICmpNE(B.CreateAnd(w16, B.getInt16(4)), B.getInt16(0));
            ret_lr_val(B, st, B.CreateSelect(is_meta, obj, cls), arg_sp);
            emitted_pcs.push_back(pc);
        } else if (h.kind == 13) {
            // _objc_opt_isKindOfClass
            llvm::Value* obj = arg_x0;
            llvm::BasicBlock* ret0 = llvm::BasicBlock::Create(ctx, "ret0", fn);
            llvm::BasicBlock* ret1 = llvm::BasicBlock::Create(ctx, "ret1", fn);
            llvm::BasicBlock* chk = llvm::BasicBlock::Create(ctx, "chk", fn);
            llvm::BasicBlock* fb = llvm::BasicBlock::Create(ctx, "fb", fn);
            B.CreateCondBr(B.CreateICmpEQ(obj, B.getInt64(0)), ret0, chk);
            B.SetInsertPoint(ret0); ret_lr_val(B, st, B.getInt64(0), arg_sp);
            B.SetInsertPoint(ret1); ret_lr_val(B, st, B.getInt64(1), arg_sp);
            B.SetInsertPoint(fb); emit_hle_fallback(B, fn, pc);
            B.SetInsertPoint(chk);
            llvm::BasicBlock* deref = llvm::BasicBlock::Create(ctx, "deref", fn);
            B.CreateCondBr(B.CreateICmpSLT(obj, B.getInt64(0)), fb, deref);
            B.SetInsertPoint(deref);
            llvm::Value* isa = B.CreateLoad(i64_ty, B.CreateIntToPtr(strip_tbi(B, obj), ptr_ty));
            llvm::Value* cls0 = B.CreateAnd(isa, B.getInt64(0x007ffffffffffff8ull));
            llvm::Value* w16 = B.CreateLoad(i16_ty, B.CreateIntToPtr(B.CreateAdd(cls0, B.getInt64(30)), ptr_ty));
            llvm::Value* target = arg_x1;
            llvm::BasicBlock* loop = llvm::BasicBlock::Create(ctx, "loop", fn);
            B.CreateCondBr(B.CreateICmpSGE(w16, B.getInt16(0)), fb, loop);
            B.SetInsertPoint(loop);
            auto* cur_phi = B.CreatePHI(i64_ty, 2);
            auto* cnt_phi = B.CreatePHI(i32_ty, 2);
            cur_phi->addIncoming(cls0, deref);
            cnt_phi->addIncoming(B.getInt32(32), deref);
            llvm::BasicBlock* step = llvm::BasicBlock::Create(ctx, "step", fn);
            B.CreateCondBr(B.CreateICmpEQ(cur_phi, target), ret1, step);
            B.SetInsertPoint(step);
            llvm::Value* sup = B.CreateLoad(i64_ty, B.CreateIntToPtr(B.CreateAdd(cur_phi, B.getInt64(8)), ptr_ty));
            llvm::BasicBlock* next = llvm::BasicBlock::Create(ctx, "next", fn);
            B.CreateCondBr(B.CreateICmpEQ(sup, B.getInt64(0)), ret0, next);
            B.SetInsertPoint(next);
            llvm::Value* sup_s = strip_tbi(B, sup);
            llvm::Value* ncnt = B.CreateSub(cnt_phi, B.getInt32(1));
            cur_phi->addIncoming(sup_s, next);
            cnt_phi->addIncoming(ncnt, next);
            B.CreateCondBr(B.CreateICmpNE(ncnt, B.getInt32(0)), loop, fb);
            emitted_pcs.push_back(pc);
        } else if (h.kind == 18 || h.kind == 19) {
            // Only the initialized default-RR path with an empty return slot
            // can publish directly. Delegate draining and custom RR to libobjc.
            auto *fb = llvm::BasicBlock::Create(ctx, "slow", fn);
            auto *check = llvm::BasicBlock::Create(ctx, "check", fn);
            auto *object = llvm::BasicBlock::Create(ctx, "object", fn);
            auto *flags = llvm::BasicBlock::Create(ctx, "flags", fn);
            auto *publish = llvm::BasicBlock::Create(ctx, "publish", fn);
            auto *tls = B.CreateLoad(i64_ty, fld(B, st, AOT_OFF_X(18)));
            auto *obj = arg_x0;
            B.CreateCondBr(B.CreateAnd(B.CreateICmpNE(tls, B.getInt64(0)),
                                       B.CreateICmpSGT(obj, B.getInt64(0))), check, fb);
            B.SetInsertPoint(fb);
            emit_hle_fallback(B, fn, pc);
            B.SetInsertPoint(check);
            auto *slot = B.CreateIntToPtr(B.CreateAdd(strip_tbi(B, tls), B.getInt64(352)), ptr_ty);
            auto *v2 = llvm::FixedVectorType::get(i64_ty, 2);
            auto *pair = B.CreateAlignedLoad(v2, slot, llvm::Align(8));
            auto *empty = B.CreateICmpEQ(B.CreateOr(B.CreateExtractElement(pair, uint64_t(0)),
                                                     B.CreateExtractElement(pair, 1u)), B.getInt64(0));
            B.CreateCondBr(empty, object, fb);
            B.SetInsertPoint(object);
            auto *isa = B.CreateLoad(i64_ty, B.CreateIntToPtr(strip_tbi(B, obj), ptr_ty));
            auto *cls = B.CreateAnd(isa, B.getInt64(0x7fffffffff8ull));
            B.CreateCondBr(B.CreateICmpNE(cls, B.getInt64(0)), flags, fb);
            B.SetInsertPoint(flags);
            auto *bits = B.CreateLoad(i64_ty, B.CreateIntToPtr(B.CreateAdd(cls, B.getInt64(32)), ptr_ty));
            auto *rw = B.CreateAnd(bits, B.getInt64(0x7fffffffff8ull));
            auto *check_rw = llvm::BasicBlock::Create(ctx, "rw", fn);
            B.CreateCondBr(B.CreateAnd(B.CreateICmpNE(rw, B.getInt64(0)),
                                       B.CreateICmpNE(B.CreateAnd(bits, B.getInt64(4)), B.getInt64(0))), check_rw, fb);
            B.SetInsertPoint(check_rw);
            auto *rw_flags = B.CreateLoad(i32_ty, B.CreateIntToPtr(rw, ptr_ty));
            auto *meta_bb = llvm::BasicBlock::Create(ctx, "meta", fn);
            B.CreateCondBr(B.CreateICmpNE(B.CreateAnd(rw_flags, B.getInt32(1)), B.getInt32(0)), publish, meta_bb);
            B.SetInsertPoint(meta_bb);
            auto *meta = B.CreateAnd(B.CreateLoad(i64_ty, B.CreateIntToPtr(cls, ptr_ty)), B.getInt64(0x7fffffffff8ull));
            auto *meta_bits = B.CreateLoad(i64_ty, B.CreateIntToPtr(B.CreateAdd(meta, B.getInt64(32)), ptr_ty));
            auto *meta_rw = B.CreateAnd(meta_bits, B.getInt64(0x7fffffffff8ull));
            auto *meta_flags = B.CreateLoad(i32_ty, B.CreateIntToPtr(meta_rw, ptr_ty));
            B.CreateCondBr(B.CreateICmpNE(B.CreateAnd(meta_flags, B.getInt32(1u << 29)), B.getInt32(0)), publish, fb);
            B.SetInsertPoint(publish);
            auto *lr = B.CreateLoad(i64_ty, fld(B, st, AOT_OFF_X(30)));
            auto *value = B.CreateOr(B.CreateAnd(obj, B.getInt64(0x7ffffffffffffffcull)),
                                     B.getInt64(1));
            auto *lo = B.CreateInsertElement(llvm::PoisonValue::get(v2), value, uint64_t(0));
            B.CreateAlignedStore(B.CreateInsertElement(lo, lr, 1u), slot, llvm::Align(8));
            if (h.kind == 19) {
                // The original publishes before its tail call to objc_retain_x0.
                auto retain = mod.getOrInsertFunction(aot_sym_name(h.aux), aot_fn_ty);
                auto* rf = llvm::cast<llvm::Function>(retain.getCallee());
                rf->setCallingConv(llvm::CallingConv::Fast);
                rf->setDSOLocal(true);
                auto *call = B.CreateCall(retain, {st, arg_sp, arg_x0, arg_x1, arg_x2, arg_x3});
                call->setCallingConv(llvm::CallingConv::Fast);
                call->setTailCallKind(llvm::CallInst::TCK_MustTail);
                B.CreateRet(call);
            } else {
                B.CreateRet(pack_ret(B, lr, arg_x0, arg_sp));
            }
            emitted_pcs.push_back(pc);
        } else if (h.kind == 14 || h.kind == 17) {
            // _objc_claimAutoreleasedReturnValue
            llvm::Value* tls = B.CreateLoad(i64_ty, fld(B, st, AOT_OFF_X(18)));
            llvm::BasicBlock* go = llvm::BasicBlock::Create(ctx, "go", fn);
            llvm::BasicBlock* fb = llvm::BasicBlock::Create(ctx, "fb", fn);
            B.CreateCondBr(B.CreateICmpEQ(tls, B.getInt64(0)), fb, go);
            B.SetInsertPoint(fb); emit_hle_fallback(B, fn, pc);
            B.SetInsertPoint(go);
            llvm::Value* tls_va = strip_tbi(B, tls);
            llvm::Value* disp_p = B.CreateIntToPtr(B.CreateAdd(tls_va, B.getInt64(352)), ptr_ty);
            llvm::Value* call_p = B.CreateIntToPtr(B.CreateAdd(tls_va, B.getInt64(360)), ptr_ty);
            llvm::Value* disp = B.CreateLoad(i64_ty, disp_p);
            llvm::Value* caller = B.CreateLoad(i64_ty, call_p);
            llvm::Value* lr = B.CreateLoad(i64_ty, fld(B, st, AOT_OFF_X(30)));
            llvm::Value* ok1 = B.CreateICmpNE(disp, B.getInt64(~0ull));
            llvm::Value* ok2 = B.CreateICmpNE(B.CreateAnd(disp, B.getInt64(1)), B.getInt64(0));
            llvm::Value* ok3 = B.CreateICmpEQ(B.CreateSub(lr, caller), B.getInt64(h.kind == 14 ? 4 : 8));
            llvm::BasicBlock* claim = llvm::BasicBlock::Create(ctx, "claim", fn);
            B.CreateCondBr(B.CreateAnd(B.CreateAnd(ok1, ok2), ok3), claim, fb);
            B.SetInsertPoint(claim);
            B.CreateStore(B.getInt64(0), disp_p);
            B.CreateStore(B.getInt64(0), call_p);
            B.CreateRet(pack_ret(B, lr, arg_x0, arg_sp));
            emitted_pcs.push_back(pc);
        } else if (h.kind == 7 || h.kind == 8 || h.kind == 9) {
            // _objc_msgSend (7) / _objc_msgSendSuper2 (8) / _cache_getImp (9)
            // Unified 2048-entry objc_ic (for BOTH preopt AND dynamic cache_t!) + fastcc musttail!
            uint64_t sel_base = h.aux;
            llvm::BasicBlock* fb = llvm::BasicBlock::Create(ctx, "fb", fn);
            llvm::BasicBlock* lookup_bb = llvm::BasicBlock::Create(ctx, "lookup", fn);
            B.SetInsertPoint(fb); emit_hle_fallback(B, fn, pc);
            B.SetInsertPoint(entry);

            llvm::Value* cls_val = nullptr;
            llvm::Value* super_recv = nullptr;
            if (h.kind == 7) {
                llvm::Value* self = arg_x0;
                llvm::BasicBlock* nil_bb = llvm::BasicBlock::Create(ctx, "nil", fn);
                llvm::BasicBlock* nz_bb = llvm::BasicBlock::Create(ctx, "nz", fn);
                B.CreateCondBr(B.CreateICmpEQ(self, B.getInt64(0)), nil_bb, nz_bb);
                B.SetInsertPoint(nil_bb);
                B.CreateStore(B.getInt64(0), fld(B, st, AOT_OFF_X(1)));
                auto* z128 = llvm::ConstantAggregateZero::get(llvm::FixedVectorType::get(i8_ty, 16));
                for (int vi = 0; vi < 4; ++vi) B.CreateStore(z128, fld(B, st, AOT_OFF_V(vi)))->setAlignment(llvm::Align(16));
                ret_lr_val(B, st, B.getInt64(0), arg_sp);
                B.SetInsertPoint(nz_bb);
                llvm::BasicBlock* deref = llvm::BasicBlock::Create(ctx, "deref", fn);
                B.CreateCondBr(B.CreateICmpSLT(self, B.getInt64(0)), fb, deref);
                B.SetInsertPoint(deref);
                llvm::Value* isa = B.CreateLoad(i64_ty, B.CreateIntToPtr(strip_tbi(B, self), ptr_ty));
                cls_val = B.CreateAnd(isa, B.getInt64(0x007ffffffffffff8ull));
                B.CreateCondBr(B.CreateICmpNE(cls_val, B.getInt64(0)), lookup_bb, fb);
            } else if (h.kind == 8) {
                llvm::Value* sup_va = arg_x0;
                llvm::BasicBlock* deref = llvm::BasicBlock::Create(ctx, "deref", fn);
                B.CreateCondBr(B.CreateICmpEQ(sup_va, B.getInt64(0)), fb, deref);
                B.SetInsertPoint(deref);
                llvm::Value* sp_va = strip_tbi(B, sup_va);
                super_recv = B.CreateLoad(i64_ty, B.CreateIntToPtr(sp_va, ptr_ty));
                llvm::Value* cur_cls = B.CreateLoad(i64_ty, B.CreateIntToPtr(B.CreateAdd(sp_va, B.getInt64(8)), ptr_ty));
                llvm::BasicBlock* d2 = llvm::BasicBlock::Create(ctx, "d2", fn);
                B.CreateCondBr(B.CreateICmpEQ(cur_cls, B.getInt64(0)), fb, d2);
                B.SetInsertPoint(d2);
                llvm::Value* s_cls = B.CreateLoad(i64_ty, B.CreateIntToPtr(B.CreateAdd(strip_tbi(B, cur_cls), B.getInt64(8)), ptr_ty));
                cls_val = strip_tbi(B, s_cls);
                B.CreateCondBr(B.CreateICmpEQ(cls_val, B.getInt64(0)), fb, lookup_bb);
            } else {
                llvm::Value* c0 = arg_x0;
                cls_val = strip_tbi(B, c0);
                B.CreateCondBr(B.CreateICmpEQ(c0, B.getInt64(0)), fb, lookup_bb);
            }

            B.SetInsertPoint(lookup_bb);
            llvm::Value* cache_word = B.CreateLoad(i64_ty, B.CreateIntToPtr(B.CreateAdd(cls_val, B.getInt64(16)), ptr_ty));
            llvm::Value* sel = arg_x1;
            llvm::BasicBlock* dyn_bb = llvm::BasicBlock::Create(ctx, "dyn", fn);
            llvm::BasicBlock* pre_bb = llvm::BasicBlock::Create(ctx, "pre", fn);
            llvm::BasicBlock* disp_bb = llvm::BasicBlock::Create(ctx, "disp", fn);
            llvm::Value* ic_ent = nullptr;
            llvm::Value* cw_tag = cache_word;
            if (h.kind == 7) {
                llvm::Value* w24 = B.CreateLoad(i64_ty, B.CreateIntToPtr(B.CreateAdd(cls_val, B.getInt64(24)), ptr_ty));
                cw_tag = B.CreateXor(cache_word, B.CreateShl(w24, uint64_t(1)));
                llvm::Value* l1_base = B.CreateIntToPtr(B.CreateLoad(i64_ty, fld(B, st, AOT_OFF_L1_PTR)), ptr_ty);
                llvm::Value* ic_idx = B.CreateAnd(B.CreateXor(B.CreateLShr(cls_val, uint64_t(4)), B.CreateLShr(sel, uint64_t(2))), B.getInt64(AOT_OBJC_IC_MASK));
                ic_ent = B.CreateInBoundsGEP(i8_ty, l1_base, B.CreateAdd(B.getInt64(AOT_OBJC_IC_OFF), B.CreateShl(ic_idx, uint64_t(5))));
                llvm::Value* e_cls = B.CreateLoad(i64_ty, ic_ent);
                llvm::Value* e_sel = B.CreateLoad(i64_ty, B.CreateInBoundsGEP(i8_ty, ic_ent, B.getInt64(8)));
                llvm::Value* e_cw  = B.CreateLoad(i64_ty, B.CreateInBoundsGEP(i8_ty, ic_ent, B.getInt64(16)));
                llvm::Value* ic_ok = B.CreateAnd(B.CreateICmpEQ(e_cls, cls_val),
                                     B.CreateAnd(B.CreateICmpEQ(e_sel, sel), B.CreateICmpEQ(e_cw, cw_tag)));
                llvm::BasicBlock* ic_hit = llvm::BasicBlock::Create(ctx, "ic_hit", fn);
                llvm::BasicBlock* ic_miss = llvm::BasicBlock::Create(ctx, "ic_miss", fn);
                B.CreateCondBr(ic_ok, ic_hit, ic_miss);
                B.SetInsertPoint(ic_hit);
                llvm::Value* ic_fn = B.CreateLoad(i64_ty, B.CreateInBoundsGEP(i8_ty, ic_ent, B.getInt64(24)));
                B.CreateStore(cls_val, fld(B, st, AOT_OFF_X(16)));
                auto* ic_call = B.CreateCall(aot_fn_ty, B.CreateIntToPtr(ic_fn, ptr_ty), {st, arg_sp, arg_x0, arg_x1, arg_x2, arg_x3});
                ic_call->setCallingConv(llvm::CallingConv::Fast);
                ic_call->setTailCallKind(llvm::CallInst::TCK_MustTail);
                B.CreateRet(ic_call);
                B.SetInsertPoint(ic_miss);
            }
            B.CreateCondBr(B.CreateICmpNE(B.CreateAnd(cache_word, B.getInt64(1)), B.getInt64(0)), pre_bb, dyn_bb);

            // Path 1: Dynamic cache_t (with 2-probe backward linear scan!)
            B.SetInsertPoint(dyn_bb);
            llvm::Value* bbase = B.CreateAnd(cache_word, B.getInt64(0x0000ffffffffffffull));
            llvm::Value* mask = B.CreateLShr(cache_word, uint64_t(48));
            llvm::Value* hidx = B.CreateAnd(B.CreateXor(sel, B.CreateLShr(sel, uint64_t(7))), mask);
            llvm::Value* bkt1 = B.CreateAdd(bbase, B.CreateShl(hidx, uint64_t(4)));
            llvm::Value* b1_sel = B.CreateLoad(i64_ty, B.CreateIntToPtr(B.CreateAdd(bkt1, B.getInt64(8)), ptr_ty));
            llvm::BasicBlock* d1_hit = llvm::BasicBlock::Create(ctx, "d1h", fn);
            llvm::BasicBlock* d2_chk = llvm::BasicBlock::Create(ctx, "d2c", fn);
            B.CreateCondBr(B.CreateICmpEQ(b1_sel, sel), d1_hit, d2_chk);
            B.SetInsertPoint(d1_hit);
            llvm::Value* imp_d1 = B.CreateLoad(i64_ty, B.CreateIntToPtr(bkt1, ptr_ty));
            B.CreateBr(disp_bb);

            B.SetInsertPoint(d2_chk);
            llvm::Value* can_p2 = B.CreateAnd(B.CreateICmpNE(b1_sel, B.getInt64(0)), B.CreateICmpUGT(bkt1, bbase));
            llvm::BasicBlock* d2_go = llvm::BasicBlock::Create(ctx, "d2g", fn);
            B.CreateCondBr(can_p2, d2_go, fb);
            B.SetInsertPoint(d2_go);
            llvm::Value* bkt2 = B.CreateSub(bkt1, B.getInt64(16));
            llvm::Value* b2_sel = B.CreateLoad(i64_ty, B.CreateIntToPtr(B.CreateAdd(bkt2, B.getInt64(8)), ptr_ty));
            llvm::BasicBlock* d2_hit = llvm::BasicBlock::Create(ctx, "d2h", fn);
            B.CreateCondBr(B.CreateICmpEQ(b2_sel, sel), d2_hit, fb);
            B.SetInsertPoint(d2_hit);
            llvm::Value* imp_d2 = B.CreateLoad(i64_ty, B.CreateIntToPtr(bkt2, ptr_ty));
            B.CreateBr(disp_bb);

            // Path 2: Preopt shared cache
            B.SetInsertPoint(pre_bb);
            llvm::Value* pbkt_base = B.CreateAnd(cache_word, B.getInt64(0x007ffffffffffffeull));
            llvm::Value* sel_off = B.CreateSub(sel, B.getInt64(sel_base));
            llvm::Value* sh1 = B.CreateTrunc(B.CreateAnd(B.CreateLShr(cache_word, uint64_t(55)), B.getInt64(31)), i32_ty);
            llvm::Value* sh2 = B.CreateTrunc(B.CreateAnd(B.CreateLShr(cache_word, uint64_t(60)), B.getInt64(31)), i32_ty);
            llvm::Value* pmask = B.CreateLShr(B.getInt32(0x7fff), sh2);
            llvm::Value* pidx = B.CreateZExt(B.CreateAnd(B.CreateLShr(B.CreateTrunc(sel_off, i32_ty), sh1), pmask), i64_ty);
            llvm::Value* pentry = B.CreateLoad(i64_ty, B.CreateIntToPtr(B.CreateAdd(pbkt_base, B.CreateShl(pidx, uint64_t(3))), ptr_ty));
            llvm::Value* pmatch = B.CreateICmpEQ(sel_off, B.CreateLShr(pentry, uint64_t(38)));
            llvm::BasicBlock* p_hit = llvm::BasicBlock::Create(ctx, "ph", fn);
            B.CreateCondBr(pmatch, p_hit, fb);
            B.SetInsertPoint(p_hit);
            llvm::Value* imp_delta = B.CreateAShr(B.CreateShl(pentry, uint64_t(26)), uint64_t(24));
            llvm::Value* imp_pre = B.CreateSub(cls_val, imp_delta);
            B.CreateBr(disp_bb);

            // Dispatch IMP!
            B.SetInsertPoint(disp_bb);
            auto* imp = B.CreatePHI(i64_ty, 3);
            imp->addIncoming(imp_d1, d1_hit);
            imp->addIncoming(imp_d2, d2_hit);
            imp->addIncoming(imp_pre, p_hit);

            if (h.kind == 9) {
                ret_lr_val(B, st, imp, arg_sp);
            } else {
                llvm::Value* disp_x0 = (h.kind == 8) ? super_recv : arg_x0;
                B.CreateStore(cls_val, fld(B, st, AOT_OFF_X(16)));
                llvm::Value* dl1_b = B.CreateIntToPtr(B.CreateLoad(i64_ty, fld(B, st, AOT_OFF_L1_PTR)), ptr_ty);
                llvm::Value* dl1_i = B.CreateAnd(B.CreateXor(B.CreateLShr(imp, uint64_t(2)), B.CreateLShr(imp, uint64_t(15))), B.getInt64(AOT_L1_MASK));
                llvm::Value* dl1_e = B.CreateInBoundsGEP(i8_ty, dl1_b, B.CreateShl(dl1_i, uint64_t(4)));
                llvm::Value* dl1_p = B.CreateLoad(i64_ty, dl1_e);
                llvm::Value* dl1_f = B.CreateLoad(i64_ty, B.CreateInBoundsGEP(i8_ty, dl1_e, B.getInt64(8)));
                llvm::Value* dl1_ok = B.CreateAnd(B.CreateICmpEQ(dl1_p, imp), B.CreateICmpNE(dl1_f, B.getInt64(0)));
                llvm::BasicBlock* dl1_hit = llvm::BasicBlock::Create(ctx, "dl1_hit", fn);
                llvm::BasicBlock* dl1_miss = llvm::BasicBlock::Create(ctx, "dl1_miss", fn);
                B.CreateCondBr(dl1_ok, dl1_hit, dl1_miss);
                B.SetInsertPoint(dl1_hit);
                if (h.kind == 7 && ic_ent) {
                    B.CreateStore(cls_val, ic_ent);
                    B.CreateStore(sel, B.CreateInBoundsGEP(i8_ty, ic_ent, B.getInt64(8)));
                    B.CreateStore(cw_tag, B.CreateInBoundsGEP(i8_ty, ic_ent, B.getInt64(16)));
                    B.CreateStore(dl1_f, B.CreateInBoundsGEP(i8_ty, ic_ent, B.getInt64(24)));
                }
                auto* dhc = B.CreateCall(aot_fn_ty, B.CreateIntToPtr(dl1_f, ptr_ty), {st, arg_sp, disp_x0, arg_x1, arg_x2, arg_x3});
                dhc->setCallingConv(llvm::CallingConv::Fast);
                dhc->setTailCallKind(llvm::CallInst::TCK_MustTail);
                B.CreateRet(dhc);
                B.SetInsertPoint(dl1_miss);
                B.CreateStore(arg_sp, fld(B, st, AOT_OFF_SP));
                B.CreateStore(disp_x0, fld(B, st, AOT_OFF_X(0)));
                B.CreateStore(arg_x1, fld(B, st, AOT_OFF_X(1)));
                B.CreateStore(arg_x2, fld(B, st, AOT_OFF_X(2)));
                B.CreateStore(arg_x3, fld(B, st, AOT_OFF_X(3)));
                llvm::Value* lr = B.CreateLoad(i64_ty, fld(B, st, AOT_OFF_X(30)));
                llvm::FunctionCallee disp = mod.getOrInsertFunction("__idroid_aot_dispatch_indirect", fb_call_ty);
                if (auto* df = llvm::dyn_cast<llvm::Function>(disp.getCallee())) df->setDSOLocal(true);
                llvm::Value* next_pc = B.CreateCall(disp, {st, imp, lr});
                llvm::Value* out_x0 = B.CreateLoad(i64_ty, fld(B, st, AOT_OFF_X(0)));
                llvm::Value* out_sp = B.CreateLoad(i64_ty, fld(B, st, AOT_OFF_SP));
                B.CreateRet(pack_ret(B, next_pc, out_x0, out_sp));
            }
            emitted_pcs.push_back(pc);
        }
    }
}

}  // namespace idroid_aot
