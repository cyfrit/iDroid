//! Native scalar and AdvSIMD floating-point lowering on memory-resident
//! registers. Covers FMOV (general, reg, imm), FABS/FNEG, FCMP/FCMPE/FCCMP/
//! FCCMPE/FCSEL, SCVTF/UCVTF/FCVT* (GPR, scalar-in-FPR, vector), FCVT/FCVTL/
//! FCVTN, FSQRT, FRINT*, FMIN/FMAX/FMINNM/FMAXNM, FADD/FSUB/FMUL/FDIV/FNMUL/
//! FMADD/FMSUB/FNMADD/FNMSUB, vector 3-same & by-element FP32/FP64/FP16, and
//! vector FCM*. Every instruction verifies decoder identity against the
//! interpreter ISA module and preserves exact architectural FPSR/NZCV/V state,
//! falling back to the interpreter handler before any architectural write on
//! unhandled FPCR modes, NaNs, infinities, subnormals, or boundary conditions.
const builtin = @import("builtin");
const Encoder = @import("encoder.zig").Encoder;
const Reg = @import("encoder.zig").Reg;
const Op = @import("../dispatch.zig").Op;
const machine = @import("../machine.zig");
const isa = @import("../isa/fp_scalar.zig");
const transfer_isa = @import("../isa/simd_transfer.zig");
const vector_isa = @import("../isa/simd_float/same.zig");
const misc_isa = @import("../isa/simd_float/misc.zig");
const extra_isa = @import("../isa/simd_float/extra.zig");

const sse41 = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .sse4_1);
const fma = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .fma);
const f16c = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .f16c);

const regs_offset = @offsetOf(machine.Machine, "regs");
const gpr_base_offset = regs_offset + @offsetOf(machine.Registers, "x");
const nzcv_offset = regs_offset + @offsetOf(machine.Registers, "nzcv");
const vector_offset = regs_offset + @offsetOf(machine.Registers, "v");
const fpcr_offset = regs_offset + @offsetOf(machine.Registers, "fpcr");
const fpsr_offset = regs_offset + @offsetOf(machine.Registers, "fpsr");
const ready_offset = @offsetOf(machine.Machine, "host_fp_ready");

/// FIZ(0), AH(1), NEP(2), RMode(22:23), FZ(24), DN(25).
const fpcr_mask: u32 = 0x03c0_0007;
/// Same as fpcr_mask without NEP (for vector ops that never merge on NEP).
const fpcr_vec_mask: u32 = 0x03c0_0003;
/// fpcr_mask plus AHP(26) for FCVT/FCVTL/FCVTN (ignores FZ16).
const fpcr_convert_mask: u32 = 0x07c0_0007;
/// fpcr_vec_mask plus FZ16(19) for FP16 vector arithmetic.
const fpcr_half_vec_mask: u32 = 0x03c8_0003;
/// FIZ(0), AH(1), FZ(24) for comparisons (independent of RMode/DN/NEP).
const fpcr_cmp_mask: u32 = 0x0100_0003;
/// FIZ(0), AH(1), NEP(2), FZ(24) for scalar AdvSIMD comparisons.
const fpcr_cmp_nep_mask: u32 = 0x0100_0007;
/// FIZ(0), AH(1), FZ16(19), FZ(24) for half-precision comparisons.
const fpcr_cmp_half_mask: u32 = 0x0108_0003;

const Precision = struct {
    double: bool,
    /// Right shift of the sign-cleared, left-shifted raw value to its exponent.
    exponent_shift: u8,
    /// Largest finite biased exponent.
    top: u32,
    /// Smallest exponent of float/host.zig `residualSafe`: 2*(fraction+1)+1.
    residual: u32,
    sign_bit: u8,
};
const single: Precision = .{ .double = false, .exponent_shift = 24, .top = 0xfe, .residual = 49, .sign_bit = 31 };
const double: Precision = .{ .double = true, .exponent_shift = 53, .top = 0x7fe, .residual = 107, .sign_bit = 63 };

const ArithOp = enum { mul, div, add, sub, nmul, fused };
const VecArithOp = enum { add, sub, mul, div, mla, mls };
const VecCmpKind = enum { eq, ge, gt, le, lt, age, agt };

pub fn emit(e: *Encoder, op: *const Op, pc: u64) bool {
    if (builtin.cpu.arch != .x86_64) return false;
    const word = op.word;

    // 1. General FMOV (GPR <-> FPR) and scalar FMOV immediate (simd_transfer).
    if (word & 0x7f26_fc00 == 0x1e26_0000) return emitFmovGeneral(e, op, pc);
    if (word & 0xff20_1fe0 == 0x1e20_1000) return emitFmovImm(e, op, pc);

    // 2. AdvSIMD floating-point (3-same, 2-reg misc, FCVTL/FCVTN, indexed).
    // Note: do NOT return false on miss because 0x1e... scalar FP also matches 0x8f00_0000 == 0x0e00_0000.
    if (word & 0x8f00_0000 == 0x0e00_0000) {
        if (emitSimdMisc(e, op, pc)) return true;
        if (emitSimdSame(e, op, pc)) return true;
    }
    if (word & 0x8f00_0400 == 0x0f00_0000) {
        if (emitSimdIndexed(e, op, pc)) return true;
    }

    // 3. Scalar FP (fp_scalar).
    if (word & 0x5e00_0000 == 0x1e00_0000) {
        return emitScalarFp(e, op, pc);
    }
    return false;
}

// ============================================================================
// Group 1: FMOV (general GPR<->FPR, register-to-register, scalar immediate)
// ============================================================================

fn emitFmovGeneral(e: *Encoder, op: *const Op, pc: u64) bool {
    const word = op.word;
    const decoded = transfer_isa.decode(word, pc) orelse return false;
    if (decoded.run != op.run) return false;

    const ftype: u2 = @truncate(word >> 22);
    const to_vector = (word & (1 << 16)) != 0;
    const top = ftype == 2;
    const d: u5 = @truncate(word);
    const n: u5 = @truncate(word >> 5);

    if (to_vector) {
        e.readCached(.rax, n, false, ftype == 1 or top);
        if (top) {
            // fmov v.d[1], xn: preserve low 64 bits.
            e.store(slot(d) + 8, .rax, true);
        } else {
            if (ftype == 3) e.aluImm(4, .rax, 0xffff, false);
            storeVregLow64ZeroHigh(e, d, .rax);
        }
    } else {
        if (d != 31) {
            if (top) {
                e.load(.rax, slot(n) + 8, true);
            } else if (ftype == 1) {
                e.load(.rax, slot(n), true);
            } else {
                e.load(.rax, slot(n), false);
                if (ftype == 3) e.aluImm(4, .rax, 0xffff, false);
            }
            e.store(gprOffset(d), .rax, true);
            e.invalidateGuest(d);
        }
    }
    return true;
}

fn emitFmovImm(e: *Encoder, op: *const Op, pc: u64) bool {
    const word = op.word;
    const decoded = transfer_isa.decode(word, pc) orelse return false;
    if (decoded.run != op.run) return false;

    const d: u5 = @truncate(word);
    e.movImm(.rax, decoded.imm);
    storeVregLow64ZeroHigh(e, d, .rax);
    return true;
}

// ============================================================================
// Group 2-7: Scalar FP (fp_scalar.zig)
// ============================================================================

fn emitScalarFp(e: *Encoder, op: *const Op, pc: u64) bool {
    const word = op.word;
    const ftype: u2 = @truncate(word >> 22);
    if (ftype == 2) return false;

    // Fused multiply-add: FMADD, FMSUB, FNMADD, FNMSUB
    if (word & 0xff00_0000 == 0x1f00_0000) {
        if (ftype == 3) return false;
        const decoded = isa.decode(word, pc) orelse return false;
        if (decoded.run != op.run) return false;
        const f = if (ftype == 1) double else single;
        return emitScalarArith(e, word, f, .fused);
    }

    // 1-source unary / FCVT / FRINT*
    if (word & 0xff20_7c00 == 0x1e20_4000) {
        return emitScalarUnary(e, op, pc, ftype);
    }

    // 2-source binary: FMUL, FDIV, FADD, FSUB, FMAX, FMIN, FMAXNM, FMINNM, FNMUL
    if (word & 0xff20_0c00 == 0x1e20_0800) {
        const decoded = isa.decode(word, pc) orelse return false;
        if (decoded.run != op.run) return false;
        const opcode: u4 = @truncate(word >> 12);
        if (ftype == 3) {
            if (!f16c) return false;
            return switch (opcode) {
                0, 1, 2, 3, 8 => emitScalarF16Arith(e, word, opcode),
                4, 5, 6, 7 => emitScalarF16Extrema(e, word, opcode == 4 or opcode == 6),
                else => false,
            };
        }
        const f = if (ftype == 1) double else single;
        return switch (opcode) {
            0 => emitScalarArith(e, word, f, .mul),
            1 => emitScalarArith(e, word, f, .div),
            2 => emitScalarArith(e, word, f, .add),
            3 => emitScalarArith(e, word, f, .sub),
            4, 5, 6, 7 => emitScalarExtrema(e, word, f, opcode == 4 or opcode == 6),
            8 => emitScalarArith(e, word, f, .nmul),
            else => false,
        };
    }

    // FCMP / FCMPE
    if (word & 0xff20_fc07 == 0x1e20_2000) {
        return emitScalarCompare(e, op, pc, ftype, false);
    }

    // FCCMP / FCCMPE
    if (word & 0xff20_0c00 == 0x1e20_0400) {
        return emitScalarCompare(e, op, pc, ftype, true);
    }

    // FCSEL
    if (word & 0xff20_0c00 == 0x1e20_0c00) {
        return emitFcsel(e, op, pc, ftype);
    }

    // GPR <-> FPR integer conversions (fbits == 0 only; fixed-point stays on handler)
    if (word & 0x7f20_fc00 == 0x1e20_0000) {
        return emitScalarIntConv(e, op, pc, ftype);
    }

    return false;
}

fn emitScalarUnary(e: *Encoder, op: *const Op, pc: u64, ftype: u2) bool {
    const word = op.word;
    const decoded = isa.decode(word, pc) orelse return false;
    if (decoded.run != op.run) return false;

    const opcode: u6 = @truncate(word >> 15);
    const d: u5 = @truncate(word);
    const n: u5 = @truncate(word >> 5);

    switch (opcode) {
        // FMOV reg-to-reg (ignores NEP per fp_scalar.zig line 149)
        0 => {
            if (ftype == 1) {
                e.load(.rax, slot(n), true);
            } else {
                e.load(.rax, slot(n), false);
                if (ftype == 3) e.aluImm(4, .rax, 0xffff, false);
            }
            storeVregLow64ZeroHigh(e, d, .rax);
            return true;
        },
        // FABS (1) / FNEG (2)
        1, 2 => {
            // Only AH (bit 1) and NEP (bit 2) matter; never touches FPSR.
            guardFpcr(e, 0x0000_0006);
            if (ftype == 1) {
                e.load(.rax, slot(n), true);
                if (opcode == 1) clearSign(e, double, .rax) else flipSign(e, double, .rax);
            } else if (ftype == 0) {
                e.load(.rax, slot(n), false);
                if (opcode == 1) e.aluImm(4, .rax, 0x7fff_ffff, false) else e.aluImm(6, .rax, 0x8000_0000, false);
            } else {
                e.load(.rax, slot(n), false);
                if (opcode == 1) {
                    e.aluImm(4, .rax, 0x7fff, false);
                } else {
                    e.aluImm(4, .rax, 0xffff, false);
                    e.aluImm(6, .rax, 0x8000, false);
                }
            }
            storeVregLow64ZeroHigh(e, d, .rax);
            return true;
        },
        // FSQRT
        3 => {
            if (ftype == 3) return false;
            const f = if (ftype == 1) double else single;
            return emitScalarSqrt(e, d, n, f);
        },
        // FCVT S/D/H
        4, 5, 7 => {
            const dst_ftype: u2 = switch (opcode) {
                4 => 0,
                5 => 1,
                7 => 3,
                else => unreachable,
            };
            return emitScalarFcvt(e, d, n, dst_ftype, ftype);
        },
        // FRINTN(8), FRINTP(9), FRINTM(10), FRINTZ(11), FRINTX(14), FRINTI(15)
        8, 9, 10, 11, 14, 15 => {
            if (!sse41 or ftype == 3) return false;
            const f = if (ftype == 1) double else single;
            const imm8: u8 = switch (opcode) {
                8, 14, 15 => 0x08, // RNE (suppress PE)
                9 => 0x0a, // +Inf
                10 => 0x09, // -Inf
                11 => 0x0b, // Zero
                else => unreachable,
            };
            return emitScalarFrint(e, d, n, f, imm8, opcode == 14);
        },
        else => return false,
    }
}

fn emitScalarSqrt(e: *Encoder, d: u5, n: u5, f: Precision) bool {
    guardFpcrReady(e, fpcr_mask);
    e.load(.rax, slot(n), f.double);

    // Check ±0.0: sqrt(±0.0) = ±0.0, exact, no flags.
    e.rr(0x89, .rcx, .rax, f.double);
    e.shift(4, .rcx, 1, f.double);
    const is_zero = e.jump(4); // jz: rax is ±0.0

    // Reject negative nonzero inputs (IOC).
    e.rr(0x85, .rax, .rax, f.double);
    e.fallbackJump(8); // js

    // Check normal finite (exp in [1, top]).
    require(e, f, .rax, 1, false);
    toXmm(e, f, 0, .rax);
    sqrtScalar(e, f, 1, 0);
    fromXmm(e, f, .rax, 1);

    // If FPSR.IXC is already set, positive normal sqrt is always normal and safe!
    testFpsrIxc(e);
    const ixc_already_set = e.jump(5); // jnz

    // FPSR.IXC == 0: check exactness via FMA residual (requires exp >= f.residual).
    if (comptime !fma) {
        e.fallback();
    } else {
        // Reload original input to check residual bound (stored in xmm0).
        fromXmm(e, f, .rdx, 0);
        require(e, f, .rdx, f.residual, false);
        moveXmm(e, 2, 1);
        fused213(e, f, 0xab, 2, 1, 0); // r*r - a
        inexactIfNonzero(e, f, 2);
    }

    e.patch(is_zero, e.len);
    e.patch(ixc_already_set, e.len);
    storeVregLow64ZeroHigh(e, d, .rax);
    return true;
}

fn emitScalarFrint(e: *Encoder, d: u5, n: u5, f: Precision, imm8: u8, exact: bool) bool {
    guardFpcrReady(e, fpcr_mask);
    e.load(.rax, slot(n), f.double);
    toXmm(e, f, 0, .rax);
    // Reject NaN (preserves ARM64 NaN payload / SNaN IOC).
    ucomi(e, f, 0, 0);
    e.fallbackJump(0xa); // jp
    roundScalar(e, f, 1, 0, imm8);
    if (exact) {
        testFpsrIxc(e);
        const ixc_done = e.jump(5); // jnz
        ucomi(e, f, 0, 1);
        const is_eq = e.jump(4); // je
        setFpsrIxc(e);
        e.patch(ixc_done, e.len);
        e.patch(is_eq, e.len);
    }
    fromXmm(e, f, .rcx, 1);
    storeVregLow64ZeroHigh(e, d, .rcx);
    return true;
}

fn emitScalarFcvt(e: *Encoder, d: u5, n: u5, dst_ftype: u2, src_ftype: u2) bool {
    if ((dst_ftype == 3 or src_ftype == 3) and !f16c) return false;
    guardFpcrReady(e, fpcr_convert_mask);

    // Widening conversions: NEVER round, NEVER overflow/underflow, ONLY fall back on NaN!
    if (src_ftype == 0 and dst_ftype == 1) {
        // S -> D
        e.load(.rax, slot(n), false);
        toXmm(e, single, 0, .rax);
        e.bytes(&.{ 0xf3, 0x0f, 0x5a, 0xc0 }); // cvtss2sd xmm0, xmm0
        ucomi(e, double, 0, 0);
        e.fallbackJump(0xa); // jp (NaN)
        fromXmm(e, double, .rcx, 0);
        storeVregLow64ZeroHigh(e, d, .rcx);
        return true;
    }
    if (src_ftype == 3 and (dst_ftype == 0 or dst_ftype == 1)) {
        // H -> S or H -> D (F16C)
        e.load(.rax, slot(n), false);
        e.aluImm(4, .rax, 0xffff, false);
        toXmm(e, single, 0, .rax);
        vcvtph2ps(e, 0, 0);
        ucomi(e, single, 0, 0);
        e.fallbackJump(0xa); // jp (NaN)
        if (dst_ftype == 1) {
            e.bytes(&.{ 0xf3, 0x0f, 0x5a, 0xc0 }); // cvtss2sd xmm0, xmm0
            fromXmm(e, double, .rcx, 0);
        } else {
            fromXmm(e, single, .rcx, 0);
        }
        storeVregLow64ZeroHigh(e, d, .rcx);
        return true;
    }

    // Narrowing conversions: D -> S, S -> H, D -> H
    if (src_ftype == 1 and dst_ftype == 0) {
        // D -> S
        e.load(.rax, slot(n), true);
        // Check ±0.0 fast path (exact, zero flags)
        e.rr(0x89, .r8, .rax, true);
        e.shift(4, .r8, 1, true);
        const not_zero = e.jump(5); // jnz
        e.shift(5, .rax, 32, true); // bit 63 -> bit 31
        e.rr(0x89, .rcx, .rax, false);
        const zero_done = e.jump(null);

        e.patch(not_zero, e.len);
        toXmm(e, double, 0, .rax);
        e.bytes(&.{ 0xf2, 0x0f, 0x5a, 0xc8 }); // cvtsd2ss xmm1, xmm0
        fromXmm(e, single, .rcx, 1);
        // Output must have exp in [2, 254] (rejects subnormal, min-normal tininess, Inf, NaN, underflow-to-0)
        require(e, single, .rcx, 2, false);
        testFpsrIxc(e);
        const ixc_set = e.jump(5);
        e.bytes(&.{ 0xf3, 0x0f, 0x5a, 0xd1 }); // cvtss2sd xmm2, xmm1
        ucomi(e, double, 0, 2);
        const is_exact = e.jump(4);
        setFpsrIxc(e);
        e.patch(ixc_set, e.len);
        e.patch(is_exact, e.len);
        e.patch(zero_done, e.len);
        storeVregLow64ZeroHigh(e, d, .rcx);
        return true;
    }

    if ((src_ftype == 0 or src_ftype == 1) and dst_ftype == 3) {
        // S -> H or D -> H (F16C)
        const is_double = src_ftype == 1;
        e.load(.rax, slot(n), is_double);
        // Check ±0.0 fast path
        e.rr(0x89, .r8, .rax, is_double);
        e.shift(4, .r8, 1, is_double);
        const not_zero = e.jump(5);
        e.shift(5, .rax, if (is_double) 48 else 16, is_double);
        e.rr(0x89, .rcx, .rax, false);
        const zero_done = e.jump(null);

        e.patch(not_zero, e.len);
        toXmm(e, if (is_double) double else single, 0, .rax);
        if (is_double) {
            e.bytes(&.{ 0xf2, 0x0f, 0x5a, 0xc8 }); // cvtsd2ss xmm1, xmm0
            // Double-rounding guard: reject exact FP16 midpoints ((f32 & 0x1fff) == 0x1000).
            fromXmm(e, single, .r8, 1);
            e.aluImm(4, .r8, 0x1fff, false);
            e.aluImm(7, .r8, 0x1000, false);
            e.fallbackJump(4); // je
            vcvtps2ph(e, 2, 1);
        } else {
            vcvtps2ph(e, 2, 0);
        }
        fromXmm(e, single, .rcx, 2);
        e.aluImm(4, .rcx, 0xffff, false);
        // Require FP16 exponent in [2, 30]
        e.rr(0x89, .r8, .rcx, false);
        e.shift(5, .r8, 10, false);
        e.aluImm(4, .r8, 0x1f, false);
        e.aluImm(5, .r8, 2, false);
        e.aluImm(7, .r8, 28, false);
        e.fallbackJump(7); // ja
        testFpsrIxc(e);
        const ixc_set = e.jump(5);
        vcvtph2ps(e, 3, 2);
        if (is_double) {
            e.bytes(&.{ 0xf3, 0x0f, 0x5a, 0xdb }); // cvtss2sd xmm3, xmm3
            ucomi(e, double, 0, 3);
        } else {
            ucomi(e, single, 0, 3);
        }
        const is_exact = e.jump(4);
        setFpsrIxc(e);
        e.patch(ixc_set, e.len);
        e.patch(is_exact, e.len);
        e.patch(zero_done, e.len);
        storeVregLow64ZeroHigh(e, d, .rcx);
        return true;
    }

    return false;
}

fn emitScalarExtrema(e: *Encoder, word: u32, f: Precision, maximum: bool) bool {
    const d: u5 = @truncate(word);
    const n: u5 = @truncate(word >> 5);
    const m: u5 = @truncate(word >> 16);

    guardFpcrReady(e, fpcr_mask);
    e.load(.rax, slot(n), f.double);
    e.load(.rdx, slot(m), f.double);
    toXmm(e, f, 0, .rax);
    toXmm(e, f, 1, .rdx);
    // Precompute tie-breaker in rcx BEFORE ucomis* sets flags:
    // FMAX(+0.0, -0.0) = +0.0 (a & b); FMIN(+0.0, -0.0) = -0.0 (a | b).
    e.rr(0x89, .rcx, .rax, f.double);
    e.rr(if (maximum) 0x21 else 0x09, .rcx, .rdx, f.double);
    ucomi(e, f, 0, 1);
    e.fallbackJump(0xa); // jp (NaN)
    if (maximum) {
        cmov(e, 7, .rcx, .rax, f.double); // cmova (a > b): rcx = a
        cmov(e, 2, .rcx, .rdx, f.double); // cmovb (a < b): rcx = b
    } else {
        cmov(e, 2, .rcx, .rax, f.double); // cmovb (a < b): rcx = a
        cmov(e, 7, .rcx, .rdx, f.double); // cmova (a > b): rcx = b
    }
    storeVregLow64ZeroHigh(e, d, .rcx);
    return true;
}

fn emitScalarCompare(e: *Encoder, op: *const Op, pc: u64, ftype: u2, conditional: bool) bool {
    if (ftype == 3 and !f16c) return false;
    const word = op.word;
    const decoded = isa.decode(word, pc) orelse return false;
    if (decoded.run != op.run) return false;

    const n: u5 = @truncate(word >> 5);
    const m: u5 = @truncate(word >> 16);
    const is_zero = !conditional and (word & 8) != 0;

    var cond_done: ?usize = null;
    if (conditional) {
        const cond: u4 = @truncate(word >> 12);
        const nzcv_imm: u32 = @as(u32, @as(u4, @truncate(word))) << 28;
        evalCondition(e, cond); // edx = 0 or 1
        e.rr(0x85, .rdx, .rdx, false);
        const cond_true = e.jump(5); // jnz
        storeDwordImm(e, nzcv_offset, nzcv_imm);
        cond_done = e.jump(null);
        e.patch(cond_true, e.len);
    }

    guardFpcrReady(e, if (ftype == 3) fpcr_cmp_half_mask else fpcr_cmp_mask);
    if (ftype == 3) {
        e.load(.rax, slot(n), false);
        e.aluImm(4, .rax, 0xffff, false);
        toXmm(e, single, 0, .rax);
        vcvtph2ps(e, 0, 0);
        if (is_zero) {
            e.bytes(&.{ 0x0f, 0x57, 0xc9 }); // xorps xmm1, xmm1
        } else {
            e.load(.rdx, slot(m), false);
            e.aluImm(4, .rdx, 0xffff, false);
            toXmm(e, single, 1, .rdx);
            vcvtph2ps(e, 1, 1);
        }
        ucomi(e, single, 0, 1);
    } else {
        const f = if (ftype == 1) double else single;
        e.load(.rax, slot(n), f.double);
        toXmm(e, f, 0, .rax);
        if (is_zero) {
            e.bytes(&.{ 0x0f, 0x57, 0xc9 }); // xorps xmm1, xmm1
        } else {
            e.load(.rdx, slot(m), f.double);
            toXmm(e, f, 1, .rdx);
        }
        ucomi(e, f, 0, 1);
    }
    // NaN (PF=1) falls back to handler for exact IOC (FCMP vs FCMPE) + NZCV=0x30000000.
    e.fallbackJump(0xa); // jp

    // PF=0: GT (ZF=0,CF=0)->0x20000000, EQ (ZF=1,CF=0)->0x60000000, LT (ZF=0,CF=1)->0x80000000
    e.movImm(.rax, 0x2000_0000);
    e.movImm(.rcx, 0x6000_0000);
    e.movImm(.rdx, 0x8000_0000);
    cmov(e, 4, .rax, .rcx, false); // cmove
    cmov(e, 2, .rax, .rdx, false); // cmovb
    e.store(nzcv_offset, .rax, false);

    if (cond_done) |pos| e.patch(pos, e.len);
    return true;
}

fn emitFcsel(e: *Encoder, op: *const Op, pc: u64, ftype: u2) bool {
    const word = op.word;
    const decoded = isa.decode(word, pc) orelse return false;
    if (decoded.run != op.run) return false;

    const d: u5 = @truncate(word);
    const n: u5 = @truncate(word >> 5);
    const m: u5 = @truncate(word >> 16);
    const cond: u4 = @truncate(word >> 12);

    // Load both operands (zero-extended to 64 bits); evalCondition preserves rax & r9.
    if (ftype == 1) {
        e.load(.rax, slot(n), true);
        e.load(.r9, slot(m), true);
    } else {
        e.load(.rax, slot(n), false);
        e.load(.r9, slot(m), false);
        if (ftype == 3) {
            e.aluImm(4, .rax, 0xffff, false);
            e.aluImm(4, .r9, 0xffff, false);
        }
    }
    evalCondition(e, cond);
    e.rr(0x85, .rdx, .rdx, false);
    cmov(e, 4, .rax, .r9, true); // cmovz rax, r9
    storeVregLow64ZeroHigh(e, d, .rax);
    return true;
}

fn emitScalarIntConv(e: *Encoder, op: *const Op, pc: u64, ftype: u2) bool {
    const word = op.word;
    const decoded = isa.decode(word, pc) orelse return false;
    if (decoded.run != op.run) return false;

    const wide = (word & (1 << 31)) != 0;
    const opcode: u3 = @truncate(word >> 16);
    const rmode: u2 = @truncate(word >> 19);
    const d: u5 = @truncate(word);
    const n: u5 = @truncate(word >> 5);

    if (ftype == 3) {
        // FP16 -> GPR: FCVT{N,P,M,Z}{S,U} W/X, H (exact via F16C widen to f32!).
        if (!f16c or (opcode != 0 and opcode != 1)) return false;
        const unsigned = opcode == 1;
        if (rmode != 3 and !sse41) return false;
        const round_imm: ?u8 = switch (rmode) {
            0 => 0x08,
            1 => 0x0a,
            2 => 0x09,
            3 => null,
        };
        guardFpcrReady(e, fpcr_half_vec_mask);
        loadU16(e, .rax, slot(n));
        toXmm(e, single, 0, .rax);
        vcvtph2ps(e, 0, 0);
        fromXmm(e, single, .rax, 0);
        emitFloatToIntCore(e, single, wide, unsigned, round_imm);
        if (d != 31) {
            e.store(gprOffset(d), .rax, true);
            e.invalidateGuest(d);
        }
        return true;
    }

    const f = if (ftype == 1) double else single;

    if (opcode == 2 or opcode == 3) {
        // SCVTF / UCVTF (GPR -> FPR)
        const unsigned = opcode == 3;
        guardFpcrReady(e, fpcr_mask);
        e.readCached(.rax, n, false, wide);
        emitIntToFloatCore(e, f, wide, unsigned);
        fromXmm(e, f, .rcx, 0);
        storeVregLow64ZeroHigh(e, d, .rcx);
        return true;
    }

    if (opcode == 0 or opcode == 1) {
        // FCVT{N,P,M,Z}{S,U} (FPR -> GPR)
        const unsigned = opcode == 1;
        // rmode: 0=N, 1=P, 2=M, 3=Z. Non-zero modes need SSE4.1 ROUNDSS/ROUNDSD.
        if (rmode != 3 and !sse41) return false;
        const round_imm: ?u8 = switch (rmode) {
            0 => 0x08, // RNE
            1 => 0x0a, // +Inf
            2 => 0x09, // -Inf
            3 => null, // Zero (CVTTSS2SI/CVTTSD2SI directly)
        };
        guardFpcrReady(e, fpcr_mask);
        e.load(.rax, slot(n), f.double);
        emitFloatToIntCore(e, f, wide, unsigned, round_imm);
        if (d != 31) {
            e.store(gprOffset(d), .rax, true);
            e.invalidateGuest(d);
        }
        return true;
    }

    return false;
}

/// Converts integer in RAX (32-bit zero-extended if !wide, 64-bit if wide) to
/// float in XMM0, updating FPSR.IXC if exactness is violated and IXC == 0.
/// Clobbers RAX, RCX, RDX, R8, XMM0.
fn emitIntToFloatCore(e: *Encoder, f: Precision, wide: bool, unsigned: bool) void {
    if (!unsigned) {
        // Signed 32 or 64 -> single/double
        cvtsi2fp(e, f, 0, .rax, wide);
    } else if (!wide) {
        // Unsigned 32 (already zero-extended in RAX) -> 64-bit signed cvtsi2fp!
        cvtsi2fp(e, f, 0, .rax, true);
    } else {
        // Unsigned 64 -> single/double
        e.rr(0x85, .rax, .rax, true);
        const is_big = e.jump(8); // js (bit 63 set)
        cvtsi2fp(e, f, 0, .rax, true);
        const done_cvt = e.jump(null);
        e.patch(is_big, e.len);
        // Sticky-LSB shift-right-1 trick: exact for all u64 in [2^63, 2^64-1].
        e.rr(0x89, .rcx, .rax, true);
        e.shift(5, .rcx, 1, true); // shr rcx, 1
        e.rr(0x89, .rdx, .rax, true);
        e.aluImm(4, .rdx, 1, false); // and edx, 1
        e.rr(0x09, .rcx, .rdx, true); // or rcx, rdx
        cvtsi2fp(e, f, 0, .rcx, true);
        arithmetic(e, f, 0x58, 0, 0); // addss/addsd xmm0, xmm0
        e.patch(done_cvt, e.len);
    }

    // 32-bit int -> f64 is ALWAYS exact (53-bit significand >= 32 bits).
    if (!wide and f.double) return;

    // Check FPSR.IXC only if not already set.
    testFpsrIxc(e);
    const ixc_already = e.jump(5); // jnz

    // Compute unsigned magnitude in rcx; exact iff mag == 0 or (bsr(mag) - bsf(mag)) <= frac_bits.
    if (unsigned) {
        e.rr(0x89, .rcx, .rax, wide);
    } else if (!wide) {
        // movsxd rcx, eax
        e.bytes(&.{ 0x48, 0x63, 0xc8 });
        e.rr(0x89, .rdx, .rcx, true);
        negReg(e, .rdx, true);
        cmov(e, 9, .rcx, .rdx, true); // cmovns rcx, rdx
    } else {
        e.rr(0x89, .rcx, .rax, true);
        e.rr(0x85, .rcx, .rcx, true);
        const non_neg = e.jump(9); // jns
        negReg(e, .rcx, true); // INT64_MIN negates to 0x8000...0000 = 2^63!
        e.patch(non_neg, e.len);
    }
    e.rr(0x85, .rcx, .rcx, true);
    const is_zero = e.jump(4); // jz (0 is exact)
    bsr64(e, .rdx, .rcx);
    bsf64(e, .r8, .rcx);
    e.rr(0x29, .rdx, .r8, false); // sub edx, r8d
    e.aluImm(7, .rdx, if (f.double) 52 else 23, false);
    const is_exact = e.jump(6); // jbe
    setFpsrIxc(e);

    e.patch(ixc_already, e.len);
    e.patch(is_zero, e.len);
    e.patch(is_exact, e.len);
}

/// Converts raw float in RAX to integer in RAX (zero-extended if !wide),
/// falling back on NaN, Inf, or out-of-range saturation, and setting FPSR.IXC
/// if inexact and IXC == 0. Clobbers RAX, RCX, XMM0, XMM1.
fn emitFloatToIntCore(e: *Encoder, f: Precision, wide: bool, unsigned: bool, round_imm: ?u8) void {
    toXmm(e, f, 0, .rax);
    const src_xmm: u3 = if (round_imm) |imm8| blk: {
        roundScalar(e, f, 1, 0, imm8);
        break :blk 1;
    } else 0;

    if (!wide and !unsigned) {
        // Signed 32-bit: 0x80000000 catches NaN, ±Inf, out-of-range, and -2^31 -> fallback.
        cvttfp2si(e, f, .rax, src_xmm, false);
        e.aluImm(7, .rax, 0x8000_0000, false);
        e.fallbackJump(4); // je
    } else if (!wide and unsigned) {
        // Unsigned 32-bit: 64-bit signed conversion; valid iff (rax >> 32) == 0.
        cvttfp2si(e, f, .rax, src_xmm, true);
        e.rr(0x89, .rcx, .rax, true);
        e.shift(5, .rcx, 32, true);
        e.fallbackJump(5); // jnz
    } else if (wide and !unsigned) {
        // Signed 64-bit: 0x8000_0000_0000_0000 -> fallback.
        cvttfp2si(e, f, .rax, src_xmm, true);
        e.movImm(.rcx, 1);
        e.shift(1, .rcx, 1, true); // ror rcx, 1 -> 0x8000_0000_0000_0000
        e.rr(0x39, .rax, .rcx, true);
        e.fallbackJump(4); // je
    } else {
        // Unsigned 64-bit: fast path for [0, 2^63-1]; sign bit catches NaN/Inf/<0/>=2^63.
        cvttfp2si(e, f, .rax, src_xmm, true);
        e.rr(0x85, .rax, .rax, true);
        e.fallbackJump(8); // js
    }

    // Check FPSR.IXC only if not already set.
    testFpsrIxc(e);
    const ixc_already = e.jump(5); // jnz
    if (round_imm == null) {
        // Convert in-range integer back to float in xmm1 to compare against original xmm0.
        cvtsi2fp(e, f, 1, .rax, wide or unsigned);
    }
    ucomi(e, f, 0, 1);
    const is_exact = e.jump(4); // je
    setFpsrIxc(e);
    e.patch(ixc_already, e.len);
    e.patch(is_exact, e.len);
}

// ============================================================================
// Group 7: Scalar FADD/FSUB/FMUL/FDIV/FNMUL/FMADD/FMSUB/FNMADD/FNMSUB
// ============================================================================

fn emitScalarArith(e: *Encoder, word: u32, f: Precision, operation: ArithOp) bool {
    if (operation == .fused and !fma) return false;
    const d: u5 = @truncate(word);
    const n: u5 = @truncate(word >> 5);
    const m: u5 = @truncate(word >> 16);

    guardFpcrReady(e, fpcr_mask);
    e.load(.rax, slot(n), f.double);
    e.load(.rdx, slot(m), f.double);

    switch (operation) {
        .add, .sub => {
            if (operation == .sub) flipSign(e, f, .rdx);
            require(e, f, .rax, 1, true);
            require(e, f, .rdx, 1, true);
            toXmm(e, f, 0, .rax);
            toXmm(e, f, 1, .rdx);
            moveXmm(e, 3, 0);
            arithmetic(e, f, 0x58, 3, 1); // add
            fromXmm(e, f, .rcx, 3);
            require(e, f, .rcx, 2, true);
            testFpsrIxc(e);
            const ixc_done = e.jump(5); // jnz
            twoSum(e, f, 0, 1, 3);
            e.patch(ixc_done, e.len);
        },
        .mul, .nmul => {
            require(e, f, .rax, 1, true);
            require(e, f, .rdx, 1, true);
            toXmm(e, f, 0, .rax);
            toXmm(e, f, 1, .rdx);
            moveXmm(e, 3, 0);
            arithmetic(e, f, 0x59, 3, 1); // mul
            fromXmm(e, f, .rcx, 3);

            // Fast path: 0.0 * finite or finite * 0.0 is ALWAYS exact ±0.0 (never falls back!).
            e.rr(0x89, .r8, .rax, f.double);
            e.shift(4, .r8, 1, f.double);
            const left_zero = e.jump(4); // jz
            e.rr(0x89, .r8, .rdx, f.double);
            e.shift(4, .r8, 1, f.double);
            const right_zero = e.jump(4); // jz

            // Both operands nonzero normal. If IXC is already set, exp in [2, top] suffices!
            testFpsrIxc(e);
            const need_ixc = e.jump(4); // jz
            require(e, f, .rcx, 2, false);
            const fast_done = e.jump(null);

            e.patch(need_ixc, e.len);
            if (comptime !fma) {
                e.fallback();
            } else {
                require(e, f, .rcx, f.residual, false);
                moveXmm(e, 4, 0);
                fused213(e, f, 0xab, 4, 1, 3); // a*b - p
                inexactIfNonzero(e, f, 4);
            }
            e.patch(left_zero, e.len);
            e.patch(right_zero, e.len);
            e.patch(fast_done, e.len);
            if (operation == .nmul) flipSign(e, f, .rcx);
        },
        .div => {
            require(e, f, .rax, 1, true);
            require(e, f, .rdx, 1, false);
            toXmm(e, f, 0, .rax);
            toXmm(e, f, 1, .rdx);
            moveXmm(e, 3, 0);
            arithmetic(e, f, 0x5e, 3, 1); // div
            fromXmm(e, f, .rcx, 3);

            // 0.0 / normal is exact ±0.0.
            e.rr(0x89, .r8, .rax, f.double);
            e.shift(4, .r8, 1, f.double);
            const left_zero = e.jump(4); // jz

            testFpsrIxc(e);
            const need_ixc = e.jump(4); // jz
            require(e, f, .rcx, 2, false);
            const fast_done = e.jump(null);

            e.patch(need_ixc, e.len);
            if (comptime !fma) {
                e.fallback();
            } else {
                require(e, f, .rax, f.residual, false);
                require(e, f, .rcx, 2, false);
                moveXmm(e, 4, 3);
                fused213(e, f, 0xab, 4, 1, 0); // b*q - a
                inexactIfNonzero(e, f, 4);
            }
            e.patch(left_zero, e.len);
            e.patch(fast_done, e.len);
        },
        .fused => {
            const a: u5 = @truncate(word >> 10);
            const negate_addend = (word & (1 << 21)) != 0;
            const negate_left = negate_addend != ((word & (1 << 15)) != 0);
            e.load(.rcx, slot(a), f.double);
            if (negate_addend) flipSign(e, f, .rcx);
            if (negate_left) flipSign(e, f, .rax);
            require(e, f, .rcx, 1, true);
            require(e, f, .rax, 1, true);
            require(e, f, .rdx, 1, true);
            toXmm(e, f, 0, .rax);
            toXmm(e, f, 1, .rdx);
            toXmm(e, f, 2, .rcx);
            // Compute fused left*right + addend in xmm5 -> r9.
            moveXmm(e, 5, 0);
            fused213(e, f, 0xa9, 5, 1, 2);
            fromXmm(e, f, .r9, 5);

            // Check if left == 0 or right == 0: then product == ±0.0, exact, no underflow!
            e.rr(0x89, .r8, .rax, f.double);
            e.shift(4, .r8, 1, f.double);
            const left_zero = e.jump(4); // jz
            e.rr(0x89, .r8, .rdx, f.double);
            e.shift(4, .r8, 1, f.double);
            const right_zero = e.jump(4); // jz

            // Both multipliers nonzero. If IXC is already set, exp(r9) in [2, top] is 100% safe!
            testFpsrIxc(e);
            const need_ixc = e.jump(4); // jz
            require(e, f, .r9, 2, false);
            const fast_done = e.jump(null);

            // IXC == 0: exact-product check + twoSum (falls back once on first inexact product).
            e.patch(need_ixc, e.len);
            moveXmm(e, 3, 0);
            arithmetic(e, f, 0x59, 3, 1); // product
            fromXmm(e, f, .r8, 3);
            require(e, f, .r8, f.residual, false);
            moveXmm(e, 4, 0);
            fused213(e, f, 0xab, 4, 1, 3);
            fromXmm(e, f, .r8, 4);
            e.shift(4, .r8, 1, f.double);
            e.fallbackJump(5);
            require(e, f, .r9, 2, true);
            twoSum(e, f, 2, 3, 5);

            e.patch(left_zero, e.len);
            e.patch(right_zero, e.len);
            e.patch(fast_done, e.len);
            // Reload from xmm5 because twoSum clobbers r9!
            fromXmm(e, f, .rcx, 5);
        },
    }
    storeVregLow64ZeroHigh(e, d, .rcx);
    return true;
}

// ============================================================================
// Group 2, 4, 5, 6, 8: AdvSIMD 2-reg Misc & Precision Conversions (misc.zig)
// ============================================================================

fn emitSimdMisc(e: *Encoder, op: *const Op, pc: u64) bool {
    const word = op.word;
    const q = (word & (1 << 30)) != 0;
    const scalar = (word & (1 << 28)) != 0;
    if (scalar and !q) return false;

    // 1. Precision-changing FCVTL/FCVTL2 and FCVTN/FCVTN2
    const conv_key = word & 0xbfff_fc00;
    switch (conv_key) {
        0x0e21_7800, 0x0e61_7800, 0x0e21_6800, 0x0e61_6800 => {
            const decoded = misc_isa.decode(word, pc) orelse return false;
            if (decoded.run != op.run) return false;
            return emitFcvtlFcvtn(e, word, conv_key, q);
        },
        else => {},
    }

    // 2. Two-register misc FP instructions
    const half = (word & 0x0058_0000) == 0x0058_0000;
    if (!half and (word & 0x0018_0000) != 0) return false;
    const is_double = !half and ((word & (1 << 22)) != 0);
    if (!scalar and !q and is_double) return false;
    const key = (word & ~@as(u32, 0x5040_03ff)) & (if (half) ~@as(u32, 0x0018_0000) else ~@as(u32, 0));

    const d: u5 = @truncate(word);
    const n: u5 = @truncate(word >> 5);

    switch (key) {
        // Vector FABS (0x0ea0f800) / FNEG (0x2ea0f800)
        0x0ea0_f800, 0x2ea0_f800 => {
            if (scalar) return false;
            const decoded = misc_isa.decode(word, pc) orelse return false;
            if (decoded.run != op.run) return false;
            const is_abs = key == 0x0ea0_f800;
            // Only AH (bit 1) matters; vectors never merge on NEP and never touch FPSR.
            guardFpcr(e, 0x0000_0002);
            const sign_mask: u64 = if (half)
                0x8000_8000_8000_8000
            else if (is_double)
                0x8000_0000_0000_0000
            else
                0x8000_0000_8000_0000;
            e.movImm(.rcx, if (is_abs) ~sign_mask else sign_mask);
            const op_code: u8 = if (is_abs) 0x21 else 0x31; // and / xor
            e.load(.rax, slot(n), true);
            e.rr(op_code, .rax, .rcx, true);
            if (q) {
                e.load(.rdx, slot(n) + 8, true);
                e.rr(op_code, .rdx, .rcx, true);
                e.store(slot(d), .rax, true);
                e.store(slot(d) + 8, .rdx, true);
            } else {
                storeVregLow64ZeroHigh(e, d, .rax);
            }
            return true;
        },

        // SCVTF (0x0e21d800) / UCVTF (0x2e21d800) — scalar-in-FPR and vector!
        0x0e21_d800, 0x2e21_d800 => {
            if (half) return false;
            const decoded = misc_isa.decode(word, pc) orelse return false;
            if (decoded.run != op.run) return false;
            const unsigned = key == 0x2e21_d800;
            if (scalar) {
                const f = if (is_double) double else single;
                guardFpcrReady(e, fpcr_mask);
                e.load(.rax, slot(n), f.double);
                emitIntToFloatCore(e, f, f.double, unsigned);
                fromXmm(e, f, .rcx, 0);
                storeVregLow64ZeroHigh(e, d, .rcx);
                return true;
            }
            return emitVectorIntToFloat(e, d, n, is_double, q, unsigned);
        },

        // FCVT{N,M,P,Z}{S,U} — scalar-in-FPR and vector!
        0x0e21_a800, 0x2e21_a800, 0x0e21_b800, 0x2e21_b800, 0x0ea1_a800, 0x2ea1_a800, 0x0ea1_b800, 0x2ea1_b800 => {
            if (half) return false;
            const decoded = misc_isa.decode(word, pc) orelse return false;
            if (decoded.run != op.run) return false;
            const unsigned = (key & 0x2000_0000) != 0;
            const round_imm: ?u8 = switch (key & ~@as(u32, 0x2000_0000)) {
                0x0e21_a800 => 0x08, // N
                0x0e21_b800 => 0x09, // M
                0x0ea1_a800 => 0x0a, // P
                0x0ea1_b800 => null, // Z
                else => unreachable,
            };
            if (round_imm != null and !sse41) return false;
            if (scalar) {
                const f = if (is_double) double else single;
                guardFpcrReady(e, fpcr_mask);
                e.load(.rax, slot(n), f.double);
                emitFloatToIntCore(e, f, f.double, unsigned, round_imm);
                storeVregLow64ZeroHigh(e, d, .rax);
                return true;
            }
            return emitVectorFloatToInt(e, d, n, is_double, q, unsigned, round_imm);
        },

        // Vector FSQRT (0x2ea1f800)
        0x2ea1_f800 => {
            if (scalar or half) return false;
            const decoded = misc_isa.decode(word, pc) orelse return false;
            if (decoded.run != op.run) return false;
            return emitVectorSqrt(e, d, n, is_double, q);
        },

        // Vector FRINT{N,M,P,Z,X,I}
        0x0e21_8800, 0x0e21_9800, 0x0ea1_8800, 0x0ea1_9800, 0x2e21_9800, 0x2ea1_9800 => {
            if (scalar or half or !sse41) return false;
            const decoded = misc_isa.decode(word, pc) orelse return false;
            if (decoded.run != op.run) return false;
            const imm8: u8 = switch (key) {
                0x0e21_8800, 0x2e21_9800, 0x2ea1_9800 => 0x08, // N, X, I
                0x0e21_9800 => 0x09, // M
                0x0ea1_8800 => 0x0a, // P
                0x0ea1_9800 => 0x0b, // Z
                else => unreachable,
            };
            return emitVectorFrint(e, d, n, is_double, q, imm8, key == 0x2e21_9800);
        },

        // Vector/scalar compare-with-zero: FCMGT/FCMEQ/FCMLT/FCMGE/FCMLE #0.0
        0x0ea0_c800, 0x0ea0_d800, 0x0ea0_e800, 0x2ea0_c800, 0x2ea0_d800 => {
            if (half) return false;
            const decoded = misc_isa.decode(word, pc) orelse return false;
            if (decoded.run != op.run) return false;
            const cmp_kind: VecCmpKind = switch (key) {
                0x0ea0_c800 => .gt,
                0x0ea0_d800 => .eq,
                0x0ea0_e800 => .lt,
                0x2ea0_c800 => .ge,
                0x2ea0_d800 => .le,
                else => unreachable,
            };
            // Note: misc.zig compare-with-zero never merges on NEP even when scalar.
            return emitVectorCompare(e, d, n, null, is_double, q, scalar, cmp_kind, false);
        },

        else => return false,
    }
}

fn emitFcvtlFcvtn(e: *Encoder, word: u32, conv_key: u32, q: bool) bool {
    const d: u5 = @truncate(word);
    const n: u5 = @truncate(word >> 5);

    switch (conv_key) {
        // FCVTL / FCVTL2: 4H -> 4S (F16C)
        0x0e21_7800 => {
            if (!f16c) return false;
            guardFpcrReady(e, fpcr_convert_mask);
            loadXmm64(e, 0, slot(n) + (if (q) @as(usize, 8) else 0));
            vcvtph2ps(e, 0, 0);
            // Reject if any lane is NaN.
            moveXmm(e, 1, 0);
            e.bytes(&.{ 0x0f, 0xc2, 0xc8, 0x03 }); // cmpunordps xmm1, xmm0
            movmskps(e, .rax, 1);
            e.rr(0x85, .rax, .rax, false);
            e.fallbackJump(5); // jnz
            storeXmm128(e, slot(d), 0);
            return true;
        },
        // FCVTL / FCVTL2: 2S -> 2D (SSE2)
        0x0e61_7800 => {
            guardFpcrReady(e, fpcr_convert_mask);
            loadXmm64(e, 0, slot(n) + (if (q) @as(usize, 8) else 0));
            e.bytes(&.{ 0x0f, 0x5a, 0xc0 }); // cvtps2pd xmm0, xmm0
            moveXmm(e, 1, 0);
            e.bytes(&.{ 0x66, 0x0f, 0xc2, 0xc8, 0x03 }); // cmpunordpd xmm1, xmm0
            movmskpd(e, .rax, 1);
            e.rr(0x85, .rax, .rax, false);
            e.fallbackJump(5); // jnz
            storeXmm128(e, slot(d), 0);
            return true;
        },
        // FCVTN / FCVTN2: 4S -> 4H (F16C)
        0x0e21_6800 => {
            if (!f16c) return false;
            guardFpcrReady(e, fpcr_convert_mask);
            loadXmm128(e, 0, slot(n));
            vcvtps2ph(e, 1, 0); // 4x f16 in low 64 bits of xmm1
            vcvtph2ps(e, 2, 1); // widen back to 4x f32 in xmm2
            // Validate every lane: either input mag == 0, or widened output mag in [0x39000000, 0x477fe000] (exp16 in [2, 30]).
            emitCheckF16RangeAndZero(e, 2, 0, true);
            // IXC check if not already set.
            testFpsrIxc(e);
            const ixc_done = e.jump(5);
            e.bytes(&.{ 0x0f, 0xc2, 0xd0, 0x00 }); // cmpeqps xmm2, xmm0
            movmskps(e, .rax, 2);
            e.aluImm(7, .rax, 0xf, false);
            const is_exact = e.jump(4);
            setFpsrIxc(e);
            e.patch(ixc_done, e.len);
            e.patch(is_exact, e.len);
            if (q) {
                storeXmm64(e, slot(d) + 8, 1);
            } else {
                movqXmm(e, 1, 1);
                storeXmm128(e, slot(d), 1);
            }
            return true;
        },
        // FCVTN / FCVTN2: 2D -> 2S (SSE2)
        0x0e61_6800 => {
            guardFpcrReady(e, fpcr_convert_mask);
            loadXmm128(e, 0, slot(n));
            e.bytes(&.{ 0x66, 0x0f, 0x5a, 0xc8 }); // cvtpd2ps xmm1, xmm0 (2x f32 in low 64, 0 in high 64)
            // Validate both lanes: either input double is ±0.0, or output single has exp in [2, 254].
            fromXmm(e, double, .r8, 1); // packs both u32 outputs into r8
            inline for (0..2) |lane| {
                e.load(.rax, slot(n) + lane * 8, true);
                e.rr(0x89, .rcx, .r8, true);
                if (lane == 1) e.shift(5, .rcx, 32, true);
                e.rr(0x89, .rdx, .rax, true);
                e.shift(4, .rdx, 1, true);
                const zero_ok = e.jump(4);
                require(e, single, .rcx, 2, false);
                e.patch(zero_ok, e.len);
            }
            testFpsrIxc(e);
            const ixc_done = e.jump(5);
            e.bytes(&.{ 0x0f, 0x5a, 0xd1 }); // cvtps2pd xmm2, xmm1
            e.bytes(&.{ 0x66, 0x0f, 0xc2, 0xd0, 0x00 }); // cmpeqpd xmm2, xmm0
            movmskpd(e, .rax, 2);
            e.aluImm(7, .rax, 0x3, false);
            const is_exact = e.jump(4);
            setFpsrIxc(e);
            e.patch(ixc_done, e.len);
            e.patch(is_exact, e.len);
            if (q) {
                storeXmm64(e, slot(d) + 8, 1);
            } else {
                movqXmm(e, 1, 1);
                storeXmm128(e, slot(d), 1);
            }
            return true;
        },
        else => return false,
    }
}

fn emitVectorIntToFloat(e: *Encoder, d: u5, n: u5, is_double: bool, q: bool, unsigned: bool) bool {
    guardFpcrReady(e, fpcr_vec_mask);
    if (is_double) {
        // 2D: 2 lanes, unrolled using exact scalar helper into r9, r11 before writeback.
        e.load(.rax, slot(n), true);
        emitIntToFloatCore(e, double, true, unsigned);
        fromXmm(e, double, .r9, 0);
        e.load(.rax, slot(n) + 8, true);
        emitIntToFloatCore(e, double, true, unsigned);
        fromXmm(e, double, .r11, 0);
        e.store(slot(d), .r9, true);
        e.store(slot(d) + 8, .r11, true);
        return true;
    }

    // 2S / 4S
    if (q) loadXmm128(e, 0, slot(n)) else loadXmm64(e, 0, slot(n));
    if (!unsigned) {
        // Signed i32 -> f32: cvtdq2ps is exact; cvttps2dq(cvtdq2ps(x)) == x iff x is exact!
        moveXmm(e, 2, 0);
        e.bytes(&.{ 0x0f, 0x5b, 0xc0 }); // cvtdq2ps xmm0, xmm0
        testFpsrIxc(e);
        const ixc_done = e.jump(5);
        e.bytes(&.{ 0xf3, 0x0f, 0x5b, 0xc8 }); // cvttps2dq xmm1, xmm0
        e.bytes(&.{ 0x66, 0x0f, 0x76, 0xca }); // pcmpeqd xmm1, xmm2
        pmovmskb(e, .rax, 1);
        e.aluImm(7, .rax, 0xffff, false);
        const is_exact = e.jump(4);
        setFpsrIxc(e);
        e.patch(ixc_done, e.len);
        e.patch(is_exact, e.len);
        if (!q) movqXmm(e, 0, 0);
        storeXmm128(e, slot(d), 0);
        return true;
    }

    // Unsigned u32 -> f32 via exact lo16 + hi16*65536 split (single rounding + exact FastTwoSum)!
    moveXmm(e, 1, 0);
    // lo = x & 0xffff -> xmm0
    e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf0, 16 }); // pslld xmm0, 16
    e.bytes(&.{ 0x66, 0x0f, 0x72, 0xd0, 16 }); // psrld xmm0, 16
    // hi = x >> 16 -> xmm1
    e.bytes(&.{ 0x66, 0x0f, 0x72, 0xd1, 16 }); // psrld xmm1, 16
    e.bytes(&.{ 0x0f, 0x5b, 0xc0 }); // cvtdq2ps xmm0, xmm0 (lo_f)
    e.bytes(&.{ 0x0f, 0x5b, 0xc9 }); // cvtdq2ps xmm1, xmm1 (hi_f)
    splatDword(e, 2, 0x4780_0000); // 65536.0f
    e.bytes(&.{ 0x0f, 0x59, 0xca }); // mulps xmm1, xmm2 (hi_scaled, exact)
    moveXmm(e, 2, 1);
    e.bytes(&.{ 0x0f, 0x58, 0xd0 }); // addps xmm2, xmm0 (s = hi_scaled + lo_f)
    testFpsrIxc(e);
    const ixc_done = e.jump(5);
    // Since hi_scaled == 0 or hi_scaled >= 65536 > lo_f, FastTwoSum err = lo_f - (s - hi_scaled) is exact!
    moveXmm(e, 3, 2);
    e.bytes(&.{ 0x0f, 0x5c, 0xd9 }); // subps xmm3, xmm1 (s - hi_scaled)
    e.bytes(&.{ 0x0f, 0x5c, 0xc3 }); // subps xmm0, xmm3 (lo_f - (s - hi_scaled))
    e.bytes(&.{ 0x66, 0x0f, 0xef, 0xe4 }); // pxor xmm4, xmm4
    e.bytes(&.{ 0x66, 0x0f, 0x76, 0xc4 }); // pcmpeqd xmm0, xmm4
    pmovmskb(e, .rax, 0);
    e.aluImm(7, .rax, 0xffff, false);
    const is_exact = e.jump(4);
    setFpsrIxc(e);
    e.patch(ixc_done, e.len);
    e.patch(is_exact, e.len);
    if (!q) movqXmm(e, 2, 2);
    storeXmm128(e, slot(d), 2);
    return true;
}

fn emitVectorFloatToInt(e: *Encoder, d: u5, n: u5, is_double: bool, q: bool, unsigned: bool, round_imm: ?u8) bool {
    guardFpcrReady(e, fpcr_vec_mask);
    if (is_double) {
        // 2D: 2 lanes via scalar core. Validate both before committing any writeback!
        // Note: if lane 0 would set IXC and lane 1 falls back, we MUST NOT set IXC before lane 1 passes!
        // Therefore, require IXC already set OR check both lanes' ranges first!
        // Simplest 100% atomic approach: check IXC != 0; if IXC == 0 fall back once (or track IXC in r10).
        // Tracking IXC in r10d is 3 instructions and handles IXC == 0 natively too!
        e.movImm(.r10, 0);
        e.load(.rax, slot(n), true);
        emitFloatToIntLaneDeferredIxc(e, double, true, unsigned, round_imm);
        e.rr(0x89, .r9, .rax, true);
        e.load(.rax, slot(n) + 8, true);
        emitFloatToIntLaneDeferredIxc(e, double, true, unsigned, round_imm);
        e.rr(0x89, .r11, .rax, true);
        // Both lanes succeeded — commit architectural writes!
        e.store(slot(d), .r9, true);
        e.store(slot(d) + 8, .r11, true);
        commitDeferredIxc(e);
        return true;
    }

    // 2S / 4S
    if (q) loadXmm128(e, 0, slot(n)) else loadXmm64(e, 0, slot(n));
    const src_xmm: u3 = if (round_imm) |imm8| blk: {
        roundVec(e, false, 1, 0, imm8);
        break :blk 1;
    } else 0;

    // cvttps2dq xmm2, xmm{src_xmm}
    e.bytes(&.{ 0xf3, 0x0f, 0x5b, 0xc0 | (@as(u8, 2) << 3) | src_xmm });
    if (!unsigned) {
        // Reject if any lane == 0x80000000 (catches NaN, Inf, out-of-range, and -2^31).
        e.bytes(&.{ 0x66, 0x0f, 0x76, 0xdb }); // pcmpeqd xmm3, xmm3
        e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf3, 31 }); // pslld xmm3, 31
        e.bytes(&.{ 0x66, 0x0f, 0x76, 0xda }); // pcmpeqd xmm3, xmm2
        pmovmskb(e, .rax, 3);
        e.rr(0x85, .rax, .rax, false);
        e.fallbackJump(5); // jnz
    } else {
        // Unsigned fast path for [0, 2^31-1]: sign bit of xmm2 catches NaN/Inf/<0/>=2^31.
        movmskps(e, .rax, 2);
        e.rr(0x85, .rax, .rax, false);
        e.fallbackJump(5); // jnz
    }

    testFpsrIxc(e);
    const ixc_done = e.jump(5);
    if (round_imm == null) {
        e.bytes(&.{ 0x0f, 0x5b, 0xca }); // cvtdq2ps xmm1, xmm2
    }
    e.bytes(&.{ 0x0f, 0xc2, 0xc8, 0x00 }); // cmpeqps xmm1, xmm0
    movmskps(e, .rax, 1);
    e.aluImm(7, .rax, 0xf, false);
    const is_exact = e.jump(4);
    setFpsrIxc(e);
    e.patch(ixc_done, e.len);
    e.patch(is_exact, e.len);

    if (!q) movqXmm(e, 2, 2);
    storeXmm128(e, slot(d), 2);
    return true;
}

/// Like emitFloatToIntCore, but ORs 0x10 into R10 instead of directly writing FPSR,
/// so multi-lane conversions commit FPSR atomically only if every lane succeeds.
fn emitFloatToIntLaneDeferredIxc(e: *Encoder, f: Precision, wide: bool, unsigned: bool, round_imm: ?u8) void {
    toXmm(e, f, 0, .rax);
    const src_xmm: u3 = if (round_imm) |imm8| blk: {
        roundScalar(e, f, 1, 0, imm8);
        break :blk 1;
    } else 0;

    if (!unsigned) {
        cvttfp2si(e, f, .rax, src_xmm, wide);
        e.movImm(.rcx, 1);
        e.shift(1, .rcx, 1, true);
        e.rr(0x39, .rax, .rcx, true);
        e.fallbackJump(4);
    } else {
        cvttfp2si(e, f, .rax, src_xmm, true);
        e.rr(0x85, .rax, .rax, true);
        e.fallbackJump(8);
    }

    testFpsrIxc(e);
    const ixc_already = e.jump(5);
    if (round_imm == null) {
        cvtsi2fp(e, f, 1, .rax, true);
    }
    ucomi(e, f, 0, 1);
    const is_exact = e.jump(4);
    e.aluImm(1, .r10, 0x10, false); // or r10d, 0x10
    e.patch(ixc_already, e.len);
    e.patch(is_exact, e.len);
}

fn commitDeferredIxc(e: *Encoder) void {
    // or dword [r12 + fpsr_offset], r10d  (45 09 94 24 disp32)
    e.bytes(&.{ 0x45, 0x09, 0x94, 0x24 });
    e.dword(@intCast(fpsr_offset));
}

fn emitVectorSqrt(e: *Encoder, d: u5, n: u5, is_double: bool, q: bool) bool {
    guardFpcrReady(e, fpcr_vec_mask);
    testFpsrIxc(e);
    e.fallbackJump(4); // jz: if IXC == 0, fall back once to establish exact IXC

    if (is_double) {
        inline for (0..2) |lane| {
            e.load(.rax, slot(n) + lane * 8, true);
            e.rr(0x89, .rcx, .rax, true);
            e.shift(4, .rcx, 1, true);
            const z = e.jump(4);
            e.rr(0x85, .rax, .rax, true);
            e.fallbackJump(8); // js (negative nonzero)
            require(e, double, .rax, 1, false);
            e.patch(z, e.len);
        }
        loadXmm128(e, 0, slot(n));
        e.bytes(&.{ 0x66, 0x0f, 0x51, 0xc0 }); // sqrtpd xmm0, xmm0
        storeXmm128(e, slot(d), 0);
        return true;
    }

    if (q) loadXmm128(e, 0, slot(n)) else loadXmm64(e, 0, slot(n));
    // Every lane must be ±0.0 OR positive normal (0x00800000 <= raw < 0x7f800000).
    // Check signed raw directly! Positive normal has sign bit 0, so signed > 0x007fffff and < 0x7f800000!
    // Zero has (raw << 1) == 0.
    moveXmm(e, 3, 0);
    e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf3, 1 }); // pslld xmm3, 1
    e.bytes(&.{ 0x66, 0x0f, 0xef, 0xe4 }); // pxor xmm4, xmm4
    e.bytes(&.{ 0x66, 0x0f, 0x76, 0xdc }); // pcmpeqd xmm3, xmm4 (is ±0.0)
    splatDword(e, 4, 0x007f_ffff);
    moveXmm(e, 5, 0);
    e.bytes(&.{ 0x66, 0x0f, 0x66, 0xec }); // pcmpgtd xmm5, xmm4 (raw > 0x007fffff)
    splatDword(e, 4, 0x7f80_0000);
    e.bytes(&.{ 0x66, 0x0f, 0x66, 0xe0 }); // pcmpgtd xmm4, xmm0 (0x7f800000 > raw)
    e.bytes(&.{ 0x66, 0x0f, 0xdb, 0xec }); // pand xmm5, xmm4
    e.bytes(&.{ 0x66, 0x0f, 0xeb, 0xeb }); // por xmm5, xmm3
    movmskps(e, .rax, 5);
    e.aluImm(7, .rax, 0xf, false);
    e.fallbackJump(5); // jne

    e.bytes(&.{ 0x0f, 0x51, 0xc0 }); // sqrtps xmm0, xmm0
    if (!q) movqXmm(e, 0, 0);
    storeXmm128(e, slot(d), 0);
    return true;
}

fn emitVectorFrint(e: *Encoder, d: u5, n: u5, is_double: bool, q: bool, imm8: u8, exact: bool) bool {
    guardFpcrReady(e, fpcr_vec_mask);
    if (q) loadXmm128(e, 0, slot(n)) else loadXmm64(e, 0, slot(n));
    // Reject NaN in any lane.
    moveXmm(e, 2, 0);
    if (is_double) {
        e.bytes(&.{ 0x66, 0x0f, 0xc2, 0xd0, 0x03 }); // cmpunordpd xmm2, xmm0
        movmskpd(e, .rax, 2);
    } else {
        e.bytes(&.{ 0x0f, 0xc2, 0xd0, 0x03 }); // cmpunordps xmm2, xmm0
        movmskps(e, .rax, 2);
    }
    e.rr(0x85, .rax, .rax, false);
    e.fallbackJump(5); // jnz

    roundVec(e, is_double, 1, 0, imm8);
    if (exact) {
        testFpsrIxc(e);
        const ixc_done = e.jump(5);
        moveXmm(e, 2, 1);
        if (is_double) {
            e.bytes(&.{ 0x66, 0x0f, 0xc2, 0xd0, 0x00 }); // cmpeqpd xmm2, xmm0
            movmskpd(e, .rax, 2);
            e.aluImm(7, .rax, 0x3, false);
        } else {
            e.bytes(&.{ 0x0f, 0xc2, 0xd0, 0x00 }); // cmpeqps xmm2, xmm0
            movmskps(e, .rax, 2);
            e.aluImm(7, .rax, 0xf, false);
        }
        const is_exact = e.jump(4);
        setFpsrIxc(e);
        e.patch(ixc_done, e.len);
        e.patch(is_exact, e.len);
    }
    if (!q) movqXmm(e, 1, 1);
    storeXmm128(e, slot(d), 1);
    return true;
}

// ============================================================================
// Group 8: AdvSIMD 3-same FP & Indexed (By-Element) FP
// ============================================================================

fn emitSimdSame(e: *Encoder, op: *const Op, pc: u64) bool {
    const word = op.word;
    const scalar = (word & (1 << 28)) != 0;
    const q = (word & (1 << 30)) != 0;
    const sz = (word & (1 << 22)) != 0;
    const key = word & 0xafa0_fc00;

    const d: u5 = @truncate(word);
    const n: u5 = @truncate(word >> 5);
    const m: u5 = @truncate(word >> 16);

    // Scalar pairwise FADDP: S, Vn.2S / D, Vn.2D (0x7e30d800) and H, Vn.2H (0x5e30d800)
    const pair_key = word & 0xffbf_fc00;
    if (pair_key == 0x7e30_d800) {
        const decoded = vector_isa.decode(word, pc) orelse return false;
        if (decoded.run != op.run) return false;
        return emitScalarFaddp(e, d, n, if (sz) double else single);
    }
    if (pair_key == 0x5e30_d800 and !sz) {
        if (!f16c) return false;
        const decoded = vector_isa.decode(word, pc) orelse return false;
        if (decoded.run != op.run) return false;
        return emitScalarFaddpF16(e, d, n);
    }

    // FP16 3-same arithmetic, extrema, and FRSQRTS (4H / 8H)
    if (!scalar and sz) {
        const half_op: ?VecArithOp = switch (key) {
            0x0e00_1400 => .add,
            0x0e80_1400 => .sub,
            0x2e00_1c00 => .mul,
            0x2e00_3c00 => .div,
            0x0e00_0c00 => .mla,
            0x0e80_0c00 => .mls,
            else => null,
        };
        if (half_op) |vec_op| {
            if (!f16c or ((vec_op == .mla or vec_op == .mls) and !fma)) return false;
            const decoded = vector_isa.decode(word, pc) orelse return false;
            if (decoded.run != op.run) return false;
            return emitVectorF16Arith(e, d, n, m, q, vec_op, null);
        }
        // FP16 FMAXNM/FMINNM/FMAX/FMIN (4H / 8H)
        if (key == 0x0e00_0400 or key == 0x0e80_0400 or key == 0x0e00_3400 or key == 0x0e80_3400) {
            if (!f16c) return false;
            const decoded = vector_isa.decode(word, pc) orelse return false;
            if (decoded.run != op.run) return false;
            return emitVectorF16Extrema(e, d, n, m, q, key == 0x0e00_0400 or key == 0x0e00_3400);
        }
        // FP16 FRSQRTS (4H / 8H)
        if (key == 0x0e80_3c00) {
            if (!f16c or !fma) return false;
            const decoded = vector_isa.decode(word, pc) orelse return false;
            if (decoded.run != op.run) return false;
            return emitVectorF16Rsqrts(e, d, n, m, q);
        }
    }

    // FP32 / FP64 3-same arithmetic, pairwise FADDP, and FRSQRTS
    if (!scalar) {
        const vec_op: ?VecArithOp = switch (key) {
            0x0e20_d400 => .add,
            0x0ea0_d400 => .sub,
            0x2e20_dc00 => .mul,
            0x2e20_fc00 => .div,
            0x0e20_cc00 => .mla,
            0x0ea0_cc00 => .mls,
            else => null,
        };
        if (vec_op) |vop| {
            if ((vop == .mla or vop == .mls) and !fma) return false;
            if (sz and !q) return false;
            const decoded = vector_isa.decode(word, pc) orelse return false;
            if (decoded.run != op.run) return false;
            return emitVectorArith(e, d, n, m, sz, q, vop, null);
        }

        // Vector pairwise FADDP (2S / 4S / 2D)
        if (key == 0x2e20_d400) {
            if (sz and !q) return false;
            const decoded = vector_isa.decode(word, pc) orelse return false;
            if (decoded.run != op.run) return false;
            return emitVectorFaddp(e, d, n, m, sz, q);
        }

        // Vector FRSQRTS (2S / 4S)
        if (key == 0x0ea0_fc00 and !sz) {
            if (!fma) return false;
            const decoded = vector_isa.decode(word, pc) orelse return false;
            if (decoded.run != op.run) return false;
            return emitVectorF32Rsqrts(e, d, n, m, q);
        }

        // Vector FMAX / FMIN / FMAXNM / FMINNM
        if (key == 0x0e20_f400 or key == 0x0ea0_f400 or key == 0x0e20_c400 or key == 0x0ea0_c400) {
            if (sz and !q) return false;
            const decoded = vector_isa.decode(word, pc) orelse return false;
            if (decoded.run != op.run) return false;
            const maximum = key == 0x0e20_f400 or key == 0x0e20_c400;
            return emitVectorExtrema(e, d, n, m, sz, q, maximum);
        }
    }

    // Vector & scalar 3-same comparisons: FCMEQ, FCMGE, FCMGT, FACGE, FACGT
    const cmp_kind: ?VecCmpKind = switch (key) {
        0x0e20_e400 => .eq,
        0x2e20_e400 => .ge,
        0x2ea0_e400 => .gt,
        0x2e20_ec00 => .age,
        0x2ea0_ec00 => .agt,
        else => null,
    };
    if (cmp_kind) |ck| {
        if (scalar and !q) return false;
        if (!scalar and sz and !q) return false;
        const decoded = vector_isa.decode(word, pc) orelse return false;
        if (decoded.run != op.run) return false;
        return emitVectorCompare(e, d, n, m, sz, q, scalar, ck, true);
    }

    return false;
}

fn emitSimdIndexed(e: *Encoder, op: *const Op, pc: u64) bool {
    const word = op.word;
    const decoded = extra_isa.decode(word, pc) orelse return false;
    if (decoded.run != op.run) return false;

    const scalar = (word & (1 << 28)) != 0;
    const q = (word & (1 << 30)) != 0;
    const u = (word & (1 << 29)) != 0;
    const size: u2 = @truncate(word >> 22);
    const opcode: u4 = @truncate(word >> 12);

    const vec_op: VecArithOp = switch (opcode) {
        1 => if (!u) .mla else return false,
        5 => if (!u) .mls else return false,
        9 => if (!u) .mul else return false, // leave FMULX (u=1) to handler
        else => return false,
    };

    const d: u5 = @truncate(word);
    const n: u5 = @truncate(word >> 5);
    const rm_reg: u5 = @truncate(decoded.aux >> 16);
    const elem_idx: u3 = @truncate(decoded.aux >> 8);

    if (size == 0) {
        // FP16 indexed (4H / 8H)
        if (scalar or !f16c or ((vec_op == .mla or vec_op == .mls) and !fma)) return false;
        return emitVectorF16Arith(e, d, n, rm_reg, q, vec_op, elem_idx);
    }

    const is_double = size == 3;
    if (scalar) {
        // Scalar indexed FMUL / FMLA / FMLS (S or D)
        if ((vec_op == .mla or vec_op == .mls) and !fma) return false;
        const f = if (is_double) double else single;
        return emitScalarIndexedArith(e, d, n, rm_reg, elem_idx, f, vec_op);
    }

    if ((vec_op == .mla or vec_op == .mls) and !fma) return false;
    return emitVectorArith(e, d, n, rm_reg, is_double, q, vec_op, elem_idx);
}

fn emitScalarIndexedArith(e: *Encoder, d: u5, n: u5, rm_reg: u5, elem_idx: u3, f: Precision, vec_op: VecArithOp) bool {
    guardFpcrReady(e, fpcr_mask);
    const elem_off = slot(rm_reg) + @as(usize, elem_idx) * (if (f.double) @as(usize, 8) else 4);
    e.load(.rax, slot(n), f.double);
    e.load(.rdx, elem_off, f.double);

    if (vec_op == .mul) {
        require(e, f, .rax, 1, true);
        require(e, f, .rdx, 1, true);
        toXmm(e, f, 0, .rax);
        toXmm(e, f, 1, .rdx);
        moveXmm(e, 3, 0);
        arithmetic(e, f, 0x59, 3, 1);
        fromXmm(e, f, .rcx, 3);
        e.rr(0x89, .r8, .rax, f.double);
        e.shift(4, .r8, 1, f.double);
        const lz = e.jump(4);
        e.rr(0x89, .r8, .rdx, f.double);
        e.shift(4, .r8, 1, f.double);
        const rz = e.jump(4);
        testFpsrIxc(e);
        const need_ixc = e.jump(4);
        require(e, f, .rcx, 2, false);
        const fast_done = e.jump(null);
        e.patch(need_ixc, e.len);
        if (comptime !fma) {
            e.fallback();
        } else {
            require(e, f, .rcx, f.residual, false);
            moveXmm(e, 4, 0);
            fused213(e, f, 0xab, 4, 1, 3);
            inexactIfNonzero(e, f, 4);
        }
        e.patch(lz, e.len);
        e.patch(rz, e.len);
        e.patch(fast_done, e.len);
        storeVregLow64ZeroHigh(e, d, .rcx);
        return true;
    }

    // FMLA / FMLS scalar indexed: acc = V[d], left = V[n] (negated for FMLS), right = V[rm][idx]
    e.load(.rcx, slot(d), f.double);
    if (vec_op == .mls) flipSign(e, f, .rax);
    require(e, f, .rcx, 1, true);
    require(e, f, .rax, 1, true);
    require(e, f, .rdx, 1, true);
    toXmm(e, f, 0, .rax);
    toXmm(e, f, 1, .rdx);
    toXmm(e, f, 2, .rcx);
    moveXmm(e, 5, 0);
    fused213(e, f, 0xa9, 5, 1, 2);
    fromXmm(e, f, .r9, 5);

    e.rr(0x89, .r8, .rax, f.double);
    e.shift(4, .r8, 1, f.double);
    const lz = e.jump(4);
    e.rr(0x89, .r8, .rdx, f.double);
    e.shift(4, .r8, 1, f.double);
    const rz = e.jump(4);

    testFpsrIxc(e);
    const need_ixc = e.jump(4);
    require(e, f, .r9, 2, false);
    const fast_done = e.jump(null);

    e.patch(need_ixc, e.len);
    moveXmm(e, 3, 0);
    arithmetic(e, f, 0x59, 3, 1);
    fromXmm(e, f, .r8, 3);
    require(e, f, .r8, f.residual, false);
    moveXmm(e, 4, 0);
    fused213(e, f, 0xab, 4, 1, 3);
    fromXmm(e, f, .r8, 4);
    e.shift(4, .r8, 1, f.double);
    e.fallbackJump(5);
    require(e, f, .r9, 2, true);
    twoSum(e, f, 2, 3, 5);

    e.patch(lz, e.len);
    e.patch(rz, e.len);
    e.patch(fast_done, e.len);
    // Reload from xmm5 because twoSum clobbers r9!
    fromXmm(e, f, .rcx, 5);
    storeVregLow64ZeroHigh(e, d, .rcx);
    return true;
}

/// Native inline SSE2/FMA vector FADD/FSUB/FMUL/FDIV/FMLA/FMLS (2S, 4S, 2D),
/// supporting both 3-same (`elem_idx == null`) and by-element (`elem_idx != null`).
fn emitVectorArith(
    e: *Encoder,
    d: u5,
    n: u5,
    m: u5,
    is_double: bool,
    q: bool,
    vec_op: VecArithOp,
    elem_idx: ?u3,
) bool {
    guardFpcrReady(e, fpcr_vec_mask);
    // Require FPSR.IXC already set (falls back once on IXC==0 to keep exact IXC semantics).
    testFpsrIxc(e);
    e.fallbackJump(4); // jz

    if (is_double) {
        return emitVectorF64Arith(e, d, n, m, vec_op, elem_idx);
    }

    // Load operands into xmm0 (a), xmm1 (b), xmm2 (acc if mla/mls).
    if (q) loadXmm128(e, 0, slot(n)) else loadXmm64(e, 0, slot(n));
    if (elem_idx) |idx| {
        loadXmm32(e, 1, slot(m) + @as(usize, idx) * 4);
        e.bytes(&.{ 0x0f, 0xc6, 0xc9, 0x00 }); // shufps xmm1, xmm1, 0x00
        if (!q) movqXmm(e, 1, 1);
    } else {
        if (q) loadXmm128(e, 1, slot(m)) else loadXmm64(e, 1, slot(m));
    }
    if (vec_op == .div and !q) {
        // Put 1.0f in upper 2 lanes of divisor xmm1 so 0.0 / 1.0 = 0.0 (avoid 0/0 NaN).
        splatDword(e, 3, 0x3f80_0000);
        e.bytes(&.{ 0x0f, 0xc6, 0xcb, 0x44 }); // shufps xmm1, xmm3, 0x44 -> {b0, b1, 1.0, 1.0}
    }

    // Validate inputs: a is ordinary (+ Inf for mul); b is ordinary (or normal nonzero for div, + Inf for mul); acc is ordinary.
    emitCheckVecF32RangeEx(e, 0, 0x0080_0000, true, vec_op == .mul);
    emitCheckVecF32RangeEx(e, 1, 0x0080_0000, vec_op != .div, vec_op == .mul);
    if (vec_op == .mla or vec_op == .mls) {
        if (q) loadXmm128(e, 2, slot(d)) else loadXmm64(e, 2, slot(d));
        emitCheckVecF32Range(e, 2, 0x0080_0000, true);
    }

    // Execute native vector operation -> result in xmm2.
    switch (vec_op) {
        .add => {
            moveXmm(e, 2, 0);
            e.bytes(&.{ 0x0f, 0x58, 0xd1 }); // addps xmm2, xmm1
        },
        .sub => {
            moveXmm(e, 2, 0);
            e.bytes(&.{ 0x0f, 0x5c, 0xd1 }); // subps xmm2, xmm1
        },
        .mul => {
            moveXmm(e, 2, 0);
            e.bytes(&.{ 0x0f, 0x59, 0xd1 }); // mulps xmm2, xmm1
        },
        .div => {
            moveXmm(e, 2, 0);
            e.bytes(&.{ 0x0f, 0x5e, 0xd1 }); // divps xmm2, xmm1
        },
        .mla => {
            vfmadd231Vec(e, false, 2, 0, 1); // xmm2 = xmm0 * xmm1 + xmm2
        },
        .mls => {
            // Negate xmm0 (safe since AH == 0).
            e.bytes(&.{ 0x66, 0x0f, 0x76, 0xdb }); // pcmpeqd xmm3, xmm3
            e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf3, 31 }); // pslld xmm3, 31
            e.bytes(&.{ 0x0f, 0x57, 0xc3 }); // xorps xmm0, xmm3
            vfmadd231Vec(e, false, 2, 0, 1);
        },
    }

    // Validate output xmm2: exp in [2, 254], OR exact 0.0 when no underflow is possible.
    emitCheckVecF32Output(e, vec_op);

    if (!q) movqXmm(e, 2, 2);
    storeXmm128(e, slot(d), 2);
    return true;
}

fn emitVectorF64Arith(
    e: *Encoder,
    d: u5,
    n: u5,
    m: u5,
    vec_op: VecArithOp,
    elem_idx: ?u3,
) bool {
    // Validate input lanes in GPRs (only 2 lanes -> tiny & baseline SSE2!).
    inline for (0..2) |lane| {
        e.load(.rax, slot(n) + lane * 8, true);
        require(e, double, .rax, 1, true);
    }
    if (elem_idx) |idx| {
        e.load(.rax, slot(m) + @as(usize, idx) * 8, true);
        require(e, double, .rax, 1, vec_op != .div);
    } else {
        inline for (0..2) |lane| {
            e.load(.rax, slot(m) + lane * 8, true);
            require(e, double, .rax, 1, vec_op != .div);
        }
    }
    if (vec_op == .mla or vec_op == .mls) {
        inline for (0..2) |lane| {
            e.load(.rax, slot(d) + lane * 8, true);
            require(e, double, .rax, 1, true);
        }
    }

    loadXmm128(e, 0, slot(n));
    if (elem_idx) |idx| {
        loadXmm64(e, 1, slot(m) + @as(usize, idx) * 8);
        e.bytes(&.{ 0x66, 0x0f, 0x14, 0xc9 }); // unpcklpd xmm1, xmm1
    } else {
        loadXmm128(e, 1, slot(m));
    }
    if (vec_op == .mla or vec_op == .mls) {
        loadXmm128(e, 2, slot(d));
    }

    switch (vec_op) {
        .add => {
            moveXmm(e, 2, 0);
            e.bytes(&.{ 0x66, 0x0f, 0x58, 0xd1 }); // addpd xmm2, xmm1
        },
        .sub => {
            moveXmm(e, 2, 0);
            e.bytes(&.{ 0x66, 0x0f, 0x5c, 0xd1 }); // subpd xmm2, xmm1
        },
        .mul => {
            moveXmm(e, 2, 0);
            e.bytes(&.{ 0x66, 0x0f, 0x59, 0xd1 }); // mulpd xmm2, xmm1
        },
        .div => {
            moveXmm(e, 2, 0);
            e.bytes(&.{ 0x66, 0x0f, 0x5e, 0xd1 }); // divpd xmm2, xmm1
        },
        .mla => vfmadd231Vec(e, true, 2, 0, 1),
        .mls => {
            e.bytes(&.{ 0x66, 0x0f, 0x76, 0xdb }); // pcmpeqd xmm3, xmm3
            e.bytes(&.{ 0x66, 0x0f, 0x73, 0xf3, 63 }); // psllq xmm3, 63
            e.bytes(&.{ 0x66, 0x0f, 0x57, 0xc3 }); // xorpd xmm0, xmm3
            vfmadd231Vec(e, true, 2, 0, 1);
        },
    }

    // Validate both output double lanes (extract via movq + unpckhpd).
    inline for (0..2) |lane| {
        if (lane == 0) {
            fromXmm(e, double, .rcx, 2);
        } else {
            moveXmm(e, 3, 2);
            e.bytes(&.{ 0x66, 0x0f, 0x15, 0xdb }); // unpckhpd xmm3, xmm3
            fromXmm(e, double, .rcx, 3);
        }
        switch (vec_op) {
            .add, .sub => require(e, double, .rcx, 2, true),
            .div => {
                e.rr(0x89, .r8, .rcx, true);
                e.shift(4, .r8, 1, true);
                const not_z = e.jump(5);
                e.load(.r8, slot(n) + lane * 8, true);
                e.shift(4, .r8, 1, true);
                e.fallbackJump(5); // jnz: nonzero/normal underflowed to 0!
                const z_ok = e.jump(null);
                e.patch(not_z, e.len);
                require(e, double, .rcx, 2, false);
                e.patch(z_ok, e.len);
            },
            .mul, .mla, .mls => {
                e.rr(0x89, .r8, .rcx, true);
                e.shift(4, .r8, 1, true);
                const not_z = e.jump(5);
                e.load(.r8, slot(n) + lane * 8, true);
                e.shift(4, .r8, 1, true);
                const a_z = e.jump(4);
                const b_off = slot(m) + (if (elem_idx) |idx| @as(usize, idx) * 8 else lane * 8);
                e.load(.r8, b_off, true);
                e.shift(4, .r8, 1, true);
                e.fallbackJump(5); // jnz: both nonzero -> underflow/cancellation
                const b_z = e.jump(null);
                e.patch(not_z, e.len);
                require(e, double, .rcx, 2, false);
                e.patch(a_z, e.len);
                e.patch(b_z, e.len);
            },
        }
    }

    storeXmm128(e, slot(d), 2);
    return true;
}

/// Native F16C+SSE2/FMA FP16 vector FADD/FSUB/FMUL/FDIV/FMLA/FMLS (4H / 8H),
/// supporting both 3-same (`elem_idx == null`) and by-element (`elem_idx != null`).
fn emitVectorF16Arith(
    e: *Encoder,
    d: u5,
    n: u5,
    m: u5,
    q: bool,
    vec_op: VecArithOp,
    elem_idx: ?u3,
) bool {
    guardFpcrReady(e, fpcr_half_vec_mask);
    testFpsrIxc(e);
    e.fallbackJump(4); // jz: fall back once when IXC == 0

    // Low 4H half -> xmm3
    emitVectorF16Half(e, d, n, m, 0, vec_op, elem_idx);
    if (!q) {
        movqXmm(e, 3, 3);
        storeXmm128(e, slot(d), 3);
        return true;
    }

    // Save low 4H half in r11 while computing & validating high 4H half!
    fromXmm(e, double, .r11, 3);
    emitVectorF16Half(e, d, n, m, 8, vec_op, elem_idx);
    // Both halves passed all guards — commit both atomically!
    e.store(slot(d), .r11, true);
    storeXmm64(e, slot(d) + 8, 3);
    return true;
}

/// Computes 4 lanes of FP16 at byte offset `half_off` (0 or 8) into low 64 bits of XMM3.
fn emitVectorF16Half(
    e: *Encoder,
    d: u5,
    n: u5,
    m: u5,
    half_off: usize,
    vec_op: VecArithOp,
    elem_idx: ?u3,
) void {
    loadXmm64(e, 0, slot(n) + half_off);
    vcvtph2ps(e, 0, 0);
    if (elem_idx) |idx| {
        loadU16(e, .rax, slot(m) + @as(usize, idx) * 2);
        toXmm(e, single, 1, .rax);
        vcvtph2ps(e, 1, 1);
        e.bytes(&.{ 0x0f, 0xc6, 0xc9, 0x00 }); // shufps xmm1, xmm1, 0x00
    } else {
        loadXmm64(e, 1, slot(m) + half_off);
        vcvtph2ps(e, 1, 1);
    }

    // Validate inputs are finite (no Inf/NaN; FP16 subnormals widened to f32 are exact normals!).
    // For FMUL, also accept ±Inf inputs (exact ±Inf*nonzero/±Inf handled natively without slow path).
    if (vec_op == .mul) {
        emitCheckVecF32NotNaN(e, 0);
        emitCheckVecF32NotNaN(e, 1);
    } else {
        emitCheckVecF32Finite(e, 0);
        emitCheckVecF32Finite(e, 1);
    }
    if (vec_op == .div) {
        // Reject b == 0 (DZC/IOC)
        moveXmm(e, 3, 1);
        e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf3, 1 }); // pslld xmm3, 1
        e.bytes(&.{ 0x66, 0x0f, 0xef, 0xe4 }); // pxor xmm4, xmm4
        e.bytes(&.{ 0x66, 0x0f, 0x76, 0xdc }); // pcmpeqd xmm3, xmm4
        movmskps(e, .rax, 3);
        e.rr(0x85, .rax, .rax, false);
        e.fallbackJump(5); // jnz
    }
    if (vec_op == .mla or vec_op == .mls) {
        loadXmm64(e, 2, slot(d) + half_off);
        vcvtph2ps(e, 2, 2);
        emitCheckVecF32Finite(e, 2);
    }

    switch (vec_op) {
        .add => {
            moveXmm(e, 2, 0);
            e.bytes(&.{ 0x0f, 0x58, 0xd1 });
        },
        .sub => {
            moveXmm(e, 2, 0);
            e.bytes(&.{ 0x0f, 0x5c, 0xd1 });
        },
        .mul => {
            moveXmm(e, 2, 0);
            e.bytes(&.{ 0x0f, 0x59, 0xd1 });
        },
        .div => {
            moveXmm(e, 2, 0);
            e.bytes(&.{ 0x0f, 0x5e, 0xd1 });
        },
        .mla => vfmadd231Vec(e, false, 2, 0, 1),
        .mls => {
            e.bytes(&.{ 0x66, 0x0f, 0x76, 0xdb });
            e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf3, 31 });
            e.bytes(&.{ 0x0f, 0x57, 0xc3 }); // xorps xmm0, xmm3
            vfmadd231Vec(e, false, 2, 0, 1);
        },
    }

    // For FMLA/FMLS: reject exact FP16 midpoints ((f32 & 0x1fff) == 0x1000) to guarantee zero double-rounding!
    if (vec_op == .mla or vec_op == .mls) {
        moveXmm(e, 3, 2);
        splatDword(e, 4, 0x1fff);
        e.bytes(&.{ 0x66, 0x0f, 0xdb, 0xdc }); // pand xmm3, xmm4
        splatDword(e, 4, 0x1000);
        e.bytes(&.{ 0x66, 0x0f, 0x76, 0xdc }); // pcmpeqd xmm3, xmm4
        movmskps(e, .rax, 3);
        e.rr(0x85, .rax, .rax, false);
        e.fallbackJump(5); // jnz
    }

    // Narrow to 4x FP16 in xmm3, widen back to xmm4 for exact output validation.
    vcvtps2ph(e, 3, 2);
    vcvtph2ps(e, 4, 3);

    // Output must be normal FP16 (exp in [2, 30]) OR exact zero (no underflow!).
    // Compute normal_fp16 mask in xmm5 from xmm4.
    e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf4, 1 }); // pslld xmm4, 1
    e.bytes(&.{ 0x66, 0x0f, 0x72, 0xd4, 1 }); // psrld xmm4, 1 -> mag_out in xmm4
    moveXmm(e, 2, 4);
    splatDword(e, 5, 0x3900_0000 +% 0x8000_0000);
    e.bytes(&.{ 0x66, 0x0f, 0xfa, 0xd5 }); // psubd xmm2, xmm5
    splatDword(e, 5, (0x477f_f000 - 0x3900_0000) ^ 0x8000_0000);
    e.bytes(&.{ 0x66, 0x0f, 0x66, 0xea }); // pcmpgtd xmm5, xmm2 (in [0x39000000, 0x477fe000])

    // Zero output mask in xmm2: (mag_out == 0)
    e.bytes(&.{ 0x66, 0x0f, 0xef, 0xd2 }); // pxor xmm2, xmm2
    e.bytes(&.{ 0x66, 0x0f, 0x76, 0xd4 }); // pcmpeqd xmm2, xmm4
    switch (vec_op) {
        .add, .sub => {
            // Exact cancellation to 0 is allowed ONLY if FP32 pre-narrow result was actually 0?
            // Wait: two finite FP16 values with exp >= -24 can sum to a tiny nonzero value < 2^-14
            // that rounds to 0? No, minimum FP16 subnormal is 2^-24, and two multiples of 2^-24
            // either cancel to exact 0 OR differ by >= 2^-24 (which narrows to a nonzero FP16 subnormal,
            // NEVER to 0.0!). Thus mag_out == 0 for FP16 add/sub is ALWAYS exact zero!
            e.bytes(&.{ 0x66, 0x0f, 0xeb, 0xea }); // por xmm5, xmm2
        },
        .div => {
            // 0 only allowed if a (xmm0) == 0.
            e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf0, 1 }); // pslld xmm0, 1
            e.bytes(&.{ 0x66, 0x0f, 0xef, 0xe4 }); // pxor xmm4, xmm4
            e.bytes(&.{ 0x66, 0x0f, 0x76, 0xc4 }); // pcmpeqd xmm0, xmm4
            e.bytes(&.{ 0x66, 0x0f, 0xdb, 0xd0 }); // pand xmm2, xmm0
            e.bytes(&.{ 0x66, 0x0f, 0xeb, 0xea }); // por xmm5, xmm2
        },
        .mul => {
            // 0 only allowed if a == 0 or b == 0; ±Inf only allowed if a == ±Inf or b == ±Inf.
            // xmm3 holds the narrowed 4x FP16 result and must be preserved!
            // xmm4 holds mag_out, xmm5 holds valid_normal_fp16, xmm2 holds (mag_out == 0).
            e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf0, 1 }); // pslld xmm0, 1
            e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf1, 1 }); // pslld xmm1, 1
            // Check valid_inf_out = (mag_out == 0x7f800000) & ((a<<1 == 0xff000000) | (b<<1 == 0xff000000))
            // Use xmm4 (mag_out) before overwriting: xmm2 = valid_zero_out first, combine into xmm5!
            // First check valid_inf_out into xmm5 via xmm4:
            // Actually xmm2 has (mag_out == 0) already! Let's check valid_zero_out using xmm0/xmm1 carefully:
            // Preserve xmm0/xmm1? No, check inf FIRST using xmm4, store into xmm5!
            // Wait: xmm4 is mag_out. Keep xmm2 = (mag_out == 0).
            // Step A: valid_inf_out using xmm0/xmm1 non-destructively? We don't have a spare xmm except xmm4!
            // Wait: a<<1 == 0xff000000 is true iff (a<<1) == 0xff000000. We can test zero on xmm4 later?
            // No, test zero FIRST into xmm2? That destroys xmm0/xmm1.
            // Trick: compute (mag_out == 0x7f800000) into xmm4, test inf? Still needs 2 regs.
            // Better trick: in SSE2, `a == ±Inf || b == ±Inf` <=> `max_u32(a<<1, b<<1) == 0xff000000` (since neither is NaN, max_u32 <= 0xff000000, AND for signed i32 after flipping sign bit `pxor 0x80000000`, `a==0xff000000 || b==0xff000000` <=> `(a | b)`? NO, `0x7f000000 | 0x80000000`!).
            // Simplest: save low 4-bit mask of valid_normal_fp16 in r8d, then xmm5 is FREE!
            movmskps(e, .r8, 5); // r8d = valid_normal_fp16 mask (4 bits)
            movmskps(e, .r9, 2); // r9d = (mag_out == 0) mask (4 bits)
            // valid_inf_out: xmm4 == 0x7f800000 & (xmm0 == 0xff000000 | xmm1 == 0xff000000)
            splatDword(e, 5, 0x7f80_0000);
            e.bytes(&.{ 0x66, 0x0f, 0x76, 0xe5 }); // pcmpeqd xmm4, xmm5 (out is Inf)
            splatDword(e, 5, 0xff00_0000);
            moveXmm(e, 2, 0);
            e.bytes(&.{ 0x66, 0x0f, 0x76, 0xd5 }); // pcmpeqd xmm2, xmm5 (a is Inf)
            e.bytes(&.{ 0x66, 0x0f, 0x76, 0xe9 }); // pcmpeqd xmm5, xmm1 (b is Inf)
            e.bytes(&.{ 0x66, 0x0f, 0xeb, 0xd5 }); // por xmm2, xmm5 (any_inf)
            e.bytes(&.{ 0x66, 0x0f, 0xdb, 0xe2 }); // pand xmm4, xmm2 (valid_inf_out)
            movmskps(e, .rax, 4);
            e.rr(0x09, .r8, .rax, false); // r8d |= valid_inf_out
            // valid_zero_out: r9d & movmskps((a<<1 == 0) | (b<<1 == 0))
            e.bytes(&.{ 0x66, 0x0f, 0xef, 0xed }); // pxor xmm5, xmm5
            e.bytes(&.{ 0x66, 0x0f, 0x76, 0xc5 }); // pcmpeqd xmm0, xmm5
            e.bytes(&.{ 0x66, 0x0f, 0x76, 0xcd }); // pcmpeqd xmm1, xmm5
            e.bytes(&.{ 0x66, 0x0f, 0xeb, 0xc1 }); // por xmm0, xmm1
            movmskps(e, .rax, 0);
            e.rr(0x21, .rax, .r9, false); // valid_zero_out
            e.rr(0x09, .rax, .r8, false); // valid_normal | valid_inf | valid_zero
            e.aluImm(7, .rax, 0xf, false);
            e.fallbackJump(5); // jne
            return;
        },
        .mla, .mls => {
            // 0 only allowed if a (xmm0) == 0 or b (xmm1) == 0.
            e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf0, 1 }); // pslld xmm0, 1
            e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf1, 1 }); // pslld xmm1, 1
            e.bytes(&.{ 0x66, 0x0f, 0xef, 0xe4 }); // pxor xmm4, xmm4
            e.bytes(&.{ 0x66, 0x0f, 0x76, 0xc4 }); // pcmpeqd xmm0, xmm4
            e.bytes(&.{ 0x66, 0x0f, 0x76, 0xcc }); // pcmpeqd xmm1, xmm4
            e.bytes(&.{ 0x66, 0x0f, 0xeb, 0xc1 }); // por xmm0, xmm1
            e.bytes(&.{ 0x66, 0x0f, 0xdb, 0xd0 }); // pand xmm2, xmm0
            e.bytes(&.{ 0x66, 0x0f, 0xeb, 0xea }); // por xmm5, xmm2
        },
    }
    movmskps(e, .rax, 5);
    e.aluImm(7, .rax, 0xf, false);
    e.fallbackJump(5); // jne
}

fn emitVectorExtrema(e: *Encoder, d: u5, n: u5, m: u5, is_double: bool, q: bool, maximum: bool) bool {
    guardFpcrReady(e, fpcr_vec_mask);
    if (q) {
        loadXmm128(e, 0, slot(n));
        loadXmm128(e, 1, slot(m));
    } else {
        loadXmm64(e, 0, slot(n));
        loadXmm64(e, 1, slot(m));
    }

    // Reject if any lane of either operand is NaN.
    moveXmm(e, 2, 0);
    if (is_double) {
        e.bytes(&.{ 0x66, 0x0f, 0xc2, 0xd1, 0x03 }); // cmpunordpd xmm2, xmm1
        movmskpd(e, .rax, 2);
    } else {
        e.bytes(&.{ 0x0f, 0xc2, 0xd1, 0x03 }); // cmpunordps xmm2, xmm1
        movmskps(e, .rax, 2);
    }
    e.rr(0x85, .rax, .rax, false);
    e.fallbackJump(5); // jnz

    // IEEE ±0.0 tie-break: FMAX = max(a,b) & max(b,a); FMIN = min(a,b) | min(b,a).
    const op_byte: u8 = if (maximum) 0x5f else 0x5d; // max / min
    const combine_byte: u8 = if (maximum) 0x54 else 0x56; // and / or
    moveXmm(e, 2, 0);
    moveXmm(e, 3, 1);
    if (is_double) {
        e.bytes(&.{ 0x66, 0x0f, op_byte, 0xd1 }); // maxpd/minpd xmm2, xmm1
        e.bytes(&.{ 0x66, 0x0f, op_byte, 0xd8 }); // maxpd/minpd xmm3, xmm0
        e.bytes(&.{ 0x66, 0x0f, combine_byte, 0xd3 }); // andpd/orpd xmm2, xmm3
    } else {
        e.bytes(&.{ 0x0f, op_byte, 0xd1 }); // maxps/minps xmm2, xmm1
        e.bytes(&.{ 0x0f, op_byte, 0xd8 }); // maxps/minps xmm3, xmm0
        e.bytes(&.{ 0x0f, combine_byte, 0xd3 }); // andps/orps xmm2, xmm3
    }
    if (!q) movqXmm(e, 2, 2);
    storeXmm128(e, slot(d), 2);
    return true;
}

fn emitVectorCompare(
    e: *Encoder,
    d: u5,
    n: u5,
    m_opt: ?u5,
    is_double: bool,
    q: bool,
    scalar: bool,
    kind: VecCmpKind,
    check_nep_on_scalar: bool,
) bool {
    guardFpcrReady(e, if (scalar and check_nep_on_scalar) fpcr_cmp_nep_mask else fpcr_cmp_mask);

    if (scalar) {
        if (is_double) loadXmm64(e, 0, slot(n)) else loadXmm32(e, 0, slot(n));
        if (m_opt) |m| {
            if (is_double) loadXmm64(e, 1, slot(m)) else loadXmm32(e, 1, slot(m));
        } else {
            e.bytes(&.{ 0x0f, 0x57, 0xc9 }); // xorps xmm1, xmm1
        }
    } else {
        if (q) loadXmm128(e, 0, slot(n)) else loadXmm64(e, 0, slot(n));
        if (m_opt) |m| {
            if (q) loadXmm128(e, 1, slot(m)) else loadXmm64(e, 1, slot(m));
        } else {
            e.bytes(&.{ 0x0f, 0x57, 0xc9 }); // xorps xmm1, xmm1
        }
    }

    // FACGE / FACGT: clear sign bits of both operands (preserves NaNness).
    if (kind == .age or kind == .agt) {
        if (is_double) {
            e.bytes(&.{ 0x66, 0x0f, 0x73, 0xf0, 1, 0x66, 0x0f, 0x73, 0xd0, 1 });
            e.bytes(&.{ 0x66, 0x0f, 0x73, 0xf1, 1, 0x66, 0x0f, 0x73, 0xd1, 1 });
        } else {
            e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf0, 1, 0x66, 0x0f, 0x72, 0xd0, 1 });
            e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf1, 1, 0x66, 0x0f, 0x72, 0xd1, 1 });
        }
    }

    // Reject if any active lane is NaN (exact IOC for signaling vs quiet compares).
    moveXmm(e, 2, 0);
    if (is_double) {
        e.bytes(&.{ 0x66, 0x0f, 0xc2, 0xd1, 0x03 }); // cmpunordpd xmm2, xmm1
        movmskpd(e, .rax, 2);
    } else {
        e.bytes(&.{ 0x0f, 0xc2, 0xd1, 0x03 }); // cmpunordps xmm2, xmm1
        movmskps(e, .rax, 2);
    }
    e.rr(0x85, .rax, .rax, false);
    e.fallbackJump(5); // jnz

    // Execute comparison. Result lands in res_xmm.
    const res_xmm: u3 = switch (kind) {
        .eq => blk: {
            cmpVec(e, is_double, 0, 1, 0); // xmm0 == xmm1
            break :blk 0;
        },
        .lt => blk: {
            cmpVec(e, is_double, 0, 1, 1); // xmm0 < xmm1
            break :blk 0;
        },
        .le => blk: {
            cmpVec(e, is_double, 0, 1, 2); // xmm0 <= xmm1
            break :blk 0;
        },
        .gt, .agt => blk: {
            cmpVec(e, is_double, 1, 0, 1); // xmm1 < xmm0 (i.e. a > b)
            break :blk 1;
        },
        .ge, .age => blk: {
            cmpVec(e, is_double, 1, 0, 2); // xmm1 <= xmm0 (i.e. a >= b)
            break :blk 1;
        },
    };

    if (scalar) {
        fromXmm(e, if (is_double) double else single, .rax, res_xmm);
        storeVregLow64ZeroHigh(e, d, .rax);
    } else {
        if (!q) movqXmm(e, res_xmm, res_xmm);
        storeXmm128(e, slot(d), res_xmm);
    }
    return true;
}

// ============================================================================
// Validation & Condition Helpers
// ============================================================================

/// Validates that all 4 f32 lanes in `src_xmm` have magnitude in [low_mag, 0x7f800000)
/// (or == 0 if `allow_zero`, or == 0x7f800000 if `allow_inf`). Clobbers XMM3, XMM4, XMM5, RAX, R10.
fn emitCheckVecF32Range(e: *Encoder, src_xmm: u3, low_mag: u32, allow_zero: bool) void {
    emitCheckVecF32RangeEx(e, src_xmm, low_mag, allow_zero, false);
}

fn emitCheckVecF32RangeEx(e: *Encoder, src_xmm: u3, low_mag: u32, allow_zero: bool, allow_inf: bool) void {
    moveXmm(e, 3, src_xmm);
    e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf3, 1 }); // pslld xmm3, 1
    e.bytes(&.{ 0x66, 0x0f, 0x72, 0xd3, 1 }); // psrld xmm3, 1 -> mag in xmm3
    moveXmm(e, 4, 3);
    splatDword(e, 5, low_mag +% 0x8000_0000);
    e.bytes(&.{ 0x66, 0x0f, 0xfa, 0xe5 }); // psubd xmm4, xmm5
    const hi_bound: u32 = if (allow_inf) 0x7f80_0001 else 0x7f80_0000;
    splatDword(e, 5, (hi_bound - low_mag) ^ 0x8000_0000);
    e.bytes(&.{ 0x66, 0x0f, 0x66, 0xec }); // pcmpgtd xmm5, xmm4
    if (allow_zero) {
        e.bytes(&.{ 0x66, 0x0f, 0xef, 0xe4 }); // pxor xmm4, xmm4
        e.bytes(&.{ 0x66, 0x0f, 0x76, 0xe3 }); // pcmpeqd xmm4, xmm3
        e.bytes(&.{ 0x66, 0x0f, 0xeb, 0xec }); // por xmm5, xmm4
    }
    movmskps(e, .rax, 5);
    e.aluImm(7, .rax, 0xf, false);
    e.fallbackJump(5); // jne
}

/// Validates that all 4 f32 lanes in `src_xmm` are NOT NaN (mag <= 0x7f800000).
/// Clobbers XMM3, XMM5, RAX, R10.
fn emitCheckVecF32NotNaN(e: *Encoder, src_xmm: u3) void {
    moveXmm(e, 3, src_xmm);
    e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf3, 1 }); // pslld xmm3, 1
    e.bytes(&.{ 0x66, 0x0f, 0x72, 0xd3, 1 }); // psrld xmm3, 1 -> mag
    splatDword(e, 5, 0x7f80_0001);
    e.bytes(&.{ 0x66, 0x0f, 0x66, 0xeb }); // pcmpgtd xmm5, xmm3 (0x7f800001 > mag)
    movmskps(e, .rax, 5);
    e.aluImm(7, .rax, 0xf, false);
    e.fallbackJump(5); // jne
}

/// Validates that all 4 f32 lanes in `src_xmm` are finite (mag < 0x7f800000).
/// Clobbers XMM3, XMM5, RAX, R10.
fn emitCheckVecF32Finite(e: *Encoder, src_xmm: u3) void {
    moveXmm(e, 3, src_xmm);
    e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf3, 1 }); // pslld xmm3, 1
    e.bytes(&.{ 0x66, 0x0f, 0x72, 0xd3, 1 }); // psrld xmm3, 1 -> mag
    splatDword(e, 5, 0x7f80_0000);
    e.bytes(&.{ 0x66, 0x0f, 0x66, 0xeb }); // pcmpgtd xmm5, xmm3 (0x7f800000 > mag)
    movmskps(e, .rax, 5);
    e.aluImm(7, .rax, 0xf, false);
    e.fallbackJump(5); // jne
}

/// Validates that all 4 lanes in `widened_xmm` have mag in [0x39000000, 0x477fe000]
/// (FP16 exp in [2, 30]) OR (if `allow_zero_input`, `orig_xmm` lane is ±0.0).
/// Clobbers XMM3, XMM4, XMM5, RAX, R10.
fn emitCheckF16RangeAndZero(e: *Encoder, widened_xmm: u3, orig_xmm: u3, allow_zero_input: bool) void {
    moveXmm(e, 3, widened_xmm);
    e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf3, 1 }); // pslld xmm3, 1
    e.bytes(&.{ 0x66, 0x0f, 0x72, 0xd3, 1 }); // psrld xmm3, 1 -> mag_out
    splatDword(e, 5, 0x3900_0000 +% 0x8000_0000);
    e.bytes(&.{ 0x66, 0x0f, 0xfa, 0xdd }); // psubd xmm3, xmm5
    splatDword(e, 5, (0x477f_f000 - 0x3900_0000) ^ 0x8000_0000);
    e.bytes(&.{ 0x66, 0x0f, 0x66, 0xeb }); // pcmpgtd xmm5, xmm3
    if (allow_zero_input) {
        moveXmm(e, 4, orig_xmm);
        e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf4, 1 }); // pslld xmm4, 1
        e.bytes(&.{ 0x66, 0x0f, 0xef, 0xdb }); // pxor xmm3, xmm3
        e.bytes(&.{ 0x66, 0x0f, 0x76, 0xe3 }); // pcmpeqd xmm4, xmm3
        e.bytes(&.{ 0x66, 0x0f, 0xeb, 0xec }); // por xmm5, xmm4
    }
    movmskps(e, .rax, 5);
    e.aluImm(7, .rax, 0xf, false);
    e.fallbackJump(5); // jne
}

/// Validates vector f32 output in XMM2 (with inputs still in XMM0, XMM1):
/// every lane must have exp in [2, 254], or be ±0.0 when underflow is impossible.
/// Clobbers XMM0, XMM1, XMM3, XMM4, XMM5, RAX, R10. Preserves XMM2.
fn emitCheckVecF32Output(e: *Encoder, vec_op: VecArithOp) void {
    moveXmm(e, 3, 2);
    e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf3, 1 }); // pslld xmm3, 1
    e.bytes(&.{ 0x66, 0x0f, 0x72, 0xd3, 1 }); // psrld xmm3, 1 -> mag(res) in xmm3
    moveXmm(e, 4, 3);
    splatDword(e, 5, 0x0100_0000 +% 0x8000_0000);
    e.bytes(&.{ 0x66, 0x0f, 0xfa, 0xe5 }); // psubd xmm4, xmm5
    splatDword(e, 5, (0x7f80_0000 - 0x0100_0000) ^ 0x8000_0000);
    e.bytes(&.{ 0x66, 0x0f, 0x66, 0xec }); // pcmpgtd xmm5, xmm4 (exp >= 2 and finite)

    // xmm4 = (mag(res) == 0)
    e.bytes(&.{ 0x66, 0x0f, 0xef, 0xe4 }); // pxor xmm4, xmm4
    e.bytes(&.{ 0x66, 0x0f, 0x76, 0xe3 }); // pcmpeqd xmm4, xmm3

    switch (vec_op) {
        .add, .sub => {
            e.bytes(&.{ 0x66, 0x0f, 0xeb, 0xec }); // por xmm5, xmm4
        },
        .div => {
            e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf0, 1 }); // pslld xmm0, 1
            e.bytes(&.{ 0x66, 0x0f, 0xef, 0xdb }); // pxor xmm3, xmm3
            e.bytes(&.{ 0x66, 0x0f, 0x76, 0xc3 }); // pcmpeqd xmm0, xmm3
            e.bytes(&.{ 0x66, 0x0f, 0xdb, 0xe0 }); // pand xmm4, xmm0
            e.bytes(&.{ 0x66, 0x0f, 0xeb, 0xec }); // por xmm5, xmm4
        },
        .mul => {
            // Allow normal output, exact 0.0 (when a==0 || b==0), or exact ±Inf (when a==±Inf || b==±Inf).
            movmskps(e, .r8, 5); // r8d = valid_normal
            movmskps(e, .r9, 4); // r9d = (mag(res) == 0)
            e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf0, 1 }); // pslld xmm0, 1
            e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf1, 1 }); // pslld xmm1, 1
            // valid_inf_out: (mag(res) == 0x7f800000) & ((a<<1 == 0xff000000) | (b<<1 == 0xff000000))
            splatDword(e, 5, 0x7f80_0000);
            e.bytes(&.{ 0x66, 0x0f, 0x76, 0xdd }); // pcmpeqd xmm3, xmm5 (res is Inf)
            splatDword(e, 5, 0xff00_0000);
            moveXmm(e, 4, 0);
            e.bytes(&.{ 0x66, 0x0f, 0x76, 0xe5 }); // pcmpeqd xmm4, xmm5 (a is Inf)
            e.bytes(&.{ 0x66, 0x0f, 0x76, 0xe9 }); // pcmpeqd xmm5, xmm1 (b is Inf) -> wait: reg=5, rm=1 is 0xe9!
            e.bytes(&.{ 0x66, 0x0f, 0xeb, 0xe5 }); // por xmm4, xmm5 (any_inf)
            e.bytes(&.{ 0x66, 0x0f, 0xdb, 0xdc }); // pand xmm3, xmm4 (valid_inf_out)
            movmskps(e, .rax, 3);
            e.rr(0x09, .r8, .rax, false);
            // valid_zero_out: r9d & movmskps((a<<1 == 0) | (b<<1 == 0))
            e.bytes(&.{ 0x66, 0x0f, 0xef, 0xed }); // pxor xmm5, xmm5
            e.bytes(&.{ 0x66, 0x0f, 0x76, 0xc5 }); // pcmpeqd xmm0, xmm5
            e.bytes(&.{ 0x66, 0x0f, 0x76, 0xcd }); // pcmpeqd xmm1, xmm5
            e.bytes(&.{ 0x66, 0x0f, 0xeb, 0xc1 }); // por xmm0, xmm1
            movmskps(e, .rax, 0);
            e.rr(0x21, .rax, .r9, false);
            e.rr(0x09, .rax, .r8, false);
            e.aluImm(7, .rax, 0xf, false);
            e.fallbackJump(5); // jne
            return;
        },
        .mla, .mls => {
            e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf0, 1 }); // pslld xmm0, 1
            e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf1, 1 }); // pslld xmm1, 1
            e.bytes(&.{ 0x66, 0x0f, 0xef, 0xdb }); // pxor xmm3, xmm3
            e.bytes(&.{ 0x66, 0x0f, 0x76, 0xc3 }); // pcmpeqd xmm0, xmm3
            e.bytes(&.{ 0x66, 0x0f, 0x76, 0xcb }); // pcmpeqd xmm1, xmm3
            e.bytes(&.{ 0x66, 0x0f, 0xeb, 0xc1 }); // por xmm0, xmm1
            e.bytes(&.{ 0x66, 0x0f, 0xdb, 0xe0 }); // pand xmm4, xmm0
            e.bytes(&.{ 0x66, 0x0f, 0xeb, 0xec }); // por xmm5, xmm4
        },
    }
    movmskps(e, .rax, 5);
    e.aluImm(7, .rax, 0xf, false);
    e.fallbackJump(5); // jne
}

/// Compute ARM64 ConditionHolds(cond) into EDX (0 or 1), reading Machine.regs.nzcv.
/// Preserves RAX and R9. Clobbers RCX, RDX, R10.
fn evalCondition(e: *Encoder, cond: u4) void {
    const group: u3 = @truncate(cond >> 1);
    if (group == 7) {
        // Both AL (14) and NV (15) always hold!
        e.movImm(.rdx, 1);
        return;
    }
    e.load(.rcx, nzcv_offset, false);
    switch (group) {
        0, 1, 2, 3 => {
            const bit: u8 = switch (group) {
                0 => 30, // Z
                1 => 29, // C
                2 => 31, // N
                else => 28, // V
            };
            e.shift(5, .rcx, bit, false);
            e.rr(0x89, .rdx, .rcx, false);
            e.aluImm(4, .rdx, 1, false);
        },
        4 => {
            // HI: C && !Z
            e.shift(5, .rcx, 29, false);
            e.rr(0x89, .rdx, .rcx, false);
            e.shift(5, .rcx, 1, false);
            e.aluImm(6, .rcx, 1, false);
            e.rr(0x21, .rdx, .rcx, false);
            e.aluImm(4, .rdx, 1, false);
        },
        5, 6 => {
            // GE: N == V; GT: (N == V) && !Z
            if (group == 6) e.rr(0x89, .r10, .rcx, false);
            e.rr(0x89, .rdx, .rcx, false);
            e.shift(5, .rdx, 31, false);
            e.shift(5, .rcx, 28, false);
            e.rr(0x31, .rdx, .rcx, false);
            e.aluImm(4, .rdx, 1, false);
            e.aluImm(6, .rdx, 1, false);
            if (group == 6) {
                e.shift(5, .r10, 30, false);
                e.aluImm(6, .r10, 1, false);
                e.rr(0x21, .rdx, .r10, false);
            }
        },
        else => unreachable,
    }
    if (cond & 1 != 0) e.aluImm(6, .rdx, 1, false);
}

// ============================================================================
// Low-level x86-64 Encoding Primitives
// ============================================================================

fn slot(reg: u5) usize {
    return vector_offset + @as(usize, reg) * 16;
}

fn gprOffset(reg: u5) usize {
    return gpr_base_offset + @as(usize, reg) * 8;
}

fn guardFpcr(e: *Encoder, mask: u32) void {
    // test dword [r12 + fpcr], mask; jnz fallback
    e.bytes(&.{ 0x41, 0xf7, 0x84, 0x24 });
    e.dword(@intCast(fpcr_offset));
    e.dword(mask);
    e.fallbackJump(5);
}

fn guardFpcrReady(e: *Encoder, mask: u32) void {
    guardFpcr(e, mask);
    // cmp byte [r12 + host_fp_ready], 0; je fallback
    e.bytes(&.{ 0x41, 0x80, 0xbc, 0x24 });
    e.dword(@intCast(ready_offset));
    e.byte(0);
    e.fallbackJump(4);
}

/// test byte [r12 + fpsr_offset], 0x10 (sets ZF=0 if FPSR.IXC is already 1)
fn testFpsrIxc(e: *Encoder) void {
    e.bytes(&.{ 0x41, 0xf6, 0x84, 0x24 });
    e.dword(@intCast(fpsr_offset));
    e.byte(0x10);
}

/// or dword [r12 + fpsr_offset], 0x10
fn setFpsrIxc(e: *Encoder) void {
    e.bytes(&.{ 0x41, 0x83, 0x8c, 0x24 });
    e.dword(@intCast(fpsr_offset));
    e.byte(0x10);
}

fn storeVregLow64ZeroHigh(e: *Encoder, d: u5, reg: Reg) void {
    e.store(slot(d), reg, true);
    e.bytes(&.{ 0x49, 0xc7, 0x84, 0x24 }); // mov qword [r12 + disp32], 0
    e.dword(@intCast(slot(d) + 8));
    e.dword(0);
}

fn storeDwordImm(e: *Encoder, offset: usize, value: u32) void {
    e.bytes(&.{ 0x41, 0xc7, 0x84, 0x24 }); // mov dword [r12 + disp32], imm32
    e.dword(@intCast(offset));
    e.dword(value);
}

/// Falls back unless the raw value in `reg` has a biased exponent in
/// [low, top], or is a signed zero when `zero` is set. Clobbers R10.
fn require(e: *Encoder, f: Precision, reg: Reg, low: u32, zero: bool) void {
    e.rr(0x89, .r10, reg, f.double);
    e.shift(4, .r10, 1, f.double); // drop the sign; ZF for a zero magnitude
    const accepted = if (zero) e.jump(4) else null;
    e.shift(5, .r10, f.exponent_shift, f.double);
    e.aluImm(5, .r10, low, false);
    e.aluImm(7, .r10, f.top - low, false);
    e.fallbackJump(7);
    if (accepted) |position| e.patch(position, e.len);
}

/// Magnitude-ordered FastTwoSum of xmm`a` + xmm`b` = xmm`s` (float/host.zig
/// `sumError`); a nonzero error sets FPSR.IXC. Uses XMM0, XMM1, XMM4, R8, R9.
fn twoSum(e: *Encoder, f: Precision, a: u3, b: u3, s: u3) void {
    if (a != 0) moveXmm(e, 0, a);
    if (b != 1) moveXmm(e, 1, b);
    fromXmm(e, f, .r8, 0);
    e.shift(4, .r8, 1, f.double);
    fromXmm(e, f, .r9, 1);
    e.shift(4, .r9, 1, f.double);
    e.rr(0x39, .r8, .r9, f.double);
    const ordered = e.jump(3); // jae: |a| >= |b|
    moveXmm(e, 4, 0);
    moveXmm(e, 0, 1);
    moveXmm(e, 1, 4);
    e.patch(ordered, e.len);
    moveXmm(e, 4, s);
    arithmetic(e, f, 0x5c, 4, 0); // s - large
    arithmetic(e, f, 0x5c, 1, 4); // small - (s - large)
    inexactIfNonzero(e, f, 1);
}

/// Sets FPSR.IXC when xmm`x` is nonzero (either sign). Clobbers R8.
fn inexactIfNonzero(e: *Encoder, f: Precision, x: u3) void {
    fromXmm(e, f, .r8, x);
    e.shift(4, .r8, 1, f.double);
    const exact = e.jump(4);
    setFpsrIxc(e);
    e.patch(exact, e.len);
}

/// btc reg, sign
fn flipSign(e: *Encoder, f: Precision, reg: Reg) void {
    e.rex(f.double, .rax, reg);
    e.bytes(&.{ 0x0f, 0xba, 0xf8 | (@as(u8, @intFromEnum(reg)) & 7), f.sign_bit });
}

/// btr reg, sign
fn clearSign(e: *Encoder, f: Precision, reg: Reg) void {
    e.rex(f.double, .rax, reg);
    e.bytes(&.{ 0x0f, 0xba, 0xf0 | (@as(u8, @intFromEnum(reg)) & 7), f.sign_bit });
}

/// neg reg
fn negReg(e: *Encoder, reg: Reg, wide: bool) void {
    e.rex(wide, .rax, reg);
    e.bytes(&.{ 0xf7, 0xd8 | (@as(u8, @intFromEnum(reg)) & 7) });
}

/// cmov<cc> dst, src
fn cmov(e: *Encoder, cc: u4, dst: Reg, src: Reg, wide: bool) void {
    e.rex(wide, dst, src);
    e.bytes(&.{ 0x0f, 0x40 + @as(u8, cc), 0xc0 | ((@as(u8, @intFromEnum(dst)) & 7) << 3) | (@as(u8, @intFromEnum(src)) & 7) });
}

/// bsr dst, src (64-bit)
fn bsr64(e: *Encoder, dst: Reg, src: Reg) void {
    e.rex(true, dst, src);
    e.bytes(&.{ 0x0f, 0xbd, 0xc0 | ((@as(u8, @intFromEnum(dst)) & 7) << 3) | (@as(u8, @intFromEnum(src)) & 7) });
}

/// bsf dst, src (64-bit)
fn bsf64(e: *Encoder, dst: Reg, src: Reg) void {
    e.rex(true, dst, src);
    e.bytes(&.{ 0x0f, 0xbc, 0xc0 | ((@as(u8, @intFromEnum(dst)) & 7) << 3) | (@as(u8, @intFromEnum(src)) & 7) });
}

/// movq/movd xmm, reg
fn toXmm(e: *Encoder, f: Precision, xmm: u3, reg: Reg) void {
    e.byte(0x66);
    e.rex(f.double, .rax, reg);
    e.bytes(&.{ 0x0f, 0x6e, 0xc0 | (@as(u8, xmm) << 3) | (@as(u8, @intFromEnum(reg)) & 7) });
}

/// movq/movd reg, xmm (movd zero-extends)
fn fromXmm(e: *Encoder, f: Precision, reg: Reg, xmm: u3) void {
    e.byte(0x66);
    e.rex(f.double, .rax, reg);
    e.bytes(&.{ 0x0f, 0x7e, 0xc0 | (@as(u8, xmm) << 3) | (@as(u8, @intFromEnum(reg)) & 7) });
}

/// movdqa dst, src
fn moveXmm(e: *Encoder, dst: u3, src: u3) void {
    e.bytes(&.{ 0x66, 0x0f, 0x6f, 0xc0 | (@as(u8, dst) << 3) | src });
}

/// movq dst, src (zeroes bits 127:64)
fn movqXmm(e: *Encoder, dst: u3, src: u3) void {
    e.bytes(&.{ 0xf3, 0x0f, 0x7e, 0xc0 | (@as(u8, dst) << 3) | src });
}

/// movzx reg32, word [r12 + offset]
fn loadU16(e: *Encoder, reg: Reg, offset: usize) void {
    e.rex(false, reg, .r12);
    e.bytes(&.{ 0x0f, 0xb7, 0x84 | ((@as(u8, @intFromEnum(reg)) & 7) << 3), 0x24 });
    e.dword(@intCast(offset));
}

/// movdqu xmm, [r12 + offset]
fn loadXmm128(e: *Encoder, xmm: u3, offset: usize) void {
    e.bytes(&.{ 0xf3, 0x41, 0x0f, 0x6f, 0x84 | (@as(u8, xmm) << 3), 0x24 });
    e.dword(@intCast(offset));
}

/// movq xmm, [r12 + offset] (zeroes bits 127:64)
fn loadXmm64(e: *Encoder, xmm: u3, offset: usize) void {
    e.bytes(&.{ 0xf3, 0x41, 0x0f, 0x7e, 0x84 | (@as(u8, xmm) << 3), 0x24 });
    e.dword(@intCast(offset));
}

/// movss xmm, [r12 + offset] (zeroes bits 127:32)
fn loadXmm32(e: *Encoder, xmm: u3, offset: usize) void {
    e.bytes(&.{ 0xf3, 0x41, 0x0f, 0x10, 0x84 | (@as(u8, xmm) << 3), 0x24 });
    e.dword(@intCast(offset));
}

/// movdqu [r12 + offset], xmm
fn storeXmm128(e: *Encoder, offset: usize, xmm: u3) void {
    e.bytes(&.{ 0xf3, 0x41, 0x0f, 0x7f, 0x84 | (@as(u8, xmm) << 3), 0x24 });
    e.dword(@intCast(offset));
}

/// movq [r12 + offset], xmm
fn storeXmm64(e: *Encoder, offset: usize, xmm: u3) void {
    e.bytes(&.{ 0x66, 0x41, 0x0f, 0xd6, 0x84 | (@as(u8, xmm) << 3), 0x24 });
    e.dword(@intCast(offset));
}

/// Splat 32-bit immediate into all 4 lanes of `xmm`. Clobbers R10.
fn splatDword(e: *Encoder, xmm: u3, value: u32) void {
    e.movImm(.r10, value);
    toXmm(e, single, xmm, .r10);
    e.bytes(&.{ 0x66, 0x0f, 0x70, 0xc0 | (@as(u8, xmm) << 3) | xmm, 0x00 }); // pshufd
}

/// movmskps reg32, xmm
fn movmskps(e: *Encoder, reg: Reg, xmm: u3) void {
    e.rex(false, reg, .rax);
    e.bytes(&.{ 0x0f, 0x50, 0xc0 | ((@as(u8, @intFromEnum(reg)) & 7) << 3) | xmm });
}

/// movmskpd reg32, xmm
fn movmskpd(e: *Encoder, reg: Reg, xmm: u3) void {
    e.byte(0x66);
    e.rex(false, reg, .rax);
    e.bytes(&.{ 0x0f, 0x50, 0xc0 | ((@as(u8, @intFromEnum(reg)) & 7) << 3) | xmm });
}

/// pmovmskb reg32, xmm
fn pmovmskb(e: *Encoder, reg: Reg, xmm: u3) void {
    e.byte(0x66);
    e.rex(false, reg, .rax);
    e.bytes(&.{ 0x0f, 0xd7, 0xc0 | ((@as(u8, @intFromEnum(reg)) & 7) << 3) | xmm });
}

/// addsd/mulsd/subsd/divsd (F2) or the ss forms (F3): dst op= src
fn arithmetic(e: *Encoder, f: Precision, opcode: u8, dst: u3, src: u3) void {
    e.bytes(&.{ if (f.double) 0xf2 else 0xf3, 0x0f, opcode, 0xc0 | (@as(u8, dst) << 3) | src });
}

/// sqrtss/sqrtsd dst, src
fn sqrtScalar(e: *Encoder, f: Precision, dst: u3, src: u3) void {
    e.bytes(&.{ if (f.double) 0xf2 else 0xf3, 0x0f, 0x51, 0xc0 | (@as(u8, dst) << 3) | src });
}

/// ucomiss/ucomisd a, b
fn ucomi(e: *Encoder, f: Precision, a: u3, b: u3) void {
    if (f.double) e.byte(0x66);
    e.bytes(&.{ 0x0f, 0x2e, 0xc0 | (@as(u8, a) << 3) | b });
}

/// cmpps/cmppd dst, src, imm8
fn cmpVec(e: *Encoder, is_double: bool, dst: u3, src: u3, imm8: u8) void {
    if (is_double) e.byte(0x66);
    e.bytes(&.{ 0x0f, 0xc2, 0xc0 | (@as(u8, dst) << 3) | src, imm8 });
}

/// cvtsi2ss/cvtsi2sd xmm, reg (32-bit if !wide, 64-bit if wide)
fn cvtsi2fp(e: *Encoder, f: Precision, xmm: u3, reg: Reg, wide: bool) void {
    e.byte(if (f.double) 0xf2 else 0xf3);
    e.rex(wide, .rax, reg);
    e.bytes(&.{ 0x0f, 0x2a, 0xc0 | (@as(u8, xmm) << 3) | (@as(u8, @intFromEnum(reg)) & 7) });
}

/// cvttss2si/cvttsd2si reg, xmm (32-bit if !wide, 64-bit if wide)
fn cvttfp2si(e: *Encoder, f: Precision, reg: Reg, xmm: u3, wide: bool) void {
    e.byte(if (f.double) 0xf2 else 0xf3);
    e.rex(wide, reg, .rax);
    e.bytes(&.{ 0x0f, 0x2c, 0xc0 | ((@as(u8, @intFromEnum(reg)) & 7) << 3) | xmm });
}

/// SSE4.1 roundss/roundsd dst, src, imm8
fn roundScalar(e: *Encoder, f: Precision, dst: u3, src: u3, imm8: u8) void {
    e.bytes(&.{ 0x66, 0x0f, 0x3a, if (f.double) 0x0b else 0x0a, 0xc0 | (@as(u8, dst) << 3) | src, imm8 });
}

/// SSE4.1 roundps/roundpd dst, src, imm8
fn roundVec(e: *Encoder, is_double: bool, dst: u3, src: u3, imm8: u8) void {
    e.bytes(&.{ 0x66, 0x0f, 0x3a, if (is_double) 0x09 else 0x08, 0xc0 | (@as(u8, dst) << 3) | src, imm8 });
}

/// VFMADD213 (A9) / VFMSUB213 (AB) SD/SS: dst = v*dst +/- src.
fn fused213(e: *Encoder, f: Precision, opcode: u8, dst: u3, v: u3, src: u3) void {
    const w: u8 = if (f.double) 0x80 else 0;
    e.bytes(&.{ 0xc4, 0xe2, w | ((~@as(u8, v) & 15) << 3) | 1, opcode, 0xc0 | (@as(u8, dst) << 3) | src });
}

/// VFMADD231PS/PD: dst = src1 * src2 + dst (128-bit VEX).
fn vfmadd231Vec(e: *Encoder, is_double: bool, dst: u3, src1: u3, src2: u3) void {
    const w: u8 = if (is_double) 0x80 else 0;
    e.bytes(&.{ 0xc4, 0xe2, w | ((~@as(u8, src1) & 15) << 3) | 1, 0xb8, 0xc0 | (@as(u8, dst) << 3) | src2 });
}

/// VFNMADD231PS/PD: dst = dst - src1 * src2 (128-bit VEX).
fn vfnmadd231Vec(e: *Encoder, is_double: bool, dst: u3, src1: u3, src2: u3) void {
    const w: u8 = if (is_double) 0x80 else 0;
    e.bytes(&.{ 0xc4, 0xe2, w | ((~@as(u8, src1) & 15) << 3) | 1, 0xbc, 0xc0 | (@as(u8, dst) << 3) | src2 });
}

/// F16C VCVTPH2PS dst, src (128-bit VEX).
fn vcvtph2ps(e: *Encoder, dst: u3, src: u3) void {
    e.bytes(&.{ 0xc4, 0xe2, 0x79, 0x13, 0xc0 | (@as(u8, dst) << 3) | src });
}

/// F16C VCVTPS2PH dst, src, 0x00 (RNE, 128-bit VEX; MR encoding: reg=src, rm=dst!).
fn vcvtps2ph(e: *Encoder, dst: u3, src: u3) void {
    e.bytes(&.{ 0xc4, 0xe3, 0x79, 0x1d, 0xc0 | (@as(u8, src) << 3) | dst, 0x00 });
}

// ============================================================================
// Wave 3 Tail Lowerings: FADDP, FRSQRTS, FP16 Extrema & Scalar FP16 Arith
// ============================================================================

/// Scalar pairwise FADDP Sd, Vn.2S / Dd, Vn.2D.
/// When FPSR.IXC is already set, ANY two finite inputs (including subnormals!)
/// producing ANY finite output (including subnormals!) are 100% exact via x86
/// addss/addsd (by IEEE-754, FP addition never raises UFC on subnormal outputs).
fn emitScalarFaddp(e: *Encoder, d: u5, n: u5, f: Precision) bool {
    guardFpcrReady(e, fpcr_vec_mask);
    const lane_bytes: usize = if (f.double) 8 else 4;
    e.load(.rax, slot(n), f.double);
    e.load(.rdx, slot(n) + lane_bytes, f.double);
    testFpsrIxc(e);
    const need_ixc = e.jump(4); // jz

    // Fast path (IXC == 1): accept all finite inputs (exp < top+1, incl. subnormals) and finite output!
    const exp_inf: u64 = if (f.double) 0xffe0_0000_0000_0000 else 0xff00_0000;
    e.rr(0x89, .r8, .rax, f.double);
    e.shift(4, .r8, 1, f.double);
    if (f.double) {
        e.movImm(.r9, exp_inf);
        e.rr(0x39, .r8, .r9, true);
    } else {
        e.aluImm(7, .r8, @intCast(exp_inf), false);
    }
    e.fallbackJump(3); // jae (Inf or NaN)
    e.rr(0x89, .r8, .rdx, f.double);
    e.shift(4, .r8, 1, f.double);
    if (f.double) {
        e.rr(0x39, .r8, .r9, true);
    } else {
        e.aluImm(7, .r8, @intCast(exp_inf), false);
    }
    e.fallbackJump(3); // jae (Inf or NaN)
    toXmm(e, f, 0, .rax);
    toXmm(e, f, 1, .rdx);
    arithmetic(e, f, 0x58, 0, 1); // addss/addsd xmm0, xmm1
    fromXmm(e, f, .rcx, 0);
    e.rr(0x89, .r8, .rcx, f.double);
    e.shift(4, .r8, 1, f.double);
    if (f.double) {
        e.rr(0x39, .r8, .r9, true);
    } else {
        e.aluImm(7, .r8, @intCast(exp_inf), false);
    }
    e.fallbackJump(3); // jae (overflow to Inf -> OFC!)
    const fast_done = e.jump(null);

    // IXC == 0 path: normal/zero inputs + exact twoSum residual check.
    e.patch(need_ixc, e.len);
    require(e, f, .rax, 1, true);
    require(e, f, .rdx, 1, true);
    toXmm(e, f, 0, .rax);
    toXmm(e, f, 1, .rdx);
    moveXmm(e, 3, 0);
    arithmetic(e, f, 0x58, 3, 1); // addss/addsd
    fromXmm(e, f, .rcx, 3);
    require(e, f, .rcx, 2, true);
    twoSum(e, f, 0, 1, 3);
    e.patch(fast_done, e.len);
    storeVregLow64ZeroHigh(e, d, .rcx);
    return true;
}

/// Scalar pairwise FADDP Hd, Vn.2H (requires F16C).
fn emitScalarFaddpF16(e: *Encoder, d: u5, n: u5) bool {
    guardFpcrReady(e, fpcr_half_vec_mask);
    testFpsrIxc(e);
    e.fallbackJump(4); // jz
    loadU16(e, .rax, slot(n));
    toXmm(e, single, 0, .rax);
    vcvtph2ps(e, 0, 0);
    loadU16(e, .rax, slot(n) + 2);
    toXmm(e, single, 1, .rax);
    vcvtph2ps(e, 1, 1);
    emitCheckVecF32Finite(e, 0);
    emitCheckVecF32Finite(e, 1);
    moveXmm(e, 2, 0);
    e.bytes(&.{ 0xf3, 0x0f, 0x58, 0xd1 }); // addss xmm2, xmm1
    vcvtps2ph(e, 3, 2);
    vcvtph2ps(e, 4, 3);
    // Lane 0 must be normal FP16 [0x39000000, 0x477fe000] or exact 0.0 (upper 3 lanes are 0.0).
    e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf4, 1 }); // pslld xmm4, 1
    e.bytes(&.{ 0x66, 0x0f, 0x72, 0xd4, 1 }); // psrld xmm4, 1
    moveXmm(e, 2, 4);
    splatDword(e, 5, 0x3900_0000 +% 0x8000_0000);
    e.bytes(&.{ 0x66, 0x0f, 0xfa, 0xd5 }); // psubd xmm2, xmm5
    splatDword(e, 5, (0x477f_f000 - 0x3900_0000) ^ 0x8000_0000);
    e.bytes(&.{ 0x66, 0x0f, 0x66, 0xea }); // pcmpgtd xmm5, xmm2
    e.bytes(&.{ 0x66, 0x0f, 0xef, 0xd2 }); // pxor xmm2, xmm2
    e.bytes(&.{ 0x66, 0x0f, 0x76, 0xd4 }); // pcmpeqd xmm2, xmm4
    e.bytes(&.{ 0x66, 0x0f, 0xeb, 0xea }); // por xmm5, xmm2
    movmskps(e, .rax, 5);
    e.aluImm(7, .rax, 0xf, false);
    e.fallbackJump(5); // jne
    fromXmm(e, single, .rax, 3);
    e.aluImm(4, .rax, 0xffff, false);
    storeVregLow64ZeroHigh(e, d, .rax);
    return true;
}

/// Vector pairwise FADDP Vd.{2S,4S,2D}, Vn, Vm.
fn emitVectorFaddp(e: *Encoder, d: u5, n: u5, m: u5, is_double: bool, q: bool) bool {
    guardFpcrReady(e, fpcr_vec_mask);
    testFpsrIxc(e);
    e.fallbackJump(4); // jz
    if (is_double) {
        inline for (0..2) |lane| {
            e.load(.rax, slot(n) + lane * 8, true);
            require(e, double, .rax, 1, true);
            e.load(.rax, slot(m) + lane * 8, true);
            require(e, double, .rax, 1, true);
        }
        loadXmm128(e, 0, slot(n));
        loadXmm128(e, 1, slot(m));
        moveXmm(e, 2, 0);
        e.bytes(&.{ 0x66, 0x0f, 0x14, 0xd1 }); // unpcklpd xmm2, xmm1 -> {n0, m0}
        e.bytes(&.{ 0x66, 0x0f, 0x15, 0xc1 }); // unpckhpd xmm0, xmm1 -> {n1, m1}
        e.bytes(&.{ 0x66, 0x0f, 0x58, 0xd0 }); // addpd xmm2, xmm0
        inline for (0..2) |lane| {
            if (lane == 0) {
                fromXmm(e, double, .rcx, 2);
            } else {
                moveXmm(e, 3, 2);
                e.bytes(&.{ 0x66, 0x0f, 0x15, 0xdb }); // unpckhpd xmm3, xmm3
                fromXmm(e, double, .rcx, 3);
            }
            require(e, double, .rcx, 2, true);
        }
        storeXmm128(e, slot(d), 2);
        return true;
    }
    if (q) {
        loadXmm128(e, 0, slot(n));
        loadXmm128(e, 1, slot(m));
        moveXmm(e, 2, 0);
        e.bytes(&.{ 0x0f, 0xc6, 0xc1, 0x88 }); // shufps xmm0, xmm1, 0x88 -> {n0, n2, m0, m2}
        e.bytes(&.{ 0x0f, 0xc6, 0xd1, 0xdd }); // shufps xmm2, xmm1, 0xdd -> {n1, n3, m1, m3}
        moveXmm(e, 1, 2);
    } else {
        loadXmm64(e, 0, slot(n));
        loadXmm64(e, 1, slot(m));
        e.bytes(&.{ 0x0f, 0x16, 0xc1 }); // movlhps xmm0, xmm1 -> {n0, n1, m0, m1}
        moveXmm(e, 1, 0);
        e.bytes(&.{ 0x0f, 0xc6, 0xc0, 0x08 }); // shufps xmm0, xmm0, 0x08 -> {n0, m0, ...}
        movqXmm(e, 0, 0);
        e.bytes(&.{ 0x0f, 0xc6, 0xc9, 0x0d }); // shufps xmm1, xmm1, 0x0d -> {n1, m1, ...}
        movqXmm(e, 1, 1);
    }
    emitCheckVecF32Range(e, 0, 0x0080_0000, true);
    emitCheckVecF32Range(e, 1, 0x0080_0000, true);
    moveXmm(e, 2, 0);
    e.bytes(&.{ 0x0f, 0x58, 0xd1 }); // addps xmm2, xmm1
    emitCheckVecF32Output(e, .add);
    if (!q) movqXmm(e, 2, 2);
    storeXmm128(e, slot(d), 2);
    return true;
}

/// Core 4-lane FP32 FRSQRTS(xmm0, xmm1) -> xmm2: fused (3.0 - a*b)/2 with exact (0, Inf) -> 1.5 handling.
/// Caller has already validated xmm0/xmm1 have no NaNs and xmm0 has exp>=2 (or 0/Inf).
fn emitVecF32RsqrtsCore(e: *Encoder) void {
    // Detect ±Inf and ±0.0 lanes via movmskps into GPRs (zero extra XMM pressure!).
    splatDword(e, 5, 0xff00_0000);
    moveXmm(e, 3, 0);
    e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf3, 1 }); // a << 1
    moveXmm(e, 4, 3);
    e.bytes(&.{ 0x66, 0x0f, 0x76, 0xdd }); // pcmpeqd xmm3, xmm5 (a_inf_vec)
    movmskps(e, .r8, 3); // r8d = a_inf mask
    e.bytes(&.{ 0x66, 0x0f, 0xef, 0xd2 }); // pxor xmm2, xmm2
    e.bytes(&.{ 0x66, 0x0f, 0x76, 0xe2 }); // pcmpeqd xmm4, xmm2 (a == 0)
    movmskps(e, .r9, 4); // r9d = a_zero mask

    moveXmm(e, 4, 1);
    e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf4, 1 }); // b << 1
    e.bytes(&.{ 0x66, 0x0f, 0x76, 0xec }); // pcmpeqd xmm5, xmm4 (b_inf_vec in xmm5)
    movmskps(e, .rax, 5); // eax = b_inf mask
    e.bytes(&.{ 0x66, 0x0f, 0x76, 0xe2 }); // pcmpeqd xmm4, xmm2 (b == 0)
    movmskps(e, .rcx, 4); // ecx = b_zero mask

    // Reject if any Inf lane is paired with a non-zero lane: ((a_inf & ~b_zero) | (b_inf & ~a_zero)) != 0
    e.rr(0x89, .rdx, .rcx, false);
    e.bytes(&.{ 0xf7, 0xd2 }); // not edx (~b_zero)
    e.rr(0x21, .rdx, .r8, false); // edx = a_inf & ~b_zero
    e.rr(0x89, .r10, .r9, false);
    e.bytes(&.{ 0x41, 0xf7, 0xd2 }); // not r10d (~a_zero)
    e.rr(0x21, .r10, .rax, false); // r10d = b_inf & ~a_zero
    e.rr(0x09, .rdx, .r10, false);
    e.fallbackJump(5); // jnz -> Inf * nonzero falls back!

    // Zero out Inf lanes of xmm0 (a_inf_vec in xmm3) and xmm1 (b_inf_vec in xmm5) so 0*Inf -> 1.5 - 0*0 = 1.5!
    e.bytes(&.{ 0x0f, 0x55, 0xd8 }); // andnps xmm3, xmm0 -> ~a_inf & a
    moveXmm(e, 0, 3);
    e.bytes(&.{ 0x0f, 0x55, 0xe9 }); // andnps xmm5, xmm1 -> ~b_inf & b
    moveXmm(e, 1, 5);

    // xmm0 = 0.5 * a (exact!), xmm2 = 1.5 - xmm0 * b (single fused rounding!)
    splatDword(e, 3, 0x3f00_0000); // 0.5f
    e.bytes(&.{ 0x0f, 0x59, 0xc3 }); // mulps xmm0, xmm3
    splatDword(e, 2, 0x3fc0_0000); // 1.5f
    vfnmadd231Vec(e, false, 2, 0, 1); // xmm2 = 1.5 - (0.5*a)*b
}

/// Vector FP32 FRSQRTS (2S / 4S, requires FMA).
fn emitVectorF32Rsqrts(e: *Encoder, d: u5, n: u5, m: u5, q: bool) bool {
    guardFpcrReady(e, fpcr_vec_mask);
    testFpsrIxc(e);
    e.fallbackJump(4); // jz
    if (q) {
        loadXmm128(e, 0, slot(n));
        loadXmm128(e, 1, slot(m));
    } else {
        loadXmm64(e, 0, slot(n));
        loadXmm64(e, 1, slot(m));
    }
    emitCheckVecF32RangeEx(e, 0, 0x0100_0000, true, true); // exp >= 2 (0.5*a exact), 0.0, or ±Inf
    emitCheckVecF32RangeEx(e, 1, 0x0080_0000, true, true); // exp >= 1, 0.0, or ±Inf
    emitVecF32RsqrtsCore(e);
    emitCheckVecF32Range(e, 2, 0x0100_0000, true); // exp in [2, 254] or exact 0.0
    if (!q) movqXmm(e, 2, 2);
    storeXmm128(e, slot(d), 2);
    return true;
}

/// Computes 4 lanes of FP16 FRSQRTS at `half_off` into low 64 bits of XMM3.
fn emitVectorF16RsqrtsHalf(e: *Encoder, n: u5, m: u5, half_off: usize) void {
    loadXmm64(e, 0, slot(n) + half_off);
    vcvtph2ps(e, 0, 0);
    loadXmm64(e, 1, slot(m) + half_off);
    vcvtph2ps(e, 1, 1);
    emitCheckVecF32NotNaN(e, 0);
    emitCheckVecF32NotNaN(e, 1);
    emitVecF32RsqrtsCore(e);
    // Reject exact FP16 midpoints ((f32 & 0x1fff) == 0x1000) to guarantee zero double-rounding.
    moveXmm(e, 3, 2);
    splatDword(e, 4, 0x1fff);
    e.bytes(&.{ 0x66, 0x0f, 0xdb, 0xdc }); // pand xmm3, xmm4
    splatDword(e, 4, 0x1000);
    e.bytes(&.{ 0x66, 0x0f, 0x76, 0xdc }); // pcmpeqd xmm3, xmm4
    movmskps(e, .rax, 3);
    e.rr(0x85, .rax, .rax, false);
    e.fallbackJump(5); // jnz

    // Narrow to FP16 in xmm1 (preserving across emitCheckF16RangeAndZero which clobbers xmm3..5),
    // widen back to xmm0, verify normal FP16 or exact pre-narrow 0.0, then move to xmm3.
    vcvtps2ph(e, 1, 2);
    vcvtph2ps(e, 0, 1);
    emitCheckF16RangeAndZero(e, 0, 2, true);
    moveXmm(e, 3, 1);
}

/// Vector FP16 FRSQRTS (4H / 8H, requires F16C + FMA).
fn emitVectorF16Rsqrts(e: *Encoder, d: u5, n: u5, m: u5, q: bool) bool {
    guardFpcrReady(e, fpcr_half_vec_mask);
    testFpsrIxc(e);
    e.fallbackJump(4); // jz
    emitVectorF16RsqrtsHalf(e, n, m, 0);
    if (!q) {
        movqXmm(e, 3, 3);
        storeXmm128(e, slot(d), 3);
        return true;
    }
    fromXmm(e, double, .r11, 3);
    emitVectorF16RsqrtsHalf(e, n, m, 8);
    e.store(slot(d), .r11, true);
    storeXmm64(e, slot(d) + 8, 3);
    return true;
}

/// Computes 4 lanes of FP16 FMAX/FMIN/FMAXNM/FMINNM at `half_off` into low 64 bits of XMM2.
fn emitVectorF16ExtremaHalf(e: *Encoder, n: u5, m: u5, half_off: usize, maximum: bool) void {
    loadXmm64(e, 0, slot(n) + half_off);
    vcvtph2ps(e, 0, 0);
    loadXmm64(e, 1, slot(m) + half_off);
    vcvtph2ps(e, 1, 1);
    moveXmm(e, 2, 0);
    e.bytes(&.{ 0x0f, 0xc2, 0xd1, 0x03 }); // cmpunordps xmm2, xmm1
    movmskps(e, .rax, 2);
    e.rr(0x85, .rax, .rax, false);
    e.fallbackJump(5); // jnz (any NaN)
    const op_byte: u8 = if (maximum) 0x5f else 0x5d;
    const combine_byte: u8 = if (maximum) 0x54 else 0x56;
    moveXmm(e, 2, 0);
    moveXmm(e, 3, 1);
    e.bytes(&.{ 0x0f, op_byte, 0xd1 }); // maxps/minps xmm2, xmm1
    e.bytes(&.{ 0x0f, op_byte, 0xd8 }); // maxps/minps xmm3, xmm0
    e.bytes(&.{ 0x0f, combine_byte, 0xd3 }); // andps/orps xmm2, xmm3
    vcvtps2ph(e, 2, 2);
}

/// Vector FP16 FMAX/FMIN/FMAXNM/FMINNM (4H / 8H, requires F16C).
fn emitVectorF16Extrema(e: *Encoder, d: u5, n: u5, m: u5, q: bool, maximum: bool) bool {
    guardFpcrReady(e, fpcr_half_vec_mask);
    emitVectorF16ExtremaHalf(e, n, m, 0, maximum);
    if (!q) {
        movqXmm(e, 2, 2);
        storeXmm128(e, slot(d), 2);
        return true;
    }
    fromXmm(e, double, .r11, 2);
    emitVectorF16ExtremaHalf(e, n, m, 8, maximum);
    e.store(slot(d), .r11, true);
    storeXmm64(e, slot(d) + 8, 2);
    return true;
}

/// Scalar FP16 FMAX/FMIN/FMAXNM/FMINNM (requires F16C).
fn emitScalarF16Extrema(e: *Encoder, word: u32, maximum: bool) bool {
    const d: u5 = @truncate(word);
    const n: u5 = @truncate(word >> 5);
    const m: u5 = @truncate(word >> 16);
    guardFpcrReady(e, fpcr_half_vec_mask | 0x4); // incl. NEP
    loadU16(e, .rax, slot(n));
    toXmm(e, single, 0, .rax);
    vcvtph2ps(e, 0, 0);
    loadU16(e, .rax, slot(m));
    toXmm(e, single, 1, .rax);
    vcvtph2ps(e, 1, 1);
    ucomi(e, single, 0, 1);
    e.fallbackJump(0xa); // jp (NaN)
    const op_byte: u8 = if (maximum) 0x5f else 0x5d;
    const combine_byte: u8 = if (maximum) 0x54 else 0x56;
    moveXmm(e, 2, 0);
    moveXmm(e, 3, 1);
    e.bytes(&.{ 0xf3, 0x0f, op_byte, 0xd1 }); // maxss/minss xmm2, xmm1
    e.bytes(&.{ 0xf3, 0x0f, op_byte, 0xd8 }); // maxss/minss xmm3, xmm0
    e.bytes(&.{ 0x0f, combine_byte, 0xd3 }); // andps/orps xmm2, xmm3
    vcvtps2ph(e, 2, 2);
    fromXmm(e, single, .rax, 2);
    e.aluImm(4, .rax, 0xffff, false);
    storeVregLow64ZeroHigh(e, d, .rax);
    return true;
}

/// Scalar FP16 FMUL (0), FDIV (1), FADD (2), FSUB (3), FNMUL (8) (requires F16C).
fn emitScalarF16Arith(e: *Encoder, word: u32, opcode: u4) bool {
    const d: u5 = @truncate(word);
    const n: u5 = @truncate(word >> 5);
    const m: u5 = @truncate(word >> 16);
    const is_mul = opcode == 0 or opcode == 8;
    guardFpcrReady(e, fpcr_half_vec_mask | 0x4); // incl. NEP
    testFpsrIxc(e);
    e.fallbackJump(4); // jz
    loadU16(e, .rax, slot(n));
    toXmm(e, single, 0, .rax);
    vcvtph2ps(e, 0, 0);
    loadU16(e, .rax, slot(m));
    toXmm(e, single, 1, .rax);
    vcvtph2ps(e, 1, 1);
    if (is_mul) {
        emitCheckVecF32NotNaN(e, 0);
        emitCheckVecF32NotNaN(e, 1);
    } else {
        emitCheckVecF32Finite(e, 0);
        emitCheckVecF32Finite(e, 1);
        if (opcode == 1) {
            fromXmm(e, single, .rax, 1);
            e.shift(4, .rax, 1, false);
            e.fallbackJump(4); // jz (div by 0)
        }
    }
    moveXmm(e, 2, 0);
    const sse_op: u8 = switch (opcode) {
        0, 8 => 0x59, // mulss
        1 => 0x5e, // divss
        2 => 0x58, // addss
        3 => 0x5c, // subss
        else => unreachable,
    };
    e.bytes(&.{ 0xf3, 0x0f, sse_op, 0xd1 }); // op xmm2, xmm1
    vcvtps2ph(e, 3, 2);
    vcvtph2ps(e, 4, 3);
    // Validate lane 0 (upper 3 lanes are 0.0f so we test bit 0 of movmskps!).
    e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf4, 1 }); // pslld xmm4, 1
    e.bytes(&.{ 0x66, 0x0f, 0x72, 0xd4, 1 }); // psrld xmm4, 1 -> mag_out
    moveXmm(e, 2, 4);
    splatDword(e, 5, 0x3900_0000 +% 0x8000_0000);
    e.bytes(&.{ 0x66, 0x0f, 0xfa, 0xd5 }); // psubd xmm2, xmm5
    splatDword(e, 5, (0x477f_f000 - 0x3900_0000) ^ 0x8000_0000);
    e.bytes(&.{ 0x66, 0x0f, 0x66, 0xea }); // pcmpgtd xmm5, xmm2 (normal FP16)
    movmskps(e, .r8, 5);
    e.bytes(&.{ 0x66, 0x0f, 0xef, 0xd2 }); // pxor xmm2, xmm2
    e.bytes(&.{ 0x66, 0x0f, 0x76, 0xd4 }); // pcmpeqd xmm2, xmm4 (mag_out == 0)
    movmskps(e, .r9, 2);
    if (opcode == 2 or opcode == 3) {
        e.rr(0x09, .r8, .r9, false);
    } else if (opcode == 1) {
        e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf0, 1 });
        e.bytes(&.{ 0x66, 0x0f, 0xef, 0xed });
        e.bytes(&.{ 0x66, 0x0f, 0x76, 0xc5 });
        movmskps(e, .rax, 0);
        e.rr(0x21, .rax, .r9, false);
        e.rr(0x09, .r8, .rax, false);
    } else {
        // FMUL / FNMUL: allow exact 0 (a==0 || b==0) or exact ±Inf (a==Inf || b==Inf)
        e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf0, 1 });
        e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf1, 1 });
        splatDword(e, 5, 0x7f80_0000);
        e.bytes(&.{ 0x66, 0x0f, 0x76, 0xe5 }); // out == Inf
        splatDword(e, 5, 0xff00_0000);
        moveXmm(e, 2, 0);
        e.bytes(&.{ 0x66, 0x0f, 0x76, 0xd5 }); // a == Inf
        e.bytes(&.{ 0x66, 0x0f, 0x76, 0xe9 }); // b == Inf
        e.bytes(&.{ 0x66, 0x0f, 0xeb, 0xd5 });
        e.bytes(&.{ 0x66, 0x0f, 0xdb, 0xe2 });
        movmskps(e, .rax, 4);
        e.rr(0x09, .r8, .rax, false);
        e.bytes(&.{ 0x66, 0x0f, 0xef, 0xed });
        e.bytes(&.{ 0x66, 0x0f, 0x76, 0xc5 });
        e.bytes(&.{ 0x66, 0x0f, 0x76, 0xcd });
        e.bytes(&.{ 0x66, 0x0f, 0xeb, 0xc1 });
        movmskps(e, .rax, 0);
        e.rr(0x21, .rax, .r9, false);
        e.rr(0x09, .r8, .rax, false);
    }
    e.aluImm(4, .r8, 1, false); // test bit 0
    e.fallbackJump(4); // jz
    fromXmm(e, single, .rax, 3);
    e.aluImm(4, .rax, 0xffff, false);
    if (opcode == 8) e.aluImm(6, .rax, 0x8000, false); // FNMUL flips FP16 sign bit
    storeVregLow64ZeroHigh(e, d, .rax);
    return true;
}
