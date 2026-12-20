//! Native AdvSIMD integer, permute, shift, reduction, element-copy, modified
//! immediate, table lookup, and AES/PMULL lowering on memory-resident vector
//! registers. 64-bit (Q = 0) and scalar results clear upper bits as the
//! architecture requires. Every lowered encoding verifies interpreter decoder
//! identity (`decoded.run == op.run`), so reserved arrangements stay on it.
const builtin = @import("builtin");
const std = @import("std");
const Encoder = @import("encoder.zig").Encoder;
const Reg = @import("encoder.zig").Reg;
const Op = @import("../dispatch.zig").Op;
const machine = @import("../machine.zig");
const simd_util = @import("../simd.zig");
const isa = @import("../isa/simd_integer.zig");
const transfer = @import("../isa/simd_transfer.zig");
const crypto = @import("../isa/simd_crypto.zig");

const ssse3 = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .ssse3);
const sse41 = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .sse4_1);
const sse42 = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .sse4_2);
const avx2 = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .avx2);
const aes_ni = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .aes);
const pclmul = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .pclmul);

const regs_offset = @offsetOf(machine.Machine, "regs");
const gpr_offset = regs_offset + @offsetOf(machine.Registers, "x");
const vector_offset = regs_offset + @offsetOf(machine.Registers, "v");
const fpsr_offset = regs_offset + @offsetOf(machine.Registers, "fpsr");

pub fn emit(e: *Encoder, op: *const Op, pc: u64) bool {
    if (builtin.cpu.arch != .x86_64) return false;
    const word = op.word;

    // Crypto: AES (AESE, AESD, AESMC, AESIMC)
    if (word & 0xffffcc00 == 0x4e284800) return emitAes(e, op, pc);
    // Byte extract: EXT
    if (word & 0xbfe08400 == 0x2e000000) return emitExt(e, op, pc);
    // Table lookup: TBL, TBX
    if (word & 0xbfe08c00 == 0x0e000000) return emitTable(e, op, pc);
    // Permute: ZIP1/2, UZP1/2, TRN1/2
    if (word & 0xbf208c00 == 0x0e000800) return emitPermute(e, op, pc);

    // Modified immediate: MOVI, MVNI, ORR (imm), BIC (imm), FMOV (vec imm)
    if (word & 0x9ff80400 == 0x0f000400) return emitModifiedImm(e, op, pc);
    // Element copy/insert/extract/broadcast: DUP, INS, UMOV, SMOV
    if (word & 0xffe0fc00 == 0x5e000400 or word & 0x9fe08400 == 0x0e000400) return emitCopy(e, op, pc);

    // Scalar ADDP Dd, Vn.2D
    if (word & 0xfffffc00 == 0x5ef1b800) return emitScalarAddp(e, op, pc);
    // Across-lane reductions: UMINV, UMAXV, SMINV, SMAXV, ADDV, UADDLV, SADDLV
    if (word & 0x9f3e0c00 == 0x0e300800) return emitReduce(e, op, pc);
    // Two-register miscellaneous (vector & scalar): REV, UADDLP/SADDLP/UADALP/SADALP,
    // CNT, NOT, CM* #0, ABS, NEG, XTN/XTN2, SQXTUN/SQXTUN2, SHLL
    if (word & 0xdf3e0c00 == 0x5e200800 or word & 0x9f3e0c00 == 0x0e200800) return emitMisc(e, op, pc);

    // Three-same (vector & scalar): ADD/SUB, AND/BIC/ORR/ORN/EOR/BSL/BIT/BIF,
    // CMEQ/CMTST/CMGT/CMGE/CMHI/CMHS, MUL/MLA/MLS, UMIN/UMAX/SMIN/SMAX,
    // ADDP/UMINP/UMAXP/SMINP/SMAXP, USHL/SSHL
    if (word & 0xdf200400 == 0x5e200400 or word & 0x9f200400 == 0x0e200400) return emitThreeSame(e, op, pc);

    // Three-different (long/wide): UMULL/SMULL/UMLAL/SMLAL/UMLSL/SMLSL,
    // UADDL/SADDL/USUBL/SSUBL/UADDW/SADDW/USUBW/SSUBW, PMULL(64)
    if (word & 0x9f200c00 == 0x0e200000) return emitLong(e, op, pc);

    // Shifts by immediate (vector & scalar): SHL, USHR, SSHR, USRA, SSRA,
    // SLI, SRI, SHRN/SHRN2, USHLL/SSHLL/UXTL/SXTL
    if (word & 0xdf800400 == 0x5f000400 or word & 0x9f800400 == 0x0f000400) return emitShiftImm(e, op, pc);

    // By-element 16-bit SQRDMULH (vector .4h/.8h and scalar H)
    if (word & 0xbfc0f400 == 0x0f40d000 or word & 0xffc0f400 == 0x5f40d000) return emitSqrdmulhElement(e, op, pc);

    // By-element widening multiply/accumulate: SMULL/UMULL/SMLAL/UMLAL/SMLSL/UMLSL (16->32, 32->64)
    if (word & 0x9f000400 == 0x0f000000) return emitLongElement(e, op, pc);

    return false;
}

// ---------------------------------------------------------------------------
// Low-level x86-64 XMM & GPR encoding helpers (volatile regs only: rax, rcx,
// rdx, r8..r11, xmm0..xmm5 — ABI-safe on both SysV Linux and Windows x64).
// ---------------------------------------------------------------------------

inline fn modrm(reg: u3, rm: u3) u8 {
    return 0xc0 | (@as(u8, reg) << 3) | @as(u8, rm);
}

inline fn vecOff(n: u5) u32 {
    return @intCast(vector_offset + @as(usize, n) * 16);
}

inline fn gprOff(n: u5) usize {
    return gpr_offset + @as(usize, n) * 8;
}

/// 66 0F <op> xmm[dst], xmm[src]
fn sse2(e: *Encoder, opcode: u8, dst: u3, src: u3) void {
    e.bytes(&.{ 0x66, 0x0f, opcode, modrm(dst, src) });
}

/// 66 0F 38 <op> xmm[dst], xmm[src] (SSSE3 / SSE4.1 / SSE4.2)
fn sse38(e: *Encoder, opcode: u8, dst: u3, src: u3) void {
    e.bytes(&.{ 0x66, 0x0f, 0x38, opcode, modrm(dst, src) });
}

/// 66 0F 3A <op> xmm[dst], xmm[src], imm8
fn sse3a(e: *Encoder, opcode: u8, dst: u3, src: u3, imm: u8) void {
    e.bytes(&.{ 0x66, 0x0f, 0x3a, opcode, modrm(dst, src), imm });
}

/// VEX.128.66.0F38.W{0,1} <op> xmm[dst], xmm[vvvv], xmm[src] (AVX2)
fn vex38(e: *Encoder, wide: bool, opcode: u8, dst: u3, vvvv: u3, src: u3) void {
    const b2: u8 = (if (wide) @as(u8, 0x81) else @as(u8, 0x01)) | ((~@as(u8, vvvv) & 0xf) << 3);
    e.bytes(&.{ 0xc4, 0xe2, b2, opcode, modrm(dst, src) });
}

fn movdqa(e: *Encoder, dst: u3, src: u3) void {
    if (dst != src) sse2(e, 0x6f, dst, src);
}

/// MOVQ xmm[dst], xmm[src] (copies low 64 bits and clears bits 127:64)
fn movqXmm(e: *Encoder, dst: u3, src: u3) void {
    e.bytes(&.{ 0xf3, 0x0f, 0x7e, modrm(dst, src) });
}

fn pxor(e: *Encoder, dst: u3, src: u3) void {
    sse2(e, 0xef, dst, src);
}

fn por(e: *Encoder, dst: u3, src: u3) void {
    sse2(e, 0xeb, dst, src);
}

fn pand(e: *Encoder, dst: u3, src: u3) void {
    sse2(e, 0xdb, dst, src);
}

/// dst = (~dst) & src
fn pandn(e: *Encoder, dst: u3, src: u3) void {
    sse2(e, 0xdf, dst, src);
}

fn pcmpeqdAllOnes(e: *Encoder, dst: u3) void {
    sse2(e, 0x76, dst, dst);
}

fn pshufd(e: *Encoder, dst: u3, src: u3, imm: u8) void {
    e.bytes(&.{ 0x66, 0x0f, 0x70, modrm(dst, src), imm });
}

fn pshuflw(e: *Encoder, dst: u3, src: u3, imm: u8) void {
    e.bytes(&.{ 0xf2, 0x0f, 0x70, modrm(dst, src), imm });
}

fn pshufhw(e: *Encoder, dst: u3, src: u3, imm: u8) void {
    e.bytes(&.{ 0xf3, 0x0f, 0x70, modrm(dst, src), imm });
}

fn shufps(e: *Encoder, dst: u3, src: u3, imm: u8) void {
    e.bytes(&.{ 0x0f, 0xc6, modrm(dst, src), imm });
}

fn shufpd(e: *Encoder, dst: u3, src: u3, imm: u8) void {
    e.bytes(&.{ 0x66, 0x0f, 0xc6, modrm(dst, src), imm });
}

fn psllwImm(e: *Encoder, dst: u3, count: u8) void {
    e.bytes(&.{ 0x66, 0x0f, 0x71, 0xf0 | @as(u8, dst), count });
}
fn psrlwImm(e: *Encoder, dst: u3, count: u8) void {
    e.bytes(&.{ 0x66, 0x0f, 0x71, 0xd0 | @as(u8, dst), count });
}
fn psrawImm(e: *Encoder, dst: u3, count: u8) void {
    e.bytes(&.{ 0x66, 0x0f, 0x71, 0xe0 | @as(u8, dst), count });
}
fn pslldImm(e: *Encoder, dst: u3, count: u8) void {
    e.bytes(&.{ 0x66, 0x0f, 0x72, 0xf0 | @as(u8, dst), count });
}
fn psrldImm(e: *Encoder, dst: u3, count: u8) void {
    e.bytes(&.{ 0x66, 0x0f, 0x72, 0xd0 | @as(u8, dst), count });
}
fn psradImm(e: *Encoder, dst: u3, count: u8) void {
    e.bytes(&.{ 0x66, 0x0f, 0x72, 0xe0 | @as(u8, dst), count });
}
fn psllqImm(e: *Encoder, dst: u3, count: u8) void {
    e.bytes(&.{ 0x66, 0x0f, 0x73, 0xf0 | @as(u8, dst), count });
}
fn psrlqImm(e: *Encoder, dst: u3, count: u8) void {
    e.bytes(&.{ 0x66, 0x0f, 0x73, 0xd0 | @as(u8, dst), count });
}
fn pslldq(e: *Encoder, dst: u3, bytes_count: u8) void {
    e.bytes(&.{ 0x66, 0x0f, 0x73, 0xf8 | @as(u8, dst), bytes_count });
}
fn psrldq(e: *Encoder, dst: u3, bytes_count: u8) void {
    e.bytes(&.{ 0x66, 0x0f, 0x73, 0xd8 | @as(u8, dst), bytes_count });
}

fn movdFromEax(e: *Encoder, dst: u3) void {
    e.bytes(&.{ 0x66, 0x0f, 0x6e, modrm(dst, 0) });
}
fn movqFromRax(e: *Encoder, dst: u3) void {
    e.bytes(&.{ 0x66, 0x48, 0x0f, 0x6e, modrm(dst, 0) });
}
fn movdToEax(e: *Encoder, src: u3) void {
    e.bytes(&.{ 0x66, 0x0f, 0x7e, modrm(src, 0) });
}
fn movqToRax(e: *Encoder, src: u3) void {
    e.bytes(&.{ 0x66, 0x48, 0x0f, 0x7e, modrm(src, 0) });
}
fn pmovmskbEax(e: *Encoder, src: u3) void {
    e.bytes(&.{ 0x66, 0x0f, 0xd7, modrm(0, src) });
}

/// Loads a repeated 64-bit constant into `dst` (low 64 if `!dup`, both halves if `dup`).
/// Clobbers `rax` unless value is 0 or all-ones.
fn loadConst64(e: *Encoder, dst: u3, value: u64, dup: bool) void {
    if (value == 0) {
        pxor(e, dst, dst);
        return;
    }
    if (value == std.math.maxInt(u64) and dup) {
        pcmpeqdAllOnes(e, dst);
        return;
    }
    e.movImm(.rax, value);
    movqFromRax(e, dst);
    if (dup) sse2(e, 0x6c, dst, dst); // PUNPCKLQDQ
}

/// Loads arbitrary 128-bit constant `(lo, hi)` into `dst`. Clobbers `rax` (and `tmp` if !sse41).
fn loadConst128(e: *Encoder, dst: u3, tmp: u3, lo: u64, hi: u64) void {
    if (lo == hi) {
        loadConst64(e, dst, lo, true);
        return;
    }
    e.movImm(.rax, lo);
    movqFromRax(e, dst);
    if (sse41) {
        e.movImm(.rax, hi);
        e.bytes(&.{ 0x66, 0x48, 0x0f, 0x3a, 0x22, modrm(dst, 0), 1 }); // PINSRQ dst, rax, 1
    } else {
        e.movImm(.rax, hi);
        movqFromRax(e, tmp);
        sse2(e, 0x6c, dst, tmp); // PUNPCKLQDQ
    }
}

/// MOVDQU (Q = 1) or zero-extending MOVQ (Q = 0) xmm<index>, [r12 + disp32].
/// May satisfy the load from the cached `xmm0` (`e.vector`) if `xmm0` has not
/// been mutated yet.
fn loadVector(e: *Encoder, comptime index: u3, n: u5, q: bool) void {
    if (e.vector) |cached| {
        if (cached.register == n and (cached.full or !q)) {
            if (index != 0 or !q) e.bytes(&.{ if (q) 0x66 else 0xf3, 0x0f, if (q) 0x6f else 0x7e, 0xc0 | (@as(u8, index) << 3) });
            if (index == 0 and !q) e.vector.?.full = false;
            return;
        }
    }
    loadVectorMem(e, index, n, q);
    if (index == 0) e.vector = .{ .register = n, .full = q };
}

/// Unconditionally loads V[n] from Machine.regs.v memory without consulting `e.vector`.
fn loadVectorMem(e: *Encoder, comptime index: u3, n: u5, q: bool) void {
    e.bytes(&.{ 0xf3, 0x41, 0x0f, if (q) 0x6f else 0x7e, 0x84 | (@as(u8, index) << 3), 0x24 });
    e.dword(vecOff(n));
}

/// Stores full 128-bit `xmm0` to V[d] and updates `e.vector`.
fn storeVector0(e: *Encoder, d: u5) void {
    e.bytes(&.{ 0xf3, 0x41, 0x0f, 0x7f, 0x84, 0x24 });
    e.dword(vecOff(d));
    e.vector = .{ .register = d, .full = true };
}

fn pmovmskb(e: *Encoder, reg: Reg, xmm: u3) void {
    e.byte(0x66);
    e.rex(false, reg, .rax);
    e.bytes(&.{ 0x0f, 0xd7, 0xc0 | ((@as(u8, @intFromEnum(reg)) & 7) << 3) | xmm });
}

fn emitSetFpsrQc(e: *Encoder) void {
    // or dword [r12 + fpsr_offset], (1 << 27)
    e.bytes(&.{ 0x41, 0x81, 0x8c, 0x24 });
    e.dword(@intCast(fpsr_offset));
    e.dword(simd_util.qc);
}

// ---------------------------------------------------------------------------
// Shared vector primitives: comparisons, min/max, widening, narrowing, UZP
// ---------------------------------------------------------------------------

/// `dst = (dst == src)` for element size `0=B, 1=H, 2=S, 3=D`. Uses `tmp` for `D` without SSE4.1.
fn emitCmpEq(e: *Encoder, size: u2, dst: u3, src: u3, tmp: u3) void {
    switch (size) {
        0 => sse2(e, 0x74, dst, src), // PCMPEQB
        1 => sse2(e, 0x75, dst, src), // PCMPEQW
        2 => sse2(e, 0x76, dst, src), // PCMPEQD
        3 => if (sse41) {
            sse38(e, 0x29, dst, src); // PCMPEQQ
        } else {
            sse2(e, 0x76, dst, src); // PCMPEQD
            pshufd(e, tmp, dst, 0xb1); // [1,0,3,2]
            pand(e, dst, tmp);
        },
    }
}

/// `dst = (dst >_s src)` for element size `0=B, 1=H, 2=S, 3=D`.
/// For `size == 3` without SSE4.2, clobbers `tmp1`, `tmp2`, `tmp3` (and `src` is preserved).
fn emitCmpGtSigned(e: *Encoder, size: u2, dst: u3, src: u3, tmp1: u3, tmp2: u3, tmp3: u3) void {
    switch (size) {
        0 => sse2(e, 0x64, dst, src), // PCMPGTB
        1 => sse2(e, 0x65, dst, src), // PCMPGTW
        2 => sse2(e, 0x66, dst, src), // PCMPGTD
        3 => if (sse42) {
            sse38(e, 0x37, dst, src); // PCMPGTQ
        } else {
            // (a_hi >_s b_hi) | ((a_hi == b_hi) & (a_lo >_u b_lo))
            movdqa(e, tmp1, dst);
            sse2(e, 0x66, tmp1, src); // PCMPGTD: dwords 1,3 = a_hi >_s b_hi
            pshufd(e, tmp1, tmp1, 0xf5); // [1,1,3,3]
            movdqa(e, tmp2, dst);
            sse2(e, 0x76, tmp2, src); // PCMPEQD: dwords 1,3 = a_hi == b_hi
            pshufd(e, tmp2, tmp2, 0xf5); // [1,1,3,3]
            pcmpeqdAllOnes(e, tmp3);
            pslldImm(e, tmp3, 31); // 0x80000000 in each dword
            pxor(e, dst, tmp3);
            pxor(e, tmp3, src);
            sse2(e, 0x66, dst, tmp3); // dwords 0,2 = a_lo >_u b_lo
            pshufd(e, dst, dst, 0xa0); // [0,0,2,2]
            pand(e, dst, tmp2);
            por(e, dst, tmp1);
        },
    }
}

/// `dst = min/max(dst, src)` for `size` in `0=B, 1=H, 2=S`. Clobbers `tmp1`, `tmp2` if needed on !sse41.
fn emitMinMax(e: *Encoder, size: u2, unsigned: bool, is_max: bool, dst: u3, src: u3, tmp1: u3, tmp2: u3) void {
    switch (size) {
        0 => if (unsigned) {
            sse2(e, if (is_max) 0xde else 0xda, dst, src); // PMAXUB / PMINUB
        } else if (sse41) {
            sse38(e, if (is_max) 0x3c else 0x38, dst, src); // PMAXSB / PMINSB
        } else {
            // Flip sign bit of each byte (0x80) to convert signed <-> unsigned.
            loadConst64(e, tmp1, 0x80808080_80808080, true);
            pxor(e, dst, tmp1);
            movdqa(e, tmp2, src);
            pxor(e, tmp2, tmp1);
            sse2(e, if (is_max) 0xde else 0xda, dst, tmp2);
            pxor(e, dst, tmp1);
        },
        1 => if (!unsigned) {
            sse2(e, if (is_max) 0xee else 0xea, dst, src); // PMAXSW / PMINSW
        } else if (sse41) {
            sse38(e, if (is_max) 0x3e else 0x3a, dst, src); // PMAXUW / PMINUW
        } else {
            // Flip sign bit of each word (0x8000) to convert unsigned <-> signed.
            pcmpeqdAllOnes(e, tmp1);
            psllwImm(e, tmp1, 15);
            pxor(e, dst, tmp1);
            movdqa(e, tmp2, src);
            pxor(e, tmp2, tmp1);
            sse2(e, if (is_max) 0xee else 0xea, dst, tmp2);
            pxor(e, dst, tmp1);
        },
        2 => if (sse41) {
            const op: u8 = if (unsigned)
                (if (is_max) 0x3f else 0x3b) // PMAXUD / PMINUD
            else
                (if (is_max) 0x3d else 0x39); // PMAXSD / PMINSD
            sse38(e, op, dst, src);
        } else {
            // SSE2 32-bit min/max via PCMPGTD + blend.
            if (unsigned) {
                pcmpeqdAllOnes(e, tmp2);
                pslldImm(e, tmp2, 31); // 0x80000000
                movdqa(e, tmp1, dst);
                pxor(e, tmp1, tmp2);
                pxor(e, tmp2, src);
                if (is_max) sse2(e, 0x66, tmp1, tmp2) else sse2(e, 0x66, tmp2, tmp1);
                if (!is_max) movdqa(e, tmp1, tmp2);
            } else {
                movdqa(e, tmp1, if (is_max) dst else src);
                sse2(e, 0x66, tmp1, if (is_max) src else dst); // tmp1 = all 1s where dst wins
            }
            // result = (dst & tmp1) | (src & ~tmp1) = ((dst ^ src) & tmp1) ^ src
            pxor(e, dst, src);
            pand(e, dst, tmp1);
            pxor(e, dst, src);
        },
        3 => unreachable,
    }
}

/// Widens low 64 bits of `reg` from `size` (`0=8B->8H, 1=4H->4S, 2=2S->2D`) to 128 bits.
/// Uses `tmp` on baseline SSE2.
fn emitWidenLow(e: *Encoder, reg: u3, tmp: u3, size: u2, unsigned: bool) void {
    if (sse41) {
        const op: u8 = if (unsigned) switch (size) {
            0 => 0x30, // PMOVZXBW
            1 => 0x33, // PMOVZXWD
            2 => 0x35, // PMOVZXDQ
            3 => unreachable,
        } else switch (size) {
            0 => 0x20, // PMOVSXBW
            1 => 0x23, // PMOVSXWD
            2 => 0x25, // PMOVSXDQ
            3 => unreachable,
        };
        sse38(e, op, reg, reg);
        return;
    }
    if (unsigned) {
        pxor(e, tmp, tmp);
        sse2(e, switch (size) {
            0 => 0x60, // PUNPCKLBW
            1 => 0x61, // PUNPCKLWD
            2 => 0x62, // PUNPCKLDQ
            3 => unreachable,
        }, reg, tmp);
    } else switch (size) {
        0 => {
            sse2(e, 0x60, reg, reg); // PUNPCKLBW
            psrawImm(e, reg, 8);
        },
        1 => {
            sse2(e, 0x61, reg, reg); // PUNPCKLWD
            psradImm(e, reg, 16);
        },
        2 => {
            movdqa(e, tmp, reg);
            psradImm(e, tmp, 31);
            sse2(e, 0x62, reg, tmp); // PUNPCKLDQ
        },
        3 => unreachable,
    }
}

/// Truncates 128-bit wide lanes (`2*T`) in `reg` into low 64 bits (`T`).
/// Upper 64 bits of `reg` are unspecified after this call.
fn emitNarrowTrunc(e: *Encoder, reg: u3, size: u2) void {
    switch (size) {
        0 => { // 8x u16 -> 8x u8
            psllwImm(e, reg, 8);
            psrlwImm(e, reg, 8);
            sse2(e, 0x67, reg, reg); // PACKUSWB
        },
        1 => { // 4x u32 -> 4x u16
            pslldImm(e, reg, 16);
            psradImm(e, reg, 16);
            sse2(e, 0x6b, reg, reg); // PACKSSDW (no saturation since values fit in i16)
        },
        2 => { // 2x u64 -> 2x u32
            pshufd(e, reg, reg, 0x08); // [0, 2, 0, 0]
        },
        3 => unreachable,
    }
}

/// Emits UZP1 (`second=false`) or UZP2 (`second=true`) of `a` (`xmm[a]`) and `b` (`xmm[b]`)
/// into `a`. Clobbers `b`! If `!q`, clears upper 64 bits of `a`.
fn emitUzpInPlace(e: *Encoder, a: u3, b: u3, size: u2, q: bool, second: bool) void {
    switch (size) {
        0 => { // B
            if (q) {
                if (!second) {
                    psllwImm(e, a, 8);
                    psrlwImm(e, a, 8);
                    psllwImm(e, b, 8);
                    psrlwImm(e, b, 8);
                } else {
                    psrlwImm(e, a, 8);
                    psrlwImm(e, b, 8);
                }
                sse2(e, 0x67, a, b); // PACKUSWB
            } else {
                sse2(e, 0x6c, a, b); // PUNPCKLQDQ: [a0..a7, b0..b7]
                if (!second) {
                    psllwImm(e, a, 8);
                    psrlwImm(e, a, 8);
                } else {
                    psrlwImm(e, a, 8);
                }
                sse2(e, 0x67, a, a); // PACKUSWB
                movqXmm(e, a, a);
            }
        },
        1 => { // H
            if (q) {
                if (!second) {
                    pslldImm(e, a, 16);
                    psradImm(e, a, 16);
                    pslldImm(e, b, 16);
                    psradImm(e, b, 16);
                } else {
                    psradImm(e, a, 16);
                    psradImm(e, b, 16);
                }
                sse2(e, 0x6b, a, b); // PACKSSDW
            } else {
                sse2(e, 0x6c, a, b); // PUNPCKLQDQ: [a0..a3, b0..b3]
                if (!second) {
                    pslldImm(e, a, 16);
                    psradImm(e, a, 16);
                } else {
                    psradImm(e, a, 16);
                }
                sse2(e, 0x6b, a, a); // PACKSSDW
                movqXmm(e, a, a);
            }
        },
        2 => { // S
            if (q) {
                shufps(e, a, b, if (second) 0xdd else 0x88);
            } else {
                sse2(e, 0x62, a, b); // PUNPCKLDQ: [a0, b0, a1, b1]
                if (second) psrldq(e, a, 8) else movqXmm(e, a, a);
            }
        },
        3 => { // D (always q=1)
            sse2(e, if (second) 0x6d else 0x6c, a, b); // PUNPCKHQDQ / PUNPCKLQDQ
        },
    }
}

/// Multiplies lanes of `xmm0` and `xmm1` into `xmm0` for `size` in `0=B, 1=H, 2=S`.
/// Clobbers `xmm1`, `xmm2`.
fn emitLaneMul(e: *Encoder, size: u2) void {
    switch (size) {
        0 => { // 8-bit wrapping multiply via even/odd 16-bit PMULLW
            movdqa(e, 2, 0);
            sse2(e, 0xd5, 2, 1); // PMULLW xmm2, xmm1 (low byte of each word = even product)
            psllwImm(e, 2, 8);
            psrlwImm(e, 2, 8);
            psrlwImm(e, 0, 8);
            psrlwImm(e, 1, 8);
            sse2(e, 0xd5, 0, 1); // PMULLW xmm0, xmm1 (low byte = odd product)
            psllwImm(e, 0, 8);
            por(e, 0, 2);
        },
        1 => sse2(e, 0xd5, 0, 1), // PMULLW
        2 => if (sse41) {
            sse38(e, 0x40, 0, 1); // PMULLD
        } else {
            movdqa(e, 2, 0);
            sse2(e, 0xf4, 2, 1); // PMULUDQ: even dwords -> q0[31:0], q1[31:0]
            psrlqImm(e, 0, 32);
            psrlqImm(e, 1, 32);
            sse2(e, 0xf4, 0, 1); // PMULUDQ: odd dwords -> q0[31:0], q1[31:0]
            pshufd(e, 2, 2, 0x08); // [p0, p2, ...]
            pshufd(e, 0, 0, 0x08); // [p1, p3, ...]
            sse2(e, 0x62, 2, 0); // PUNPCKLDQ: [p0, p1, p2, p3]
            movdqa(e, 0, 2);
        },
        3 => unreachable,
    }
}

/// Broadcasts lane 0 of `xmm0` across all lanes of `xmm0` for `size` in `0..3`. Clobbers `xmm1`.
fn emitBroadcastLane0(e: *Encoder, size: u2, q: bool) void {
    switch (size) {
        0 => {
            if (avx2) {
                vex38(e, false, 0x78, 0, 0, 0); // VPBROADCASTB xmm0, xmm0
            } else if (ssse3) {
                pxor(e, 1, 1);
                sse38(e, 0x00, 0, 1); // PSHUFB xmm0, 0
            } else {
                sse2(e, 0x60, 0, 0); // PUNPCKLBW
                pshuflw(e, 0, 0, 0);
                if (q) sse2(e, 0x6c, 0, 0); // PUNPCKLQDQ
            }
        },
        1 => {
            if (avx2) {
                vex38(e, false, 0x79, 0, 0, 0); // VPBROADCASTW xmm0, xmm0
            } else {
                pshuflw(e, 0, 0, 0);
                if (q) sse2(e, 0x6c, 0, 0); // PUNPCKLQDQ
            }
        },
        2 => pshufd(e, 0, 0, 0),
        3 => sse2(e, 0x6c, 0, 0), // PUNPCKLQDQ
    }
    if (!q) movqXmm(e, 0, 0);
}

// ---------------------------------------------------------------------------
// 1. AES
// ---------------------------------------------------------------------------

fn emitAes(e: *Encoder, op: *const Op, pc: u64) bool {
    if (!aes_ni) return false;
    const decoded = crypto.decode(op.word, pc) orelse return false;
    if (decoded.run != op.run) return false;
    const kind: u2 = @truncate(op.word >> 12);
    const d: u5 = @truncate(op.word);
    const n: u5 = @truncate(op.word >> 5);
    if (kind < 2) {
        loadVector(e, 0, d, true);
        loadVector(e, 1, n, true);
        pxor(e, 0, 1); // round key
        pxor(e, 1, 1);
        sse38(e, if (kind == 0) 0xdd else 0xdf, 0, 1); // AESENCLAST / AESDECLAST
    } else {
        loadVector(e, 0, n, true);
        if (kind == 2) {
            // AESENC(AESDECLAST(x, 0), 0) leaves only MixColumns.
            pxor(e, 1, 1);
            sse38(e, 0xdf, 0, 1);
            sse38(e, 0xdc, 0, 1);
        } else {
            sse38(e, 0xdb, 0, 0); // AESIMC
        }
    }
    storeVector0(e, d);
    return true;
}

// ---------------------------------------------------------------------------
// 2. EXT, TBL/TBX, ZIP/UZP/TRN
// ---------------------------------------------------------------------------

fn emitExt(e: *Encoder, op: *const Op, pc: u64) bool {
    const decoded = crypto.decode(op.word, pc) orelse return false;
    if (decoded.run != op.run) return false;
    const word = op.word;
    const q = word & (1 << 30) != 0;
    const imm4: u4 = @truncate(word >> 11);
    const d: u5 = @truncate(word);
    const n: u5 = @truncate(word >> 5);
    const m: u5 = @truncate(word >> 16);

    if (imm4 == 0) {
        loadVector(e, 0, n, q);
        storeVector0(e, d);
        return true;
    }
    if (!q) {
        loadVector(e, 0, n, false);
        loadVector(e, 1, m, false);
        sse2(e, 0x6c, 0, 1); // PUNPCKLQDQ: [Vn_lo, Vm_lo]
        psrldq(e, 0, imm4);
        movqXmm(e, 0, 0);
        storeVector0(e, d);
        return true;
    }
    if (ssse3) {
        // PALIGNR dst, src, imm8 computes ((dst << 128) | src) >> (imm8 * 8).
        // ARM64 EXT(Vn, Vm, imm4) has Vm high, Vn low.
        loadVector(e, 0, m, true);
        loadVector(e, 1, n, true);
        sse3a(e, 0x0f, 0, 1, imm4);
    } else {
        loadVector(e, 0, n, true);
        loadVector(e, 1, m, true);
        psrldq(e, 0, imm4);
        pslldq(e, 1, @as(u8, 16) - imm4);
        por(e, 0, 1);
    }
    storeVector0(e, d);
    return true;
}

fn emitTable(e: *Encoder, op: *const Op, pc: u64) bool {
    if (!ssse3) return false;
    const decoded = crypto.decode(op.word, pc) orelse return false;
    if (decoded.run != op.run) return false;
    const word = op.word;
    const q = word & (1 << 30) != 0;
    const extend = word & (1 << 12) != 0;
    const count: u3 = @as(u3, @intCast((word >> 13) & 3)) + 1;
    const d: u5 = @truncate(word);
    const n: u5 = @truncate(word >> 5);
    const m: u5 = @truncate(word >> 16);

    // Load indices into xmm1 (from cache if m is cached, else memory).
    // Safe against d aliasing any source since V[d] is written only at the end.
    loadVector(e, 1, m, q);
    // 0x70: PADDUSB maps 0..15 -> 0x70..0x7f (bit 7 = 0, low nibble preserved),
    // and 16..255 -> 0x80..0xff (bit 7 = 1, PSHUFB outputs 0).
    loadConst64(e, 2, 0x70707070_70707070, true);
    e.vector = null;

    // Table 0
    loadVectorMem(e, 0, n, true);
    movdqa(e, 3, 1);
    sse2(e, 0xdc, 3, 2); // PADDUSB xmm3, 0x70
    sse38(e, 0x00, 0, 3); // PSHUFB xmm0, xmm3

    // Tables 1..count-1
    var k: u3 = 1;
    while (k < count) : (k += 1) {
        const sub_const: u64 = (@as(u64, k) * 0x10) * 0x01010101_01010101;
        loadConst64(e, 4, sub_const, true);
        movdqa(e, 5, 1);
        sse2(e, 0xf8, 5, 4); // PSUBB xmm5, 16*k
        sse2(e, 0xdc, 5, 2); // PADDUSB xmm5, 0x70
        loadVectorMem(e, 3, n +% @as(u5, k), true);
        sse38(e, 0x00, 3, 5); // PSHUFB xmm3, xmm5
        por(e, 0, 3);
    }

    if (extend) {
        // TBX: where orig idx >= 16*count, keep old V[d].
        loadVectorMem(e, 3, d, q);
        const bias: u8 = @intCast(0x80 - @as(u16, count) * 16);
        loadConst64(e, 4, @as(u64, bias) * 0x01010101_01010101, true);
        sse2(e, 0xdc, 1, 4); // PADDUSB xmm1, bias
        pxor(e, 4, 4);
        sse2(e, 0x64, 4, 1); // PCMPGTB xmm4, xmm1 (0xff where bit 7 == 1)
        pand(e, 3, 4);
        por(e, 0, 3);
    }
    if (!q) movqXmm(e, 0, 0);
    storeVector0(e, d);
    return true;
}

fn emitPermute(e: *Encoder, op: *const Op, pc: u64) bool {
    const decoded = crypto.decode(op.word, pc) orelse return false;
    if (decoded.run != op.run) return false;
    const word = op.word;
    const q = word & (1 << 30) != 0;
    const size: u2 = @truncate(word >> 22);
    const perm: u2 = @truncate(word >> 12); // 1=UZP, 2=TRN, 3=ZIP
    const second = word & (1 << 14) != 0;
    const d: u5 = @truncate(word);
    const n: u5 = @truncate(word >> 5);
    const m: u5 = @truncate(word >> 16);

    loadVector(e, 0, n, q);
    loadVector(e, 1, m, q);

    switch (perm) {
        1 => emitUzpInPlace(e, 0, 1, size, q, second), // UZP1/UZP2
        2 => { // TRN1/TRN2
            switch (size) {
                0 => {
                    if (!second) {
                        psllwImm(e, 0, 8);
                        psrlwImm(e, 0, 8);
                        psllwImm(e, 1, 8);
                    } else {
                        psrlwImm(e, 0, 8);
                        psrlwImm(e, 1, 8);
                        psllwImm(e, 1, 8);
                    }
                    por(e, 0, 1);
                    if (!q) movqXmm(e, 0, 0);
                },
                1 => {
                    if (!second) {
                        pslldImm(e, 0, 16);
                        psrldImm(e, 0, 16);
                        pslldImm(e, 1, 16);
                    } else {
                        psrldImm(e, 0, 16);
                        psrldImm(e, 1, 16);
                        pslldImm(e, 1, 16);
                    }
                    por(e, 0, 1);
                    if (!q) movqXmm(e, 0, 0);
                },
                2 => {
                    if (!q) {
                        sse2(e, 0x62, 0, 1); // PUNPCKLDQ: [a0, b0, a1, b1]
                        if (second) psrldq(e, 0, 8) else movqXmm(e, 0, 0);
                    } else {
                        movdqa(e, 2, 0);
                        sse2(e, 0x62, 0, 1); // [a0, b0, a1, b1]
                        sse2(e, 0x6a, 2, 1); // [a2, b2, a3, b3]
                        sse2(e, if (second) 0x6d else 0x6c, 0, 2); // PUNPCKHQDQ / PUNPCKLQDQ
                    }
                },
                3 => sse2(e, if (second) 0x6d else 0x6c, 0, 1), // 2D: same as ZIP1/ZIP2
            }
        },
        3 => { // ZIP1/ZIP2
            if (q) {
                const ops_lo = [4]u8{ 0x60, 0x61, 0x62, 0x6c };
                const ops_hi = [4]u8{ 0x68, 0x69, 0x6a, 0x6d };
                sse2(e, if (second) ops_hi[size] else ops_lo[size], 0, 1);
            } else {
                const ops_lo = [4]u8{ 0x60, 0x61, 0x62, 0x6c };
                sse2(e, ops_lo[size], 0, 1);
                if (second) psrldq(e, 0, 8) else movqXmm(e, 0, 0);
            }
        },
        else => return false,
    }
    storeVector0(e, d);
    return true;
}

// ---------------------------------------------------------------------------
// 3. Modified Immediate (MOVI, MVNI, ORR imm, BIC imm, FMOV vec imm)
// ---------------------------------------------------------------------------

fn emitModifiedImm(e: *Encoder, op: *const Op, pc: u64) bool {
    const decoded = transfer.decode(op.word, pc) orelse return false;
    if (decoded.run != op.run) return false;
    const word = op.word;
    const q = word & (1 << 30) != 0;
    const op_bit = word & (1 << 29) != 0;
    const cmode: u4 = @truncate(word >> 12);
    const o2 = word & (1 << 11) != 0;
    const d: u5 = @truncate(word);
    const imm64 = decoded.imm;

    const is_or = !o2 and cmode < 12 and (cmode & 1) != 0 and !op_bit;
    const is_bic = !o2 and cmode < 12 and (cmode & 1) != 0 and op_bit;

    if (is_or) {
        loadVector(e, 0, d, q);
        if (imm64 != 0) {
            loadConst64(e, 1, imm64, q);
            por(e, 0, 1);
        }
    } else if (is_bic) {
        loadVector(e, 0, d, q);
        if (imm64 != 0) {
            loadConst64(e, 1, imm64, q);
            pandn(e, 1, 0); // xmm1 = ~imm & Vd
            if (q) movdqa(e, 0, 1) else movqXmm(e, 0, 1);
        }
    } else {
        loadConst64(e, 0, imm64, q);
    }
    storeVector0(e, d);
    return true;
}

// ---------------------------------------------------------------------------
// 4. Copy / Insert / Extract / Broadcast (DUP, INS, UMOV, SMOV)
// ---------------------------------------------------------------------------

/// Extracts lane `idx` of size `0=B, 1=H, 2=S, 3=D` from guest vector `n` into `rax` (zero-extended).
/// Preserves `xmm0` and `e.vector`.
fn extractLaneToRax(e: *Encoder, n: u5, size: u2, idx: u4) void {
    const elem_bytes: usize = @as(usize, 1) << size;
    const byte_off: u32 = vecOff(n) + @as(u32, idx) * @as(u32, @intCast(elem_bytes));
    const in_xmm0 = if (e.vector) |c| c.register == n and (c.full or @as(usize, idx) * elem_bytes < 8) else false;
    if (in_xmm0) {
        switch (size) {
            0 => if (sse41) {
                e.bytes(&.{ 0x66, 0x0f, 0x3a, 0x14, modrm(0, 0), idx }); // PEXTRB eax, xmm0, idx
                return;
            },
            1 => {
                e.bytes(&.{ 0x66, 0x0f, 0xc5, modrm(0, 0), idx }); // PEXTRW eax, xmm0, idx
                return;
            },
            2 => {
                if (idx == 0) {
                    movdToEax(e, 0);
                    return;
                } else if (sse41) {
                    e.bytes(&.{ 0x66, 0x0f, 0x3a, 0x16, modrm(0, 0), idx }); // PEXTRD eax, xmm0, idx
                    return;
                }
            },
            3 => {
                if (idx == 0) {
                    movqToRax(e, 0);
                    return;
                } else if (sse41) {
                    e.bytes(&.{ 0x66, 0x48, 0x0f, 0x3a, 0x16, modrm(0, 0), idx }); // PEXTRQ rax, xmm0, idx
                    return;
                }
            },
        }
    }
    switch (size) {
        0 => { // MOVZX eax, byte [r12 + disp32]
            e.bytes(&.{ 0x41, 0x0f, 0xb6, 0x84, 0x24 });
            e.dword(byte_off);
        },
        1 => { // MOVZX eax, word [r12 + disp32]
            e.bytes(&.{ 0x41, 0x0f, 0xb7, 0x84, 0x24 });
            e.dword(byte_off);
        },
        2 => e.load(.rax, byte_off, false),
        3 => e.load(.rax, byte_off, true),
    }
}

/// Inserts `rax` into lane `idx` of `V[d]` (preserving all other lanes).
fn insertRaxToLane(e: *Encoder, d: u5, size: u2, idx: u4) void {
    const elem_bytes: usize = @as(usize, 1) << size;
    const byte_off: u32 = vecOff(d) + @as(u32, idx) * @as(u32, @intCast(elem_bytes));
    if (size == 1 or sse41) {
        loadVector(e, 0, d, true);
        switch (size) {
            0 => e.bytes(&.{ 0x66, 0x0f, 0x3a, 0x20, modrm(0, 0), idx }), // PINSRB xmm0, eax, idx
            1 => e.bytes(&.{ 0x66, 0x0f, 0xc4, modrm(0, 0), idx }), // PINSRW xmm0, eax, idx
            2 => e.bytes(&.{ 0x66, 0x0f, 0x3a, 0x22, modrm(0, 0), idx }), // PINSRD xmm0, eax, idx
            3 => e.bytes(&.{ 0x66, 0x48, 0x0f, 0x3a, 0x22, modrm(0, 0), idx }), // PINSRQ xmm0, rax, idx
        }
        storeVector0(e, d);
    } else {
        // Baseline SSE2 direct lane store to memory.
        switch (size) {
            0 => { // mov byte [r12 + disp32], al
                e.bytes(&.{ 0x41, 0x88, 0x84, 0x24 });
                e.dword(byte_off);
            },
            1 => unreachable,
            2 => e.store(byte_off, .rax, false),
            3 => e.store(byte_off, .rax, true),
        }
        e.vector = null;
    }
}

fn emitCopy(e: *Encoder, op: *const Op, pc: u64) bool {
    const decoded = transfer.decode(op.word, pc) orelse return false;
    if (decoded.run != op.run) return false;
    const word = op.word;
    const scalar = word & 0xffe0fc00 == 0x5e000400;
    const q = word & (1 << 30) != 0;
    const imm5: u5 = @truncate(word >> 16);
    const size: u2 = @intCast(@ctz(@as(u4, @truncate(imm5))));
    const imm4: u4 = @truncate(word >> 11);
    const element_op = word & (1 << 29) != 0;
    const d: u5 = @truncate(word);
    const n: u5 = @truncate(word >> 5);
    const dst_idx: u4 = @truncate(imm5 >> (@as(u3, size) + 1));
    const src_idx: u4 = if (!scalar and element_op) @truncate(imm4 >> size) else dst_idx;

    if (scalar) {
        // DUP (scalar): V[d] = zero_extend(elem(V[n], src_idx))
        if (size == 3) {
            loadVector(e, 0, n, true);
            if (src_idx == 1) psrldq(e, 0, 8) else movqXmm(e, 0, 0);
        } else {
            extractLaneToRax(e, n, size, src_idx);
            movdFromEax(e, 0);
        }
        storeVector0(e, d);
        return true;
    }

    if (element_op) {
        // INS (element): V[d][dst_idx] = V[n][src_idx]
        if (size == 3) {
            loadVector(e, 0, d, true);
            loadVector(e, 1, n, true);
            switch ((@as(u2, @truncate(dst_idx)) << 1) | @as(u2, @truncate(src_idx))) {
                0b00 => {
                    shufpd(e, 1, 0, 0b10); // [Vn[0], Vd[1]]
                    movdqa(e, 0, 1);
                },
                0b01 => {
                    shufpd(e, 1, 0, 0b11); // [Vn[1], Vd[1]]
                    movdqa(e, 0, 1);
                },
                0b10 => sse2(e, 0x6c, 0, 1), // PUNPCKLQDQ: [Vd[0], Vn[0]]
                0b11 => shufpd(e, 0, 1, 0b10), // [Vd[0], Vn[1]]
            }
            storeVector0(e, d);
            return true;
        }
        extractLaneToRax(e, n, size, src_idx);
        insertRaxToLane(e, d, size, dst_idx);
        return true;
    }

    switch (imm4) {
        0 => { // DUP (element)
            if (size == 2) {
                loadVector(e, 0, n, true);
                const shuf: u8 = @as(u8, src_idx) * 0x55;
                pshufd(e, 0, 0, shuf);
                if (!q) movqXmm(e, 0, 0);
            } else if (size == 3) {
                loadVector(e, 0, n, true);
                shufpd(e, 0, 0, if (src_idx == 0) 0b00 else 0b11);
            } else if (size == 1 and src_idx < 4) {
                loadVector(e, 0, n, false);
                pshuflw(e, 0, 0, @as(u8, src_idx) * 0x55);
                if (q) sse2(e, 0x6c, 0, 0) else movqXmm(e, 0, 0);
            } else if (size == 1) {
                loadVector(e, 0, n, true);
                pshufhw(e, 0, 0, @as(u8, src_idx - 4) * 0x55);
                if (q) sse2(e, 0x6d, 0, 0) else psrldq(e, 0, 8);
            } else { // size == 0 (B)
                if (src_idx == 0 and (avx2 or ssse3)) {
                    loadVector(e, 0, n, false);
                } else {
                    extractLaneToRax(e, n, 0, src_idx);
                    movdFromEax(e, 0);
                }
                emitBroadcastLane0(e, 0, q);
            }
            storeVector0(e, d);
            return true;
        },
        1 => { // DUP (general)
            e.readCached(.rax, n, false, size == 3);
            if (size == 3) movqFromRax(e, 0) else movdFromEax(e, 0);
            emitBroadcastLane0(e, size, q);
            storeVector0(e, d);
            return true;
        },
        3 => { // INS (general)
            e.readCached(.rax, n, false, size == 3);
            insertRaxToLane(e, d, size, dst_idx);
            return true;
        },
        7 => { // UMOV
            if (d == 31) return true;
            extractLaneToRax(e, n, size, src_idx);
            e.invalidateGuest(d);
            e.store(gprOff(d), .rax, true);
            return true;
        },
        5 => { // SMOV
            if (d == 31) return true;
            extractLaneToRax(e, n, size, src_idx);
            switch (size) {
                0 => if (q) e.bytes(&.{ 0x48, 0x0f, 0xbe, 0xc0 }) else e.bytes(&.{ 0x0f, 0xbe, 0xc0 }),
                1 => if (q) e.bytes(&.{ 0x48, 0x0f, 0xbf, 0xc0 }) else e.bytes(&.{ 0x0f, 0xbf, 0xc0 }),
                2 => e.bytes(&.{ 0x48, 0x63, 0xc0 }), // MOVSXD rax, eax
                3 => unreachable,
            }
            e.invalidateGuest(d);
            e.store(gprOff(d), .rax, true);
            return true;
        },
        else => return false,
    }
}

// ---------------------------------------------------------------------------
// 5. Across-lane Reductions (UMINV, UMAXV, SMINV, SMAXV, ADDV, UADDLV, SADDLV)
//    and Scalar ADDP
// ---------------------------------------------------------------------------

fn emitScalarAddp(e: *Encoder, op: *const Op, pc: u64) bool {
    const decoded = isa.decode(op.word, pc) orelse return false;
    if (decoded.run != op.run) return false;
    const d: u5 = @truncate(op.word);
    const n: u5 = @truncate(op.word >> 5);
    loadVector(e, 0, n, true);
    movdqa(e, 1, 0);
    psrldq(e, 1, 8);
    sse2(e, 0xd4, 0, 1); // PADDQ
    movqXmm(e, 0, 0);
    storeVector0(e, d);
    return true;
}

fn emitReduce(e: *Encoder, op: *const Op, pc: u64) bool {
    const decoded = isa.decode(op.word, pc) orelse return false;
    if (decoded.run != op.run) return false;
    const word = op.word;
    const q = word & (1 << 30) != 0;
    const unsigned = word & (1 << 29) != 0;
    const size: u2 = @truncate(word >> 22);
    const opcode: u5 = @truncate(word >> 12);
    const d: u5 = @truncate(word);
    const n: u5 = @truncate(word >> 5);

    loadVector(e, 0, n, q);

    if (opcode == 3) {
        // UADDLV / SADDLV: sum into 2*T scalar
        if (size == 0 and unsigned) {
            pxor(e, 1, 1);
            sse2(e, 0xf6, 0, 1); // PSADBW: word 0 = sum(b0..b7), word 4 = sum(b8..b15)
            if (q) {
                movdqa(e, 1, 0);
                psrldq(e, 1, 8);
                sse2(e, 0xfd, 0, 1); // PADDW
            }
            pslldq(e, 0, 14);
            psrldq(e, 0, 14);
            storeVector0(e, d);
            return true;
        }
        // General widening reduction: widen low (and high if q), sum wide lanes, log-reduce.
        if (q) {
            movdqa(e, 1, 0);
            psrldq(e, 1, 8);
            emitWidenLow(e, 0, 2, size, unsigned);
            emitWidenLow(e, 1, 2, size, unsigned);
            const add_w = ([3]u8{ 0xfd, 0xfe, 0xd4 })[size]; // PADDW / PADDD / PADDQ
            sse2(e, add_w, 0, 1);
        } else {
            emitWidenLow(e, 0, 2, size, unsigned);
        }
        const add_w = ([3]u8{ 0xfd, 0xfe, 0xd4 })[size];
        // Now xmm0 holds: size=0 -> 8x u16, size=1 -> 4x u32, size=2 -> 2x u64.
        movdqa(e, 1, 0);
        psrldq(e, 1, 8);
        sse2(e, add_w, 0, 1);
        if (size <= 1) {
            movdqa(e, 1, 0);
            psrldq(e, 1, 4);
            sse2(e, add_w, 0, 1);
        }
        if (size == 0) {
            movdqa(e, 1, 0);
            psrldq(e, 1, 2);
            sse2(e, add_w, 0, 1);
        }
        const clear_shift: u8 = switch (size) { 0 => 14, 1 => 12, 2 => 8, 3 => unreachable };
        pslldq(e, 0, clear_shift);
        psrldq(e, 0, clear_shift);
        storeVector0(e, d);
        return true;
    }

    if (opcode == 27 and !unsigned) {
        // ADDV
        if (size == 0) {
            pxor(e, 1, 1);
            sse2(e, 0xf6, 0, 1); // PSADBW
            if (q) {
                movdqa(e, 1, 0);
                psrldq(e, 1, 8);
                sse2(e, 0xfd, 0, 1); // PADDW
            }
            pslldq(e, 0, 15);
            psrldq(e, 0, 15);
            storeVector0(e, d);
            return true;
        }
        const add_op = ([3]u8{ 0xfc, 0xfd, 0xfe })[size];
        if (q) {
            movdqa(e, 1, 0);
            psrldq(e, 1, 8);
            sse2(e, add_op, 0, 1);
        }
        movdqa(e, 1, 0);
        psrldq(e, 1, 4);
        sse2(e, add_op, 0, 1);
        if (size == 1) {
            movdqa(e, 1, 0);
            psrldq(e, 1, 2);
            sse2(e, add_op, 0, 1);
        }
        const clear_shift: u8 = if (size == 1) 14 else 12;
        pslldq(e, 0, clear_shift);
        psrldq(e, 0, clear_shift);
        storeVector0(e, d);
        return true;
    }

    if (opcode == 10 or opcode == 26) {
        // UMAXV / SMAXV (10) or UMINV / SMINV (26)
        const is_max = opcode == 10;
        if (q) {
            movdqa(e, 1, 0);
            psrldq(e, 1, 8);
            emitMinMax(e, size, unsigned, is_max, 0, 1, 2, 3);
        }
        movdqa(e, 1, 0);
        psrldq(e, 1, 4);
        emitMinMax(e, size, unsigned, is_max, 0, 1, 2, 3);
        if (size <= 1) {
            movdqa(e, 1, 0);
            psrldq(e, 1, 2);
            emitMinMax(e, size, unsigned, is_max, 0, 1, 2, 3);
        }
        if (size == 0) {
            movdqa(e, 1, 0);
            psrldq(e, 1, 1);
            emitMinMax(e, size, unsigned, is_max, 0, 1, 2, 3);
        }
        const clear_shift: u8 = switch (size) { 0 => 15, 1 => 14, 2 => 12, 3 => unreachable };
        pslldq(e, 0, clear_shift);
        psrldq(e, 0, clear_shift);
        storeVector0(e, d);
        return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// 6. Two-Register Miscellaneous (REV, UADDLP/SADDLP/UADALP/SADALP, CNT, NOT,
//    CM* #0, ABS, NEG, XTN/XTN2, SQXTUN/SQXTUN2, SHLL)
// ---------------------------------------------------------------------------

fn emitMisc(e: *Encoder, op: *const Op, pc: u64) bool {
    const decoded = isa.decode(op.word, pc) orelse return false;
    if (decoded.run != op.run) return false;
    const word = op.word;
    const scalar = word & 0xdf3e0c00 == 0x5e200800;
    const q = word & (1 << 30) != 0;
    const unsigned = word & (1 << 29) != 0;
    const size: u2 = @truncate(word >> 22);
    const opcode: u5 = @truncate(word >> 12);
    const d: u5 = @truncate(word);
    const n: u5 = @truncate(word >> 5);

    switch (opcode) {
        0 => { // REV64 (!u) / REV32 (u)
            if (scalar) return false;
            loadVector(e, 0, n, q);
            if (!unsigned) { // REV64
                switch (size) {
                    0 => {
                        // Swap bytes within 16-bit words, then reverse words within 64-bit lanes.
                        movdqa(e, 1, 0);
                        psllwImm(e, 0, 8);
                        psrlwImm(e, 1, 8);
                        por(e, 0, 1);
                        pshuflw(e, 0, 0, 0x1b);
                        if (q) pshufhw(e, 0, 0, 0x1b);
                    },
                    1 => {
                        pshuflw(e, 0, 0, 0x1b);
                        if (q) pshufhw(e, 0, 0, 0x1b);
                    },
                    2 => pshufd(e, 0, 0, 0xb1),
                    3 => unreachable,
                }
            } else { // REV32
                switch (size) {
                    0 => {
                        movdqa(e, 1, 0);
                        psllwImm(e, 0, 8);
                        psrlwImm(e, 1, 8);
                        por(e, 0, 1);
                        pshuflw(e, 0, 0, 0xb1);
                        if (q) pshufhw(e, 0, 0, 0xb1);
                    },
                    1 => {
                        pshuflw(e, 0, 0, 0xb1);
                        if (q) pshufhw(e, 0, 0, 0xb1);
                    },
                    else => unreachable,
                }
            }
            if (!q) movqXmm(e, 0, 0);
            storeVector0(e, d);
            return true;
        },
        1 => { // REV16 (!u, size=0)
            if (scalar or unsigned) return false;
            loadVector(e, 0, n, q);
            movdqa(e, 1, 0);
            psllwImm(e, 0, 8);
            psrlwImm(e, 1, 8);
            por(e, 0, 1);
            if (!q) movqXmm(e, 0, 0);
            storeVector0(e, d);
            return true;
        },
        2, 6 => { // SADDLP / UADDLP (2), SADALP / UADALP (6)
            if (scalar) return false;
            const accumulate = opcode == 6;
            loadVector(e, 0, n, q);
            switch (size) {
                0 => if (unsigned) {
                    if (ssse3) {
                        loadConst64(e, 1, 0x01010101_01010101, q);
                        sse38(e, 0x04, 0, 1); // PMADDUBSW (max 510, never saturates)
                    } else {
                        movdqa(e, 1, 0);
                        psllwImm(e, 0, 8);
                        psrlwImm(e, 0, 8);
                        psrlwImm(e, 1, 8);
                        sse2(e, 0xfd, 0, 1); // PADDW
                    }
                } else {
                    movdqa(e, 1, 0);
                    psllwImm(e, 0, 8);
                    psrawImm(e, 0, 8);
                    psrawImm(e, 1, 8);
                    sse2(e, 0xfd, 0, 1); // PADDW
                },
                1 => {
                    movdqa(e, 1, 0);
                    pslldImm(e, 0, 16);
                    if (unsigned) {
                        psrldImm(e, 0, 16);
                        psrldImm(e, 1, 16);
                    } else {
                        psradImm(e, 0, 16);
                        psradImm(e, 1, 16);
                    }
                    sse2(e, 0xfe, 0, 1); // PADDD
                },
                2 => if (unsigned) {
                    movdqa(e, 1, 0);
                    psllqImm(e, 0, 32);
                    psrlqImm(e, 0, 32);
                    psrlqImm(e, 1, 32);
                    sse2(e, 0xd4, 0, 1); // PADDQ
                } else if (sse41) {
                    pshufd(e, 1, 0, 0x0d); // [d1, d3, ...]
                    pshufd(e, 0, 0, 0x08); // [d0, d2, ...]
                    sse38(e, 0x25, 0, 0); // PMOVSXDQ
                    sse38(e, 0x25, 1, 1); // PMOVSXDQ
                    sse2(e, 0xd4, 0, 1); // PADDQ
                } else {
                    movdqa(e, 1, 0);
                    psradImm(e, 1, 31); // sign dwords
                    pshufd(e, 2, 0, 0x08); // [d0, d2, ...]
                    pshufd(e, 3, 1, 0x08); // [s0, s2, ...]
                    sse2(e, 0x62, 2, 3); // [d0, s0, d2, s2]
                    pshufd(e, 0, 0, 0x0d); // [d1, d3, ...]
                    pshufd(e, 1, 1, 0x0d); // [s1, s3, ...]
                    sse2(e, 0x62, 0, 1); // [d1, s1, d3, s3]
                    sse2(e, 0xd4, 0, 2); // PADDQ
                },
                3 => unreachable,
            }
            if (accumulate) {
                loadVectorMem(e, 1, d, q);
                sse2(e, ([3]u8{ 0xfd, 0xfe, 0xd4 })[size], 0, 1);
            }
            if (!q) movqXmm(e, 0, 0);
            storeVector0(e, d);
            return true;
        },
        5 => { // CNT (!u, size=0) or NOT (u, size=0)
            if (scalar) return false;
            if (unsigned) {
                if (size != 0) return false; // RBIT stays on interpreter
                loadVector(e, 0, n, q);
                pcmpeqdAllOnes(e, 1);
                pxor(e, 0, 1);
                if (!q) movqXmm(e, 0, 0);
                storeVector0(e, d);
                return true;
            }
            // CNT (popcount per byte)
            loadVector(e, 0, n, q);
            if (ssse3) {
                loadConst128(e, 1, 4, 0x03020201_02010100, 0x04030302_03020201);
                loadConst64(e, 2, 0x0f0f0f0f_0f0f0f0f, true);
                movdqa(e, 3, 0);
                pand(e, 0, 2); // low nibbles
                psrlwImm(e, 3, 4);
                pand(e, 3, 2); // high nibbles
                movdqa(e, 4, 1);
                sse38(e, 0x00, 1, 0); // PSHUFB lut, lo
                sse38(e, 0x00, 4, 3); // PSHUFB lut, hi
                sse2(e, 0xfc, 1, 4); // PADDB
                if (q) movdqa(e, 0, 1) else movqXmm(e, 0, 1);
            } else {
                // SSE2 SWAR byte popcount
                loadConst64(e, 2, 0x55555555_55555555, true);
                movdqa(e, 1, 0);
                psrlwImm(e, 1, 1);
                pand(e, 1, 2);
                sse2(e, 0xf8, 0, 1); // PSUBB: x = x - ((x >> 1) & 0x55)

                loadConst64(e, 2, 0x33333333_33333333, true);
                movdqa(e, 1, 0);
                pand(e, 0, 2);
                psrlwImm(e, 1, 2);
                pand(e, 1, 2);
                sse2(e, 0xfc, 0, 1); // PADDB: x = (x & 0x33) + ((x >> 2) & 0x33)

                loadConst64(e, 2, 0x0f0f0f0f_0f0f0f0f, true);
                movdqa(e, 1, 0);
                psrlwImm(e, 1, 4);
                sse2(e, 0xfc, 0, 1); // PADDB
                pand(e, 0, 2);
                if (!q) movqXmm(e, 0, 0);
            }
            storeVector0(e, d);
            return true;
        },
        8, 9, 10 => { // CMGT #0 (8,!u), CMGE #0 (8,u), CMEQ #0 (9,!u), CMLE #0 (9,u), CMLT #0 (10,!u)
            const wide = q and !scalar;
            loadVector(e, 0, n, wide);
            pxor(e, 1, 1); // 0
            if (opcode == 9 and !unsigned) { // CMEQ #0
                emitCmpEq(e, size, 0, 1, 2);
            } else if (opcode == 8 and !unsigned) { // CMGT #0: x > 0
                emitCmpGtSigned(e, size, 0, 1, 2, 3, 4);
            } else if (opcode == 9 and unsigned) { // CMLE #0: !(x > 0)
                emitCmpGtSigned(e, size, 0, 1, 2, 3, 4);
                pcmpeqdAllOnes(e, 2);
                pxor(e, 0, 2);
            } else if (opcode == 10 and !unsigned) { // CMLT #0: 0 > x
                if (size == 1) {
                    psrawImm(e, 0, 15);
                } else if (size == 2) {
                    psradImm(e, 0, 31);
                } else {
                    emitCmpGtSigned(e, size, 1, 0, 2, 3, 4);
                    movdqa(e, 0, 1);
                }
            } else { // CMGE #0: !(0 > x)
                if (size == 1) {
                    psrawImm(e, 0, 15);
                } else if (size == 2) {
                    psradImm(e, 0, 31);
                } else {
                    emitCmpGtSigned(e, size, 1, 0, 2, 3, 4);
                    movdqa(e, 0, 1);
                }
                pcmpeqdAllOnes(e, 2);
                pxor(e, 0, 2);
            }
            if (!wide) movqXmm(e, 0, 0);
            storeVector0(e, d);
            return true;
        },
        11 => { // ABS (!u) / NEG (u)
            const wide = q and !scalar;
            loadVector(e, 0, n, wide);
            if (unsigned) { // NEG
                pxor(e, 1, 1);
                sse2(e, ([4]u8{ 0xf8, 0xf9, 0xfa, 0xfb })[size], 1, 0);
                if (wide) movdqa(e, 0, 1) else movqXmm(e, 0, 1);
            } else { // ABS
                if (size < 3 and ssse3) {
                    sse38(e, ([3]u8{ 0x1c, 0x1d, 0x1e })[size], 0, 0); // PABSB/W/D
                } else {
                    switch (size) {
                        0 => {
                            pxor(e, 1, 1);
                            sse2(e, 0x64, 1, 0); // PCMPGTB 0, x
                        },
                        1 => {
                            movdqa(e, 1, 0);
                            psrawImm(e, 1, 15);
                        },
                        2 => {
                            movdqa(e, 1, 0);
                            psradImm(e, 1, 31);
                        },
                        3 => {
                            movdqa(e, 1, 0);
                            psradImm(e, 1, 31);
                            pshufd(e, 1, 1, 0xf5); // [1,1,3,3]
                        },
                    }
                    pxor(e, 0, 1);
                    sse2(e, ([4]u8{ 0xf8, 0xf9, 0xfa, 0xfb })[size], 0, 1); // PSUB
                }
                if (!wide) movqXmm(e, 0, 0);
            }
            storeVector0(e, d);
            return true;
        },
        18 => { // XTN/XTN2 (!u) or SQXTUN/SQXTUN2 (u)
            if (!unsigned) {
                if (scalar) return false;
                loadVector(e, 0, n, true);
                emitNarrowTrunc(e, 0, size);
                if (q) {
                    loadVectorMem(e, 1, d, false);
                    sse2(e, 0x6c, 1, 0); // PUNPCKLQDQ: [Vd_lo, res_lo]
                    movdqa(e, 0, 1);
                } else {
                    movqXmm(e, 0, 0);
                }
                storeVector0(e, d);
                return true;
            }
            // SQXTUN / SQXTUN2 (signed wide -> unsigned narrow with saturation + FPSR.QC)
            return emitSqxtun(e, d, n, size, q, scalar);
        },
        19 => { // SHLL (u=1, !scalar): shift left by exact element width
            if (scalar or !unsigned) return false;
            loadVector(e, 0, n, q);
            if (q) psrldq(e, 0, 8);
            emitWidenLow(e, 0, 1, size, true);
            switch (size) {
                0 => psllwImm(e, 0, 8),
                1 => pslldImm(e, 0, 16),
                2 => psllqImm(e, 0, 32),
                3 => unreachable,
            }
            storeVector0(e, d);
            return true;
        },
        20 => { // UQXTN / UQXTN2 (u=1, !scalar, size == 0: 8x u16 -> u8 with saturation + FPSR.QC)
            if (scalar or !unsigned or size != 0) return false;
            loadVector(e, 0, n, true);
            // xmm1 = {0x00ff} x 8
            e.movImm(.rax, 0x00ff_00ff);
            movdFromEax(e, 1);
            pshufd(e, 1, 1, 0);
            // xmm2 = psubusw(xmm0, 255); nonzero iff lane > 255
            movdqa(e, 2, 0);
            sse2(e, 0xd9, 2, 1); // psubusw xmm2, xmm1
            pxor(e, 3, 3);
            sse2(e, 0x75, 2, 3); // pcmpeqw xmm2, zero (0xffff where NOT saturated)
            pmovmskb(e, .rax, 2);
            e.aluImm(7, .rax, 0xffff, false);
            const no_sat = e.jump(4); // je
            emitSetFpsrQc(e);
            e.patch(no_sat, e.len);
            // Clamp: xmm0 = (xmm0 & xmm2) | (~xmm2 & xmm1), then packuswb
            pand(e, 0, 2);
            pandn(e, 2, 1);
            por(e, 0, 2);
            sse2(e, 0x67, 0, 0); // packuswb xmm0, xmm0
            if (q) {
                loadVectorMem(e, 1, d, false);
                sse2(e, 0x6c, 1, 0); // punpcklqdq xmm1, xmm0
                movdqa(e, 0, 1);
            } else {
                movqXmm(e, 0, 0);
            }
            storeVector0(e, d);
            return true;
        },
        else => return false,
    }
}

fn emitSqxtun(e: *Encoder, d: u5, n: u5, size: u2, q: bool, scalar: bool) bool {
    if (scalar) {
        // Scalar SQXTUN: read signed Wide lane 0 into rax, clamp to [0, maxInt(T)], set FPSR.QC if saturated.
        switch (size) {
            0 => { // MOVSX rax, word [r12 + v_n]
                e.bytes(&.{ 0x49, 0x0f, 0xbf, 0x84, 0x24 });
                e.dword(vecOff(n));
            },
            1 => { // MOVSXD rax, dword [r12 + v_n]
                e.bytes(&.{ 0x49, 0x63, 0x84, 0x24 });
                e.dword(vecOff(n));
            },
            2 => e.load(.rax, vecOff(n), true),
            3 => unreachable,
        }
        const width: u8 = @as(u8, 8) << size;
        // r8 = (rax < 0) ? 0 : ~0
        e.rr(0x89, .r8, .rax, true);
        e.shift(7, .r8, 63, true); // sar r8, 63
        e.bytes(&.{ 0x49, 0xf7, 0xd0 }); // not r8
        // r9 = rax >>_u width (0 iff in [0, (1<<width)-1])
        e.rr(0x89, .r9, .rax, true);
        e.shift(5, .r9, width, true); // shr r9, width
        e.rr(0x85, .r9, .r9, true); // test r9, r9
        const no_sat = e.jump(4); // jz
        e.rr(0x89, .rax, .r8, false); // mov eax, r8d
        if (size == 0) e.aluImm(4, .rax, 0xff, false) else if (size == 1) e.aluImm(4, .rax, 0xffff, false);
        emitSetFpsrQc(e);
        e.patch(no_sat, e.len);
        movdFromEax(e, 0);
        storeVector0(e, d);
        return true;
    }

    if (size == 2) {
        // 2x i64 -> 2x u32 (branchless clamp per lane, 1 saturation check for both lanes).
        e.movImm(.rdx, 0); // sat accumulator
        inline for (0..2) |lane| {
            e.load(.rax, vecOff(n) + lane * 8, true);
            e.rr(0x89, .r8, .rax, true);
            e.shift(7, .r8, 63, true); // sar r8, 63
            e.bytes(&.{ 0x49, 0xf7, 0xd0 }); // not r8 (0 if <0, ~0 if >=0)
            e.rr(0x89, .r9, .rax, true);
            e.shift(5, .r9, 32, true); // shr r9, 32 (0 iff in [0, 0xffffffff])
            e.rr(0x85, .r9, .r9, true); // test r9, r9
            e.bytes(&.{ 0x41, 0x0f, 0x45, 0xc0 }); // cmovnz eax, r8d
            e.rr(0x09, .rdx, .r9, true); // or rdx, r9
            if (lane == 0) {
                e.rr(0x89, .r10, .rax, false); // mov r10d, eax (zero-extended to r10!)
            }
        }
        e.rr(0x85, .rdx, .rdx, true); // test rdx, rdx
        const no_sat = e.jump(4); // jz
        emitSetFpsrQc(e);
        e.patch(no_sat, e.len);
        // Pack (r10d, eax) into rax = (rax << 32) | r10
        e.shift(4, .rax, 32, true);
        e.rr(0x09, .rax, .r10, true);
        movqFromRax(e, 0);
        if (q) {
            loadVectorMem(e, 1, d, false);
            sse2(e, 0x6c, 1, 0); // PUNPCKLQDQ: [Vd_lo, res_lo]
            movdqa(e, 0, 1);
        }
        storeVector0(e, d);
        return true;
    }

    loadVector(e, 0, n, true);
    movdqa(e, 1, 0); // original signed lanes

    if (size == 0) {
        // 8x i16 -> 8x u8 via PACKUSWB (pure SSE2)
        sse2(e, 0x67, 0, 0); // PACKUSWB xmm0, xmm0
        pxor(e, 2, 2);
        movdqa(e, 3, 0);
        sse2(e, 0x60, 3, 2); // PUNPCKLBW: zext16(clamped)
        sse2(e, 0x75, 3, 1); // PCMPEQW xmm3, orig
    } else { // size == 1: 4x i32 -> 4x u16
        if (sse41) {
            sse38(e, 0x2b, 0, 0); // PACKUSDW xmm0, xmm0
            sse38(e, 0x33, 3, 0); // PMOVZXWD xmm3, xmm0
            sse2(e, 0x76, 3, 1); // PCMPEQD xmm3, orig
        } else {
            // SSE2 clamp i32 to [0, 65535]
            pxor(e, 2, 2);
            movdqa(e, 3, 0);
            sse2(e, 0x66, 3, 2); // x > 0
            pand(e, 0, 3); // max(x, 0)
            loadConst64(e, 2, 0x0000ffff_0000ffff, true);
            movdqa(e, 3, 0);
            sse2(e, 0x66, 3, 2); // x > 65535
            movdqa(e, 4, 3);
            pandn(e, 3, 0); // (~gt) & x
            pand(e, 4, 2); // gt & 65535
            por(e, 3, 4); // clamped i32 in [0, 65535]
            movdqa(e, 0, 3);
            sse2(e, 0x76, 3, 1); // PCMPEQD xmm3, orig
            pslldImm(e, 0, 16);
            psradImm(e, 0, 16);
            sse2(e, 0x6b, 0, 0); // PACKSSDW
        }
    }
    pmovmskbEax(e, 3);
    e.aluImm(7, .rax, 0xffff, false); // cmp eax, 0xffff
    const no_sat = e.jump(4); // je
    emitSetFpsrQc(e);
    e.patch(no_sat, e.len);

    if (q) {
        loadVectorMem(e, 1, d, false);
        sse2(e, 0x6c, 1, 0); // PUNPCKLQDQ: [Vd_lo, res_lo]
        movdqa(e, 0, 1);
    } else {
        movqXmm(e, 0, 0);
    }
    storeVector0(e, d);
    return true;
}

// ---------------------------------------------------------------------------
// 7. Three-Same (vector & scalar)
// ---------------------------------------------------------------------------

fn emitThreeSame(e: *Encoder, op: *const Op, pc: u64) bool {
    const decoded = isa.decode(op.word, pc) orelse return false;
    if (decoded.run != op.run) return false;
    const word = op.word;
    const scalar = word & 0xdf200400 == 0x5e200400;
    const q = word & (1 << 30) != 0;
    const unsigned = word & (1 << 29) != 0;
    const size: u2 = @truncate(word >> 22);
    const opcode: u5 = @truncate(word >> 11);
    const d: u5 = @truncate(word);
    const n: u5 = @truncate(word >> 5);
    const m: u5 = @truncate(word >> 16);
    const wide = q and !scalar;

    switch (opcode) {
        0b00001, 0b00101 => { // SQADD/UQADD (1) and SQSUB/UQSUB (5) for 8-bit and 16-bit vectors
            if (scalar or size > 1) return false;
            const is_sub = opcode == 0b00101;
            loadVector(e, 0, n, q);
            loadVector(e, 1, m, q);
            if (!q) {
                movqXmm(e, 0, 0);
                movqXmm(e, 1, 1);
            }
            movdqa(e, 2, 0);
            const wrap_op: u8 = if (is_sub) (if (size == 0) 0xf8 else 0xf9) else (if (size == 0) 0xfc else 0xfd);
            const sat_op: u8 = if (is_sub)
                (if (unsigned) (if (size == 0) 0xd8 else 0xd9) else (if (size == 0) 0xe8 else 0xe9))
            else
                (if (unsigned) (if (size == 0) 0xdc else 0xdd) else (if (size == 0) 0xec else 0xed));
            sse2(e, wrap_op, 2, 1); // wrapping result in xmm2
            sse2(e, sat_op, 0, 1); // saturating result in xmm0
            sse2(e, if (size == 0) 0x74 else 0x75, 2, 0); // pcmpeqb/w xmm2, xmm0
            pmovmskb(e, .rax, 2);
            e.aluImm(7, .rax, 0xffff, false);
            const no_sat = e.jump(4); // je
            emitSetFpsrQc(e);
            e.patch(no_sat, e.len);
            storeVector0(e, d);
            return true;
        },
        0b10110 => { // SQRDMULH (u=1, size=1: 16-bit .4h / .8h / scalar H via SSSE3 PMULHRSW)
            if (!ssse3 or !unsigned or size != 1) return false;
            if (scalar) {
                // Zero-extend low 16 bits of V[n] and V[m] so upper 7 lanes are 0 (never saturate).
                e.bytes(&.{ 0x41, 0x0f, 0xb7, 0x84, 0x24 });
                e.dword(vecOff(n));
                movdFromEax(e, 0);
                e.bytes(&.{ 0x41, 0x0f, 0xb7, 0x84, 0x24 });
                e.dword(vecOff(m));
                movdFromEax(e, 1);
            } else {
                loadVector(e, 0, n, q);
                loadVector(e, 1, m, q);
                if (!q) {
                    movqXmm(e, 0, 0);
                    movqXmm(e, 1, 1);
                }
            }
            emitSqrdmulhCore16(e);
            if (scalar) {
                // Mask to low 16 bits (xmm0 already has 0 in upper 7 lanes since inputs were 0!).
            }
            storeVector0(e, d);
            return true;
        },
        0b00011 => { // Logical: AND, BIC, ORR, ORN, EOR, BSL, BIT, BIF
            if (scalar) return false;
            if (!unsigned) {
                loadVector(e, 0, n, q);
                loadVector(e, 1, m, q);
                switch (size) {
                    0 => pand(e, 0, 1), // AND
                    1 => { // BIC: n & ~m
                        pandn(e, 1, 0);
                        movdqa(e, 0, 1);
                    },
                    2 => por(e, 0, 1), // ORR
                    3 => { // ORN: n | ~m
                        pcmpeqdAllOnes(e, 2);
                        pxor(e, 1, 2);
                        por(e, 0, 1);
                    },
                }
            } else switch (size) {
                0 => { // EOR
                    loadVector(e, 0, n, q);
                    loadVector(e, 1, m, q);
                    pxor(e, 0, 1);
                },
                1, 2, 3 => { // BSL (1), BIT (2), BIF (3): ((t ^ f) & mask) ^ f
                    const t_reg = if (size == 3) d else n;
                    const f_reg = if (size == 1) m else if (size == 2) d else n;
                    const mask_reg = if (size == 1) d else m;
                    loadVector(e, 0, t_reg, q);
                    loadVector(e, 1, f_reg, q);
                    loadVector(e, 2, mask_reg, q);
                    pxor(e, 0, 1);
                    pand(e, 0, 2);
                    pxor(e, 0, 1);
                },
            }
            if (!q) movqXmm(e, 0, 0);
            storeVector0(e, d);
            return true;
        },
        0b10000 => { // ADD (!u) / SUB (u) (vector & scalar D)
            loadVector(e, 0, n, wide);
            loadVector(e, 1, m, wide);
            const code = if (unsigned) ([4]u8{ 0xf8, 0xf9, 0xfa, 0xfb })[size] else ([4]u8{ 0xfc, 0xfd, 0xfe, 0xd4 })[size];
            sse2(e, code, 0, 1);
            if (!wide) movqXmm(e, 0, 0);
            storeVector0(e, d);
            return true;
        },
        0b10001 => { // CMEQ (u) / CMTST (!u) (vector & scalar D)
            loadVector(e, 0, n, wide);
            loadVector(e, 1, m, wide);
            if (unsigned) {
                emitCmpEq(e, size, 0, 1, 2);
            } else {
                pand(e, 0, 1);
                pxor(e, 2, 2);
                emitCmpEq(e, size, 0, 2, 3);
                pcmpeqdAllOnes(e, 2);
                pxor(e, 0, 2);
            }
            if (!wide) movqXmm(e, 0, 0);
            storeVector0(e, d);
            return true;
        },
        0b00110 => { // CMGT (!u) / CMHI (u) (vector & scalar D)
            loadVector(e, 0, n, wide);
            loadVector(e, 1, m, wide);
            if (!unsigned) { // CMGT: n >_s m
                emitCmpGtSigned(e, size, 0, 1, 2, 3, 4);
            } else if (size == 0 or (size < 3 and sse41)) {
                // CMHI: n >_u m  <=>  min_u(n, m) != n
                emitMinMax(e, size, true, false, 1, 0, 2, 3);
                emitCmpEq(e, size, 0, 1, 2);
                pcmpeqdAllOnes(e, 2);
                pxor(e, 0, 2);
            } else {
                // Sign-bit flip + signed compare (exact for 16/32/64-bit).
                pcmpeqdAllOnes(e, 2);
                switch (size) {
                    1 => psllwImm(e, 2, 15),
                    2 => pslldImm(e, 2, 31),
                    3 => psllqImm(e, 2, 63),
                    0 => unreachable,
                }
                pxor(e, 0, 2);
                pxor(e, 1, 2);
                emitCmpGtSigned(e, size, 0, 1, 2, 3, 4);
            }
            if (!wide) movqXmm(e, 0, 0);
            storeVector0(e, d);
            return true;
        },
        0b00111 => { // CMGE (!u) / CMHS (u) (vector & scalar D)
            loadVector(e, 0, n, wide);
            loadVector(e, 1, m, wide);
            if (!unsigned) { // CMGE: !(m >_s n)
                emitCmpGtSigned(e, size, 1, 0, 2, 3, 4);
                pcmpeqdAllOnes(e, 2);
                pxor(e, 1, 2);
                movdqa(e, 0, 1);
            } else if (size == 0 or (size < 3 and sse41)) {
                // CMHS: n >=_u m  <=>  max_u(n, m) == n
                emitMinMax(e, size, true, true, 1, 0, 2, 3);
                emitCmpEq(e, size, 0, 1, 2);
            } else {
                pcmpeqdAllOnes(e, 2);
                switch (size) {
                    1 => psllwImm(e, 2, 15),
                    2 => pslldImm(e, 2, 31),
                    3 => psllqImm(e, 2, 63),
                    0 => unreachable,
                }
                pxor(e, 0, 2);
                pxor(e, 1, 2);
                emitCmpGtSigned(e, size, 1, 0, 2, 3, 4);
                pcmpeqdAllOnes(e, 2);
                pxor(e, 1, 2);
                movdqa(e, 0, 1);
            }
            if (!wide) movqXmm(e, 0, 0);
            storeVector0(e, d);
            return true;
        },
        0b01100, 0b01101 => { // UMAX/SMAX (12), UMIN/SMIN (13)
            if (scalar) return false;
            loadVector(e, 0, n, q);
            loadVector(e, 1, m, q);
            emitMinMax(e, size, unsigned, opcode == 0b01100, 0, 1, 2, 3);
            if (!q) movqXmm(e, 0, 0);
            storeVector0(e, d);
            return true;
        },
        0b10011 => { // MUL (!u); PMUL (u) stays on interpreter
            if (scalar or unsigned) return false;
            loadVector(e, 0, n, q);
            loadVector(e, 1, m, q);
            emitLaneMul(e, size);
            if (!q) movqXmm(e, 0, 0);
            storeVector0(e, d);
            return true;
        },
        0b10010 => { // MLA (!u) / MLS (u)
            if (scalar) return false;
            loadVector(e, 0, n, q);
            loadVector(e, 1, m, q);
            emitLaneMul(e, size);
            loadVectorMem(e, 2, d, q);
            const code = if (unsigned) ([3]u8{ 0xf8, 0xf9, 0xfa })[size] else ([3]u8{ 0xfc, 0xfd, 0xfe })[size];
            sse2(e, code, 2, 0);
            if (q) movdqa(e, 0, 2) else movqXmm(e, 0, 2);
            storeVector0(e, d);
            return true;
        },
        0b10111 => { // ADDP (!u, !scalar)
            if (scalar or unsigned) return false;
            loadVector(e, 0, n, q);
            loadVector(e, 1, m, q);
            if (ssse3 and (size == 1 or size == 2)) {
                const phadd: u8 = if (size == 1) 0x01 else 0x02; // PHADDW / PHADDD
                if (q) {
                    sse38(e, phadd, 0, 1);
                } else {
                    sse2(e, 0x6c, 0, 1); // PUNPCKLQDQ
                    sse38(e, phadd, 0, 0);
                    movqXmm(e, 0, 0);
                }
                storeVector0(e, d);
                return true;
            }
            movdqa(e, 2, 0);
            movdqa(e, 3, 1);
            emitUzpInPlace(e, 0, 1, size, q, false); // evens
            emitUzpInPlace(e, 2, 3, size, q, true); // odds
            sse2(e, ([4]u8{ 0xfc, 0xfd, 0xfe, 0xd4 })[size], 0, 2);
            if (!q) movqXmm(e, 0, 0);
            storeVector0(e, d);
            return true;
        },
        0b10100, 0b10101 => { // UMAXP/SMAXP (20), UMINP/SMINP (21)
            if (scalar) return false;
            loadVector(e, 0, n, q);
            loadVector(e, 1, m, q);
            movdqa(e, 2, 0);
            movdqa(e, 3, 1);
            emitUzpInPlace(e, 0, 1, size, q, false); // evens
            emitUzpInPlace(e, 2, 3, size, q, true); // odds
            emitMinMax(e, size, unsigned, opcode == 0b10100, 0, 2, 1, 3);
            if (!q) movqXmm(e, 0, 0);
            storeVector0(e, d);
            return true;
        },
        0b01000 => { // USHL (u) / SSHL (!u) (vector & scalar D)
            return emitVarShift(e, d, n, m, size, q, scalar, unsigned);
        },
        else => return false,
    }
}

/// Emits variable shift `xmm[val]` by signed 8-bit shift counts in `xmm[cnt]`
/// for 32-bit lanes (`VPSLLVD`/`VPSRLVD`/`VPSRAVD`), writing result into `xmm[val]`.
/// `cnt` is pre-sign-extended to i32 in each lane. Clobbers `t1`, `t2`, `t3`.
fn emitAvx2VarShift32(e: *Encoder, val: u3, cnt: u3, t1: u3, t2: u3, t3: u3, unsigned: bool) void {
    // t1 = val << cnt (0 when cnt < 0 or cnt >= 32)
    vex38(e, false, 0x47, t1, val, cnt); // VPSLLVD t1, val, cnt
    // t2 = -cnt
    pxor(e, t2, t2);
    sse2(e, 0xfa, t2, cnt); // PSUBD
    if (unsigned) {
        vex38(e, false, 0x45, val, val, t2); // VPSRLVD val, val, -cnt
    } else {
        vex38(e, false, 0x46, val, val, t2); // VPSRAVD val, val, -cnt
        // Mask right shift to active only where cnt < 0 (prevents -1 when cnt > 0 and val < 0).
        movdqa(e, t3, cnt);
        psradImm(e, t3, 31);
        pand(e, val, t3);
    }
    por(e, val, t1);
}

fn emitVarShift(e: *Encoder, d: u5, n: u5, m: u5, size: u2, q: bool, scalar: bool, unsigned: bool) bool {
    if (scalar) {
        // Scalar USHL/SSHL Dd, Dn, Dm (64-bit in GPRs, exact for all i8 shifts -128..127)
        e.load(.rax, vecOff(n), true);
        e.load(.rcx, vecOff(m), false);
        e.bytes(&.{ 0x0f, 0xbe, 0xc9 }); // movsx ecx, cl
        e.rr(0x85, .rcx, .rcx, false); // test ecx, ecx
        const is_right = e.jump(8); // js
        // Left shift (ecx >= 0)
        e.aluImm(7, .rcx, 64, false); // cmp ecx, 64
        const zero_l = e.jump(3); // jae
        e.bytes(&.{ 0x48, 0xd3, 0xe0 }); // shl rax, cl
        const done1 = e.jump(null);
        e.patch(zero_l, e.len);
        e.movImm(.rax, 0);
        const done2 = e.jump(null);
        // Right shift (ecx < 0)
        e.patch(is_right, e.len);
        e.bytes(&.{ 0xf7, 0xd9 }); // neg ecx (1..128)
        if (unsigned) {
            e.aluImm(7, .rcx, 64, false); // cmp ecx, 64
            const zero_r = e.jump(3); // jae
            e.bytes(&.{ 0x48, 0xd3, 0xe8 }); // shr rax, cl
            const done3 = e.jump(null);
            e.patch(zero_r, e.len);
            e.movImm(.rax, 0);
            e.patch(done3, e.len);
        } else {
            e.movImm(.rdx, 63);
            e.rr(0x39, .rcx, .rdx, false); // cmp ecx, edx
            e.bytes(&.{ 0x0f, 0x47, 0xca }); // cmova ecx, edx
            e.bytes(&.{ 0x48, 0xd3, 0xf8 }); // sar rax, cl
        }
        e.patch(done1, e.len);
        e.patch(done2, e.len);
        movqFromRax(e, 0);
        storeVector0(e, d);
        return true;
    }

    if (!avx2) return false;

    switch (size) {
        2 => { // 2S / 4S
            loadVector(e, 0, n, q);
            loadVector(e, 1, m, q);
            pslldImm(e, 1, 24);
            psradImm(e, 1, 24); // sign-extend low byte of each lane to i32
            emitAvx2VarShift32(e, 0, 1, 2, 3, 4, unsigned);
            if (!q) movqXmm(e, 0, 0);
            storeVector0(e, d);
            return true;
        },
        3 => { // 2D
            loadVector(e, 0, n, true);
            loadVector(e, 1, m, true);
            // Sign-extend byte 0 of each qword in xmm1 to i64:
            // dword 0,2 -> i32 via PSLLD 24; PSRAD 24, then sign-extend to i64.
            pslldImm(e, 1, 24);
            psradImm(e, 1, 24);
            pshufd(e, 1, 1, 0x08); // [s0, s1, ...]
            sse38(e, 0x25, 1, 1); // PMOVSXDQ xmm1, xmm1 (i64 shift counts)
            // Left shift: xmm2 = VPSLLVQ(xmm0, xmm1)
            vex38(e, true, 0x47, 2, 0, 1);
            // Negate shift count: xmm3 = -xmm1
            pxor(e, 3, 3);
            sse2(e, 0xfb, 3, 1); // PSUBQ
            if (unsigned) {
                vex38(e, true, 0x45, 0, 0, 3); // VPSRLVQ xmm0, xmm0, -cnt
                por(e, 0, 2);
            } else {
                // Logical right shift + sign fill where (cnt < 0)
                movdqa(e, 4, 0);
                psradImm(e, 4, 31);
                pshufd(e, 4, 4, 0xf5); // xmm4 = sign_mask of val
                vex38(e, true, 0x45, 0, 0, 3); // xmm0 = val >>_u (-cnt)
                pcmpeqdAllOnes(e, 5);
                vex38(e, true, 0x45, 5, 5, 3); // xmm5 = (~0) >>_u (-cnt)
                pandn(e, 5, 4); // xmm5 = (~xmm5) & sign_mask = top sign-fill bits
                por(e, 0, 5); // xmm0 = val >>_s (-cnt)
                // Mask right shift by (cnt < 0)
                psradImm(e, 1, 31);
                pshufd(e, 1, 1, 0xf5); // sign mask of cnt
                pand(e, 0, 1);
                por(e, 0, 2);
            }
            storeVector0(e, d);
            return true;
        },
        1 => { // 4H / 8H via 32-bit widened AVX2 shifts
            if (!q) {
                loadVector(e, 0, n, false);
                loadVector(e, 1, m, false);
                emitWidenLow(e, 0, 2, 1, unsigned); // 4H -> 4S
                psllwImm(e, 1, 8);
                psrawImm(e, 1, 8); // low byte -> i16
                emitWidenLow(e, 1, 2, 1, false); // 4x i16 -> 4x i32
                emitAvx2VarShift32(e, 0, 1, 2, 3, 4, unsigned);
                emitNarrowTrunc(e, 0, 1);
                movqXmm(e, 0, 0);
            } else {
                // High 4 halfwords -> xmm5 low 64 bits
                loadVector(e, 0, n, true);
                psrldq(e, 0, 8);
                emitWidenLow(e, 0, 2, 1, unsigned);
                loadVectorMem(e, 1, m, true);
                psrldq(e, 1, 8);
                psllwImm(e, 1, 8);
                psrawImm(e, 1, 8);
                emitWidenLow(e, 1, 2, 1, false);
                emitAvx2VarShift32(e, 0, 1, 2, 3, 4, unsigned);
                emitNarrowTrunc(e, 0, 1);
                movdqa(e, 5, 0);
                // Low 4 halfwords -> xmm0 low 64 bits
                loadVectorMem(e, 0, n, false);
                emitWidenLow(e, 0, 2, 1, unsigned);
                loadVectorMem(e, 1, m, false);
                psllwImm(e, 1, 8);
                psrawImm(e, 1, 8);
                emitWidenLow(e, 1, 2, 1, false);
                emitAvx2VarShift32(e, 0, 1, 2, 3, 4, unsigned);
                emitNarrowTrunc(e, 0, 1);
                sse2(e, 0x6c, 0, 5); // PUNPCKLQDQ: [lo4, hi4]
            }
            storeVector0(e, d);
            return true;
        },
        0 => { // 8B / 16B via 32-bit widened AVX2 shifts (2 or 4 chunks of 4 bytes)
            const chunks: usize = if (q) 4 else 2;
            const widen_val_op: u8 = if (unsigned) 0x31 else 0x21; // PMOVZXBD / PMOVSXBD
            for (0..chunks) |c| {
                const off: u32 = @intCast(c * 4);
                e.load(.rax, vecOff(n) + off, false);
                movdFromEax(e, 0);
                sse38(e, widen_val_op, 0, 0);
                e.load(.rax, vecOff(m) + off, false);
                movdFromEax(e, 1);
                sse38(e, 0x21, 1, 1); // PMOVSXBD (i8 -> i32)
                emitAvx2VarShift32(e, 0, 1, 2, 3, 4, unsigned);
                // Narrow 4x u32 (low byte) -> 4x u8 in bits 31:0
                pslldImm(e, 0, 24);
                psrldImm(e, 0, 24);
                sse2(e, 0x6b, 0, 0); // PACKSSDW (0..255 fits in i16)
                sse2(e, 0x67, 0, 0); // PACKUSWB (0..255 fits in u8)
                if (c == 0) {
                    movdqa(e, 5, 0);
                } else {
                    movdToEax(e, 0);
                    e.bytes(&.{ 0x66, 0x0f, 0x3a, 0x22, modrm(5, 0), @intCast(c) }); // PINSRD xmm5, eax, c
                }
            }
            if (q) movdqa(e, 0, 5) else movqXmm(e, 0, 5);
            storeVector0(e, d);
            return true;
        },
    }
}

// ---------------------------------------------------------------------------
// 8. Three-Different / Long / Wide (UMULL, SMULL, UMLAL, SMLAL, UMLSL, SMLSL,
//    UADDL, SADDL, USUBL, SSUBL, UADDW, SADDW, USUBW, SSUBW, PMULL 64->128)
// ---------------------------------------------------------------------------

fn emitLong(e: *Encoder, op: *const Op, pc: u64) bool {
    const decoded = isa.decode(op.word, pc) orelse return false;
    if (decoded.run != op.run) return false;
    const word = op.word;
    const q = word & (1 << 30) != 0; // upper half
    const unsigned = word & (1 << 29) != 0;
    const size: u2 = @truncate(word >> 22);
    const opcode: u4 = @truncate(word >> 12);
    const d: u5 = @truncate(word);
    const n: u5 = @truncate(word >> 5);
    const m: u5 = @truncate(word >> 16);

    if (opcode == 14) { // PMULL / PMULL2 (64-bit -> 128-bit)
        if (!pclmul or unsigned or size != 3) return false;
        loadVector(e, 0, n, true);
        loadVector(e, 1, m, true);
        sse3a(e, 0x44, 0, 1, if (q) 0x11 else 0x00); // PCLMULQDQ
        storeVector0(e, d);
        return true;
    }

    if (size == 3) return false;

    switch (opcode) {
        0, 1, 2, 3 => { // ADDL(0), ADDW(1), SUBL(2), SUBW(3)
            const wide_n = (opcode & 1) != 0;
            const is_sub = (opcode & 2) != 0;
            loadVector(e, 0, n, wide_n or q);
            loadVector(e, 1, m, q);
            if (!wide_n) {
                if (q) psrldq(e, 0, 8);
                emitWidenLow(e, 0, 2, size, unsigned);
            }
            if (q) psrldq(e, 1, 8);
            emitWidenLow(e, 1, 2, size, unsigned);
            const code = if (is_sub) ([3]u8{ 0xf9, 0xfa, 0xfb })[size] else ([3]u8{ 0xfd, 0xfe, 0xd4 })[size];
            sse2(e, code, 0, 1);
            storeVector0(e, d);
            return true;
        },
        8, 10, 12 => { // MLAL(8), MLSL(10), MULL(12)
            loadVector(e, 0, n, q);
            loadVector(e, 1, m, q);
            if (q) {
                psrldq(e, 0, 8);
                psrldq(e, 1, 8);
            }
            switch (size) {
                0 => { // 8B -> 8H
                    emitWidenLow(e, 0, 2, 0, unsigned);
                    emitWidenLow(e, 1, 2, 0, unsigned);
                    sse2(e, 0xd5, 0, 1); // PMULLW
                },
                1 => { // 4H -> 4S
                    if (sse41) {
                        emitWidenLow(e, 0, 2, 1, unsigned);
                        emitWidenLow(e, 1, 2, 1, unsigned);
                        sse38(e, 0x40, 0, 1); // PMULLD
                    } else {
                        movdqa(e, 2, 0);
                        sse2(e, 0xd5, 0, 1); // PMULLW (low 16)
                        sse2(e, if (unsigned) 0xe4 else 0xe5, 2, 1); // PMULHUW / PMULHW (high 16)
                        sse2(e, 0x61, 0, 2); // PUNPCKLWD -> 4x 32-bit
                    }
                },
                2 => { // 2S -> 2D
                    if (unsigned) {
                        pshufd(e, 0, 0, 0x50); // [a0, a0, a1, a1]
                        pshufd(e, 1, 1, 0x50); // [b0, b0, b1, b1]
                        sse2(e, 0xf4, 0, 1); // PMULUDQ
                    } else if (sse41) {
                        pshufd(e, 0, 0, 0x50);
                        pshufd(e, 1, 1, 0x50);
                        sse38(e, 0x28, 0, 1); // PMULDQ
                    } else {
                        // Baseline SSE2 signed 2x (i32 * i32 -> i64) via GPR IMUL
                        const base_off: u32 = if (q) 8 else 0;
                        // lane 0 -> xmm0
                        e.bytes(&.{ 0x49, 0x63, 0x84, 0x24 }); // movsxd rax, dword [r12 + v_n + base]
                        e.dword(vecOff(n) + base_off);
                        e.bytes(&.{ 0x49, 0x63, 0x8c, 0x24 }); // movsxd rcx, dword [r12 + v_m + base]
                        e.dword(vecOff(m) + base_off);
                        e.bytes(&.{ 0x48, 0x0f, 0xaf, 0xc1 }); // imul rax, rcx
                        movqFromRax(e, 0);
                        // lane 1 -> xmm1
                        e.bytes(&.{ 0x49, 0x63, 0x84, 0x24 });
                        e.dword(vecOff(n) + base_off + 4);
                        e.bytes(&.{ 0x49, 0x63, 0x8c, 0x24 });
                        e.dword(vecOff(m) + base_off + 4);
                        e.bytes(&.{ 0x48, 0x0f, 0xaf, 0xc1 });
                        movqFromRax(e, 1);
                        sse2(e, 0x6c, 0, 1); // PUNPCKLQDQ
                    }
                },
                3 => unreachable,
            }
            if (opcode != 12) {
                loadVectorMem(e, 2, d, true);
                const code = if (opcode == 10) ([3]u8{ 0xf9, 0xfa, 0xfb })[size] else ([3]u8{ 0xfd, 0xfe, 0xd4 })[size];
                sse2(e, code, 2, 0);
                movdqa(e, 0, 2);
            }
            storeVector0(e, d);
            return true;
        },
        else => return false,
    }
}

// ---------------------------------------------------------------------------
// 9. Shifts by Immediate (SHL, USHR, SSHR, USRA, SSRA, SLI, SRI, SHRN/2,
//    USHLL/SSHLL/UXTL/SXTL)
// ---------------------------------------------------------------------------

/// Shifts `xmm0` left (`is_right=false`) or right (`is_right=true`, `unsigned`) by `shift`
/// for `size` in `0..3`. Clobbers `xmm1` and `rax` (for byte masks).
fn emitShiftImmInPlace(e: *Encoder, size: u2, shift: u8, is_right: bool, unsigned: bool) void {
    const elem_bits: u8 = @as(u8, 8) << size;
    if (!is_right) {
        if (shift == 0) return;
        switch (size) {
            0 => {
                psllwImm(e, 0, shift);
                const mask_byte: u8 = @as(u8, 0xff) << @intCast(shift);
                loadConst64(e, 1, @as(u64, mask_byte) * 0x01010101_01010101, true);
                pand(e, 0, 1);
            },
            1 => psllwImm(e, 0, shift),
            2 => pslldImm(e, 0, shift),
            3 => psllqImm(e, 0, shift),
        }
        return;
    }

    if (unsigned) {
        if (shift >= elem_bits) {
            pxor(e, 0, 0);
            return;
        }
        switch (size) {
            0 => {
                psrlwImm(e, 0, shift);
                const mask_byte: u8 = @as(u8, 0xff) >> @intCast(shift);
                loadConst64(e, 1, @as(u64, mask_byte) * 0x01010101_01010101, true);
                pand(e, 0, 1);
            },
            1 => psrlwImm(e, 0, shift),
            2 => psrldImm(e, 0, shift),
            3 => psrlqImm(e, 0, shift),
        }
        return;
    }

    // Signed arithmetic right shift (`SSHR`).
    switch (size) {
        0 => {
            if (shift >= 8) {
                pxor(e, 1, 1);
                sse2(e, 0x64, 1, 0); // PCMPGTB 0, x -> 0xff if x < 0
                movdqa(e, 0, 1);
            } else {
                // Even bytes: shift up into high byte of word, arithmetic shift down, mask low byte.
                movdqa(e, 1, 0);
                psllwImm(e, 1, 8);
                psrawImm(e, 1, 8 + shift);
                psllwImm(e, 1, 8);
                psrlwImm(e, 1, 8);
                // Odd bytes: arithmetic shift word right by `shift`, mask high byte.
                psrawImm(e, 0, shift);
                psrlwImm(e, 0, 8);
                psllwImm(e, 0, 8);
                por(e, 0, 1);
            }
        },
        1 => psrawImm(e, 0, if (shift >= 16) 15 else shift),
        2 => psradImm(e, 0, if (shift >= 32) 31 else shift),
        3 => {
            if (shift >= 64) {
                psradImm(e, 0, 31);
                pshufd(e, 0, 0, 0xf5); // [1,1,3,3]
            } else {
                movdqa(e, 1, 0);
                psradImm(e, 1, 31);
                pshufd(e, 1, 1, 0xf5); // sign mask per qword
                psrlqImm(e, 0, shift);
                psllqImm(e, 1, 64 - shift);
                por(e, 0, 1);
            }
        },
    }
}

fn repeatMask64(size: u2, elem_mask: u64) u64 {
    return switch (size) {
        0 => (elem_mask & 0xff) * 0x01010101_01010101,
        1 => (elem_mask & 0xffff) * 0x00010001_00010001,
        2 => (elem_mask & 0xffffffff) | (elem_mask << 32),
        3 => elem_mask,
    };
}

fn emitShiftImm(e: *Encoder, op: *const Op, pc: u64) bool {
    const decoded = isa.decode(op.word, pc) orelse return false;
    if (decoded.run != op.run) return false;
    const word = op.word;
    const scalar = word & 0xdf800400 == 0x5f000400;
    const immh: u4 = @truncate(word >> 19);
    const size: u2 = @intCast(3 - @clz(immh));
    const q = word & (1 << 30) != 0;
    const unsigned = word & (1 << 29) != 0;
    const opcode: u5 = @truncate(word >> 11);
    const shift: u8 = @intCast(decoded.imm);
    const d: u5 = @truncate(word);
    const n: u5 = @truncate(word >> 5);
    const wide = q and !scalar;

    switch (opcode) {
        20 => { // USHLL / SSHLL / UXTL / SXTL / UXTL2 / SXTL2
            if (scalar or size == 3) return false;
            loadVector(e, 0, n, q);
            if (q) psrldq(e, 0, 8);
            emitWidenLow(e, 0, 1, size, unsigned);
            if (shift != 0) {
                switch (size) {
                    0 => psllwImm(e, 0, shift),
                    1 => pslldImm(e, 0, shift),
                    2 => psllqImm(e, 0, shift),
                    3 => unreachable,
                }
            }
            storeVector0(e, d);
            return true;
        },
        16 => { // SHRN / SHRN2 (!u)
            if (scalar or unsigned or size == 3) return false;
            loadVector(e, 0, n, true);
            switch (size) {
                0 => psrlwImm(e, 0, shift),
                1 => psrldImm(e, 0, shift),
                2 => psrlqImm(e, 0, shift),
                3 => unreachable,
            }
            emitNarrowTrunc(e, 0, size);
            if (q) {
                loadVectorMem(e, 1, d, false);
                sse2(e, 0x6c, 1, 0); // PUNPCKLQDQ: [Vd_lo, res_lo]
                movdqa(e, 0, 1);
            } else {
                movqXmm(e, 0, 0);
            }
            storeVector0(e, d);
            return true;
        },
        0 => { // USHR (u) / SSHR (!u)
            loadVector(e, 0, n, wide);
            emitShiftImmInPlace(e, size, shift, true, unsigned);
            if (!wide) movqXmm(e, 0, 0);
            storeVector0(e, d);
            return true;
        },
        2 => { // USRA (u) / SSRA (!u)
            loadVector(e, 0, n, wide);
            emitShiftImmInPlace(e, size, shift, true, unsigned);
            loadVectorMem(e, 1, d, wide);
            sse2(e, ([4]u8{ 0xfc, 0xfd, 0xfe, 0xd4 })[size], 0, 1);
            if (!wide) movqXmm(e, 0, 0);
            storeVector0(e, d);
            return true;
        },
        10 => { // SHL (!u) / SLI (u)
            loadVector(e, 0, n, wide);
            emitShiftImmInPlace(e, size, shift, false, true);
            if (unsigned and shift != 0) {
                // SLI: preserve low `shift` bits of each lane of V[d]
                const keep_elem: u64 = (@as(u64, 1) << @intCast(shift)) - 1;
                loadConst64(e, 2, repeatMask64(size, keep_elem), wide);
                loadVectorMem(e, 1, d, wide);
                pand(e, 1, 2);
                por(e, 0, 1);
            }
            if (!wide) movqXmm(e, 0, 0);
            storeVector0(e, d);
            return true;
        },
        8 => { // SRI (u)
            if (!unsigned) return false;
            const elem_bits: u8 = @as(u8, 8) << size;
            if (shift >= elem_bits) {
                loadVector(e, 0, d, wide);
                if (!wide) movqXmm(e, 0, 0);
                storeVector0(e, d);
                return true;
            }
            loadVector(e, 0, n, wide);
            emitShiftImmInPlace(e, size, shift, true, true);
            // Preserve high `shift` bits of each lane of V[d]
            const low_bits: u6 = @intCast(elem_bits - shift);
            const keep_elem: u64 = ~((@as(u64, 1) << low_bits) - 1);
            loadConst64(e, 2, repeatMask64(size, keep_elem), wide);
            loadVectorMem(e, 1, d, wide);
            pand(e, 1, 2);
            por(e, 0, 1);
            if (!wide) movqXmm(e, 0, 0);
            storeVector0(e, d);
            return true;
        },
        else => return false,
    }
}

/// Computes 16-bit SQRDMULH(xmm0, xmm1) -> xmm0 using SSSE3 PMULHRSW,
/// handling the sole overflow case (-32768 * -32768 -> +32767 + FPSR.QC).
/// Caller must zero inactive upper lanes of xmm0 and xmm1 so they never saturate.
fn emitSqrdmulhCore16(e: *Encoder) void {
    movdqa(e, 2, 0);
    sse38(e, 0x0b, 2, 1); // pmulhrsw xmm2, xmm1
    // Detect lanes where both operands == -32768 (0x8000).
    e.movImm(.rax, 0x8000_8000);
    movdFromEax(e, 3);
    pshufd(e, 3, 3, 0); // xmm3 = {0x8000} x 8
    movdqa(e, 4, 0);
    sse2(e, 0x75, 4, 3); // pcmpeqw xmm4, xmm3 (a == -32768)
    sse2(e, 0x75, 3, 1); // pcmpeqw xmm3, xmm1 (b == -32768)
    pand(e, 4, 3); // xmm4 = 0xffff in saturated lanes, 0 elsewhere
    // In saturated lanes pmulhrsw produced 0x8000; 0x8000 +% 0xffff == 0x7fff!
    sse2(e, 0xfd, 2, 4); // paddw xmm2, xmm4
    pmovmskb(e, .rax, 4);
    e.rr(0x85, .rax, .rax, false);
    const no_sat = e.jump(4); // jz
    emitSetFpsrQc(e);
    e.patch(no_sat, e.len);
    movdqa(e, 0, 2);
}

fn emitSqrdmulhElement(e: *Encoder, op: *const Op, pc: u64) bool {
    if (!ssse3) return false;
    const decoded = isa.decode(op.word, pc) orelse return false;
    if (decoded.run != op.run) return false;
    const word = op.word;
    const scalar = (word & (1 << 28)) != 0;
    const q = (word & (1 << 30)) != 0;
    const d: u5 = @truncate(word);
    const n: u5 = @truncate(word >> 5);
    const rm: u5 = @truncate(decoded.aux);
    const elem_idx: u3 = @truncate(decoded.aux >> 8);

    // Load scalar 16-bit element rm[elem_idx] into eax.
    e.bytes(&.{ 0x41, 0x0f, 0xb7, 0x84, 0x24 }); // movzx eax, word [r12 + disp32]
    e.dword(vecOff(rm) + @as(u32, elem_idx) * 2);
    movdFromEax(e, 1);
    if (scalar) {
        e.bytes(&.{ 0x41, 0x0f, 0xb7, 0x84, 0x24 });
        e.dword(vecOff(n));
        movdFromEax(e, 0);
    } else {
        sse2(e, 0x61, 1, 1); // punpcklwd xmm1, xmm1
        pshufd(e, 1, 1, 0); // broadcast 16-bit element across all 8 lanes
        loadVector(e, 0, n, q);
        if (!q) {
            movqXmm(e, 0, 0);
            movqXmm(e, 1, 1);
        }
    }
    emitSqrdmulhCore16(e);
    storeVector0(e, d);
    return true;
}

/// By-element widening multiply & accumulate: SMULL/SMULL2/UMULL/UMULL2,
/// SMLAL/SMLAL2/UMLAL/UMLAL2, SMLSL/SMLSL2/UMLSL/UMLSL2 (size=1: 16->32, size=2: 32->64).
fn emitLongElement(e: *Encoder, op: *const Op, pc: u64) bool {
    const word = op.word;
    const size: u2 = @truncate(word >> 22);
    if (size != 1 and size != 2) return false;
    const opcode: u4 = @truncate(word >> 12);
    if (opcode != 2 and opcode != 6 and opcode != 10) return false;
    const unsigned = (word & (1 << 29)) != 0;
    if (size == 2 and !unsigned and !sse41) return false;
    const decoded = isa.decode(word, pc) orelse return false;
    if (decoded.run != op.run) return false;

    const q = (word & (1 << 30)) != 0;
    const d: u5 = @truncate(word);
    const n: u5 = @truncate(word >> 5);
    const rm: u5 = @truncate(decoded.aux);
    const elem_idx: u3 = @truncate(decoded.aux >> 8);

    // Load V[n] (taking high half if q=1, i.e. *2 variant) into low 64 bits of xmm0.
    loadVector(e, 0, n, q);
    if (q) psrldq(e, 0, 8);

    if (size == 1) {
        // 4x i16/u16 * scalar i16/u16 -> 4x i32/u32
        e.bytes(&.{ 0x41, 0x0f, 0xb7, 0x84, 0x24 }); // movzx eax, word [r12 + disp32]
        e.dword(vecOff(rm) + @as(u32, elem_idx) * 2);
        movdFromEax(e, 1);
        sse2(e, 0x61, 1, 1); // punpcklwd xmm1, xmm1
        pshufd(e, 1, 1, 0); // broadcast 16-bit lane across xmm1
        movdqa(e, 2, 0);
        sse2(e, 0xd5, 0, 1); // pmullw xmm0, xmm1 (low 16b of products)
        sse2(e, if (unsigned) 0xe4 else 0xe5, 2, 1); // pmulhuw/pmulhw xmm2, xmm1 (high 16b)
        sse2(e, 0x61, 0, 2); // punpcklwd xmm0, xmm2 -> 4x 32-bit products!
    } else {
        // 2x i32/u32 * scalar i32/u32 -> 2x i64/u64
        e.load(.rax, vecOff(rm) + @as(u32, elem_idx) * 4, false);
        movdFromEax(e, 1);
        pshufd(e, 1, 1, 0); // broadcast 32-bit lane across xmm1
        pshufd(e, 0, 0, 0x50); // [a0, a0, a1, a1] -> lanes 0 and 2 hold a0, a1
        if (unsigned) {
            sse2(e, 0xf4, 0, 1); // pmuludq xmm0, xmm1
        } else {
            sse38(e, 0x28, 0, 1); // pmuldq xmm0, xmm1 (SSE4.1)
        }
    }

    if (opcode != 10) { // SMLAL/UMLAL (2) or SMLSL/UMLSL (6)
        loadVectorMem(e, 2, d, true);
        const acc_op: u8 = if (opcode == 6)
            (if (size == 1) 0xfa else 0xfb) // psubd / psubq
        else
            (if (size == 1) 0xfe else 0xd4); // paddd / paddq
        sse2(e, acc_op, 2, 0);
        movdqa(e, 0, 2);
    }
    storeVector0(e, d);
    return true;
}
