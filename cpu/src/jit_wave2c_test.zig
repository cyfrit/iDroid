// SPDX-License-Identifier: GPL-3.0-or-later
//! Wave 2C golden JIT-vs-interpreter unit tests for AdvSIMD integer, permute,
//! shift, reduction, element-copy, modified-immediate, table-lookup, and
//! widening/narrowing instructions lowered in `interpreter/jit/simd.zig`.
//!
//! Every test verifies:
//!   1. `simd.emit` returns the expected native-lowering boolean for the target CPU.
//!   2. Running the instruction(s) through the real x86-64 JIT (`jit/run.zig`)
//!      produces bit-for-bit identical architectural state (`regs.v[0..32]`,
//!      `regs.x[0..31]`, `regs.sp`, `regs.fpsr`, `regs.nzcv`) as the interpreter
//!      (`dispatch.run`).
const std = @import("std");
const builtin = @import("builtin");
const machine = @import("interpreter/machine.zig");
const Machine = machine.Machine;
const dispatch = @import("interpreter/dispatch.zig");
const decode_mod = @import("interpreter/decode.zig");
const jit_run = @import("interpreter/jit/run.zig");
const simd_jit = @import("interpreter/jit/simd.zig");
const Encoder = @import("interpreter/jit/encoder.zig").Encoder;

const ssse3 = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .ssse3);
const avx2 = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .avx2);
const pclmul = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .pclmul);

const code_addr: u64 = 0x10000;
const svc_stop: u32 = 0xd4000001; // svc #0

const InitialState = struct {
    v: [32]u128 = @splat(0),
    x: [31]u64 = @splat(0),
    fpsr: u32 = 0,
};

fn checkNative(word: u32, expect_native: bool) !void {
    const op = decode_mod.decode(word, code_addr);
    var enc: Encoder = .{};
    const emitted = simd_jit.emit(&enc, &op, code_addr);
    if (emitted != expect_native) {
        std.debug.print("simd.emit mismatch for word=0x{x:0>8}: got {}, expected {}\n", .{ word, emitted, expect_native });
        return error.NativeLoweringMismatch;
    }
}

fn runGolden(words: []const u32, init: InitialState) !void {
    if (builtin.cpu.arch != .x86_64) return;
    var page: [4096]u8 align(4096) = @splat(0);
    for (words, 0..) |w, i| {
        std.mem.writeInt(u32, page[i * 4 ..][0..4], w, .little);
    }
    std.mem.writeInt(u32, page[words.len * 4 ..][0..4], svc_stop, .little);

    var m_interp: Machine = .{};
    defer m_interp.deinit();
    var m_jit: Machine = .{};
    defer m_jit.deinit();

    try m_interp.memory.map(code_addr, &page, 5);
    try m_jit.memory.map(code_addr, &page, 5);

    m_interp.regs.pc = code_addr;
    m_interp.regs.v = init.v;
    m_interp.regs.x = init.x;
    m_interp.regs.fpsr = init.fpsr;

    m_jit.regs.pc = code_addr;
    m_jit.regs.v = init.v;
    m_jit.regs.x = init.x;
    m_jit.regs.fpsr = init.fpsr;

    try dispatch.run(&m_interp);
    try jit_run.run(&m_jit);

    try std.testing.expectEqual(m_interp.exit, m_jit.exit);
    try std.testing.expectEqual(m_interp.regs.pc, m_jit.regs.pc);
    try std.testing.expectEqual(m_interp.regs.fpsr, m_jit.regs.fpsr);
    try std.testing.expectEqual(m_interp.regs.nzcv, m_jit.regs.nzcv);
    try std.testing.expectEqual(m_interp.regs.sp, m_jit.regs.sp);
    for (0..31) |i| {
        if (m_interp.regs.x[i] != m_jit.regs.x[i]) {
            std.debug.print("GPR X{d} mismatch for first word=0x{x:0>8}: interp=0x{x:0>16} jit=0x{x:0>16}\n", .{
                i, words[0], m_interp.regs.x[i], m_jit.regs.x[i],
            });
            return error.GprMismatch;
        }
    }
    for (0..32) |i| {
        if (m_interp.regs.v[i] != m_jit.regs.v[i]) {
            std.debug.print("V{d} mismatch for first word=0x{x:0>8}: interp=0x{x:0>32} jit=0x{x:0>32}\n", .{
                i, words[0], m_interp.regs.v[i], m_jit.regs.v[i],
            });
            return error.VectorMismatch;
        }
    }
}

fn checkSingle(word: u32, expect_native: bool, init: InitialState) !void {
    try checkNative(word, expect_native);
    try runGolden(&.{word}, init);
}

fn makeVec(lo: u64, hi: u64) u128 {
    return (@as(u128, hi) << 64) | lo;
}

// Encoding builders for AArch64 AdvSIMD instructions
fn encThreeSame(q: u1, u: u1, size: u2, rm: u5, opcode: u5, rn: u5, rd: u5) u32 {
    return 0x0e200400 | (@as(u32, q) << 30) | (@as(u32, u) << 29) | (@as(u32, size) << 22) |
        (@as(u32, rm) << 16) | (@as(u32, opcode) << 11) | (@as(u32, rn) << 5) | rd;
}

fn encScalarThreeSame(u: u1, size: u2, rm: u5, opcode: u5, rn: u5, rd: u5) u32 {
    return 0x5e200400 | (@as(u32, u) << 29) | (@as(u32, size) << 22) |
        (@as(u32, rm) << 16) | (@as(u32, opcode) << 11) | (@as(u32, rn) << 5) | rd;
}

fn encReduce(q: u1, u: u1, size: u2, opcode: u5, rn: u5, rd: u5) u32 {
    return 0x0e300800 | (@as(u32, q) << 30) | (@as(u32, u) << 29) | (@as(u32, size) << 22) |
        (@as(u32, opcode) << 12) | (@as(u32, rn) << 5) | rd;
}

fn encMisc(q: u1, u: u1, size: u2, opcode: u5, rn: u5, rd: u5) u32 {
    return 0x0e200800 | (@as(u32, q) << 30) | (@as(u32, u) << 29) | (@as(u32, size) << 22) |
        (@as(u32, opcode) << 12) | (@as(u32, rn) << 5) | rd;
}

fn encScalarMisc(u: u1, size: u2, opcode: u5, rn: u5, rd: u5) u32 {
    return 0x5e200800 | (@as(u32, u) << 29) | (@as(u32, size) << 22) |
        (@as(u32, opcode) << 12) | (@as(u32, rn) << 5) | rd;
}

fn encLong(q: u1, u: u1, size: u2, rm: u5, opcode: u4, rn: u5, rd: u5) u32 {
    return 0x0e200000 | (@as(u32, q) << 30) | (@as(u32, u) << 29) | (@as(u32, size) << 22) |
        (@as(u32, rm) << 16) | (@as(u32, opcode) << 12) | (@as(u32, rn) << 5) | rd;
}

fn encShiftImm(q: u1, u: u1, immh: u4, immb: u3, opcode: u5, rn: u5, rd: u5) u32 {
    return 0x0f000400 | (@as(u32, q) << 30) | (@as(u32, u) << 29) | (@as(u32, immh) << 19) |
        (@as(u32, immb) << 16) | (@as(u32, opcode) << 11) | (@as(u32, rn) << 5) | rd;
}

fn encScalarShiftImm(u: u1, immh: u4, immb: u3, opcode: u5, rn: u5, rd: u5) u32 {
    return 0x5f000400 | (@as(u32, u) << 29) | (@as(u32, immh) << 19) |
        (@as(u32, immb) << 16) | (@as(u32, opcode) << 11) | (@as(u32, rn) << 5) | rd;
}

fn encModImm(q: u1, op_bit: u1, abc: u3, cmode: u4, o2: u1, defgh: u5, rd: u5) u32 {
    return 0x0f000400 | (@as(u32, q) << 30) | (@as(u32, op_bit) << 29) | (@as(u32, abc) << 16) |
        (@as(u32, cmode) << 12) | (@as(u32, o2) << 11) | (@as(u32, defgh) << 5) | rd;
}

fn encCopy(q: u1, op_bit: u1, imm5: u5, imm4: u4, rn: u5, rd: u5) u32 {
    return 0x0e000400 | (@as(u32, q) << 30) | (@as(u32, op_bit) << 29) | (@as(u32, imm5) << 16) |
        (@as(u32, imm4) << 11) | (@as(u32, rn) << 5) | rd;
}

fn encScalarDup(imm5: u5, rn: u5, rd: u5) u32 {
    return 0x5e000400 | (@as(u32, imm5) << 16) | (@as(u32, rn) << 5) | rd;
}

fn encExt(q: u1, rm: u5, imm4: u4, rn: u5, rd: u5) u32 {
    return 0x2e000000 | (@as(u32, q) << 30) | (@as(u32, rm) << 16) | (@as(u32, imm4) << 11) |
        (@as(u32, rn) << 5) | rd;
}

fn encPerm(q: u1, size: u2, rm: u5, second: u1, perm: u2, rn: u5, rd: u5) u32 {
    return 0x0e000800 | (@as(u32, q) << 30) | (@as(u32, size) << 22) | (@as(u32, rm) << 16) |
        (@as(u32, second) << 14) | (@as(u32, perm) << 12) | (@as(u32, rn) << 5) | rd;
}

fn encTbl(q: u1, rm: u5, len_m1: u2, is_tbx: u1, rn: u5, rd: u5) u32 {
    return 0x0e000000 | (@as(u32, q) << 30) | (@as(u32, rm) << 16) | (@as(u32, len_m1) << 13) |
        (@as(u32, is_tbx) << 12) | (@as(u32, rn) << 5) | rd;
}

// ---------------------------------------------------------------------------
// 1. Across-Lane Reductions & Pairwise (UMINV, UMAXV, SMINV, SMAXV, ADDV,
//    UADDLV, SADDLV, ADDP vector & scalar, UMINP, UMAXP, SMINP, SMAXP)
// ---------------------------------------------------------------------------

test "across-lane reductions: UMINV, UMAXV, SMINV, SMAXV, ADDV, UADDLV, SADDLV" {
    const patterns = [_]u128{
        makeVec(0x01020304_05060708, 0x090a0b0c_0d0e0f10),
        makeVec(0x807f00ff_fe017e81, 0x80007fff_ffff0001),
        makeVec(0xffffffff_ffffffff, 0xffffffff_ffffffff),
        makeVec(0x00000000_00000000, 0x00000000_00000000),
        makeVec(0x80000000_7fffffff, 0x80000001_7ffffffe),
        makeVec(0xdeadbeef_cafebabe, 0x01234567_89abcdef),
    };
    const ops = [_]struct { u: u1, opcode: u5 }{
        .{ .u = 1, .opcode = 26 }, // UMINV
        .{ .u = 1, .opcode = 10 }, // UMAXV
        .{ .u = 0, .opcode = 26 }, // SMINV
        .{ .u = 0, .opcode = 10 }, // SMAXV
        .{ .u = 0, .opcode = 27 }, // ADDV
        .{ .u = 1, .opcode = 3 }, // UADDLV
        .{ .u = 0, .opcode = 3 }, // SADDLV
    };
    const shapes = [_]struct { q: u1, size: u2 }{
        .{ .q = 0, .size = 0 }, // 8B
        .{ .q = 1, .size = 0 }, // 16B
        .{ .q = 0, .size = 1 }, // 4H
        .{ .q = 1, .size = 1 }, // 8H
        .{ .q = 1, .size = 2 }, // 4S
    };
    for (ops) |op| {
        for (shapes) |sh| {
            for (patterns) |pat| {
                var init: InitialState = .{};
                init.v[0] = pat;
                init.v[1] = makeVec(0xaaaaaaaaaaaaaaaa, 0x5555555555555555); // dirty dest to verify upper zeroing!
                try checkSingle(encReduce(sh.q, op.u, sh.size, op.opcode, 0, 1), true, init);
                // Also in-place d == n
                try checkSingle(encReduce(sh.q, op.u, sh.size, op.opcode, 0, 0), true, init);
            }
        }
    }
    // Exact hot instruction from Wave 1 profile (#3 global): uminv b1, v0.16b = 0x6e31a801
    var init: InitialState = .{};
    init.v[0] = makeVec(0x41424344_45464748, 0x494a4b00_4d4e4f50); // null byte at index 11
    init.v[1] = makeVec(0xffffffffffffffff, 0xffffffffffffffff);
    try checkSingle(0x6e31a801, true, init);
    // Exact hot instruction from logd: addv b0, v0.8b = 0x0e31b800
    try checkSingle(0x0e31b800, true, init);
}

test "pairwise: ADDP (vector & scalar 2D), UMINP, UMAXP, SMINP, SMAXP" {
    var init: InitialState = .{};
    init.v[0] = makeVec(0x807f00ff_fe017e81, 0x80007fff_ffff0001);
    init.v[1] = makeVec(0x12345678_9abcdef0, 0x0fedcba9_87654321);
    init.v[2] = makeVec(0xdeadbeef_deadbeef, 0xdeadbeef_deadbeef);

    // Scalar ADDP D2, V0.2D (0x5ef1b802)
    try checkSingle(0x5ef1b802, true, init);
    try checkSingle(0x5ef1b800, true, init); // in-place

    // Vector ADDP (all shapes: 8B, 16B, 4H, 8H, 2S, 4S, 2D)
    const addp_shapes = [_]struct { q: u1, size: u2 }{
        .{ .q = 0, .size = 0 }, .{ .q = 1, .size = 0 },
        .{ .q = 0, .size = 1 }, .{ .q = 1, .size = 1 },
        .{ .q = 0, .size = 2 }, .{ .q = 1, .size = 2 },
        .{ .q = 1, .size = 3 },
    };
    for (addp_shapes) |sh| {
        try checkSingle(encThreeSame(sh.q, 0, sh.size, 1, 23, 0, 2), true, init);
        try checkSingle(encThreeSame(sh.q, 0, sh.size, 0, 23, 0, 0), true, init);
    }

    // UMAXP / SMAXP / UMINP / SMINP (8B, 16B, 4H, 8H, 2S, 4S)
    for ([_]u5{ 20, 21 }) |opcode| {
        for ([_]u1{ 0, 1 }) |u| {
            for (addp_shapes[0..6]) |sh| {
                try checkSingle(encThreeSame(sh.q, u, sh.size, 1, opcode, 0, 2), true, init);
                try checkSingle(encThreeSame(sh.q, u, sh.size, 0, opcode, 0, 0), true, init);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Modified Immediate (MOVI, MVNI, ORR imm, BIC imm, FMOV vec imm)
// ---------------------------------------------------------------------------

test "modified immediate: MOVI, MVNI, ORR imm, BIC imm, FMOV vec imm" {
    var init: InitialState = .{};
    init.v[0] = makeVec(0x11223344_55667788, 0x99aabbcc_ddeeff00);

    const words = [_]u32{
        0x6f00e400, // movi v0.2d, #0 (hot #18!)
        0x2f00e400, // movi d0, #0
        0x6f07e7e0, // movi v0.2d, #0xffffffffffffffff (all ones!)
        0x2f05e5a0, // movi d0, byte mask
        0x0f03e4a0, // movi v0.8b, #0x65
        0x4f03e4a0, // movi v0.16b, #0x65
        0x0f020460, // movi v0.2s, #0x43
        0x4f022460, // movi v0.4s, #0x43, lsl #8
        0x0f024460, // movi v0.2s, #0x43, lsl #16
        0x4f026460, // movi v0.4s, #0x43, lsl #24
        0x0f028460, // movi v0.4h, #0x43
        0x4f02a460, // movi v0.8h, #0x43, lsl #8
        0x0f02c460, // movi v0.2s, #0x43, msl #8
        0x4f02d460, // movi v0.4s, #0x43, msl #16
        0x2f030480, // mvni v0.2s, #0x64 (hot in backboardd!)
        0x6f034480, // mvni v0.4s, #0x64, lsl #16
        0x2f038480, // mvni v0.4h, #0x64
        0x6f03c480, // mvni v0.4s, #0x64, msl #8
        0x0f071600, // orr v0.2s, #0xf0
        0x4f073600, // orr v0.4s, #0xf0, lsl #8
        0x0f079600, // orr v0.4h, #0xf0
        0x4f07b600, // orr v0.8h, #0xf0, lsl #8
        0x2f071600, // bic v0.2s, #0xf0 (hot in SpringBoard!)
        0x6f075600, // bic v0.4s, #0xf0, lsl #16
        0x2f079600, // bic v0.4h, #0xf0
        0x6f07b600, // bic v0.8h, #0xf0, lsl #8
        0x0f03f400, // fmov v0.2s, #1.0
        0x4f03f400, // fmov v0.4s, #1.0
        0x6f03f400, // fmov v0.2d, #1.0
        0x0f03fc00, // fmov v0.4h, #1.0
        0x4f03fc00, // fmov v0.8h, #1.0
    };
    for (words) |w| {
        try checkSingle(w, true, init);
    }
}

// ---------------------------------------------------------------------------
// 3. Comparisons (CMHI, CMHS, CMGT, CMGE, CMEQ, CMTST, zero compares)
// ---------------------------------------------------------------------------

test "comparisons: CMHI, CMHS, CMGT, CMGE, CMEQ, CMTST (vector & scalar)" {
    const a_vals = [_]u128{
        makeVec(0x007f80ff_007f80ff, 0x00007fff_8000ffff),
        makeVec(0x80000000_7fffffff, 0x00000000_ffffffff),
        makeVec(0x7fffffffffffffff, 0x8000000000000000),
        makeVec(0x0000000000000000, 0xffffffffffffffff),
        makeVec(0x12345678_00000000, 0x12345678_ffffffff),
    };
    const b_vals = [_]u128{
        makeVec(0x00807fff_ff807f00, 0x00008000_7fffffff),
        makeVec(0x7fffffff_80000000, 0x00000000_ffffffff),
        makeVec(0x8000000000000000, 0x7fffffffffffffff),
        makeVec(0xffffffffffffffff, 0x0000000000000000),
        makeVec(0x12345678_ffffffff, 0x12345678_00000000),
    };
    const shapes = [_]struct { q: u1, size: u2 }{
        .{ .q = 0, .size = 0 }, .{ .q = 1, .size = 0 },
        .{ .q = 0, .size = 1 }, .{ .q = 1, .size = 1 },
        .{ .q = 0, .size = 2 }, .{ .q = 1, .size = 2 },
        .{ .q = 1, .size = 3 },
    };
    const cmp_ops = [_]struct { u: u1, opcode: u5 }{
        .{ .u = 0, .opcode = 6 }, // CMGT
        .{ .u = 1, .opcode = 6 }, // CMHI
        .{ .u = 0, .opcode = 7 }, // CMGE
        .{ .u = 1, .opcode = 7 }, // CMHS
        .{ .u = 1, .opcode = 17 }, // CMEQ
        .{ .u = 0, .opcode = 17 }, // CMTST
    };
    for (a_vals, b_vals) |a, b| {
        var init: InitialState = .{};
        init.v[0] = a;
        init.v[1] = b;
        init.v[2] = makeVec(0xaaaaaaaaaaaaaaaa, 0x5555555555555555);
        for (cmp_ops) |cop| {
            for (shapes) |sh| {
                try checkSingle(encThreeSame(sh.q, cop.u, sh.size, 1, cop.opcode, 0, 2), true, init);
            }
            // Scalar 64-bit D form
            try checkSingle(encScalarThreeSame(cop.u, 3, 1, cop.opcode, 0, 2), true, init);
        }
    }
}

test "zero comparisons: CMEQ/CMGT/CMGE/CMLT/CMLE #0 (vector & scalar)" {
    const vals = [_]u128{
        makeVec(0x00017f80_ff000000, 0x00007fff_8000ffff),
        makeVec(0x0000000000000000, 0x8000000000000000),
        makeVec(0x7fffffffffffffff, 0xffffffffffffffff),
        makeVec(0x0000000000000001, 0x00000000ffffffff),
    };
    const zops = [_]struct { u: u1, opcode: u5 }{
        .{ .u = 0, .opcode = 8 }, // CMGT #0
        .{ .u = 1, .opcode = 8 }, // CMGE #0
        .{ .u = 0, .opcode = 9 }, // CMEQ #0
        .{ .u = 1, .opcode = 9 }, // CMLE #0
        .{ .u = 0, .opcode = 10 }, // CMLT #0
    };
    const shapes = [_]struct { q: u1, size: u2 }{
        .{ .q = 0, .size = 0 }, .{ .q = 1, .size = 0 },
        .{ .q = 0, .size = 1 }, .{ .q = 1, .size = 1 },
        .{ .q = 0, .size = 2 }, .{ .q = 1, .size = 2 },
        .{ .q = 1, .size = 3 },
    };
    for (vals) |v| {
        var init: InitialState = .{};
        init.v[0] = v;
        init.v[2] = makeVec(0x5555555555555555, 0xaaaaaaaaaaaaaaaa);
        for (zops) |zop| {
            for (shapes) |sh| {
                try checkSingle(encMisc(sh.q, zop.u, sh.size, zop.opcode, 0, 2), true, init);
            }
            try checkSingle(encScalarMisc(zop.u, 3, zop.opcode, 0, 2), true, init);
        }
    }
}

// ---------------------------------------------------------------------------
// 4. Copy / Insert / Extract / Broadcast (INS, UMOV, SMOV, DUP)
// ---------------------------------------------------------------------------

test "copy: INS (elem/gen), UMOV, SMOV, DUP (elem/gen/scalar)" {
    var init: InitialState = .{};
    init.v[0] = makeVec(0x807f00ff_fe017e81, 0x80007fff_ffff0001);
    init.v[1] = makeVec(0x11223344_55667788, 0x99aabbcc_ddeeff00);
    init.v[2] = makeVec(0xdeadbeef_cafebabe, 0xfedcba98_76543210);
    init.x[3] = 0xfedcba98_76543210;
    init.x[9] = 0x11111111_22222222;

    // Hot instructions from profile:
    try checkSingle(0x6e180420, true, init); // mov v0.d[1], v1.d[0]
    try checkSingle(0x0e1c3c09, true, init); // mov w9, v0.s[3]
    try checkSingle(0x5e010461, true, init); // mov b1, v3.b[0]

    // INS (element): B, H, S, D across all indices, plus self-alias d == n
    for ([_]u4{ 0, 1, 7, 15 }) |di| {
        for ([_]u4{ 0, 5, 15 }) |si| {
            const imm5: u5 = (@as(u5, di) << 1) | 1;
            try checkSingle(encCopy(1, 1, imm5, si, 1, 0), true, init);
            try checkSingle(encCopy(1, 1, imm5, si, 0, 0), true, init);
        }
    }
    for ([_]u4{ 0, 3, 7 }) |di| {
        for ([_]u4{ 0, 4, 7 }) |si| {
            const imm5: u5 = (@as(u5, di) << 2) | 2;
            try checkSingle(encCopy(1, 1, imm5, si << 1, 1, 0), true, init);
        }
    }
    for ([_]u4{ 0, 1, 2, 3 }) |di| {
        for ([_]u4{ 0, 1, 2, 3 }) |si| {
            const imm5: u5 = (@as(u5, di) << 3) | 4;
            try checkSingle(encCopy(1, 1, imm5, si << 2, 1, 0), true, init);
        }
    }
    for ([_]u4{ 0, 1 }) |di| {
        for ([_]u4{ 0, 1 }) |si| {
            const imm5: u5 = (@as(u5, di) << 4) | 8;
            try checkSingle(encCopy(1, 1, imm5, si << 3, 1, 0), true, init);
            try checkSingle(encCopy(1, 1, imm5, si << 3, 0, 0), true, init);
        }
    }

    // INS (general): B, H, S, D (including XZR n=31)
    try checkSingle(encCopy(1, 0, (13 << 1) | 1, 3, 3, 0), true, init); // ins v0.b[13], w3
    try checkSingle(encCopy(1, 0, (5 << 2) | 2, 3, 3, 0), true, init); // ins v0.h[5], w3
    try checkSingle(encCopy(1, 0, (2 << 3) | 4, 3, 3, 0), true, init); // ins v0.s[2], w3
    try checkSingle(encCopy(1, 0, (1 << 4) | 8, 3, 3, 0), true, init); // ins v0.d[1], x3
    try checkSingle(encCopy(1, 0, (0 << 4) | 8, 3, 31, 0), true, init); // ins v0.d[0], xzr

    // UMOV: B, H, S (q=0), D (q=1), plus d=31 (XZR)
    try checkSingle(encCopy(0, 0, (7 << 1) | 1, 7, 0, 9), true, init); // umov w9, v0.b[7]
    try checkSingle(encCopy(0, 0, (15 << 1) | 1, 7, 0, 9), true, init); // umov w9, v0.b[15]
    try checkSingle(encCopy(0, 0, (5 << 2) | 2, 7, 0, 9), true, init); // umov w9, v0.h[5]
    try checkSingle(encCopy(0, 0, (3 << 3) | 4, 7, 0, 9), true, init); // umov w9, v0.s[3]
    try checkSingle(encCopy(1, 0, (1 << 4) | 8, 7, 0, 9), true, init); // umov x9, v0.d[1]
    try checkSingle(encCopy(1, 0, (0 << 4) | 8, 7, 0, 31), true, init); // umov xzr, v0.d[0]

    // SMOV: B/H to W (q=0 -> sign-ext 32, zero-ext 64!) and B/H/S to X (q=1 -> sign-ext 64!)
    try checkSingle(encCopy(0, 0, (7 << 1) | 1, 5, 0, 9), true, init); // smov w9, v0.b[7] (0x80 -> 0xffffff80)
    try checkSingle(encCopy(1, 0, (7 << 1) | 1, 5, 0, 9), true, init); // smov x9, v0.b[7] (0x80 -> 0xffffffffffffff80)
    try checkSingle(encCopy(0, 0, (6 << 1) | 1, 5, 0, 9), true, init); // smov w9, v0.b[6] (0x7f -> 0x7f)
    try checkSingle(encCopy(0, 0, (7 << 2) | 2, 5, 0, 9), true, init); // smov w9, v0.h[7] (0x8000 -> 0xffff8000)
    try checkSingle(encCopy(1, 0, (7 << 2) | 2, 5, 0, 9), true, init); // smov x9, v0.h[7]
    try checkSingle(encCopy(1, 0, (3 << 3) | 4, 5, 0, 9), true, init); // smov x9, v0.s[3] (0x80007fff -> negative!)

    // DUP (element): B, H (low & high half!), S, D, both Q=0 and Q=1
    for ([_]u1{ 0, 1 }) |q| {
        try checkSingle(encCopy(q, 0, (0 << 1) | 1, 0, 0, 2), true, init);
        try checkSingle(encCopy(q, 0, (11 << 1) | 1, 0, 0, 2), true, init);
        try checkSingle(encCopy(q, 0, (2 << 2) | 2, 0, 0, 2), true, init);
        try checkSingle(encCopy(q, 0, (6 << 2) | 2, 0, 0, 2), true, init);
        try checkSingle(encCopy(q, 0, (3 << 3) | 4, 0, 0, 2), true, init);
    }
    try checkSingle(encCopy(1, 0, (0 << 4) | 8, 0, 0, 2), true, init);
    try checkSingle(encCopy(1, 0, (1 << 4) | 8, 0, 0, 2), true, init);

    // DUP (general): B, H, S, D
    for ([_]u1{ 0, 1 }) |q| {
        try checkSingle(encCopy(q, 0, 1, 1, 3, 2), true, init);
        try checkSingle(encCopy(q, 0, 2, 1, 3, 2), true, init);
        try checkSingle(encCopy(q, 0, 4, 1, 3, 2), true, init);
    }
    try checkSingle(encCopy(1, 0, 8, 1, 3, 2), true, init);

    // Scalar DUP: B, H, S, D
    try checkSingle(encScalarDup((15 << 1) | 1, 0, 2), true, init);
    try checkSingle(encScalarDup((5 << 2) | 2, 0, 2), true, init);
    try checkSingle(encScalarDup((3 << 3) | 4, 0, 2), true, init);
    try checkSingle(encScalarDup((0 << 4) | 8, 0, 2), true, init);
    try checkSingle(encScalarDup((1 << 4) | 8, 0, 2), true, init);
}

// ---------------------------------------------------------------------------
// 5. Bitwise Select (BSL, BIT, BIF) & Byte Extract (EXT)
// ---------------------------------------------------------------------------

test "bitwise select BSL/BIT/BIF and EXT" {
    var init: InitialState = .{};
    init.v[0] = makeVec(0xf0f0f0f0_aa55aa55, 0x0f0f0f0f_55aa55aa);
    init.v[1] = makeVec(0x01234567_89abcdef, 0xfedcba98_76543210);
    init.v[2] = makeVec(0x11223344_55667788, 0x99aabbcc_ddeeff00);

    // BSL (size=1), BIT (size=2), BIF (size=3) with Q=0 and Q=1 and aliasing
    for ([_]u1{ 0, 1 }) |q| {
        for ([_]u2{ 1, 2, 3 }) |sz| {
            try checkSingle(encThreeSame(q, 1, sz, 2, 3, 1, 0), true, init);
            try checkSingle(encThreeSame(q, 1, sz, 0, 3, 1, 0), true, init); // d == m
            try checkSingle(encThreeSame(q, 1, sz, 2, 3, 0, 0), true, init); // d == n
            try checkSingle(encThreeSame(q, 1, sz, 0, 3, 0, 0), true, init); // d == n == m
        }
    }

    // EXT 8B (imm4 = 0..7) and 16B (imm4 = 0..15)
    for (0..8) |imm| {
        try checkSingle(encExt(0, 2, @intCast(imm), 1, 0), true, init);
    }
    for (0..16) |imm| {
        try checkSingle(encExt(1, 2, @intCast(imm), 1, 0), true, init);
        try checkSingle(encExt(1, 0, @intCast(imm), 0, 0), true, init); // d == n == m
    }
}

// ---------------------------------------------------------------------------
// 6. Shifts (SHL, USHR, SSHR, USRA, SSRA, SLI, SRI, SHRN/2, USHLL/SSHLL/UXTL/SXTL,
//    USHL, SSHL)
// ---------------------------------------------------------------------------

test "immediate shifts: SHL, USHR, SSHR, USRA, SSRA, SLI, SRI" {
    var init: InitialState = .{};
    init.v[0] = makeVec(0x807f01ff_fe810055, 0x80007fff_ffff0001);
    init.v[1] = makeVec(0x11223344_55667788, 0x99aabbcc_ddeeff00);

    // SHL (opcode=10, u=0) & SLI (opcode=10, u=1) across B/H/S/D + scalar D
    const left_cases = [_]struct { immh: u4, immb: u3 }{
        .{ .immh = 1, .immb = 0 }, .{ .immh = 1, .immb = 1 }, .{ .immh = 1, .immb = 7 }, // B: 0, 1, 7
        .{ .immh = 2, .immb = 0 }, .{ .immh = 3, .immb = 7 }, // H: 0, 15
        .{ .immh = 4, .immb = 0 }, .{ .immh = 7, .immb = 7 }, // S: 0, 31
        .{ .immh = 8, .immb = 0 }, .{ .immh = 15, .immb = 7 }, // D: 0, 63
    };
    for ([_]u1{ 0, 1 }) |u| {
        for (left_cases) |c| {
            const is_d = c.immh >= 8;
            if (!is_d) try checkSingle(encShiftImm(0, u, c.immh, c.immb, 10, 0, 1), true, init);
            try checkSingle(encShiftImm(1, u, c.immh, c.immb, 10, 0, 1), true, init);
            if (is_d) try checkSingle(encScalarShiftImm(u, c.immh, c.immb, 10, 0, 1), true, init);
        }
    }

    // USHR (op=0, u=1), SSHR (op=0, u=0), USRA (op=2, u=1), SSRA (op=2, u=0), SRI (op=8, u=1)
    // Including boundary shifts: shift == 1 AND shift == elem_bits (immh=power-of-2, immb=0)!
    const right_cases = [_]struct { immh: u4, immb: u3 }{
        .{ .immh = 1, .immb = 0 }, .{ .immh = 1, .immb = 1 }, .{ .immh = 1, .immb = 7 }, // B: 8, 7, 1
        .{ .immh = 2, .immb = 0 }, .{ .immh = 3, .immb = 7 }, // H: 16, 1
        .{ .immh = 4, .immb = 0 }, .{ .immh = 6, .immb = 3 }, .{ .immh = 7, .immb = 7 }, // S: 32, 13, 1
        .{ .immh = 8, .immb = 0 }, .{ .immh = 12, .immb = 0 }, .{ .immh = 15, .immb = 7 }, // D: 64, 32, 1
    };
    for ([_]struct { op: u5, u: u1 }{
        .{ .op = 0, .u = 1 },
        .{ .op = 0, .u = 0 },
        .{ .op = 2, .u = 1 },
        .{ .op = 2, .u = 0 },
        .{ .op = 8, .u = 1 },
    }) |kind| {
        for (right_cases) |c| {
            const is_d = c.immh >= 8;
            if (!is_d) try checkSingle(encShiftImm(0, kind.u, c.immh, c.immb, kind.op, 0, 1), true, init);
            try checkSingle(encShiftImm(1, kind.u, c.immh, c.immb, kind.op, 0, 1), true, init);
            if (is_d) try checkSingle(encScalarShiftImm(kind.u, c.immh, c.immb, kind.op, 0, 1), true, init);
        }
    }
}

test "widening/narrowing shifts: UXTL/SXTL/USHLL/SSHLL, SHRN/SHRN2, SHLL" {
    var init: InitialState = .{};
    init.v[0] = makeVec(0x807f01ff_fe810055, 0x90a1b2c3_d4e5f607);
    init.v[1] = makeVec(0xdeadbeef_cafebabe, 0x11223344_55667788);

    // USHLL/SSHLL (including shift=0 -> UXTL/SXTL, and Q=1 -> *2)
    const shll_cases = [_]struct { immh: u4, immb: u3 }{
        .{ .immh = 1, .immb = 0 }, .{ .immh = 1, .immb = 5 }, // B->H: 0, 5
        .{ .immh = 2, .immb = 0 }, .{ .immh = 3, .immb = 3 }, // H->S: 0, 11
        .{ .immh = 4, .immb = 0 }, .{ .immh = 6, .immb = 7 }, // S->D: 0, 23
    };
    for ([_]u1{ 0, 1 }) |q| {
        for ([_]u1{ 0, 1 }) |u| {
            for (shll_cases) |c| {
                try checkSingle(encShiftImm(q, u, c.immh, c.immb, 20, 0, 1), true, init);
                try checkSingle(encShiftImm(q, u, c.immh, c.immb, 20, 0, 0), true, init);
            }
        }
    }

    // SHLL (misc opcode 19, shift by exact width)
    for ([_]u1{ 0, 1 }) |q| {
        for ([_]u2{ 0, 1, 2 }) |sz| {
            try checkSingle(encMisc(q, 1, sz, 19, 0, 1), true, init);
        }
    }

    // SHRN / SHRN2 (opcode 16, u=0) — verify Q=0 upper-zeroing AND Q=1 lower-preservation!
    const shrn_cases = [_]struct { immh: u4, immb: u3 }{
        .{ .immh = 1, .immb = 0 }, .{ .immh = 1, .immb = 4 }, .{ .immh = 1, .immb = 7 }, // H->B: 8, 4, 1
        .{ .immh = 2, .immb = 0 }, .{ .immh = 3, .immb = 1 }, // S->H: 16, 7
        .{ .immh = 4, .immb = 0 }, .{ .immh = 4, .immb = 3 }, .{ .immh = 7, .immb = 7 }, // D->S: 32, 29, 1
    };
    for ([_]u1{ 0, 1 }) |q| {
        for (shrn_cases) |c| {
            try checkSingle(encShiftImm(q, 0, c.immh, c.immb, 16, 0, 1), true, init);
            try checkSingle(encShiftImm(q, 0, c.immh, c.immb, 16, 1, 1), true, init); // d == n!
        }
    }
}

test "variable shifts: USHL / SSHL (vector & scalar, negative & large counts)" {
    var init: InitialState = .{};
    // Test positive, zero, negative, and out-of-range shifts (-128, -64, -32, -16, -8, -1, 0, 1, 7, 8, 16, 32, 64, 127)
    const val_patterns = [_]u128{
        makeVec(0x807f01ff_fe810055, 0x80007fff_ffff0001),
        makeVec(0x8000000000000000, 0x7fffffffffffffff),
        makeVec(0xffffffffffffffff, 0x0000000000000001),
    };
    const shift_patterns = [_]u128{
        makeVec(0x00010708_fff8f080, 0x1020407f_e0c0bf81),
        makeVec(0x00000000_000000ff, 0x00000000_00000001), // -1 and +1
        makeVec(0x00000000_000000c0, 0x00000000_00000040), // -64 and +64
        makeVec(0x00000000_00000080, 0x00000000_0000007f), // -128 and +127
        makeVec(0x00000000_00000000, 0x00000000_000000e0), // 0 and -32
        makeVec(0x12345605_987654fb, 0xabcdef00_fedcba80), // upper bytes garbage (only low byte matters!)
    };
    const shapes = [_]struct { q: u1, size: u2 }{
        .{ .q = 0, .size = 0 }, .{ .q = 1, .size = 0 },
        .{ .q = 0, .size = 1 }, .{ .q = 1, .size = 1 },
        .{ .q = 0, .size = 2 }, .{ .q = 1, .size = 2 },
        .{ .q = 1, .size = 3 },
    };
    for (val_patterns) |vp| {
        for (shift_patterns) |sp| {
            init.v[0] = vp;
            init.v[1] = sp;
            init.v[2] = makeVec(0xdeadbeef_deadbeef, 0xdeadbeef_deadbeef);
            for ([_]u1{ 0, 1 }) |u| {
                // Scalar USHL/SSHL D is always native (GPR)!
                try checkSingle(encScalarThreeSame(u, 3, 1, 8, 0, 2), true, init);
                // Vector USHL/SSHL is native on AVX2!
                for (shapes) |sh| {
                    try checkSingle(encThreeSame(sh.q, u, sh.size, 1, 8, 0, 2), avx2, init);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 7. Widening Multiply/Add/Sub, MUL/MLA/MLS, UMIN/UMAX/SMIN/SMAX, ABS/NEG/NOT
// ---------------------------------------------------------------------------

test "long/wide: UMULL/SMULL/UMLAL/SMLAL/UMLSL/SMLSL, ADDL/SUBL/ADDW/SUBW, PMULL64" {
    var init: InitialState = .{};
    init.v[0] = makeVec(0x807f01ff_fe810055, 0x80007fff_ffff0001);
    init.v[1] = makeVec(0xff807f01_02030405, 0x7fff8000_0002ffff);
    init.v[2] = makeVec(0x11223344_55667788, 0x99aabbcc_ddeeff00);

    for ([_]u4{ 0, 1, 2, 3, 8, 10, 12 }) |opcode| {
        for ([_]u1{ 0, 1 }) |q| {
            for ([_]u1{ 0, 1 }) |u| {
                for ([_]u2{ 0, 1, 2 }) |sz| {
                    try checkSingle(encLong(q, u, sz, 1, opcode, 0, 2), true, init);
                    try checkSingle(encLong(q, u, sz, 0, opcode, 0, 0), true, init); // d == n == m
                }
            }
        }
    }
    // PMULL / PMULL2 (64-bit -> 128-bit) when PCLMUL is available
    try checkSingle(encLong(0, 0, 3, 1, 14, 0, 2), pclmul, init);
    try checkSingle(encLong(1, 0, 3, 1, 14, 0, 2), pclmul, init);
}

test "MUL/MLA/MLS, UMIN/UMAX/SMIN/SMAX, ABS/NEG/NOT" {
    var init: InitialState = .{};
    init.v[0] = makeVec(0x807f01ff_fe810055, 0x80007fff_ffff0001);
    init.v[1] = makeVec(0xff807f01_02030405, 0x7fff8000_0002ffff);
    init.v[2] = makeVec(0x11223344_55667788, 0x99aabbcc_ddeeff00);

    const shapes_bhs = [_]struct { q: u1, size: u2 }{
        .{ .q = 0, .size = 0 }, .{ .q = 1, .size = 0 },
        .{ .q = 0, .size = 1 }, .{ .q = 1, .size = 1 },
        .{ .q = 0, .size = 2 }, .{ .q = 1, .size = 2 },
    };
    for (shapes_bhs) |sh| {
        try checkSingle(encThreeSame(sh.q, 0, sh.size, 1, 19, 0, 2), true, init); // MUL
        try checkSingle(encThreeSame(sh.q, 0, sh.size, 1, 18, 0, 2), true, init); // MLA
        try checkSingle(encThreeSame(sh.q, 1, sh.size, 1, 18, 0, 2), true, init); // MLS
        try checkSingle(encThreeSame(sh.q, 0, sh.size, 1, 18, 2, 2), true, init); // MLA aliasing d==n
        try checkSingle(encThreeSame(sh.q, 0, sh.size, 1, 12, 0, 2), true, init); // SMAX
        try checkSingle(encThreeSame(sh.q, 1, sh.size, 1, 12, 0, 2), true, init); // UMAX
        try checkSingle(encThreeSame(sh.q, 0, sh.size, 1, 13, 0, 2), true, init); // SMIN
        try checkSingle(encThreeSame(sh.q, 1, sh.size, 1, 13, 0, 2), true, init); // UMIN
    }

    // ABS & NEG (vector B/H/S/D + scalar D, including INT_MIN wrap!)
    init.v[0] = makeVec(0x8000000000000000, 0x807f8000_80000000);
    for ([_]u1{ 0, 1 }) |u| {
        for (shapes_bhs) |sh| {
            try checkSingle(encMisc(sh.q, u, sh.size, 11, 0, 2), true, init);
        }
        try checkSingle(encMisc(1, u, 3, 11, 0, 2), true, init); // 2D
        try checkSingle(encScalarMisc(u, 3, 11, 0, 2), true, init); // scalar D
    }

    // NOT / MVN (8B & 16B)
    try checkSingle(encMisc(0, 1, 0, 5, 0, 2), true, init);
    try checkSingle(encMisc(1, 1, 0, 5, 0, 2), true, init);
}

// ---------------------------------------------------------------------------
// 8. Permutes (ZIP/UZP/TRN), REV16/32/64, XTN/XTN2, SQXTUN/SQXTUN2, UADDLP/SADDLP
// ---------------------------------------------------------------------------

test "permutes: ZIP1/2, UZP1/2, TRN1/2 and REV16/32/64" {
    var init: InitialState = .{};
    init.v[0] = makeVec(0x07060504_03020100, 0x0f0e0d0c_0b0a0908);
    init.v[1] = makeVec(0x17161514_13121110, 0x1f1e1d1c_1b1a1918);
    init.v[2] = makeVec(0xdeadbeef_deadbeef, 0xdeadbeef_deadbeef);

    const shapes = [_]struct { q: u1, size: u2 }{
        .{ .q = 0, .size = 0 }, .{ .q = 1, .size = 0 },
        .{ .q = 0, .size = 1 }, .{ .q = 1, .size = 1 },
        .{ .q = 0, .size = 2 }, .{ .q = 1, .size = 2 },
        .{ .q = 1, .size = 3 },
    };
    for ([_]u2{ 1, 2, 3 }) |perm| {
        for ([_]u1{ 0, 1 }) |second| {
            for (shapes) |sh| {
                try checkSingle(encPerm(sh.q, sh.size, 1, second, perm, 0, 2), true, init);
                try checkSingle(encPerm(sh.q, sh.size, 0, second, perm, 0, 0), true, init);
            }
        }
    }

    // REV16, REV32, REV64
    for ([_]u1{ 0, 1 }) |q| {
        try checkSingle(encMisc(q, 0, 0, 1, 0, 2), true, init); // REV16 B
        try checkSingle(encMisc(q, 1, 0, 0, 0, 2), true, init); // REV32 B
        try checkSingle(encMisc(q, 1, 1, 0, 0, 2), true, init); // REV32 H
        try checkSingle(encMisc(q, 0, 0, 0, 0, 2), true, init); // REV64 B
        try checkSingle(encMisc(q, 0, 1, 0, 0, 2), true, init); // REV64 H
        try checkSingle(encMisc(q, 0, 2, 0, 0, 2), true, init); // REV64 S
    }
}

test "narrowing: XTN/XTN2 and SQXTUN/SQXTUN2 (including FPSR.QC saturation!)" {
    var init: InitialState = .{};
    init.v[1] = makeVec(0xdeadbeef_cafebabe, 0x11223344_55667788);

    // XTN / XTN2
    init.v[0] = makeVec(0x807f01ff_fe810055, 0x80007fff_ffff0001);
    for ([_]u1{ 0, 1 }) |q| {
        for ([_]u2{ 0, 1, 2 }) |sz| {
            try checkSingle(encMisc(q, 0, sz, 18, 0, 1), true, init);
            try checkSingle(encMisc(q, 0, sz, 18, 1, 1), true, init); // d == n
        }
    }

    // SQXTUN / SQXTUN2: test BOTH non-saturating (FPSR.QC MUST stay 0!) AND saturating (FPSR.QC MUST become 1!)
    const sq_inputs = [_]u128{
        // All in-range for H->B [0..255], S->H [0..65535], D->S [0..0xffffffff]
        makeVec(0x00ff_0080_0001_0000, 0x00fe_007f_0002_0000),
        makeVec(0x0000ffff_00000000, 0x00008000_00000001),
        makeVec(0x00000000_ffffffff, 0x00000000_00000000),
        // Negative values -> clamp to 0 + set QC
        makeVec(0xffff_8000_0000_0001, 0x0000_0000_0000_0000),
        makeVec(0xffffffff_80000000, 0x00000000_00000000),
        makeVec(0xffffffffffffffff, 0x0000000000000000),
        makeVec(0x0000000000000000, 0x8000000000000000),
        // Overflow positive values -> clamp to max + set QC
        makeVec(0x0100_7fff_00ff_0000, 0x0000_0000_0000_0000),
        makeVec(0x00010000_7fffffff, 0x00000000_00000000),
        makeVec(0x0000000100000000, 0x7fffffffffffffff),
        // Mixed negative + positive overflow + in-range
        makeVec(0xffff_0100_00ff_8000, 0x7fff_0000_0080_fffe),
    };
    for (sq_inputs) |inp| {
        init.v[0] = inp;
        init.fpsr = 0;
        for ([_]u1{ 0, 1 }) |q| {
            for ([_]u2{ 0, 1, 2 }) |sz| {
                try checkSingle(encMisc(q, 1, sz, 18, 0, 1), true, init);
                try checkSingle(encMisc(q, 1, sz, 18, 1, 1), true, init);
            }
        }
        // Scalar SQXTUN (H->B, S->H, D->S)
        for ([_]u2{ 0, 1, 2 }) |sz| {
            try checkSingle(encScalarMisc(1, sz, 18, 0, 1), true, init);
        }
    }
}

test "pairwise widening: UADDLP, SADDLP, UADALP, SADALP" {
    var init: InitialState = .{};
    init.v[0] = makeVec(0xff807f01_fe8100ff, 0x80007fff_ffff0001);
    init.v[1] = makeVec(0x11223344_55667788, 0x99aabbcc_ddeeff00);

    for ([_]u5{ 2, 6 }) |opcode| {
        for ([_]u1{ 0, 1 }) |q| {
            for ([_]u1{ 0, 1 }) |u| {
                for ([_]u2{ 0, 1, 2 }) |sz| {
                    try checkSingle(encMisc(q, u, sz, opcode, 0, 1), true, init);
                    try checkSingle(encMisc(q, u, sz, opcode, 1, 1), true, init);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 9. Table Lookup (TBL / TBX, 1..4 regs, out-of-range 16..255, wrap mod 32) & CNT
// ---------------------------------------------------------------------------

test "table lookup: TBL and TBX (1..4 regs, out-of-range 16..255, reg wrap mod 32)" {
    var init: InitialState = .{};
    init.v[30] = makeVec(0x07060504_03020100, 0x0f0e0d0c_0b0a0908);
    init.v[31] = makeVec(0x17161514_13121110, 0x1f1e1d1c_1b1a1918);
    init.v[0] = makeVec(0x27262524_23222120, 0x2f2e2d2c_2b2a2928);
    init.v[1] = makeVec(0x37363534_33323130, 0x3f3e3d3c_3b3a3938);
    init.v[5] = makeVec(0xdeadbeef_cafebabe, 0x11223344_55667788);

    // Index vectors hitting 0..63, boundary 15/16/31/32/47/48/63/64, 127/128/255!
    const idx_vecs = [_]u128{
        makeVec(0x00_0f_10_1f_20_2f_30_3f, 0x40_7f_80_ff_05_15_25_35),
        makeVec(0x10_11_12_13_7e_7f_80_81, 0xf0_f1_fe_ff_00_01_0e_0f),
        makeVec(0x3f_3e_30_2f_20_1f_10_0f, 0x00_40_41_60_70_80_90_ff),
    };

    for (idx_vecs) |idx| {
        init.v[4] = idx;
        for ([_]u1{ 0, 1 }) |q| {
            for ([_]u1{ 0, 1 }) |is_tbx| {
                for (0..4) |len_m1| {
                    // Table starting at v30 wraps across v31 -> v0 -> v1!
                    try checkSingle(encTbl(q, 4, @intCast(len_m1), is_tbx, 30, 5), ssse3, init);
                    // Aliasing: d == m (v4) and d == n (v30)
                    try checkSingle(encTbl(q, 4, @intCast(len_m1), is_tbx, 30, 4), ssse3, init);
                    try checkSingle(encTbl(q, 4, @intCast(len_m1), is_tbx, 30, 30), ssse3, init);
                }
            }
        }
    }
}

test "CNT (popcount per byte, 8B and 16B)" {
    var init: InitialState = .{};
    init.v[0] = makeVec(0x00010307_0f1f3f7f, 0xff55aa33_cc814224);
    init.v[1] = makeVec(0xdeadbeef_deadbeef, 0xdeadbeef_deadbeef);
    try checkSingle(encMisc(0, 0, 0, 5, 0, 1), true, init);
    try checkSingle(encMisc(1, 0, 0, 5, 0, 1), true, init);
    try checkSingle(encMisc(1, 0, 0, 5, 0, 0), true, init);
}

// ---------------------------------------------------------------------------
// 10. Multi-instruction chaining & vector/GPR cache interaction
// ---------------------------------------------------------------------------

test "multi-instruction NEON pipeline (backboardd/logd/strlen hot sequences)" {
    var init: InitialState = .{};
    init.v[0] = makeVec(0x41424344_45464748, 0x494a4b00_4d4e4f50);
    init.v[1] = makeVec(0x00100020_00300040, 0x00500060_00700080);
    init.v[6] = makeVec(0x00020003_00040005, 0x00060007_00080009);
    init.v[16] = makeVec(0x01000200_03000400, 0x05000600_07000800);
    init.v[20] = makeVec(0x00010002_00030004, 0x00050006_00070008);
    init.x[2] = 0x12345678_9abcdef0;

    // Sequence 1: strlen-style UMINV + UMOV + MOVI + CMHI + EXT + BIT + CNT + UADDLP chain
    const seq1 = [_]u32{
        0x6e31a801, // uminv b1, v0.16b
        encCopy(0, 0, (0 << 1) | 1, 7, 1, 9), // umov w9, v1.b[0] (reads cached xmm0!)
        0x6f00e402, // movi v2.2d, #0
        encThreeSame(1, 1, 0, 2, 6, 0, 3), // cmhi v3.16b, v0.16b, v2.16b
        encExt(1, 0, 12, 3, 4), // ext v4.16b, v3.16b, v0.16b, #12
        encMisc(1, 0, 0, 5, 4, 4), // cnt v4.16b, v4.16b
        encMisc(0, 1, 0, 2, 4, 4), // uaddlp v4.4h, v4.8b
        encMisc(0, 1, 1, 2, 4, 4), // uaddlp v4.2s, v4.4h
        encMisc(0, 1, 2, 2, 4, 4), // uaddlp v4.1d, v4.2s
        encCopy(1, 0, (0 << 4) | 8, 7, 4, 10), // umov x10, v4.d[0]
        encCopy(1, 0, (1 << 4) | 8, 3, 2, 4), // ins v4.d[1], x2
        0x5ef1b885, // addp d5, v4.2d
    };
    for (seq1) |w| try checkNative(w, true);
    try runGolden(&seq1, init);

    // Sequence 2: backboardd image blending pipeline (UXTL + MLA + UMULL + UMULL2 + SQXTUN + SQXTUN2 + UZP2)
    const seq2 = [_]u32{
        0x2f08a400, // uxtl v0.8h, v0.8b
        0x4e669614, // mla v20.8h, v16.8h, v6.8h
        0x2e61c291, // umull v17.4s, v20.4h, v1.4h
        0x6e61c287, // umull2 v7.4s, v20.8h, v1.8h
        0x2e6128e7, // sqxtun v7.4h, v7.4s
        0x6e612a27, // sqxtun2 v7.8h, v17.4s
        0x4e475a27, // uzp2 v7.8h, v17.8h, v7.8h
        0x0f2384e8, // shrn v8.2s, v7.2d, #29
    };
    for (seq2) |w| try checkNative(w, true);
    try runGolden(&seq2, init);

    // Sequence 3: GPR register-cache interaction (ALU -> UMOV/SMOV -> ALU -> INS(gen) -> DUP(gen) -> UMOV)
    var init3 = init;
    init3.x[1] = 0x11111111_22222222;
    init3.x[2] = 0x33333333_44444444;
    init3.fpsr = 0x1f; // Verify SQXTUN preserves existing FPSR bits
    const seq3 = [_]u32{
        0x8b020029, // add x9, x1, x2 (populates JIT GPR cache for x9)
        encCopy(0, 0, (3 << 3) | 4, 7, 0, 9), // umov w9, v0.s[3] (must invalidate x9 cache!)
        0x8b09002a, // add x10, x9, x1 (must read updated x9!)
        encCopy(0, 0, (7 << 1) | 1, 5, 0, 9), // smov w9, v0.b[7]
        0x8b09014b, // add x11, x10, x9
        encCopy(1, 0, (1 << 4) | 8, 3, 11, 2), // ins v2.d[1], x11 (reads cached x11!)
        encCopy(1, 0, 4, 1, 11, 3), // dup v3.4s, w11 (reads cached x11!)
        encMisc(0, 1, 1, 18, 2, 4), // sqxtun v4.4h, v2.4s (sets QC while preserving 0x1f!)
        0x0f001405, // orr v5.2s, #0 (must still zero upper 64 bits!)
        0x2f001406, // bic v6.2s, #0 (must still zero upper 64 bits!)
    };
    try runGolden(&seq3, init3);
}

test "dispatch isolation: FP instructions stay off simd.emit (owned by float.zig)" {
    const fp_words = [_]u32{
        0x1e260022, // fmov w2, s1
        0x9e660008, // fmov x8, d0
        0x1e201000, // fmov s0, #2.0 (scalar)
        0x1e202040, // fcmp s2, s0
        0x1e281c00, // fcsel s0, s0, s8, ne
        0x1e220822, // fmul s2, s1, s2
        0x1f031000, // fmadd s0, s0, s3, s4
        0x2e25dcc5, // fmul v5.2s, v6.2s, v5.2s
        0x2ea2e460, // fcmgt v0.2s, v3.2s, v2.2s
        0x0e217800, // fcvtl v0.4s, v0.4h
        0x7e21d800, // ucvtf s0, s0
        0x7ea1b8a5, // fcvtzu s5, s5
        0x0f9412f6, // fmla v22.2s, v23.2s, v20.s[0]
    };
    for (fp_words) |w| {
        try checkNative(w, false);
    }
}
