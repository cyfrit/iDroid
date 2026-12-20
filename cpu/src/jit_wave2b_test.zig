//! Comprehensive golden JIT-vs-interpreter verification suite for Wave 2B
//! floating-point native lowerings in `interpreter/jit/float.zig`.
//! Verifies bit-for-bit equality of `regs.v`, `regs.x`, `regs.nzcv`, `regs.fpsr`
//! across normal values, signed zeros, infinities, QNaN/SNaN, subnormals,
//! saturation boundaries, FPSR.IXC={0, 0x10}, and non-default FPCR modes.
const std = @import("std");
const builtin = @import("builtin");
const machine = @import("interpreter/machine.zig");
const Machine = machine.Machine;
const Registers = machine.Registers;
const dispatch = @import("interpreter/dispatch.zig");
const decode = @import("interpreter/decode.zig").decode;
const jit_run = @import("interpreter/jit/run.zig");
const jit_float = @import("interpreter/jit/float.zig");
const jit_stats = @import("interpreter/jit_stats.zig");
const Encoder = @import("interpreter/jit/encoder.zig").Encoder;

const sse41 = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .sse4_1);
const fma = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .fma);
const f16c = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .f16c);

const SVC0: u32 = 0xd400_0001; // svc #0
const CODE_ADDR: u64 = 0x10000;

const Harness = struct {
    interp: Machine = .{},
    jit: Machine = .{},
    page: [4096]u8 align(4096) = @splat(0),

    fn init() !Harness {
        return .{};
    }

    fn setup(self: *Harness) !void {
        try self.interp.memory.map(CODE_ADDR, &self.page, 5); // RX
        try self.jit.memory.map(CODE_ADDR, &self.page, 5);
    }

    fn deinit(self: *Harness) void {
        self.interp.deinit();
        self.jit.deinit();
    }

    fn expectNative(word: u32) !void {
        if (builtin.cpu.arch != .x86_64) return;
        const op = decode(word, CODE_ADDR);
        var enc: Encoder = .{};
        const ok = jit_float.emit(&enc, &op, CODE_ADDR);
        if (!ok) {
            std.debug.print("Expected float.emit=true for word=0x{x:0>8}\n", .{word});
            return error.NotEmittedNatively;
        }
        try std.testing.expect(enc.fallback_count <= 32);
    }

    fn runAndCompare(self: *Harness, words: []const u32, initial: Registers) !void {
        // Write instructions + SVC #0 terminator into guest code page.
        const code: [*]u32 = @ptrCast(@alignCast(&self.page));
        for (words, 0..) |w, i| code[i] = w;
        code[words.len] = SVC0;

        // Invalidate previous translations for CODE_ADDR.
        self.interp.code.invalidateRange(&self.interp.memory, CODE_ADDR, 4096);
        self.interp.code.releaseRetired();
        self.jit.code.invalidateRange(&self.jit.memory, CODE_ADDR, 4096);
        self.jit.code.releaseRetired();

        self.interp.regs = initial;
        self.interp.regs.pc = CODE_ADDR;
        self.jit.regs = initial;
        self.jit.regs.pc = CODE_ADDR;

        try dispatch.run(&self.interp);
        try jit_run.run(&self.jit);

        try std.testing.expectEqual(self.interp.exit, self.jit.exit);
        try std.testing.expectEqual(self.interp.regs.pc, self.jit.regs.pc);
        try std.testing.expectEqual(self.interp.regs.nzcv, self.jit.regs.nzcv);
        try std.testing.expectEqual(self.interp.regs.fpsr, self.jit.regs.fpsr);
        try std.testing.expectEqual(self.interp.regs.fpcr, self.jit.regs.fpcr);
        for (0..31) |i| {
            if (self.interp.regs.x[i] != self.jit.regs.x[i]) {
                std.debug.print("GPR X{d} mismatch for word=0x{x:0>8}: interp=0x{x:0>16} jit=0x{x:0>16}\n", .{
                    i, words[0], self.interp.regs.x[i], self.jit.regs.x[i],
                });
                return error.TestExpectedEqual;
            }
        }
        for (0..32) |i| {
            if (self.interp.regs.v[i] != self.jit.regs.v[i]) {
                std.debug.print("VREG V{d} mismatch for word=0x{x:0>8} (fpcr=0x{x} init_fpsr=0x{x}):\n  interp=0x{x:0>32}\n  jit   =0x{x:0>32}\n", .{
                    i, words[0], initial.fpcr, initial.fpsr, self.interp.regs.v[i], self.jit.regs.v[i],
                });
                return error.TestExpectedEqual;
            }
        }
    }
};

fn pack4S(a: u32, b: u32, c: u32, d: u32) u128 {
    return @as(u128, a) | (@as(u128, b) << 32) | (@as(u128, c) << 64) | (@as(u128, d) << 96);
}
fn pack2D(a: u64, b: u64) u128 {
    return @as(u128, a) | (@as(u128, b) << 64);
}
fn pack8H(lanes: [8]u16) u128 {
    var out: u128 = 0;
    for (lanes, 0..) |v, i| out |= @as(u128, v) << @intCast(i * 16);
    return out;
}
fn f32Bits(v: f32) u32 {
    return @bitCast(v);
}
fn f64Bits(v: f64) u64 {
    return @bitCast(v);
}

// ============================================================================
// 1. FMOV (ALL scalar forms)
// ============================================================================
test "Wave 2B: FMOV all scalar forms (GPR<->FPR, reg-reg, imm, WZR/XZR, upper clearing)" {
    var h = try Harness.init();
    try h.setup();
    defer h.deinit();

    const fmov_insns = [_]u32{
        0x1e26_0022, // fmov w2, s1
        0x1e27_0043, // fmov s3, w2
        0x9e66_0022, // fmov x2, d1
        0x9e67_0043, // fmov d3, x2
        0x9eae_0022, // fmov x2, v1.d[1]
        0x9eaf_0043, // fmov v3.d[1], x2
        0x1ee6_0022, // fmov w2, h1
        0x1ee7_0043, // fmov h3, w2
        0x9ee6_0022, // fmov x2, h1
        0x9ee7_0043, // fmov h3, x2
        0x1e26_003f, // fmov wzr, s1
        0x1e27_03e3, // fmov s3, wzr
        0x9e66_003f, // fmov xzr, d1
        0x9e67_03e3, // fmov d3, xzr
        0x1e20_4023, // fmov s3, s1
        0x1e60_4023, // fmov d3, d1
        0x1ee0_4023, // fmov h3, h1
        0x1e2e_1003, // fmov s3, #1.0
        0x1e6e_1003, // fmov d3, #1.0
        0x1eee_1003, // fmov h3, #1.0
        0x1e3f_f003, // fmov s3, #-1.9375 (imm8=0xff)
        0x1e70_1003, // fmov d3, #2.0
    };

    var init_regs: Registers = .{};
    init_regs.x[2] = 0xdead_beef_cafe_babe;
    init_regs.v[1] = 0x1122_3344_5566_7788_99aa_bbcc_ddee_ff01;
    init_regs.v[3] = 0xffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff;

    for (fmov_insns) |w| {
        try Harness.expectNative(w);
        try h.runAndCompare(&.{w}, init_regs);
        // Also verify with NEP=1 (FMOV reg-reg and general/imm ignore NEP!)
        var nep_regs = init_regs;
        nep_regs.fpcr = 4; // NEP
        try h.runAndCompare(&.{w}, nep_regs);
    }

    // Verify GPR cache coherency: ALU writes x2, FMOV reads x2, FMOV writes x2, ALU reads x2
    const seq = [_]u32{
        0xd280_1232, // mov x18, #0x91
        0x9e67_0244, // fmov d4, x18
        0x9e66_0082, // fmov x2, d4
        0x9100_0442, // add x2, x2, #1
        0x1e26_0082, // fmov w2, s4 (must invalidate cached x2!)
        0x9100_0845, // add x5, x2, #2
    };
    try h.runAndCompare(&seq, init_regs);
}

// ============================================================================
// 2. FABS and FNEG (scalar H/S/D and vector 4H/8H/2S/4S/2D)
// ============================================================================
test "Wave 2B: FABS and FNEG scalar and vector (normal, ±0, ±Inf, NaN, AH, NEP)" {
    var h = try Harness.init();
    try h.setup();
    defer h.deinit();

    const insns = [_]u32{
        0x1e20_c020, // fabs s0, s1
        0x1e60_c020, // fabs d0, d1
        0x1ee0_c020, // fabs h0, h1
        0x1e21_4020, // fneg s0, s1
        0x1e61_4020, // fneg d0, d1
        0x1ee1_4020, // fneg h0, h1
        0x0ea0_f820, // fabs v0.2s, v1.2s
        0x4ea0_f820, // fabs v0.4s, v1.4s
        0x4ee0_f820, // fabs v0.2d, v1.2d
        0x0ef8_f820, // fabs v0.4h, v1.4h
        0x4ef8_f820, // fabs v0.8h, v1.8h
        0x2ea0_f820, // fneg v0.2s, v1.2s
        0x6ea0_f820, // fneg v0.4s, v1.4s
        0x6ee0_f820, // fneg v0.2d, v1.2d
        0x2ef8_f820, // fneg v0.4h, v1.4h
        0x6ef8_f820, // fneg v0.8h, v1.8h
    };

    const inputs = [_]u128{
        pack4S(f32Bits(3.5), f32Bits(-2.25), 0x8000_0000, 0x0000_0000),
        pack4S(0x7fc0_1234, 0xffc0_5678, 0x7f80_0000, 0xff80_0000), // QNaN, -QNaN, +Inf, -Inf
        pack2D(0xfff8_0000_0000_0001, 0x8000_0000_0000_0000),
    };

    for (insns) |w| {
        try Harness.expectNative(w);
        for (inputs) |inp| {
            for ([_]u32{ 0, 2, 4 }) |fpcr| { // default, AH=1, NEP=1
                var regs: Registers = .{};
                regs.fpcr = fpcr;
                regs.v[0] = 0xaaaa_bbbb_cccc_dddd_1111_2222_3333_4444;
                regs.v[1] = inp;
                try h.runAndCompare(&.{w}, regs);
            }
        }
    }
}

// ============================================================================
// 3. FCMP, FCMPE, FCCMP, FCCMPE, FCSEL
// ============================================================================
test "Wave 2B: FCMP, FCMPE, FCCMP, FCCMPE, FCSEL across all edge cases & conditions" {
    var h = try Harness.init();
    try h.setup();
    defer h.deinit();

    const s_vals = [_]u32{
        0x0000_0000, // +0.0
        0x8000_0000, // -0.0
        f32Bits(1.5),
        f32Bits(-2.5),
        0x0000_0001, // +subnormal
        0x8000_0001, // -subnormal
        0x7f80_0000, // +Inf
        0xff80_0000, // -Inf
        0x7fc0_0001, // QNaN
        0x7f80_0001, // SNaN
    };

    const cmp_s = [_]u32{
        0x1e21_2000, // fcmp s0, s1
        0x1e21_2010, // fcmpe s0, s1
        0x1e20_2008, // fcmp s0, #0.0
        0x1e20_2018, // fcmpe s0, #0.0
    };
    for (cmp_s) |w| {
        try Harness.expectNative(w);
        for (s_vals) |a| {
            for (s_vals) |b| {
                var regs: Registers = .{};
                regs.v[0] = a;
                regs.v[1] = b;
                try h.runAndCompare(&.{w}, regs);
            }
        }
    }

    // Double FCMP / FCMPE
    const d_vals = [_]u64{
        0x0000_0000_0000_0000,
        0x8000_0000_0000_0000,
        f64Bits(42.25),
        f64Bits(-100.0),
        0x0000_0000_0000_0001,
        0x7ff0_0000_0000_0000,
        0xfff0_0000_0000_0000,
        0x7ff8_0000_0000_0001, // QNaN
        0x7ff0_0000_0000_0001, // SNaN
    };
    const cmp_d = [_]u32{ 0x1e61_2000, 0x1e61_2010, 0x1e60_2008, 0x1e60_2018 };
    for (cmp_d) |w| {
        try Harness.expectNative(w);
        for (d_vals) |a| {
            for (d_vals) |b| {
                var regs: Registers = .{};
                regs.v[0] = a;
                regs.v[1] = b;
                try h.runAndCompare(&.{w}, regs);
            }
        }
    }

    // Half FCMP (when F16C is enabled)
    if (f16c) {
        const cmp_h = [_]u32{ 0x1ee1_2000, 0x1ee1_2010, 0x1ee0_2008 };
        const h_vals = [_]u16{ 0x0000, 0x8000, 0x3c00, 0xbc00, 0x0001, 0x7c00, 0xfc00, 0x7e01, 0x7c01 };
        for (cmp_h) |w| {
            try Harness.expectNative(w);
            for (h_vals) |a| {
                for (h_vals) |b| {
                    var regs: Registers = .{};
                    regs.v[0] = a;
                    regs.v[1] = b;
                    try h.runAndCompare(&.{w}, regs);
                }
            }
        }
    }

    // FCCMP, FCCMPE, FCSEL across ALL 16 conditions and representative NZCV values
    const nzcvs = [_]u32{ 0x0000_0000, 0x4000_0000, 0x6000_0000, 0x8000_0000, 0x9000_0000, 0x2000_0000, 0x3000_0000, 0xf000_0000 };
    for (0..16) |cond| {
        const c: u32 = @intCast(cond);
        const fccmp_s: u32 = 0x1e21_0405 | (c << 12); // fccmp s0, s1, #5, cond
        const fccmpe_d: u32 = 0x1e61_041a | (c << 12); // fccmpe d0, d1, #0xa, cond
        const fcsel_s: u32 = 0x1e21_0c02 | (c << 12); // fcsel s2, s0, s1, cond
        const fcsel_d: u32 = 0x1e61_0c02 | (c << 12); // fcsel d2, d0, d1, cond
        const fcsel_h: u32 = 0x1ee1_0c02 | (c << 12); // fcsel h2, h0, h1, cond
        try Harness.expectNative(fccmp_s);
        try Harness.expectNative(fccmpe_d);
        try Harness.expectNative(fcsel_s);
        try Harness.expectNative(fcsel_d);
        try Harness.expectNative(fcsel_h);

        for (nzcvs) |nzcv| {
            var regs: Registers = .{};
            regs.nzcv = nzcv;
            regs.v[0] = 0x1111_2222_3333_4444_3f80_0000_3f80_0000;
            regs.v[1] = 0x5555_6666_7777_8888_c000_0000_c000_0000;
            regs.v[2] = 0xffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff;
            try h.runAndCompare(&.{fccmp_s}, regs);
            try h.runAndCompare(&.{fccmpe_d}, regs);
            try h.runAndCompare(&.{fcsel_s}, regs);
            try h.runAndCompare(&.{fcsel_d}, regs);
            try h.runAndCompare(&.{fcsel_h}, regs);
        }
    }
}

// ============================================================================
// 4. Integer <-> Float Conversions (GPR, scalar-in-FPR, vector)
// ============================================================================
test "Wave 2B: SCVTF / UCVTF / FCVT* (GPR, scalar-in-FPR 0x7e21d800, vector)" {
    var h = try Harness.init();
    try h.setup();
    defer h.deinit();

    // 4a. GPR -> FPR (SCVTF / UCVTF)
    const i2f_gpr = [_]u32{
        0x1e22_0020, // scvtf s0, w1
        0x1e23_0020, // ucvtf s0, w1
        0x9e22_0020, // scvtf s0, x1
        0x9e23_0020, // ucvtf s0, x1
        0x1e62_0020, // scvtf d0, w1
        0x1e63_0020, // ucvtf d0, w1
        0x9e62_0020, // scvtf d0, x1
        0x9e63_0020, // ucvtf d0, x1
        0x9e23_03e0, // ucvtf s0, xzr
    };
    const int_vals = [_]u64{
        0,
        1,
        0xffff_ffff, // UINT32_MAX / -1 (32-bit)
        0x8000_0000, // INT32_MIN
        0x7fff_ffff, // INT32_MAX
        0x00ff_ffff, // 2^24 - 1 (exact in f32)
        0x0100_0000, // 2^24 (exact in f32)
        0x0100_0001, // 2^24 + 1 (inexact in f32!)
        0x01ff_fffe, // exact in f32
        0x8000_0000_0000_0000, // INT64_MIN / 2^63
        0x8000_0000_0000_0001, // 2^63 + 1 (tests sticky LSB!)
        0x8000_0000_0000_0400, // 2^63 + half-ULP f64 (tie to even!)
        0x8000_0000_0000_0401, // 2^63 + half-ULP + 1 (round up!)
        0x8000_0000_0000_0c00, // 2^63 + 1.5 ULP f64 (tie to odd -> round up!)
        0x7fff_ffff_ffff_ffff, // INT64_MAX
        0xffff_ffff_ffff_ffff, // UINT64_MAX / -1 (64-bit)
        0x001f_ffff_ffff_ffff, // 2^53 - 1 (exact in f64)
        0x0020_0000_0000_0001, // 2^53 + 1 (inexact in f64!)
    };
    for (i2f_gpr) |w| {
        try Harness.expectNative(w);
        for (int_vals) |v| {
            for ([_]u32{ 0, 0x10 }) |fpsr| {
                var regs: Registers = .{};
                regs.x[1] = v;
                regs.v[0] = 0xdead_beef_dead_beef_dead_beef_dead_beef;
                regs.fpsr = fpsr;
                try h.runAndCompare(&.{w}, regs);
            }
        }
    }

    // 4b. Scalar-in-FPR SCVTF / UCVTF (including #12 GLOBAL 0x7e21d800 `ucvtf s0, s0`!)
    const i2f_fpr = [_]u32{
        0x5e21_d800, // scvtf s0, s0
        0x7e21_d800, // ucvtf s0, s0  (#1 in iconservicesagent!)
        0x5e61_d800, // scvtf d0, d0
        0x7e61_d800, // ucvtf d0, d0
    };
    for (i2f_fpr) |w| {
        try Harness.expectNative(w);
        for (int_vals) |v| {
            for ([_]u32{ 0, 0x10 }) |fpsr| {
                var regs: Registers = .{};
                regs.v[0] = @as(u128, v) | (@as(u128, 0x1234_5678) << 64);
                regs.fpsr = fpsr;
                try h.runAndCompare(&.{w}, regs);
            }
        }
    }

    // 4c. FPR -> GPR FCVT{Z,N,M,P}{S,U} (saturation, NaN, ±0.0, -0.3, -0.6, IXC)
    const f2i_gpr_z = [_]u32{
        0x1e38_0020, // fcvtzs w0, s1
        0x1e39_0020, // fcvtzu w0, s1
        0x9e38_0020, // fcvtzs x0, s1
        0x9e39_0020, // fcvtzu x0, s1
        0x1e78_0020, // fcvtzs w0, d1
        0x1e79_0020, // fcvtzu w0, d1
        0x9e78_0020, // fcvtzs x0, d1
        0x9e79_0020, // fcvtzu x0, d1
        0x1e38_003f, // fcvtzs wzr, s1
    };
    const f32_edges = [_]u32{
        0x0000_0000, // +0.0
        0x8000_0000, // -0.0
        f32Bits(-0.3), // FCVTZU -> 0, IXC=1, IOC=0! FCVTMU -> 0, IOC=1!
        f32Bits(-0.6), // FCVTNU -> 0, IOC=1!
        f32Bits(0.5),
        f32Bits(1.5),
        f32Bits(2.5),
        f32Bits(-1.0),
        f32Bits(42.0),
        f32Bits(2147483520.0), // max f32 <= INT32_MAX
        f32Bits(2147483648.0), // 2^31 (overflows i32!)
        f32Bits(-2147483648.0), // -2^31 (exact INT32_MIN)
        f32Bits(-2147483904.0), // < INT32_MIN
        f32Bits(4294967040.0), // max f32 <= UINT32_MAX
        f32Bits(4294967296.0), // 2^32 (overflows u32!)
        f32Bits(1e20), // overflows u64!
        0x0000_0001, // +subnormal
        0x8000_0001, // -subnormal
        0x7f80_0000, // +Inf
        0xff80_0000, // -Inf
        0x7fc0_0001, // QNaN
        0x7f80_0001, // SNaN
    };
    const f64_edges = [_]u64{
        0x0000_0000_0000_0000,
        0x8000_0000_0000_0000,
        f64Bits(-0.3),
        f64Bits(-0.6),
        f64Bits(0.5),
        f64Bits(1.5),
        f64Bits(-1.0),
        f64Bits(2147483647.0),
        f64Bits(2147483648.0),
        f64Bits(-2147483648.0),
        f64Bits(-2147483648.5),
        f64Bits(4294967295.0),
        f64Bits(4294967296.0),
        f64Bits(9223372036854775808.0), // 2^63
        f64Bits(-9223372036854775808.0), // -2^63
        f64Bits(18446744073709551616.0), // 2^64
        0x0000_0000_0000_0001,
        0x7ff0_0000_0000_0000,
        0xfff0_0000_0000_0000,
        0x7ff8_0000_0000_0001,
    };
    for (f2i_gpr_z) |w| {
        try Harness.expectNative(w);
        const is_d = (w & (1 << 22)) != 0;
        if (is_d) {
            for (f64_edges) |v| {
                for ([_]u32{ 0, 0x10 }) |fpsr| {
                    var regs: Registers = .{};
                    regs.v[1] = v;
                    regs.x[0] = 0xaaaa_bbbb_cccc_dddd;
                    regs.fpsr = fpsr;
                    try h.runAndCompare(&.{w}, regs);
                }
            }
        } else {
            for (f32_edges) |v| {
                for ([_]u32{ 0, 0x10 }) |fpsr| {
                    var regs: Registers = .{};
                    regs.v[1] = v;
                    regs.x[0] = 0xaaaa_bbbb_cccc_dddd;
                    regs.fpsr = fpsr;
                    try h.runAndCompare(&.{w}, regs);
                }
            }
        }
    }

    if (sse41) {
        const f2i_sse41 = [_]u32{
            0x1e20_0020, // fcvtns w0, s1
            0x1e21_0020, // fcvtnu w0, s1
            0x1e28_0020, // fcvtps w0, s1
            0x1e29_0020, // fcvtpu w0, s1
            0x1e30_0020, // fcvtms w0, s1
            0x1e31_0020, // fcvtmu w0, s1
            0x9e70_0020, // fcvtms x0, d1
            0x9e69_0020, // fcvtpu x0, d1
            0x7ea1_b8a5, // fcvtzu s5, s5 (scalar-in-FPR!)
            0x5ea1_b8a5, // fcvtzs s5, s5
            0x7ee1_b8a5, // fcvtzu d5, d5
            0x5ee1_b8a5, // fcvtzs d5, d5
            0x5e21_a8a5, // fcvtns s5, s5
            0x7e21_b8a5, // fcvtmu s5, s5
        };
        for (f2i_sse41) |w| {
            try Harness.expectNative(w);
            for (f32_edges) |v| {
                var regs: Registers = .{};
                regs.v[1] = v;
                regs.v[5] = v;
                try h.runAndCompare(&.{w}, regs);
            }
        }
    }

    // 4d. Vector SCVTF / UCVTF / FCVTZS / FCVTZU (2S, 4S, 2D)
    const vec_conv = [_]u32{
        0x0e21_d820, // scvtf v0.2s, v1.2s
        0x4e21_d820, // scvtf v0.4s, v1.4s
        0x4e61_d820, // scvtf v0.2d, v1.2d
        0x2e21_d820, // ucvtf v0.2s, v1.2s
        0x6e21_d820, // ucvtf v0.4s, v1.4s
        0x6e61_d820, // ucvtf v0.2d, v1.2d
        0x0ea1_b820, // fcvtzs v0.2s, v1.2s
        0x4ea1_b820, // fcvtzs v0.4s, v1.4s
        0x4ee1_b820, // fcvtzs v0.2d, v1.2d
        0x2ea1_b820, // fcvtzu v0.2s, v1.2s
        0x6ea1_b820, // fcvtzu v0.4s, v1.4s
        0x6ee1_b820, // fcvtzu v0.2d, v1.2d
    };
    const vec_conv_inputs = [_]u128{
        pack4S(0, 42, 0x0100_0001, 0x8000_0000), // mix exact, inexact, INT32_MIN
        pack4S(0xffff_ffff, 0x7fff_ffff, 0x0001_0000, 0x0000_ffff),
        pack4S(f32Bits(1.5), f32Bits(-0.3), f32Bits(100.0), f32Bits(0.0)),
        pack4S(f32Bits(1.5), f32Bits(1e20), f32Bits(-5.0), 0x7fc0_0001), // mixed valid + overflow/NaN
        pack2D(f64Bits(1.5), f64Bits(-1e30)), // atomic FPSR test: lane 0 inexact, lane 1 overflow!
        pack2D(0x8000_0000_0000_0001, 0x0000_0000_0000_0042),
    };
    for (vec_conv) |w| {
        try Harness.expectNative(w);
        for (vec_conv_inputs) |inp| {
            for ([_]u32{ 0, 0x10 }) |fpsr| {
                var regs: Registers = .{};
                regs.v[1] = inp;
                regs.v[0] = 0xffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff;
                regs.fpsr = fpsr;
                try h.runAndCompare(&.{w}, regs);
            }
        }
    }
}

// ============================================================================
// 5. Precision Conversions: FCVT, FCVTL/FCVTL2, FCVTN/FCVTN2
// ============================================================================
test "Wave 2B: FCVT scalar & FCVTL/FCVTN vector (S<->D, H<->S, H<->D, AHP, midpoints)" {
    var h = try Harness.init();
    try h.setup();
    defer h.deinit();

    // S <-> D & 2S <-> 2D (always native on SSE2)
    const sd_insns = [_]u32{
        0x1e22_c020, // fcvt d0, s1
        0x1e62_4020, // fcvt s0, d1
        0x0e61_7820, // fcvtl v0.2d, v1.2s
        0x4e61_7820, // fcvtl2 v0.2d, v1.4s
        0x0e61_6820, // fcvtn v0.2s, v1.2d
        0x4e61_6820, // fcvtn2 v0.4s, v1.2d
    };
    const sd_inputs = [_]u128{
        pack4S(f32Bits(1.5), f32Bits(-0.0), 0x0000_0001, 0x7f80_0000),
        pack4S(0x7fc0_0001, 0x7f80_0001, f32Bits(3.1415927), f32Bits(-2.0)),
        pack2D(f64Bits(1.0 / 3.0), f64Bits(0.0)),
        pack2D(f64Bits(-0.0), f64Bits(1e-40)), // underflow to subnormal
        pack2D(f64Bits(1e100), f64Bits(2.5)), // overflow to Inf
        pack2D(0x380f_ffff_ffff_ffff, f64Bits(1.0)), // tininess before rounding (exp=1 boundary!)
    };
    for (sd_insns) |w| {
        try Harness.expectNative(w);
        for (sd_inputs) |inp| {
            for ([_]u32{ 0, 0x10 }) |fpsr| {
                var regs: Registers = .{};
                regs.v[1] = inp;
                regs.v[0] = 0x1111_2222_3333_4444_5555_6666_7777_8888;
                regs.fpsr = fpsr;
                try h.runAndCompare(&.{w}, regs);
            }
        }
    }

    if (f16c) {
        const h_insns = [_]u32{
            0x1ee2_4020, // fcvt s0, h1
            0x1ee2_c020, // fcvt d0, h1
            0x1e23_c020, // fcvt h0, s1
            0x1e63_c020, // fcvt h0, d1
            0x0e21_7820, // fcvtl v0.4s, v1.4h  (#16 GLOBAL!)
            0x4e21_7820, // fcvtl2 v0.4s, v1.8h
            0x0e21_6820, // fcvtn v0.4h, v1.4s
            0x4e21_6820, // fcvtn2 v0.8h, v1.4s
        };
        const h_inputs = [_]u128{
            pack8H(.{ 0x0000, 0x8000, 0x3c00, 0xbc00, 0x0001, 0x0400, 0x7bff, 0x7c00 }),
            pack8H(.{ 0x7e01, 0x7c01, 0x4200, 0xc200, 0x03ff, 0x0800, 0xfc00, 0x3555 }),
            pack4S(f32Bits(0.0), f32Bits(-0.0), f32Bits(1.5), f32Bits(65504.0)),
            pack4S(f32Bits(65520.0), f32Bits(1e-6), f32Bits(1.0 / 3.0), 0x7fc0_0001),
            pack2D(0x3ff0_0400_0000_0000 - 1, f64Bits(1.5)), // D->H exact midpoint - 1 ULP double-rounding trap!
            pack2D(0x3ff0_0600_0000_0000 - 1, f64Bits(-0.0)), // odd-LSB midpoint - 1 ULP trap!
        };
        for (h_insns) |w| {
            try Harness.expectNative(w);
            for (h_inputs) |inp| {
                for ([_]u32{ 0, 1 << 26 }) |fpcr| { // default + AHP=1!
                    for ([_]u32{ 0, 0x10 }) |fpsr| {
                        var regs: Registers = .{};
                        regs.fpcr = fpcr;
                        regs.fpsr = fpsr;
                        regs.v[1] = inp;
                        regs.v[0] = 0xaaaa_bbbb_cccc_dddd_1234_5678_9abc_def0;
                        try h.runAndCompare(&.{w}, regs);
                    }
                }
            }
        }
    }
}

// ============================================================================
// 6. FSQRT, FRINT*, FMIN/FMAX/FMINNM/FMAXNM
// ============================================================================
test "Wave 2B: FSQRT, FRINT*, FMIN/FMAX/FMINNM/FMAXNM (scalar & vector)" {
    var h = try Harness.init();
    try h.setup();
    defer h.deinit();

    // FSQRT scalar & vector
    const sqrt_insns = [_]u32{
        0x1e21_c020, // fsqrt s0, s1
        0x1e61_c020, // fsqrt d0, d1
        0x2ea1_f820, // fsqrt v0.2s, v1.2s
        0x6ea1_f820, // fsqrt v0.4s, v1.4s
        0x6ee1_f820, // fsqrt v0.2d, v1.2d
    };
    const sqrt_inputs = [_]u128{
        pack4S(f32Bits(4.0), f32Bits(2.0), 0x0000_0000, 0x8000_0000),
        pack4S(f32Bits(-1.0), 0x0000_0001, 0x7f80_0000, 0x7fc0_0001),
        pack2D(f64Bits(9.0), f64Bits(2.0)),
        pack2D(0x8000_0000_0000_0000, f64Bits(-4.0)),
    };
    for (sqrt_insns) |w| {
        try Harness.expectNative(w);
        for (sqrt_inputs) |inp| {
            for ([_]u32{ 0, 0x10 }) |fpsr| {
                var regs: Registers = .{};
                regs.v[1] = inp;
                regs.fpsr = fpsr;
                try h.runAndCompare(&.{w}, regs);
            }
        }
    }

    // FRINT* scalar & vector (SSE4.1)
    if (sse41) {
        const frint_insns = [_]u32{
            0x1e24_4020, // frintn s0, s1
            0x1e24_c020, // frintp s0, s1
            0x1e25_4020, // frintm s0, s1
            0x1e25_c020, // frintz s0, s1
            0x1e27_4020, // frintx s0, s1 (sets IXC!)
            0x1e27_c020, // frinti s0, s1
            0x1e64_4020, // frintn d0, d1
            0x1e67_4020, // frintx d0, d1
            0x0e21_8820, // frintn v0.2s, v1.2s
            0x4e21_9820, // frintm v0.4s, v1.4s
            0x4ea1_8820, // frintp v0.4s, v1.4s
            0x4ea1_9820, // frintz v0.4s, v1.4s
            0x6e21_9820, // frintx v0.4s, v1.4s
            0x6ee1_9820, // frinti v0.2d, v1.2d
        };
        const frint_inputs = [_]u128{
            pack4S(f32Bits(0.5), f32Bits(1.5), f32Bits(-1.5), f32Bits(-2.5)),
            pack4S(0x0000_0000, 0x8000_0000, 0x0000_0001, 0x8000_0001),
            pack4S(f32Bits(3.0), 0x7f80_0000, 0xff80_0000, 0x7fc0_0001),
            pack2D(f64Bits(-2.5), f64Bits(3.0)),
        };
        for (frint_insns) |w| {
            try Harness.expectNative(w);
            for (frint_inputs) |inp| {
                var regs: Registers = .{};
                regs.v[1] = inp;
                try h.runAndCompare(&.{w}, regs);
            }
        }
    }

    // FMIN / FMAX / FMINNM / FMAXNM scalar & vector (critical ±0.0 tie rules!)
    const extrema_insns = [_]u32{
        0x1e22_4820, // fmax s0, s1, s2
        0x1e22_5820, // fmin s0, s1, s2
        0x1e22_6820, // fmaxnm s0, s1, s2
        0x1e22_7820, // fminnm s0, s1, s2
        0x1e62_4820, // fmax d0, d1, d2
        0x1e62_5820, // fmin d0, d1, d2
        0x1e62_6820, // fmaxnm d0, d1, d2
        0x1e62_7820, // fminnm d0, d1, d2
        0x0e22_f420, // fmax v0.2s, v1.2s, v2.2s
        0x4e22_f420, // fmax v0.4s, v1.4s, v2.4s
        0x4ea2_f420, // fmin v0.4s, v1.4s, v2.4s
        0x4e22_c420, // fmaxnm v0.4s, v1.4s, v2.4s
        0x4ea2_c420, // fminnm v0.4s, v1.4s, v2.4s
        0x4e62_f420, // fmax v0.2d, v1.2d, v2.2d
        0x4ee2_c420, // fminnm v0.2d, v1.2d, v2.2d
    };
    const ext_a = [_]u128{
        pack4S(0x0000_0000, 0x8000_0000, f32Bits(3.0), f32Bits(-5.0)),
        pack4S(0x7fc0_0001, 0x7f80_0001, 0x7f80_0000, 0x0000_0001),
        pack2D(0x0000_0000_0000_0000, 0x8000_0000_0000_0000),
    };
    const ext_b = [_]u128{
        pack4S(0x8000_0000, 0x0000_0000, f32Bits(-2.0), f32Bits(-5.0)),
        pack4S(f32Bits(1.0), f32Bits(2.0), 0xff80_0000, 0x0000_0002),
        pack2D(0x8000_0000_0000_0000, 0x0000_0000_0000_0000),
    };
    for (extrema_insns) |w| {
        try Harness.expectNative(w);
        for (ext_a) |a| {
            for (ext_b) |b| {
                var regs: Registers = .{};
                regs.v[1] = a;
                regs.v[2] = b;
                try h.runAndCompare(&.{w}, regs);
            }
        }
    }
}

// ============================================================================
// 7. Scalar FADD/FSUB/FMUL/FDIV/FNMUL/FMADD/FMSUB/FNMADD/FNMSUB (0.0 & IXC)
// ============================================================================
test "Wave 2B: Scalar arithmetic & FMA (0.0 operands, inexact products, IXC=0 vs IXC=1)" {
    var h = try Harness.init();
    try h.setup();
    defer h.deinit();

    const bin_insns = [_]u32{
        0x1e22_0820, // fmul s0, s1, s2
        0x1e22_1820, // fdiv s0, s1, s2
        0x1e22_2820, // fadd s0, s1, s2
        0x1e22_3820, // fsub s0, s1, s2
        0x1e22_8820, // fnmul s0, s1, s2
        0x1e62_0820, // fmul d0, d1, d2
        0x1e62_1820, // fdiv d0, d1, d2
        0x1e62_2820, // fadd d0, d1, d2
        0x1e62_3820, // fsub d0, d1, d2
        0x1e62_8820, // fnmul d0, d1, d2
    };
    const s_vals = [_]u32{
        0x0000_0000, // +0.0
        0x8000_0000, // -0.0
        f32Bits(1.5),
        f32Bits(-3.0),
        f32Bits(0.33333334),
        f32Bits(1e-25), // product underflows to 0!
        f32Bits(1e25), // product overflows to Inf!
        0x0080_0000, // min normal (exp=1)
        0x0000_0001, // subnormal
        0x7f80_0000, // +Inf
        0x7fc0_0001, // QNaN
    };
    for (bin_insns) |w| {
        try Harness.expectNative(w);
        const is_d = (w & (1 << 22)) != 0;
        for (s_vals) |a| {
            for (s_vals) |b| {
                for ([_]u32{ 0, 0x10 }) |fpsr| {
                    var regs: Registers = .{};
                    regs.fpsr = fpsr;
                    if (is_d) {
                        regs.v[1] = f64Bits(@as(f64, @floatCast(@as(f32, @bitCast(a)))));
                        regs.v[2] = f64Bits(@as(f64, @floatCast(@as(f32, @bitCast(b)))));
                    } else {
                        regs.v[1] = a;
                        regs.v[2] = b;
                    }
                    try h.runAndCompare(&.{w}, regs);
                }
            }
        }
    }

    if (fma) {
        const fma_insns = [_]u32{
            0x1f02_0c20, // fmadd s0, s1, s2, s3
            0x1f02_8c20, // fmsub s0, s1, s2, s3
            0x1f22_0c20, // fnmadd s0, s1, s2, s3
            0x1f22_8c20, // fnmsub s0, s1, s2, s3
            0x1f42_0c20, // fmadd d0, d1, d2, d3
            0x1f42_8c20, // fmsub d0, d1, d2, d3
            0x1f62_0c20, // fnmadd d0, d1, d2, d3
            0x1f62_8c20, // fnmsub d0, d1, d2, d3
        };
        const fma_triples = [_][3]u32{
            .{ f32Bits(0.33333334), f32Bits(0.7777778), f32Bits(1.5) }, // inexact product!
            .{ 0x0000_0000, f32Bits(5.0), 0x0000_0000 }, // 0 * 5 + 0
            .{ 0x8000_0000, f32Bits(5.0), 0x8000_0000 }, // -0 * 5 + (-0)
            .{ f32Bits(5.0), 0x0000_0000, 0x0080_0000 }, // 5 * 0 + min_normal
            .{ f32Bits(1e-25), f32Bits(1e-25), 0x0000_0000 }, // underflow to 0 -> UFC!
            .{ f32Bits(1e25), f32Bits(1e25), f32Bits(-1e25) }, // overflow -> OFC!
            .{ f32Bits(2.0), f32Bits(3.0), f32Bits(-6.0) }, // exact cancellation to 0!
            .{ 0x7f80_0000, 0x0000_0000, f32Bits(1.0) }, // Inf * 0 -> IOC!
        };
        for (fma_insns) |w| {
            try Harness.expectNative(w);
            const is_d = (w & (1 << 22)) != 0;
            for (fma_triples) |t| {
                for ([_]u32{ 0, 0x10 }) |fpsr| {
                    var regs: Registers = .{};
                    regs.fpsr = fpsr;
                    if (is_d) {
                        regs.v[1] = f64Bits(@as(f64, @floatCast(@as(f32, @bitCast(t[0])))));
                        regs.v[2] = f64Bits(@as(f64, @floatCast(@as(f32, @bitCast(t[1])))));
                        regs.v[3] = f64Bits(@as(f64, @floatCast(@as(f32, @bitCast(t[2])))));
                    } else {
                        regs.v[1] = t[0];
                        regs.v[2] = t[1];
                        regs.v[3] = t[2];
                    }
                    try h.runAndCompare(&.{w}, regs);
                }
            }
        }
    }
}

// ============================================================================
// 8. Vector 3-same, By-Element, Vector FCM*, and FP16 Vector Ops
// ============================================================================
test "Wave 2B: Vector 3-same & by-element FP32/FP64 arithmetic and FCM*" {
    var h = try Harness.init();
    try h.setup();
    defer h.deinit();

    const vec_arith_base = [_]u32{
        0x0e22_d420, // fadd v0.2s, v1.2s, v2.2s
        0x4e22_d420, // fadd v0.4s, v1.4s, v2.4s
        0x4e62_d420, // fadd v0.2d, v1.2d, v2.2d
        0x0ea2_d420, // fsub v0.2s, v1.2s, v2.2s
        0x4ea2_d420, // fsub v0.4s, v1.4s, v2.4s
        0x4ee2_d420, // fsub v0.2d, v1.2d, v2.2d
        0x2e22_dc20, // fmul v0.2s, v1.2s, v2.2s
        0x6e22_dc20, // fmul v0.4s, v1.4s, v2.4s
        0x6e62_dc20, // fmul v0.2d, v1.2d, v2.2d
        0x2e22_fc20, // fdiv v0.2s, v1.2s, v2.2s
        0x6e22_fc20, // fdiv v0.4s, v1.4s, v2.4s
        0x6e62_fc20, // fdiv v0.2d, v1.2d, v2.2d
        // By-element FMUL (all element indices!)
        0x0f82_9020, // fmul v0.2s, v1.2s, v2.s[0]
        0x0fa2_9020, // fmul v0.2s, v1.2s, v2.s[1]
        0x4f82_9820, // fmul v0.4s, v1.4s, v2.s[2]
        0x4fa2_9820, // fmul v0.4s, v1.4s, v2.s[3]
        0x4fc2_9020, // fmul v0.2d, v1.2d, v2.d[0]
        0x4fc2_9820, // fmul v0.2d, v1.2d, v2.d[1]
        0x5f82_9820, // fmul s0, s1, v2.s[2]
        0x5fc2_9820, // fmul d0, d1, v2.d[1]
    };
    const vec_inputs_a = [_]u128{
        pack4S(f32Bits(1.5), 0x0000_0000, f32Bits(-3.25), f32Bits(0.33333334)),
        pack4S(f32Bits(1e-25), f32Bits(2.0), f32Bits(1e25), f32Bits(-0.0)),
        pack4S(0x0000_0001, 0x7f80_0000, 0x7fc0_0001, f32Bits(4.0)),
        pack2D(f64Bits(1.5), 0x0000_0000_0000_0000),
        pack2D(f64Bits(1e-200), f64Bits(-3.5)),
    };
    const vec_inputs_b = [_]u128{
        pack4S(f32Bits(2.5), f32Bits(7.0), 0x8000_0000, f32Bits(0.7777778)),
        pack4S(f32Bits(1e-25), f32Bits(0.5), f32Bits(1e25), f32Bits(1.0)),
        pack2D(f64Bits(2.25), f64Bits(0.5)),
        pack2D(f64Bits(1e-200), 0x0000_0000_0000_0000),
    };
    for (vec_arith_base) |w| {
        try Harness.expectNative(w);
        for (vec_inputs_a) |a| {
            for (vec_inputs_b) |b| {
                for ([_]u32{ 0, 0x10 }) |fpsr| {
                    var regs: Registers = .{};
                    regs.fpsr = fpsr;
                    regs.v[0] = pack4S(f32Bits(10.0), f32Bits(-1.0), f32Bits(0.5), f32Bits(0.0));
                    regs.v[1] = a;
                    regs.v[2] = b;
                    try h.runAndCompare(&.{w}, regs);
                }
            }
        }
    }

    if (fma) {
        const vec_fma = [_]u32{
            0x0e22_cc20, // fmla v0.2s, v1.2s, v2.2s
            0x4e22_cc20, // fmla v0.4s, v1.4s, v2.4s
            0x4e62_cc20, // fmla v0.2d, v1.2d, v2.2d
            0x0ea2_cc20, // fmls v0.2s, v1.2s, v2.2s
            0x4ea2_cc20, // fmls v0.4s, v1.4s, v2.4s
            0x4ee2_cc20, // fmls v0.2d, v1.2d, v2.2d
            // By-element FMLA / FMLS (#2 in backboardd!)
            0x0f82_1020, // fmla v0.2s, v1.2s, v2.s[0]
            0x4f82_1020, // fmla v0.4s, v1.4s, v2.s[0]
            0x4fa2_1820, // fmla v0.4s, v1.4s, v2.s[3]
            0x0f82_5020, // fmls v0.2s, v1.2s, v2.s[0]
            0x4f82_5820, // fmls v0.4s, v1.4s, v2.s[2]
            0x4fc2_1820, // fmla v0.2d, v1.2d, v2.d[1]
            0x4fc2_5020, // fmls v0.2d, v1.2d, v2.d[0]
            0x5f82_1020, // fmla s0, s1, v2.s[0]
            0x5fc2_5820, // fmls d0, d1, v2.d[1]
        };
        for (vec_fma) |w| {
            try Harness.expectNative(w);
            for (vec_inputs_a) |a| {
                for (vec_inputs_b) |b| {
                    for ([_]u32{ 0, 0x10 }) |fpsr| {
                        var regs: Registers = .{};
                        regs.fpsr = fpsr;
                        regs.v[0] = pack4S(f32Bits(1.25), 0x0000_0000, f32Bits(-0.5), f32Bits(2.0));
                        regs.v[1] = a;
                        regs.v[2] = b;
                        try h.runAndCompare(&.{w}, regs);
                    }
                }
            }
        }
    }

    // Vector & scalar FCM* (3-same and compare-with-zero)
    const vec_cmp = [_]u32{
        0x0e22_e420, // fcmeq v0.2s, v1.2s, v2.2s
        0x4e22_e420, // fcmeq v0.4s, v1.4s, v2.4s
        0x4e62_e420, // fcmeq v0.2d, v1.2d, v2.2d
        0x2e22_e420, // fcmge v0.2s, v1.2s, v2.2s
        0x6e22_e420, // fcmge v0.4s, v1.4s, v2.4s
        0x2ea2_e420, // fcmgt v0.2s, v1.2s, v2.2s (#11 backboardd!)
        0x6ea2_e420, // fcmgt v0.4s, v1.4s, v2.4s
        0x6ee2_e420, // fcmgt v0.2d, v1.2d, v2.2d
        0x6e22_ec20, // facge v0.4s, v1.4s, v2.4s
        0x6ea2_ec20, // facgt v0.4s, v1.4s, v2.4s
        0x5e22_e420, // fcmeq s0, s1, s2 (scalar!)
        0x7ee2_e420, // fcmgt d0, d1, d2 (scalar!)
        // Compare-with-zero
        0x0ea0_c820, // fcmgt v0.2s, v1.2s, #0.0
        0x4ea0_d820, // fcmeq v0.4s, v1.4s, #0.0
        0x4ea0_e820, // fcmlt v0.4s, v1.4s, #0.0
        0x6ea0_c820, // fcmge v0.4s, v1.4s, #0.0
        0x6ea0_d820, // fcmle v0.4s, v1.4s, #0.0
        0x6ee0_d820, // fcmle v0.2d, v1.2d, #0.0
        0x5ea0_c820, // fcmgt s0, s1, #0.0
        0x7ee0_c820, // fcmge d0, d1, #0.0
    };
    const cmp_a = [_]u128{
        pack4S(0x0000_0000, 0x8000_0000, f32Bits(2.0), f32Bits(-3.0)),
        pack4S(0x7fc0_0001, 0x7f80_0001, 0x7f80_0000, 0xff80_0000),
        pack2D(0x0000_0000_0000_0000, f64Bits(-1.5)),
    };
    const cmp_b = [_]u128{
        pack4S(0x8000_0000, 0x0000_0000, f32Bits(-2.0), f32Bits(-3.0)),
        pack4S(f32Bits(1.0), f32Bits(1.0), 0x7f80_0000, 0x0000_0001),
        pack2D(0x8000_0000_0000_0000, f64Bits(1.5)),
    };
    for (vec_cmp) |w| {
        try Harness.expectNative(w);
        for (cmp_a) |a| {
            for (cmp_b) |b| {
                var regs: Registers = .{};
                regs.v[0] = 0xdead_beef_dead_beef_dead_beef_dead_beef;
                regs.v[1] = a;
                regs.v[2] = b;
                try h.runAndCompare(&.{w}, regs);
            }
        }
    }
}

test "Wave 2B: FP16 vector arithmetic (4H/8H, by-element, & FMLA double-rounding torture)" {
    if (!f16c) return;
    var h = try Harness.init();
    try h.setup();
    defer h.deinit();

    const f16_base = [_]u32{
        0x0e42_1420, // fadd v0.4h, v1.4h, v2.4h
        0x4e42_1420, // fadd v0.8h, v1.8h, v2.8h
        0x0ec2_1420, // fsub v0.4h, v1.4h, v2.4h
        0x4ec2_1420, // fsub v0.8h, v1.8h, v2.8h
        0x2e42_1c20, // fmul v0.4h, v1.4h, v2.4h  (#14 backboardd!)
        0x6e42_1c20, // fmul v0.8h, v1.8h, v2.8h
        0x2e42_3c20, // fdiv v0.4h, v1.4h, v2.4h
        0x6e42_3c20, // fdiv v0.8h, v1.8h, v2.8h
        0x0f02_9020, // fmul v0.4h, v1.4h, v2.h[0]
        0x4f32_9820, // fmul v0.8h, v1.8h, v2.h[7] (H=1,L=1,M=1 -> idx=7)
    };
    const h_a = [_]u128{
        pack8H(.{ 0x3c00, 0x4000, 0x0000, 0x8000, 0xbc00, 0x4200, 0x3555, 0x0800 }),
        pack8H(.{ 0x0001, 0x7bff, 0x7c00, 0x7e01, 0x0400, 0x8001, 0xfbff, 0x3c01 }),
    };
    const h_b = [_]u128{
        pack8H(.{ 0x4000, 0x3800, 0x4200, 0x3c00, 0x3c00, 0x0000, 0x3999, 0x3c00 }),
        pack8H(.{ 0x0001, 0x4000, 0x3c00, 0x3c00, 0x0400, 0x3c00, 0x4000, 0x3bff }),
    };
    for (f16_base) |w| {
        try Harness.expectNative(w);
        for (h_a) |a| {
            for (h_b) |b| {
                for ([_]u32{ 0, 0x10 }) |fpsr| {
                    for ([_]u32{ 0, 1 << 19 }) |fpcr| { // default + FZ16=1!
                        var regs: Registers = .{};
                        regs.fpcr = fpcr;
                        regs.fpsr = fpsr;
                        regs.v[0] = pack8H(.{ 0x3c01, 0x3c00, 0x0000, 0xbc00, 0x4000, 0x3800, 0x0001, 0x7bff });
                        regs.v[1] = a;
                        regs.v[2] = b;
                        try h.runAndCompare(&.{w}, regs);
                    }
                }
            }
        }
    }

    if (fma) {
        const f16_fma = [_]u32{
            0x0e42_0c20, // fmla v0.4h, v1.4h, v2.4h
            0x4e42_0c20, // fmla v0.8h, v1.8h, v2.8h
            0x0ec2_0c20, // fmls v0.4h, v1.4h, v2.4h
            0x4ec2_0c20, // fmls v0.8h, v1.8h, v2.8h
            0x0f02_1020, // fmla v0.4h, v1.4h, v2.h[0]
            0x4f22_5820, // fmls v0.8h, v1.8h, v2.h[6]
        };
        // Adversarial double-rounding torture case:
        // c = 1.0 + 2^-10 (0x3c01), a = 2^-5 * (1 + 2^-10) (0x2801), b = 2^-6 * (1 - 2^-10) (0x23ff)
        // Exact a*b = 2^-11 * (1 + 2^-10) * (1 - 2^-10) = 2^-11 - 2^-31 < 2^-11
        // In FP32, c + a*b rounds UP to exact FP16 midpoint 1 + 2^-10 + 2^-11 -> FP16 RNE would round up
        // to 0x3c02 instead of true 0x3c01 WITHOUT our midpoint guard!
        const torture_acc = pack8H(.{ 0x3c01, 0x3c01, 0x3c00, 0xbc01, 0x3c01, 0x3c01, 0x0000, 0x3c01 });
        const torture_a = pack8H(.{ 0x2801, 0x2801, 0x0000, 0x2801, 0x3c00, 0x2801, 0x0001, 0x7bff });
        const torture_b = pack8H(.{ 0x23ff, 0x23ff, 0x4000, 0x23ff, 0x4000, 0x23ff, 0x0001, 0x3c00 });
        for (f16_fma) |w| {
            try Harness.expectNative(w);
            for ([_]u32{ 0, 0x10 }) |fpsr| {
                var regs: Registers = .{};
                regs.fpsr = fpsr;
                regs.v[0] = torture_acc;
                regs.v[1] = torture_a;
                regs.v[2] = torture_b;
                try h.runAndCompare(&.{w}, regs);
            }
        }
    }
}

test "Wave 2B: Non-default FPCR modes always fall back accurately" {
    var h = try Harness.init();
    try h.setup();
    defer h.deinit();

    const fpcrs = [_]u32{
        1 << 0, // FIZ
        1 << 1, // AH
        1 << 2, // NEP
        1 << 22, // RMode = +Inf
        2 << 22, // RMode = -Inf
        3 << 22, // RMode = Zero
        1 << 24, // FZ
        1 << 25, // DN
    };
    const insns = [_]u32{
        0x1e22_2820, // fadd s0, s1, s2
        0x1e22_0820, // fmul s0, s1, s2
        0x1e21_2000, // fcmp s0, s1
        0x1e22_0020, // scvtf s0, w1
        0x1e38_0020, // fcvtzs w0, s1
        0x1e22_c020, // fcvt d0, s1
        0x0e22_d420, // fadd v0.2s, v1.2s, v2.2s
        0x2ea2_e420, // fcmgt v0.2s, v1.2s, v2.2s
    };
    for (insns) |w| {
        for (fpcrs) |fpcr| {
            var regs: Registers = .{};
            regs.fpcr = fpcr;
            regs.x[1] = 0x0100_0001;
            regs.v[0] = pack4S(0x0000_0001, f32Bits(1.5), 0xaaaa_bbbb, 0xcccc_dddd);
            regs.v[1] = pack4S(f32Bits(1.0 / 3.0), 0x0000_0001, f32Bits(-1.5), 0x7fc0_1234);
            regs.v[2] = pack4S(f32Bits(0.7), 0x8000_0001, f32Bits(2.5), 0x7fc0_5678);
            try h.runAndCompare(&.{w}, regs);
        }
    }
}

test "Wave 2B: Zero slow-path fallbacks on hot Wave 1 profile instructions" {
    if (builtin.cpu.arch != .x86_64) return;
    jit_stats.init();
    var h = try Harness.init();
    try h.setup();
    defer h.deinit();

    // Verify all hot Wave 1 FP instructions execute natively with ZERO unimpl or slow fallbacks
    // when IDROID_JIT_STATS=1 is enabled!
    var hot_seq_buf: [32]u32 = undefined;
    var n_insns: usize = 0;
    const append = struct {
        fn push(buf: *[32]u32, len: *usize, w: u32) void {
            buf[len.*] = w;
            len.* += 1;
        }
    }.push;

    append(&hot_seq_buf, &n_insns, 0x1e26_0022); // fmov w2, s1 (#1 GLOBAL!)
    append(&hot_seq_buf, &n_insns, 0x7e21_d800); // ucvtf s0, s0 (#12 GLOBAL!)
    append(&hot_seq_buf, &n_insns, 0x1e21_2000); // fcmp s0, s1 (#14 GLOBAL!)
    append(&hot_seq_buf, &n_insns, 0x1e22_1c03); // fcsel s3, s0, s2, ne (#25 GLOBAL!)
    append(&hot_seq_buf, &n_insns, 0x1e22_c004); // fcvt d4, s0
    append(&hot_seq_buf, &n_insns, 0x1e21_4025); // fneg s5, s1
    append(&hot_seq_buf, &n_insns, 0x2ea0_f826); // fneg v6.2s, v1.2s
    append(&hot_seq_buf, &n_insns, 0x1e22_0827); // fmul s7, s1, s2 (0.0 * x -> ZERO slow path!)
    append(&hot_seq_buf, &n_insns, 0x2ea2_e428); // fcmgt v8.2s, v1.2s, v2.2s
    append(&hot_seq_buf, &n_insns, 0x2e22_dc29); // fmul v9.2s, v1.2s, v2.2s (with 0.0 lane!)
    append(&hot_seq_buf, &n_insns, 0x0e22_d42a); // fadd v10.2s, v1.2s, v2.2s
    append(&hot_seq_buf, &n_insns, 0x7ea1_b84b); // fcvtzu s11, s2
    if (fma) {
        append(&hot_seq_buf, &n_insns, 0x1f02_0c2c); // fmadd s12, s1, s2, s3 (inexact product, IXC=1!)
        append(&hot_seq_buf, &n_insns, 0x0f82_102d); // fmla v13.2s, v1.2s, v2.s[0] (#2 backboardd!)
        append(&hot_seq_buf, &n_insns, 0x4f82_102e); // fmla v14.4s, v1.4s, v2.s[0]
    }
    if (f16c) {
        append(&hot_seq_buf, &n_insns, 0x0e21_78ef); // fcvtl v15.4s, v7.4h (#16 GLOBAL!)
        append(&hot_seq_buf, &n_insns, 0x0e21_6850); // fcvtn v16.4h, v2.4s
        append(&hot_seq_buf, &n_insns, 0x2e4f_1df1); // fmul v17.4h, v15.4h, v15.4h (#14 backboardd!)
    }

    var regs: Registers = .{};
    regs.fpsr = 0x10; // steady-state IXC=1
    regs.v[0] = pack4S(12345, 0, 0, 0);
    regs.v[1] = pack4S(f32Bits(0.33333334), 0x0000_0000, f32Bits(1.5), f32Bits(-2.5));
    regs.v[2] = pack4S(f32Bits(0.7777778), f32Bits(5.0), f32Bits(2.25), f32Bits(3.5));
    regs.v[3] = pack4S(f32Bits(1.25), f32Bits(2.0), f32Bits(3.0), f32Bits(4.0));
    regs.v[7] = pack8H(.{ 0x3c00, 0x4000, 0x4200, 0x3800, 0, 0, 0, 0 });
    regs.v[13] = pack4S(f32Bits(0.5), f32Bits(1.5), 0, 0);
    regs.v[14] = pack4S(f32Bits(0.5), f32Bits(1.5), f32Bits(2.5), f32Bits(3.5));
    regs.v[15] = pack8H(.{ 0x3c00, 0x4000, 0x4200, 0x3800, 0, 0, 0, 0 });

    const before_unimpl = jit_stats.unimpl_calls.load(.monotonic);
    const before_slow = jit_stats.slow_path_calls.load(.monotonic);
    try h.runAndCompare(hot_seq_buf[0..n_insns], regs);
    const after_unimpl = jit_stats.unimpl_calls.load(.monotonic);
    const after_slow = jit_stats.slow_path_calls.load(.monotonic);

    // Every FP instruction in hot_seq must have 0 unimpl AND 0 slow-path fallbacks!
    // (Only the terminating `svc #0` records 1 UNIMPL call when IDROID_JIT_STATS=1.)
    const expected_unimpl_delta: u64 = if (jit_stats.isEnabled()) 1 else 0;
    try std.testing.expectEqual(before_unimpl + expected_unimpl_delta, after_unimpl);
    try std.testing.expectEqual(before_slow, after_slow);
}

test "Wave 2B: Randomized fuzz JIT vs Interpreter across all FP families" {
    var h = try Harness.init();
    try h.setup();
    defer h.deinit();

    var prng = std.Random.DefaultPrng.init(0x5761_7665_3242_cafe);
    const rand = prng.random();

    const fuzz_insns = [_]u32{
        0x1e22_2820, // fadd s0, s1, s2
        0x1e22_3820, // fsub s0, s1, s2
        0x1e22_0820, // fmul s0, s1, s2
        0x1e22_1820, // fdiv s0, s1, s2
        0x1e22_4820, // fmax s0, s1, s2
        0x1e22_5820, // fmin s0, s1, s2
        0x1e21_2000, // fcmp s0, s1
        0x1e22_0020, // scvtf s0, w1
        0x9e63_0020, // ucvtf d0, x1
        0x1e38_0020, // fcvtzs w0, s1
        0x1e39_0020, // fcvtzu w0, s1
        0x9e78_0020, // fcvtzs x0, d1
        0x9e79_0020, // fcvtzu x0, d1
        0x7e21_d820, // ucvtf s0, s1
        0x1e22_c020, // fcvt d0, s1
        0x1e62_4020, // fcvt s0, d1
        0x4e22_d420, // fadd v0.4s, v1.4s, v2.4s
        0x6e22_dc20, // fmul v0.4s, v1.4s, v2.4s
        0x6e22_fc20, // fdiv v0.4s, v1.4s, v2.4s
        0x4e62_d420, // fadd v0.2d, v1.2d, v2.2d
        0x6ea2_e420, // fcmgt v0.4s, v1.4s, v2.4s
        0x4e21_d820, // scvtf v0.4s, v1.4s
        0x6e21_d820, // ucvtf v0.4s, v1.4s
        0x4ea1_b820, // fcvtzs v0.4s, v1.4s
        0x6ea1_b820, // fcvtzu v0.4s, v1.4s
        0x0f82_9020, // fmul v0.2s, v1.2s, v2.s[0]
        0x1f02_0c20, // fmadd s0, s1, s2, s3
        0x4e22_cc20, // fmla v0.4s, v1.4s, v2.4s
        0x4f82_1020, // fmla v0.4s, v1.4s, v2.s[0]
        0x0e21_7820, // fcvtl v0.4s, v1.4h
        0x0e21_6820, // fcvtn v0.4h, v1.4s
        0x2e42_1c20, // fmul v0.4h, v1.4h, v2.4h
        0x4e42_0c20, // fmla v0.8h, v1.8h, v2.8h
    };

    for (fuzz_insns) |w| {
        for (0..40) |iter| {
            var regs: Registers = .{};
            regs.fpsr = if (iter % 2 == 0) 0 else 0x10;
            regs.x[1] = rand.int(u64);
            regs.v[0] = rand.int(u128);
            regs.v[1] = rand.int(u128);
            regs.v[2] = rand.int(u128);
            regs.v[3] = rand.int(u128);
            try h.runAndCompare(&.{w}, regs);
        }
    }
}

