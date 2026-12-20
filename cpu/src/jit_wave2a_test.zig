// SPDX-License-Identifier: GPL-3.0-or-later
//! Wave 2A golden JIT-vs-interpreter verification suite.
//! Tests every lowered ALU and Load/Store instruction family in both
//! software-TLB mode and direct-memory mode, comparing full architectural
//! register + flag + vector + memory state bit-for-bit against the interpreter.
const std = @import("std");
const builtin = @import("builtin");
const machine = @import("interpreter/machine.zig");
const Machine = machine.Machine;
const Registers = machine.Registers;
const dispatch = @import("interpreter/dispatch.zig");
const decode = @import("interpreter/decode.zig").decode;
const memory = @import("interpreter/memory.zig");
const jit = @import("interpreter/jit/run.zig");
const shared_cache = @import("interpreter/shared_cache.zig");
const jit_stats = @import("interpreter/jit_stats.zig");
const direct_mem = @import("direct_mem.zig");
const alu = @import("interpreter/jit/alu.zig");
const loads = @import("interpreter/jit/load_store.zig");
const dataflow = @import("interpreter/jit/dataflow.zig");
const Encoder = @import("interpreter/jit/encoder.zig").Encoder;

const page_size: usize = memory.page_size;
const guest_code_base: u64 = 0x1_0000_0000;
const guest_data_base: u64 = 0x1_0000_1000;
const guest_hi: u64 = 0x1_0000_4000;
const svc_halt: u32 = 0xd400_1001; // svc #0x80

// ---- AArch64 instruction encoding helpers ----

fn encBfm(sf: u1, opc: u2, immr: u6, imms: u6, rn: u5, rd: u5) u32 {
    const n: u32 = sf;
    return (@as(u32, sf) << 31) | (@as(u32, opc) << 29) | (0b100110 << 23) |
        (n << 22) | (@as(u32, immr) << 16) | (@as(u32, imms) << 10) |
        (@as(u32, rn) << 5) | rd;
}

fn encVarShift(sf: u1, op2: u2, rm: u5, rn: u5, rd: u5) u32 {
    return (@as(u32, sf) << 31) | 0x1ac0_2000 | (@as(u32, rm) << 16) |
        (@as(u32, op2) << 10) | (@as(u32, rn) << 5) | rd;
}

fn encDiv(sf: u1, signed: bool, rm: u5, rn: u5, rd: u5) u32 {
    return (@as(u32, sf) << 31) | 0x1ac0_0800 | (@as(u32, rm) << 16) |
        (@as(u32, @intFromBool(signed)) << 10) | (@as(u32, rn) << 5) | rd;
}

fn encCcmp(sf: u1, sub: bool, is_imm: bool, rm_or_imm5: u5, cond: u4, rn: u5, nzcv: u4) u32 {
    return (@as(u32, sf) << 31) | (@as(u32, @intFromBool(sub)) << 30) | 0x3a40_0000 |
        (@as(u32, rm_or_imm5) << 16) | (@as(u32, cond) << 12) |
        (@as(u32, @intFromBool(is_imm)) << 11) | (@as(u32, rn) << 5) | nzcv;
}

fn encMul3(sf: u1, op31: u3, rm: u5, o0: u1, ra: u5, rn: u5, rd: u5) u32 {
    return (@as(u32, sf) << 31) | 0x1b00_0000 | (@as(u32, op31) << 21) |
        (@as(u32, rm) << 16) | (@as(u32, o0) << 15) | (@as(u32, ra) << 10) |
        (@as(u32, rn) << 5) | rd;
}

fn encOneSrc(sf: u1, opcode: u6, rn: u5, rd: u5) u32 {
    return (@as(u32, sf) << 31) | 0x5ac0_0000 | (@as(u32, opcode) << 10) |
        (@as(u32, rn) << 5) | rd;
}

fn encAdcSbc(sf: u1, sub: bool, flags: bool, rm: u5, rn: u5, rd: u5) u32 {
    return (@as(u32, sf) << 31) | (@as(u32, @intFromBool(sub)) << 30) |
        (@as(u32, @intFromBool(flags)) << 29) | 0x1a00_0000 |
        (@as(u32, rm) << 16) | (@as(u32, rn) << 5) | rd;
}

fn encPacga(rm: u5, rn: u5, rd: u5) u32 {
    return 0x9ac0_3000 | (@as(u32, rm) << 16) | (@as(u32, rn) << 5) | rd;
}

fn encAddImm(sf: u1, sub: bool, flags: bool, imm12: u12, rn: u5, rd: u5) u32 {
    return (@as(u32, sf) << 31) | (@as(u32, @intFromBool(sub)) << 30) |
        (@as(u32, @intFromBool(flags)) << 29) | 0x1100_0000 |
        (@as(u32, imm12) << 10) | (@as(u32, rn) << 5) | rd;
}

fn encPair(opc: u2, vec: bool, mode: u2, load: bool, imm7: i7, rt2: u5, rn: u5, rt: u5) u32 {
    const imm_bits: u7 = @bitCast(imm7);
    return (@as(u32, opc) << 30) | 0x2800_0000 | (@as(u32, @intFromBool(vec)) << 26) |
        (@as(u32, mode) << 23) | (@as(u32, @intFromBool(load)) << 22) |
        (@as(u32, imm_bits) << 15) | (@as(u32, rt2) << 10) | (@as(u32, rn) << 5) | rt;
}

fn encLdurStur(size: u2, vec: bool, opc: u2, imm9: i9, mode: u2, rn: u5, rt: u5) u32 {
    const imm_bits: u9 = @bitCast(imm9);
    return (@as(u32, size) << 30) | 0x3800_0000 | (@as(u32, @intFromBool(vec)) << 26) |
        (@as(u32, opc) << 22) | (@as(u32, imm_bits) << 12) | (@as(u32, mode) << 10) |
        (@as(u32, rn) << 5) | rt;
}

fn encLdrStrUimm(size: u2, vec: bool, opc: u2, imm12: u12, rn: u5, rt: u5) u32 {
    return (@as(u32, size) << 30) | 0x3900_0000 | (@as(u32, @intFromBool(vec)) << 26) |
        (@as(u32, opc) << 22) | (@as(u32, imm12) << 10) | (@as(u32, rn) << 5) | rt;
}

fn encLdrStrReg(size: u2, vec: bool, opc: u2, rm: u5, option: u3, s: u1, rn: u5, rt: u5) u32 {
    return (@as(u32, size) << 30) | 0x3820_0800 | (@as(u32, @intFromBool(vec)) << 26) |
        (@as(u32, opc) << 22) | (@as(u32, rm) << 16) | (@as(u32, option) << 13) |
        (@as(u32, s) << 12) | (@as(u32, rn) << 5) | rt;
}

fn encExclusive(size: u2, load: bool, pair: bool, acqrel: bool, rs: u5, rt2: u5, rn: u5, rt: u5) u32 {
    return (@as(u32, size) << 30) | 0x0800_0000 | (@as(u32, @intFromBool(load)) << 22) |
        (@as(u32, @intFromBool(pair)) << 21) | (@as(u32, rs) << 16) |
        (@as(u32, @intFromBool(acqrel)) << 15) | (@as(u32, rt2) << 10) |
        (@as(u32, rn) << 5) | rt;
}

fn encLd1St1(q: bool, load: bool, post: bool, rm: u5, opcode: u4, size: u2, rn: u5, rt: u5) u32 {
    return (@as(u32, @intFromBool(q)) << 30) | 0x0c00_0000 |
        (@as(u32, @intFromBool(post)) << 23) | (@as(u32, @intFromBool(load)) << 22) |
        (@as(u32, if (post) rm else 0) << 16) | (@as(u32, opcode) << 12) |
        (@as(u32, size) << 10) | (@as(u32, rn) << 5) | rt;
}

fn encDcZva(rt: u5) u32 {
    return @as(u32, 0xd50b_7420) | rt;
}

// ---- Golden comparison harness ----

const HarnessInit = struct {
    regs: Registers = .{},
    data_init: ?[]const u8 = null,
    data_offset: usize = 0,
    ro_data: ?[]const u8 = null,
    ro_offset: usize = 0x400,
    /// When true, also test direct_memory mode (requires Linux x86-64).
    test_direct: bool = true,
};

fn runProgram(
    code_words: []const u32,
    init: HarnessInit,
    comptime use_jit: bool,
    comptime direct_mem_mode: bool,
) !struct { regs: Registers, data: [page_size * 2]u8, excl: machine.Exclusive } {
    const raw = std.c.mmap(
        null,
        page_size * 3,
        .{ .READ = true, .WRITE = true },
        .{ .TYPE = .PRIVATE, .ANONYMOUS = true },
        -1,
        0,
    );
    try std.testing.expect(raw != std.c.MAP_FAILED);
    defer _ = std.c.munmap(@alignCast(raw), page_size * 3);
    defer if (direct_mem_mode) direct_mem.invalidateRange(guest_code_base, page_size * 3);

    const bytes: [*]u8 = @ptrCast(raw);
    @memset(bytes[0 .. page_size * 3], 0);

    // Populate code page (page 0)
    const code_dst: [*]u32 = @ptrCast(@alignCast(raw));
    for (code_words, 0..) |w, i| code_dst[i] = w;
    code_dst[code_words.len] = svc_halt;

    // Optional RO data on page 0
    if (init.ro_data) |ro| {
        @memcpy(bytes[init.ro_offset..][0..ro.len], ro);
    }
    // Optional RW data on pages 1..2
    if (init.data_init) |d| {
        @memcpy(bytes[page_size + init.data_offset ..][0..d.len], d);
    }

    // Make page 0 strictly PROT_READ (proves RO loads never write to RO memory!)
    if (direct_mem_mode) {
        try std.testing.expectEqual(@as(c_int, 0), std.c.mprotect(@alignCast(raw), page_size, .{ .READ = true }));
    }

    var m: Machine = .{};
    defer m.deinit();
    m.regs = init.regs;
    m.regs.pc = guest_code_base;
    if (m.regs.sp == 0) m.regs.sp = guest_data_base + 0x1000;

    if (direct_mem_mode) {
        m.direct_memory = true;
        m.guest_lo = guest_code_base;
        m.guest_hi = guest_hi;
        m.direct_base = @as(u64, @intFromPtr(raw)) -% guest_code_base;
    } else {
        try m.memory.map(guest_code_base, bytes[0..page_size], 5); // R|X
        try m.memory.map(guest_data_base, bytes[page_size .. page_size * 3], 3); // R|W
    }

    if (use_jit) {
        const prev_tier = if (direct_mem_mode) shared_cache.setTierThreshold(0) else 0;
        defer if (direct_mem_mode) {
            _ = shared_cache.setTierThreshold(prev_tier);
        };
        try jit.run(&m);
    } else {
        try dispatch.run(&m);
    }
    try std.testing.expectEqual(machine.Exit{ .supervisor_call = 0x80 }, m.exit);

    var out_data: [page_size * 2]u8 = undefined;
    @memcpy(&out_data, bytes[page_size .. page_size * 3]);
    return .{ .regs = m.regs, .data = out_data, .excl = m.exclusive };
}

fn expectGolden(code_words: []const u32, init: HarnessInit) !void {
    const interp = try runProgram(code_words, init, false, false);
    const jit_tlb = try runProgram(code_words, init, true, false);
    try expectStateEqual(interp.regs, jit_tlb.regs, &interp.data, &jit_tlb.data, interp.excl, jit_tlb.excl);

    if (init.test_direct and builtin.os.tag == .linux and builtin.cpu.arch == .x86_64) {
        const interp_dir = try runProgram(code_words, init, false, true);
        const jit_dir = try runProgram(code_words, init, true, true);
        try expectStateEqual(interp_dir.regs, jit_dir.regs, &interp_dir.data, &jit_dir.data, interp_dir.excl, jit_dir.excl);
        try expectStateEqual(interp.regs, jit_dir.regs, &interp.data, &jit_dir.data, interp.excl, jit_dir.excl);
    }
}

fn expectStateEqual(
    expected: Registers,
    actual: Registers,
    expected_data: []const u8,
    actual_data: []const u8,
    expected_excl: machine.Exclusive,
    actual_excl: machine.Exclusive,
) !void {
    for (0..31) |i| {
        if (expected.x[i] != actual.x[i]) {
            std.debug.print("MISMATCH x[{d}]: expected=0x{x:0>16} actual=0x{x:0>16}\n", .{ i, expected.x[i], actual.x[i] });
            return error.TestExpectedEqual;
        }
    }
    try std.testing.expectEqual(expected.sp, actual.sp);
    try std.testing.expectEqual(expected.pc, actual.pc);
    if (expected.nzcv != actual.nzcv) {
        std.debug.print("MISMATCH nzcv: expected=0x{x:0>8} actual=0x{x:0>8}\n", .{ expected.nzcv, actual.nzcv });
        return error.TestExpectedEqual;
    }
    for (0..32) |i| {
        if (expected.v[i] != actual.v[i]) {
            std.debug.print("MISMATCH v[{d}]: expected=0x{x:0>32} actual=0x{x:0>32}\n", .{ i, expected.v[i], actual.v[i] });
            return error.TestExpectedEqual;
        }
    }
    try std.testing.expectEqual(expected_excl.valid, actual_excl.valid);
    if (expected_excl.valid) {
        try std.testing.expectEqual(expected_excl.address, actual_excl.address);
        try std.testing.expectEqual(expected_excl.size, actual_excl.size);
        try std.testing.expectEqual(expected_excl.value, actual_excl.value);
    }
    try std.testing.expectEqualSlices(u8, expected_data, actual_data);
}

fn expectAluNative(word: u32, expected_class: alu.Class) !void {
    var m: Machine = .{};
    const op = decode(word, guest_code_base);
    const cls = alu.classify(&m, &op, guest_code_base);
    try std.testing.expectEqual(@as(?alu.Class, expected_class), cls);
}

fn expectLoadStoreNative(word: u32, direct: bool) !void {
    var m: Machine = .{ .direct_memory = direct };
    const op = decode(word, guest_code_base);
    var e: Encoder = .{};
    const res = loads.emit(&e, &m, &op, guest_code_base);
    try std.testing.expect(res.emitted);
}

// ============================================================================
// PART 1: INTEGER ALU TESTS
// ============================================================================

test "Part 1.1: Bitfield SBFM/BFM/UBFM (BFI, BFXIL, SBFIZ, UBFIZ, SBFX, UBFX)" {
    // Verify profile hot samples classify natively.
    try expectAluNative(0xb3503d22, .bitfield); // bfi x2, x9, #48, #16
    try expectAluNative(0x937d7d55, .bitfield); // sbfiz x21, x10, #3, #32
    try expectAluNative(0x33070562, .bitfield); // bfi w2, w11, #25, #2
    try expectAluNative(0xd37d12a9, .bitfield); // ubfiz x9, x21, #3, #5

    var regs: Registers = .{};
    regs.x[0] = 0x1122_3344_5566_7788;
    regs.x[1] = 0xfedc_ba98_7654_3210;
    regs.x[2] = 0xaaaa_bbbb_cccc_dddd;
    regs.x[9] = 0x0000_0000_0000_cafe;
    regs.x[10] = 0x0000_0000_8000_1234; // negative in bit 31
    regs.x[11] = 0xdead_beef_1234_5673;
    regs.x[21] = 0x0123_4567_89ab_cdef;

    const code = [_]u32{
        0xb3503d22, // bfi x2, x9, #48, #16
        0x937d7d55, // sbfiz x21, x10, #3, #32
        0x33070562, // bfi w2, w11, #25, #2 (also verifies 32-bit zero-extend!)
        0xd37d12a9, // ubfiz x9, x21, #3, #5
        // BFI 64-bit chained on same Rd (tests RAX preservation & BFM reads Rd!)
        encBfm(1, 1, 56, 7, 1, 3), // bfi x3, x1, #8, #8
        encBfm(1, 1, 48, 15, 0, 3), // bfi x3, x0, #16, #16 (consumes x3 from RAX!)
        // BFXIL 64-bit & 32-bit (r <= s)
        encBfm(1, 1, 12, 27, 0, 4), // bfxil x4, x0, #12, #16
        encBfm(0, 1, 4, 15, 1, 5), // bfxil w5, w1, #4, #12
        // BFM full-width overwrite (r=0, s=63 and r=0, s=31)
        encBfm(1, 1, 0, 63, 1, 6),
        encBfm(0, 1, 0, 31, 1, 7),
        // BFI/BFXIL with Rd == Rn
        encBfm(1, 1, 40, 15, 0, 0),
        encBfm(0, 1, 8, 19, 1, 1),
        // SBFIZ 32-bit & 64-bit (positive & negative sign bits)
        encBfm(0, 0, 29, 7, 11, 12), // sbfiz w12, w11, #3, #8
        encBfm(1, 0, 60, 3, 11, 13), // sbfiz x13, x11, #4, #4
        encBfm(1, 0, 32, 31, 10, 14), // sbfm x14, x10, #32, #31 (r = s + 1)
        // UBFIZ 32-bit & 64-bit
        encBfm(0, 2, 27, 6, 11, 15), // ubfiz w15, w11, #5, #7
        encBfm(1, 2, 1, 0, 11, 16), // ubfiz x16, x11, #63, #1
        // SBFX / UBFX edge widths (r=0, s=63; r=63, s=63)
        encBfm(1, 0, 63, 63, 1, 17), // asr x17, x1, #63
        encBfm(1, 2, 63, 63, 1, 18), // lsr x18, x1, #63
        encBfm(1, 1, 32, 32, 0, 31), // bfm xzr, x0, #32, #32 (discard)
    };
    try expectGolden(&code, .{ .regs = regs });
}

test "Part 1.2: Variable shifts (LSLV, LSRV, ASRV, RORV - 32 & 64-bit)" {
    try expectAluNative(0x9ac92509, .var_shift); // lsr x9, x8, x9
    try expectAluNative(0x1ac925c9, .var_shift); // lsr w9, w14, w9
    try expectAluNative(0x9ac82008, .var_shift); // lsl x8, x0, x8
    try expectAluNative(0x1ac22108, .var_shift); // lsl w8, w8, w2

    const counts = [_]u64{ 0, 1, 7, 31, 32, 33, 63, 64, 65, 100, 0xffff_ffff, 0xffff_ffff_ffff_ffff };
    const inputs = [_]u64{
        0x0000_0000_0000_0000,
        0x8000_0000_8000_0001,
        0x7fff_ffff_7fff_ffff,
        0xfedc_ba98_7654_3210,
    };
    for (inputs) |val| {
        for (counts) |cnt| {
            var regs: Registers = .{};
            regs.x[0] = val;
            regs.x[1] = cnt;
            regs.x[2] = cnt;
            const code = [_]u32{
                encVarShift(1, 0, 1, 0, 3), // lslv x3, x0, x1
                encVarShift(1, 1, 1, 0, 4), // lsrv x4, x0, x1
                encVarShift(1, 2, 1, 0, 5), // asrv x5, x0, x1
                encVarShift(1, 3, 1, 0, 6), // rorv x6, x0, x1
                encVarShift(0, 0, 1, 0, 7), // lslv w7, w0, w1
                encVarShift(0, 1, 1, 0, 8), // lsrv w8, w0, w1
                encVarShift(0, 2, 1, 0, 9), // asrv w9, w0, w1
                encVarShift(0, 3, 1, 0, 10), // rorv w10, w0, w1
                // Aliased rn == rm
                encVarShift(1, 0, 2, 2, 11),
                encVarShift(0, 3, 2, 2, 12),
                // Chained on RAX (rd == rn)
                encVarShift(1, 1, 1, 3, 3),
            };
            try expectGolden(&code, .{ .regs = regs, .test_direct = false });
        }
    }
    // Also verify direct_memory mode on representative case
    var regs: Registers = .{};
    regs.x[0] = 0xdead_beef_cafe_babe;
    regs.x[1] = 19;
    const code = [_]u32{
        encVarShift(1, 0, 1, 0, 2),
        encVarShift(1, 1, 1, 0, 3),
        encVarShift(1, 2, 1, 0, 4),
        encVarShift(1, 3, 1, 0, 5),
        encVarShift(0, 2, 1, 0, 6),
    };
    try expectGolden(&code, .{ .regs = regs });
}

test "Part 1.3: Conditional compare (CCMP, CCMN - reg & imm, 32 & 64-bit)" {
    try expectAluNative(0x7a402980, .cond_compare); // ccmp w12, #0, #0, cs
    try expectAluNative(0xfa4b02e2, .cond_compare); // ccmp x23, x11, #2, eq
    try expectAluNative(0xfa401920, .cond_compare); // ccmp x9, #0, #0, ne
    try expectAluNative(0x7a490100, .cond_compare); // ccmp w8, w9, #0, eq
    try expectAluNative(0x3a41aa00, .cond_compare); // ccmn w16, #1, #0, ge

    const nzcv_cases = [_]u32{
        0x0000_0000, 0x1000_0000, 0x2000_0000, 0x4000_0000,
        0x6000_0000, 0x8000_0000, 0x9000_0000, 0xf000_0000,
    };
    const pairs = [_][2]u64{
        .{ 0, 0 },
        .{ 0, 1 },
        .{ 0x7fff_ffff, 1 },
        .{ 0x8000_0000, 1 },
        .{ 0xffff_ffff, 1 },
        .{ 0x7fff_ffff_ffff_ffff, 1 },
        .{ 0x8000_0000_0000_0000, 1 },
        .{ 0xffff_ffff_ffff_ffff, 1 },
        .{ 0x8000_0000_0000_0000, 0x8000_0000_0000_0000 },
    };

    for (pairs) |p| {
        for (nzcv_cases) |init_flags| {
            var regs: Registers = .{};
            regs.x[0] = p[0];
            regs.x[1] = p[1];
            regs.nzcv = init_flags;
            // Test all 4 variants (CCMP/CCMN x reg/imm) and both 32/64-bit, with
            // conditions that hold and fail, plus chaining from cached r8 flags.
            const code = [_]u32{
                encCcmp(1, true, false, 1, 0, 0, 0b1010), // ccmp x0, x1, #0xa, eq
                encCcmp(1, false, false, 1, 1, 0, 0b0101), // ccmn x0, x1, #0x5, ne
                encCcmp(0, true, true, 1, 2, 0, 0b1100), // ccmp w0, #1, #0xc, cs
                encCcmp(0, false, true, 31, 10, 0, 0b0011), // ccmn w0, #31, #0x3, ge
                encCcmp(1, true, false, 0, 14, 0, 0b1111), // ccmp x0, x0, #0xf, al (rn==rm)
                encCcmp(0, false, false, 1, 12, 0, 0b0110), // ccmn w0, w1, #0x6, gt
            };
            try expectGolden(&code, .{ .regs = regs, .test_direct = false });
        }
    }
    // Verify each of the 16 conditions directly in direct_memory mode too.
    for (0..16) |c| {
        const cond: u4 = @intCast(c);
        var regs: Registers = .{};
        regs.x[0] = 0x8000_0000;
        regs.x[1] = 1;
        regs.nzcv = 0x6000_0000; // Z=1, C=1
        const code = [_]u32{
            encCcmp(0, true, false, 1, cond, 0, 0b1001),
        };
        try expectGolden(&code, .{ .regs = regs });
    }
}

test "Part 1.4: Multiply & Multiply-Accumulate (MADD/MSUB/SMADDL/UMADDL/SMULH/UMULH)" {
    try expectAluNative(0x9b0a7d29, .multiply); // mul x9, x9, x10
    try expectAluNative(0x1b1a7f08, .multiply); // mul w8, w24, w26
    try expectAluNative(0x9bad7d8c, .multiply); // umull x12, w12, w13
    try expectAluNative(0x9b08a929, .multiply); // msub x9, x9, x8, x10
    try expectAluNative(0x1b0aa16c, .multiply); // msub w12, w11, w10, w8

    var regs: Registers = .{};
    regs.x[0] = 0xffff_ffff_8000_0000; // -2^31 in w0, large in x0
    regs.x[1] = 0x1234_5678_ffff_ffff; // -1 in w1
    regs.x[2] = 0x0fed_cba9_8765_4321;
    regs.x[3] = 0x8000_0000_0000_0000;
    regs.x[4] = 0xffff_ffff_ffff_ffff;

    const code = [_]u32{
        // MADD/MUL/MSUB/MNEG 64-bit & 32-bit
        encMul3(1, 0, 1, 0, 31, 0, 5), // mul x5, x0, x1
        encMul3(1, 0, 1, 0, 2, 0, 6), // madd x6, x0, x1, x2
        encMul3(1, 0, 1, 1, 31, 0, 7), // mneg x7, x0, x1
        encMul3(1, 0, 1, 1, 2, 0, 8), // msub x8, x0, x1, x2
        encMul3(0, 0, 1, 0, 31, 0, 9), // mul w9, w0, w1
        encMul3(0, 0, 1, 0, 2, 0, 10), // madd w10, w0, w1, w2
        encMul3(0, 0, 1, 1, 31, 0, 11), // mneg w11, w0, w1
        encMul3(0, 0, 1, 1, 2, 0, 12), // msub w12, w0, w1, w2
        // SMADDL/SMULL/SMSUBL/SMNEGL
        encMul3(1, 1, 1, 0, 31, 0, 13), // smull x13, w0, w1
        encMul3(1, 1, 1, 0, 2, 0, 14), // smaddl x14, w0, w1, x2
        encMul3(1, 1, 1, 1, 31, 0, 15), // smnegl x15, w0, w1
        encMul3(1, 1, 1, 1, 2, 0, 16), // smsubl x16, w0, w1, x2
        // UMADDL/UMULL/UMSUBL/UMNEGL
        encMul3(1, 5, 1, 0, 31, 0, 17), // umull x17, w0, w1
        encMul3(1, 5, 1, 0, 2, 0, 18), // umaddl x18, w0, w1, x2
        encMul3(1, 5, 1, 1, 31, 0, 19), // umnegl x19, w0, w1
        encMul3(1, 5, 1, 1, 2, 0, 20), // umsubl x20, w0, w1, x2
        // SMULH / UMULH
        encMul3(1, 2, 4, 0, 31, 3, 21), // smulh x21, x3, x4
        encMul3(1, 2, 3, 0, 31, 3, 22), // smulh x22, x3, x3 (INT64_MIN^2)
        encMul3(1, 6, 4, 0, 31, 4, 23), // umulh x23, x4, x4 (MAX_U64^2)
        encMul3(1, 6, 2, 0, 31, 1, 24), // umulh x24, x1, x2
        // CRITICAL: aliased ra == rn == rd immediately consuming dirty RAX!
        encAddImm(1, false, false, 1, 2, 25), // x25 = x2 + 1 (dirty 64-bit in RAX)
        encMul3(1, 5, 1, 0, 25, 25, 25), // umaddl x25, w25, w1, x25
        encAddImm(1, false, false, 7, 2, 26), // x26 = x2 + 7 (dirty 64-bit in RAX)
        encMul3(1, 1, 26, 1, 26, 26, 26), // smsubl x26, w26, w26, x26
    };
    try expectGolden(&code, .{ .regs = regs });
}

test "Part 1.5: Integer division (UDIV, SDIV - 32 & 64-bit, zero & INT_MIN/-1)" {
    try expectAluNative(0x9ace0923, .divide); // udiv x3, x9, x14
    try expectAluNative(0x1acb0989, .divide); // udiv w9, w12, w11

    const cases = [_][2]u64{
        .{ 100, 0 }, // div by 0
        .{ 0, 0 },
        .{ 0x8000_0000_8000_0000, 0xffff_ffff_ffff_ffff }, // INT64_MIN/-1 AND INT32_MIN/-1!
        .{ 0x8000_0000_0000_0000, 0xffff_ffff_ffff_ffff }, // INT64_MIN/-1
        .{ 0x0000_0000_8000_0000, 0x0000_0000_ffff_ffff }, // INT32_MIN/-1
        .{ 42, 0xffff_ffff_ffff_ffff }, // 42 / -1
        .{ @bitCast(@as(i64, -42)), 0xffff_ffff_ffff_ffff }, // -42 / -1
        .{ @bitCast(@as(i64, -100)), 7 }, // negative / positive (trunc toward 0)
        .{ 100, @bitCast(@as(i64, -7)) }, // positive / negative
        .{ @bitCast(@as(i64, -100)), @bitCast(@as(i64, -7)) }, // negative / negative
        .{ 0xffff_ffff_ffff_ffff, 3 },
        .{ 0x1234_5678_9abc_def0, 0x1_0001 },
    };
    for (cases) |c| {
        var regs: Registers = .{};
        regs.x[0] = c[0];
        regs.x[1] = c[1];
        const code = [_]u32{
            encDiv(1, false, 1, 0, 2), // udiv x2, x0, x1
            encDiv(1, true, 1, 0, 3), // sdiv x3, x0, x1
            encDiv(0, false, 1, 0, 4), // udiv w4, w0, w1
            encDiv(0, true, 1, 0, 5), // sdiv w5, w0, w1
        };
        try expectGolden(&code, .{ .regs = regs });
    }
}

test "Part 1.6: Bit manipulation (RBIT, REV16, REV32, REV, CLZ, CLS - 32 & 64-bit)" {
    try expectAluNative(0xdac01063, .bit_manip); // clz x3, x3

    const inputs = [_]u64{
        0,
        1,
        0x8000_0000,
        0x7fff_ffff,
        0xc000_0000,
        0xffff_ffff,
        0x8000_0000_0000_0000,
        0x7fff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0x0123_4567_89ab_cdef,
        0xa5a5_5a5a_f00f_0ff0,
    };
    for (inputs) |val| {
        var regs: Registers = .{};
        regs.x[0] = val;
        const code = [_]u32{
            encOneSrc(1, 0, 0, 1), // rbit x1, x0
            encOneSrc(0, 0, 0, 2), // rbit w2, w0
            encOneSrc(1, 1, 0, 3), // rev16 x3, x0
            encOneSrc(0, 1, 0, 4), // rev16 w4, w0
            encOneSrc(1, 2, 0, 5), // rev32 x5, x0
            encOneSrc(0, 2, 0, 6), // rev w6, w0
            encOneSrc(1, 3, 0, 7), // rev x7, x0
            encOneSrc(1, 4, 0, 8), // clz x8, x0
            encOneSrc(0, 4, 0, 9), // clz w9, w0
            encOneSrc(1, 5, 0, 10), // cls x10, x0
            encOneSrc(0, 5, 0, 11), // cls w11, w0
        };
        try expectGolden(&code, .{ .regs = regs, .test_direct = val == 0 or val == 0x0123_4567_89ab_cdef });
    }
}

test "Part 1.7: Add/Sub with carry (ADC, ADCS, SBC, SBCS - 32 & 64-bit)" {
    try expectAluNative(encAdcSbc(1, false, true, 1, 0, 2), .add_carry);
    try expectAluNative(encAdcSbc(0, true, true, 1, 0, 2), .add_carry);

    const cases = [_][2]u64{
        .{ 0, 0 },
        .{ 0, 0xffff_ffff_ffff_ffff }, // tricky borrow=1, b=-1!
        .{ 0, 0x8000_0000_8000_0000 }, // tricky signed overflow boundary!
        .{ 0x7fff_ffff_7fff_ffff, 0 },
        .{ 0xffff_ffff_ffff_ffff, 0 },
        .{ 0x8000_0000_0000_0000, 0x8000_0000_0000_0000 },
        .{ 0x1234_5678_9abc_def0, 0xfedc_ba98_7654_3210 },
    };
    for (cases) |c| {
        for ([_]u32{ 0x0000_0000, 0x2000_0000 }) |init_c| {
            var regs: Registers = .{};
            regs.x[0] = c[0];
            regs.x[1] = c[1];
            regs.nzcv = init_c;
            // Test each variant independently so final NZCV is compared accurately.
            try expectGolden(&.{encAdcSbc(1, false, false, 1, 0, 2)}, .{ .regs = regs, .test_direct = false });
            try expectGolden(&.{encAdcSbc(1, false, true, 1, 0, 2)}, .{ .regs = regs, .test_direct = false });
            try expectGolden(&.{encAdcSbc(1, true, false, 1, 0, 2)}, .{ .regs = regs, .test_direct = false });
            try expectGolden(&.{encAdcSbc(1, true, true, 1, 0, 2)}, .{ .regs = regs, .test_direct = false });
            try expectGolden(&.{encAdcSbc(0, false, true, 1, 0, 2)}, .{ .regs = regs, .test_direct = false });
            try expectGolden(&.{encAdcSbc(0, true, true, 1, 0, 2)}, .{ .regs = regs, .test_direct = false });
        }
    }
    // 128-bit chained add & sub with live cached r8 flags
    var regs: Registers = .{};
    regs.x[0] = 0xffff_ffff_ffff_ffff;
    regs.x[1] = 0x0000_0000_0000_0001;
    regs.x[2] = 0x0000_0000_0000_0001;
    regs.x[3] = 0x0000_0000_0000_0002;
    const chain_code = [_]u32{
        0xab02_0004, // adds x4, x0, x2 (sets C=1 in r8)
        encAdcSbc(1, false, true, 3, 1, 5), // adcs x5, x1, x3
        0xeb02_0006, // subs x6, x0, x2 (sets C=1 in r8)
        encAdcSbc(1, true, true, 3, 1, 7), // sbcs x7, x1, x3
    };
    try expectGolden(&chain_code, .{ .regs = regs });
}

test "Part 1.8: PACGA native lowering" {
    const build_options = @import("build_options");
    if (!build_options.qarma5_pac) {
        try expectAluNative(encPacga(1, 0, 2), .pacga);
    }
    var regs: Registers = .{};
    regs.x[0] = 0x0123_4567_89ab_cdef;
    regs.x[1] = 0xfedc_ba98_7654_3210;
    regs.sp = guest_data_base + 0x420;
    regs.keys.ga = .{ .lo = 0x1122_3344_5566_7788, .hi = 0x99aa_bbcc_ddee_ff00 };
    const code = [_]u32{
        encPacga(1, 0, 2), // pacga x2, x0, x1
        encPacga(31, 0, 3), // pacga x3, x0, sp (Rm=31 -> SP!)
        encPacga(31, 31, 4), // pacga x4, xzr, sp (Rn=31 -> XZR, Rm=31 -> SP!)
        encPacga(0, 0, 5), // pacga x5, x0, x0 (aliased)
    };
    try expectGolden(&code, .{ .regs = regs });
}

// ============================================================================
// PART 2: LOAD/STORE, ATOMICS, LD1/ST1, & DC ZVA TESTS
// ============================================================================

test "Part 2.1 & 2.3: Unaligned LDP/STP and LDNP/STNP (GPR W/X/SW & SIMD S/D/Q)" {
    // Verify profile hot encodings emit natively!
    try expectLoadStoreNative(0xa938a3bf, true); // stp xzr, x8, [x29, #-120]
    try expectLoadStoreNative(0xa9422009, true); // ldp x9, x8, [x0, #32]
    try expectLoadStoreNative(0x6d4083e1, true); // ldp d1, d0, [sp, #8]
    try expectLoadStoreNative(0xac400c22, true); // ldnp q2, q3, [x1]
    try expectLoadStoreNative(0xad000000, true); // stp q0, q0, [x0]
    try expectLoadStoreNative(0xa9c0a630, true); // ldp x16, x9, [x17, #8]!

    var init_bytes: [512]u8 = undefined;
    for (&init_bytes, 0..) |*b, i| b.* = @truncate(i * 37 +% 13);

    // Test every alignment offset mod 16: 0, 1, 4, 5, 8, 12, 13, 15, plus page boundary (4088)!
    const offsets = [_]u64{ 0, 1, 4, 5, 8, 12, 13, 15, 4088 };
    for (offsets) |off| {
        var regs: Registers = .{};
        regs.x[0] = guest_data_base + off;
        regs.x[1] = guest_data_base + 0x200 + off;
        regs.x[2] = 0x1111_2222_3333_4444;
        regs.x[3] = 0x5555_6666_7777_8888;
        regs.v[0] = 0x00112233_44556677_8899aabb_ccddeeff;
        regs.v[1] = 0xffeeddcc_bbaa9988_77665544_33221100;
        const code = [_]u32{
            // STP / LDP X (offset, pre, post, LDNP/STNP)
            encPair(2, false, 2, false, 0, 3, 1, 2), // stp x2, x3, [x1]
            encPair(2, false, 2, true, 0, 5, 1, 4), // ldp x4, x5, [x1]
            encPair(2, false, 0, false, 2, 3, 1, 2), // stnp x2, x3, [x1, #16]
            encPair(2, false, 0, true, 2, 7, 1, 6), // ldnp x6, x7, [x1, #16]
            // STP / LDP W & LDPSW
            encPair(0, false, 2, false, 8, 3, 1, 2), // stp w2, w3, [x1, #32]
            encPair(0, false, 2, true, 8, 9, 1, 8), // ldp w8, w9, [x1, #32]
            encPair(1, false, 2, true, 8, 11, 1, 10), // ldpsw x10, x11, [x1, #32]
            encPair(0, false, 0, false, 10, 3, 1, 2), // stnp w2, w3, [x1, #40]
            encPair(0, false, 0, true, 10, 13, 1, 12), // ldnp w12, w13, [x1, #40]
            // SIMD S, D, Q pairs + LDNP/STNP Q
            encPair(0, true, 2, false, 12, 1, 1, 0), // stp s0, s1, [x1, #48]
            encPair(0, true, 2, true, 12, 3, 1, 2), // ldp s2, s3, [x1, #48]
            encPair(1, true, 2, false, 8, 1, 1, 0), // stp d0, d1, [x1, #64]
            encPair(1, true, 2, true, 8, 5, 1, 4), // ldp d4, d5, [x1, #64]
            encPair(2, true, 2, false, 6, 1, 1, 0), // stp q0, q1, [x1, #96]
            encPair(2, true, 2, true, 6, 7, 1, 6), // ldp q6, q7, [x1, #96]
            encPair(2, true, 0, false, 8, 1, 1, 0), // stnp q0, q1, [x1, #128]
            encPair(2, true, 0, true, 8, 9, 1, 8), // ldnp q8, q9, [x1, #128]
            // Constrained overlap: Rt == Rt2 (GPR keeps Rt, SIMD keeps Rt2) and Rt == Rn with writeback
            encPair(2, false, 2, true, 0, 14, 0, 14), // ldp x14, x14, [x0]
            encPair(2, true, 2, true, 0, 10, 0, 10), // ldp q10, q10, [x0]
            encPair(2, false, 1, true, 2, 15, 0, 0), // ldp x0, x15, [x0], #16 (writeback wins!)
        };
        try expectGolden(&code, .{ .regs = regs, .data_init = &init_bytes, .test_direct = off <= 15 });
    }

    // Verify reading unaligned/8B/4B pairs from a strictly PROT_READ page in direct_memory mode!
    var ro_regs: Registers = .{};
    ro_regs.x[0] = guest_code_base + 0x400; // 16B aligned
    ro_regs.x[1] = guest_code_base + 0x404; // 4B aligned (inside 16B granule)
    ro_regs.x[2] = guest_code_base + 0x408; // 8B aligned
    ro_regs.x[3] = guest_code_base + 0x40c; // 12B offset (crossing 16B granule)
    const ro_code = [_]u32{
        encPair(2, false, 2, true, 0, 5, 0, 4), // ldp x4, x5, [ro + 0]
        encPair(2, false, 2, true, 0, 7, 2, 6), // ldp x6, x7, [ro + 8]
        encPair(0, false, 2, true, 0, 9, 1, 8), // ldp w8, w9, [ro + 4]
        encPair(0, false, 2, true, 0, 11, 3, 10), // ldp w10, w11, [ro + 12]
        encPair(2, true, 0, true, 0, 1, 2, 0), // ldnp q0, q1, [ro + 8]
    };
    try expectGolden(&ro_code, .{ .regs = ro_regs, .ro_data = init_bytes[0..64], .ro_offset = 0x400 });
}

test "Part 2.2: Unaligned scalar & vector LDR/STR/LDUR/STUR (offset, pre, post, reg-offset)" {
    try expectLoadStoreNative(0x3c828000, true); // stur q0, [x0, #40]
    try expectLoadStoreNative(0x3cc10421, true); // ldr q1, [x1], #16
    try expectLoadStoreNative(0x3dc00061, true); // ldr q1, [x3]
    try expectLoadStoreNative(0xf8408426, true); // ldr x6, [x1], #8

    var init_bytes: [256]u8 = undefined;
    for (&init_bytes, 0..) |*b, i| b.* = @truncate(i * 19 +% 7);

    var regs: Registers = .{};
    regs.x[0] = guest_data_base + 3; // odd unaligned base
    regs.x[1] = guest_data_base + 0x80 + 8; // 8B-aligned (unaligned for Q!)
    regs.x[2] = 0xdead_beef_cafe_babe;
    regs.x[3] = 5; // register offset index
    regs.v[0] = 0x01020304_05060708_090a0b0c_0d0e0f10;

    const code = [_]u32{
        // Unaligned STUR Q / LDUR Q (offset 40 & 24)
        encLdurStur(0, true, 2, 40, 0, 1, 0), // stur q0, [x1, #40]
        encLdurStur(0, true, 3, 40, 0, 1, 1), // ldur q1, [x1, #40]
        encLdurStur(0, true, 3, 16, 1, 1, 2), // ldr q2, [x1], #16 (post-index unaligned Q)
        encLdurStur(0, true, 3, 24, 3, 1, 3), // ldr q3, [x1, #24]! (pre-index unaligned Q)
        // Unaligned GPR H, W, X (uimm, unscaled, post-index, reg-offset)
        encLdrStrUimm(1, false, 0, 1, 0, 2), // strh w2, [x0, #2]
        encLdrStrUimm(1, false, 1, 1, 0, 4), // ldrh w4, [x0, #2]
        encLdrStrUimm(1, false, 2, 1, 0, 5), // ldrsh x5, [x0, #2]
        encLdrStrUimm(2, false, 0, 2, 0, 2), // str w2, [x0, #8]
        encLdrStrUimm(2, false, 1, 2, 0, 6), // ldr w6, [x0, #8]
        encLdrStrUimm(3, false, 0, 3, 0, 2), // str x2, [x0, #24]
        encLdrStrUimm(3, false, 1, 3, 0, 7), // ldr x7, [x0, #24]
        encLdurStur(3, false, 1, 8, 1, 0, 8), // ldr x8, [x0], #8
        encLdrStrReg(3, false, 1, 3, 3, 1, 0, 9), // ldr x9, [x0, x3, lsl #3]
        // Unaligned SIMD H, S, D
        encLdrStrUimm(1, true, 0, 1, 0, 0), // str h0, [x0, #2]
        encLdrStrUimm(1, true, 1, 1, 0, 4), // ldr h4, [x0, #2]
        encLdrStrUimm(2, true, 0, 2, 0, 0), // str s0, [x0, #8]
        encLdrStrUimm(2, true, 1, 2, 0, 5), // ldr s5, [x0, #8]
        encLdrStrUimm(3, true, 0, 3, 0, 0), // str d0, [x0, #24]
        encLdrStrUimm(3, true, 1, 3, 0, 6), // ldr d6, [x0, #24]
    };
    try expectGolden(&code, .{ .regs = regs, .data_init = &init_bytes });
}

test "Part 2.4: Exclusive atomics (LDXR/LDAXR/STXR/STLXR/LDXP/LDAXP/STXP/STLXP)" {
    try expectLoadStoreNative(encExclusive(3, true, false, false, 31, 31, 0, 1), true); // ldxr x1, [x0]
    try expectLoadStoreNative(encExclusive(3, false, false, true, 2, 31, 0, 1), true); // stlxr w2, x1, [x0]
    try expectLoadStoreNative(encExclusive(2, true, true, true, 31, 2, 0, 1), true); // ldaxp w1, w2, [x0]
    try expectLoadStoreNative(encExclusive(2, false, true, true, 3, 2, 0, 1), true); // stlxp w3, w1, w2, [x0]

    var init_bytes: [64]u8 = undefined;
    for (&init_bytes, 0..) |*b, i| b.* = @truncate(i + 0x10);

    // 1. Success & repeat-failure for B, H, W, X, W-pair, X-pair
    var regs: Registers = .{};
    regs.x[0] = guest_data_base;
    regs.x[10] = 0x1122_3344_5566_7788;
    regs.x[11] = 0x99aa_bbcc_ddee_ff00;
    const code = [_]u32{
        // Byte LDXRB -> STXRB (succeeds -> w2=0) -> STXRB again (fails -> w3=1)
        encExclusive(0, true, false, false, 31, 31, 0, 1),
        encExclusive(0, false, false, false, 2, 31, 0, 10),
        encExclusive(0, false, false, false, 3, 31, 0, 11),
        // Halfword LDAXRH -> STLXRH (succeeds -> w5=0)
        encAddImm(1, false, false, 2, 0, 12),
        encExclusive(1, true, false, true, 31, 31, 12, 4),
        encExclusive(1, false, false, true, 5, 31, 12, 10),
        // Word LDXR -> STXR with Ws == Rt overlap
        encAddImm(1, false, false, 4, 0, 13),
        encExclusive(2, true, false, false, 31, 31, 13, 6),
        encExclusive(2, false, false, true, 10, 31, 13, 10), // stlxr w10, w10, [x13]
        // Doubleword LDAXR -> intervening store -> STLXR (must fail -> w8=1!)
        encAddImm(1, false, false, 8, 0, 14),
        encExclusive(3, true, false, true, 31, 31, 14, 7),
        encLdrStrUimm(3, false, 0, 0, 14, 11), // clobber memory at [x14]
        encExclusive(3, false, false, true, 8, 31, 14, 10), // fails CAS!
        // Word pair LDXP -> STXP (succeeds -> w9=0)
        encAddImm(1, false, false, 16, 0, 15),
        encExclusive(2, true, true, false, 31, 17, 15, 16), // ldxp w16, w17, [x15]
        encExclusive(2, false, true, true, 9, 11, 15, 10), // stlxp w9, w10, w11, [x15]
        // Doubleword pair LDAXP -> STLXP (succeeds -> w20=0) -> address mismatch fails (w21=1)
        encAddImm(1, false, false, 32, 0, 18),
        encExclusive(3, true, true, true, 31, 23, 18, 22), // ldaxp x22, x23, [x18]
        encExclusive(3, false, true, true, 20, 11, 18, 10), // stlxp w20, x10, x11, [x18]
        // Size mismatch: LDXR X then STXR W -> fails (w21=1)
        encExclusive(3, true, false, false, 31, 31, 18, 24),
        encExclusive(2, false, false, false, 21, 31, 18, 10),
        // LDXP with Rt == Rt2 (Rt2 wins!)
        encExclusive(3, true, true, false, 31, 25, 18, 25),
    };
    try expectGolden(&code, .{ .regs = regs, .data_init = &init_bytes });

    // 2. STXR with invalid monitor on an UNMAPPED address must NOT fault, must set Ws = 1!
    var unmapped_regs: Registers = .{};
    unmapped_regs.x[0] = 0x7_0000_0000; // unmapped!
    unmapped_regs.x[1] = 0x42;
    const unmapped_code = [_]u32{
        encExclusive(3, false, false, true, 2, 31, 0, 1), // stlxr w2, x1, [x0] -> w2=1, no fault!
    };
    try expectGolden(&unmapped_code, .{ .regs = unmapped_regs });
}

test "Part 2.5: Contiguous AdvSIMD LD1/ST1 (1/2/3/4 regs, 64 & 128-bit, post-index)" {
    try expectLoadStoreNative(encLd1St1(true, true, false, 0, 7, 0, 0, 0), true); // ld1 {v0.16b}, [x0]
    try expectLoadStoreNative(encLd1St1(true, false, true, 31, 2, 2, 0, 0), true); // st1 {v0.4s-v3.4s}, [x0], #64
    try expectLoadStoreNative(encLd1St1(false, true, true, 2, 6, 1, 0, 0), true); // ld1 {v0.4h-v2.4h}, [x0], x2

    var init_bytes: [256]u8 = undefined;
    for (&init_bytes, 0..) |*b, i| b.* = @truncate(i * 41 +% 3);

    var regs: Registers = .{};
    regs.x[0] = guest_data_base + 5; // unaligned!
    regs.x[1] = guest_data_base + 0x100 + 7; // unaligned store dest!
    regs.x[2] = 24; // register post-index increment
    // Pre-fill V regs with non-zero high halves to verify Q=0 LD1 clears upper 64 bits!
    for (0..32) |i| regs.v[i] = 0xffff_ffff_ffff_ffff_aaaa_aaaa_aaaa_aaaa;

    const code = [_]u32{
        // 128-bit LD1 (1, 2, 3, 4 regs) + wraparound v30, v31, v0, v1
        encLd1St1(true, true, false, 0, 7, 0, 0, 4), // ld1 {v4.16b}, [x0]
        encLd1St1(true, true, true, 31, 10, 2, 0, 6), // ld1 {v6.4s, v7.4s}, [x0], #32
        encLd1St1(true, true, true, 2, 6, 1, 0, 8), // ld1 {v8.8h..v10.8h}, [x0], x2
        encLd1St1(true, true, false, 0, 2, 3, 0, 30), // ld1 {v30.2d, v31.2d, v0.2d, v1.2d}, [x0]
        // 64-bit LD1 (1, 2, 3, 4 regs — must zero upper 64 bits!)
        encLd1St1(false, true, false, 0, 7, 0, 0, 12), // ld1 {v12.8b}, [x0]
        encLd1St1(false, true, true, 31, 10, 1, 0, 14), // ld1 {v14.4h, v15.4h}, [x0], #16
        encLd1St1(false, true, false, 0, 6, 2, 0, 16), // ld1 {v16.2s..v18.2s}, [x0]
        encLd1St1(false, true, true, 31, 2, 0, 0, 20), // ld1 {v20.8b..v23.8b}, [x0], #32
        // 128-bit & 64-bit ST1 (1, 2, 3, 4 regs, with and without post-index)
        encLd1St1(true, false, true, 31, 7, 0, 1, 4), // st1 {v4.16b}, [x1], #16
        encLd1St1(true, false, true, 31, 2, 0, 1, 30), // st1 {v30..v1}, [x1], #64
        encLd1St1(false, false, true, 31, 6, 2, 1, 16), // st1 {v16..v18}, [x1], #24
        encLd1St1(false, false, true, 2, 10, 1, 1, 14), // st1 {v14, v15}, [x1], x2
    };
    try expectGolden(&code, .{ .regs = regs, .data_init = &init_bytes });
}

test "Part 2.6: DC ZVA (aligned & unaligned pointer, mid-block fallthrough)" {
    try expectLoadStoreNative(encDcZva(0), true);
    try expectLoadStoreNative(encDcZva(0), false);

    // Verify dataflow.analyze does NOT mark DC ZVA as block.control = true!
    {
        var m: Machine = .{};
        defer m.deinit();
        var raw_page: [page_size]u8 align(page_size) = @splat(0);
        const words: [*]u32 = @ptrCast(&raw_page);
        words[0] = encDcZva(0);
        words[1] = encAddImm(1, false, false, 1, 1, 1); // add x1, x1, #1
        words[2] = svc_halt;
        try m.memory.map(guest_code_base, &raw_page, 5);
        var page: dispatch.CodePage = .{ .base = guest_code_base };
        const block = try dataflow.analyze(&m, &page, guest_code_base);
        // Must NOT terminate after DC ZVA (count must include add + svc_halt = 3)!
        try std.testing.expectEqual(@as(usize, 3), block.count);
    }

    var init_bytes: [256]u8 = @splat(0xaa);
    var regs: Registers = .{};
    regs.x[0] = guest_data_base + 64 + 37; // unaligned inside 2nd 64-byte cache line!
    regs.x[1] = 10;
    const test_code = [_]u32{
        encDcZva(0), // zeros [base+64 .. base+128)
        encAddImm(1, false, false, 5, 1, 1), // x1 = 15 (mid-block fallthrough!)
        encLdurStur(3, false, 1, 0, 0, 0, 2), // ldur x2, [x0] -> must be 0
        encLdurStur(3, false, 1, -45, 0, 0, 3), // ldur x3, [base+56] -> must be 0xaaaaaaaaaaaaaaaa
        encLdurStur(3, false, 1, 27, 0, 0, 4), // ldur x4, [base+128] -> must be 0xaaaaaaaaaaaaaaaa
    };
    try expectGolden(&test_code, .{ .regs = regs, .data_init = &init_bytes });
}

test "Zero callHandler fallbacks on all Wave 2A hot instructions (x86_64_v3 direct_memory)" {
    if (builtin.os.tag != .linux or builtin.cpu.arch != .x86_64) return;
    if (!builtin.cpu.has(.x86, .avx)) return;

    jit_stats.init();

    var init_bytes: [512]u8 = @splat(0x55);
    var regs: Registers = .{};
    regs.x[0] = guest_data_base + 8; // 8-byte aligned (unaligned for 16B pairs & Q!)
    regs.x[1] = guest_data_base + 0x100; // 16-byte aligned for exclusives
    regs.x[2] = 0x1234_5678_9abc_def0;
    regs.x[3] = 7;
    regs.x[4] = guest_data_base + 0x140 + 19; // unaligned DC ZVA ptr
    regs.v[0] = 0x01020304_05060708_090a0b0c_0d0e0f10;
    regs.v[1] = 0x11121314_15161718_191a1b1c_1d1e1f20;

    const code = [_]u32{
        // ALU: BFI, SBFIZ, UBFIZ, LSLV, LSRV, CCMP, CCMN, MUL, UMULL, UDIV, SDIV, CLZ, CLS, RBIT, REV16, ADC, SBC, PACGA
        0xb3503d22, // bfi x2, x9, #48, #16
        0x937d7d55, // sbfiz x21, x10, #3, #32
        0xd37d12a9, // ubfiz x9, x21, #3, #5
        encVarShift(1, 0, 3, 2, 5), // lslv x5, x2, x3
        encVarShift(1, 1, 3, 2, 6), // lsrv x6, x2, x3
        encCcmp(1, true, true, 0, 14, 2, 0), // ccmp x2, #0, #0, al
        encCcmp(0, false, true, 1, 1, 2, 0), // ccmn w2, #1, #0, ne
        encMul3(1, 0, 3, 0, 31, 2, 7), // mul x7, x2, x3
        encMul3(1, 5, 3, 0, 31, 2, 8), // umull x8, w2, w3
        encDiv(1, false, 3, 2, 9), // udiv x9, x2, x3
        encDiv(1, true, 3, 2, 10), // sdiv x10, x2, x3
        encOneSrc(1, 4, 2, 11), // clz x11, x2
        encOneSrc(1, 5, 2, 12), // cls x12, x2
        encOneSrc(1, 0, 2, 13), // rbit x13, x2
        encOneSrc(1, 1, 2, 14), // rev16 x14, x2
        encAdcSbc(1, false, true, 3, 2, 15), // adcs x15, x2, x3
        encAdcSbc(1, true, true, 3, 2, 16), // sbcs x16, x2, x3
        encPacga(3, 2, 17), // pacga x17, x2, x3
        // Load/Store: 8B-aligned STP/LDP X, D, Q, LDNP/STNP Q, unaligned STUR/LDUR Q, exclusives, LD1/ST1, DC ZVA
        encPair(2, false, 2, false, 0, 3, 0, 2), // stp x2, x3, [x0] (8B aligned!)
        encPair(2, false, 2, true, 0, 19, 0, 18), // ldp x18, x19, [x0] (8B aligned!)
        encPair(1, true, 2, false, 2, 1, 0, 0), // stp d0, d1, [x0, #16]
        encPair(1, true, 2, true, 2, 3, 0, 2), // ldp d2, d3, [x0, #16]
        encPair(2, true, 0, false, 2, 1, 0, 0), // stnp q0, q1, [x0, #32]
        encPair(2, true, 0, true, 2, 5, 0, 4), // ldnp q4, q5, [x0, #32]
        encLdurStur(0, true, 2, 72, 0, 0, 0), // stur q0, [x0, #72] (8B aligned!)
        encLdurStur(0, true, 3, 72, 0, 0, 6), // ldur q6, [x0, #72]
        encExclusive(3, true, false, true, 31, 31, 1, 20), // ldaxr x20, [x1]
        encExclusive(3, false, false, true, 21, 31, 1, 2), // stlxr w21, x2, [x1]
        encExclusive(3, true, true, true, 31, 23, 1, 22), // ldaxp x22, x23, [x1]
        encExclusive(3, false, true, true, 24, 3, 1, 2), // stlxp w24, x2, x3, [x1]
        encLd1St1(true, false, false, 0, 10, 0, 0, 0), // st1 {v0.16b, v1.16b}, [x0]
        encLd1St1(true, true, false, 0, 10, 0, 0, 8), // ld1 {v8.16b, v9.16b}, [x0]
        encDcZva(4), // dc zva, x4
    };
    try expectGolden(&code, .{ .regs = regs, .data_init = &init_bytes });

    // Measure direct_memory JIT fallbacks cleanly on a fresh run.
    const unimpl_start = jit_stats.unimpl_calls.load(.monotonic);
    const slow_start = jit_stats.slow_path_calls.load(.monotonic);
    _ = try runProgram(&code, .{ .regs = regs, .data_init = &init_bytes }, true, true);
    if (jit_stats.isEnabled()) {
        const unimpl_delta = jit_stats.unimpl_calls.load(.monotonic) - unimpl_start;
        const slow_delta = jit_stats.slow_path_calls.load(.monotonic) - slow_start;
        // Only the final `svc #0x80` terminator hits callHandler (unimpl == 1), ZERO slow paths!
        try std.testing.expectEqual(@as(u64, 1), unimpl_delta);
        try std.testing.expectEqual(@as(u64, 0), slow_delta);
    }
}
