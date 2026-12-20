//! SIMD&FP register transfers (FMOV general, DUP, INS, UMOV, SMOV) and
//! immediate construction (FMOV immediate, MOVI, MVNI, ORR/BIC immediate).
const machine = @import("../machine.zig");
const Machine = machine.Machine;
const Stop = machine.Stop;
const dispatch = @import("../dispatch.zig");
const Op = dispatch.Op;
const Handler = dispatch.Handler;
const bits = @import("../bits.zig");

const Copy = enum { duplicate, scalar, general, insert_element, insert_general, unsigned, signed };
const Immediate = enum { move, or_bits, clear_bits };

/// Decodes SIMD register transfers and immediate construction only.
pub fn decode(word: u32, _: u64) ?Op {
    if (word & 0x7f26fc00 == 0x1e260000) {
        const sf = bits.field(word, 31, 1) != 0;
        const ftype = bits.field(word, 22, 2);
        const rmode = bits.field(word, 19, 2);
        const to_vector = bits.field(word, 16, 1) != 0;
        const top = ftype == 2;
        if (top) {
            if (!sf or rmode != 1) return null;
        } else {
            if (rmode != 0 or (ftype == 0 and sf) or (ftype == 1 and !sf)) return null;
        }
        const size: u7 = if (ftype == 3) 16 else if (ftype == 0) 32 else 64;
        return .{ .run = switch (to_vector) {
            inline else => |to| switch (top) {
                inline else => |part| switch (size) {
                    16 => generalMove(to, part, u16),
                    32 => generalMove(to, part, u32),
                    else => generalMove(to, part, u64),
                },
            },
        }, .word = word };
    }
    if (word & 0xff201fe0 == 0x1e201000) {
        const ftype = bits.field(word, 22, 2);
        const imm8 = bits.field(word, 13, 8);
        const value = switch (ftype) {
            0 => floatImmediate(imm8, 32),
            1 => floatImmediate(imm8, 64),
            3 => floatImmediate(imm8, 16),
            else => return null,
        };
        return .{ .run = immediate(.move, false), .word = word, .imm = value };
    }
    if (word & 0x9ff80400 == 0x0f000400) return modifiedImmediate(word);
    const scalar = word & 0xffe0fc00 == 0x5e000400;
    if (!scalar and word & 0x9fe08400 != 0x0e000400) return null;
    const q = bits.field(word, 30, 1) != 0;
    const imm5 = bits.field(word, 16, 5);
    if (imm5 & 15 == 0) return null;
    const size: u2 = @intCast(@ctz(@as(u4, @truncate(imm5))));
    const imm4 = bits.field(word, 11, 4);
    const element_op = bits.field(word, 29, 1) != 0;
    const kind: Copy = if (scalar) .scalar else if (element_op) .insert_element else switch (imm4) {
        0 => .duplicate,
        1 => .general,
        3 => .insert_general,
        5 => .signed,
        7 => .unsigned,
        else => return null,
    };
    switch (kind) {
        .insert_element, .insert_general => if (!q) return null,
        .duplicate, .general => if (!q and size == 3) return null,
        .unsigned => if ((q and size != 3) or (!q and size == 3)) return null,
        .signed => if (size == 3 or (!q and size == 2)) return null,
        .scalar => {},
    }
    const dst_shift: u32 = @as(u32, imm5 >> (size + @as(u3, 1))) * (@as(u32, 8) << size);
    const src_shift: u32 = if (kind == .insert_element) @as(u32, imm4 >> size) * (@as(u32, 8) << size) else dst_shift;
    return .{ .run = switch (kind) {
        inline else => |k| switch (q) {
            inline else => |wide| switch (size) {
                inline else => |sz| copy(k, wide, @Int(.unsigned, 8 << sz)),
            },
        },
    }, .word = word, .aux = src_shift | dst_shift << 8 };
}

fn generalMove(comptime to_vector: bool, comptime top: bool, comptime T: type) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const n = bits.rn(op.word);
            const d = bits.rd(op.word);
            if (to_vector) {
                const value: T = @truncate(m.x(n));
                if (top) {
                    m.setVreg(d, @as(u64, @truncate(m.vreg(d))) | @as(u128, value) << 64);
                } else m.setVreg(d, value);
            } else {
                m.setX(d, @as(T, @truncate(m.vreg(n) >> (if (top) 64 else 0))));
            }
            return pc + 4;
        }
    }.run;
}

fn copy(comptime kind: Copy, comptime q: bool, comptime T: type) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const n = bits.rn(op.word);
            const d = bits.rd(op.word);
            const src_shift: u7 = @truncate(op.aux);
            const dst_shift: u7 = @truncate(op.aux >> 8);
            const value: T = if (kind == .general or kind == .insert_general) @truncate(m.x(n)) else @truncate(m.vreg(n) >> src_shift);
            switch (kind) {
                .duplicate, .general => {
                    var result: u128 = 0;
                    const elements = (if (q) 128 else 64) / @bitSizeOf(T);
                    inline for (0..elements) |e| result |= @as(u128, value) << (e * @bitSizeOf(T));
                    m.setVreg(d, result);
                },
                .scalar => m.setVreg(d, value),
                .insert_element, .insert_general => {
                    const mask = @as(u128, ~@as(T, 0)) << dst_shift;
                    m.setVreg(d, (m.vreg(d) & ~mask) | @as(u128, value) << dst_shift);
                },
                .unsigned => m.setX(d, value),
                .signed => {
                    const signed: @Int(.signed, @bitSizeOf(T)) = @bitCast(value);
                    const result: u64 = @bitCast(@as(i64, signed));
                    if (q) m.setX(d, result) else m.setW(d, @truncate(result));
                },
            }
            return pc + 4;
        }
    }.run;
}

fn floatImmediate(imm8: u8, comptime width: u7) u64 {
    const fraction = switch (width) { 16 => 10, 32 => 23, 64 => 52, else => unreachable };
    const exponent = width - fraction - 1;
    const b = (imm8 >> 6) & 1;
    const exp = (@as(u64, b ^ 1) << (exponent - 1)) | ((@as(u64, 0) -% b) & ((@as(u64, 1) << (exponent - 3)) - 1)) << 2 | ((imm8 >> 4) & 3);
    return @as(u64, imm8 >> 7) << (width - 1) | exp << fraction | @as(u64, imm8 & 15) << (fraction - 4);
}

fn repeat64(value: u64, width: u7) u64 {
    var result: u64 = 0;
    var shift: u7 = 0;
    while (shift < 64) : (shift += width) result |= value << @as(u6, @intCast(shift));
    return result;
}

fn modifiedImmediate(word: u32) ?Op {
    const q = bits.field(word, 30, 1) != 0;
    const op = bits.field(word, 29, 1) != 0;
    const cmode = bits.field(word, 12, 4);
    const o2 = bits.field(word, 11, 1) != 0;
    const imm8: u8 = @as(u8, bits.field(word, 16, 3)) << 5 | bits.field(word, 5, 5);
    var value: u64 = undefined;
    var kind: Immediate = .move;
    if (o2) {
        if (op or cmode != 15) return null;
        value = repeat64(floatImmediate(imm8, 16), 16);
    } else if (cmode < 8) {
        value = repeat64(@as(u64, imm8) << (@as(u6, cmode >> 1) * 8), 32);
    } else if (cmode < 12) {
        value = repeat64(@as(u64, imm8) << (@as(u6, (cmode >> 1) & 1) * 8), 16);
    } else if (cmode < 14) {
        const shift: u6 = if (cmode == 12) 8 else 16;
        value = repeat64(@as(u64, imm8) << shift | ((@as(u64, 1) << shift) - 1), 32);
    } else if (cmode == 14) {
        if (op) {
            value = 0;
            for (0..8) |i| {
                if (imm8 & (@as(u8, 1) << @as(u3, @intCast(i))) != 0) value |= @as(u64, 255) << @as(u6, @intCast(i * 8));
            }
        } else value = repeat64(imm8, 8);
    } else {
        if (op and !q) return null;
        value = if (op) floatImmediate(imm8, 64) else repeat64(floatImmediate(imm8, 32), 32);
    }
    if (!o2 and cmode < 12 and cmode & 1 != 0) {
        kind = if (op) .clear_bits else .or_bits;
    } else if (!o2 and op and cmode < 14) value = ~value;
    return .{ .run = switch (kind) {
        inline else => |k| if (q) immediate(k, true) else immediate(k, false),
    }, .word = word, .imm = value };
}

fn immediate(comptime kind: Immediate, comptime q: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const value: u128 = if (q) @as(u128, op.imm) << 64 | op.imm else op.imm;
            const d = bits.rd(op.word);
            const result = switch (kind) {
                .move => value,
                .or_bits => m.vreg(d) | value,
                .clear_bits => m.vreg(d) & ~value,
            };
            m.setVreg(d, if (q) result else @as(u64, @truncate(result)));
            return pc + 4;
        }
    }.run;
}
