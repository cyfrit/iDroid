//! Advanced SIMD integer encodings. Fixed operation, signedness, arrangement
//! and scalar/vector shape are selected once by the decoder.
const machine = @import("../machine.zig");
const Machine = machine.Machine;
const Stop = machine.Stop;
const dispatch = @import("../dispatch.zig");
const Op = dispatch.Op;
const Handler = dispatch.Handler;
const bits = @import("../bits.zig");
const simd = @import("../simd.zig");

const Kind = enum(u5) {
    hadd, qadd, rhadd, logical, hsub, qsub, gt, ge,
    shift, qshift, rshift, qrshift, max, min, abd, aba,
    add, test_equal, mla, mul, maxp, minp, qdmulh, addp,
};

/// Claims only integer Advanced SIMD instruction classes.
pub fn decode(word: u32, address: u64) ?Op {
    if (threeSame(word)) |op| return op;
    if (@import("simd_integer/long.zig").decode(word, address)) |op| return op;
    if (@import("simd_integer/shift.zig").decode(word, address)) |op| return op;
    if (@import("simd_integer/misc.zig").decode(word, address)) |op| return op;
    return @import("simd_integer/element.zig").decode(word, address);
}

fn threeSame(word: u32) ?Op {
    const scalar = word & 0xdf200400 == 0x5e200400;
    if (!scalar and word & 0x9f200400 != 0x0e200400) return null;
    const opcode: u5 = @truncate(word >> 11);
    if (opcode > 23) return null;
    const kind: Kind = @enumFromInt(opcode);
    const unsigned = word & (1 << 29) != 0;
    const q = word & (1 << 30) != 0;
    const size: u2 = @truncate(word >> 22);
    if (kind == .logical) {
        if (scalar) return null;
        return .{ .word = word, .run = switch (unsigned) {
            inline else => |u| switch (size) {
                inline else => |sz| switch (q) {
                    inline else => |wide| logical(u, sz, wide),
                },
            },
        } };
    }
    if (scalar) {
        switch (kind) {
            .qadd, .qsub, .qshift, .qrshift => {},
            .gt, .ge, .shift, .rshift, .add, .test_equal => if (size != 3) return null,
            .qdmulh => if (size != 1 and size != 2) return null,
            else => return null,
        }
    } else {
        if (size == 3 and !q) return null;
        switch (kind) {
            .hadd, .rhadd, .hsub, .max, .min, .abd, .aba, .mla, .maxp, .minp => if (size == 3) return null,
            .mul => if ((unsigned and size != 0) or size == 3) return null,
            .qdmulh => if (size != 1 and size != 2) return null,
            .addp => if (unsigned) return null,
            else => {},
        }
    }
    return .{ .word = word, .run = switch (kind) {
        inline else => |k| switch (unsigned) {
            inline else => |u| switch (q) {
                inline else => |wide| switch (scalar) {
                    inline else => |s| switch (size) {
                        inline else => |sz| same(k, u, wide, s, @Int(.unsigned, 8 << sz)),
                    },
                },
            },
        },
    } };
}

fn logical(comptime u: bool, comptime size: u2, comptime q: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const a = m.vreg(bits.rn(op.word));
            const b = m.vreg(bits.rm(op.word));
            const d = bits.rd(op.word);
            const old = m.vreg(d);
            const result = if (!u) switch (size) {
                0 => a & b,
                1 => a & ~b,
                2 => a | b,
                3 => a | ~b,
            } else switch (size) {
                0 => a ^ b,
                1 => (old & a) | (~old & b),
                2 => (old & ~b) | (a & b),
                3 => (old & b) | (a & ~b),
            };
            simd.writeVector(m, d, result, q);
            return pc + 4;
        }
    }.run;
}

fn integer(comptime T: type, comptime unsigned: bool, a: T) i128 {
    return if (unsigned) a else @as(@Int(.signed, @bitSizeOf(T)), @bitCast(a));
}

fn wrap(comptime T: type, a: i128) T {
    return @truncate(@as(u128, @bitCast(a)));
}

fn saturate(comptime T: type, comptime unsigned: bool, m: *Machine, a: i128) T {
    const width = @bitSizeOf(T);
    const lo: i128 = if (unsigned) 0 else -(@as(i128, 1) << (width - 1));
    const hi: i128 = (@as(i128, 1) << (if (unsigned) width else width - 1)) - 1;
    if (a < lo or a > hi) simd.setSaturated(m);
    return wrap(T, @min(hi, @max(lo, a)));
}

fn shifted(comptime T: type, comptime unsigned: bool, comptime rounding: bool, comptime sat: bool, m: *Machine, value: T, shift_value: T) T {
    const width = @bitSizeOf(T);
    const amount: i8 = @bitCast(@as(u8, @truncate(shift_value)));
    const value_int = integer(T, unsigned, value);
    if (amount >= 0) {
        if (amount >= width) {
            if (!sat or value == 0) return 0;
            return saturate(T, unsigned, m, if (value_int < 0) -(@as(i128, 1) << width) else @as(i128, 1) << width);
        }
        const result = value_int << @as(u7, @intCast(amount));
        return if (sat) saturate(T, unsigned, m, result) else wrap(T, result);
    }
    const right: u8 = @intCast(-@as(i16, amount));
    if (right > width) return if (!rounding and value_int < 0) ~@as(T, 0) else 0;
    const result = (value_int + (if (rounding) @as(i128, 1) << @as(u7, @intCast(right - 1)) else 0)) >> @as(u7, @intCast(right));
    return wrap(T, result);
}

fn same(comptime kind: Kind, comptime u: bool, comptime q: bool, comptime scalar: bool, comptime T: type) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const a = m.vreg(bits.rn(op.word));
            const b = m.vreg(bits.rm(op.word));
            const d = bits.rd(op.word);
            const old = m.vreg(d);
            const count = if (scalar) 1 else (if (q) 128 else 64) / @bitSizeOf(T);
            var result: u128 = 0;
            if (kind == .add or kind == .mla or (kind == .mul and !u)) {
                const av = simd.lanes(T, a);
                const bv = simd.lanes(T, b);
                const dv = simd.lanes(T, old);
                const value = if (kind == .add) (if (u) av -% bv else av +% bv) else if (kind == .mul) av *% bv else if (u) dv -% (av *% bv) else dv +% (av *% bv);
                result = simd.fromLanes(value);
                if (scalar) result = @as(T, @truncate(result));
            } else {
                inline for (0..count) |e| {
                    const pair = kind == .maxp or kind == .minp or kind == .addp;
                    const source = if (pair and e >= count / 2) b else a;
                    const index = if (pair) (e % @max(1, count / 2)) * 2 else e;
                    const aa = simd.element(T, source, index);
                    const bb = simd.element(T, if (pair) source else b, if (pair) index + 1 else e);
                    const ai = integer(T, u, aa);
                    const bi = integer(T, u, bb);
                    const dst = simd.element(T, old, e);
                    const item: T = switch (kind) {
                        .hadd => wrap(T, (ai + bi) >> 1),
                        .rhadd => wrap(T, (ai + bi + 1) >> 1),
                        .hsub => wrap(T, (ai - bi) >> 1),
                        .qadd => saturate(T, u, m, ai + bi),
                        .qsub => saturate(T, u, m, ai - bi),
                        .gt => if (ai > bi) ~@as(T, 0) else 0,
                        .ge => if (ai >= bi) ~@as(T, 0) else 0,
                        .shift => shifted(T, u, false, false, m, aa, bb),
                        .qshift => shifted(T, u, false, true, m, aa, bb),
                        .rshift => shifted(T, u, true, false, m, aa, bb),
                        .qrshift => shifted(T, u, true, true, m, aa, bb),
                        .max, .maxp => wrap(T, @max(ai, bi)),
                        .min, .minp => wrap(T, @min(ai, bi)),
                        .abd => wrap(T, @intCast(@abs(ai - bi))),
                        .aba => dst +% wrap(T, @intCast(@abs(ai - bi))),
                        .test_equal => if (if (u) aa == bb else aa & bb != 0) ~@as(T, 0) else 0,
                        .mul => polynomial(T, aa, bb),
                        .qdmulh => saturate(T, false, m, (2 * integer(T, false, aa) * integer(T, false, bb) + (if (u) @as(i128, 1) << (@bitSizeOf(T) - 1) else 0)) >> @bitSizeOf(T)),
                        .addp => aa +% bb,
                        .logical, .add, .mla => unreachable,
                    };
                    result = simd.withElement(T, result, e, item);
                }
            }
            simd.writeVector(m, d, result, q);
            return pc + 4;
        }
    }.run;
}

fn polynomial(comptime T: type, a: T, b: T) T {
    var result: T = 0;
    inline for (0..@bitSizeOf(T)) |i| {
        if (b & (@as(T, 1) << i) != 0) result ^= a << i;
    }
    return result;
}
