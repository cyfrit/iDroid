//! Advanced SIMD integer shifts by immediate, following the Arm lane semantics.
//! The immediate encodes the element width as well as the shift; decoding
//! resolves both before selecting a width/operation-specialized handler.
const std = @import("std");
const machine = @import("../../machine.zig");
const Machine = machine.Machine;
const Stop = machine.Stop;
const dispatch = @import("../../dispatch.zig");
const Op = dispatch.Op;
const Handler = dispatch.Handler;
const bits = @import("../../bits.zig");
const simd = @import("../../simd.zig");

const Kind = enum {
    shr, sra, rshr, rsra, sri, shl, sli, qshl, qshlu,
    shrn, rshrn, qshrn, qrshrn, qshrun, qrshrun, shll,
};

pub fn decode(word: u32, _: u64) ?Op {
    const scalar = word & 0xdf800400 == 0x5f000400;
    if (!scalar and word & 0x9f800400 != 0x0f000400) return null;
    const immh: u4 = @truncate(word >> 19);
    if (immh == 0) return null;
    const size: u2 = @intCast(3 - @clz(immh));
    const q = word & (1 << 30) != 0;
    const unsigned = word & (1 << 29) != 0;
    const opcode: u5 = @truncate(word >> 11);
    const kind: Kind = switch (opcode) {
        0 => .shr,
        2 => .sra,
        4 => .rshr,
        6 => .rsra,
        8 => if (unsigned) .sri else return null,
        10 => if (unsigned) .sli else .shl,
        12 => if (unsigned) .qshlu else return null,
        14 => .qshl,
        16 => if (unsigned) .qshrun else .shrn,
        17 => if (unsigned) .qrshrun else .rshrn,
        18 => .qshrn,
        19 => .qrshrn,
        20 => .shll,
        else => return null,
    };
    switch (kind) {
        .shrn, .rshrn => if (scalar or size == 3) return null,
        .qshrn, .qrshrn, .qshrun, .qrshrun => if (size == 3) return null,
        .shll => if (scalar or size == 3) return null,
        .qshl, .qshlu => if (!scalar and !q and size == 3) return null,
        else => {
            if (scalar) {
                if (size != 3) return null;
            } else if (!q and size == 3) return null;
        },
    }
    const esize: u32 = @as(u32, 8) << size;
    const encoded = (word >> 16) & 127;
    const shift = switch (kind) {
        .shl, .sli, .qshl, .qshlu, .shll => encoded - esize,
        else => 2 * esize - encoded,
    };
    const run: Handler = switch (kind) {
        inline else => |k| switch (unsigned) {
            inline else => |u| switch (scalar) {
                inline else => |s| switch (q) {
                    inline else => |wide| switch (k) {
                        .shrn, .rshrn, .qshrn, .qrshrn, .qshrun, .qrshrun, .shll => switch (size) {
                            0 => execute(k, u, s, wide, u8),
                            1 => execute(k, u, s, wide, u16),
                            2 => execute(k, u, s, wide, u32),
                            3 => return null,
                        },
                        else => switch (size) {
                            inline else => |sz| execute(k, u, s, wide, @Int(.unsigned, 8 << sz)),
                        },
                    },
                },
            },
        },
    };
    return .{ .run = run, .word = word, .imm = shift };
}

fn execute(comptime kind: Kind, comptime unsigned: bool, comptime scalar: bool, comptime q: bool, comptime T: type) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const d = bits.rd(op.word);
            const source = m.vreg(bits.rn(op.word));
            const shift: u7 = @intCast(op.imm);
            var result: u128 = 0;
            var saturated = false;
            if (kind == .shll) {
                const Wide = @Int(.unsigned, 2 * @bitSizeOf(T));
                const Signed = @Int(.signed, @bitSizeOf(T));
                const SignedWide = @Int(.signed, 2 * @bitSizeOf(T));
                const operand = if (q) source >> 64 else source;
                inline for (0..64 / @bitSizeOf(T)) |e| {
                    const raw = simd.element(T, operand, e);
                    const value: Wide = if (unsigned) raw else @bitCast(@as(SignedWide, @as(Signed, @bitCast(raw))));
                    result = simd.withElement(Wide, result, e, value << @intCast(shift));
                }
                m.setVreg(d, result);
            } else if (kind == .shrn or kind == .rshrn or kind == .qshrn or kind == .qrshrn or kind == .qshrun or kind == .qrshrun) {
                const Wide = @Int(.unsigned, 2 * @bitSizeOf(T));
                const round = kind == .rshrn or kind == .qrshrn or kind == .qrshrun;
                const truncating = kind == .shrn or kind == .rshrn;
                const unsigned_source = truncating or ((kind == .qshrn or kind == .qrshrn) and unsigned);
                const unsigned_dest = unsigned or truncating;
                const elements = if (scalar) 1 else 64 / @bitSizeOf(T);
                inline for (0..elements) |e| {
                    const value = rightShift(Wide, unsigned_source, round, simd.element(Wide, source, e), shift);
                    const narrowed: T = if (truncating) @truncate(value) else narrow(T, unsigned_source, unsigned_dest, value, &saturated);
                    result = simd.withElement(T, result, e, narrowed);
                }
                if (scalar) {
                    simd.writeScalar(m, d, @as(T, @truncate(result)));
                } else if (q) {
                    m.setVreg(d, @as(u64, @truncate(m.vreg(d))) | (result << 64));
                } else {
                    simd.writeVector(m, d, result, false);
                }
            } else {
                const elements = if (scalar) 1 else (if (q) @as(usize, 128) else 64) / @bitSizeOf(T);
                const old = if (kind == .sra or kind == .rsra or kind == .sri or kind == .sli) m.vreg(d) else 0;
                inline for (0..elements) |e| {
                    const value = simd.element(T, source, e);
                    const previous = simd.element(T, old, e);
                    const shifted: T = switch (kind) {
                        .shr, .rshr => rightShift(T, unsigned, kind == .rshr, value, shift),
                        .sra, .rsra => previous +% rightShift(T, unsigned, kind == .rsra, value, shift),
                        .shl => value << @intCast(shift),
                        .sli => (previous & ~(~@as(T, 0) << @intCast(shift))) | (value << @intCast(shift)),
                        .sri => if (shift == @bitSizeOf(T)) previous else (previous & ~(~@as(T, 0) >> @intCast(shift))) | (value >> @intCast(shift)),
                        .qshl, .qshlu => saturatingLeft(T, kind == .qshl and unsigned, unsigned, value, shift, &saturated),
                        else => unreachable,
                    };
                    result = simd.withElement(T, result, e, shifted);
                }
                if (scalar) simd.writeScalar(m, d, @as(T, @truncate(result))) else simd.writeVector(m, d, result, q);
            }
            if (saturated) simd.setSaturated(m);
            return pc + 4;
        }
    }.run;
}

/// RShr rounds ties toward positive infinity. Adding the discarded top bit
/// after shifting avoids overflow when the original element is all ones.
inline fn rightShift(comptime T: type, comptime unsigned: bool, comptime round: bool, value: T, shift: u7) T {
    const S = @Int(.signed, @bitSizeOf(T));
    if (shift == @bitSizeOf(T)) {
        if (round) return if (unsigned) value >> (@bitSizeOf(T) - 1) else 0;
        return if (unsigned) 0 else @bitCast(@as(S, @bitCast(value)) >> (@bitSizeOf(T) - 1));
    }
    const shifted: T = if (unsigned) value >> @intCast(shift) else @bitCast(@as(S, @bitCast(value)) >> @intCast(shift));
    return if (round) shifted +% ((value >> @intCast(shift - 1)) & 1) else shifted;
}

inline fn saturatingLeft(comptime T: type, comptime unsigned_source: bool, comptime unsigned_dest: bool, value: T, shift: u7, saturated: *bool) T {
    const S = @Int(.signed, @bitSizeOf(T));
    if (unsigned_dest) {
        if (!unsigned_source and @as(S, @bitCast(value)) < 0) {
            saturated.* = true;
            return 0;
        }
        if (value > @as(T, std.math.maxInt(T)) >> @intCast(shift)) {
            saturated.* = true;
            return std.math.maxInt(T);
        }
    } else {
        const signed: S = @bitCast(value);
        if (signed > @as(S, std.math.maxInt(S)) >> @intCast(shift)) {
            saturated.* = true;
            return @bitCast(@as(S, std.math.maxInt(S)));
        }
        if (signed < @as(S, std.math.minInt(S)) >> @intCast(shift)) {
            saturated.* = true;
            return @bitCast(@as(S, std.math.minInt(S)));
        }
    }
    return value << @intCast(shift);
}

inline fn narrow(comptime T: type, comptime unsigned_source: bool, comptime unsigned_dest: bool, value: anytype, saturated: *bool) T {
    const Wide = @TypeOf(value);
    const SignedWide = @Int(.signed, @bitSizeOf(Wide));
    const S = @Int(.signed, @bitSizeOf(T));
    if (unsigned_dest) {
        if (!unsigned_source and @as(SignedWide, @bitCast(value)) < 0) {
            saturated.* = true;
            return 0;
        }
        if (value > std.math.maxInt(T)) {
            saturated.* = true;
            return std.math.maxInt(T);
        }
    } else {
        const signed: SignedWide = @bitCast(value);
        if (signed > std.math.maxInt(S)) {
            saturated.* = true;
            return @bitCast(@as(S, std.math.maxInt(S)));
        }
        if (signed < std.math.minInt(S)) {
            saturated.* = true;
            return @bitCast(@as(S, std.math.minInt(S)));
        }
    }
    return @truncate(value);
}
