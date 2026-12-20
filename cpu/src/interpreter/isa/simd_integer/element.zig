//! Integer by-element multiplication and three-same-extra dot/matrix products.
//! Semantics follow Arm's AdvSIMD instruction pseudocode, including the two
//! saturation stages of SQDMLAL/SQDMLSL and the single final saturation of RDM.
const machine = @import("../../machine.zig");
const Machine = machine.Machine;
const Stop = machine.Stop;
const dispatch = @import("../../dispatch.zig");
const Op = dispatch.Op;
const Handler = dispatch.Handler;
const simd = @import("../../simd.zig");
const bits = @import("../../bits.zig");

const Multiply = enum {
    mul, mla, mls,
    smull, umull, smlal, umlal, smlsl, umlsl,
    sqdmull, sqdmlal, sqdmlsl,
    sqdmulh, sqrdmulh, sqrdmlah, sqrdmlsh,
};
const Dot = enum { signed, unsigned, signed_unsigned, unsigned_signed };

pub fn decode(word: u32, _: u64) ?Op {
    const q = word & (1 << 30) != 0;
    const size: u2 = @truncate(word >> 22);
    const unsigned = word & (1 << 29) != 0;

    // Three-same-extra RDM has a separate scalar encoding space.
    const scalar_rdm = word & 0xff20f400 == 0x7e008400;
    if (scalar_rdm or word & 0xbf20f400 == 0x2e008400) {
        if (size != 1 and size != 2) return null;
        const kind: Multiply = if (word & (1 << 11) == 0) .sqrdmlah else .sqrdmlsh;
        return multiplyOp(word, kind, size, q, scalar_rdm, false, (word >> 16) & 31);
    }
    if (word & 0x9fe0fc00 == 0x0e809400)
        return dotOp(word, if (unsigned) .unsigned else .signed, q, false, (word >> 16) & 31);
    if (word & 0xbfe0fc00 == 0x0e809c00)
        return dotOp(word, .unsigned_signed, q, false, (word >> 16) & 31);
    switch (word & 0xffe0fc00) {
        0x4e80a400 => return .{ .run = matrix(.signed), .word = word },
        0x6e80a400 => return .{ .run = matrix(.unsigned), .word = word },
        0x4e80ac00 => return .{ .run = matrix(.unsigned_signed), .word = word },
        else => {},
    }

    const scalar = word & 0xdf000400 == 0x5f000000;
    if (!scalar and word & 0x9f000400 != 0x0f000000) return null;
    const opcode: u4 = @truncate(word >> 12);
    const h = (word >> 11) & 1;
    const l = (word >> 21) & 1;
    const m = (word >> 20) & 1;
    const rm = (word >> 16) & 15;

    if (!scalar) {
        const dot: ?Dot = if (opcode == 14 and size == 2)
            (if (unsigned) .unsigned else .signed)
        else if (opcode == 15 and !unsigned and (size == 0 or size == 2))
            (if (size == 0) .signed_unsigned else .unsigned_signed)
        else
            null;
        if (dot) |kind| return dotOp(word, kind, q, true, rm | (m << 4) | ((h * 2 + l) << 8));
    }
    if (size != 1 and size != 2) return null;
    const kind: Multiply = switch (opcode) {
        0 => if (unsigned and !scalar) .mla else return null,
        4 => if (unsigned and !scalar) .mls else return null,
        8 => if (!unsigned and !scalar) .mul else return null,
        2 => if (scalar) return null else if (unsigned) .umlal else .smlal,
        6 => if (scalar) return null else if (unsigned) .umlsl else .smlsl,
        10 => if (scalar) return null else if (unsigned) .umull else .smull,
        3 => if (!unsigned) .sqdmlal else return null,
        7 => if (!unsigned) .sqdmlsl else return null,
        11 => if (!unsigned) .sqdmull else return null,
        12 => if (!unsigned) .sqdmulh else return null,
        13 => if (unsigned) .sqrdmlah else .sqrdmulh,
        15 => if (unsigned) .sqrdmlsh else return null,
        else => return null,
    };
    const index = if (size == 1) h * 4 + l * 2 + m else h * 2 + l;
    const source = if (size == 1) rm else rm | (m << 4);
    return multiplyOp(word, kind, size, q, scalar, true, source | (index << 8));
}

fn multiplyOp(word: u32, kind: Multiply, size: u2, q: bool, scalar: bool, indexed: bool, aux: u32) Op {
    return .{ .word = word, .aux = aux, .run = switch (kind) {
        inline else => |k| switch (q) {
            inline else => |wide| switch (scalar) {
                inline else => |s| switch (indexed) {
                    inline else => |i| switch (size) {
                        1 => multiply(k, u16, wide, s, i),
                        else => multiply(k, u32, wide, s, i),
                    },
                },
            },
        },
    } };
}

fn isLong(comptime kind: Multiply) bool {
    return switch (kind) {
        .smull, .umull, .smlal, .umlal, .smlsl, .umlsl, .sqdmull, .sqdmlal, .sqdmlsl => true,
        else => false,
    };
}

fn saturate(comptime U: type, value: anytype, m: *Machine) U {
    const S = @Int(.signed, @bitSizeOf(U));
    const Wide = @TypeOf(value);
    const minimum: Wide = -(@as(Wide, 1) << (@bitSizeOf(U) - 1));
    const maximum: Wide = -minimum - 1;
    const result: S = if (value < minimum) low: {
        simd.setSaturated(m);
        break :low @intCast(minimum);
    } else if (value > maximum) high: {
        simd.setSaturated(m);
        break :high @intCast(maximum);
    } else @intCast(value);
    return @bitCast(result);
}

fn multiply(comptime kind: Multiply, comptime U: type, comptime q: bool, comptime scalar: bool, comptime indexed: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const width = @bitSizeOf(U);
            const long = comptime isLong(kind);
            const S = @Int(.signed, width);
            const Out = if (long) @Int(.unsigned, 2 * width) else U;
            const SignedOut = @Int(.signed, @bitSizeOf(Out));
            // Extra carry/sign bits cover doubled products and widened addends.
            const Wide = @Int(.signed, 2 * width + 2);
            const a = m.vreg(bits.rn(op.word));
            const b = m.vreg(@truncate(op.aux));
            const d = bits.rd(op.word);
            const old = m.vreg(d);
            const count = if (scalar) 1 else if (long) 64 / width else (if (q) 128 else 64) / width;
            const first = if (long and q and !scalar) 64 / width else 0;
            var result: u128 = 0;
            inline for (0..count) |e| {
                const lhs = simd.element(U, a, first + e);
                const rhs = simd.element(U, b, if (indexed) op.aux >> 8 else e);
                const accum = simd.element(Out, old, e);
                const value: Out = switch (kind) {
                    .mul => lhs *% rhs,
                    .mla => accum +% (lhs *% rhs),
                    .mls => accum -% (lhs *% rhs),
                    .smull, .umull, .smlal, .umlal, .smlsl, .umlsl => product: {
                        const product: Out = if (kind == .umull or kind == .umlal or kind == .umlsl)
                            @as(Out, lhs) * @as(Out, rhs)
                        else
                            @bitCast(@as(SignedOut, @as(S, @bitCast(lhs))) * @as(SignedOut, @as(S, @bitCast(rhs))));
                        break :product switch (kind) {
                            .smlal, .umlal => accum +% product,
                            .smlsl, .umlsl => accum -% product,
                            else => product,
                        };
                    },
                    .sqdmull, .sqdmlal, .sqdmlsl => product: {
                        const doubled = 2 * @as(Wide, @as(S, @bitCast(lhs))) * @as(Wide, @as(S, @bitCast(rhs)));
                        const product = saturate(Out, doubled, m);
                        if (kind == .sqdmull) break :product product;
                        const addend: Wide = @as(SignedOut, @bitCast(accum));
                        const term: Wide = @as(SignedOut, @bitCast(product));
                        break :product saturate(Out, if (kind == .sqdmlsl) addend - term else addend + term, m);
                    },
                    .sqdmulh, .sqrdmulh, .sqrdmlah, .sqrdmlsh => high: {
                        const doubled = 2 * @as(Wide, @as(S, @bitCast(lhs))) * @as(Wide, @as(S, @bitCast(rhs)));
                        const addend: Wide = if (kind == .sqrdmlah or kind == .sqrdmlsh)
                            @as(Wide, @as(S, @bitCast(accum))) << width
                        else
                            0;
                        const combined = if (kind == .sqrdmlsh) addend - doubled else addend + doubled;
                        const rounding: Wide = if (kind == .sqdmulh) 0 else @as(Wide, 1) << (width - 1);
                        break :high saturate(Out, (combined + rounding) >> width, m);
                    },
                };
                result = simd.withElement(Out, result, e, value);
            }
            if (scalar) {
                simd.writeScalar(m, d, @as(Out, @truncate(result)));
            } else {
                simd.writeVector(m, d, result, q or long);
            }
            return pc +% 4;
        }
    }.run;
}

fn dotOp(word: u32, kind: Dot, q: bool, indexed: bool, aux: u32) Op {
    return .{ .word = word, .aux = aux, .run = switch (kind) {
        inline else => |k| switch (q) {
            inline else => |wide| switch (indexed) {
                inline else => |i| dotProduct(k, wide, i),
            },
        },
    } };
}

fn byteValue(comptime unsigned: bool, value: u128, index: usize) i32 {
    const byte = simd.element(u8, value, index);
    return if (unsigned) byte else @as(i8, @bitCast(byte));
}

fn dotProduct(comptime kind: Dot, comptime q: bool, comptime indexed: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const a = m.vreg(bits.rn(op.word));
            const b = m.vreg(@truncate(op.aux));
            const d = bits.rd(op.word);
            const old = m.vreg(d);
            var result: u128 = 0;
            inline for (0..if (q) 4 else 2) |e| {
                var sum: i32 = 0;
                inline for (0..4) |i| {
                    const lhs = byteValue(kind == .unsigned or kind == .unsigned_signed, a, 4 * e + i);
                    const rhs = byteValue(kind == .unsigned or kind == .signed_unsigned, b, 4 * (if (indexed) op.aux >> 8 else e) + i);
                    sum += lhs * rhs;
                }
                const value = simd.element(u32, old, e) +% @as(u32, @bitCast(sum));
                result = simd.withElement(u32, result, e, value);
            }
            simd.writeVector(m, d, result, q);
            return pc +% 4;
        }
    }.run;
}

fn matrix(comptime kind: Dot) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const a = m.vreg(bits.rn(op.word));
            const b = m.vreg(bits.rm(op.word));
            const d = bits.rd(op.word);
            const old = m.vreg(d);
            var result: u128 = 0;
            inline for (0..2) |row| {
                inline for (0..2) |column| {
                    var sum: i32 = 0;
                    inline for (0..8) |k| {
                        const lhs = byteValue(kind != .signed, a, 8 * row + k);
                        const rhs = byteValue(kind == .unsigned, b, 8 * column + k);
                        sum += lhs * rhs;
                    }
                    const e = 2 * row + column;
                    const value = simd.element(u32, old, e) +% @as(u32, @bitCast(sum));
                    result = simd.withElement(u32, result, e, value);
                }
            }
            m.setVreg(d, result);
            return pc +% 4;
        }
    }.run;
}
