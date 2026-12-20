//! Integer two-register miscellaneous, across-lane reductions and scalar ADDP.
//! Encodings and arithmetic follow the Arm ARM Advanced SIMD pseudocode. Integer
//! reciprocal estimates use the integer RecipEstimate/RecipSqrtEstimate algorithms;
//! no host floating-point arithmetic or floating-point environment is involved.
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
    rev64, rev32, rev16, saddlp, uaddlp, suqadd, usqadd, cls, clz, cnt,
    sadalp, uadalp, sqabs, sqneg, cmgt, cmeq, cmlt, cmge, cmle, abs, neg,
    xtn, sqxtn, uqxtn, sqxtun, shll, not_bits, rbit, urecpe, ursqrte,
};
const Reduction = enum { saddlv, uaddlv, smaxv, umaxv, sminv, uminv, addv };

/// Returns null for floating-point operations and unallocated arrangements.
pub fn decode(word: u32, _: u64) ?Op {
    @setEvalBranchQuota(10000);
    if (word & 0xfffffc00 == 0x5ef1b800)
        return .{ .run = scalarAddPair, .word = word };
    const q = word & (1 << 30) != 0;
    const unsigned = word & (1 << 29) != 0;
    const size = bits.field(word, 22, 2);
    const opcode = bits.field(word, 12, 5);
    if (word & 0x9f3e0c00 == 0x0e300800) {
        if (size == 3 or (size == 2 and !q)) return null;
        const kind: Reduction = switch (opcode) {
            3 => if (unsigned) .uaddlv else .saddlv,
            10 => if (unsigned) .umaxv else .smaxv,
            26 => if (unsigned) .uminv else .sminv,
            27 => if (!unsigned) .addv else return null,
            else => return null,
        };
        return .{ .word = word, .run = switch (kind) {
            inline else => |k| switch (q) {
                inline else => |wide| switch (size) {
                    inline 0...2 => |s| reduce(k, wide, @Int(.unsigned, 8 << s)),
                    else => unreachable,
                },
            },
        } };
    }
    const scalar = word & 0xdf3e0c00 == 0x5e200800;
    if (!scalar and word & 0x9f3e0c00 != 0x0e200800) return null;
    if (scalar and !q) return null;
    const kind: Kind = switch (opcode) {
        0 => if (unsigned) .rev32 else .rev64,
        1 => if (!unsigned) .rev16 else return null,
        2 => if (unsigned) .uaddlp else .saddlp,
        3 => if (unsigned) .usqadd else .suqadd,
        4 => if (unsigned) .clz else .cls,
        5 => if (!unsigned) .cnt else if (size == 0) .not_bits else if (size == 1) .rbit else return null,
        6 => if (unsigned) .uadalp else .sadalp,
        7 => if (unsigned) .sqneg else .sqabs,
        8 => if (unsigned) .cmge else .cmgt,
        9 => if (unsigned) .cmle else .cmeq,
        10 => if (!unsigned) .cmlt else return null,
        11 => if (unsigned) .neg else .abs,
        18 => if (unsigned) .sqxtun else .xtn,
        19 => if (unsigned) .shll else return null,
        20 => if (unsigned) .uqxtn else .sqxtn,
        28 => if (unsigned) .ursqrte else .urecpe,
        else => return null,
    };
    if (scalar) {
        switch (kind) {
            .suqadd, .usqadd, .sqabs, .sqneg => {},
            .cmgt, .cmeq, .cmlt, .cmge, .cmle, .abs, .neg => if (size != 3) return null,
            .sqxtn, .uqxtn, .sqxtun => if (size == 3) return null,
            else => return null,
        }
    } else {
        switch (kind) {
            .rev64 => if (size > 2) return null,
            .rev32 => if (size > 1) return null,
            .rev16, .cnt => if (size != 0) return null,
            .saddlp, .uaddlp, .sadalp, .uadalp, .cls, .clz,
            .xtn, .sqxtn, .uqxtn, .sqxtun, .shll => if (size == 3) return null,
            .urecpe, .ursqrte => if (size != 2) return null,
            .not_bits, .rbit => {},
            else => if (size == 3 and !q) return null,
        }
    }
    // RBIT's size field selects the opcode; its elements are still bytes.
    const lane_size = if (kind == .rbit) 0 else size;
    return .{ .word = word, .run = switch (kind) {
        inline else => |k| switch (q) {
            inline else => |wide| switch (scalar) {
                inline else => |sc| switch (lane_size) {
                    inline 0...3 => |s| if (comptime supportedWidth(k, s)) execute(k, wide, sc, @Int(.unsigned, 8 << s)) else unreachable,
                },
            },
        },
    } };
}
// Decode has already rejected these widths; keep impossible instantiations out
// of the handler dispatch (in particular reversal blocks smaller than a lane).
fn supportedWidth(comptime kind: Kind, comptime size: u32) bool {
    return size <= switch (kind) {
        .rev16, .cnt, .not_bits, .rbit => 0,
        .rev32 => 1,
        .rev64, .saddlp, .uaddlp, .sadalp, .uadalp, .cls, .clz,
        .xtn, .sqxtn, .uqxtn, .sqxtun, .shll => 2,
        else => 3,
    };
}


fn signedValue(comptime T: type, value: T) i128 {
    return @as(@Int(.signed, @bitSizeOf(T)), @bitCast(value));
}

fn saturated(comptime T: type, comptime signed: bool, m: *Machine, value: i128) T {
    const S = @Int(.signed, @bitSizeOf(T));
    const lo: i128 = if (signed) std.math.minInt(S) else 0;
    const hi: i128 = if (signed) std.math.maxInt(S) else std.math.maxInt(T);
    const clamped: i128 = @max(lo, @min(hi, value));
    if (clamped != value) simd.setSaturated(m);
    return @truncate(@as(u128, @bitCast(clamped)));
}

fn extended(comptime T: type, comptime signed: bool, value: T) @Int(.unsigned, 2 * @bitSizeOf(T)) {
    const W = @Int(.unsigned, 2 * @bitSizeOf(T));
    const S = @Int(.signed, 2 * @bitSizeOf(T));
    return if (signed) @as(W, @bitCast(@as(S, @intCast(signedValue(T, value))))) else value;
}

fn execute(comptime kind: Kind, comptime q: bool, comptime scalar: bool, comptime T: type) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const d = bits.rd(op.word);
            const source = m.vreg(bits.rn(op.word));
            const old = m.vreg(d);
            const width = @bitSizeOf(T);
            const count = if (scalar) 1 else (if (q) 128 else 64) / width;
            var result: u128 = 0;
            switch (kind) {
                .rev64, .rev32, .rev16 => {
                    const block = (switch (kind) { .rev64 => 64, .rev32 => 32, else => 16 }) / width;
                    inline for (0..count) |i| {
                        const index = (i / block) * block + block - 1 - i % block;
                        result = simd.withElement(T, result, i, simd.element(T, source, index));
                    }
                },
                .saddlp, .uaddlp, .sadalp, .uadalp => {
                    const W = @Int(.unsigned, 2 * width);
                    const signed = kind == .saddlp or kind == .sadalp;
                    inline for (0..count / 2) |i| {
                        var sum = extended(T, signed, simd.element(T, source, 2 * i)) +%
                            extended(T, signed, simd.element(T, source, 2 * i + 1));
                        if (kind == .sadalp or kind == .uadalp) sum +%= simd.element(W, old, i);
                        result = simd.withElement(W, result, i, sum);
                    }
                },
                .xtn, .sqxtn, .uqxtn, .sqxtun => {
                    const W = @Int(.unsigned, 2 * width);
                    const elements = if (scalar) 1 else 64 / width;
                    inline for (0..elements) |i| {
                        const raw = simd.element(W, source, i);
                        const value: T = switch (kind) {
                            .xtn => @truncate(raw),
                            .sqxtn => saturated(T, true, m, signedValue(W, raw)),
                            .sqxtun => saturated(T, false, m, signedValue(W, raw)),
                            .uqxtn => saturated(T, false, m, @intCast(raw)),
                            else => unreachable,
                        };
                        result = simd.withElement(T, result, i, value);
                    }
                    if (!scalar and q) result = (result << 64) | @as(u64, @truncate(old));
                },
                .shll => {
                    const W = @Int(.unsigned, 2 * width);
                    inline for (0..64 / width) |i| {
                        const index = i + (if (q) 64 / width else 0);
                        const raw = simd.element(T, source, index);
                        result = simd.withElement(W, result, i, @as(W, raw) << width);
                    }
                },
                else => {
                    inline for (0..count) |i| {
                        const raw = simd.element(T, source, i);
                        const signed = signedValue(T, raw);
                        const value: T = switch (kind) {
                            .suqadd => saturated(T, true, m, @as(i128, raw) + signedValue(T, simd.element(T, old, i))),
                            .usqadd => saturated(T, false, m, signed + @as(i128, simd.element(T, old, i))),
                            .sqabs => saturated(T, true, m, if (signed < 0) -signed else signed),
                            .sqneg => saturated(T, true, m, -signed),
                            .cls => @intCast(@clz(if (signed < 0) ~raw else raw) - 1),
                            .clz => @intCast(@clz(raw)),
                            .cnt => @intCast(@popCount(raw)),
                            .cmgt => if (signed > 0) ~@as(T, 0) else 0,
                            .cmeq => if (raw == 0) ~@as(T, 0) else 0,
                            .cmlt => if (signed < 0) ~@as(T, 0) else 0,
                            .cmge => if (signed >= 0) ~@as(T, 0) else 0,
                            .cmle => if (signed <= 0) ~@as(T, 0) else 0,
                            .abs => if (signed < 0) 0 -% raw else raw,
                            .neg => 0 -% raw,
                            .not_bits => ~raw,
                            .rbit => @bitReverse(raw),
                            .urecpe => @intCast(unsignedRecipEstimate(@intCast(raw))),
                            .ursqrte => @intCast(unsignedRSqrtEstimate(@intCast(raw))),
                            else => unreachable,
                        };
                        result = simd.withElement(T, result, i, value);
                    }
                },
            }
            // Narrowing and widening explicitly determine their write-back size.
            if (scalar or kind == .xtn or kind == .sqxtn or kind == .uqxtn or kind == .sqxtun or kind == .shll)
                m.setVreg(d, result)
            else
                simd.writeVector(m, d, result, q);
            return pc + 4;
        }
    }.run;
}

fn reduce(comptime kind: Reduction, comptime q: bool, comptime T: type) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const source = m.vreg(bits.rn(op.word));
            const count = (if (q) 128 else 64) / @bitSizeOf(T);
            if (kind == .saddlv or kind == .uaddlv) {
                const W = @Int(.unsigned, 2 * @bitSizeOf(T));
                var sum: W = 0;
                inline for (0..count) |i| sum +%= extended(T, kind == .saddlv, simd.element(T, source, i));
                simd.writeScalar(m, bits.rd(op.word), sum);
            } else {
                var value: T = simd.element(T, source, 0);
                inline for (1..count) |i| {
                    const raw = simd.element(T, source, i);
                    value = switch (kind) {
                        .smaxv => if (signedValue(T, raw) > signedValue(T, value)) raw else value,
                        .sminv => if (signedValue(T, raw) < signedValue(T, value)) raw else value,
                        .umaxv => @max(value, raw),
                        .uminv => @min(value, raw),
                        .addv => value +% raw,
                        else => unreachable,
                    };
                }
                simd.writeScalar(m, bits.rd(op.word), value);
            }
            return pc + 4;
        }
    }.run;
}

fn scalarAddPair(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
    const source = m.vreg(bits.rn(op.word));
    const result = simd.element(u64, source, 0) +% simd.element(u64, source, 1);
    simd.writeScalar(m, bits.rd(op.word), result);
    return pc + 4;
}

// Arm UnsignedRecipEstimate: quantize the input to nine bits, estimate at
// the interval midpoint, then round the reciprocal estimate to nine bits.
fn unsignedRecipEstimate(operand: u32) u32 {
    if (operand < 0x80000000) return 0xffffffff;
    const a = (operand >> 23) * 2 + 1;
    const estimate = ((@as(u32, 1) << 19) / a + 1) / 2;
    return estimate << 23;
}

// Arm UnsignedRSqrtEstimate. Each multiplication is bounded below 2^30.
// Search at compile time: the architectural iteration is represented by a
// fixed table, avoiding data-dependent hundreds-of-iterations lane work.
const rsqrt_estimates = table: {
    @setEvalBranchQuota(200000);
    var values: [384]u32 = undefined;
    for (128..512) |input| {
        const a: u32 = if (input < 256) @intCast(input * 2 + 1) else @intCast(((input >> 1) * 2 + 1) * 2);
        var b: u32 = 512;
        while (a * (b + 1) * (b + 1) < 1 << 28) b += 1;
        values[input - 128] = ((b + 1) / 2) << 23;
    }
    break :table values;
};

fn unsignedRSqrtEstimate(operand: u32) u32 {
    if (operand < 0x40000000) return 0xffffffff;
    return rsqrt_estimates[(operand >> 23) - 128];
}
