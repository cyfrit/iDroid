//! Advanced SIMD three-different integer operations. Q selects the source
//! half for long/wide operations and the destination half for high narrowing.
//! Saturating doubling multiplication clamps the product before accumulation,
//! as required by the Arm ARM; either saturation cumulatively sets FPSR.QC.
const machine = @import("../../machine.zig");
const Machine = machine.Machine;
const Stop = machine.Stop;
const dispatch = @import("../../dispatch.zig");
const Op = dispatch.Op;
const Handler = dispatch.Handler;
const bits = @import("../../bits.zig");
const simd = @import("../../simd.zig");
const builtin = @import("builtin");

/// PMULL/PMULL2 with 64-bit elements is one carry-less 64x64->128 multiply,
/// which PCLMULQDQ computes exactly; the immediate selects the low (0x00) or
/// high (0x11) quadword of both sources, matching the Q-selected halves.
const clmul = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .pclmul);
fn carrylessQuad(comptime upper: bool, a: u128, b: u128) u128 {
    const V = @Vector(2, u64);
    return @bitCast(asm ("pclmulqdq %[select], %[b], %[a]"
        : [a] "=x" (-> V),
        : [_] "0" (@as(V, @bitCast(a))),
          [b] "x" (@as(V, @bitCast(b))),
          [select] "n" (@as(u8, if (upper) 0x11 else 0x00)),
    ));
}

const Long = enum { add, add_wide, sub, sub_wide, abs_accumulate, abs_difference, multiply_add, multiply_sub, multiply };
const Doubling = enum { add, sub, multiply };

/// Claims only the vector/scalar three-different class, excluding its
/// unallocated combinations. By-element operations have a separate decoder.
pub fn decode(word: u32, _: u64) ?Op {
    const scalar = word & 0xdf200c00 == 0x5e200000;
    if (!scalar and word & 0x9f200c00 != 0x0e200000) return null;
    const unsigned = bits.field(word, 29, 1) != 0;
    const q = bits.field(word, 30, 1) != 0;
    const size = bits.field(word, 22, 2);
    const opcode = bits.field(word, 12, 4);

    if (opcode == 9 or opcode == 11 or opcode == 13) {
        if (unsigned or size == 0 or size == 3) return null;
        const kind: Doubling = switch (opcode) { 9 => .add, 11 => .sub, else => .multiply };
        return .{ .word = word, .run = switch (kind) {
            inline else => |k| switch (scalar) {
                inline else => |s| switch (q) {
                    inline else => |upper| switch (size) {
                        1 => doubling(k, upper, s, u16),
                        else => doubling(k, upper, s, u32),
                    },
                },
            },
        } };
    }
    if (scalar) return null;
    if (opcode == 14) {
        if (unsigned or (size != 0 and size != 3)) return null;
        return .{ .word = word, .run = switch (q) {
            inline else => |upper| switch (size) {
                0 => polynomial(upper, u8),
                else => polynomial(upper, u64),
            },
        } };
    }
    if (size == 3) return null;
    if (opcode == 4 or opcode == 6) {
        const subtract = opcode == 6;
        return .{ .word = word, .run = switch (subtract) {
            inline else => |sub| switch (unsigned) {
                inline else => |round| switch (q) {
                    inline else => |upper| switch (size) {
                        0 => highNarrow(sub, round, upper, u8),
                        1 => highNarrow(sub, round, upper, u16),
                        else => highNarrow(sub, round, upper, u32),
                    },
                },
            },
        } };
    }
    const kind: Long = switch (opcode) {
        0 => .add,
        1 => .add_wide,
        2 => .sub,
        3 => .sub_wide,
        5 => .abs_accumulate,
        7 => .abs_difference,
        8 => .multiply_add,
        10 => .multiply_sub,
        12 => .multiply,
        else => return null,
    };
    return .{ .word = word, .run = switch (kind) {
        inline else => |k| switch (unsigned) {
            inline else => |u| switch (q) {
                inline else => |upper| switch (size) {
                    0 => long(k, u, upper, u8),
                    1 => long(k, u, upper, u16),
                    else => long(k, u, upper, u32),
                },
            },
        },
    } };
}

fn long(comptime kind: Long, comptime unsigned: bool, comptime upper: bool, comptime N: type) Handler {
    const width = @bitSizeOf(N);
    const W = @Int(.unsigned, 2 * width);
    const E = @Int(if (unsigned) .unsigned else .signed, width);
    const X = @Int(if (unsigned) .unsigned else .signed, 2 * width);
    const wide = kind == .add_wide or kind == .sub_wide;
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const d = bits.rd(op.word);
            const vn = m.vreg(bits.rn(op.word));
            const vm = m.vreg(bits.rm(op.word)) >> (if (upper) 64 else 0);
            const old = m.vreg(d);
            const narrow_n = vn >> (if (upper) 64 else 0);
            var result: u128 = 0;
            inline for (0..64 / width) |e| {
                const a: W = if (wide) simd.element(W, vn, e) else @bitCast(@as(X, @as(E, @bitCast(simd.element(N, narrow_n, e)))));
                const b: W = @bitCast(@as(X, @as(E, @bitCast(simd.element(N, vm, e)))));
                const accum = simd.element(W, old, e);
                const value: W = switch (kind) {
                    .add, .add_wide => a +% b,
                    .sub, .sub_wide => a -% b,
                    .abs_accumulate, .abs_difference => blk: {
                        const x: X = @bitCast(a);
                        const y: X = @bitCast(b);
                        const difference: W = @intCast(if (x >= y) x - y else y - x);
                        break :blk if (kind == .abs_accumulate) accum +% difference else difference;
                    },
                    .multiply_add, .multiply_sub, .multiply => blk: {
                        const product: W = @bitCast(@as(X, @bitCast(a)) * @as(X, @bitCast(b)));
                        break :blk switch (kind) {
                            .multiply_add => accum +% product,
                            .multiply_sub => accum -% product,
                            else => product,
                        };
                    },
                };
                result = simd.withElement(W, result, e, value);
            }
            simd.writeVector(m, d, result, true);
            return pc + 4;
        }
    }.run;
}

fn highNarrow(comptime subtract: bool, comptime round: bool, comptime upper: bool, comptime N: type) Handler {
    const width = @bitSizeOf(N);
    const W = @Int(.unsigned, 2 * width);
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const d = bits.rd(op.word);
            const vn = m.vreg(bits.rn(op.word));
            const vm = m.vreg(bits.rm(op.word));
            var result: u128 = if (upper) @as(u64, @truncate(m.vreg(d))) else 0;
            inline for (0..64 / width) |e| {
                const a = simd.element(W, vn, e);
                const b = simd.element(W, vm, e);
                var value = if (subtract) a -% b else a +% b;
                if (round) value +%= @as(W, 1) << (width - 1);
                const narrowed: N = @truncate(value >> width);
                result = simd.withElement(N, result, e + (if (upper) 64 / width else 0), narrowed);
            }
            simd.writeVector(m, d, result, upper);
            return pc + 4;
        }
    }.run;
}

fn doubling(comptime kind: Doubling, comptime upper: bool, comptime scalar: bool, comptime N: type) Handler {
    const width = @bitSizeOf(N);
    const E = @Int(.signed, width);
    const X = @Int(.signed, 2 * width);
    const W = @Int(.unsigned, 2 * width);
    const maximum: X = @intCast((@as(W, 1) << (2 * width - 1)) - 1);
    const minimum: X = -maximum - 1;
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const d = bits.rd(op.word);
            const shift = if (upper and !scalar) 64 else 0;
            const vn = m.vreg(bits.rn(op.word)) >> shift;
            const vm = m.vreg(bits.rm(op.word)) >> shift;
            const old = m.vreg(d);
            var result: u128 = 0;
            inline for (0..(if (scalar) 1 else 64 / width)) |e| {
                const a: X = @as(E, @bitCast(simd.element(N, vn, e)));
                const b: X = @as(E, @bitCast(simd.element(N, vm, e)));
                const doubled = @mulWithOverflow(a * b, @as(X, 2));
                // The only overflowing doubled product is min(N) * min(N).
                const product: X = if (doubled[1] != 0) maximum else doubled[0];
                if (doubled[1] != 0) simd.setSaturated(m);
                const value: X = if (kind == .multiply) product else blk: {
                    const accum: X = @bitCast(simd.element(W, old, e));
                    const sum = if (kind == .add) @addWithOverflow(accum, product) else @subWithOverflow(accum, product);
                    if (sum[1] != 0) {
                        simd.setSaturated(m);
                        break :blk if (accum < 0) minimum else maximum;
                    }
                    break :blk sum[0];
                };
                result = simd.withElement(W, result, e, @bitCast(value));
            }
            if (scalar) simd.writeScalar(m, d, @as(W, @truncate(result))) else simd.writeVector(m, d, result, true);
            return pc + 4;
        }
    }.run;
}

fn polynomial(comptime upper: bool, comptime N: type) Handler {
    const width = @bitSizeOf(N);
    const W = @Int(.unsigned, 2 * width);
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            if (clmul and N == u64) {
                simd.writeVector(m, bits.rd(op.word), carrylessQuad(upper, m.vreg(bits.rn(op.word)), m.vreg(bits.rm(op.word))), true);
                return pc + 4;
            }
            const vn = m.vreg(bits.rn(op.word)) >> (if (upper) 64 else 0);
            const vm = m.vreg(bits.rm(op.word)) >> (if (upper) 64 else 0);
            var result: u128 = 0;
            inline for (0..64 / width) |e| {
                const a: W = simd.element(N, vn, e);
                const b = simd.element(N, vm, e);
                var product: W = 0;
                for (0..width) |bit| {
                    const mask = @as(W, 0) -% @as(W, (b >> @intCast(bit)) & 1);
                    product ^= (a << @intCast(bit)) & mask;
                }
                result = simd.withElement(W, result, e, product);
            }
            simd.writeVector(m, bits.rd(op.word), result, true);
            return pc + 4;
        }
    }.run;
}
