//! Scalar A64 FP data processing, comparisons and general/fixed conversions.
//! Encodings and merge sources follow Arm ARM A64 instruction pseudocode:
//! https://www.scs.stanford.edu/~zyedidia/arm64/ (2026-03 release).
//! FMOV general/immediate belongs to simd_transfer; AdvSIMD scalar belongs
//! to simd_float. Every computational operation uses the shared FP Env.
const machine = @import("../machine.zig");
const Machine = machine.Machine;
const Stop = machine.Stop;
const dispatch = @import("../dispatch.zig");
const Op = dispatch.Op;
const Handler = dispatch.Handler;
const bits = @import("../bits.zig");
const fp = @import("../float.zig");
const Format = fp.Format;
const Rounding = fp.Rounding;

/// Decodes the scalar FP classes, excluding general/immediate moves.
pub fn decode(word: u32, _: u64) ?Op {
    if (word & 0x5e000000 != 0x1e000000) return null;
    const f: Format = switch (bits.field(word, 22, 2)) {
        0 => .single,
        1 => .double,
        3 => .half,
        else => return null,
    };
    return switch (f) {
        inline .half, .single, .double => |format| decodeFormat(format, word),
        .bfloat => unreachable,
    };
}

fn decodeFormat(comptime f: Format, word: u32) ?Op {
    var handler: Handler = undefined;
    var aux: u32 = 0;
    if (word & 0xff000000 == 0x1f000000) {
        const negate_addend = word & (1 << 21) != 0;
        const negate_left = negate_addend != (word & (1 << 15) != 0);
        handler = switch (negate_addend) {
            inline else => |a| switch (negate_left) {
                inline else => |n| fused(f, a, n),
            },
        };
    } else if (word & 0xff207c00 == 0x1e204000) {
        const opcode = bits.field(word, 15, 6);
        handler = switch (opcode) {
            0...3, 8...12, 14...15 => |o| switch (o) {
                inline else => |operation| unary(f, operation),
            },
            4, 5, 7 => |o| blk: {
                const dst: Format = switch (o) { 4 => .single, 5 => .double, 7 => .half, else => unreachable };
                if (dst == f) return null;
                break :blk switch (dst) {
                    inline .half, .single, .double => |d| convert(d, f),
                    .bfloat => unreachable,
                };
            },
            6 => if (f == .double) convert(.bfloat, .single) else return null,
            16...19 => |o| if (f == .half) return null else switch (o) {
                inline else => |operation| unary(f, operation),
            },
            else => return null,
        };
    } else if (word & 0xff200c00 == 0x1e200800) {
        handler = switch (bits.field(word, 12, 4)) {
            0...8 => |o| switch (o) { inline else => |operation| binary(f, operation) },
            else => return null,
        };
    } else if (word & 0xff20fc07 == 0x1e202000) {
        // Rm is architecturally ignored for the compare-with-zero form.
        const signal = word & 16 != 0;
        const zero = word & 8 != 0;
        handler = switch (signal) {
            inline else => |s| switch (zero) { inline else => |z| compare(f, s, z, false) },
        };
    } else if (word & 0xff200c00 == 0x1e200400) {
        handler = if (word & 16 != 0) compare(f, true, false, true) else compare(f, false, false, true);
        aux = bits.field(word, 12, 4) | @as(u32, bits.field(word, 0, 4)) << 4;
    } else if (word & 0xff200c00 == 0x1e200c00) {
        handler = select(f);
        aux = bits.field(word, 12, 4);
    } else if (word & 0x7f000000 == 0x1e000000) {
        if (word & 0xfffffc00 == 0x1e7e0000) {
            return .{ .run = javascript, .word = word };
        }
        const fixed = word & (1 << 21) == 0;
        if (!fixed and word & 0xfc00 != 0) return null;
        const wide = word & (1 << 31) != 0;
        const opcode = bits.field(word, 16, 3);
        const rmode = bits.field(word, 19, 2);
        const from_integer = opcode == 2 or opcode == 3;
        const unsigned = opcode & 1 != 0;
        const mode: Rounding = switch (rmode) { 0 => .nearest_even, 1 => .plus_inf, 2 => .minus_inf, 3 => .zero };
        if (fixed) {
            if (from_integer) {
                if (rmode != 0) return null;
            } else if (opcode > 1 or rmode != 3) return null;
            const scale = bits.field(word, 10, 6);
            if (!wide and scale < 32) return null;
            aux = 64 - @as(u32, scale);
        } else if (from_integer) {
            if (rmode != 0) return null;
        } else if (opcode == 4 or opcode == 5) {
            if (rmode != 0) return null;
        } else if (opcode > 1) return null;
        const rounding: Rounding = if (!fixed and opcode & 4 != 0) .ties_away else mode;
        handler = switch (wide) {
            inline else => |w| switch (from_integer) {
                inline else => |from| switch (unsigned) {
                    inline else => |u| switch (rounding) {
                        inline else => |r| integer(f, if (w) 64 else 32, from, u, r),
                    },
                },
            },
        };
    } else return null;
    return .{ .run = handler, .word = word, .aux = aux };
}

fn read(comptime f: Format, m: *const Machine, n: u5) fp.Raw(f) {
    return @truncate(m.vreg(n));
}

fn write(comptime f: Format, m: *Machine, d: u5, source: u5, value: fp.Raw(f), merge: bool) void {
    const mask: u128 = ~@as(fp.Raw(f), 0);
    m.setVreg(d, (if (merge) m.vreg(source) & ~mask else 0) | @as(u128, value));
}

fn unary(comptime f: Format, comptime opcode: u6) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            var env = fp.Env.init(m.regs.fpcr);
            const operand = read(f, m, bits.rn(op.word));
            const result = switch (opcode) {
                0 => operand,
                1 => env.abs(f, operand),
                2 => env.neg(f, operand),
                3 => env.sqrt(f, operand),
                8 => env.roundInt(f, operand, .nearest_even, false),
                9 => env.roundInt(f, operand, .plus_inf, false),
                10 => env.roundInt(f, operand, .minus_inf, false),
                11 => env.roundInt(f, operand, .zero, false),
                12 => env.roundInt(f, operand, .ties_away, false),
                14 => env.roundInt(f, operand, env.rounding, true),
                15 => env.roundInt(f, operand, env.rounding, false),
                16...19 => env.roundIntN(f, operand, if (opcode & 1 == 0) .zero else env.rounding, if (opcode & 2 == 0) 32 else 64),
                else => unreachable,
            };
            const d = bits.rd(op.word);
            write(f, m, d, d, result, opcode != 0 and env.nep());
            env.commit(m);
            return pc + 4;
        }
    }.run;
}

fn convert(comptime dst: Format, comptime src: Format) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            var env = fp.Env.init(m.regs.fpcr);
            const result = env.convert(dst, src, read(src, m, bits.rn(op.word)));
            const d = bits.rd(op.word);
            write(dst, m, d, d, result, env.nep());
            env.commit(m);
            return pc + 4;
        }
    }.run;
}

fn binary(comptime f: Format, comptime opcode: u4) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            var env = fp.Env.init(m.regs.fpcr);
            const n = bits.rn(op.word);
            const a = read(f, m, n);
            const b = read(f, m, bits.rm(op.word));
            const result = switch (opcode) {
                0 => env.mul(f, a, b),
                1 => env.div(f, a, b),
                2 => env.add(f, a, b),
                3 => env.sub(f, a, b),
                4 => env.max(f, a, b),
                5 => env.min(f, a, b),
                6 => env.maxNum(f, a, b),
                7 => env.minNum(f, a, b),
                8 => env.neg(f, env.mul(f, a, b)),
                else => unreachable,
            };
            write(f, m, bits.rd(op.word), n, result, env.nep());
            env.commit(m);
            return pc + 4;
        }
    }.run;
}

fn fused(comptime f: Format, comptime negate_addend: bool, comptime negate_left: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            var env = fp.Env.init(m.regs.fpcr);
            const a: u5 = bits.field(op.word, 10, 5);
            const addend = read(f, m, a);
            const left = read(f, m, bits.rn(op.word));
            const result = env.mulAdd(f, if (negate_addend) env.neg(f, addend) else addend, if (negate_left) env.neg(f, left) else left, read(f, m, bits.rm(op.word)));
            write(f, m, bits.rd(op.word), a, result, env.nep());
            env.commit(m);
            return pc + 4;
        }
    }.run;
}

fn compare(comptime f: Format, comptime signal: bool, comptime zero: bool, comptime conditional: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            var env = fp.Env.init(m.regs.fpcr);
            m.regs.nzcv = if (!conditional or m.conditionHolds(@truncate(op.aux)))
                env.compare(f, read(f, m, bits.rn(op.word)), if (zero) 0 else read(f, m, bits.rm(op.word)), signal)
            else (op.aux >> 4) << 28;
            env.commit(m);
            return pc + 4;
        }
    }.run;
}

fn select(comptime f: Format) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const n = if (m.conditionHolds(@truncate(op.aux))) bits.rn(op.word) else bits.rm(op.word);
            m.setVreg(bits.rd(op.word), read(f, m, n));
            return pc + 4;
        }
    }.run;
}

fn integer(comptime f: Format, comptime width: u7, comptime from: bool, comptime unsigned: bool, comptime mode: Rounding) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            var env = fp.Env.init(m.regs.fpcr);
            const d = bits.rd(op.word);
            const n = bits.rn(op.word);
            if (from) {
                const result = env.fromFixed(f, m.x(n), width, unsigned, @intCast(op.aux));
                write(f, m, d, d, result, env.nep());
            } else {
                const result = env.toFixed(f, read(f, m, n), width, unsigned, @intCast(op.aux), mode);
                if (width == 64) m.setX(d, result) else m.setW(d, @truncate(result));
            }
            env.commit(m);
            return pc + 4;
        }
    }.run;
}

fn javascript(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
    var env = fp.Env.init(m.regs.fpcr);
    const result = env.toFixedJSResult(.double, read(.double, m, bits.rn(op.word)));
    m.setW(bits.rd(op.word), result.value);
    m.regs.nzcv = @as(u32, @intFromBool(result.exact)) << 30;
    env.commit(m);
    return pc + 4;
}
