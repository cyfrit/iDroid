//! Advanced SIMD two-register FP miscellaneous and immediate fixed conversions.
//! Arm ARM instruction pseudocode (2026-03): frint*_advsimd, fcvt*_advsimd,
//! scvtf/ucvtf_advsimd_{int,fix}, fcm*_advsimd[_zero], fabs/fneg/fsqrt,
//! frecpe/frsqrte/frecpx, fcvtl/fcvtn/fcvtxn and bfcvtn_advsimd:
//! https://www.scs.stanford.edu/~zyedidia/arm64/fpsimdindex.html .
//! Scalar FP one-source encodings belong to fp_scalar; this module owns the
//! scalar AdvSIMD encodings. Each instruction shares one FP environment across
//! all lanes. Scalar conversions/estimates merge Vd under NEP; comparisons clear.
const machine = @import("../../machine.zig");
const Machine = machine.Machine;
const Stop = machine.Stop;
const dispatch = @import("../../dispatch.zig");
const Op = dispatch.Op;
const Handler = dispatch.Handler;
const bits = @import("../../bits.zig");
const simd = @import("../../simd.zig");
const fp = @import("../../float.zig");

const Kind = enum {
    rn, rm, rp, rz, ra, rx, ri, r32z, r32x, r64z, r64x,
    ns, nu, ms, mu, ps, pu, zs, zu, as, au, scvtf, ucvtf,
    gt, eq, lt, ge, le, abs, neg, sqrt, recip, rsqrt, recpx,
};
const Entry = struct { key: u32, kind: Kind, scalar: bool = true, half: bool = true };
const entries = [_]Entry{
    .{ .key = 0x0e218800, .kind = .rn, .scalar = false },
    .{ .key = 0x0e219800, .kind = .rm, .scalar = false },
    .{ .key = 0x0ea18800, .kind = .rp, .scalar = false },
    .{ .key = 0x0ea19800, .kind = .rz, .scalar = false },
    .{ .key = 0x2e218800, .kind = .ra, .scalar = false },
    .{ .key = 0x2e219800, .kind = .rx, .scalar = false },
    .{ .key = 0x2ea19800, .kind = .ri, .scalar = false },
    .{ .key = 0x0e21e800, .kind = .r32z, .scalar = false, .half = false },
    .{ .key = 0x2e21e800, .kind = .r32x, .scalar = false, .half = false },
    .{ .key = 0x0e21f800, .kind = .r64z, .scalar = false, .half = false },
    .{ .key = 0x2e21f800, .kind = .r64x, .scalar = false, .half = false },
    .{ .key = 0x0e21a800, .kind = .ns }, .{ .key = 0x2e21a800, .kind = .nu },
    .{ .key = 0x0e21b800, .kind = .ms }, .{ .key = 0x2e21b800, .kind = .mu },
    .{ .key = 0x0ea1a800, .kind = .ps }, .{ .key = 0x2ea1a800, .kind = .pu },
    .{ .key = 0x0ea1b800, .kind = .zs }, .{ .key = 0x2ea1b800, .kind = .zu },
    .{ .key = 0x0e21c800, .kind = .as }, .{ .key = 0x2e21c800, .kind = .au },
    .{ .key = 0x0e21d800, .kind = .scvtf }, .{ .key = 0x2e21d800, .kind = .ucvtf },
    .{ .key = 0x0ea0c800, .kind = .gt }, .{ .key = 0x0ea0d800, .kind = .eq },
    .{ .key = 0x0ea0e800, .kind = .lt }, .{ .key = 0x2ea0c800, .kind = .ge },
    .{ .key = 0x2ea0d800, .kind = .le },
    .{ .key = 0x0ea0f800, .kind = .abs, .scalar = false },
    .{ .key = 0x2ea0f800, .kind = .neg, .scalar = false },
    .{ .key = 0x2ea1f800, .kind = .sqrt, .scalar = false },
    .{ .key = 0x0ea1d800, .kind = .recip }, .{ .key = 0x2ea1d800, .kind = .rsqrt },
    .{ .key = 0x0ea1f800, .kind = .recpx },
};

/// Decodes floating miscellaneous, precision-changing and fixed-point forms.
pub fn decode(word: u32, _: u64) ?Op {
    const q = word & (1 << 30) != 0;
    const scalar = word & (1 << 28) != 0;
    if (scalar and !q) return null;
    // Precision-changing forms encode the source/destination format directly;
    // their Q bit selects a 64-bit register part rather than the vector width.
    const conversion = word & 0xbffffc00;
    const converted: ?Handler = switch (conversion) {
        0x0e217800 => conversionHandler(.long, .single, .half, q),
        0x0e617800 => conversionHandler(.long, .double, .single, q),
        0x0e216800 => conversionHandler(.narrow, .half, .single, q),
        0x0e616800 => conversionHandler(.narrow, .single, .double, q),
        0x2e616800 => conversionHandler(.odd, .single, .double, q),
        0x0ea16800 => conversionHandler(.bfloat, .bfloat, .single, q),
        0x3e616800 => if (q) conversionHandler(.scalar_odd, .single, .double, false) else null,
        else => null,
    };
    if (converted) |run| return .{ .run = run, .word = word };

    if (word & 0x8f800400 == 0x0f000400) {
        const immh: u4 = @truncate(word >> 19);
        if (immh < 2) return null;
        const format: fp.Format = if (immh >= 8) .double else if (immh >= 4) .single else .half;
        if (!scalar and !q and format == .double) return null;
        const kind: Kind = switch (word & 0x2000f800) {
            0x0000e000 => .scvtf, 0x2000e000 => .ucvtf,
            0x0000f800 => .zs, 0x2000f800 => .zu,
            else => return null,
        };
        const width: u32 = switch (format) { .half => 16, .single => 32, .double => 64, .bfloat => unreachable };
        return .{ .run = selectHandler(kind, format, scalar, q), .word = word, .imm = 2 * width - ((word >> 16) & 127) };
    }

    const half = word & 0x00580000 == 0x00580000;
    if (!half and word & 0x00180000 != 0) return null;
    const format: fp.Format = if (half) .half else if (word & (1 << 22) != 0) .double else .single;
    if (!scalar and !q and format == .double) return null;
    const key = (word & ~@as(u32, 0x504003ff)) & (if (half) ~@as(u32, 0x00180000) else ~@as(u32, 0));
    inline for (entries) |entry| {
        if (key == entry.key) {
            if (scalar and !entry.scalar) return null;
            if (half and !entry.half) return null;
            if (entry.kind == .recpx and !scalar) return null;
            return .{ .run = selectHandler(entry.kind, format, scalar, q), .word = word };
        }
    }
    return null;
}

fn selectHandler(kind: Kind, format: fp.Format, scalar: bool, q: bool) Handler {
    return switch (kind) { inline else => |k| switch (format) {
        .bfloat => unreachable,
        inline else => |f| switch (scalar) { inline else => |s| switch (q) { inline else => |wide| execute(k, f, s, wide) } },
    } };
}
fn rounding(comptime kind: Kind, env: *const fp.Env) fp.Rounding {
    return switch (kind) {
        .rn, .ns, .nu => .nearest_even,
        .rm, .ms, .mu => .minus_inf,
        .rp, .ps, .pu => .plus_inf,
        .rz, .zs, .zu, .r32z, .r64z => .zero,
        .ra, .as, .au => .ties_away,
        else => env.rounding,
    };
}
fn execute(comptime kind: Kind, comptime f: fp.Format, comptime scalar: bool, comptime q: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const T = fp.Raw(f);
            const width = @bitSizeOf(T);
            const d = bits.rd(op.word);
            const source = m.vreg(bits.rn(op.word));
            var env = fp.Env.init(m.regs.fpcr);
            const comparison = kind == .gt or kind == .eq or kind == .lt or kind == .ge or kind == .le;
            var result: u128 = if (scalar and !comparison and env.nep()) m.vreg(d) else 0;
            const count = if (scalar) 1 else (if (q) @as(usize, 128) else 64) / width;
            inline for (0..count) |e| {
                const a = simd.element(T, source, e);
                const value: T = switch (kind) {
                    .rn, .rm, .rp, .rz, .ra, .rx, .ri => env.roundInt(f, a, rounding(kind, &env), kind == .rx),
                    .r32z, .r32x => env.roundIntN(f, a, rounding(kind, &env), 32),
                    .r64z, .r64x => env.roundIntN(f, a, rounding(kind, &env), 64),
                    .ns, .nu, .ms, .mu, .ps, .pu, .zs, .zu, .as, .au => @truncate(env.toFixed(f, a, width, kind == .nu or kind == .mu or kind == .pu or kind == .zu or kind == .au, @intCast(op.imm), rounding(kind, &env))),
                    .scvtf, .ucvtf => env.fromFixed(f, a, width, kind == .ucvtf, @intCast(op.imm)),
                    .gt, .eq, .lt, .ge, .le => comparisonResult(kind, f, &env, a),
                    .abs => env.abs(f, a), .neg => env.neg(f, a), .sqrt => env.sqrt(f, a),
                    .recip => env.recipEstimate(f, a), .rsqrt => env.rsqrtEstimate(f, a), .recpx => env.recpX(f, a),
                };
                result = simd.withElement(T, result, e, value);
            }
            m.setVreg(d, result);
            env.commit(m);
            return pc + 4;
        }
    }.run;
}
fn comparisonResult(comptime kind: Kind, comptime f: fp.Format, env: *fp.Env, a: fp.Raw(f)) fp.Raw(f) {
    const flags = if (kind == .lt or kind == .le) env.compare(f, 0, a, true) else env.compare(f, a, 0, kind != .eq);
    const pass = switch (kind) {
        .eq => flags & 0x40000000 != 0,
        .gt, .lt => flags == 0x20000000,
        .ge, .le => flags & 0x20000000 != 0 and flags & 0x10000000 == 0,
        else => unreachable,
    };
    return if (pass) ~@as(fp.Raw(f), 0) else 0;
}

const Conversion = enum { long, narrow, odd, scalar_odd, bfloat };
fn conversionHandler(comptime kind: Conversion, comptime dst: fp.Format, comptime src: fp.Format, q: bool) Handler {
    return switch (q) { inline else => |part| struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const D = fp.Raw(dst);
            const S = fp.Raw(src);
            const d = bits.rd(op.word);
            const source = m.vreg(bits.rn(op.word));
            const operand = if (kind == .long and part) source >> 64 else source;
            var env = fp.Env.init(m.regs.fpcr);
            var result: u128 = if (kind == .scalar_odd and env.nep()) m.vreg(d) else 0;
            const count = if (kind == .scalar_odd) 1 else if (kind == .long) 64 / @bitSizeOf(S) else 64 / @bitSizeOf(D);
            inline for (0..count) |e| {
                const a = simd.element(S, operand, e);
                const value = if (kind == .odd or kind == .scalar_odd) env.convertOdd(dst, src, a) else env.convert(dst, src, a);
                result = simd.withElement(D, result, e, value);
            }
            if (part and kind != .long) result = @as(u64, @truncate(m.vreg(d))) | (result << 64);
            m.setVreg(d, result);
            env.commit(m);
            return pc + 4;
        }
    }.run };
}
