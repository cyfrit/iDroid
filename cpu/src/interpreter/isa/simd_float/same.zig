//! Three-same FP, pairwise FP and across-lane FP reductions.
//! Arm ARM (2026-03), FADD/FMLS/FABD/FCMEQ/FACGE/FMAXNMP/FMAXNMV
//! instruction pseudocode and shared FPReduce; arithmetic is in float.zig.
const fp = @import("../../float.zig");
const simd = @import("../../simd.zig");
const Machine = @import("../../machine.zig").Machine;
const Stop = @import("../../machine.zig").Stop;
const Op = @import("../../dispatch.zig").Op;
const Handler = @import("../../dispatch.zig").Handler;

const Kind = enum {
    maxnm, mla, add, mulx, eq, max, recps, minnm, mls, sub, min, rsqrts,
    maxnmp, addp, mul, ge, age, maxp, div, minnmp, abd, gt, agt, minp,
};
const Encoding = struct { kind: Kind, single: u32, half: u32 };
const encodings = [_]Encoding{
    .{ .kind = .maxnm, .single = 0x0e20c400, .half = 0x0e000400 },
    .{ .kind = .mla, .single = 0x0e20cc00, .half = 0x0e000c00 },
    .{ .kind = .add, .single = 0x0e20d400, .half = 0x0e001400 },
    .{ .kind = .mulx, .single = 0x0e20dc00, .half = 0x0e001c00 },
    .{ .kind = .eq, .single = 0x0e20e400, .half = 0x0e002400 },
    .{ .kind = .max, .single = 0x0e20f400, .half = 0x0e003400 },
    .{ .kind = .recps, .single = 0x0e20fc00, .half = 0x0e003c00 },
    .{ .kind = .minnm, .single = 0x0ea0c400, .half = 0x0e800400 },
    .{ .kind = .mls, .single = 0x0ea0cc00, .half = 0x0e800c00 },
    .{ .kind = .sub, .single = 0x0ea0d400, .half = 0x0e801400 },
    .{ .kind = .min, .single = 0x0ea0f400, .half = 0x0e803400 },
    .{ .kind = .rsqrts, .single = 0x0ea0fc00, .half = 0x0e803c00 },
    .{ .kind = .maxnmp, .single = 0x2e20c400, .half = 0x2e000400 },
    .{ .kind = .addp, .single = 0x2e20d400, .half = 0x2e001400 },
    .{ .kind = .mul, .single = 0x2e20dc00, .half = 0x2e001c00 },
    .{ .kind = .ge, .single = 0x2e20e400, .half = 0x2e002400 },
    .{ .kind = .age, .single = 0x2e20ec00, .half = 0x2e002c00 },
    .{ .kind = .maxp, .single = 0x2e20f400, .half = 0x2e003400 },
    .{ .kind = .div, .single = 0x2e20fc00, .half = 0x2e003c00 },
    .{ .kind = .minnmp, .single = 0x2ea0c400, .half = 0x2e800400 },
    .{ .kind = .abd, .single = 0x2ea0d400, .half = 0x2e801400 },
    .{ .kind = .gt, .single = 0x2ea0e400, .half = 0x2e802400 },
    .{ .kind = .agt, .single = 0x2ea0ec00, .half = 0x2e802c00 },
    .{ .kind = .minp, .single = 0x2ea0f400, .half = 0x2e803400 },
};

/// Claims only valid FP three-same, scalar pairwise and across-lane encodings.
pub fn decode(word: u32, address: u64) ?Op {
    _ = address;
    const scalar = word & (1 << 28) != 0;
    const q = word & (1 << 30) != 0;
    const sz = word & (1 << 22) != 0;
    const key = word & 0xafa0fc00;
    inline for (encodings) |entry| {
        if (key == entry.single or (key == entry.half and sz)) {
            if (scalar and (!q or !scalarKind(entry.kind))) return null;
            const half = key == entry.half;
            if (!half and sz and !q and !scalar) return null;
            const run = if (half)
                select(.half, entry.kind, scalar, q)
            else if (sz)
                select(.double, entry.kind, scalar, q)
            else
                select(.single, entry.kind, scalar, q);
            return .{ .run = run, .word = word };
        }
    }
    const pair_key = word & 0xffbffc00;
    inline for (.{
        .{ Kind.addp, @as(u32, 0x7e30d800), @as(u32, 0x5e30d800) },
        .{ Kind.maxp, @as(u32, 0x7e30f800), @as(u32, 0x5e30f800) },
        .{ Kind.minp, @as(u32, 0x7eb0f800), @as(u32, 0x5eb0f800) },
        .{ Kind.maxnmp, @as(u32, 0x7e30c800), @as(u32, 0x5e30c800) },
        .{ Kind.minnmp, @as(u32, 0x7eb0c800), @as(u32, 0x5eb0c800) },
    }) |entry| {
        if (pair_key == entry[1]) return .{ .run = if (sz) scalarPair(.double, entry[0]) else scalarPair(.single, entry[0]), .word = word };
        if (pair_key == entry[2] and !sz) return .{ .run = scalarPair(.half, entry[0]), .word = word };
    }
    const reduce_key = word & 0xbfbffc00;
    inline for (.{
        .{ Kind.maxp, @as(u32, 0x2e30f800), @as(u32, 0x0e30f800) },
        .{ Kind.minp, @as(u32, 0x2eb0f800), @as(u32, 0x0eb0f800) },
        .{ Kind.maxnmp, @as(u32, 0x2e30c800), @as(u32, 0x0e30c800) },
        .{ Kind.minnmp, @as(u32, 0x2eb0c800), @as(u32, 0x0eb0c800) },
    }) |entry| {
        if (reduce_key == entry[1] and !sz and q) return .{ .run = reduction(.single, entry[0], 4), .word = word };
        if (reduce_key == entry[2] and !sz) return .{ .run = if (q) reduction(.half, entry[0], 8) else reduction(.half, entry[0], 4), .word = word };
    }
    return null;
}

fn scalarKind(comptime kind: Kind) bool {
    return switch (kind) {
        .mulx, .eq, .recps, .rsqrts, .ge, .age, .abd, .gt, .agt => true,
        else => false,
    };
}
fn isPair(comptime kind: Kind) bool {
    return switch (kind) { .maxnmp, .addp, .maxp, .minnmp, .minp => true, else => false };
}
fn isCompare(comptime kind: Kind) bool {
    return switch (kind) { .eq, .ge, .age, .gt, .agt => true, else => false };
}
fn select(comptime f: fp.Format, comptime kind: Kind, scalar: bool, q: bool) Handler {
    if (scalar) return if (comptime scalarKind(kind)) same(f, kind, 1, true) else unreachable;
    if (f == .double) return same(f, kind, 2, false);
    const bits = @bitSizeOf(fp.Raw(f));
    return if (q) same(f, kind, 128 / bits, false) else same(f, kind, 64 / bits, false);
}
fn calculate(comptime f: fp.Format, comptime kind: Kind, env: *fp.Env, a: fp.Raw(f), b: fp.Raw(f), acc: fp.Raw(f)) fp.Raw(f) {
    return switch (kind) {
        .maxnm, .maxnmp => env.maxNum(f, a, b),
        .minnm, .minnmp => env.minNum(f, a, b),
        .mla => env.mulAdd(f, acc, a, b),
        .mls => env.mulAdd(f, acc, env.neg(f, a), b),
        .add, .addp => env.add(f, a, b),
        .sub => env.sub(f, a, b),
        .mul => env.mul(f, a, b),
        .mulx => env.mulX(f, a, b),
        .max => env.max(f, a, b),
        .min => env.min(f, a, b),
        .maxp => env.maxNormal(f, a, b),
        .minp => env.minNormal(f, a, b),
        .div => env.div(f, a, b),
        .recps => env.recipStep(f, a, b),
        .rsqrts => env.rsqrtStep(f, a, b),
        .abd => env.abs(f, env.sub(f, a, b)),
        .eq, .ge, .gt, .age, .agt => blk: {
            const absolute = kind == .age or kind == .agt;
            const flags = env.compare(f, if (absolute) env.abs(f, a) else a, if (absolute) env.abs(f, b) else b, kind != .eq);
            const passed = switch (kind) {
                .eq => flags == 0x60000000,
                .ge, .age => flags == 0x60000000 or flags == 0x20000000,
                .gt, .agt => flags == 0x20000000,
                else => unreachable,
            };
            break :blk if (passed) ~@as(fp.Raw(f), 0) else 0;
        },
    };
}
/// Vector operations with a lane-parallel host fast path; every other case,
/// and any lane the fast path rejects, uses the per-lane computation below.
fn laneOp(comptime f: fp.Format, comptime kind: Kind) ?fp.LaneOp {
    if (f != .single and f != .double) return null;
    return switch (kind) {
        .add => .add,
        .sub => .sub,
        .mul => .mul,
        .mla => .mul_add,
        else => null,
    };
}
fn same(comptime f: fp.Format, comptime kind: Kind, comptime elements: usize, comptime scalar: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const d: u5 = @truncate(op.word);
            const n: u5 = @truncate(op.word >> 5);
            const r: u5 = @truncate(op.word >> 16);
            const a = m.vreg(n);
            const b = m.vreg(r);
            const old = m.vreg(d);
            var env = fp.Env.init(m.regs.fpcr);
            if (comptime !scalar and laneOp(f, kind) != null) {
                const V = @Vector(elements, fp.Raw(f));
                const Packed = @Int(.unsigned, elements * @bitSizeOf(fp.Raw(f)));
                const lanes = struct {
                    fn of(value: u128) V { return @bitCast(@as(Packed, @truncate(value))); }
                }.of;
                if (fp.lanes(&env, f, elements, comptime laneOp(f, kind).?, lanes(a), lanes(b), lanes(old))) |vector| {
                    m.setVreg(d, @as(Packed, @bitCast(vector)));
                    env.commit(m);
                    return pc +% 4;
                }
            }
            var result: u128 = if (scalar and env.nep()) (if (isCompare(kind)) b else a) else 0;
            for (0..elements) |e| {
                const source = if (comptime isPair(kind)) (if (e < elements / 2) a else b) else a;
                const index = if (comptime isPair(kind)) (e % (elements / 2)) * 2 else e;
                const left = simd.element(fp.Raw(f), source, index);
                const right = simd.element(fp.Raw(f), if (comptime isPair(kind)) source else b, if (comptime isPair(kind)) index + 1 else e);
                const value = calculate(f, kind, &env, left, right, simd.element(fp.Raw(f), old, e));
                result = simd.withElement(fp.Raw(f), result, e, value);
            }
            m.setVreg(d, result);
            env.commit(m);
            return pc +% 4;
        }
    }.run;
}
fn scalarPair(comptime f: fp.Format, comptime kind: Kind) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const source = m.vreg(@truncate(op.word >> 5));
            var env = fp.Env.init(m.regs.fpcr);
            const value = calculate(f, kind, &env, simd.element(fp.Raw(f), source, 0), simd.element(fp.Raw(f), source, 1), 0);
            simd.writeScalar(m, @truncate(op.word), value);
            env.commit(m);
            return pc +% 4;
        }
    }.run;
}
fn reduce(comptime f: fp.Format, comptime kind: Kind, comptime elements: usize, env: *fp.Env, source: u128, index: usize) fp.Raw(f) {
    if (elements == 1) return simd.element(fp.Raw(f), source, index);
    const hi = reduce(f, kind, elements / 2, env, source, index + elements / 2);
    const lo = reduce(f, kind, elements / 2, env, source, index);
    return calculate(f, kind, env, lo, hi, 0);
}
fn reduction(comptime f: fp.Format, comptime kind: Kind, comptime elements: usize) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            var env = fp.Env.init(m.regs.fpcr);
            const value = reduce(f, kind, elements, &env, m.vreg(@truncate(op.word >> 5)), 0);
            simd.writeScalar(m, @truncate(op.word), value);
            env.commit(m);
            return pc +% 4;
        }
    }.run;
}
