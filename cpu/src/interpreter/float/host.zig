//! Strict hardware shortcuts for the ordinary binary32/binary64 case.
//! Every rejected case returns to the deterministic integer implementation.
const std = @import("std");
const builtin = @import("builtin");
const fp = @import("../float.zig");

fn Float(comptime f: fp.Format) type { return if (f == .single) f32 else f64; }
fn supported(comptime f: fp.Format) bool {
    return (f == .single or f == .double) and switch (builtin.cpu.arch) {
        .x86_64 => std.Target.x86.featureSetHas(builtin.cpu.features, .sse2),
        .aarch64 => std.Target.aarch64.featureSetHas(builtin.cpu.features, .neon),
        else => false,
    };
}
const has_fma = switch (builtin.cpu.arch) {
    .x86_64 => std.Target.x86.featureSetHas(builtin.cpu.features, .fma),
    .aarch64 => std.Target.aarch64.featureSetHas(builtin.cpu.features, .neon),
    else => false,
};

// Strict Zig operations require the host's RNE environment. Inspect it rather
// than changing caller state: libm/oracle callers can leave directed rounding,
// flush modes or enabled traps behind. Exception status bits are immaterial.
fn ready(env: *const fp.Env) bool {
    if (env.rounding != .nearest_even or env.fpcr & ((1 << 24) | (1 << 25) | 3) != 0) return false;
    return controlReady();
}
/// Host FP control is round-to-nearest-even, no flush modes, all traps masked.
pub fn controlReady() bool {
    return switch (builtin.cpu.arch) {
        .x86_64 => blk: {
            var control: u32 = undefined;
            asm volatile ("stmxcsr %[value]" : [value] "=m" (control));
            break :blk control & 0xffc0 == 0x1f80;
        },
        .aarch64 => blk: {
            const control = asm volatile ("mrs %[value], fpcr" : [value] "=r" (-> u64));
            // Exclude rounding, FZ/FIZ/AH/DN and all exception enables.
            break :blk control & 0x7c09f03 == 0;
        },
        else => false,
    };
}
fn exponent(comptime f: fp.Format, raw: fp.Raw(f)) i32 {
    return @intCast((raw & fp.infinity(f, false)) >> fp.fractionBits(f));
}
fn ordinary(comptime f: fp.Format, raw: fp.Raw(f)) bool {
    const magnitude = raw & ~fp.signMask(f);
    return magnitude == 0 or (exponent(f, raw) != 0 and magnitude < fp.infinity(f, false));
}
fn normal(comptime f: fp.Format, raw: fp.Raw(f)) bool {
    return exponent(f, raw) != 0 and raw & ~fp.signMask(f) < fp.infinity(f, false);
}
// A product of two p-bit significands has at most 2p bits. Requiring this
// exponent bound means a nonzero FMA residual cannot underflow to zero, even
// if the host were to round that residual. This also covers q*b-a and q*q-a.
fn residualSafe(comptime f: fp.Format, raw: fp.Raw(f)) bool {
    return exponent(f, raw) > 2 * (fp.fractionBits(f) + 1);
}
fn finish(env: *fp.Env, comptime f: fp.Format, value: Float(f), inexact: bool) fp.Raw(f) {
    if (inexact) env.flags |= 16;
    return @bitCast(value);
}
// Magnitude-ordered FastTwoSum: |large| >= |small| makes s-large safe from
// overflow and small-(s-large) the exact rounding error (including gradual
// underflow). Strict mode prevents reassociation and implicit contraction.
fn sumError(comptime F: type, a: F, b: F, s: F) F {
    @setFloatMode(.strict);
    const a_large = @abs(a) >= @abs(b);
    const large = if (a_large) a else b;
    const small = if (a_large) b else a;
    return small - (s - large);
}

pub fn addSub(env: *fp.Env, comptime f: fp.Format, left: fp.Raw(f), right: fp.Raw(f), comptime subtract: bool) ?fp.Raw(f) {
    @setFloatMode(.strict);
    if (comptime !supported(f)) return null;
    if (!ordinary(f, left) or !ordinary(f, right) or !ready(env)) return null;
    const a: Float(f) = @bitCast(left);
    const b: Float(f) = @bitCast(if (subtract) right ^ fp.signMask(f) else right);
    const result = a + b;
    const raw: fp.Raw(f) = @bitCast(result);
    // A zero sum of normal/zero operands is exact cancellation; nonzero tiny
    // results and the minimum-normal boundary retain software tininess rules.
    if (!ordinary(f, raw) or (exponent(f, raw) == 1)) return null;
    return finish(env, f, result, sumError(Float(f), a, b, result) != 0);
}

pub fn mul(env: *fp.Env, comptime f: fp.Format, left: fp.Raw(f), right: fp.Raw(f)) ?fp.Raw(f) {
    @setFloatMode(.strict);
    if (comptime !supported(f) or !has_fma) return null;
    if (!ordinary(f, left) or !ordinary(f, right) or !ready(env)) return null;
    const a: Float(f) = @bitCast(left);
    const b: Float(f) = @bitCast(right);
    const result = a * b;
    const raw: fp.Raw(f) = @bitCast(result);
    if (!normal(f, raw) or !residualSafe(f, raw)) return null;
    return finish(env, f, result, @mulAdd(Float(f), a, b, -result) != 0);
}

pub fn div(env: *fp.Env, comptime f: fp.Format, left: fp.Raw(f), right: fp.Raw(f)) ?fp.Raw(f) {
    @setFloatMode(.strict);
    if (comptime !supported(f) or !has_fma) return null;
    if (!ordinary(f, left) or !normal(f, right) or !residualSafe(f, left) or !ready(env)) return null;
    const a: Float(f) = @bitCast(left);
    const b: Float(f) = @bitCast(right);
    const result = a / b;
    const raw: fp.Raw(f) = @bitCast(result);
    if (!normal(f, raw) or exponent(f, raw) == 1) return null;
    // q equals a/b exactly iff the fused q*b-a residual is zero.
    return finish(env, f, result, @mulAdd(Float(f), result, b, -a) != 0);
}

pub fn sqrt(env: *fp.Env, comptime f: fp.Format, raw: fp.Raw(f)) ?fp.Raw(f) {
    @setFloatMode(.strict);
    if (comptime !supported(f) or !has_fma) return null;
    if (!normal(f, raw) or raw & fp.signMask(f) != 0 or !residualSafe(f, raw) or !ready(env)) return null;
    const a: Float(f) = @bitCast(raw);
    const result = @sqrt(a);
    // Positive normal inputs have normal roots; the residual bound excludes
    // any false zero when testing whether the rounded root squares exactly.
    return finish(env, f, result, @mulAdd(Float(f), result, result, -a) != 0);
}

pub fn mulAdd(env: *fp.Env, comptime f: fp.Format, addend: fp.Raw(f), left: fp.Raw(f), right: fp.Raw(f)) ?fp.Raw(f) {
    @setFloatMode(.strict);
    if (comptime !supported(f) or !has_fma) return null;
    if (!ordinary(f, addend) or !ordinary(f, left) or !ordinary(f, right) or !ready(env)) return null;
    const a: Float(f) = @bitCast(addend);
    const b: Float(f) = @bitCast(left);
    const c: Float(f) = @bitCast(right);
    const product = b * c;
    const product_raw: fp.Raw(f) = @bitCast(product);
    if (!normal(f, product_raw) or !residualSafe(f, product_raw)) return null;
    // Only exact products enter this path: TwoSum then measures the complete
    // fused operation's error. Inexact products keep the software fused path.
    if (@mulAdd(Float(f), b, c, -product) != 0) return null;
    const result = @mulAdd(Float(f), b, c, a);
    const raw: fp.Raw(f) = @bitCast(result);
    if (!ordinary(f, raw) or exponent(f, raw) == 1) return null;
    return finish(env, f, result, sumError(Float(f), a, product, result) != 0);
}

pub fn compare(env: *fp.Env, comptime f: fp.Format, left: fp.Raw(f), right: fp.Raw(f)) ?u32 {
    @setFloatMode(.strict);
    if (comptime !supported(f)) return null;
    if (!ordinary(f, left) or !ordinary(f, right) or !ready(env)) return null;
    const a: Float(f) = @bitCast(left);
    const b: Float(f) = @bitCast(right);
    return if (a == b) 0x60000000 else if (a < b) 0x80000000 else 0x20000000;
}

pub fn extrema(env: *fp.Env, comptime f: fp.Format, left: fp.Raw(f), right: fp.Raw(f), comptime maximum: bool) ?fp.Raw(f) {
    const cmp = compare(env, f, left, right) orelse return null;
    if (left & ~fp.signMask(f) == 0 and right & ~fp.signMask(f) == 0) {
        return if (maximum) left & right else left | right;
    }
    return if (if (maximum) cmp == 0x20000000 else cmp == 0x80000000) left else right;
}

pub fn fromFixed(env: *fp.Env, comptime f: fp.Format, sign: bool, mag: u64, fbits: u7) ?fp.Raw(f) {
    @setFloatMode(.strict);
    if (comptime !supported(f)) return null;
    if (!ready(env)) return null;
    if (mag == 0) return fp.zero(f, sign);
    const value: Float(f) = @floatFromInt(mag);
    const raw: fp.Raw(f) = @bitCast(value);
    const exp = exponent(f, raw) - @as(i32, fbits);
    if (exp <= 1) return null;
    // Scaling by 2^-fbits changes only the exponent of a normal result, so it
    // cannot introduce a second rounding. Integer trailing zeros give IXC.
    const significant = 64 - @as(u8, @intCast(@clz(mag))) - @as(u8, @intCast(@ctz(mag)));
    if (significant > fp.fractionBits(f) + 1) env.flags |= 16;
    return fp.zero(f, sign) | (raw & ~fp.infinity(f, false)) | (@as(fp.Raw(f), @intCast(exp)) << fp.fractionBits(f));
}

pub fn toFixed(env: *fp.Env, comptime f: fp.Format, raw: fp.Raw(f), comptime bits: u7, unsigned: bool, fbits: u7, mode: fp.Rounding) ?u64 {
    @setFloatMode(.strict);
    if (comptime !supported(f)) return null;
    if (mode != .zero or !ordinary(f, raw) or !ready(env)) return null;
    if (raw & ~fp.signMask(f) == 0) return 0;
    const sign = raw & fp.signMask(f) != 0;
    const exp = exponent(f, raw) + @as(i32, fbits);
    // Stay strictly inside the conversion range; saturated boundary cases
    // retain the software IOC behavior. Power-of-two scaling is exact.
    const limit = fp.bias(f) + @as(i32, bits) - @as(i32, @intFromBool(!unsigned));
    if (exp >= limit or (unsigned and sign)) return null;
    const scaled_raw = (raw & ~(fp.infinity(f, false) | fp.signMask(f))) | (@as(fp.Raw(f), @intCast(exp)) << fp.fractionBits(f));
    const scaled: Float(f) = @bitCast(scaled_raw);
    const value: u64 = @intFromFloat(scaled);
    if (@as(Float(f), @floatFromInt(value)) != scaled) env.flags |= 16;
    const result = if (sign) 0 -% value else value;
    return if (bits == 64) result else result & ((@as(u64, 1) << bits) - 1);
}

pub const LaneOp = enum { add, sub, mul, mul_add };

/// Whether `lanes` can accept any input for this format and operation.
pub fn lanesAvailable(comptime f: fp.Format, comptime op: LaneOp) bool {
    return supported(f) and (op == .add or op == .sub or has_fma);
}

/// Lane-parallel form of addSub/mul/mulAdd: succeeds only when every lane
/// meets exactly the corresponding scalar fast-path conditions, so each lane
/// equals the software result; IXC is the OR of the per-lane exactness tests.
/// `acc` is the fused addend. Returns null to make the caller use lanes.
pub fn lanes(env: *fp.Env, comptime f: fp.Format, comptime n: usize, comptime op: LaneOp, left: @Vector(n, fp.Raw(f)), right: @Vector(n, fp.Raw(f)), acc: @Vector(n, fp.Raw(f))) ?@Vector(n, fp.Raw(f)) {
    @setFloatMode(.strict);
    if (comptime !lanesAvailable(f, op)) return null;
    const R = @Vector(n, fp.Raw(f));
    const F = @Vector(n, Float(f));
    const sign: R = comptime @splat(fp.signMask(f));
    const Lane = struct {
        const infinity: R = @splat(fp.infinity(f, false));
        const zero: R = @splat(0);
        const sign_bits: R = @splat(fp.signMask(f));
        fn finite(raw: R, comptime minimum_exponent: u16, comptime allow_zero: bool) @Vector(n, bool) {
            const magnitude = raw & ~sign_bits;
            const lower: R = @splat(@as(fp.Raw(f), minimum_exponent) << fp.fractionBits(f));
            // IEEE magnitude encodings are ordered. One unsigned range check
            // rejects small exponents, infinities and NaNs together; wrapping
            // subtraction also rejects values below the lower bound.
            const in_range = (magnitude -% lower) < (infinity - lower);
            return if (allow_zero) (magnitude == zero) | in_range else in_range;
        }
        fn sumError(a: F, b: F, s: F) F {
            @setFloatMode(.strict);
            const a_large = @abs(a) >= @abs(b);
            const large = @select(Float(f), a_large, a, b);
            const small = @select(Float(f), a_large, b, a);
            return small - (s - large);
        }
    };
    const all = struct {
        fn of(mask: @Vector(n, bool)) bool { return @reduce(.And, mask); }
    }.of;
    const zeros: F = @splat(0);
    switch (op) {
        .add, .sub => {
            if (!all(Lane.finite(left, 1, true) & Lane.finite(right, 1, true)) or !ready(env)) return null;
            const a: F = @bitCast(left);
            const b: F = @bitCast(if (op == .sub) right ^ sign else right);
            const result = a + b;
            const raw: R = @bitCast(result);
            if (!all(Lane.finite(raw, 2, true))) return null;
            if (@reduce(.Or, Lane.sumError(a, b, result) != zeros)) env.flags |= 16;
            return raw;
        },
        .mul => {
            if (!all(Lane.finite(left, 1, true) & Lane.finite(right, 1, true)) or !ready(env)) return null;
            const a: F = @bitCast(left);
            const b: F = @bitCast(right);
            const result = a * b;
            const raw: R = @bitCast(result);
            if (!all(Lane.finite(raw, 2 * (fp.fractionBits(f) + 1) + 1, false))) return null;
            if (@reduce(.Or, @mulAdd(F, a, b, -result) != zeros)) env.flags |= 16;
            return raw;
        },
        .mul_add => {
            if (!all(Lane.finite(acc, 1, true) & Lane.finite(left, 1, true) & Lane.finite(right, 1, true)) or !ready(env)) return null;
            const a: F = @bitCast(acc);
            const b: F = @bitCast(left);
            const c: F = @bitCast(right);
            const product = b * c;
            const product_raw: R = @bitCast(product);
            if (!all(Lane.finite(product_raw, 2 * (fp.fractionBits(f) + 1) + 1, false))) return null;
            if (@reduce(.Or, @mulAdd(F, b, c, -product) != zeros)) return null;
            const result = @mulAdd(F, b, c, a);
            const raw: R = @bitCast(result);
            if (!all(Lane.finite(raw, 2, true))) return null;
            if (@reduce(.Or, Lane.sumError(a, product, result) != zeros)) env.flags |= 16;
            return raw;
        },
    }
}
