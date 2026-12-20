const fp = @import("../float.zig");

// Arm ARM shared pseudocode: FPRecipEstimate, FPRSqrtEstimate,
// RecipEstimate, RecipSqrtEstimate, FPRecipStepFused, FPRSqrtStepFused,
// FPRecpX and FPMulX. FEAT_AFP and FEAT_RPRES are implemented.
// https://www.scs.stanford.edu/~zyedidia/arm64/shared_pseudocode.html
const ah: u32 = 1 << 1;
const fz: u32 = 1 << 24;
const fiz: u32 = 1;

const fractionBits = fp.fractionBits;
const bias = fp.bias;

fn exponentMask(comptime f: fp.Format) fp.Raw(f) {
    return fp.infinity(f, false);
}

const zero = fp.zero;

fn alternate(env: *const fp.Env) bool {
    return env.fpcr & ah != 0;
}

fn estimateEnv(env: *const fp.Env, nearest: bool) fp.Env {
    var local = env.*;
    if (alternate(env)) {
        local.fpcr |= fz | fiz;
        if (nearest) {
            local.fpcr &= ~@as(u32, 3 << 22);
            local.rounding = .nearest_even;
        }
    }
    return local;
}

fn reciprocalTable(a: u64, increased: bool) u64 {
    const numerator: u64 = if (increased) 1 << 26 else 1 << 19;
    return (numerator / (2 * a + 1) + 1) / 2;
}

fn reciprocalSqrtTable(input: u64, increased: bool) u64 {
    const midpoint: u64 = if (increased) 2048 else 256;
    const a = if (input < midpoint) 2 * input + 1 else 2 * ((input & ~@as(u64, 1)) + 1);
    const bound: u64 = if (increased) 1 << 39 else 1 << 28;
    // Binary search the same strict inequality as RecipSqrtEstimate's loop.
    var low: u64 = if (increased) 8192 else 512;
    var high: u64 = if (increased) 16384 else 1024;
    while (low + 1 < high) {
        const mid = (low + high) / 2;
        if (a * mid * mid < bound) low = mid else high = mid;
    }
    return (low + 1) / 2;
}

/// Arm reciprocal estimate, including AH and RPRES increased precision.
pub fn recipEstimate(env: *fp.Env, comptime f: fp.Format, operand: fp.Raw(f)) fp.Raw(f) {
    var local = estimateEnv(env, true);
    defer { if (!alternate(env)) env.flags |= local.flags; }
    const x = local.unpack(f, operand);
    if (local.processNaNs(f, &.{operand})) |nan| return nan;
    if (x.kind == .inf) return zero(f, x.sign);
    if (x.kind == .zero) {
        local.flags |= 2;
        return fp.infinity(f, x.sign);
    }
    const top = x.exp + @as(i32, @intCast(255 - @clz(x.sig)));
    if (top < -(bias(f) + 1)) {
        local.flags |= 4 | 16;
        const to_inf = switch (local.rounding) {
            .nearest_even, .ties_away => true,
            .plus_inf => !x.sign,
            .minus_inf => x.sign,
            .zero, .odd => false,
        };
        return zero(f, x.sign) | (if (to_inf) exponentMask(f) else exponentMask(f) - 1);
    }
    const flush = local.fpcr & @as(u32, if (f == .half) 1 << 19 else fz) != 0;
    if (flush and top >= bias(f) - 1) {
        local.flags |= 8;
        return zero(f, x.sign);
    }
    const F = fractionBits(f);
    const fraction_mask = (@as(u64, 1) << F) - 1;
    var fraction: u64 = (@as(u64, operand) & fraction_mask) << (52 - F);
    var exp: i32 = @intCast((@as(u64, operand) & exponentMask(f)) >> F);
    if (exp == 0) {
        if (fraction & (@as(u64, 1) << 51) == 0) {
            exp = -1;
            fraction = (fraction << 2) & ((@as(u64, 1) << 52) - 1);
        } else fraction = (fraction << 1) & ((@as(u64, 1) << 52) - 1);
    }
    const increased = f == .single and alternate(env);
    const scaled = if (increased) 2048 | (fraction >> 41) else 256 | (fraction >> 44);
    const estimate = reciprocalTable(scaled, increased);
    var result_exp = 2 * bias(f) - 1 - exp;
    fraction = if (increased) (estimate & 4095) << 40 else (estimate & 255) << 44;
    if (result_exp == 0) {
        fraction = (@as(u64, 1) << 51) | (fraction >> 1);
    } else if (result_exp == -1) {
        fraction = (@as(u64, 1) << 50) | (fraction >> 2);
        result_exp = 0;
    }
    return zero(f, x.sign) | @as(fp.Raw(f), @intCast((@as(u64, @intCast(result_exp)) << F) | (fraction >> (52 - F))));
}

/// Arm reciprocal-square-root estimate with AH/RPRES handling.
pub fn rsqrtEstimate(env: *fp.Env, comptime f: fp.Format, operand: fp.Raw(f)) fp.Raw(f) {
    var local = estimateEnv(env, false);
    defer { if (!alternate(env)) env.flags |= local.flags; }
    const x = local.unpack(f, operand);
    if (local.processNaNs(f, &.{operand})) |nan| return nan;
    if (x.kind == .zero) {
        local.flags |= 2;
        return fp.infinity(f, x.sign);
    }
    if (x.sign) return local.invalid(f);
    if (x.kind == .inf) return 0;
    const F = fractionBits(f);
    var fraction: u64 = (@as(u64, operand) & ((@as(u64, 1) << F) - 1)) << (52 - F);
    var exp: i32 = @intCast((@as(u64, operand) & exponentMask(f)) >> F);
    if (exp == 0) {
        while (fraction & (@as(u64, 1) << 51) == 0) {
            fraction <<= 1;
            exp -= 1;
        }
        fraction = (fraction << 1) & ((@as(u64, 1) << 52) - 1);
    }
    const increased = f == .single and alternate(env);
    const scaled: u64 = if (increased)
        (if (@mod(exp, 2) == 0) 2048 | (fraction >> 41) else 1024 | (fraction >> 42))
    else
        (if (@mod(exp, 2) == 0) 256 | (fraction >> 44) else 128 | (fraction >> 45));
    const estimate = reciprocalSqrtTable(scaled, increased);
    const result_exp: u64 = @intCast(@divFloor(3 * bias(f) - 1 - exp, 2));
    fraction = if (increased) (estimate & 4095) << 40 else (estimate & 255) << 44;
    return @intCast((result_exp << F) | (fraction >> (52 - F)));
}

/// Signed dyadic value, retained with more guard bits than any input product.
/// Jamming only occurs for terms too far apart to cancel significantly.
pub const Finite = struct { sign: bool, sig: u256, exp: i32 };

fn aligned(sig: u256, shift: i32) u256 {
    if (shift >= 0) return sig << @as(u8, @intCast(shift));
    const right: u32 = @intCast(-shift);
    if (right >= 256) return @intFromBool(sig != 0);
    const amount: u8 = @intCast(right);
    return (sig >> amount) | @intFromBool(sig & ((@as(u256, 1) << amount) - 1) != 0);
}

/// Add dyadic terms with guard precision and the supplied exact-zero sign.
pub fn addFinite(a: Finite, b: Finite, negative_zero: bool) Finite {
    if (a.sig == 0 and b.sig == 0) return .{ .sign = if (a.sign == b.sign) a.sign else negative_zero, .sig = 0, .exp = 0 };
    if (a.sig == 0) return b;
    if (b.sig == 0) return a;
    const top_a = a.exp + @as(i32, @intCast(255 - @clz(a.sig)));
    const top_b = b.exp + @as(i32, @intCast(255 - @clz(b.sig)));
    const exp = @max(top_a, top_b) - 252;
    const x = aligned(a.sig, a.exp - exp);
    const y = aligned(b.sig, b.exp - exp);
    if (a.sign == b.sign) return .{ .sign = a.sign, .sig = x + y, .exp = exp };
    if (x == y) return .{ .sign = negative_zero, .sig = 0, .exp = exp };
    return .{ .sign = if (x > y) a.sign else b.sign, .sig = if (x > y) x - y else y - x, .exp = exp };
}

fn step(env: *fp.Env, comptime f: fp.Format, a: fp.Raw(f), b: fp.Raw(f), comptime square_root: bool) fp.Raw(f) {
    var local = estimateEnv(env, true);
    defer { if (!alternate(env)) env.flags |= local.flags; }
    const neg_a = local.neg(f, a);
    const x = local.unpack(f, neg_a);
    const y = local.unpack(f, b);
    if (local.processNaNs(f, &.{ neg_a, b })) |nan| return nan;
    if ((x.kind == .inf and y.kind == .zero) or (x.kind == .zero and y.kind == .inf)) {
        return local.round(f, false, if (square_root) 3 else 2, if (square_root) -1 else 0);
    }
    if (x.kind == .inf or y.kind == .inf) return fp.infinity(f, x.sign != y.sign);
    var sum = addFinite(.{ .sign = x.sign != y.sign, .sig = x.sig * y.sig, .exp = x.exp + y.exp }, .{ .sign = false, .sig = if (square_root) 3 else 2, .exp = 0 }, local.rounding == .minus_inf);
    if (square_root) sum.exp -= 1;
    return local.round(f, sum.sign, sum.sig, sum.exp);
}

/// Fused reciprocal refinement step: one rounding of 2 - a*b.
pub fn recipStep(env: *fp.Env, comptime f: fp.Format, a: fp.Raw(f), b: fp.Raw(f)) fp.Raw(f) {
    return step(env, f, a, b, false);
}

/// Fused reciprocal-square-root step: one rounding of (3 - a*b)/2.
pub fn rsqrtStep(env: *fp.Env, comptime f: fp.Format, a: fp.Raw(f), b: fp.Raw(f)) fp.Raw(f) {
    return step(env, f, a, b, true);
}

/// Reciprocal exponent helper, including architectural NaN processing.
pub fn recpX(env: *fp.Env, comptime f: fp.Format, operand: fp.Raw(f)) fp.Raw(f) {
    var local = estimateEnv(env, false);
    defer { if (!alternate(env)) env.flags |= local.flags; }
    const x = local.unpack(f, operand);
    if (local.processNaNs(f, &.{operand})) |nan| return nan;
    const exp = operand & exponentMask(f);
    const result_exp = if (exp == 0) exponentMask(f) - (@as(fp.Raw(f), 1) << fractionBits(f)) else exponentMask(f) ^ exp;
    return zero(f, x.sign) | result_exp;
}

/// Extended multiply: zero times infinity produces signed two.
pub fn mulX(env: *fp.Env, comptime f: fp.Format, a: fp.Raw(f), b: fp.Raw(f)) fp.Raw(f) {
    const x = env.unpack(f, a);
    const y = env.unpack(f, b);
    if (env.processNaNs(f, &.{ a, b })) |nan| return nan;
    env.denorm(f, &.{ x, y });
    const sign = x.sign != y.sign;
    if ((x.kind == .inf and y.kind == .zero) or (x.kind == .zero and y.kind == .inf)) return env.round(f, sign, 2, 0);
    if (x.kind == .inf or y.kind == .inf) return fp.infinity(f, sign);
    if (x.kind == .zero or y.kind == .zero) return zero(f, sign);
    return env.round(f, sign, x.sig * y.sig, x.exp + y.exp);
}
