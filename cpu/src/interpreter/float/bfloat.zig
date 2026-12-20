const fp = @import("../float.zig");
const exact = @import("estimate.zig");

// Arm ARM shared/functions/float/bfloat: BFMulAdd, BFMulAddH, BFDotAdd, BFMulH,
// FPAdd_BF16, BFUnpack and BFRound. This target implements standard BF16
// dot products with fixed input/output flushing and round-to-odd, preserving
// FPSR. BFMulAdd uses the ordinary BF16 arithmetic controls/flags.
// https://www.scs.stanford.edu/~zyedidia/arm64/shared_pseudocode.html

/// Non-widening BF16 fused addend + a*b with architectural exceptions.
pub fn mulAdd(env: *fp.Env, addend: u16, a: u16, b: u16) u16 {
    return env.mulAdd(.bfloat, addend, a, b);
}

/// Arm BFMulAddH: widening fused BF16 product and single-precision addend.
pub fn mulAddH(env: *fp.Env, addend: u32, a: u16, b: u16) u32 {
    var local = env.*;
    const alternative = env.fpcr & 2 != 0;
    if (alternative) {
        local.fpcr |= (1 << 24) | 1;
        local.fpcr &= ~@as(u32, 3 << 22);
        local.rounding = .nearest_even;
    }
    const result = local.mulAdd(.single, addend, @as(u32, a) << 16, @as(u32, b) << 16);
    if (!alternative) env.flags |= local.flags;
    return result;
}

fn bfUnpack(raw: u32) fp.Unpacked {
    // BFUnpack's fixed input flush also treats every NaN as quiet. The
    // signaling distinction is unused by the standard arithmetic below.
    var local = fp.Env.init(1 << 24);
    return local.unpack(.single, raw);
}

fn bfRound(value: exact.Finite) u32 {
    if (value.sig == 0) return fp.zero(.single, value.sign);
    const exponent = value.exp + @as(i32, @intCast(255 - @clz(value.sig)));
    if (exponent < -126) return fp.zero(.single, value.sign);
    if (exponent > 127) return fp.infinity(.single, value.sign);
    var local = fp.Env.init(0);
    local.rounding = .odd;
    return local.round(.single, value.sign, value.sig, value.exp);
}

fn bfMulH(env: *const fp.Env, a: u16, b: u16) u32 {
    const x = bfUnpack(@as(u32, a) << 16);
    const y = bfUnpack(@as(u32, b) << 16);
    if (x.kind == .nan or y.kind == .nan) return env.defaultNaN(.single);
    if ((x.kind == .inf and y.kind == .zero) or (x.kind == .zero and y.kind == .inf)) return env.defaultNaN(.single);
    const sign = x.sign != y.sign;
    if (x.kind == .inf or y.kind == .inf) return fp.infinity(.single, sign);
    if (x.kind == .zero or y.kind == .zero) return fp.zero(.single, sign);
    return bfRound(.{ .sign = sign, .sig = x.sig * y.sig, .exp = x.exp + y.exp });
}

fn bfAdd(env: *const fp.Env, a: u32, b: u32) u32 {
    const x = bfUnpack(a);
    const y = bfUnpack(b);
    if (x.kind == .nan or y.kind == .nan) return env.defaultNaN(.single);
    if (x.kind == .inf and y.kind == .inf and x.sign != y.sign) return env.defaultNaN(.single);
    if (x.kind == .inf) return fp.infinity(.single, x.sign);
    if (y.kind == .inf) return fp.infinity(.single, y.sign);
    const sum = exact.addFinite(.{ .sign = x.sign, .sig = x.sig, .exp = x.exp }, .{ .sign = y.sign, .sig = y.sig, .exp = y.exp }, false);
    return bfRound(sum);
}


/// Standard BF16 two-product dot accumulation; FPSR is preserved.
pub fn dotAdd(env: *fp.Env, addend: u32, a0: u16, a1: u16, b0: u16, b1: u16) u32 {
    const product = bfAdd(env, bfMulH(env, a0, b0), bfMulH(env, a1, b1));
    return bfAdd(env, addend, product);
}
