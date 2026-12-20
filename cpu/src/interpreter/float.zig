//! Deterministic Arm FP arithmetic, derived from Arm ARM shared/functions/float.
//! Source: https://www.scs.stanford.edu/~zyedidia/arm64/shared_pseudocode.html
//! `Format` selects raw IEEE binary16/bfloat16/binary32/binary64 bits. Build one
//! `Env.init(fpcr)` per instruction, call its operations, then `env.commit(m)`.
//! `mulAdd(f, addend, left, right)` is fused and follows Arm operand order.
//! Explicit rounding arguments use `Rounding`; other operations use FPCR.RMode.
//! `flags` accumulates FPSR exceptions; enabled traps are RAZ on the target.
//! FPSR flag bits are IOC=0, DZC=1, OFC=2, UFC=3, IXC=4 and IDC=7.
//! Tininess is detected before rounding normally, after rounding with AH.
//! `nep()` exposes FPCR.NEP for instruction-specific merging by the caller.
//! Arithmetic ignores AHP; `convert` observes AHP and ignores FZ16 as FCVT does.
//! Ordinary binary32/binary64 RNE operations use strict host hardware when the
//! value and exact exception flags are provable; all other cases use integers.
const std = @import("std");
const estimate = @import("float/estimate.zig");
const bf = @import("float/bfloat.zig");
const host = @import("float/host.zig");
/// Lane-parallel host fast path shared by AdvSIMD FP handlers; it returns
/// null unless every lane equals the per-lane result.
pub const LaneOp = host.LaneOp;
pub const lanes = host.lanes;
pub const lanesAvailable = host.lanesAvailable;
/// Host FP control state required by every host fast path.
pub const hostControlReady = host.controlReady;

/// Architectural binary formats.
pub const Format = enum { half, bfloat, single, double };
/// Rounding choices in the Arm shared pseudocode.
pub const Rounding = enum { nearest_even, plus_inf, minus_inf, zero, ties_away, odd };
/// Raw storage type of a format.
pub fn Raw(comptime f: Format) type { return switch (f) { .half, .bfloat => u16, .single => u32, .double => u64 }; }
/// Number of stored fraction bits.
pub fn fractionBits(comptime f: Format) comptime_int { return switch (f) { .half => 10, .bfloat => 7, .single => 23, .double => 52 }; }
/// Number of stored exponent bits.
pub fn exponentBits(comptime f: Format) comptime_int { return switch (f) { .half => 5, .bfloat, .single => 8, .double => 11 }; }
/// Exponent bias.
pub fn bias(comptime f: Format) comptime_int { return (1 << (exponentBits(f) - 1)) - 1; }
/// Raw sign mask.
pub fn signMask(comptime f: Format) Raw(f) { return @as(Raw(f), 1) << (@bitSizeOf(Raw(f)) - 1); }
/// Signed floating-point zero.
pub fn zero(comptime f: Format, sign: bool) Raw(f) { return if (sign) signMask(f) else 0; }
/// Signed infinity.
pub fn infinity(comptime f: Format, sign: bool) Raw(f) { return zero(f, sign) | (@as(Raw(f), (1 << exponentBits(f)) - 1) << fractionBits(f)); }
/// Positive canonical quiet NaN; Env.defaultNaN also applies AH.
pub fn defaultNaN(comptime f: Format) Raw(f) { return infinity(f, false) | (@as(Raw(f), 1) << (fractionBits(f) - 1)); }
/// Classification after input flushing; finite value is sig * 2^exp.
pub const Unpacked = struct { kind: enum { zero, finite, inf, nan }, sign: bool, sig: u256 = 0, exp: i32 = 0, raw: u64, signaling: bool = false, denormal: bool = false };

fn top(a: u256) i32 { return 255 - @as(i32, @intCast(@clz(a))); }
/// Right shift with all discarded information folded into the low bit.
pub fn shiftJam(a: u256, count: i32) u256 {
    if (count <= 0) return a << @as(u8, @intCast(-count));
    if (count >= 256) return @intFromBool(a != 0);
    const n: u8 = @intCast(count);
    return (a >> n) | @intFromBool(a & ((@as(u256, 1) << n) - 1) != 0);
}
const Integral = struct { value: u256, inexact: bool };
fn integral(sig: u256, exp: i32, sign: bool, mode: Rounding) Integral {
    if (sig == 0) return .{ .value = 0, .inexact = false };
    if (exp >= 0) return .{ .value = if (exp + top(sig) >= 255) std.math.maxInt(u256) else sig << @as(u8, @intCast(exp)), .inexact = false };
    const n = -exp;
    const q: u256 = if (n >= 256) 0 else sig >> @as(u8, @intCast(n));
    const rem: u256 = if (n >= 256) sig else sig & ((@as(u256, 1) << @as(u8, @intCast(n))) - 1);
    const half: u256 = if (n > 256) std.math.maxInt(u256) else @as(u256, 1) << @as(u8, @intCast(n - 1));
    const inc = switch (mode) { .nearest_even => rem > half or (rem == half and q & 1 != 0), .ties_away => rem >= half, .plus_inf => !sign and rem != 0, .minus_inf => sign and rem != 0, .zero, .odd => false };
    return .{ .value = if (mode == .odd and rem != 0) q | 1 else q + @intFromBool(inc), .inexact = rem != 0 };
}
fn magnitude(a: Unpacked, b: Unpacked) std.math.Order {
    if (a.kind == .inf or b.kind == .inf) return if (a.kind == b.kind) .eq else if (a.kind == .inf) .gt else .lt;
    if (a.sig == 0 or b.sig == 0) return std.math.order(a.sig, b.sig);
    const ta = top(a.sig); const tb = top(b.sig);
    if (ta + a.exp != tb + b.exp) return std.math.order(ta + a.exp, tb + b.exp);
    return std.math.order(a.sig << @as(u8, @intCast(200 - ta)), b.sig << @as(u8, @intCast(200 - tb)));
}
fn order(a: Unpacked, b: Unpacked) std.math.Order {
    if (a.kind == .zero and b.kind == .zero) return .eq;
    if (a.sign != b.sign) return if (a.sign) .lt else .gt;
    const m = magnitude(a, b);
    return if (!a.sign) m else switch (m) { .lt => .gt, .gt => .lt, .eq => .eq };
}
fn root(n: u256) u256 {
    var rem = n; var result: u256 = 0; var bit: u256 = @as(u256, 1) << 254;
    while (bit > rem) bit >>= 2;
    while (bit != 0) : (bit >>= 2) {
        if (rem >= result + bit) { rem -= result + bit; result = (result >> 1) + bit; } else result >>= 1;
    }
    return result | @intFromBool(rem != 0);
}

/// Per-instruction controls and cumulative exception flags (no traps).
pub const Env = struct {
    fpcr: u32,
    flags: u32 = 0,
    rounding: Rounding,

    /// Decode FPCR; RMode follows the architectural bit ordering.
    pub fn init(fpcr: u32) Env { return .{ .fpcr = fpcr, .rounding = switch ((fpcr >> 22) & 3) { 0 => .nearest_even, 1 => .plus_inf, 2 => .minus_inf, 3 => .zero, else => unreachable } }; }
    /// Merge cumulative exceptions into architectural FPSR.
    pub fn commit(self: *const Env, m: anytype) void { m.regs.fpsr |= self.flags; }
    /// Alternative NaN/denormal handling control.
    pub fn ah(self: *const Env) bool { return self.fpcr & 2 != 0; }
    /// Caller-side non-destructive scalar result merging control.
    pub fn nep(self: *const Env) bool { return self.fpcr & 4 != 0; }
    /// Canonical NaN, including the AH-selected sign.
    pub fn defaultNaN(self: *const Env, comptime f: Format) Raw(f) { return @import("float.zig").defaultNaN(f) | zero(f, self.ah()); }
    /// Invalid operation result.
    pub fn invalid(self: *Env, comptime f: Format) Raw(f) { self.flags |= 1; return self.defaultNaN(f); }
    fn flush(self: *const Env, comptime f: Format) bool { return self.fpcr & (@as(u32, 1) << (if (f == .half) 19 else 24)) != 0; }
    /// Decode and flush a computational operand (AHP ignored).
    pub fn unpack(self: *Env, comptime f: Format, raw: Raw(f)) Unpacked { return self.unpackBase(f, raw, false, true); }
    fn unpackBase(self: *Env, comptime f: Format, raw: Raw(f), alternative: bool, exceptions: bool) Unpacked {
        const frac = raw & ((@as(Raw(f), 1) << fractionBits(f)) - 1);
        const exponent = (raw >> fractionBits(f)) & ((1 << exponentBits(f)) - 1);
        var a: Unpacked = .{ .kind = .finite, .sign = raw & signMask(f) != 0, .raw = raw, .sig = frac, .exp = 1 - bias(f) - fractionBits(f) };
        if (exponent == 0) {
            a.denormal = frac != 0;
            const fz = if (f == .half) self.flush(f) else self.flush(f) and !self.ah();
            const fiz = f != .half and self.fpcr & 1 != 0;
            if (frac == 0 or fz or fiz) {
                a.kind = .zero; a.sig = 0;
                if (frac != 0 and fz and f != .half and exceptions) self.flags |= 128;
                a.denormal = false;
            }
        } else if (exponent == (1 << exponentBits(f)) - 1 and !(f == .half and alternative)) {
            a.kind = if (frac == 0) .inf else .nan;
            a.signaling = frac != 0 and frac & (@as(Raw(f), 1) << (fractionBits(f) - 1)) == 0;
        } else {
            a.sig |= @as(u256, 1) << fractionBits(f);
            a.exp = @as(i32, @intCast(exponent)) - bias(f) - fractionBits(f);
        }
        return a;
    }
    /// Record alternative-mode input denormals after a valid numeric operation.
    pub fn denorm(self: *Env, comptime f: Format, values: []const Unpacked) void {
        if (f == .half or !self.ah()) return;
        for (values) |v| if (v.denormal) { self.flags |= 128; return; };
    }
    /// NaN priority: signaling first normally, register priority under AH.
    pub fn processNaNs(self: *Env, comptime f: Format, operands: []const Raw(f)) ?Raw(f) {
        var selected: ?Raw(f) = null; var first: ?Raw(f) = null; var count: usize = 0; var signaling = false;
        for (operands) |raw| {
            const a = self.unpackBase(f, raw, false, false);
            if (a.kind != .nan) continue;
            count += 1;
            if (first == null) first = raw;
            if (a.signaling) { signaling = true; if (selected == null) selected = raw; }
        }
        if (first == null) return null;
        if (signaling) self.flags |= 1;
        if (self.fpcr & (1 << 25) != 0) return self.defaultNaN(f);
        if (self.ah() and count >= 2) {
            if (operands.len == 3) {
                const n = self.unpackBase(f, operands[1], false, false);
                selected = if (n.kind == .nan) operands[1] else operands[2];
            } else selected = first;
        }
        return (selected orelse first.?) | (@as(Raw(f), 1) << (fractionBits(f) - 1));
    }
    /// Round a finite exact/jammed integer significand times a power of two.
    pub fn round(self: *Env, comptime f: Format, sign: bool, sig: u256, exp: i32) Raw(f) { return self.roundBase(f, sign, sig, exp, false); }
    fn roundBase(self: *Env, comptime f: Format, sign: bool, sig: u256, exp: i32, alternative: bool) Raw(f) {
        if (sig == 0) return zero(f, sign);
        const minimum = 1 - bias(f);
        var exponent = top(sig) + exp;
        const tiny = exponent < minimum;
        if (!self.ah() and self.flush(f) and tiny) { self.flags |= 8; return zero(f, sign); }
        var quant = @max(exponent, minimum) - fractionBits(f);
        const rounded = integral(sig, exp - quant, sign, self.rounding);
        var mant = rounded.value;
        if (self.ah() and tiny) {
            const unconstrained = integral(sig, fractionBits(f) - top(sig), sign, self.rounding);
            const utiny = exponent + @as(i32, @intFromBool(unconstrained.value >= (@as(u256, 1) << (fractionBits(f) + 1)))) < minimum;
            if (utiny and self.flush(f)) { self.flags |= 8 | 16; return zero(f, sign); }
            if (utiny and rounded.inexact) self.flags |= 8;
        } else if (tiny and rounded.inexact) self.flags |= 8;
        if (mant >= @as(u256, 1) << (fractionBits(f) + 1)) { mant >>= 1; quant += 1; }
        exponent = quant + fractionBits(f);
        const max_exp = bias(f) + @as(i32, @intFromBool(alternative and f == .half));
        if (exponent > max_exp) {
            if (alternative and f == .half) { self.flags |= 1; return zero(f, sign) | (signMask(f) - 1); }
            self.flags |= 4 | 16;
            const to_inf = switch (self.rounding) { .nearest_even, .ties_away => true, .plus_inf => !sign, .minus_inf => sign, .zero, .odd => false };
            return if (to_inf) infinity(f, sign) else infinity(f, sign) - 1;
        }
        if (rounded.inexact) self.flags |= 16;
        const encoded_exp: Raw(f) = if (mant < @as(u256, 1) << fractionBits(f)) 0 else @intCast(exponent + bias(f));
        return zero(f, sign) | (encoded_exp << fractionBits(f)) | @as(Raw(f), @intCast(mant & ((@as(u256, 1) << fractionBits(f)) - 1)));
    }
    fn sum(self: *Env, comptime f: Format, a: Unpacked, b: Unpacked) Raw(f) {
        if (a.sig == 0 and b.sig == 0) return zero(f, if (a.sign == b.sign) a.sign else self.rounding == .minus_inf);
        if (a.sig == 0) return self.round(f, b.sign, b.sig, b.exp);
        if (b.sig == 0) return self.round(f, a.sign, a.sig, a.exp);
        const ae = a.exp + top(a.sig); const be = b.exp + top(b.sig);
        const common = @max(ae, be) - 200;
        const x = shiftJam(a.sig, common - a.exp); const y = shiftJam(b.sig, common - b.exp);
        if (a.sign == b.sign) return self.round(f, a.sign, x + y, common);
        if (x == y) return zero(f, self.rounding == .minus_inf);
        return self.round(f, if (x > y) a.sign else b.sign, if (x > y) x - y else y - x, common);
    }
    /// Floating-point addition.
    pub fn add(self: *Env, comptime f: Format, left: Raw(f), right: Raw(f)) Raw(f) {
        return self.addSub(f,left,right,false);
    }
    fn addSub(self: *Env, comptime f: Format, left: Raw(f), right: Raw(f), comptime subtract: bool) Raw(f) {
        if (host.addSub(self, f, left, right, subtract)) |result| return result;
        const a = self.unpack(f, left); var b = self.unpack(f, right);
        if (self.processNaNs(f, &.{left, right})) |nan| return nan;
        if (subtract) b.sign = !b.sign;
        if (a.kind == .inf and b.kind == .inf and a.sign != b.sign) return self.invalid(f);
        self.denorm(f, &.{a,b});
        if (a.kind == .inf) return infinity(f, a.sign);
        if (b.kind == .inf) return infinity(f, b.sign);
        return self.sum(f, a, b);
    }
    /// Floating-point subtraction, preserving original NaN signs.
    pub fn sub(self: *Env, comptime f: Format, left: Raw(f), right: Raw(f)) Raw(f) {
        return self.addSub(f,left,right,true);
    }
    /// Floating-point multiplication.
    pub fn mul(self: *Env, comptime f: Format, left: Raw(f), right: Raw(f)) Raw(f) {
        if (host.mul(self, f, left, right)) |result| return result;
        const a = self.unpack(f, left); const b = self.unpack(f, right);
        if (self.processNaNs(f, &.{left, right})) |nan| return nan;
        if ((a.kind == .inf and b.kind == .zero) or (b.kind == .inf and a.kind == .zero)) return self.invalid(f);
        self.denorm(f, &.{a,b});
        const sign = a.sign != b.sign;
        if (a.kind == .inf or b.kind == .inf) return infinity(f, sign);
        return self.round(f, sign, a.sig * b.sig, a.exp + b.exp);
    }
    /// Floating-point division with an exact quotient and sticky remainder.
    pub fn div(self: *Env, comptime f: Format, left: Raw(f), right: Raw(f)) Raw(f) {
        if (host.div(self, f, left, right)) |result| return result;
        const a = self.unpack(f, left); const b = self.unpack(f, right);
        if (self.processNaNs(f, &.{left, right})) |nan| return nan;
        if ((a.kind == .zero and b.kind == .zero) or (a.kind == .inf and b.kind == .inf)) return self.invalid(f);
        self.denorm(f, &.{a,b});
        const sign = a.sign != b.sign;
        if (a.kind == .inf) return infinity(f, sign);
        if (b.kind == .zero) { self.flags |= 2; return infinity(f, sign); }
        if (a.kind == .zero or b.kind == .inf) return zero(f, sign);
        const shift = 190 + top(b.sig) - top(a.sig);
        const numerator = a.sig << @as(u8, @intCast(shift));
        const quotient = numerator / b.sig;
        return self.round(f, sign, quotient | @intFromBool(numerator % b.sig != 0), a.exp - b.exp - shift);
    }
    /// Correctly rounded square root; edge cases use integer digit extraction.
    pub fn sqrt(self: *Env, comptime f: Format, raw: Raw(f)) Raw(f) {
        if (host.sqrt(self, f, raw)) |result| return result;
        const a = self.unpack(f, raw);
        if (self.processNaNs(f, &.{raw})) |nan| return nan;
        if (a.kind == .zero) return zero(f, a.sign);
        if (a.sign) return self.invalid(f);
        self.denorm(f, &.{a});
        if (a.kind == .inf) return raw;
        var shift = 240 - top(a.sig);
        if (@mod(a.exp - shift, 2) != 0) shift -= 1;
        return self.round(f, false, root(a.sig << @as(u8, @intCast(shift))), @divExact(a.exp - shift, 2));
    }
    /// Fused addend + left*right with a single final rounding.
    pub fn mulAdd(self: *Env, comptime f: Format, addend: Raw(f), left: Raw(f), right: Raw(f)) Raw(f) {
        if (host.mulAdd(self, f, addend, left, right)) |result| return result;
        const a = self.unpack(f, addend); const b = self.unpack(f, left); const c = self.unpack(f, right);
        const bad_product = (b.kind == .inf and c.kind == .zero) or (c.kind == .inf and b.kind == .zero);
        const nan = self.processNaNs(f, &.{addend,left,right});
        if (!self.ah() and a.kind == .nan and !a.signaling and bad_product) return self.invalid(f);
        if (nan) |n| return n;
        const sign = b.sign != c.sign;
        const inf = b.kind == .inf or c.kind == .inf;
        if (bad_product or (a.kind == .inf and inf and a.sign != sign)) return self.invalid(f);
        self.denorm(f, &.{a,b,c});
        if (a.kind == .inf) return infinity(f, a.sign);
        if (inf) return infinity(f, sign);
        return self.sum(f, a, .{ .kind = .finite, .sign = sign, .sig = b.sig * c.sig, .exp = b.exp + c.exp, .raw = 0 });
    }
    /// FPCompare result in architectural NZCV bit positions.
    pub fn compare(self: *Env, comptime f: Format, left: Raw(f), right: Raw(f), signal: bool) u32 {
        if (host.compare(self, f, left, right)) |result| return result;
        const a = self.unpack(f, left); const b = self.unpack(f, right);
        if (a.kind == .nan or b.kind == .nan) { if (signal or a.signaling or b.signaling) self.flags |= 1; return 0x30000000; }
        self.denorm(f, &.{a,b});
        return switch (order(a,b)) { .eq => 0x60000000, .lt => 0x80000000, .gt => 0x20000000 };
    }
    /// Quiet equality comparison used by AdvSIMD.
    pub fn compareEQ(self: *Env, comptime f: Format, a: Raw(f), b: Raw(f)) bool { return self.compare(f,a,b,false) == 0x60000000; }
    /// Signaling greater-or-equal comparison used by AdvSIMD.
    pub fn compareGE(self: *Env, comptime f: Format, a: Raw(f), b: Raw(f)) bool { const c=self.compare(f,a,b,true); return c == 0x60000000 or c == 0x20000000; }
    /// Signaling greater-than comparison used by AdvSIMD.
    pub fn compareGT(self: *Env, comptime f: Format, a: Raw(f), b: Raw(f)) bool { return self.compare(f,a,b,true) == 0x20000000; }
    fn extrema(self: *Env, comptime f: Format, left: Raw(f), right: Raw(f), comptime maximum: bool, comptime number: bool, comptime alternate: bool) Raw(f) {
        if (host.extrema(self, f, left, right, maximum)) |result| return result;
        const a = self.unpack(f, left); const b = self.unpack(f, right);
        var x = left; var y = right;
        if (number) {
            if (!(self.ah() and a.kind == .nan and b.kind == .nan)) {
                if (a.kind == .nan and !a.signaling and !(b.kind == .nan and !b.signaling)) x = infinity(f, maximum);
                if (b.kind == .nan and !b.signaling and !(a.kind == .nan and !a.signaling)) y = infinity(f, maximum);
            }
        } else if (alternate and self.ah()) {
            if (a.kind == .nan or b.kind == .nan) { self.flags |= 1; return if (b.kind == .zero) zero(f,b.sign) else right; }
            if (a.kind == .zero and b.kind == .zero and a.sign != b.sign) return zero(f,b.sign);
        }
        if (self.processNaNs(f, &.{x,y})) |n| return n;
        const ax = self.unpack(f,x); const by = self.unpack(f,y);
        self.denorm(f, &.{ax,by});
        if (ax.kind == .zero and by.kind == .zero) return zero(f, if (maximum) ax.sign and by.sign else ax.sign or by.sign);
        const cmp = order(ax,by);
        const chosen = if (if (maximum) cmp == .gt else cmp == .lt) ax else by;
        if (chosen.kind == .inf) return infinity(f,chosen.sign);
        const saved = self.fpcr;
        if (alternate and self.ah()) self.fpcr &= ~@as(u32,(1 << 24) | (1 << 19));
        defer self.fpcr = saved;
        return self.round(f,chosen.sign,chosen.sig,chosen.exp);
    }
    /// Minimum, propagating NaNs.
    pub fn min(self: *Env, comptime f: Format, a: Raw(f), b: Raw(f)) Raw(f) { return self.extrema(f,a,b,false,false,true); }
    /// Maximum, propagating NaNs.
    pub fn max(self: *Env, comptime f: Format, a: Raw(f), b: Raw(f)) Raw(f) { return self.extrema(f,a,b,true,false,true); }
    /// Minimum with a single quiet NaN treated as positive infinity.
    pub fn minNum(self: *Env, comptime f: Format, a: Raw(f), b: Raw(f)) Raw(f) { return self.extrema(f,a,b,false,true,false); }
    /// Maximum with a single quiet NaN treated as negative infinity.
    pub fn maxNum(self: *Env, comptime f: Format, a: Raw(f), b: Raw(f)) Raw(f) { return self.extrema(f,a,b,true,true,false); }
    /// Minimum with restricted AH extrema rules, for pairwise/reduction forms.
    pub fn minNormal(self: *Env, comptime f: Format, a: Raw(f), b: Raw(f)) Raw(f) { return self.extrema(f,a,b,false,false,false); }
    /// Maximum with restricted AH extrema rules, for pairwise/reduction forms.
    pub fn maxNormal(self: *Env, comptime f: Format, a: Raw(f), b: Raw(f)) Raw(f) { return self.extrema(f,a,b,true,false,false); }
    /// Absolute value; AH preserves NaN sign and payload without exceptions.
    pub fn abs(self: *Env, comptime f: Format, a: Raw(f)) Raw(f) { if (self.ah() and self.unpackBase(f,a,false,false).kind == .nan) return a; return a & ~signMask(f); }
    /// Negation; AH preserves NaN sign and payload without exceptions.
    pub fn neg(self: *Env, comptime f: Format, a: Raw(f)) Raw(f) { if (self.ah() and self.unpackBase(f,a,false,false).kind == .nan) return a; return a ^ signMask(f); }
    /// Round a floating-point operand to an integral floating-point value.
    pub fn roundInt(self: *Env, comptime f: Format, raw: Raw(f), mode: Rounding, exact: bool) Raw(f) {
        const a = self.unpackBase(f,raw,false,!self.ah());
        if (self.processNaNs(f,&.{raw})) |n| return n;
        if (a.kind == .inf) return raw;
        if (a.kind == .zero) return zero(f,a.sign);
        if (a.exp >= 0) return raw;
        const r = integral(a.sig,a.exp,a.sign,mode);
        if (exact and r.inexact) self.flags |= 16;
        return self.round(f,a.sign,r.value,0);
    }
    /// FRINT32/64 returns signed minimum on range error and sets IOC.
    pub fn roundIntN(self: *Env, comptime f: Format, raw: Raw(f), mode: Rounding, comptime bits: u7) Raw(f) {
        const a = self.unpackBase(f,raw,false,!self.ah());
        const r = integral(a.sig,a.exp,a.sign,mode);
        const limit = @as(u256,1) << (bits-1);
        if (a.kind == .nan or a.kind == .inf or r.value > limit or (r.value == limit and !a.sign)) {
            self.flags |= 1; return self.round(f,true,limit,0);
        }
        if (r.inexact) self.flags |= 16;
        return self.round(f,a.sign,r.value,0);
    }
    /// Saturating FP-to-fixed conversion; returns the low `bits` bits.
    pub fn toFixed(self: *Env, comptime f: Format, raw: Raw(f), comptime bits: u7, unsigned: bool, fbits: u7, mode: Rounding) u64 {
        if (host.toFixed(self, f, raw, bits, unsigned, fbits, mode)) |result| return result;
        const a = self.unpackBase(f,raw,false,!self.ah());
        if (a.kind == .nan) { self.flags |= 1; return 0; }
        const r = integral(a.sig,a.exp + @as(i32,fbits),a.sign,mode);
        const limit: u256 = if (unsigned) (@as(u256,1) << bits)-1 else (@as(u256,1) << (bits-1)) - @intFromBool(!a.sign);
        const bad = a.kind == .inf or r.value > limit or (unsigned and a.sign and r.value != 0);
        if (bad) {
            self.flags |= 1;
            if (a.sign) return if (unsigned) 0 else @as(u64,1) << (bits-1);
            return @intCast(limit);
        }
        if (r.inexact) self.flags |= 16;
        const value: u64 = @intCast(r.value);
        const result = if (a.sign) 0 -% value else value;
        return if (bits == 64) result else result & ((@as(u64,1) << bits)-1);
    }
    /// Integer/fixed-to-FP conversion, rounded once in the destination format.
    pub fn fromFixed(self: *Env, comptime f: Format, raw: u64, comptime bits: u7, unsigned: bool, fbits: u7) Raw(f) {
        const value = if (bits == 64) raw else raw & ((@as(u64,1) << bits)-1);
        const sign = !unsigned and value & (@as(u64,1) << (bits-1)) != 0;
        const mag = if (sign) (if (bits == 64) 0 -% value else (@as(u64,1) << bits)-value) else value;
        if (host.fromFixed(self, f, sign, mag, fbits)) |result| return result;
        return self.round(f,sign,mag,-@as(i32,fbits));
    }
    /// Round-to-odd narrowing, preserving the instruction's other controls.
    pub fn convertOdd(self: *Env, comptime dst: Format, comptime src: Format, raw: Raw(src)) Raw(dst) {
        const saved = self.rounding; self.rounding = .odd; defer self.rounding = saved;
        return self.convert(dst,src,raw);
    }
    /// BFCVT: AH forces input/output flushing and RNE and suppresses exceptions.
    pub fn convertBF(self: *Env, raw: u32) u16 {
        var local = self.*;
        if (self.ah()) { local.fpcr |= (1 << 24) | 1; local.rounding = .nearest_even; }
        const result = local.convertBase(.bfloat,.single,raw);
        if (!self.ah()) self.flags |= local.flags;
        return result;
    }
    /// Format conversion (FCVT observes AHP, ignores half flush controls).
    pub fn convert(self: *Env, comptime dst: Format, comptime src: Format, raw: Raw(src)) Raw(dst) {
        if (dst == .bfloat and src == .single) return self.convertBF(raw);
        return self.convertBase(dst,src,raw);
    }
    fn convertBase(self: *Env, comptime dst: Format, comptime src: Format, raw: Raw(src)) Raw(dst) {
        const saved = self.fpcr; self.fpcr &= ~@as(u32,1 << 19); defer self.fpcr = saved;
        const ahp = self.fpcr & (1 << 26) != 0;
        const a = self.unpackBase(src,raw,ahp,true);
        const alt = dst == .half and ahp;
        if (a.kind == .nan) {
            if (a.signaling or alt) self.flags |= 1;
            if (alt) return zero(dst,a.sign);
            if (self.fpcr & (1 << 25) != 0) return self.defaultNaN(dst);
            const payload: u64 = if (fractionBits(dst) >= fractionBits(src)) @as(u64,raw) << (fractionBits(dst)-fractionBits(src)) else @as(u64,raw) >> (fractionBits(src)-fractionBits(dst));
            return infinity(dst,a.sign) | (@as(Raw(dst),@truncate(payload)) & ((@as(Raw(dst),1) << fractionBits(dst))-1)) | (@as(Raw(dst),1) << (fractionBits(dst)-1));
        }
        if (a.kind == .inf) {
            if (alt) { self.flags |= 1; return zero(dst,a.sign) | (signMask(dst)-1); }
            return infinity(dst,a.sign);
        }
        self.denorm(src,&.{a});
        return self.roundBase(dst,a.sign,a.sig,a.exp,alt);
    }
    /// FJCVTZS value and exact-conversion Z condition.
    pub fn toFixedJSResult(self: *Env, comptime f: Format, raw: Raw(f)) struct { value: u32, exact: bool } {
        const a=self.unpackBase(f,raw,false,!self.ah());
        if (a.kind == .nan or a.kind == .inf) { self.flags |= 1; return .{.value=0,.exact=false}; }
        const r=integral(a.sig,a.exp,a.sign,.zero);
        const bad=r.value > (@as(u256,1) << 31)-@intFromBool(!a.sign);
        if (bad) self.flags |= 1 else if (r.inexact) self.flags |= 16;
        const low: u32 = if (a.exp >= 32) 0 else @truncate(r.value);
        return .{.value=if(a.sign) 0 -% low else low,.exact=!bad and !r.inexact and !(a.kind == .zero and (a.sign or raw & (signMask(f)-1) != 0))};
    }
    /// FJCVTZS integer result; use toFixedJSResult when updating NZCV.
    pub fn toFixedJS(self: *Env, comptime f: Format, raw: Raw(f)) u32 { return self.toFixedJSResult(f,raw).value; }
    /// Arm reciprocal estimate, including AH/RPRES.
    pub const recipEstimate = estimate.recipEstimate;
    /// Arm reciprocal-square-root estimate, including AH/RPRES.
    pub const rsqrtEstimate = estimate.rsqrtEstimate;
    /// Fused reciprocal Newton step.
    pub const recipStep = estimate.recipStep;
    /// Fused reciprocal-square-root Newton step.
    pub const rsqrtStep = estimate.rsqrtStep;
    /// Reciprocal exponent helper.
    pub const recpX = estimate.recpX;
    /// Extended multiply (zero times infinity produces signed two).
    pub const mulX = estimate.mulX;
    fn widenHalf(self: *Env, raw: u16) u32 {
        const a = self.unpack(.half,raw);
        if (a.kind == .nan) return infinity(.single,a.sign) | (@as(u32,raw & 0x3ff) << 13);
        if (a.kind == .inf) return infinity(.single,a.sign);
        var exact = Env.init(0);
        return exact.round(.single,a.sign,a.sig,a.exp);
    }
    /// FHM: fused binary16 product plus binary32 addend, ignoring AHP.
    pub fn mulAddH(self: *Env, addend: u32, left: u16, right: u16) u32 {
        return self.mulAdd(.single,addend,self.widenHalf(left),self.widenHalf(right));
    }
    /// BF16 non-widening fused multiply-add.
    pub const bfMulAdd = bf.mulAdd;
    /// BF16 widening fused multiply-add for BFMLAL/BFMLSL.
    pub const bfMulAddH = bf.mulAddH;
    /// BF16 matrix multiply using two ordered dot accumulations per cell.
    pub fn bfMatMulAdd(self: *Env, addend: u128, left: u128, right: u128) u128 {
        var result: u128 = 0;
        inline for (0..2) |i| inline for (0..2) |j| {
            var acc: u32 = @truncate(addend >> (32*(2*i+j)));
            inline for (0..2) |k| acc = self.bfDotAdd(acc,@truncate(left >> (16*(4*i+2*k))),@truncate(left >> (16*(4*i+2*k+1))),@truncate(right >> (16*(4*j+2*k))),@truncate(right >> (16*(4*j+2*k+1))));
            result |= @as(u128,acc) << (32*(2*i+j));
        };
        return result;
    }
    /// BF16 two-product dot accumulation.
    pub const bfDotAdd = bf.dotAdd;
};
