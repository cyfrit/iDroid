//! Advanced SIMD FHM, FCMA, BF16, and indexed floating-point arithmetic.
//! Sources: Arm ARM 2026-03 instruction pseudocode, mirrored at
//! https://www.scs.stanford.edu/~zyedidia/arm64/ :
//! fmlal_advsimd_{vec,elt}, fmlsl_advsimd_{vec,elt},
//! fcmla_advsimd_{vec,elt}, fcadd_advsimd_vec,
//! bfdot_advsimd_{vec,elt}, bfmlal_advsimd_{vec,elt}, bfmmla_advsimd,
//! and {fmla,fmls,fmul,fmulx}_advsimd_elt.html.
//! Widening and BF16 rounding are performed by the shared FP core. BF16 dot
//! and matrix operations use the base BF16 rules (FEAT_EBF16 is excluded).
//! Decode specializes arrangement, operation, rotation, source part, and
//! vector/indexed selection; aux stores only source register and lane indices.
const fp = @import("../../float.zig");
const simd = @import("../../simd.zig");
const machine = @import("../../machine.zig");
const Op = @import("../../dispatch.zig").Op;
const Handler = @import("../../dispatch.zig").Handler;
const Machine = machine.Machine;
const Indexed = enum { add, sub, mul, mulx };
const Bfloat = enum { dot, long, matrix };

fn indexedOp(comptime f: fp.Format, word: u32, aux: u32, kind: Indexed, scalar: bool, q: bool) Op {
    return .{ .word = word, .aux = aux, .run = switch (kind) { inline else => |k|
        switch (scalar) { inline else => |s| switch (q) { inline else => |wide| indexed(f, k, s, wide) } },
    } };
}

fn fhmHandler(q: bool, part: bool, sub: bool, by_element: bool) Handler {
    return switch (q) { inline else => |wide| switch (part) { inline else => |second|
        switch (sub) { inline else => |subtract| switch (by_element) { inline else => |index| fhm(wide, second, subtract, index) } },
    } };
}

fn complexHandler(comptime f: fp.Format, q: bool, rot: u2, add: bool, by_element: bool) Handler {
    return switch (q) { inline else => |wide| switch (rot) { inline else => |rotation|
        switch (add) { inline else => |addition| switch (by_element) { inline else => |index| complex(f, wide, rotation, addition, index) } },
    } };
}

fn bfloatHandler(comptime kind: Bfloat, q: bool, by_element: bool) Handler {
    return switch (q) { inline else => |wide| switch (by_element) { inline else => |index| bfloat(kind, wide, index) } };
}

/// Returns null for every reserved arrangement and unrelated extension.
pub fn decode(word: u32, address: u64) ?Op {
    _ = address;
    const q = word & (1 << 30) != 0;
    const h = (word >> 11) & 1;
    const l = (word >> 21) & 1;
    const mb = (word >> 20) & 1;
    const rm = (word >> 16) & 31;
    const size = (word >> 22) & 3;
    // FMLAL/FMLSL and their second-part forms have different opcodes.
    if (word & 0xbf60fc00 == 0x0e20ec00 or word & 0xbf60fc00 == 0x2e20cc00) {
        return .{ .word = word, .aux = rm << 16, .run = fhmHandler(q, word & (1 << 29) != 0, word & (1 << 23) != 0, false) };
    }
    if (word & 0xbfc0b400 == 0x0f800000 or word & 0xbfc0b400 == 0x2f808000) {
        const aux = ((h * 4 + l * 2 + mb) << 8) | ((rm & 15) << 16);
        return .{ .word = word, .aux = aux, .run = fhmHandler(q, word & (1 << 29) != 0, word & (1 << 14) != 0, true) };
    }
    if (word & 0xbfe0fc00 == 0x2e40fc00)
        return .{ .word = word, .aux = rm << 16, .run = bfloatHandler(.dot, q, false) };
    if (word & 0xbfc0f400 == 0x0f40f000)
        return .{ .word = word, .aux = ((h * 2 + l) << 8) | (rm << 16), .run = bfloatHandler(.dot, q, true) };
    if (word & 0xbfe0fc00 == 0x2ec0fc00)
        return .{ .word = word, .aux = rm << 16, .run = bfloatHandler(.long, q, false) };
    if (word & 0xbfc0f400 == 0x0fc0f000)
        return .{ .word = word, .aux = ((h * 4 + l * 2 + mb) << 8) | ((rm & 15) << 16), .run = bfloatHandler(.long, q, true) };
    if (word & 0xffe0fc00 == 0x6e40ec00)
        return .{ .word = word, .aux = rm << 16, .run = bfloat(.matrix, true, false) };
    const complex_vec = word & 0xbf20e400 == 0x2e00c400;
    const complex_add = word & 0xbf20ec00 == 0x2e00e400;
    const complex_elt = word & 0xbf009400 == 0x2f001000;
    if (complex_vec or complex_add or complex_elt) {
        if (size == 0 or (size == 3 and (!q or complex_elt))) return null;
        if (complex_elt and ((size == 2 and (l != 0 or !q)) or (size == 1 and h != 0 and !q))) return null;
        const rot: u2 = @intCast(if (complex_add) (((word >> 12) & 1) * 2 + 1) else if (complex_elt) ((word >> 13) & 3) else ((word >> 11) & 3));
        const aux = ((if (size == 1) h * 2 + l else h) << 8) | (rm << 16);
        return .{ .word = word, .aux = aux, .run = switch (size) {
            1 => complexHandler(.half, q, rot, complex_add, complex_elt),
            2 => complexHandler(.single, q, rot, complex_add, complex_elt),
            3 => complexHandler(.double, q, rot, complex_add, complex_elt),
            else => unreachable,
        } };
    }
    if (word & 0x8f000400 != 0x0f000000) return null;
    const scalar = word & (1 << 28) != 0;
    if (scalar and !q) return null;
    if (size == 1 or (size == 3 and (l != 0 or (!scalar and !q)))) return null;
    const u = word & (1 << 29) != 0;
    const kind: Indexed = switch ((word >> 12) & 15) {
        1 => if (!u) .add else return null,
        5 => if (!u) .sub else return null,
        9 => if (u) .mulx else .mul,
        else => return null,
    };
    const index = if (size == 0) h * 4 + l * 2 + mb else if (size == 2) h * 2 + l else h;
    const aux = (index << 8) | ((if (size == 0) rm & 15 else rm) << 16);
    return switch (size) {
        0 => indexedOp(.half, word, aux, kind, scalar, q),
        2 => indexedOp(.single, word, aux, kind, scalar, q),
        3 => indexedOp(.double, word, aux, kind, scalar, q),
        else => unreachable,
    };
}

fn indexed(comptime f: fp.Format, comptime kind: Indexed, comptime scalar: bool, comptime q: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) machine.Stop!u64 {
            const T = fp.Raw(f);
            const w = op.word;
            const d: u5 = @truncate(w);
            const n = m.vreg(@truncate(w >> 5));
            const acc = m.vreg(d);
            const other = m.vreg(@truncate(op.aux >> 16));
            const b = simd.element(T, other, (op.aux >> 8) & 7);
            const count: usize = if (scalar) 1 else (if (q) @as(usize, 128) else 64) / @bitSizeOf(T);
            var env = fp.Env.init(m.regs.fpcr);
            var result: u128 = if (scalar and env.nep()) (if (kind == .add or kind == .sub) acc else n) else 0;
            for (0..count) |e| {
                const a = simd.element(T, n, e);
                const value = switch (kind) {
                    .add => env.mulAdd(f, simd.element(T, acc, e), a, b),
                    .sub => env.mulAdd(f, simd.element(T, acc, e), env.neg(f, a), b),
                    .mul => env.mul(f, a, b),
                    .mulx => env.mulX(f, a, b),
                };
                result = simd.withElement(T, result, e, value);
            }
            m.setVreg(d, result);
            env.commit(m);
            return pc + 4;
        }
    }.run;
}

fn fhm(comptime q: bool, comptime part: bool, comptime sub: bool, comptime by_element: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) machine.Stop!u64 {
            const d: u5 = @truncate(op.word);
            const n = m.vreg(@truncate(op.word >> 5));
            const other = m.vreg(@truncate(op.aux >> 16));
            const acc = m.vreg(d);
            const count: usize = if (q) 4 else 2;
            const start: usize = if (part) count else 0;
            var env = fp.Env.init(m.regs.fpcr);
            var result: u128 = 0;
            for (0..count) |e| {
                var a = simd.element(u16, n, start + e);
                if (sub) a = env.neg(.half, a);
                const b = simd.element(u16, other, if (by_element) (op.aux >> 8) & 7 else start + e);
                result = simd.withElement(u32, result, e, env.mulAddH(simd.element(u32, acc, e), a, b));
            }
            simd.writeVector(m, d, result, q);
            env.commit(m);
            return pc + 4;
        }
    }.run;
}

fn complex(comptime f: fp.Format, comptime q: bool, comptime rot: u2, comptime add: bool, comptime by_element: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) machine.Stop!u64 {
            const T = fp.Raw(f);
            const w = op.word;
            const d: u5 = @truncate(w);
            const n = m.vreg(@truncate(w >> 5));
            const other = m.vreg(@truncate(op.aux >> 16));
            const acc = m.vreg(d);
            const count: usize = (if (q) @as(usize, 128) else 64) / (2 * @bitSizeOf(T));
            var env = fp.Env.init(m.regs.fpcr);
            var result: u128 = 0;
            for (0..count) |e| {
                const j = if (by_element) (op.aux >> 8) & 3 else e;
                const real = simd.element(T, other, 2 * j);
                const imag = simd.element(T, other, 2 * j + 1);
                const a = simd.element(T, n, 2 * e + (rot & 1));
                const br = switch (rot) { 0 => real, 1 => env.neg(f, imag), 2 => env.neg(f, real), 3 => imag };
                const bi = switch (rot) { 0 => imag, 1 => real, 2 => env.neg(f, imag), 3 => env.neg(f, real) };
                const rr = if (add) env.add(f, simd.element(T, n, 2 * e), br) else env.mulAdd(f, simd.element(T, acc, 2 * e), a, br);
                const ri = if (add) env.add(f, simd.element(T, n, 2 * e + 1), bi) else env.mulAdd(f, simd.element(T, acc, 2 * e + 1), a, bi);
                result = simd.withElement(T, result, 2 * e, rr);
                result = simd.withElement(T, result, 2 * e + 1, ri);
            }
            simd.writeVector(m, d, result, q);
            env.commit(m);
            return pc + 4;
        }
    }.run;
}

fn bfloat(comptime kind: Bfloat, comptime q: bool, comptime by_element: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) machine.Stop!u64 {
            const w = op.word;
            const d: u5 = @truncate(w);
            const n = m.vreg(@truncate(w >> 5));
            const other = m.vreg(@truncate(op.aux >> 16));
            const acc = m.vreg(d);
            var env = fp.Env.init(m.regs.fpcr);
            var result: u128 = 0;
            if (kind == .matrix) {
                result = env.bfMatMulAdd(acc, n, other);
            } else {
                const count: usize = if (kind == .long or q) 4 else 2;
                for (0..count) |e| {
                    const aindex = 2 * e + (if (kind == .long) @as(usize, @intFromBool(q)) else 0);
                    const bindex = if (by_element) (op.aux >> 8) & 7 else aindex;
                    const a = simd.element(u16, n, aindex);
                    const b = simd.element(u16, other, if (kind == .dot and by_element) bindex * 2 else bindex);
                    const sum = simd.element(u32, acc, e);
                    const value = if (kind == .long) env.bfMulAddH(sum, a, b) else env.bfDotAdd(sum, a, simd.element(u16, n, aindex + 1), b, simd.element(u16, other, (if (by_element) bindex * 2 else bindex) + 1));
                    result = simd.withElement(u32, result, e, value);
                }
            }
            simd.writeVector(m, d, result, kind != .dot or q);
            env.commit(m);
            return pc + 4;
        }
    }.run;
}
