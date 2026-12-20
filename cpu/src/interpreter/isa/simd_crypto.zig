//! Advanced SIMD cryptography, table lookup and lane permutation.
//! Arm ARM AES/SHA operation pseudocode defines register/lane ordering;
//! field arithmetic follows FIPS 197 and SHA functions follow FIPS 180-4/202.
//! Table lookups capture all source registers before writeback, wrap table
//! register lists modulo 32, and clear the upper half for Q=0 results.
const std = @import("std");
const builtin = @import("builtin");
const machine = @import("../machine.zig");
const Machine = machine.Machine;
const Stop = machine.Stop;
const dispatch = @import("../dispatch.zig");
const Op = dispatch.Op;
const Handler = dispatch.Handler;
const bits = @import("../bits.zig");
const simd = @import("../simd.zig");

/// AES rounds on the host's AES-NI when the build target has it; byte i of a
/// guest register is byte i of the XMM register, matching FIPS 197 state order.
const aes_ni = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .aes);
const aesni = struct {
    const V = @Vector(2, u64);
    fn encryptLast(state: u128) u128 {
        return @bitCast(asm ("aesenclast %[key], %[state]"
            : [state] "=x" (-> V),
            : [_] "0" (@as(V, @bitCast(state))),
              [key] "x" (@as(V, @splat(0))),
        ));
    }
    fn decryptLast(state: u128) u128 {
        return @bitCast(asm ("aesdeclast %[key], %[state]"
            : [state] "=x" (-> V),
            : [_] "0" (@as(V, @bitCast(state))),
              [key] "x" (@as(V, @splat(0))),
        ));
    }
    fn encrypt(state: u128) u128 {
        return @bitCast(asm ("aesenc %[key], %[state]"
            : [state] "=x" (-> V),
            : [_] "0" (@as(V, @bitCast(state))),
              [key] "x" (@as(V, @splat(0))),
        ));
    }
    fn inverseMixColumns(state: u128) u128 {
        return @bitCast(asm ("aesimc %[input], %[output]"
            : [output] "=x" (-> V),
            : [input] "x" (@as(V, @bitCast(state))),
        ));
    }
};

const Crypto = enum {
    aese, aesd, aesmc, aesimc,
    sha1c, sha1p, sha1m, sha1su0, sha1h, sha1su1,
    sha256h, sha256h2, sha256su0, sha256su1,
    sha512h, sha512h2, sha512su0, sha512su1,
    eor3, rax1, xar, bcax,
};
const Permute = enum { zip, uzp, trn };

/// Claims only AES/SHA and SIMD permutation/table encodings.
pub fn decode(word: u32, _: u64) ?Op {
    const kind: ?Crypto = switch (word & 0xfffffc00) {
        0x4e284800 => .aese, 0x4e285800 => .aesd,
        0x4e286800 => .aesmc, 0x4e287800 => .aesimc,
        0x5e280800 => .sha1h, 0x5e281800 => .sha1su1,
        0x5e282800 => .sha256su0, 0xcec08000 => .sha512su0,
        else => switch (word & 0xffe0fc00) {
            0x5e000000 => .sha1c, 0x5e001000 => .sha1p,
            0x5e002000 => .sha1m, 0x5e003000 => .sha1su0,
            0x5e004000 => .sha256h, 0x5e005000 => .sha256h2,
            0x5e006000 => .sha256su1,
            0xce608000 => .sha512h, 0xce608400 => .sha512h2,
            0xce608800 => .sha512su1, 0xce608c00 => .rax1,
            else => switch (word & 0xffe08000) {
                0xce000000 => .eor3, 0xce200000 => .bcax,
                else => if (word & 0xffe00000 == 0xce800000) .xar else null,
            },
        },
    };
    if (kind) |k| return .{ .run = switch (k) { inline else => |c| crypto(c) }, .word = word, .aux = (word >> 10) & 63 };
    const q = word & (1 << 30) != 0;
    if (word & 0xbfe08400 == 0x2e000000) {
        const offset = bits.field(word, 11, 4);
        if (!q and offset >= 8) return null;
        return .{ .run = if (q) extract(true) else extract(false), .word = word, .aux = @as(u32, offset) * 8 };
    }
    if (word & 0xbfe08c00 == 0x0e000000) {
        const extend = word & (1 << 12) != 0;
        const count: u3 = @as(u3, @intCast(bits.field(word, 13, 2))) + 1;
        return .{ .run = switch (q) { inline else => |wide| switch (extend) { inline else => |ext| switch (count) {
            inline 1...4 => |len| table(wide, ext, len), else => unreachable,
        } } }, .word = word };
    }
    if (word & 0xbf208c00 != 0x0e000800) return null;
    const size = bits.field(word, 22, 2);
    if (!q and size == 3) return null;
    const perm: Permute = switch (bits.field(word, 12, 2)) { 1 => .uzp, 2 => .trn, 3 => .zip, else => return null };
    const second = word & (1 << 14) != 0;
    return .{ .run = switch (perm) { inline else => |p| switch (q) { inline else => |wide| switch (second) { inline else => |hi| switch (size) {
        inline else => |sz| if (!wide and sz == 3) unreachable else permute(p, wide, hi, @Int(.unsigned, 8 << sz)),
    } } } }, .word = word };
}

fn permute(comptime kind: Permute, comptime q: bool, comptime second: bool, comptime T: type) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const n = m.vreg(bits.rn(op.word));
            const other = m.vreg(bits.rm(op.word));
            const mask = comptime value: {
                const count = (if (q) 128 else 64) / @bitSizeOf(T);
                const part: usize = @intFromBool(second);
                var indices: @Vector(128 / @bitSizeOf(T), i32) = @splat(0);
                for (0..count) |i| {
                    const first = switch (kind) { .zip, .trn => i % 2 == 0, .uzp => i < count / 2 };
                    const index: i32 = @intCast(switch (kind) { .zip => part * (count / 2) + i / 2, .uzp => (i % (count / 2)) * 2 + part, .trn => (i / 2) * 2 + part });
                    indices[i] = if (first) index else ~index;
                }
                break :value indices;
            };
            const result = @shuffle(T, simd.lanes(T, n), simd.lanes(T, other), mask);
            simd.writeVector(m, bits.rd(op.word), simd.fromLanes(result), q);
            return pc + 4;
        }
    }.run;
}

fn extract(comptime q: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const n = m.vreg(bits.rn(op.word));
            const other = m.vreg(bits.rm(op.word));
            const shift: u7 = @intCast(op.aux);
            const result = if (q)
                (n >> shift) | (if (shift == 0) 0 else other << @as(u7, @intCast(128 - @as(u8, shift))))
            else
                ((@as(u128, @as(u64, @truncate(n))) | (other << 64)) >> shift) & std.math.maxInt(u64);
            m.setVreg(bits.rd(op.word), result);
            return pc + 4;
        }
    }.run;
}

fn table(comptime q: bool, comptime extend: bool, comptime count: usize) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const d = bits.rd(op.word);
            const n = bits.rn(op.word);
            const indices = m.vreg(bits.rm(op.word));
            const old = m.vreg(d);
            const tables: [count]u128 = value: {
                var regs: [count]u128 = undefined;
                inline for (0..count) |i| regs[i] = m.vreg(n +% @as(u5, @intCast(i)));
                break :value regs;
            };
            var result: u128 = 0;
            inline for (0..if (q) 16 else 8) |i| {
                const index = simd.element(u8, indices, i);
                const byte = if (index < count * 16) simd.element(u8, tables[index / 16], index % 16) else if (extend) simd.element(u8, old, i) else 0;
                result = simd.withElement(u8, result, i, byte);
            }
            m.setVreg(d, result);
            return pc + 4;
        }
    }.run;
}

fn ror(comptime T: type, x: T, amount: std.math.Log2Int(T)) T {
    return std.math.rotr(T, x, amount);
}
fn majority(x: anytype, y: @TypeOf(x), z: @TypeOf(x)) @TypeOf(x) {
    return (x & y) ^ (x & z) ^ (y & z);
}
fn choose(x: anytype, y: @TypeOf(x), z: @TypeOf(x)) @TypeOf(x) {
    return (x & y) ^ (~x & z);
}
fn big0(comptime T: type, x: T) T {
    return if (T == u32) ror(T, x, 2) ^ ror(T, x, 13) ^ ror(T, x, 22) else ror(T, x, 28) ^ ror(T, x, 34) ^ ror(T, x, 39);
}
fn big1(comptime T: type, x: T) T {
    return if (T == u32) ror(T, x, 6) ^ ror(T, x, 11) ^ ror(T, x, 25) else ror(T, x, 14) ^ ror(T, x, 18) ^ ror(T, x, 41);
}
fn small0(comptime T: type, x: T) T {
    return if (T == u32) ror(T, x, 7) ^ ror(T, x, 18) ^ (x >> 3) else ror(T, x, 1) ^ ror(T, x, 8) ^ (x >> 7);
}
fn small1(comptime T: type, x: T) T {
    return if (T == u32) ror(T, x, 17) ^ ror(T, x, 19) ^ (x >> 10) else ror(T, x, 19) ^ ror(T, x, 61) ^ (x >> 6);
}

fn crypto(comptime kind: Crypto) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const d = bits.rd(op.word);
            const w = m.vreg(d);
            const x = m.vreg(bits.rn(op.word));
            const y = m.vreg(bits.rm(op.word));
            var result: u128 = 0;
            switch (kind) {
                .aese, .aesd => {
                    const input = w ^ x;
                    if (aes_ni) {
                        // AESENCLAST/AESDECLAST with a zero round key apply
                        // exactly (Inv)ShiftRows + (Inv)SubBytes, which commute.
                        result = if (kind == .aese) aesni.encryptLast(input) else aesni.decryptLast(input);
                    } else inline for (0..16) |i| {
                        const row = i % 4;
                        const col = i / 4;
                        const src = row + 4 * ((col + (if (kind == .aese) row else (4 - row))) % 4);
                        const byte = simd.element(u8, input, src);
                        result = simd.withElement(u8, result, i, if (kind == .aese) sbox[byte] else inv_sbox[byte]);
                    }
                },
                .aesmc, .aesimc => {
                    if (aes_ni) {
                        // MixColumns(x) = AESENC(AESDECLAST(x, 0), 0): the byte
                        // substitutions and row shifts cancel. AESIMC is direct.
                        result = if (kind == .aesmc) aesni.encrypt(aesni.decryptLast(x)) else aesni.inverseMixColumns(x);
                    } else inline for (0..4) |col| inline for (0..4) |row| {
                        var byte: u8 = 0;
                        inline for (0..4) |j| {
                            const coefficient = if (kind == .aesmc) ([4]u8{ 2, 3, 1, 1 })[(j + 4 - row) % 4] else ([4]u8{ 14, 11, 13, 9 })[(j + 4 - row) % 4];
                            byte ^= gfScale(simd.element(u8, x, 4 * col + j), coefficient);
                        }
                        result = simd.withElement(u8, result, 4 * col + row, byte);
                    };
                },
                .sha1c, .sha1p, .sha1m => {
                    var state: [4]u32 = @bitCast(w);
                    var e: u32 = @truncate(x);
                    inline for (0..4) |i| {
                        const f = switch (kind) { .sha1c => choose(state[1], state[2], state[3]), .sha1p => state[1] ^ state[2] ^ state[3], .sha1m => majority(state[1], state[2], state[3]), else => unreachable };
                        const a = ror(u32, state[0], 27) +% f +% e +% simd.element(u32, y, i);
                        e = state[3];
                        state[3] = state[2];
                        state[2] = ror(u32, state[1], 2);
                        state[1] = state[0];
                        state[0] = a;
                    }
                    result = @bitCast(state);
                },
                .sha1h => result = ror(u32, @truncate(x), 2),
                .sha1su0 => result = w ^ y ^ ((w >> 64) | (x << 64)),
                .sha1su1 => {
                    const t = w ^ (x >> 32);
                    inline for (0..4) |i| result = simd.withElement(u32, result, i, ror(u32, simd.element(u32, t, i), 31));
                    result ^= @as(u128, ror(u32, @truncate(t), 30)) << 96;
                },
                .sha256h, .sha256h2 => {
                    var abcd: [4]u32 = @bitCast(if (kind == .sha256h) w else x);
                    var efgh: [4]u32 = @bitCast(if (kind == .sha256h) x else w);
                    inline for (0..4) |i| {
                        const t = efgh[3] +% big1(u32, efgh[0]) +% choose(efgh[0], efgh[1], efgh[2]) +% simd.element(u32, y, i);
                        const a = t +% big0(u32, abcd[0]) +% majority(abcd[0], abcd[1], abcd[2]);
                        efgh[3] = efgh[2];
                        efgh[2] = efgh[1];
                        efgh[1] = efgh[0];
                        efgh[0] = abcd[3] +% t;
                        abcd[3] = abcd[2];
                        abcd[2] = abcd[1];
                        abcd[1] = abcd[0];
                        abcd[0] = a;
                    }
                    result = @bitCast(if (kind == .sha256h) abcd else efgh);
                },
                .sha256su0 => {
                    const t = (w >> 32) | (x << 96);
                    inline for (0..4) |i| result = simd.withElement(u32, result, i, simd.element(u32, w, i) +% small0(u32, simd.element(u32, t, i)));
                },
                .sha256su1 => {
                    const t = (x >> 32) | (y << 96);
                    inline for (0..4) |i| {
                        const source = if (i < 2) simd.element(u32, y, i + 2) else simd.element(u32, result, i - 2);
                        result = simd.withElement(u32, result, i, simd.element(u32, w, i) +% simd.element(u32, t, i) +% small1(u32, source));
                    }
                },
                .sha512h, .sha512h2 => {
                    const xl = simd.element(u64, x, 0);
                    const xh = simd.element(u64, x, 1);
                    const yl = simd.element(u64, y, 0);
                    const yh = simd.element(u64, y, 1);
                    const wh = simd.element(u64, w, 1);
                    const wl = simd.element(u64, w, 0);
                    if (kind == .sha512h) {
                        const hi = wh +% big1(u64, yh) +% choose(yh, xl, xh);
                        const t = hi +% yl;
                        result = @as(u128, hi) << 64 | (wl +% big1(u64, t) +% choose(t, yh, xl));
                    } else {
                        const hi = wh +% big0(u64, yl) +% majority(xl, yh, yl);
                        result = @as(u128, hi) << 64 | (wl +% big0(u64, hi) +% majority(hi, yl, yh));
                    }
                },
                .sha512su0 => {
                    result = simd.withElement(u64, result, 0, simd.element(u64, w, 0) +% small0(u64, simd.element(u64, w, 1)));
                    result = simd.withElement(u64, result, 1, simd.element(u64, w, 1) +% small0(u64, simd.element(u64, x, 0)));
                },
                .sha512su1 => inline for (0..2) |i| {
                    result = simd.withElement(u64, result, i, simd.element(u64, w, i) +% small1(u64, simd.element(u64, x, i)) +% simd.element(u64, y, i));
                },
                .eor3 => result = x ^ y ^ m.vreg(@truncate(op.word >> 10)),
                .bcax => result = x ^ (y & ~m.vreg(@truncate(op.word >> 10))),
                .rax1, .xar => inline for (0..2) |i| {
                    const a = simd.element(u64, x, i);
                    const b = simd.element(u64, y, i);
                    const lane = if (kind == .rax1) a ^ ror(u64, b, 63) else ror(u64, a ^ b, @intCast(op.aux));
                    result = simd.withElement(u64, result, i, lane);
                },
            }
            m.setVreg(d, result);
            return pc + 4;
        }
    }.run;
}

fn xtime(a: u8) u8 {
    return (a << 1) ^ (if (a & 0x80 != 0) @as(u8, 0x1b) else 0);
}
fn gfScale(a: u8, comptime coefficient: u8) u8 {
    return switch (coefficient) {
        1 => a,
        2 => xtime(a),
        3 => xtime(a) ^ a,
        9 => xtime(xtime(xtime(a))) ^ a,
        11 => xtime(xtime(xtime(a))) ^ xtime(a) ^ a,
        13 => xtime(xtime(xtime(a))) ^ xtime(xtime(a)) ^ a,
        14 => xtime(xtime(xtime(a))) ^ xtime(xtime(a)) ^ xtime(a),
        else => unreachable,
    };
}

// FIPS 197, sections 4.2 and 5.1.1: Rijndael field and affine map.
fn gfMul(a: u8, b: u8) u8 {
    var x = a;
    var y = b;
    var result: u8 = 0;
    for (0..8) |_| {
        if (y & 1 != 0) result ^= x;
        x = (x << 1) ^ (if (x & 0x80 != 0) @as(u8, 0x1b) else 0);
        y >>= 1;
    }
    return result;
}
const sbox: [256]u8 = makeSbox();
const inv_sbox: [256]u8 = inverse: {
    var table_values: [256]u8 = undefined;
    for (sbox, 0..) |value, i| table_values[value] = @intCast(i);
    break :inverse table_values;
};
fn makeSbox() [256]u8 {
    @setEvalBranchQuota(100000);
    var values: [256]u8 = undefined;
    for (&values, 0..) |*value, i| {
        var inverse: u8 = 1;
        var power: u8 = @intCast(i);
        var exponent: u8 = 254;
        while (exponent != 0) : (exponent >>= 1) {
            if (exponent & 1 != 0) inverse = gfMul(inverse, power);
            power = gfMul(power, power);
        }
        value.* = inverse ^ std.math.rotl(u8, inverse, 1) ^ std.math.rotl(u8, inverse, 2) ^ std.math.rotl(u8, inverse, 3) ^ std.math.rotl(u8, inverse, 4) ^ 0x63;
    }
    return values;
}
