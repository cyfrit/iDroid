//! A64 integer register instructions, following Arm's instruction pseudocode.
//! Allocation audit: https://www.scs.stanford.edu/~zyedidia/arm64/encodingindex.html
//! MTE helpers: https://www.scs.stanford.edu/~zyedidia/arm64/shared_pseudocode.html
const std = @import("std");
const bits = @import("../bits.zig");
const Machine = @import("../machine.zig").Machine;
const Stop = @import("../machine.zig").Stop;
const dispatch = @import("../dispatch.zig");
const Op = dispatch.Op;
const Handler = dispatch.Handler;

/// Decodes allocated, enabled integer register encodings.
pub fn decode(word: u32, _: u64) ?Op {
    return if (word >> 31 == 0) decodeWidth(u32, word) else decodeWidth(u64, word);
}

fn decodeWidth(comptime T: type, word: u32) ?Op {
    const width = @bitSizeOf(T);
    const kind = bits.field(word, 29, 2);
    const shift = bits.field(word, 22, 2);
    const amount = bits.field(word, 10, 6);
    // SUBPS is the only allocated S=1 two-source encoding.
    if (word & 0xffe0fc00 == 0xbac00000) return .{ .run = subtractPointer(true), .word = word };
    if (word & 0x1f000000 == 0x0a000000) {
        if (amount >= width) return null;
        inline for (0..4) |k| inline for (0..4) |s| inline for (0..2) |inv| {
            if (kind == k and shift == s and bits.field(word, 21, 1) == inv)
                return .{ .run = logical(T, k, @enumFromInt(s), inv != 0), .word = word, .aux = amount };
        };
    }
    if (word & 0x1f200000 == 0x0b000000) {
        if (shift == 3 or amount >= width) return null;
        inline for (0..4) |k| inline for (0..3) |s| {
            if (kind == k and shift == s) return .{ .run = addRegister(T, k & 2 != 0, k & 1 != 0, .shifted, s), .word = word, .aux = amount };
        };
    }
    if (word & 0x1fe00000 == 0x0b200000) {
        const extend = bits.field(word, 13, 3);
        const scale = bits.field(word, 10, 3);
        if (scale > 4) return null;
        inline for (0..4) |k| inline for (0..8) |e| {
            if (kind == k and extend == e) return .{ .run = addRegister(T, k & 2 != 0, k & 1 != 0, .extended, e), .word = word, .aux = scale };
        };
    }
    if (word & 0x1fe0fc00 == 0x1a000000) {
        inline for (0..4) |k| if (kind == k) return .{ .run = addRegister(T, k & 2 != 0, k & 1 != 0, .carry, 0), .word = word };
    }
    if (T == u64 and word & 0xbfe0e000 == 0x9a002000) {
        return .{ .run = if (bits.field(word, 30, 1) == 0) pointerAdd(false) else pointerAdd(true), .word = word, .aux = bits.field(word, 10, 3) };
    }
    if (word & 0xffe07c10 == 0xba000400) {
        return .{ .run = rmif, .word = word, .aux = bits.field(word, 15, 6), .imm = @as(u64, bits.field(word, 0, 4)) << 28 };
    }
    if (word & 0xffffbc1f == 0x3a00080d) {
        return .{ .run = if (bits.field(word, 14, 1) == 0) setf(8) else setf(16), .word = word };
    }
    if (word & 0x3fe00410 == 0x3a400000) {
        inline for (0..2) |sub| inline for (0..2) |imm| {
            if (bits.field(word, 30, 1) == sub and bits.field(word, 11, 1) == imm)
                return .{ .run = compare(T, sub != 0, imm != 0), .word = word, .aux = bits.field(word, 12, 4), .imm = @as(u64, bits.field(word, 0, 4)) << 28 };
        };
    }
    if (word & 0x3fe00800 == 0x1a800000) {
        inline for (0..2) |inv| inline for (0..2) |inc| {
            if (bits.field(word, 30, 1) == inv and bits.field(word, 10, 1) == inc)
                return .{ .run = select(T, inv != 0, inc != 0), .word = word, .aux = bits.field(word, 12, 4) };
        };
    }
    if (word & 0x7fff0000 == 0x5ac00000) {
        const opcode = bits.field(word, 10, 6);
        if (T == u32 and opcode == 3) return null;
        inline for (0..9) |k| if (opcode == k) return .{ .run = oneSource(T, k), .word = word };
    }
    if (word & 0x7fe00000 == 0x1ac00000) {
        const opcode = bits.field(word, 10, 6);
        if (T == u64) {
            if (opcode == 0) return .{ .run = subtractPointer(false), .word = word };
            if (opcode == 4) return .{ .run = insertRandomTag, .word = word };
            if (opcode == 5) return .{ .run = tagMaskInsert, .word = word };
        }
        inline for (.{ 2, 3, 8, 9, 10, 11, 24, 25, 26, 27 }) |k| {
            if (opcode == k) return .{ .run = twoSource(T, k), .word = word };
        }
        inline for (0..8) |k| {
            if (opcode == 16 + k and (T == u64) == (k & 3 == 3)) return .{ .run = crc(k & 3, k & 4 != 0), .word = word };
        }
    }
    if (word & 0x7f000000 == 0x1b000000) {
        const opcode = bits.field(word, 21, 3);
        const sub = bits.field(word, 15, 1);
        if (T == u32 and opcode != 0) return null;
        inline for (.{ 0, 1, 2, 3, 5, 6 }) |k| inline for (0..2) |s| {
            if ((T == u64 or k == 0) and ((k != 2 and k != 6) or s == 0)) {
                if (opcode == k and sub == s) return .{ .run = multiply(T, k, s != 0), .word = word };
            }
        };
    }
    return null;
}

fn subtractPointer(comptime flags: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            // Sign-extend each 56-bit address before the 64-bit subtraction.
            // In particular, the result is not truncated back to 56 bits.
            const a = bits.signExtend(m.xsp(bits.rn(op.word)), 56);
            const b = bits.signExtend(m.xsp(bits.rm(op.word)), 56);
            const result = bits.addWithCarry(u64, a, ~b, true);
            if (flags) m.setFlags(result.flags);
            m.setX(bits.rd(op.word), result.value);
            return pc + 4;
        }
    }.run;
}

fn tagMaskInsert(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
    const tag: u4 = @truncate(m.xsp(bits.rn(op.word)) >> 56);
    m.setX(bits.rd(op.word), m.x(bits.rm(op.word)) | (@as(u64, 1) << tag));
    return pc + 4;
}

// Arm AArch64_NextRandomTagBit/RandomTag and ChooseNonExcludedTag, with MTE
// enabled, GCR_EL1.RRND=0 and GCR_EL1.Exclude=0. RGSR seed/tag live in the
// saved architectural register state. All-excluded still advances SEED and
// sets TAG to zero, just as the RRND=0 pseudocode requires.
fn insertRandomTag(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
    const base = m.xsp(bits.rn(op.word));
    const exclude: u16 = @truncate(m.x(bits.rm(op.word)));
    var offset: u4 = 0;
    inline for (0..4) |i| {
        const seed = m.regs.rgsr_seed;
        const top: u1 = @truncate((seed >> 5) ^ (seed >> 3) ^ (seed >> 2) ^ seed);
        m.regs.rgsr_seed = (@as(u16, top) << 15) | (seed >> 1);
        offset |= @as(u4, top) << i;
    }
    var tag: u4 = @truncate(m.regs.rgsr_tag);
    if (exclude == 0xffff) {
        tag = 0;
    } else if (offset == 0) {
        while (exclude & (@as(u16, 1) << tag) != 0) tag +%= 1;
    } else {
        while (offset != 0) : (offset -= 1) {
            tag +%= 1;
            while (exclude & (@as(u16, 1) << tag) != 0) tag +%= 1;
        }
    }
    m.regs.rgsr_tag = tag;
    m.setXsp(bits.rd(op.word), (base & ~@as(u64, 0x0f00000000000000)) | (@as(u64, tag) << 56));
    return pc + 4;
}

fn logical(comptime T: type, comptime kind: u2, comptime shift: bits.Shift, comptime invert: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const a: T = @truncate(m.x(bits.rn(op.word)));
            const shifted = bits.shift(T, @truncate(m.x(bits.rm(op.word))), shift, @intCast(op.aux));
            const b = if (invert) ~shifted else shifted;
            const result = switch (kind) { 0, 3 => a & b, 1 => a | b, 2 => a ^ b };
            if (kind == 3) m.setFlags(.{ .n = result >> (@bitSizeOf(T) - 1) != 0, .z = result == 0 });
            m.setX(bits.rd(op.word), result);
            return pc + 4;
        }
    }.run;
}

const AddMode = enum { shifted, extended, carry };
fn addRegister(comptime T: type, comptime subtract: bool, comptime flags: bool, comptime mode: AddMode, comptime transform: u3) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const a: T = @truncate(if (mode == .extended) m.xsp(bits.rn(op.word)) else m.x(bits.rn(op.word)));
            const source = m.x(bits.rm(op.word));
            const b: T = switch (mode) {
                .shifted => bits.shift(T, @truncate(source), @enumFromInt(transform), @intCast(op.aux)),
                .extended => @truncate(bits.extend(source, transform, @intCast(op.aux))),
                .carry => @truncate(source),
            };
            const result = bits.addWithCarry(T, a, if (subtract) ~b else b, if (mode == .carry) m.flags().c else subtract);
            if (flags) m.setFlags(result.flags);
            if (mode == .extended and !flags) m.setXsp(bits.rd(op.word), result.value) else m.setX(bits.rd(op.word), result.value);
            return pc + 4;
        }
    }.run;
}

fn checkedPointer(result: u64, base: u64, overflow: bool) u64 {
    if (overflow or result >> 56 != base >> 56 or ((base >> 55) ^ (base >> 54)) & 1 != 0)
        return (result & 0x003fffffffffffff) | (base & 0xff80000000000000) | ((~base & 0x0080000000000000) >> 1);
    return result;
}

fn pointerAdd(comptime subtract: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const base = m.xsp(bits.rn(op.word));
            const offset = m.x(bits.rm(op.word)) << @as(u6, @intCast(op.aux));
            const result = if (subtract) base -% offset else base +% offset;
            m.setXsp(bits.rd(op.word), checkedPointer(result, base, false));
            return pc + 4;
        }
    }.run;
}

fn rmif(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
    const rotated = std.math.rotr(u64, m.x(bits.rn(op.word)), @as(u6, @intCast(op.aux)));
    const mask: u32 = @intCast(op.imm);
    m.regs.nzcv = (m.regs.nzcv & ~mask) | ((@as(u32, @truncate(rotated)) << 28) & mask);
    return pc + 4;
}

fn setf(comptime width: u5) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const value = m.w(bits.rn(op.word));
            m.setFlags(.{ .n = (value >> (width - 1)) & 1 != 0, .z = value & ((@as(u32, 1) << width) - 1) == 0, .c = m.flags().c, .v = ((value >> width) ^ (value >> (width - 1))) & 1 != 0 });
            return pc + 4;
        }
    }.run;
}

fn compare(comptime T: type, comptime subtract: bool, comptime immediate: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            if (m.conditionHolds(@intCast(op.aux))) {
                const a: T = @truncate(m.x(bits.rn(op.word)));
                const b: T = if (immediate) bits.rm(op.word) else @truncate(m.x(bits.rm(op.word)));
                m.setFlags(bits.addWithCarry(T, a, if (subtract) ~b else b, subtract).flags);
            } else m.regs.nzcv = @intCast(op.imm);
            return pc + 4;
        }
    }.run;
}

fn select(comptime T: type, comptime invert: bool, comptime increment: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const a: T = @truncate(m.x(bits.rn(op.word)));
            const b: T = @truncate(m.x(bits.rm(op.word)));
            const alternate = (if (invert) ~b else b) +% @as(T, @intFromBool(increment));
            m.setX(bits.rd(op.word), if (m.conditionHolds(@intCast(op.aux))) a else alternate);
            return pc + 4;
        }
    }.run;
}

fn oneSource(comptime T: type, comptime kind: u4) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const a: T = @truncate(m.x(bits.rn(op.word)));
            const S = @Int(.signed, @bitSizeOf(T));
            const result: T = switch (kind) {
                0 => @bitReverse(a),
                1 => ((a & (std.math.maxInt(T) / 0xff * 0xff)) >> 8) & (std.math.maxInt(T) / 0xffff * 0xff) | ((a & (std.math.maxInt(T) / 0xffff * 0xff)) << 8),
                2 => if (T == u32) @byteSwap(a) else (@as(u64, @byteSwap(@as(u32, @truncate(a)))) | (@as(u64, @byteSwap(@as(u32, @truncate(a >> 32)))) << 32)),
                3 => @byteSwap(a),
                4 => @clz(a),
                5 => @clz(if (@as(S, @bitCast(a)) < 0) ~a else a) - 1,
                6 => @ctz(a),
                7 => @popCount(a),
                8 => if (@as(S, @bitCast(a)) < 0) 0 -% a else a,
                else => unreachable,
            };
            m.setX(bits.rd(op.word), result);
            return pc + 4;
        }
    }.run;
}

fn twoSource(comptime T: type, comptime kind: u5) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const a: T = @truncate(m.x(bits.rn(op.word)));
            const b: T = @truncate(m.x(bits.rm(op.word)));
            const S = @Int(.signed, @bitSizeOf(T));
            const sa: S = @bitCast(a);
            const sb: S = @bitCast(b);
            const result: T = switch (kind) {
                2 => if (b == 0) 0 else a / b,
                3 => if (sb == 0) 0 else if (sa == std.math.minInt(S) and sb == -1) a else @bitCast(@divTrunc(sa, sb)),
                8...11 => bits.shift(T, a, @enumFromInt(kind - 8), @truncate(b)),
                24 => @bitCast(@max(sa, sb)),
                25 => @max(a, b),
                26 => @bitCast(@min(sa, sb)),
                27 => @min(a, b),
                else => unreachable,
            };
            m.setX(bits.rd(op.word), result);
            return pc + 4;
        }
    }.run;
}

fn crc(comptime size: u2, comptime castagnoli: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const accumulator = m.w(bits.rn(op.word));
            const data = m.x(bits.rm(op.word));
            m.setW(bits.rd(op.word), if (castagnoli and crc32c_instruction)
                crc32cHost(size, accumulator, data)
            else
                crcTable(castagnoli, size, accumulator, data));
            return pc + 4;
        }
    }.run;
}

/// The x86 SSE4.2 CRC32 instruction is the same reflected, uninverted
/// CRC-32C accumulation as CRC32C*.
const crc32c_instruction = @import("builtin").cpu.arch == .x86_64 and @import("builtin").cpu.has(.x86, .crc32);
fn crc32cHost(comptime size: u2, accumulator: u32, data: u64) u32 {
    return switch (size) {
        0 => asm ("crc32b %[data], %[acc]" : [acc] "=r" (-> u32) : [_] "0" (accumulator), [data] "r" (@as(u8, @truncate(data)))),
        1 => asm ("crc32w %[data], %[acc]" : [acc] "=r" (-> u32) : [_] "0" (accumulator), [data] "r" (@as(u16, @truncate(data)))),
        2 => asm ("crc32l %[data], %[acc]" : [acc] "=r" (-> u32) : [_] "0" (accumulator), [data] "r" (@as(u32, @truncate(data)))),
        3 => @truncate(asm ("crc32q %[data], %[acc]" : [acc] "=r" (-> u64) : [_] "0" (@as(u64, accumulator)), [data] "r" (data))),
    };
}

/// Byte-at-a-time reflected CRC; each table entry is eight steps of the
/// architectural bit-serial update.
fn crcTable(comptime castagnoli: bool, comptime size: u2, initial: u32, data: u64) u32 {
    const table = comptime crcBytes(if (castagnoli) 0x82f63b78 else 0xedb88320);
    var accumulator = initial;
    inline for (0..(@as(usize, 1) << size)) |index| {
        const byte: u8 = @truncate(data >> (index * 8));
        accumulator = (accumulator >> 8) ^ table[@as(u8, @truncate(accumulator)) ^ byte];
    }
    return accumulator;
}
fn crcBytes(comptime polynomial: u32) [256]u32 {
    @setEvalBranchQuota(4096);
    var table: [256]u32 = undefined;
    for (&table, 0..) |*entry, index| {
        var value: u32 = @intCast(index);
        for (0..8) |_| value = (value >> 1) ^ (if (value & 1 != 0) polynomial else 0);
        entry.* = value;
    }
    return table;
}

fn multiply(comptime T: type, comptime kind: u3, comptime subtract: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const a: T = @truncate(m.x(bits.rn(op.word)));
            const b: T = @truncate(m.x(bits.rm(op.word)));
            const addend: T = if (kind == 2 or kind == 6) 0 else @truncate(m.x(bits.ra(op.word)));
            const signed_product = if (kind == 2 or kind == 3) @as(i128, @as(i64, @bitCast(a))) * @as(i128, @as(i64, @bitCast(b))) else 0;
            const product: T = switch (kind) {
                0 => a *% b,
                1 => @bitCast(@as(i64, @as(i32, @bitCast(@as(u32, @truncate(a))))) * @as(i64, @as(i32, @bitCast(@as(u32, @truncate(b)))))),
                2 => @truncate(@as(u128, @bitCast(signed_product)) >> 64),
                3 => @truncate(@as(u128, @bitCast(signed_product))),
                5 => @as(u64, @as(u32, @truncate(a))) * @as(u64, @as(u32, @truncate(b))),
                6 => @truncate((@as(u128, a) * b) >> 64),
                else => unreachable,
            };
            var result: T = if (kind == 2 or kind == 6) product else if (subtract) addend -% product else addend +% product;
            if (kind == 3) result = checkedPointer(result, addend, signed_product != @as(i64, @bitCast(product)));
            m.setX(bits.rd(op.word), result);
            return pc + 4;
        }
    }.run;
}
