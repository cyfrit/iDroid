//! A64 integer immediate instructions, following Arm's instruction pseudocode.
//! Allocation audit: https://www.scs.stanford.edu/~zyedidia/arm64/encodingindex.html
//! MTE arithmetic uses GCR_EL1.Exclude=0 and keeps the TBI-disabled memory model.
const std = @import("std");
const bits = @import("../bits.zig");
const Machine = @import("../machine.zig").Machine;
const Stop = @import("../machine.zig").Stop;
const dispatch = @import("../dispatch.zig");
const Op = dispatch.Op;
const Handler = dispatch.Handler;

/// Decodes allocated, enabled integer immediate encodings.
pub fn decode(word: u32, address: u64) ?Op {
    if (word & 0x1f000000 == 0x10000000) {
        const displacement = bits.signExtend((@as(u64, bits.field(word, 5, 19)) << 2) | bits.field(word, 29, 2), 21);
        const target = if (word >> 31 == 0) address +% displacement else (address & ~@as(u64, 4095)) +% (displacement << 12);
        return .{ .run = adr, .word = word, .imm = target };
    }
    return if (word >> 31 == 0) decodeWidth(u32, word) else decodeWidth(u64, word);
}

fn decodeWidth(comptime T: type, word: u32) ?Op {
    const width = @bitSizeOf(T);
    const opc = bits.field(word, 29, 2);
    if (word & 0x1f800000 == 0x11000000) {
        inline for (0..4) |kind| if (opc == kind) return .{
            .run = addImmediate(T, kind & 2 != 0, kind & 1 != 0),
            .word = word,
            .imm = @as(u64, bits.field(word, 10, 12)) << @as(u6, if (bits.field(word, 22, 1) == 1) 12 else 0),
        };
    }
    // FEAT_MTE: sf=1, S=0; op3[15:14] is architecturally ignored.
    if (word & 0xbfc00000 == 0x91800000) {
        return .{
            .run = if (bits.field(word, 30, 1) == 0) addTag(false) else addTag(true),
            .word = word,
            .imm = @as(u64, bits.field(word, 16, 6)) << 4,
            .aux = bits.field(word, 10, 4),
        };
    }
    if (word & 0x7ff00000 == 0x11c00000) {
        const kind = bits.field(word, 18, 2);
        inline for (0..4) |k| if (kind == k) return .{
            .run = minmax(T, k), .word = word,
            .imm = if (k & 1 == 0) bits.signExtend(bits.field(word, 10, 8), 8) else bits.field(word, 10, 8),
        };
    }
    if (word & 0x1f800000 == 0x12000000) {
        if (T == u32 and bits.field(word, 22, 1) != 0) return null;
        const selector: u7 = (@as(u7, bits.field(word, 22, 1)) << 6) | @as(u6, ~bits.field(word, 10, 6));
        if (selector < 2) return null;
        const len: u3 = @intCast(6 - @clz(selector));
        const size: u7 = @as(u7, 1) << len;
        if (size > width) return null;
        const levels: u6 = @intCast(size - 1);
        const s = bits.field(word, 10, 6) & levels;
        const r = bits.field(word, 16, 6) & levels;
        if (s == levels) return null;
        const element = lowOnes(s + 1);
        const rotated = ((element >> r) | (element << @as(u6, @truncate(size - r)))) & lowOnes(size);
        var mask: u64 = 0;
        var offset: u7 = 0;
        while (offset < width) : (offset += size) mask |= rotated << @as(u6, @intCast(offset));
        inline for (0..4) |kind| if (opc == kind) return .{ .run = logical(T, kind), .word = word, .imm = mask };
    }
    if (word & 0x1f800000 == 0x12800000) {
        const hw = bits.field(word, 21, 2);
        if (opc == 1 or (T == u32 and hw >= 2)) return null;
        const shift: u6 = @as(u6, hw) * 16;
        inline for (.{ 0, 2, 3 }) |kind| if (opc == kind) return .{
            .run = moveWide(T, kind), .word = word,
            .imm = @as(u64, bits.field(word, 5, 16)) << shift, .aux = shift,
        };
    }
    if (word & 0x1f800000 == 0x13000000) {
        const r = bits.field(word, 16, 6);
        const s = bits.field(word, 10, 6);
        if (opc == 3 or bits.field(word, 22, 1) != @intFromBool(T == u64) or r >= width or s >= width) return null;
        const top: u6 = @intCast((@as(u7, s) + width - r) % width);
        const mask: T = std.math.rotr(T, @truncate(lowOnes(@as(u7, s) + 1)), @as(std.math.Log2Int(T), @intCast(r))) & @as(T, @truncate(lowOnes(@as(u7, top) + 1)));
        inline for (0..3) |kind| if (opc == kind) return .{ .run = bitfield(T, kind), .word = word, .imm = mask, .aux = @as(u32, top) << 8 | r };
    }
    if (word & 0x7fa00000 == 0x13800000) {
        const amount = bits.field(word, 10, 6);
        if (bits.field(word, 22, 1) != @intFromBool(T == u64) or amount >= width) return null;
        return .{ .run = extract(T), .word = word, .aux = amount };
    }
    return null;
}

fn lowOnes(count: u7) u64 {
    return if (count == 64) ~@as(u64, 0) else (@as(u64, 1) << @as(u6, @intCast(count))) - 1;
}

fn adr(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
    m.setX(bits.rd(op.word), op.imm);
    return pc + 4;
}

fn addImmediate(comptime T: type, comptime subtract: bool, comptime flags: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const a: T = @truncate(m.xsp(bits.rn(op.word)));
            const b: T = @truncate(op.imm);
            const result = bits.addWithCarry(T, a, if (subtract) ~b else b, subtract);
            if (flags) {
                m.setFlags(result.flags);
                m.setX(bits.rd(op.word), result.value);
            } else m.setXsp(bits.rd(op.word), result.value);
            return pc + 4;
        }
    }.run;
}

// GCR_EL1.Exclude=0: ChooseNonExcludedTag is addition modulo 16 for both
// ADDG and SUBG. The tag is selected from the original base, before address
// arithmetic; only bits 59:56 of the arithmetic result are replaced. Memory
// retains the interpreter's 48-bit, TBI-disabled translation regime.
fn addTag(comptime subtract: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const base = m.xsp(bits.rn(op.word));
            const tag: u4 = @as(u4, @truncate(base >> 56)) +% @as(u4, @intCast(op.aux));
            const address = if (subtract) base -% op.imm else base +% op.imm;
            m.setXsp(bits.rd(op.word), (address & ~@as(u64, 0x0f00000000000000)) | (@as(u64, tag) << 56));
            return pc + 4;
        }
    }.run;
}

fn logical(comptime T: type, comptime kind: u2) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const a: T = @truncate(m.x(bits.rn(op.word)));
            const b: T = @truncate(op.imm);
            const result = switch (kind) { 0, 3 => a & b, 1 => a | b, 2 => a ^ b };
            if (kind == 3) {
                m.setFlags(.{ .n = result >> (@bitSizeOf(T) - 1) != 0, .z = result == 0 });
                m.setX(bits.rd(op.word), result);
            } else m.setXsp(bits.rd(op.word), result);
            return pc + 4;
        }
    }.run;
}

fn moveWide(comptime T: type, comptime kind: u2) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const immediate: T = @truncate(op.imm);
            const result = if (kind == 0) ~immediate else if (kind == 2) immediate else (@as(T, @truncate(m.x(bits.rd(op.word)))) & ~(@as(T, 0xffff) << @as(std.math.Log2Int(T), @intCast(op.aux)))) | immediate;
            m.setX(bits.rd(op.word), result);
            return pc + 4;
        }
    }.run;
}

fn bitfield(comptime T: type, comptime kind: u2) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const src: T = @truncate(m.x(bits.rn(op.word)));
            const mask: T = @truncate(op.imm);
            const value = std.math.rotr(T, src, @as(std.math.Log2Int(T), @truncate(op.aux))) & mask;
            const result: T = if (kind == 0) @truncate(bits.signExtend(value, @as(u7, @intCast(op.aux >> 8)) + 1)) else if (kind == 1) (@as(T, @truncate(m.x(bits.rd(op.word)))) & ~mask) | value else value;
            m.setX(bits.rd(op.word), result);
            return pc + 4;
        }
    }.run;
}

fn extract(comptime T: type) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const lo: T = @truncate(m.x(bits.rm(op.word)));
            const hi: T = @truncate(m.x(bits.rn(op.word)));
            const shift: std.math.Log2Int(T) = @intCast(op.aux);
            m.setX(bits.rd(op.word), if (shift == 0) lo else (lo >> shift) | (hi << (0 -% shift)));
            return pc + 4;
        }
    }.run;
}

fn minmax(comptime T: type, comptime kind: u2) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const C = if (kind & 1 == 0) @Int(.signed, @bitSizeOf(T)) else T;
            const a: C = @bitCast(@as(T, @truncate(m.x(bits.rn(op.word)))));
            const b: C = @bitCast(@as(T, @truncate(op.imm)));
            const result: T = @bitCast(if (kind & 2 == 0) @max(a, b) else @min(a, b));
            m.setX(bits.rd(op.word), result);
            return pc + 4;
        }
    }.run;
}
