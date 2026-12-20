//! Instruction-field extraction and the shared pseudocode functions of the
//! Arm ARM used by more than one instruction group.
const std = @import("std");
const Flags = @import("machine.zig").Flags;

/// Rd/Rt (bits 4:0).
pub inline fn rd(word: u32) u5 {
    return @truncate(word);
}
/// Rn (bits 9:5).
pub inline fn rn(word: u32) u5 {
    return @truncate(word >> 5);
}
/// Ra/Rt2 (bits 14:10).
pub inline fn ra(word: u32) u5 {
    return @truncate(word >> 10);
}
/// Rm/Rs (bits 20:16).
pub inline fn rm(word: u32) u5 {
    return @truncate(word >> 16);
}
/// Unsigned field of `width` bits starting at bit `low`.
pub inline fn field(word: u32, comptime low: u5, comptime width: u6) @Int(.unsigned, width) {
    return @truncate(word >> low);
}

/// SignExtend() of the low `width` bits.
pub inline fn signExtend(value: u64, width: u7) u64 {
    const amount: u6 = @intCast(64 - width);
    return @bitCast(@as(i64, @bitCast(value << amount)) >> amount);
}

pub fn AddResult(comptime T: type) type {
    return struct { value: T, flags: Flags };
}

/// AddWithCarry() for 32- or 64-bit operands.
pub inline fn addWithCarry(comptime T: type, x: T, y: T, carry: bool) AddResult(T) {
    const bits = @bitSizeOf(T);
    const Wide = @Int(.unsigned, bits + 1);
    const sum = @as(Wide, x) + y + @intFromBool(carry);
    const value: T = @truncate(sum);
    return .{ .value = value, .flags = .{
        .n = value >> (bits - 1) == 1,
        .z = value == 0,
        .c = sum >> bits != 0,
        .v = ((x ^ value) & (y ^ value)) >> (bits - 1) == 1,
    } };
}

pub const Shift = enum(u2) { lsl, lsr, asr, ror };

/// ShiftReg() with `amount` already reduced below the operand width.
pub inline fn shift(comptime T: type, value: T, kind: Shift, amount: std.math.Log2Int(T)) T {
    return switch (kind) {
        .lsl => value << amount,
        .lsr => value >> amount,
        .asr => @bitCast(@as(@Int(.signed, @bitSizeOf(T)), @bitCast(value)) >> amount),
        .ror => std.math.rotr(T, value, amount),
    };
}

/// ExtendReg(): `option` is the UXTB..SXTX encoding, `amount` the left shift
/// (0-4). Callers truncate the result to the operation width.
pub inline fn extend(value: u64, option: u3, amount: u3) u64 {
    const extended: u64 = switch (option) {
        0 => @as(u8, @truncate(value)),
        1 => @as(u16, @truncate(value)),
        2 => @as(u32, @truncate(value)),
        3 => value,
        4 => signExtend(value, 8),
        5 => signExtend(value, 16),
        6 => signExtend(value, 32),
        7 => value,
    };
    return extended << amount;
}
