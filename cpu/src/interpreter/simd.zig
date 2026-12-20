//! Lane access and result write-back shared by the Advanced SIMD and
//! floating-point instruction families. Element 0 is the least significant
//! lane of a 128-bit register, matching the architecture's Elem[] order.
const Machine = @import("machine.zig").Machine;

/// FPSR.QC, the cumulative saturation flag.
pub const qc: u32 = 1 << 27;

/// A register as `@Vector` lanes of `T`, so element-wise operations can use
/// host SIMD.
pub fn Lanes(comptime T: type) type {
    return @Vector(128 / @bitSizeOf(T), T);
}
pub inline fn lanes(comptime T: type, value: u128) Lanes(T) {
    return @bitCast(value);
}
pub inline fn fromLanes(value: anytype) u128 {
    return @bitCast(value);
}

pub inline fn element(comptime T: type, value: u128, index: usize) T {
    return @truncate(value >> @intCast(index * @bitSizeOf(T)));
}
pub inline fn withElement(comptime T: type, value: u128, index: usize, item: T) u128 {
    const Bits = @Int(.unsigned, @bitSizeOf(T));
    const shift: u7 = @intCast(index * @bitSizeOf(T));
    const mask = @as(u128, ~@as(Bits, 0)) << shift;
    return (value & ~mask) | (@as(u128, @as(Bits, @bitCast(item))) << shift);
}

/// Writes a vector result. 64-bit forms (Q = 0) clear bits 127:64.
pub inline fn writeVector(m: *Machine, n: u5, value: u128, q: bool) void {
    m.setVreg(n, if (q) value else @as(u64, @truncate(value)));
}
/// Writes a scalar result of any width, clearing the rest of the register.
pub inline fn writeScalar(m: *Machine, n: u5, value: anytype) void {
    const Bits = @Int(.unsigned, @bitSizeOf(@TypeOf(value)));
    m.setVreg(n, @as(Bits, @bitCast(value)));
}

pub inline fn setSaturated(m: *Machine) void {
    m.regs.fpsr |= qc;
}
