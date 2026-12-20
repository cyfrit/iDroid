//! A64 integer and SIMD register memory accesses, exclusives and LSE atomics.
//! Semantics follow the Arm A-profile instruction pseudocode.
const std = @import("std");
const machine = @import("../machine.zig");
const Machine = machine.Machine;
const Stop = machine.Stop;
const dispatch = @import("../dispatch.zig");
const Op = dispatch.Op;
const Handler = dispatch.Handler;
const bits = @import("../bits.zig");
const checkStack = @import("../memory.zig").checkSPAlignment;

const Transfer = enum { store, load, sign_x, sign_w, prefetch };
const Mode = enum { offset, pre, post, register, literal };

/// Decodes the non-structure load/store encoding space.
pub fn decode(word: u32, address: u64) ?Op {
    const size = bits.field(word, 30, 2);
    const vector = bits.field(word, 26, 1) != 0;
    const opc = bits.field(word, 22, 2);
    if (word & 0xff200000 == 0xd9200000) {
        const kind = bits.field(word, 22, 2);
        const mode = bits.field(word, 10, 2);
        if (mode == 0) {
            // STZGM/STGM/LDGM are privileged; only LDG is available at EL0.
            if (kind != 1) return null;
            return .{ .word = word, .run = loadTag, .imm = bits.signExtend(bits.field(word, 12, 9), 9) << 4 };
        }
        inline for (0..4) |k| inline for (.{ Mode.offset, .pre, .post }) |md| {
            const selected: Mode = if (mode == 1) .post else if (mode == 3) .pre else .offset;
            if (kind == k and selected == md) return .{ .word = word, .run = storeTag(k & 1 != 0, k & 2 != 0, md), .imm = bits.signExtend(bits.field(word, 12, 9), 9) << 4 };
        };
        unreachable;
    }
    if (word & 0x3f000000 == 0x08000000) return decodeExclusive(word);
    if (word & 0x3b000000 == 0x18000000) {
        if (vector and size == 3) return null;
        const transfer: Transfer = if (!vector and size == 3) .prefetch else if (!vector and size == 2) .sign_x else .load;
        const scale: u3 = if (vector) 2 + @as(u3, size) else if (size == 1) 3 else 2;
        return transferOp(word, scale, vector, transfer, .literal, false, address +% (bits.signExtend(bits.field(word, 5, 19), 19) << 2));
    }
    if (word & 0x3a000000 == 0x28000000) {
        const mode = bits.field(word, 23, 2);
        const load = bits.field(word, 22, 1) != 0;
        if (!vector and size == 1 and !load and mode != 0) {
            inline for (.{ Mode.offset, .pre, .post }) |md| {
                const selected: Mode = if (mode == 1) .post else if (mode == 3) .pre else .offset;
                if (selected == md) return .{ .word = word, .run = storeTagPair(md), .imm = bits.signExtend(bits.field(word, 15, 7), 7) << 4 };
            }
        }
        if (size == 3 or (!vector and size == 1 and (!load or mode == 0))) return null;
        const scale: u3 = if (vector) 2 + @as(u3, size) else 2 + @as(u3, size >> 1);
        const transfer: Transfer = if (!load) .store else if (!vector and size == 1) .sign_x else .load;
        const offset = bits.signExtend(bits.field(word, 15, 7), 7) << scale;
        inline for (.{ 2, 3, 4 }) |s| inline for (.{ false, true }) |v| inline for (.{ Transfer.store, .load, .sign_x }) |t| inline for (.{ Mode.offset, .pre, .post }) |md| {
            if ((!v and s == 4) or (t == .sign_x and (v or s != 2))) continue;
            const selected: Mode = if (mode == 1) .post else if (mode == 3) .pre else .offset;
            if (scale == s and vector == v and transfer == t and selected == md)
                return .{ .word = word, .run = pair(s, v, t, md), .imm = offset };
        };
        unreachable;
    }
    // LRCPC2 uses the ordinary size/opc transfer map with an imm9 offset.
    if (word & 0x3f200c00 == 0x19000000) {
        const transfer = gprTransfer(size, opc) orelse return null;
        if (transfer == .prefetch) return null;
        return transferOp(word, size, false, transfer, .offset, true, bits.signExtend(bits.field(word, 12, 9), 9));
    }
    // Atomic memory operations and LDAPR share this subspace.
    if (word & 0x3f200c00 == 0x38200000) {
        if (word & 0x00fff000 == 0x00bfc000)
            return transferOp(word, size, false, .load, .offset, true, 0);
        const operation = bits.field(word, 12, 4);
        if (operation > 8) return null;
        const acquire = bits.field(word, 23, 1) != 0 and bits.rd(word) != 31;
        const release = bits.field(word, 22, 1) != 0;
        inline for (0..4) |s| inline for (0..9) |o| inline for (.{ false, true }) |a| inline for (.{ false, true }) |r| {
            if (size == s and operation == o and acquire == a and release == r)
                return .{ .word = word, .run = atomic(s, o, ordering(a, r)) };
        };
        unreachable;
    }
    if (word & 0x3a000000 != 0x38000000) return null;
    const transfer: Transfer = if (vector) (if (opc & 1 == 1) .load else .store) else gprTransfer(size, opc) orelse return null;
    if (vector and opc >= 2 and size != 0) return null;
    const scale: u3 = if (vector and opc >= 2) 4 else size;
    if (word & 0x01000000 != 0)
        return transferOp(word, scale, vector, transfer, .offset, false, @as(u64, bits.field(word, 10, 12)) << scale);
    const mode = bits.field(word, 10, 2);
    if (word & 0x00200000 != 0) {
        if (mode != 2 or bits.field(word, 14, 1) == 0) return null;
        var op = transferOp(word, scale, vector, transfer, .register, false, 0);
        op.aux = @as(u32, bits.field(word, 13, 3)) | (@as(u32, if (bits.field(word, 12, 1) != 0) scale else 0) << 3);
        return op;
    }
    if (vector and mode == 2) return null;
    if (transfer == .prefetch and mode != 0) return null;
    return transferOp(word, scale, vector, transfer, if (mode == 1) .post else if (mode == 3) .pre else .offset, false, bits.signExtend(bits.field(word, 12, 9), 9));
}

fn gprTransfer(size: u2, opc: u2) ?Transfer {
    return switch (opc) {
        0 => .store,
        1 => .load,
        2 => if (size == 3) .prefetch else .sign_x,
        3 => if (size < 2) .sign_w else null,
    };
}

fn transferOp(word: u32, scale: u3, vector: bool, transfer: Transfer, mode: Mode, ordered: bool, immediate: u64) Op {
    @setEvalBranchQuota(10000);
    inline for (0..5) |s| inline for (.{ false, true }) |v| inline for (std.enums.values(Transfer)) |t| inline for (std.enums.values(Mode)) |md| inline for (.{ false, true }) |o| {
        if ((!v and s == 4) or (v and t != .load and t != .store)) continue;
        if (!v and ((t == .sign_x and s >= 3) or (t == .sign_w and s >= 2))) continue;
        if (scale == s and vector == v and transfer == t and mode == md and ordered == o)
            return .{ .word = word, .run = single(s, v, t, md, o), .imm = immediate };
    };
    unreachable;
}

fn readRegister(m: *Machine, comptime T: type, comptime vector: bool, reg: u5) T {
    return @truncate(if (vector) m.vreg(reg) else @as(u128, m.x(reg)));
}

fn writeRegister(m: *Machine, comptime vector: bool, comptime transfer: Transfer, reg: u5, value: anytype) void {
    if (vector) {
        m.setVreg(reg, value);
    } else if (transfer == .sign_x or transfer == .sign_w) {
        const extended = bits.signExtend(@intCast(value), @bitSizeOf(@TypeOf(value)));
        if (transfer == .sign_w) m.setW(reg, @truncate(extended)) else m.setX(reg, extended);
    } else {
        m.setX(reg, @intCast(value));
    }
}

fn single(comptime scale: u3, comptime vector: bool, comptime transfer: Transfer, comptime mode: Mode, comptime ordered: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            if (transfer == .prefetch) return pc +% 4;
            const T = @Int(.unsigned, 8 << scale);
            const base = m.xsp(bits.rn(op.word));
            if (mode != .literal) try checkStack(m, bits.rn(op.word), if (transfer == .store) .write else .read);
            const offset = if (mode == .register) bits.extend(m.x(bits.rm(op.word)), @truncate(op.aux), @intCast(op.aux >> 3)) else op.imm;
            const address = if (mode == .literal) op.imm else if (mode == .post) base else base +% offset;
            if (transfer == .store) {
                const value = readRegister(m, T, vector, bits.rd(op.word));
                if (ordered) try orderedStore(m, T, address, value) else try m.store(T, address, value);
            } else {
                const value = if (ordered) try orderedLoad(m, T, address) else try m.load(T, address);
                writeRegister(m, vector, transfer, bits.rd(op.word), value);
            }
            // CONSTRAINED UNPREDICTABLE overlap: write-back follows the transfer and wins.
            if (mode == .pre or mode == .post) m.setXsp(bits.rn(op.word), base +% offset);
            return pc +% 4;
        }
    }.run;
}

// XNU SCTLR_EL1_DEFAULT leaves nAA=0 (osfmk/arm64/proc_reg.h): LSE2
// acquire/release accesses may be unaligned within one 16-byte quantity.
fn orderedLoad(m: *Machine, comptime T: type, address: u64) Stop!T {
    return m.atomicLoad(T, address, .acquire);
}

fn orderedStore(m: *Machine, comptime T: type, address: u64, value: T) Stop!void {
    return m.atomicStore(T, address, value, .release);
}

fn pair(comptime scale: u3, comptime vector: bool, comptime transfer: Transfer, comptime mode: Mode) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const T = @Int(.unsigned, 8 << scale);
            const C = @Int(.unsigned, if (scale == 2) 64 else 128);
            try checkStack(m, bits.rn(op.word), if (transfer == .store) .write else .read);
            const base = m.xsp(bits.rn(op.word));
            const address = if (mode == .post) base else base +% op.imm;
            if (transfer == .store) {
                const low = readRegister(m, T, vector, bits.rd(op.word));
                const high = readRegister(m, T, vector, bits.ra(op.word));
                if (@sizeOf(T) <= 8 and address % 16 + 2 * @sizeOf(T) <= 16) {
                    try m.store(C, address, @as(C, high) << @bitSizeOf(T) | low);
                } else {
                    try m.store(T, address, low);
                    try m.store(T, address +% @sizeOf(T), high);
                }
            } else {
                const combined: C = if (@sizeOf(T) <= 8 and address % 16 + 2 * @sizeOf(T) <= 16) try m.load(C, address) else 0;
                const low: T = if (@sizeOf(T) <= 8 and address % 16 + 2 * @sizeOf(T) <= 16) @truncate(combined) else try m.load(T, address);
                const high: T = if (@sizeOf(T) <= 8 and address % 16 + 2 * @sizeOf(T) <= 16) @truncate(combined >> @bitSizeOf(T)) else try m.load(T, address +% @sizeOf(T));
                // CONSTRAINED UNPREDICTABLE Rt == Rt2: GPR pairs keep the first value, SIMD pairs the second.
                if (vector) {
                    writeRegister(m, vector, transfer, bits.rd(op.word), low);
                    writeRegister(m, vector, transfer, bits.ra(op.word), high);
                } else {
                    writeRegister(m, vector, transfer, bits.ra(op.word), high);
                    writeRegister(m, vector, transfer, bits.rd(op.word), low);
                }
            }
            if (mode == .pre or mode == .post) m.setXsp(bits.rn(op.word), base +% op.imm);
            return pc +% 4;
        }
    }.run;
}

fn ordering(comptime acquire: bool, comptime release: bool) std.lang.AtomicOrder {
    return if (acquire) (if (release) .acq_rel else .acquire) else if (release) .release else .monotonic;
}

fn decodeExclusive(word: u32) ?Op {
    const size = bits.field(word, 30, 2);
    const ordered = bits.field(word, 23, 1) != 0;
    const load = bits.field(word, 22, 1) != 0;
    const pair_access = bits.field(word, 21, 1) != 0;
    const acqrel = bits.field(word, 15, 1) != 0;
    if (ordered and pair_access) {
        if (bits.ra(word) != 31) return null;
        inline for (0..4) |s| inline for (.{ false, true }) |a| inline for (.{ false, true }) |r| {
            if (size == s and (load and bits.rm(word) != 31) == a and acqrel == r)
                return .{ .word = word, .run = compareSwap(s, false, ordering(a, r)) };
        };
        unreachable;
    }
    if (!ordered and pair_access and size < 2) {
        if (bits.ra(word) != 31 or bits.rm(word) & 1 != 0 or bits.rd(word) & 1 != 0) return null;
        inline for (0..2) |s| inline for (.{ false, true }) |a| inline for (.{ false, true }) |r| {
            if (size == s and load == a and acqrel == r)
                return .{ .word = word, .run = compareSwap(s + 2, true, ordering(a, r)) };
        };
        unreachable;
    }
    if (ordered) {
        // SB1 Rs/Rt2 fields: choose execution as though the bits were one.
        return transferOp(word, size, false, if (load) .load else .store, .offset, true, 0);
    }
    // The exclusive single's SB1 Rt2 and every exclusive load's SB1 Rs
    // likewise execute as ones; the handlers do not consume those fields.
    inline for (0..4) |s| inline for (.{ false, true }) |p| inline for (.{ false, true }) |l| inline for (.{ false, true }) |a| {
        if (size == s and pair_access == p and load == l and acqrel == a)
            return .{ .word = word, .run = exclusive(s, p, l, a) };
    };
    unreachable;
}

fn exclusive(comptime scale: u2, comptime paired: bool, comptime load: bool, comptime acqrel: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const element_bits = 8 << scale;
            const T = @Int(.unsigned, element_bits * (if (paired) @as(u8, 2) else 1));
            const E = @Int(.unsigned, element_bits);
            const address = m.xsp(bits.rn(op.word));
            try checkStack(m, bits.rn(op.word), if (load) .read else .write);
            if (address % 16 + @sizeOf(T) > 16) return m.raise(.{ .fault = .{ .address = address, .access = if (load) .read else .write, .kind = .alignment } });
            if (load) {
                const value = try m.atomicLoad(T, address, if (acqrel) .acquire else .monotonic);
                m.exclusive = .{ .valid = true, .address = address, .size = @sizeOf(T), .value = value };
                m.setX(bits.rd(op.word), @as(E, @truncate(value)));
                if (paired) m.setX(bits.ra(op.word), @intCast(value >> element_bits));
            } else {
                const monitor = m.exclusive;
                m.exclusive.valid = false;
                var status: u32 = 1;
                if (monitor.valid and monitor.address == address and monitor.size == @sizeOf(T)) {
                    var desired: T = @as(E, @truncate(m.x(bits.rd(op.word))));
                    if (paired) desired |= @as(T, @as(E, @truncate(m.x(bits.ra(op.word))))) << element_bits;
                    const expected: T = @truncate(monitor.value);
                    const previous = try m.compareExchange(T, address, expected, desired, if (acqrel) .release else .monotonic);
                    status = @intFromBool(previous != expected);
                }
                // CONSTRAINED UNPREDICTABLE overlap: sources are read before the status is written.
                m.setW(bits.rm(op.word), status);
            }
            return pc +% 4;
        }
    }.run;
}

fn compareSwap(comptime scale: u2, comptime paired: bool, comptime order: std.lang.AtomicOrder) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const element_bits = 8 << scale;
            const T = @Int(.unsigned, element_bits * (if (paired) @as(u8, 2) else 1));
            const E = @Int(.unsigned, element_bits);
            const s = bits.rm(op.word);
            const t = bits.rd(op.word);
            try checkStack(m, bits.rn(op.word), .write);
            var expected: T = @as(E, @truncate(m.x(s)));
            var desired: T = @as(E, @truncate(m.x(t)));
            if (paired) {
                expected |= @as(T, @as(E, @truncate(m.x(s + 1)))) << element_bits;
                desired |= @as(T, @as(E, @truncate(m.x(t + 1)))) << element_bits;
            }
            const value = try m.compareExchange(T, m.xsp(bits.rn(op.word)), expected, desired, order);
            m.setX(s, @as(E, @truncate(value)));
            if (paired) m.setX(s + 1, @intCast(value >> element_bits));
            return pc +% 4;
        }
    }.run;
}

fn atomic(comptime scale: u2, comptime operation: u4, comptime order: std.lang.AtomicOrder) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const U = @Int(.unsigned, 8 << scale);
            const T = if (operation == 4 or operation == 5) @Int(.signed, 8 << scale) else U;
            const operand: U = @truncate(m.x(bits.rm(op.word)));
            try checkStack(m, bits.rn(op.word), .write);
            const value = try m.atomicRmw(T, m.xsp(bits.rn(op.word)), switch (operation) {
                0 => .Add,
                1 => .And,
                2 => .Xor,
                3 => .Or,
                4, 6 => .Max,
                5, 7 => .Min,
                8 => .Xchg,
                else => unreachable,
            }, @bitCast(if (operation == 1) ~operand else operand), order);
            m.setX(bits.rd(op.word), @as(U, @bitCast(value)));
            return pc +% 4;
        }
    }.run;
}

/// XNU user-data TBI ignores the top byte before 39-bit address translation.
/// Allocation-tag storage is absent; tag reads return zero and writes vanish.
fn tagAccess(m: *Machine, address: u64, comptime access: machine.Access) Stop!void {
    switch (m.memory.resolve(address, access)) {
        .host, .code => {},
        .fault => |kind| return m.raise(.{ .fault = .{ .address = address, .access = access, .kind = kind } }),
    }
}

fn tagAlignment(m: *Machine, address: u64) Stop!void {
    if (address % 16 != 0) return m.raise(.{ .fault = .{ .address = address, .access = .write, .kind = .alignment } });
}

fn loadTag(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
    try checkStack(m, bits.rn(op.word), .read);
    const address = (m.xsp(bits.rn(op.word)) +% op.imm) & ~@as(u64, 15);
    try tagAccess(m, address, .read);
    m.setX(bits.rd(op.word), m.x(bits.rd(op.word)) & ~@as(u64, 0x0f00000000000000));
    return pc +% 4;
}

fn storeTag(comptime zero: bool, comptime two: bool, comptime mode: Mode) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            try checkStack(m, bits.rn(op.word), .write);
            const base = m.xsp(bits.rn(op.word));
            const address = if (mode == .post) base else base +% op.imm;
            try tagAlignment(m, address);
            try tagAccess(m, address, .write);
            if (two) try tagAccess(m, address +% 16, .write);
            if (zero) {
                try m.store(u128, address, 0);
                if (two) try m.store(u128, address +% 16, 0);
            }
            if (mode == .pre or mode == .post) m.setXsp(bits.rn(op.word), base +% op.imm);
            return pc +% 4;
        }
    }.run;
}

fn storeTagPair(comptime mode: Mode) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            try checkStack(m, bits.rn(op.word), .write);
            const base = m.xsp(bits.rn(op.word));
            const address = if (mode == .post) base else base +% op.imm;
            try tagAlignment(m, address);
            const data = @as(u128, m.x(bits.ra(op.word))) << 64 | m.x(bits.rd(op.word));
            try m.store(u128, address, data);
            if (mode == .pre or mode == .post) m.setXsp(bits.rn(op.word), base +% op.imm);
            return pc +% 4;
        }
    }.run;
}
