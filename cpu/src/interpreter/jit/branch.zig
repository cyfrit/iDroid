//! Native control flow (direct, indirect, and ARM64e PAC branches when address
//! keys are disabled). Conditional branches leave host flags for the translator
//! to dispatch directly to either successor.
const Encoder = @import("encoder.zig").Encoder;
const machine = @import("../machine.zig");
const Op = @import("../dispatch.zig").Op;
const decoder = @import("../isa/branch_system.zig");
const pauth = @import("../isa/pointer_auth.zig");
const bits = @import("../bits.zig");
const alu = @import("alu.zig");
const regs = @offsetOf(machine.Machine, "regs");
fn regOffset(n: u5) usize { return regs + @offsetOf(machine.Registers, "x") + @as(usize, n) * 8; }
fn read(e: *Encoder, n: u5, wide: bool) void {
    e.readCached(.rax, n, false, wide);
}

pub const Kind = enum { none, direct, indirect };

/// Registers read by a native branch (used by dataflow `next_use` so hot
/// branch targets/predicates stay cached across the block).
pub fn readMask(word: u32) u32 {
    if (word & 0x7e000000 == 0x34000000 or word & 0x7e000000 == 0x36000000) {
        const rd = bits.rd(word);
        return if (rd == 31) 0 else @as(u32, 1) << rd;
    }
    switch (word & 0xfffffc1f) {
        0xd61f0000, 0xd63f0000, 0xd65f0000 => {
            const rn = bits.rn(word);
            return if (rn == 31) 0 else @as(u32, 1) << rn;
        },
        else => {},
    }
    if (word & 0xfffffbe0 == 0xd65f0be0 or word & 0xffc0001f == 0x5500001f) {
        return @as(u32, 1) << 30;
    }
    if (word & 0xfedff800 == 0xd61f0800) {
        const rn = bits.rn(word);
        return if (rn == 31) 0 else @as(u32, 1) << rn;
    }
    return 0;
}

pub fn emit(e: *Encoder, m: *const machine.Machine, op: *const Op, pc: u64) Kind {
    const word = op.word;
    if (!m.pac_address_keys_enabled) {
        // RETAA, RETAB, RETAASPPCR, RETABSPPCR, RETAASPPC, RETABSPPC
        if (word & 0xfffffbe0 == 0xd65f0be0 or word & 0xffc0001f == 0x5500001f) {
            const decoded = pauth.decode(word, pc) orelse return .none;
            if (decoded.run != op.run) return .none;
            read(e, 30, true);
            return .indirect;
        }
        // BRAA, BRAB, BRAAZ, BRABZ, BLRAA, BLRAB, BLRAAZ, BLRABZ
        if (word & 0xfedff800 == 0xd61f0800) {
            const decoded = pauth.decode(word, pc) orelse return .none;
            if (decoded.run != op.run) return .none;
            read(e, bits.rn(word), true);
            if (word & 0x00200000 != 0) {
                e.movImm(.rcx, pc +% 4);
                e.store(regOffset(30), .rcx, true);
                e.invalidateGuest(30);
            }
            return .indirect;
        }
    }
    const decoded = decoder.decode(word, pc) orelse return .none;
    if (decoded.run != op.run) return .none;
    if (word & 0x7c000000 == 0x14000000) {
        if (word >> 31 != 0) {
            e.movImm(.rax, pc +% 4);
            e.store(regOffset(30), .rax, true);
            e.invalidateGuest(30);
        }
        e.movImm(.rax, op.imm);
        return .direct;
    }
    if (word & 0xff000010 == 0x54000000) {
        const cond: u4 = @truncate(word);
        if (cond < 14) {
            if (e.host_flags) |hf| {
                if (Encoder.armCondToX86(cond, hf)) |cc| {
                    e.branch_condition = cc;
                    return .direct;
                }
            }
        }
        var skip_condition: u4 = 4;
        if (cond < 8) {
            // EQ/CS/MI/VS and their inverses test a single NZCV bit; avoid
            // materializing ConditionHolds only to test its boolean result.
            const bit: u5 = switch (cond >> 1) { 0 => 30, 1 => 29, 2 => 31, else => 28 };
            if (e.nzcv_in_r8) e.rr(0x89, .rcx, .r8, false)
            else e.load(.rcx, regs + @offsetOf(machine.Registers, "nzcv"), false);
            e.aluImm(4, .rcx, @as(u32, 1) << bit, false);
            skip_condition = if (cond & 1 == 0) 4 else 5;
        } else {
            alu.condition(e, cond);
            e.rr(0x85, .rdx, .rdx, false);
        }
        e.branch_condition = skip_condition ^ 1;
        return .direct;
    }
    if (word & 0x7e000000 == 0x34000000 or word & 0x7e000000 == 0x36000000) {
        read(e, bits.rd(word), word >> 31 != 0 or word & 0x7e000000 == 0x36000000);
        if (word & 0x7e000000 == 0x36000000) {
            e.movImm(.rcx, @as(u64, 1) << @as(u6, @intCast(op.aux)));
            e.rr(0x85, .rax, .rcx, true);
        } else e.rr(0x85, .rax, .rax, word >> 31 != 0);
        e.branch_condition = if (word & 0x01000000 != 0) 5 else 4;
        return .direct;
    }
    switch (word & 0xfffffc1f) {
        0xd61f0000, 0xd63f0000, 0xd65f0000 => {
            read(e, bits.rn(word), true);
            if (word & 0xfffffc1f == 0xd63f0000) {
                e.movImm(.rcx, pc +% 4);
                e.store(regOffset(30), .rcx, true);
                e.invalidateGuest(30);
            }
            return .indirect;
        },
        else => return .none,
    }
}
