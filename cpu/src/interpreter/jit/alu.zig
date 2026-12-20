//! Native integer ALU lowering with decoder-identity guards and block-local
//! register allocation. Classification is shared with the dataflow analysis.
const builtin = @import("builtin");
const build_options = @import("build_options");
const encoder = @import("encoder.zig");
const Encoder = encoder.Encoder;
const Reg = encoder.Reg;
const Op = @import("../dispatch.zig").Op;
const machine = @import("../machine.zig");
const Machine = machine.Machine;
const Registers = machine.Registers;
const bits = @import("../bits.zig");
const immediate = @import("../isa/data_immediate.zig");
const register = @import("../isa/data_register.zig");
const branch_sys = @import("../isa/branch_system.zig");
const pauth = @import("../isa/pointer_auth.zig");

const has_bmi2 = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .bmi2);
const has_lzcnt = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .lzcnt);

const regs_offset = @offsetOf(Machine, "regs");
const flags_offset = regs_offset + @offsetOf(Registers, "nzcv");
const ga_key_lo_offset = regs_offset + @offsetOf(Registers, "keys") + @offsetOf(machine.Keys, "ga") + @offsetOf(machine.Key, "lo");
const ga_key_hi_offset = regs_offset + @offsetOf(Registers, "keys") + @offsetOf(machine.Keys, "ga") + @offsetOf(machine.Key, "hi");

fn readGuest(e: *Encoder, dst: Reg, n: u5, sp: bool, wide: bool) void {
    e.readGuest(dst, n, sp, wide);
}
fn writeGuest(e: *Encoder, n: u5, src: Reg, sp: bool) void {
    e.writeGuest(n, src, sp);
}

fn invert(e: *Encoder, reg: Reg, wide: bool) void {
    const number: u8 = @intFromEnum(reg);
    const rex: u8 = 0x40 | (if (wide) @as(u8, 8) else 0) | (number >> 3);
    if (rex != 0x40) e.byte(rex);
    e.bytes(&.{ 0xf7, 0xd0 | (number & 7) }); // NOT r/m
}

fn shiftOperand(e: *Encoder, reg: Reg, kind: u2, amount: u8, wide: bool) void {
    if (amount == 0) return;
    const x86_kind: u3 = switch (kind) { 0 => 4, 1 => 5, 2 => 7, 3 => 1 };
    e.shift(x86_kind, reg, amount, wide);
}

/// Record live host EFLAGS for lazy materialization or direct fusion with
/// following `CSEL`/`CCMP`/`B.cond` instructions.
fn saveFlags(e: *Encoder, subtract: ?bool) void {
    e.setHostFlags(if (subtract) |s| (if (s) .sub else .add) else .logic);
}

fn logical(e: *Encoder, kind: u2, wide: bool, rd: u5) void {
    if (kind == 3 and rd == 31) {
        e.rr(0x85, .rax, .rcx, wide); // TEST preserves RAX
        saveFlags(e, null);
        return;
    }
    e.rr(switch (kind) { 0, 3 => 0x21, 1 => 0x09, 2 => 0x31 }, .rax, .rcx, wide);
    if (kind == 3) saveFlags(e, null);
}

/// Compute ConditionHolds in edx, preserving rax and r9. Both AL and NV are
/// unconditional in the interpreter. Architectural NZCV is never modified.
pub fn condition(e: *Encoder, cond: u4) void {
    const group = cond >> 1;
    if (group == 7) {
        e.movImm(.rdx, 1);
        return;
    }
    if (e.nzcv_in_r8) e.rr(0x89, .rcx, .r8, false) else e.load(.rcx, flags_offset, false);
    switch (group) {
        0, 1, 2, 3 => {
            const bit: u8 = switch (group) { 0 => 30, 1 => 29, 2 => 31, else => 28 };
            e.shift(5, .rcx, bit, false);
            e.rr(0x89, .rdx, .rcx, false);
            e.aluImm(4, .rdx, 1, false);
        },
        4 => {
            e.shift(5, .rcx, 29, false);
            e.rr(0x89, .rdx, .rcx, false);
            e.shift(5, .rcx, 1, false);
            e.aluImm(6, .rcx, 1, false);
            e.rr(0x21, .rdx, .rcx, false);
            e.aluImm(4, .rdx, 1, false);
        },
        5, 6 => {
            if (group == 6) e.rr(0x89, .r10, .rcx, false);
            e.rr(0x89, .rdx, .rcx, false);
            e.shift(5, .rdx, 31, false);
            e.shift(5, .rcx, 28, false);
            e.rr(0x31, .rdx, .rcx, false);
            e.aluImm(4, .rdx, 1, false);
            e.aluImm(6, .rdx, 1, false);
            if (group == 6) {
                e.shift(5, .r10, 30, false);
                e.aluImm(6, .r10, 1, false);
                e.rr(0x21, .rdx, .r10, false);
            }
        },
        else => unreachable,
    }
    if (cond & 1 != 0) e.aluImm(6, .rdx, 1, false);
}

pub const Class = enum {
    adr,
    add_imm,
    logical_imm,
    move_wide,
    bitfield,
    extract,
    logical_reg,
    add_shifted,
    add_extended,
    add_carry,
    cond_compare,
    select,
    var_shift,
    divide,
    multiply,
    bit_manip,
    pacga,
    nop,
    strip_pac,
    mrs_tpidr,
    barrier,
};

fn conditionFlags(cond: u4) u4 {
    return switch (@as(u3, @intCast(cond >> 1))) {
        0 => 4,
        1 => 2,
        2 => 8,
        3 => 1,
        4 => 6,
        5 => 9,
        6 => 13,
        7 => 0,
    };
}

/// Keep canonical decoder checks: PAC encodings overlap broad ALU masks.
pub fn classify(m: *const Machine, op: *const Op, pc: u64) ?Class {
    const word = op.word;
    // System / HINT / PAC non-control fast paths (avoid breaking basic blocks
    // and flushing registers on PACIBSP/AUTIBSP/NOP/BTI/MRS TPIDRRO/DMB).
    if (word & 0xfffffbe0 == 0xdac143e0 or word == 0xd50320ff) {
        const decoded = pauth.decode(word, pc) orelse return null;
        if (decoded.run != op.run) return null;
        return .strip_pac;
    }
    if (comptime !build_options.qarma5_pac) {
        if (word & 0xffe0fc00 == 0x9ac03000) {
            const decoded = pauth.decode(word, pc) orelse return null;
            if (decoded.run != op.run) return null;
            return .pacga;
        }
    }
    if (word & 0xfffff01f == 0xd503201f) {
        if (branch_sys.decode(word, pc)) |decoded| {
            if (decoded.run == op.run) return .nop;
        }
        if (!m.pac_address_keys_enabled and word != 0xd50324ff) {
            if (pauth.decode(word, pc)) |decoded| {
                if (decoded.run == op.run) return .nop;
            }
        }
        return null;
    }
    if (!m.pac_address_keys_enabled and
        (word & 0xffffc000 == 0xdac10000 or word & 0xffff8000 == 0xdac18000 or word & 0xffc0001f == 0xf380001f))
    {
        const decoded = pauth.decode(word, pc) orelse return null;
        if (decoded.run != op.run) return null;
        return .nop;
    }
    if (word & 0xffffffe0 == 0xd53bd040 or word & 0xffffffe0 == 0xd53bd060) {
        const decoded = branch_sys.decode(word, pc) orelse return null;
        if (decoded.run != op.run) return null;
        return .mrs_tpidr;
    }
    if (word & 0xfffff0ff == 0xd503309f or word & 0xfffff0ff == 0xd50330bf or word & 0xfffff0ff == 0xd50330ff) {
        const decoded = branch_sys.decode(word, pc) orelse return null;
        if (decoded.run != op.run) return null;
        return .barrier;
    }
    if (word & 0x1c000000 == 0x10000000) {
        const decoded = immediate.decode(word, pc) orelse return null;
        if (decoded.run != op.run) return null;
        if (word & 0x1f000000 == 0x10000000) return .adr;
        return switch (word & 0x1f800000) {
            0x11000000 => .add_imm,
            0x12000000 => .logical_imm,
            0x12800000 => .move_wide,
            0x13000000 => .bitfield,
            0x13800000 => .extract,
            else => null,
        };
    }
    const decoded = register.decode(word, pc) orelse return null;
    if (decoded.run != op.run) return null;
    if (word & 0x1f000000 == 0x0a000000) return .logical_reg;
    if (word & 0x1f200000 == 0x0b000000) return .add_shifted;
    if (word & 0x1fe00000 == 0x0b200000) return .add_extended;
    if (word & 0x1fe0fc00 == 0x1a000000) return .add_carry;
    if (word & 0x3fe00410 == 0x3a400000) return .cond_compare;
    if (word & 0x3fe00800 == 0x1a800000) return .select;
    if (word & 0x7fe0f000 == 0x1ac02000) return .var_shift;
    if (word & 0x7fe0f800 == 0x1ac00800) return .divide;
    if (word & 0x7f000000 == 0x1b000000) {
        // Exclude opcode == 3 (FEAT_CPA checked-pointer MADDPT/MSUBPT).
        const opcode = bits.field(word, 21, 3);
        if (opcode != 3) return .multiply;
        return null;
    }
    if (word & 0x7fff0000 == 0x5ac00000) {
        const opcode = bits.field(word, 10, 6);
        if (opcode <= 5) return .bit_manip;
        return null;
    }
    return null;
}

pub const Effects = struct { reads: u32 = 0, writes: u32 = 0, flags_read: u4 = 0, flags_write: bool = false };
fn mask(n: u5, sp: bool) u32 { return if (n != 31 or sp) @as(u32, 1) << n else 0; }
pub fn effects(class: Class, word: u32) Effects {
    const kind = bits.field(word, 29, 2);
    const flags = kind & 1 != 0;
    const rd = bits.rd(word);
    const rn = bits.rn(word);
    const rm = bits.rm(word);
    var result: Effects = .{ .writes = mask(rd, false) };
    switch (class) {
        .adr => {},
        .add_imm, .add_shifted, .add_extended => {
            const sp = class != .add_shifted;
            result.reads = mask(rn, sp) | (if (class == .add_imm) 0 else mask(rm, false));
            result.writes = mask(rd, sp and !flags);
            result.flags_write = flags;
        },
        .add_carry => {
            result.reads = mask(rn, false) | mask(rm, false);
            result.flags_read = 2; // C
            result.flags_write = flags;
        },
        .cond_compare => {
            return .{
                .reads = mask(rn, false) | (if (bits.field(word, 11, 1) == 0) mask(rm, false) else 0),
                .writes = 0,
                .flags_read = conditionFlags(bits.field(word, 12, 4)),
                .flags_write = true,
            };
        },
        .logical_imm, .logical_reg => {
            result.reads = mask(rn, false) | (if (class == .logical_reg) mask(rm, false) else 0);
            result.writes = mask(rd, class == .logical_imm and kind != 3);
            result.flags_write = kind == 3;
        },
        .move_wide => { if (kind == 3) result.reads = mask(rd, false); },
        .bitfield => {
            result.reads = mask(rn, false) | (if (kind == 1) mask(rd, false) else 0);
        },
        .extract, .select => {
            result.reads = mask(rn, false) | mask(rm, false);
            if (class == .select) result.flags_read = conditionFlags(bits.field(word, 12, 4));
        },
        .var_shift, .divide => {
            result.reads = mask(rn, false) | mask(rm, false);
        },
        .multiply => {
            const opcode = bits.field(word, 21, 3);
            const uses_ra = opcode != 2 and opcode != 6;
            result.reads = mask(rn, false) | mask(rm, false) | (if (uses_ra) mask(bits.ra(word), false) else 0);
        },
        .bit_manip => {
            result.reads = mask(rn, false);
        },
        .pacga => {
            result.reads = mask(rn, false) | mask(rm, true);
        },
        .nop, .barrier => return .{},
        .strip_pac => {
            const reg: u5 = if (word == 0xd50320ff) 30 else rd;
            return .{ .reads = mask(reg, false), .writes = mask(reg, false) };
        },
        .mrs_tpidr => return .{ .writes = mask(rd, false) },
    }
    return result;
}

/// First GPR operand safe to consume in place in RAX. Extended 32-bit ALU
/// forms later read Rm at full width: an aliased source must be preserved
/// before the first narrow read zeroes the high half of RAX.
pub fn firstOperand(class: Class, word: u32) ?u5 {
    return switch (class) {
        .adr, .nop, .barrier, .mrs_tpidr => null,
        .strip_pac => if (word == 0xd50320ff) 30 else bits.rd(word),
        .move_wide => if (bits.field(word, 29, 2) == 3) bits.rd(word) else null,
        .bitfield => if (bits.field(word, 29, 2) == 1) (if (bits.rd(word) == 31) null else bits.rd(word)) else bits.rn(word),
        .extract => bits.rm(word),
        .add_extended => if (word >> 31 == 0 and bits.rn(word) == bits.rm(word)) null else bits.rn(word),
        .multiply => blk: {
            const opcode = bits.field(word, 21, 3);
            if (opcode == 1 or opcode == 5) {
                const ra = bits.ra(word);
                break :blk if (ra != 31) ra else bits.rn(word);
            }
            break :blk bits.rn(word);
        },
        .pacga => if (bits.rn(word) == 31) null else bits.rn(word),
        else => bits.rn(word),
    };
}

fn emitClz(e: *Encoder, wide: bool) void {
    if (has_lzcnt) {
        e.byte(0xf3);
        if (wide) e.byte(0x48);
        e.bytes(&.{ 0x0f, 0xbd, 0xc0 }); // lzcnt rax, rax / lzcnt eax, eax
    } else {
        if (wide) e.byte(0x48);
        e.bytes(&.{ 0x0f, 0xbd, 0xc0 }); // bsr rax, rax / bsr eax, eax
        const width: u32 = if (wide) 64 else 32;
        e.movImm(.rcx, width * 2 - 1);
        e.bytes(&.{ 0x0f, 0x44, 0xc1 }); // cmovz eax, ecx
        e.aluImm(6, .rax, width - 1, false); // xor eax, width - 1
    }
}

/// Classification has already validated this instruction during analysis.
pub fn emit(e: *Encoder, op: *const Op, class: Class) void {
    const word = op.word;
    if (class == .nop) return;
    if (class == .barrier) {
        e.bytes(&.{ 0x0f, 0xae, 0xf0 }); // mfence
        return;
    }
    if (class == .mrs_tpidr) {
        const offset: usize = regs_offset + if (word & 0xffffffe0 == 0xd53bd060)
            @as(usize, @offsetOf(Registers, "tpidrro_el0"))
        else
            @as(usize, @offsetOf(Registers, "tpidr_el0"));
        e.load(.rax, offset, true);
        writeGuest(e, bits.rd(word), .rax, false);
        return;
    }
    if (class == .strip_pac) {
        e.materializeFlagsDrop();
        const data = (word != 0xd50320ff) and (bits.field(word, 10, 1) != 0);
        const reg: u5 = if (word == 0xd50320ff) 30 else bits.rd(word);
        readGuest(e, .rax, reg, false, true);
        e.rr(0x89, .rcx, .rax, true); // mov rcx, rax
        e.shift(4, .rcx, 8, true); // shl rcx, 8 (bit 55 -> bit 63)
        e.shift(7, .rcx, 63, true); // sar rcx, 63 (0 if lower, -1 if upper)
        e.movImm(.rdx, if (data) 0xff00_007f_ffff_ffff else 0x0000_007f_ffff_ffff);
        e.rr(0x21, .rax, .rdx, true);
        e.movImm(.rdx, 0xffff_ff80_0000_0000);
        e.rr(0x21, .rcx, .rdx, true);
        e.rr(0x09, .rax, .rcx, true);
        writeGuest(e, reg, .rax, false);
        return;
    }
    if (class == .pacga) {
        e.materializeFlagsDrop();
        readGuest(e, .rax, bits.rn(word), false, true);
        readGuest(e, .rcx, bits.rm(word), true, true);
        e.load(.rdx, ga_key_lo_offset, true);
        e.rr(0x31, .rax, .rdx, true); // rax = data ^ ga.lo
        e.load(.rdx, ga_key_hi_offset, true);
        e.rr(0x31, .rcx, .rdx, true); // rcx = modifier ^ ga.hi
        e.shift(1, .rcx, 32, true); // ror rcx, 32 == rotl(64, 32)
        e.rr(0x31, .rax, .rcx, true);
        e.movImm(.rcx, 0x9e3779b97f4a7c15);
        e.bytes(&.{ 0x48, 0x0f, 0xaf, 0xc1 }); // imul rax, rcx
        e.rr(0x89, .rcx, .rax, true);
        e.shift(5, .rcx, 29, true); // shr rcx, 29
        e.rr(0x31, .rax, .rcx, true); // mixed ^ (mixed >> 29)
        e.shift(5, .rax, 32, true); // keep high 32 bits
        e.shift(4, .rax, 32, true);
        writeGuest(e, bits.rd(word), .rax, false);
        return;
    }
    const wide = word >> 31 != 0;
    const width: u8 = if (wide) 64 else 32;
    const rd = bits.rd(word);
    const rn = bits.rn(word);
    const kind = bits.field(word, 29, 2);

    if (word & 0x1c000000 == 0x10000000) {
        if (class == .adr) {
            e.movImm(.rax, op.imm);
            writeGuest(e, rd, .rax, false);
            return;
        }
        if (class == .add_imm) {
            const subtract = kind & 2 != 0;
            const flags = kind & 1 != 0;
            if (!flags) e.materializeFlagsDrop() else {
                e.host_flags = null;
                e.host_flags_dirty = false;
            }
            readGuest(e, .rax, rn, true, wide);
            if (subtract and flags and rd == 31) {
                e.aluImm(7, .rax, @intCast(op.imm), wide); // CMP preserves RAX
                saveFlags(e, true);
                return;
            }
            e.aluImm(if (subtract) 5 else 0, .rax, @intCast(op.imm), wide);
            if (flags) saveFlags(e, subtract);
            writeGuest(e, rd, .rax, !flags);
            return;
        }
        if (class == .logical_imm) {
            if (kind != 3) e.materializeFlagsDrop() else {
                e.host_flags = null;
                e.host_flags_dirty = false;
            }
            readGuest(e, .rax, rn, false, wide);
            e.movImm(.rcx, op.imm);
            logical(e, kind, wide, rd);
            // Logical immediate uses SP as the non-S destination.
            if (!(kind == 3 and rd == 31)) writeGuest(e, rd, .rax, kind != 3);
            return;
        }
        if (class == .move_wide) {
            if (kind == 3) {
                e.materializeFlagsDrop();
                readGuest(e, .rax, rd, false, wide);
                e.movImm(.rcx, ~(@as(u64, 0xffff) << @as(u6, @intCast(op.aux))));
                e.rr(0x21, .rax, .rcx, wide);
                e.movImm(.rcx, op.imm);
                e.rr(0x09, .rax, .rcx, wide);
            } else {
                const value = if (kind == 0) ~op.imm else op.imm;
                e.movImm(.rax, if (wide) value else @as(u32, @truncate(value)));
            }
            writeGuest(e, rd, .rax, false);
            return;
        }
        if (class == .bitfield) {
            e.materializeFlagsDrop();
            const r: u8 = bits.field(word, 16, 6);
            const s: u8 = bits.field(word, 10, 6);
            if (kind == 1) {
                // BFM (BFI when r > s, BFXIL when r <= s): reads Rd and Rn.
                readGuest(e, .rax, rd, false, wide);
                readGuest(e, .rcx, rn, false, wide);
                const inv_mask: u64 = if (wide) ~op.imm else @as(u32, ~@as(u32, @truncate(op.imm)));
                if (inv_mask == 0) {
                    // Full-width overwrite: Rd is completely replaced.
                    e.rr(0x89, .rax, .rcx, wide);
                    if (r != 0) e.shift(1, .rax, r, wide);
                } else {
                    e.movImm(.rdx, inv_mask);
                    e.rr(0x21, .rax, .rdx, wide); // rax = dst & ~mask
                    if (r > s) {
                        const left = width - 1 - s;
                        const right = r - 1 - s;
                        if (left != 0) e.shift(4, .rcx, left, wide);
                        if (right != 0) e.shift(5, .rcx, right, wide);
                    } else {
                        if (r != 0) e.shift(5, .rcx, r, wide);
                        const count = s - r + 1;
                        if (count != width) {
                            e.movImm(.rdx, (@as(u64, 1) << @as(u6, @intCast(count))) - 1);
                            e.rr(0x21, .rcx, .rdx, wide);
                        }
                    }
                    e.rr(0x09, .rax, .rcx, wide); // rax = (dst & ~mask) | value
                }
            } else {
                readGuest(e, .rax, rn, false, wide);
                if (r > s) {
                    // SBFIZ (kind == 0) / UBFIZ & LSL (kind == 2).
                    const left = width - 1 - s;
                    const right = r - 1 - s;
                    if (left != 0) e.shift(4, .rax, left, wide);
                    if (right != 0) e.shift(if (kind == 0) 7 else 5, .rax, right, wide);
                } else if (kind == 0) {
                    // SBFX / ASR / SXT*: move field sign bit to top, then SAR.
                    const left = width - 1 - s;
                    const right = left + r;
                    if (left != 0) e.shift(4, .rax, left, wide);
                    if (right != 0) e.shift(7, .rax, right, wide);
                } else {
                    // UBFX / LSR / UXT*.
                    if (r != 0) e.shift(5, .rax, r, wide);
                    const count = s - r + 1;
                    if (count != width) {
                        e.movImm(.rcx, (@as(u64, 1) << @as(u6, @intCast(count))) - 1);
                        e.rr(0x21, .rax, .rcx, wide);
                    }
                }
            }
            writeGuest(e, rd, .rax, false);
            return;
        }
        // EXTR (incl. ROR immediate): (Rn:Rm) >> lsb is SHRD Rm, Rn, lsb at
        // the operand width; the decoder rejects 32-bit lsb >= 32.
        if (class == .extract) {
            e.materializeFlagsDrop();
            readGuest(e, .rax, bits.rm(word), false, wide);
            if (rn == bits.rm(word)) {
                e.shift(1, .rax, @intCast(bits.field(word, 10, 6)), wide); // ror
            } else {
                readGuest(e, .rcx, rn, false, wide);
                if (wide) e.byte(0x48);
                e.bytes(&.{ 0x0f, 0xac, 0xc8, @intCast(bits.field(word, 10, 6)) }); // shrd rax, rcx, lsb
            }
            writeGuest(e, rd, .rax, false);
            return;
        }
        unreachable;
    }

    if (class == .logical_reg) {
        if (kind != 3) e.materializeFlagsDrop() else {
            e.host_flags = null;
            e.host_flags_dirty = false;
        }
        readGuest(e, .rax, rn, false, wide);
        readGuest(e, .rcx, bits.rm(word), false, wide);
        shiftOperand(e, .rcx, bits.field(word, 22, 2), @intCast(op.aux), wide);
        if (bits.field(word, 21, 1) != 0) invert(e, .rcx, wide);
        logical(e, kind, wide, rd);
        if (!(kind == 3 and rd == 31)) writeGuest(e, rd, .rax, false);
        return;
    }
    const shifted = class == .add_shifted;
    const extended = class == .add_extended;
    if (shifted or extended) {
        const subtract = kind & 2 != 0;
        const flags = kind & 1 != 0;
        if (!flags) e.materializeFlagsDrop() else {
            e.host_flags = null;
            e.host_flags_dirty = false;
        }
        readGuest(e, .rax, rn, extended, wide);
        readGuest(e, .rcx, bits.rm(word), false, if (extended) true else wide);
        if (extended) {
            switch (bits.field(word, 13, 3)) {
                0 => e.aluImm(4, .rcx, 0xff, false),
                1 => e.aluImm(4, .rcx, 0xffff, false),
                2 => e.rr(0x89, .rcx, .rcx, false),
                3, 7 => {},
                4, 5, 6 => |option| {
                    const amount: u8 = switch (option) { 4 => 56, 5 => 48, else => 32 };
                    e.shift(4, .rcx, amount, true);
                    e.shift(7, .rcx, amount, true);
                },
            }
            if (op.aux != 0) e.shift(4, .rcx, @intCast(op.aux), true);
        } else shiftOperand(e, .rcx, bits.field(word, 22, 2), @intCast(op.aux), wide);
        if (subtract and flags and rd == 31) {
            e.rr(0x39, .rax, .rcx, wide); // CMP preserves RAX
            saveFlags(e, true);
            return;
        }
        e.rr(if (subtract) 0x29 else 0x01, .rax, .rcx, wide);
        if (flags) saveFlags(e, subtract);
        writeGuest(e, rd, .rax, extended and !flags);
        return;
    }
    if (class == .add_carry) {
        e.materializeFlagsDrop();
        const subtract = kind & 2 != 0;
        const flags = kind & 1 != 0;
        readGuest(e, .rax, rn, false, wide);
        readGuest(e, .rcx, bits.rm(word), false, wide);
        if (e.nzcv_in_r8) e.rr(0x89, .rdx, .r8, false) else e.load(.rdx, flags_offset, false);
        e.bytes(&.{ 0x0f, 0xba, 0xe2, 29 }); // bt edx, 29 -> CF = Arm C
        if (subtract) e.byte(0xf5); // cmc -> CF = !Arm C (borrow)
        e.rr(if (subtract) 0x19 else 0x11, .rax, .rcx, wide); // sbb / adc
        if (flags) saveFlags(e, subtract);
        writeGuest(e, rd, .rax, false);
        return;
    }
    if (class == .cond_compare) {
        if (e.flags_live == 0) {
            e.host_flags = null;
            e.host_flags_dirty = false;
            e.nzcv_in_r8 = false;
            e.nzcv_dirty = false;
            return;
        }
        const subtract = bits.field(word, 30, 1) != 0;
        const is_imm = bits.field(word, 11, 1) != 0;
        const cond: u4 = @intCast(op.aux);
        const fused_cc: ?u4 = if (cond < 14) (if (e.host_flags) |hf| Encoder.armCondToX86(cond, hf) else null) else null;
        if (cond < 14 and fused_cc == null) e.materializeFlagsDrop();
        readGuest(e, .rax, rn, false, wide);
        if (!is_imm) readGuest(e, .r9, bits.rm(word), false, wide);
        var false_jump: ?usize = null;
        if (cond < 14) {
            if (fused_cc) |cc| {
                false_jump = e.jump(cc ^ 1);
            } else {
                condition(e, cond);
                e.rr(0x85, .rdx, .rdx, false); // test edx, edx
                false_jump = e.jump(4); // jz false_path
            }
        }
        e.host_flags = null;
        e.host_flags_dirty = false;
        if (is_imm) {
            e.aluImm(if (subtract) 7 else 0, .rax, bits.rm(word), wide);
        } else {
            e.rr(if (subtract) 0x39 else 0x01, .rax, .r9, wide);
        }
        if (false_jump) |fj| {
            saveFlags(e, subtract);
            e.materializeFlagsDrop();
            const done = e.jump(null);
            e.patch(fj, e.len);
            e.movImm(.r8, @as(u32, @intCast(op.imm)));
            e.patch(done, e.len);
        } else {
            saveFlags(e, subtract);
        }
        if (!subtract) e.gpr = null;
        return;
    }
    if (class == .select) {
        const cond: u4 = @intCast(op.aux);
        if (cond >= 14) {
            readGuest(e, .rax, rn, false, wide);
            writeGuest(e, rd, .rax, false);
            return;
        }
        const fused_cc: ?u4 = if (e.host_flags) |hf| Encoder.armCondToX86(cond, hf) else null;
        if (fused_cc == null) e.materializeFlagsDrop();
        readGuest(e, .rax, rn, false, wide);
        readGuest(e, .r9, bits.rm(word), false, wide);
        if (bits.field(word, 30, 1) != 0) invert(e, .r9, wide);
        if (bits.field(word, 10, 1) != 0) {
            // LEA r9, [r9 + 1] increments without modifying host EFLAGS.
            e.bytes(if (wide) &.{ 0x4d, 0x8d, 0x49, 0x01 } else &.{ 0x45, 0x8d, 0x49, 0x01 });
        }
        if (fused_cc) |cc| {
            // CMOV(cc^1) rax, r9 moves r9 when condition is false, preserving EFLAGS.
            e.bytes(&.{ if (wide) @as(u8, 0x49) else 0x41, 0x0f, 0x40 | @as(u8, cc ^ 1), 0xc1 });
            if (e.flags_live == 0) {
                e.host_flags = null;
                e.host_flags_dirty = false;
            } else if (e.host_flags_dirty) {
                e.host_flags_live = e.flags_live;
            }
        } else {
            condition(e, cond);
            e.rr(0x85, .rdx, .rdx, false); // TEST edx,edx
            e.bytes(&.{ if (wide) @as(u8, 0x49) else 0x41, 0x0f, 0x44, 0xc1 }); // CMOVZ rax,r9
        }
        writeGuest(e, rd, .rax, false);
        return;
    }
    if (class == .var_shift) {
        e.materializeFlagsDrop();
        const shift_kind: u2 = @truncate(bits.field(word, 10, 6) - 8);
        readGuest(e, .rax, rn, false, wide);
        readGuest(e, .rcx, bits.rm(word), false, false);
        if (has_bmi2 and shift_kind != 3) {
            // VEX.LZ.(66/F2/F3).0F38.W{wide} F7 /r: SHLX/SHRX/SARX rax, rax, rcx
            const pp: u8 = switch (shift_kind) {
                0 => 1, // 66: SHLX
                1 => 3, // F2: SHRX
                2 => 2, // F3: SARX
                else => unreachable,
            };
            const vex2: u8 = (if (wide) @as(u8, 0x80) else 0) | 0x70 | pp;
            e.bytes(&.{ 0xc4, 0xe2, vex2, 0xf7, 0xc0 });
        } else {
            const x86_kind: u3 = switch (shift_kind) { 0 => 4, 1 => 5, 2 => 7, 3 => 1 };
            e.rex(wide, .rax, .rax);
            e.bytes(&.{ 0xd3, 0xc0 | (@as(u8, x86_kind) << 3) });
        }
        writeGuest(e, rd, .rax, false);
        return;
    }
    if (class == .divide) {
        e.materializeFlagsDrop();
        const signed = bits.field(word, 10, 1) != 0;
        readGuest(e, .rax, rn, false, wide);
        readGuest(e, .rcx, bits.rm(word), false, wide);
        e.rr(0x85, .rcx, .rcx, wide); // test rcx, rcx
        const zero_div = e.jump(4); // jz zero_div
        if (signed) {
            e.aluImm(7, .rcx, @bitCast(@as(i32, -1)), wide); // cmp rcx, -1
            const neg_one = e.jump(4); // je neg_one
            if (wide) e.byte(0x48);
            e.byte(0x99); // cqo / cdq
            if (wide) e.byte(0x48);
            e.bytes(&.{ 0xf7, 0xf9 }); // idiv rcx / ecx
            const done_div = e.jump(null);
            e.patch(neg_one, e.len);
            if (wide) e.byte(0x48);
            e.bytes(&.{ 0xf7, 0xd8 }); // neg rax / eax (wraps INT_MIN -> INT_MIN!)
            const done_neg = e.jump(null);
            e.patch(zero_div, e.len);
            e.movImm(.rax, 0);
            e.patch(done_div, e.len);
            e.patch(done_neg, e.len);
        } else {
            e.movImm(.rdx, 0);
            if (wide) e.byte(0x48);
            e.bytes(&.{ 0xf7, 0xf1 }); // div rcx / ecx
            const done = e.jump(null);
            e.patch(zero_div, e.len);
            e.movImm(.rax, 0);
            e.patch(done, e.len);
        }
        writeGuest(e, rd, .rax, false);
        return;
    }
    if (class == .multiply) {
        e.materializeFlagsDrop();
        const opcode = bits.field(word, 21, 3);
        const sub = bits.field(word, 15, 1) != 0;
        const ra = bits.ra(word);
        if (opcode == 0) {
            // MADD / MUL / MSUB / MNEG (32 & 64-bit)
            readGuest(e, .rax, rn, false, wide);
            readGuest(e, .rcx, bits.rm(word), false, wide);
            if (ra != 31) readGuest(e, .rdx, ra, false, wide);
            e.rex(wide, .rax, .rcx);
            e.bytes(&.{ 0x0f, 0xaf, 0xc1 }); // imul rax, rcx / imul eax, ecx
            if (ra == 31) {
                if (sub) {
                    e.rex(wide, .rax, .rax);
                    e.bytes(&.{ 0xf7, 0xd8 }); // neg rax / eax
                }
            } else if (sub) {
                e.rr(0x29, .rdx, .rax, wide); // sub rdx, rax
                e.rr(0x89, .rax, .rdx, wide); // mov rax, rdx
            } else {
                e.rr(0x01, .rax, .rdx, wide); // add rax, rdx
            }
        } else if (opcode == 1 or opcode == 5) {
            // SMADDL / SMSUBL / UMADDL / UMSUBL (and *MULL / *MNEGL when ra == 31)
            const signed = opcode == 1;
            if (ra != 31) {
                readGuest(e, .rax, ra, false, true);
                readGuest(e, .rcx, rn, false, false);
                readGuest(e, .rdx, bits.rm(word), false, false);
                if (signed) {
                    e.bytes(&.{ 0x48, 0x63, 0xc9 }); // movsxd rcx, ecx
                    e.bytes(&.{ 0x48, 0x63, 0xd2 }); // movsxd rdx, edx
                }
                e.bytes(&.{ 0x48, 0x0f, 0xaf, 0xca }); // imul rcx, rdx
                e.rr(if (sub) 0x29 else 0x01, .rax, .rcx, true);
            } else {
                readGuest(e, .rax, rn, false, false);
                readGuest(e, .rcx, bits.rm(word), false, false);
                if (signed) {
                    e.bytes(&.{ 0x48, 0x63, 0xc0 }); // movsxd rax, eax
                    e.bytes(&.{ 0x48, 0x63, 0xc9 }); // movsxd rcx, ecx
                }
                e.bytes(&.{ 0x48, 0x0f, 0xaf, 0xc1 }); // imul rax, rcx
                if (sub) e.bytes(&.{ 0x48, 0xf7, 0xd8 }); // neg rax
            }
        } else {
            // SMULH (opcode == 2) / UMULH (opcode == 6)
            readGuest(e, .rax, rn, false, true);
            readGuest(e, .rcx, bits.rm(word), false, true);
            e.bytes(&.{ 0x48, 0xf7, if (opcode == 2) @as(u8, 0xe9) else 0xe1 }); // imul/mul rcx
            e.rr(0x89, .rax, .rdx, true); // mov rax, rdx
        }
        writeGuest(e, rd, .rax, false);
        return;
    }
    if (class == .bit_manip) {
        e.materializeFlagsDrop();
        const opcode = bits.field(word, 10, 6);
        readGuest(e, .rax, rn, false, wide);
        switch (opcode) {
            0 => {
                // RBIT: bswap then parallel bit-reverse inside each byte.
                if (wide) e.byte(0x48);
                e.bytes(&.{ 0x0f, 0xc8 }); // bswap rax / eax
                inline for (.{
                    .{ 4, @as(u64, 0x0f0f0f0f0f0f0f0f) },
                    .{ 2, @as(u64, 0x3333333333333333) },
                    .{ 1, @as(u64, 0x5555555555555555) },
                }) |step| {
                    const m: u64 = if (wide) step[1] else @as(u32, @truncate(step[1]));
                    e.rr(0x89, .rcx, .rax, wide);
                    e.movImm(.rdx, m);
                    e.rr(0x21, .rax, .rdx, wide);
                    e.shift(4, .rax, step[0], wide);
                    e.shift(5, .rcx, step[0], wide);
                    e.rr(0x21, .rcx, .rdx, wide);
                    e.rr(0x09, .rax, .rcx, wide);
                }
            },
            1 => {
                // REV16: byte-swap each 16-bit halfword.
                if (!wide) {
                    e.bytes(&.{ 0x0f, 0xc8 }); // bswap eax
                    e.shift(1, .rax, 16, false); // ror eax, 16
                } else {
                    e.rr(0x89, .rcx, .rax, true);
                    e.movImm(.rdx, 0x00ff00ff00ff00ff);
                    e.rr(0x21, .rax, .rdx, true);
                    e.shift(4, .rax, 8, true);
                    e.shift(5, .rcx, 8, true);
                    e.rr(0x21, .rcx, .rdx, true);
                    e.rr(0x09, .rax, .rcx, true);
                }
            },
            2 => {
                // REV (32-bit) / REV32 (64-bit).
                if (wide) e.byte(0x48);
                e.bytes(&.{ 0x0f, 0xc8 }); // bswap rax / eax
                if (wide) e.shift(1, .rax, 32, true); // ror rax, 32
            },
            3 => {
                // REV (64-bit).
                e.bytes(&.{ 0x48, 0x0f, 0xc8 }); // bswap rax
            },
            4 => emitClz(e, wide),
            5 => {
                // CLS: @clz(if (signed < 0) ~a else a) - 1.
                e.rr(0x89, .rcx, .rax, wide);
                e.shift(7, .rcx, width - 1, wide); // sar rcx, 31/63
                e.rr(0x31, .rax, .rcx, wide); // xor rax, rcx
                emitClz(e, wide);
                e.aluImm(5, .rax, 1, false); // sub eax, 1
            },
            else => unreachable,
        }
        writeGuest(e, rd, .rax, false);
        return;
    }
    unreachable;
}
