//! A64 EL0 control flow, exceptions, synchronization and system-register access.
//! Semantics follow the Arm ARM instruction pseudocode.
const std = @import("std");
const builtin = @import("builtin");
const machine = @import("../machine.zig");
const memory = @import("../memory.zig");
const Machine = machine.Machine;
const Stop = machine.Stop;
const dispatch = @import("../dispatch.zig");
const Op = dispatch.Op;
const Handler = dispatch.Handler;
const bits = @import("../bits.zig");

const cache_line_size = 64;
const timebase = @import("../../host/counter.zig");
const direct_mem = @import("../../direct_mem.zig");
const counter_frequency = timebase.frequency;

/// Decodes the branch, exception and system group at EL0.
pub fn decode(word: u32, address: u64) ?Op {
    if (word & 0x7c000000 == 0x14000000) return .{
        .run = if (word >> 31 != 0) branchImmediate(true) else branchImmediate(false),
        .word = word,
        .imm = address +% bits.signExtend(@as(u64, word & 0x03ffffff) << 2, 28),
    };
    // Bit 4 selects BC.cond, which requires the absent FEAT_HBC.
    if (word & 0xff000010 == 0x54000000) return .{
        .run = branchConditional,
        .word = word,
        .imm = address +% bits.signExtend(@as(u64, bits.field(word, 5, 19)) << 2, 21),
    };
    if (word & 0x7e000000 == 0x34000000) return .{
        .run = switch (bits.field(word, 31, 1)) {
            0 => if (word & 0x01000000 != 0) compareBranch(u32, true) else compareBranch(u32, false),
            1 => if (word & 0x01000000 != 0) compareBranch(u64, true) else compareBranch(u64, false),
        },
        .word = word,
        .imm = address +% bits.signExtend(@as(u64, bits.field(word, 5, 19)) << 2, 21),
    };
    if (word & 0x7e000000 == 0x36000000) return .{
        .run = if (word & 0x01000000 != 0) testBranch(true) else testBranch(false),
        .word = word,
        .aux = (@as(u32, bits.field(word, 31, 1)) << 5) | bits.field(word, 19, 5),
        .imm = address +% bits.signExtend(@as(u64, bits.field(word, 5, 14)) << 2, 16),
    };
    const run: Handler = switch (word & 0xfffffc1f) {
        0xd61f0000, 0xd65f0000 => branchRegister(false),
        0xd63f0000 => branchRegister(true),
        else => register_branch: {
            if (word & 0xffe0001f == 0xd4000001) return .{ .run = exception(false), .word = word, .aux = bits.field(word, 5, 16) };
            if (word & 0xffe0001f == 0xd4200000) return .{ .run = exception(true), .word = word, .aux = bits.field(word, 5, 16) };
            if (word & 0xfffff01f == 0xd503201f) {
                const hint = bits.field(word, 5, 7);
                // Every HINT encoding whose feature is unimplemented or
                // unallocated executes as NOP (e.g. GCSB, CHKFEAT, STSHH).
                // Pointer-authentication hints belong to their decoder.
                switch (hint) {
                    7, 8, 10, 12, 14, 24...31, 39 => return null,
                    else => return .{ .run = nop, .word = word },
                }
            }
            // MSR (immediate) uses only CRm<0>, including for CRm > 1.
            switch (word & 0xfffff0ff) {
                0xd503403f => return .{ .run = movePstateImmediate(.ssbs), .word = word },
                0xd503405f => return .{ .run = movePstateImmediate(.dit), .word = word },
                0xd503409f => return .{ .run = movePstateImmediate(.tco), .word = word },
                else => {},
            }
            // CRm is should-be-zero for SB and the flag operations;
            // CONSTRAINED UNPREDICTABLE values execute as if zero.
            break :register_branch switch (word & 0xfffff0ff) {
                0xd503305f => clearExclusive,
                0xd503309f, 0xd50330bf => barrier,
                0xd50330df => instructionBarrier,
                0xd50330ff => barrier,
                0xd500401f => flagOperation(.cfinv),
                0xd500403f => flagOperation(.xaflag),
                0xd500405f => flagOperation(.axflag),
                else => systemRegister(word) orelse return null,
            };
        },
    };
    return .{ .run = run, .word = word };
}

fn branchImmediate(comptime link: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            if (link) m.setX(30, pc +% 4);
            return op.imm;
        }
    }.run;
}

fn branchConditional(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
    return if (m.conditionHolds(bits.field(op.word, 0, 4))) op.imm else pc +% 4;
}

fn compareBranch(comptime T: type, comptime nonzero: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const value: T = @truncate(m.x(bits.rd(op.word)));
            return if ((value != 0) == nonzero) op.imm else pc +% 4;
        }
    }.run;
}

fn testBranch(comptime nonzero: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const mask = @as(u64, 1) << @as(u6, @intCast(op.aux));
            return if ((m.x(bits.rd(op.word)) & mask != 0) == nonzero) op.imm else pc +% 4;
        }
    }.run;
}

fn branchRegister(comptime link: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const target = m.x(bits.rn(op.word));
            if (link) m.setX(30, pc +% 4);
            return target;
        }
    }.run;
}

fn exception(comptime breakpoint: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, _: u64) Stop!u64 {
            const immediate: u16 = @intCast(op.aux);
            return m.raise(if (breakpoint) .{ .breakpoint = immediate } else .{ .supervisor_call = immediate });
        }
    }.run;
}

fn nop(_: *Machine, _: *const Op, pc: u64) Stop!u64 {
    return pc +% 4;
}

fn operandHint(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
    // WFxT reads an absolute counter deadline; RCTX reads a context selector.
    // Neither changes architectural state on this non-speculative PE, which
    // chooses not to enter a low-power state for wait hints.
    _ = m.x(bits.rd(op.word));
    return pc +% 4;
}

fn fullFence() void {
    switch (builtin.cpu.arch) {
        .x86_64 => asm volatile ("mfence" ::: .{ .memory = true }),
        .aarch64 => asm volatile ("dmb ish" ::: .{ .memory = true }),
        else => @compileError("interpreter barriers require an x86-64 or AArch64 host"),
    }
}

fn barrier(_: *Machine, _: *const Op, pc: u64) Stop!u64 {
    fullFence();
    return pc +% 4;
}

fn instructionBarrier(m: *Machine, _: *const Op, pc: u64) Stop!u64 {
    fullFence();
    m.budget = 1;
    return pc +% 4;
}

fn clearExclusive(m: *Machine, _: *const Op, pc: u64) Stop!u64 {
    m.exclusive = .{};
    return pc +% 4;
}

const FlagOperation = enum { cfinv, xaflag, axflag };
fn flagOperation(comptime operation: FlagOperation) Handler {
    return struct {
        fn run(m: *Machine, _: *const Op, pc: u64) Stop!u64 {
            const f = m.flags();
            m.setFlags(switch (operation) {
                .cfinv => .{ .n = f.n, .z = f.z, .c = !f.c, .v = f.v },
                .xaflag => .{ .n = !f.c and !f.z, .z = f.z and f.c, .c = f.c or f.z, .v = !f.c and f.z },
                .axflag => .{ .z = f.z or f.v, .c = f.c and !f.v },
            });
            return pc +% 4;
        }
    }.run;
}

const SystemRegister = enum { nzcv, fpcr, fpsr, ssbs, dit, tco, tpidr, tpidrro, dczid, ctr, frequency, counter };
fn systemRegister(word: u32) ?Handler {
    return switch (word & 0xffffffe0) {
        0xd53b4200 => moveRegister(.nzcv, false),
        0xd51b4200 => moveRegister(.nzcv, true),
        0xd53b4400 => moveRegister(.fpcr, false),
        0xd51b4400 => moveRegister(.fpcr, true),
        0xd53b4420 => moveRegister(.fpsr, false),
        0xd51b4420 => moveRegister(.fpsr, true),
        0xd53b42a0 => moveRegister(.dit, false),
        0xd51b42a0 => moveRegister(.dit, true),
        0xd53b42c0 => moveRegister(.ssbs, false),
        0xd51b42c0 => moveRegister(.ssbs, true),
        0xd53b42e0 => moveRegister(.tco, false),
        0xd51b42e0 => moveRegister(.tco, true),
        0xd53bd040 => moveRegister(.tpidr, false),
        0xd51bd040 => moveRegister(.tpidr, true),
        0xd53bd060 => moveRegister(.tpidrro, false),
        0xd53b00e0 => moveRegister(.dczid, false),
        0xd53b0020 => moveRegister(.ctr, false),
        0xd53be000 => moveRegister(.frequency, false),
        0xd53be020, 0xd53be040, 0xd53be0a0, 0xd53be0c0, 0xd53cfac0 => moveRegister(.counter, false),
        0xd53b2400, 0xd53b2420 => randomNumber,
        0xd5031000, 0xd5031020 => operandHint, // WFET/WFIT Xt
        0xd50b7380, 0xd50b73a0, 0xd50b73c0, 0xd50b73e0 => operandHint, // CFP/DVP/COSP/CPP RCTX
        0xd50b7420, 0xd50b7480 => cacheBlock(true), // DC ZVA / GZVA
        0xd50b7460 => cacheBlock(false), // DC GVA
        0xd50b7a20, 0xd50b7b20, 0xd50b7c20, 0xd50b7d20, 0xd50b7e20 => dataCache,
        // MTE tag maintenance (CGVAC, CGDVAC, CGVAP, CGDVAP, CGVADP, CGDVADP,
        // CIGVAC, CIGDVAC): allocation tags are not stored, so only the
        // data-cache semantics remain.
        0xd50b7a60, 0xd50b7aa0, 0xd50b7c60, 0xd50b7ca0, 0xd50b7d60, 0xd50b7da0, 0xd50b7e60, 0xd50b7ea0 => dataCache,
        0xd50b7520 => instructionCache,
        else => null,
    };
}

fn movePstateImmediate(comptime register: SystemRegister) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const value = bits.field(op.word, 8, 1) != 0;
            switch (register) {
                .ssbs => m.regs.ssbs = value,
                .dit => m.regs.dit = value,
                .tco => m.regs.tco = value,
                else => unreachable,
            }
            return pc +% 4;
        }
    }.run;
}

fn moveRegister(comptime register: SystemRegister, comptime write: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            if (write) {
                const value = m.x(bits.rd(op.word));
                switch (register) {
                    .nzcv => m.regs.nzcv = @as(u32, @truncate(value)) & 0xf0000000,
                    // AHP, DN, FZ, RMode, FZ16, NEP, AH and FIZ are implemented;
                    // EBF and exception-trap enables are RAZ/WI.
                    .fpcr => m.regs.fpcr = @as(u32, @truncate(value)) & 0x07c80007,
                    .fpsr => m.regs.fpsr = @as(u32, @truncate(value)) & 0xf800009f,
                    .tpidr => m.regs.tpidr_el0 = value,
                    .ssbs => m.regs.ssbs = value & (1 << 12) != 0,
                    .dit => m.regs.dit = value & (1 << 24) != 0,
                    .tco => m.regs.tco = value & (1 << 25) != 0,
                    else => unreachable,
                }
            } else {
                const value: u64 = switch (register) {
                    .nzcv => m.regs.nzcv,
                    .fpcr => m.regs.fpcr,
                    .fpsr => m.regs.fpsr,
                    .ssbs => @as(u64, @intFromBool(m.regs.ssbs)) << 12,
                    .dit => @as(u64, @intFromBool(m.regs.dit)) << 24,
                    .tco => @as(u64, @intFromBool(m.regs.tco)) << 25,
                    .tpidr => m.regs.tpidr_el0,
                    .tpidrro => m.regs.tpidrro_el0,
                    .dczid => 4,
                    .ctr => 0x8444c004,
                    .frequency => counter_frequency,
                    .counter => timebase.ticks(m.clock.sample(8)),
                };
                m.setX(bits.rd(op.word), value);
            }
            return pc +% 4;
        }
    }.run;
}

fn randomNumber(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
    const io = std.Io.Threaded.global_single_threaded.io();
    var value: u64 = undefined;
    io.randomSecure(std.mem.asBytes(&value)) catch {
        m.setX(bits.rd(op.word), 0);
        m.setFlags(.{ .z = true });
        return pc +% 4;
    };
    m.setX(bits.rd(op.word), value);
    m.setFlags(.{});
    return pc +% 4;
}

fn cacheBlock(comptime zero_data: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const operand = m.x(bits.rd(op.word));
            const address = operand & ~@as(u64, cache_line_size - 1);
            // Allocation tags are not stored. GVA still needs write permission
            // for the whole naturally aligned block (contained in one page).
            // Top-byte-ignore remains disabled: do not strip address tags.
            if (zero_data) {
                _ = m.hostRange(address, cache_line_size, .write) catch |err| {
                    m.exit.fault.address = operand;
                    return err;
                };
                // Participate in the same atomic granules as ordinary stores.
                inline for (0..cache_line_size / 16) |i| try m.store(u128, address + i * 16, 0);
                m.budget = 1;
            } else {
                if (m.direct_memory) {
                    _ = try m.hostRange(address, cache_line_size, .write);
                } else {
                    switch (m.memory.resolve(address, .write)) {
                        .host, .code => {},
                        .fault => |kind| return m.raise(.{ .fault = .{ .address = operand, .access = .write, .kind = kind } }),
                    }
                }
            }
            return pc +% 4;
        }
    }.run;
}

fn translateCacheAddress(m: *Machine, address: u64) Stop!void {
    if (m.direct_memory) {
        const translated = memory.translationAddress(address, .read);
        if (translated < m.guest_lo or translated >= m.guest_hi)
            return m.raise(.{ .fault = .{ .address = address, .access = .read, .kind = .translation } });
        return;
    }
    switch (m.memory.resolve(address, .read)) {
        .host, .code => {},
        .fault => |kind| if (kind == .translation) {
            return m.raise(.{ .fault = .{ .address = address, .access = .read, .kind = kind } });
        },
    }
}

fn dataCache(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
    try translateCacheAddress(m, m.x(bits.rd(op.word)));
    return pc +% 4;
}

fn instructionCache(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
    const address = m.x(bits.rd(op.word));
    try translateCacheAddress(m, address);
    const line = memory.translationAddress(address, .read) & ~@as(u64, cache_line_size - 1);
    m.code.invalidateRange(&m.memory, line, cache_line_size);
    if (m.direct_memory) direct_mem.invalidateRange(line, cache_line_size);
    m.budget = 1;
    return pc +% 4;
}
