//! Translating execution loop. Native entries live on the same CodePage as
//! decoded Ops, so every interpreter invalidation path also removes blocks.
const machine = @import("../machine.zig");
const dispatch = @import("../dispatch.zig");
const decode = @import("../decode.zig").decode;
const shared_cache = @import("../shared_cache.zig");
const global_cache = @import("../global_cache.zig");
const aot = @import("../aot.zig");
const jit_stats = @import("../jit_stats.zig");
const mapping = @import("../../host/mapping.zig");
const translate = @import("translate.zig");
const memory = @import("../memory.zig");
const Machine = machine.Machine;

inline fn execBlock(m: *Machine, block: dispatch.Block) u64 {
    const pkru = if (m.pku_shield) m.pku_jit_pkru else 0;
    const next = if (pkru != 0) blk: {
        machine.writePkru(pkru);
        const n = block(m);
        machine.writePkru(0);
        break :blk n;
    } else block(m);
    if (next == 0 and m.exit != .none) return m.regs.pc;
    return next;
}

fn interpretOneSlow(m: *Machine, pc: u64) u64 {
    if (pc % 4 != 0) {
        _ = m.raise(.{ .fault = .{ .address = pc, .access = .execute, .kind = .alignment } }) catch {};
        return pc;
    }
    const word = m.fetch(pc) catch return pc;
    const op = decode(word, pc);
    const next = op.run(m, &op, pc) catch {
        return if (m.exit == .supervisor_call) pc +% 4 else pc;
    };
    const remaining = @as(i32, @bitCast(m.budget)) - 1;
    m.budget = @bitCast(remaining);
    return next;
}

pub fn run(m: *Machine) !void {
    if (@import("builtin").cpu.arch != .x86_64) @compileError("JIT execution requires an x86-64 host");
    m.exit = .none;
    m.code.pending_site = null;
    if (m.application_poll.swap(false, .acq_rel)) { m.exit = .preempted; return; }
    m.budget = dispatch.poll_interval;
    m.host_fp_ready = @import("../float.zig").hostControlReady();
    translate.initMachineHandlers(m);
    if (m.direct_memory) {
        return runShared(m);
    }
    m.code.releaseRetired();
    if (m.code.executable == null) m.code.executable = try mapping.Executable.allocate(8 * 1024 * 1024);
    const arena_base = @intFromPtr(m.code.executable.?.bytes.ptr);
    var pc = m.regs.pc;
    while (true) {
        if (m.code.executable.?.bytes.len - m.code.executable_used < translate.max_bytes) m.code.flush(&m.memory);
        const page = dispatch.lookup(m, pc, true) catch |failure| {
            m.regs.pc = pc;
            if (failure == error.OutOfMemory) return error.OutOfMemory;
            return;
        };
        const slot = &page.blocks[@intCast((pc % memory.page_size) / 4)];
        if (slot.* == 0) slot.* = translate.compile(m, page, pc) catch {
            m.regs.pc = pc;
            return;
        };
        const block: dispatch.Block = @ptrFromInt(arena_base + slot.*);
        m.code.remember(pc, block);
        pc = execBlock(m, block) & ~@as(u64, 1);
        if (m.force_interpret_one) {
            m.force_interpret_one = false;
            pc = interpretOneSlow(m, pc);
        }
        if (m.exit != .none) {
            m.regs.pc = pc;
            m.code.releaseRetired();
            return;
        }
        if (@as(i32, @bitCast(m.budget)) <= 1) {
            m.budget = dispatch.poll_interval;
            if (m.pause_requested.swap(false, .acq_rel) or m.application_yield.load(.acquire)) {
                m.regs.pc = pc;
                m.exit = .preempted;
                m.code.releaseRetired();
                return;
            }
        }
        m.code.releaseRetired();
    }
}

fn interpretColdBlock(m: *Machine, start_pc: u64) u64 {
    if (start_pc % 4 != 0) {
        _ = m.raise(.{ .fault = .{ .address = start_pc, .access = .execute, .kind = .alignment } }) catch {};
        return start_pc;
    }
    var pc = start_pc;
    var count: u32 = 0;
    while (count < 64) {
        const word = m.fetch(pc) catch {
            return pc;
        };
        const op = decode(word, pc);
        const next = op.run(m, &op, pc) catch {
            return if (m.exit == .supervisor_call) pc +% 4 else pc;
        };
        count += 1;
        const prev_pc = pc;
        pc = next;
        if (m.exit != .none) break;
        const remaining = @as(i32, @bitCast(m.budget)) - 1;
        m.budget = @bitCast(remaining);
        if (remaining <= 1) break;
        if (next != prev_pc +% 4) break;
        if (((word >> 25) & 0xe) == 0xa) break;
        if ((next & (memory.page_size - 1)) == 0) break;
    }
    return pc;
}

inline fn lookupRecent(m: *const Machine, pc: u64) ?dispatch.Block {
    if (pc % 4 != 0) return null;
    const base = pc & ~(memory.page_size - 1);
    const page_number = pc >> memory.page_shift;
    const recent = &m.code.recent[dispatch.recentIndex(page_number)];
    if (recent.base == base) {
        if (recent.blocks) |blocks| {
            const slot_idx: usize = @intCast((pc % memory.page_size) / 4);
            const off = @atomicLoad(u32, &blocks[slot_idx], .acquire);
            if (off != 0) {
                jit_stats.recordRecentHit();
                return @ptrFromInt(recent.arena_base + off);
            }
        }
    }
    jit_stats.recordRecentMiss();
    return null;
}

threadlocal var contentions: u8 = 0;

fn deferSharedCompile(gc: *const global_cache.GlobalCodeCache) bool {
    if (!gc.compilerBusy()) return false;
    contentions +%= 1;
    return contentions & 31 != 0;
}

fn runShared(m: *Machine) !void {
    const sc = &shared_cache.global;
    const gc = &global_cache.global;
    sc.syncGlobalInvalidations(m, false);
    sc.enterReader(m);
    m.in_shared_reader = true;
    defer if (m.in_shared_reader) {
        m.in_shared_reader = false;
        sc.exitReader();
    };

    const prof = jit_stats.isEnabled();
    aot.global.prepareState(m);
    var pc = m.regs.pc;
    var skip_aot_once: u64 = 0;
    while (true) {
        if (!prof) {
            const pkru = if (m.pku_shield) m.pku_jit_pkru else 0;
            if (pkru != 0) machine.writePkru(pkru);
            pc = aot.runFastInPkru(m, pc, 0, &skip_aot_once, aot.global.ro_lo, aot.global.ro_hi);
            if (pkru != 0) machine.writePkru(0);
            if (m.force_interpret_one) {
                m.force_interpret_one = false;
                pc = interpretOneSlow(m, pc);
            }
            if (m.exit != .none) {
                m.regs.pc = pc;
                return;
            }
            if (@as(i32, @bitCast(m.budget)) <= 1) {
                m.budget = dispatch.poll_interval;
                sc.pollReader(m);
                if (m.pause_requested.swap(false, .acq_rel) or m.application_yield.load(.acquire)) {
                    m.regs.pc = pc;
                    m.exit = .preempted;
                    return;
                }
                continue;
            }
        } else {
            skip_aot_once = 0;
        }
        if (lookupRecent(m, pc)) |block| {
            jit_stats.recordBlockEntry();
            pc = execBlock(m, block);
        } else blk: {
            if (gc.isEnabled() and gc.containsPc(pc)) {
                if (gc.lookupBlockLockFree(m, pc)) |block| {
                    jit_stats.recordBlockEntry();
                    pc = execBlock(m, block);
                    break :blk;
                }
                if (!gc.isFull()) {
                    if (!gc.shouldCompile(pc) or deferSharedCompile(gc)) {
                        jit_stats.recordColdBlockInterpreted();
                        pc = interpretColdBlock(m, pc);
                        break :blk;
                    }
                    const gblock_opt = gc.compileAndGet(m, pc) catch {
                        m.regs.pc = pc;
                        return;
                    };
                    if (gblock_opt) |block| {
                        jit_stats.recordBlockEntry();
                        pc = execBlock(m, block);
                        break :blk;
                    }
                }
            }
            if (sc.lookupBlockTableLockFree(m, pc)) |block| {
                jit_stats.recordBlockEntry();
                pc = execBlock(m, block);
            } else if (!sc.shouldCompile(pc)) {
                jit_stats.recordColdBlockInterpreted();
                pc = interpretColdBlock(m, pc);
            } else {
                const block = sc.compileAndGet(m, pc) catch |failure| {
                    m.regs.pc = pc;
                    if (failure == error.OutOfMemory) return error.OutOfMemory;
                    return;
                };
                jit_stats.recordBlockEntry();
                pc = execBlock(m, block);
            }
        }
        if ((pc & 1) != 0) {
            pc &= ~@as(u64, 1);
            skip_aot_once = pc;
        }
        if (m.force_interpret_one) {
            m.force_interpret_one = false;
            pc = interpretOneSlow(m, pc);
        }
        if (m.exit != .none) {
            jit_stats.recordBlockExit(if (m.exit == .supervisor_call) .svc else .other_trap);
            m.regs.pc = pc;
            return;
        }
        if (@as(i32, @bitCast(m.budget)) <= 1) {
            jit_stats.recordBlockExit(.poll_interval);
            m.budget = dispatch.poll_interval;
            sc.pollReader(m);
            jit_stats.maybePeriodicDump();
            if (m.pause_requested.swap(false, .acq_rel) or m.application_yield.load(.acquire)) {
                m.regs.pc = pc;
                m.exit = .preempted;
                return;
            }
        } else {
            jit_stats.recordBlockExit(.lookup_or_compile);
        }
    }
}

pub fn runSubcall(m: *Machine, start_pc: u64, expected_lr: u64, initial_skip: u64) u64 {
    const sc = &shared_cache.global;
    const gc = &global_cache.global;
    aot.global.prepareState(m);
    const pkru = if (m.pku_shield) m.pku_jit_pkru else 0;
    var pc = start_pc;
    var skip_aot_once: u64 = initial_skip;
    while (pc != expected_lr or m.force_interpret_one) {
        if (m.force_interpret_one) {
            m.force_interpret_one = false;
            pc = interpretOneSlow(m, pc);
            skip_aot_once = 0;
            if (m.exit != .none or pc == expected_lr) break;
        }
        if (@as(i32, @bitCast(m.budget)) <= 1) {
            if (m.suspended_jit or !m.in_shared_reader) break;
            sc.pollReader(m);
            if (m.pause_requested.load(.acquire) or m.application_yield.load(.acquire)) break;
            m.budget = dispatch.poll_interval;
        }
        if (pkru != 0) machine.writePkru(pkru);
        pc = aot.runFastInPkru(m, pc, expected_lr, &skip_aot_once, aot.global.ro_lo, aot.global.ro_hi);
        if (pkru != 0) machine.writePkru(0);
        if (m.force_interpret_one) {
            m.force_interpret_one = false;
            pc = interpretOneSlow(m, pc);
        }
        if (pc == expected_lr or m.exit != .none) break;
        if (@as(i32, @bitCast(m.budget)) <= 1) continue;
        blk: {
            if (gc.isEnabled() and gc.containsPc(pc)) {
                if (gc.lookupBlockLockFree(m, pc)) |block| {
                    pc = execBlock(m, block);
                    break :blk;
                }
                if (!gc.isFull()) {
                    if (!gc.shouldCompile(pc) or deferSharedCompile(gc)) {
                        pc = interpretColdBlock(m, pc);
                        break :blk;
                    }
                    if (gc.compileAndGet(m, pc) catch null) |block| {
                        pc = execBlock(m, block);
                        break :blk;
                    }
                }
            }
            if (sc.lookupBlockTableLockFree(m, pc)) |block| {
                pc = execBlock(m, block);
            } else if (!sc.shouldCompile(pc)) {
                pc = interpretColdBlock(m, pc);
            } else {
                const block = sc.compileAndGet(m, pc) catch {
                    return pc;
                };
                pc = execBlock(m, block);
            }
        }
        if ((pc & 1) != 0) {
            pc &= ~@as(u64, 1);
            skip_aot_once = pc;
        }
        if (m.force_interpret_one) {
            m.force_interpret_one = false;
            pc = interpretOneSlow(m, pc);
        }
        if (m.exit != .none) break;
    }
    return pc;
}
