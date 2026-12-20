//! Translating execution loop. Native entries live on the same CodePage as
//! decoded Ops, so every interpreter invalidation path also removes blocks.
const machine = @import("../machine.zig");
const dispatch = @import("../dispatch.zig");
const decode = @import("../decode.zig").decode;
const shared_cache = @import("../shared_cache.zig");
const global_cache = @import("../global_cache.zig");
const jit_stats = @import("../jit_stats.zig");
const mapping = @import("../../host/mapping.zig");
const translate = @import("translate.zig");
const memory = @import("../memory.zig");
const Machine = machine.Machine;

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
        // Cache flush is performed only outside generated code. It drops all
        // decoded page entries before the executable bump arena is reused.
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
        pc = block(m);
        if (m.exit != .none) {
            m.regs.pc = pc;
            m.code.releaseRetired();
            return;
        }
        // Blocks charge the budget on entry (it may go negative) and handlers
        // force an exit with a budget of one; both poll here.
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

/// Interprets one cold basic block (up to 64 instructions) directly without
/// touching `compile_lock`, allocating a `CodePage`, emitting `FaultSite`s,
/// or consuming executable JIT arena memory.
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

// Bound speculative interpretation per thread, including across syscalls.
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
    defer sc.exitReader();

    var pc = m.regs.pc;
    while (true) {
        if (lookupRecent(m, pc)) |block| {
            jit_stats.recordBlockEntry();
            pc = block(m);
        } else blk: {
            // 1. Cross-process shared dyld_shared_cache JIT cache (when enabled & PC in RO ranges).
            if (gc.isEnabled() and gc.containsPc(pc)) {
                if (gc.lookupBlockLockFree(m, pc)) |block| {
                    jit_stats.recordBlockEntry();
                    pc = block(m);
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
                        pc = block(m);
                        break :blk;
                    }
                }
                // Global cache full or machine config mismatch -> fall through cleanly to private cache
                // without ever contending on the global cross-process compile_lock.
            }
            // 2. Process-private SharedCodeCache.
            if (sc.lookupBlockTableLockFree(m, pc)) |block| {
                jit_stats.recordBlockEntry();
                pc = block(m);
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
                pc = block(m);
            }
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
