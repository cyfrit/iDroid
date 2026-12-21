//! Block translation and C-ABI interpreter fallback. r12 owns Machine across
//! native instructions and call-outs on both SysV and Windows x64.
const std = @import("std");
const builtin = @import("builtin");
const machine = @import("../machine.zig");
const Machine = machine.Machine;
const dispatch = @import("../dispatch.zig");
const shared_cache = @import("../shared_cache.zig");
const global_cache = @import("../global_cache.zig");
const aot = @import("../aot.zig");
const jit_stats = @import("../jit_stats.zig");
const dataflow = @import("dataflow.zig");
const memory = @import("../memory.zig");
const Encoder = @import("encoder.zig").Encoder;
const alu = @import("alu.zig");
const loads = @import("load_store.zig");
const branch = @import("branch.zig");
const simd = @import("simd.zig");
const float = @import("float.zig");
const windows = builtin.os.tag == .windows;
pub const max_bytes = 65536 + 2 * @sizeOf(dispatch.PendingLink) + @alignOf(dispatch.PendingLink) - 1 +
    @sizeOf(dispatch.IndirectSite) + @alignOf(dispatch.IndirectSite) - 1 +
    max_instructions * @sizeOf(dispatch.Op) + @alignOf(dispatch.Op) - 1;
const max_instructions = dataflow.max_instructions;

fn handler(m: *Machine, op: *const dispatch.Op, pc: u64) callconv(.c) u64 {
    const next = op.run(m, op, pc) catch {
        m.budget = 1;
        return if (m.exit == .supervisor_call) pc +% 4 else pc;
    };
    // A store may retire this very block's page. Never execute the next native
    // instruction after such a handler, even before an architectural ISB.
    if (m.code.retired.items.len != 0) m.budget = 1;
    return next;
}
fn handlerUnimpl(m: *Machine, op: *const dispatch.Op, pc: u64) callconv(.c) u64 {
    jit_stats.recordFallback(op.word, false);
    return handler(m, op, pc);
}
fn handlerSlowPath(m: *Machine, op: *const dispatch.Op, pc: u64) callconv(.c) u64 {
    jit_stats.recordFallback(op.word, true);
    return handler(m, op, pc);
}
pub fn initMachineHandlers(m: *Machine) void {
    m.jit_handler = @intFromPtr(&handler);
    m.jit_handler_unimpl = @intFromPtr(&handlerUnimpl);
    m.jit_handler_slow = @intFromPtr(&handlerSlowPath);
}

/// Stable host text address reference stored in `GlobalHeader.handler_ref` so
/// attached processes verify identical `ikernel` binary base for inline `Op.run` pointers.
pub fn handlerRef() usize {
    return @intFromPtr(&handler);
}

const OpPatch = struct {
    op: dispatch.Op,
    disp_pos: usize,
};

const rip_reach_limit: i64 = 1536 * 1024 * 1024; // ±1.5 GiB (comfortably inside ±2 GiB rel32)

fn ripDisp32(rip_after_insn: usize, target_addr: usize) ?i32 {
    const delta: i64 = @as(i64, @bitCast(target_addr)) -% @as(i64, @bitCast(rip_after_insn));
    if (delta >= -rip_reach_limit and delta <= rip_reach_limit) {
        return @intCast(delta);
    }
    return null;
}

fn emitLeaRip(e: *Encoder, reg: @import("encoder.zig").Reg, target_addr: usize) bool {
    const disp = ripDisp32(e.origin + e.len + 7, target_addr) orelse return false;
    e.rex(true, reg, .rax);
    e.byte(0x8d);
    e.byte((@as(u8, @intFromEnum(reg) & 7) << 3) | 0x05);
    e.dword(@bitCast(disp));
    return true;
}

fn callHandler(e: *Encoder, op: dispatch.Op, pc: u64, is_slow_path: bool, patches: *[max_instructions]OpPatch, patch_count: *usize) void {
    e.rr(0x89, if (windows) .rcx else .rdi, .r12, true);
    // Emit RIP-relative `lea rsi/rdx, [rip + disp32]`; patched after emission
    // once the Op is placed alongside the block in the executable arena.
    e.bytes(if (windows) &.{ 0x48, 0x8d, 0x15 } else &.{ 0x48, 0x8d, 0x35 });
    patches[patch_count.*] = .{ .op = op, .disp_pos = e.len };
    patch_count.* += 1;
    e.dword(0);
    e.movImm(if (windows) .r8 else .rdx, pc);
    const fn_field_off: u32 = if (jit_stats.isEnabled())
        (if (is_slow_path) @offsetOf(Machine, "jit_handler_slow") else @offsetOf(Machine, "jit_handler_unimpl"))
    else
        @offsetOf(Machine, "jit_handler");
    e.bytes(&.{ 0x41, 0xff, 0x94, 0x24 }); // call qword ptr [r12 + fn_field_off]
    e.dword(fn_field_off);
}

pub const GlobalCompileError = machine.Stop || error{GlobalCacheFull};

const CompileTarget = union(enum) {
    private: struct {
        page: *dispatch.CodePage,
    },
    shared: struct {
        sc: *shared_cache.SharedCodeCache,
        page: *dispatch.CodePage,
        pic: bool,
    },
    global: struct {
        gc: *global_cache.GlobalCodeCache,
        page_base: u64,
        page: *global_cache.SharedCodePage,
    },

    inline fn isShared(self: CompileTarget) bool {
        return self != .private;
    }

    inline fn isPicRequired(self: CompileTarget) bool {
        return switch (self) {
            .private => false,
            .shared => |s| s.pic,
            .global => true,
        };
    }

    inline fn pageBase(self: CompileTarget) u64 {
        return switch (self) {
            .private => |p| p.page.base,
            .shared => |s| s.page.base,
            .global => |g| g.page_base,
        };
    }

    inline fn pageBlocks(self: CompileTarget) *const [memory.page_size / 4]u32 {
        return switch (self) {
            .private => |p| &p.page.blocks,
            .shared => |s| &s.page.blocks,
            .global => |g| &g.page.blocks,
        };
    }

    fn lookupBlocks(self: CompileTarget, base: u64) ?*const [memory.page_size / 4]u32 {
        if (base == self.pageBase()) return self.pageBlocks();
        return switch (self) {
            .private => null,
            .shared => |s| if (s.sc.pages.get(base)) |p| &p.blocks else null,
            .global => |g| if (g.gc.lookupPageLockFree(base)) |p| &p.blocks else null,
        };
    }
};

pub fn compile(m: *Machine, page: *dispatch.CodePage, start: u64) machine.Stop!u32 {
    return compileImpl(m, .{ .private = .{ .page = page } }, start) catch |err| switch (err) {
        error.Stop => return error.Stop,
        error.GlobalCacheFull => unreachable,
    };
}

pub fn compileShared(m: *Machine, sc: *shared_cache.SharedCodeCache, page: *dispatch.CodePage, start: u64) machine.Stop!u32 {
    return compileImpl(m, .{ .shared = .{ .sc = sc, .page = page, .pic = false } }, start) catch |err| switch (err) {
        error.Stop => return error.Stop,
        error.GlobalCacheFull => unreachable,
    };
}

pub fn compileSharedPic(m: *Machine, sc: *shared_cache.SharedCodeCache, page: *dispatch.CodePage, start: u64) machine.Stop!u32 {
    return compileImpl(m, .{ .shared = .{ .sc = sc, .page = page, .pic = true } }, start) catch |err| switch (err) {
        error.Stop => return error.Stop,
        error.GlobalCacheFull => unreachable,
    };
}

pub fn compileGlobal(
    m: *Machine,
    gc: *global_cache.GlobalCodeCache,
    page_base: u64,
    page: *global_cache.SharedCodePage,
    start: u64,
) GlobalCompileError!u32 {
    return compileImpl(m, .{ .global = .{ .gc = gc, .page_base = page_base, .page = page } }, start);
}

fn compileImpl(m: *Machine, target: CompileTarget, start: u64) GlobalCompileError!u32 {
    const shared_mode = target.isShared();
    const pic_required = target.isPicRequired();
    const page_base = target.pageBase();
    const arena: []u8 = switch (target) {
        .private => m.code.executable.?.bytes,
        .shared => |s| s.sc.executable.?.bytes,
        .global => |g| g.gc.execSlice(),
    };
    const arena_base = @intFromPtr(arena.ptr);
    const start_offset: usize = switch (target) {
        .private => m.code.executable_used,
        .shared => |s| s.sc.executable_used,
        .global => |g| g.gc.executableUsedLocked(),
    };
    const block = try dataflow.analyzeBase(m, page_base, start);
    var e: Encoder = .{ .origin = arena_base + start_offset };
    var local_faults: [max_instructions * 4]dispatch.FaultSite = undefined;
    var local_fault_count: usize = 0;
    var exits: [max_instructions * 2 + 1]usize = undefined;
    var exit_count: usize = 0;
    var slow_paths: [max_instructions]struct {
        op: dispatch.Op,
        pc: u64,
        branches: [32]usize,
        branch_count: usize,
        continuation: usize,
    } = undefined;
    var slow_count: usize = 0;
    var op_patches: [max_instructions]OpPatch = undefined;
    var op_patch_count: usize = 0;
    // Six preserved registers + stack alignment keep the C call stack 16-byte
    // aligned on both SysV (8B pad) and Windows x64 (32B shadow + 8B pad).
    e.bytes(&.{ 0x41, 0x54, 0x55, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x53 });
    e.bytes(if (windows) &.{ 0x48, 0x83, 0xec, 0x28 } else &.{ 0x48, 0x83, 0xec, 0x08 });
    e.rr(0x89, .r12, if (windows) .rcx else .rdi, true);
    // Chained entries skip this prologue; every block has the same one.
    const body = e.len;
    // Charge the poll budget for the whole block on entry (also on chained
    // entry), instead of a dependent memory decrement per instruction. When it
    // is exhausted, return the block's own PC so the run loop polls first.
    e.movImm(.rax, start);
    e.bytes(&.{ 0x41, 0x81, 0xac, 0x24 }); // sub dword [r12 + budget], count
    e.dword(@offsetOf(Machine, "budget"));
    const charge = e.len;
    e.dword(0);
    exits[exit_count] = e.jump(0xe); exit_count += 1; // jle
    const pc = block.end;
    const control = block.control;
    var direct: ?u64 = null;
    for (block.entries[0..block.count]) |*entry| {
        if (entry.folded) continue;
        const op = &entry.op;
        const instruction_pc = entry.pc;
        if (entry.class) |class| {
            if (class != .nop and class != .barrier) {
                const effect = entry.effect;
                e.preserveResult(effect.writes, effect.reads, alu.firstOperand(class, op.word), &entry.next_use);
            }
        } else {
            // Write back dirty cached registers before any instruction that can
            // fault, call out, or branch, while retaining clean cached copies in
            // preserved host registers across loads/stores. Keep R8 for branches.
            e.syncRegisters();
            e.flushFlags();
        }
        e.live_after = entry.live_after;
        e.next_use = entry.next_use;
        e.flags_live = entry.flags_after;
        var br_kind: branch.Kind = .none;
        var native = false;
        if (entry.class) |class| {
            alu.emit(&e, op, class);
            native = true;
        } else {
            br_kind = branch.emit(&e, m, op, instruction_pc);
            if (br_kind == .direct) direct = op.imm;
            native = br_kind != .none;
            if (!native) {
                e.nzcv_in_r8 = false;
                e.host_flags = null;
                e.host_flags_dirty = false;
                native = simd.emit(&e, op, instruction_pc);
                if (!native) {
                    e.vector = null;
                    const site_start_off: usize = (e.origin - arena_base) + e.len;
                    const ls = loads.emit(&e, m, op, instruction_pc);
                    if (ls.emitted) {
                        native = true;
                        if (m.direct_memory) {
                            var cur_off = site_start_off;
                            const end_off: usize = (e.origin - arena_base) + e.len;
                            while (cur_off < end_off) {
                                const chunk: usize = @min(end_off - cur_off, std.math.maxInt(u16));
                                const site = dispatch.FaultSite.make(
                                    @intCast(cur_off),
                                    @intCast(chunk),
                                    ls.is_store,
                                    ls.restore_rbx,
                                    instruction_pc,
                                );
                                switch (target) {
                                    .private => m.code.addFaultSite(site),
                                    .shared => |s| s.sc.addFaultSiteLocked(site),
                                    .global => {
                                        if (local_fault_count >= local_faults.len) return error.GlobalCacheFull;
                                        local_faults[local_fault_count] = site;
                                        local_fault_count += 1;
                                    },
                                }
                                cur_off += chunk;
                            }
                        }
                    } else {
                        native = float.emit(&e, op, instruction_pc);
                    }
                }
            }
        }
        if (!native or e.fallback_count != 0) {
            e.gpr = null;
            e.vector = null;
            e.nzcv_in_r8 = false;
            e.host_flags = null;
            e.host_flags_dirty = false;
            if (native) {
                // Keep the successful native path contiguous. Each existing
                // guard reaches its handler after the block's return, then
                // rejoins here only if execution can continue normally.
                slow_paths[slow_count] = .{ .op = op.*, .pc = instruction_pc, .branches = e.fallbacks, .branch_count = e.fallback_count, .continuation = e.len };
                slow_count += 1;
                e.fallback_count = 0;
            } else {
                // Arbitrary handler may modify any guest register; drop clean cache.
                e.invalidateCache();
                callHandler(&e, op.*, instruction_pc, false, &op_patches, &op_patch_count);
                exits[exit_count] = forcedExit(&e); exit_count += 1;
                if ((op.word >> 25) & 0xe != 0xa) {
                    e.movImm(.rcx, instruction_pc +% 4);
                    e.rr(0x39, .rax, .rcx, true);
                    exits[exit_count] = e.jump(5); exit_count += 1;
                }
            }
        }
        // A handler-executed control instruction ends the block, and its next
        // PC (authenticated, if PAC applies, inside the handler) goes through
        // `chain` like a native branch; forced exits are already taken above.
        if (br_kind == .direct and e.branch_condition == null and op.imm == start) {
            // A direct branch back to this block needs no page/table lookup.
            // Re-enter at the budget charge so tight loops still poll normally.
            e.patch(e.jump(null), body);
        }
    }
    e.flushRegisters();
    e.flushFlags();
    if (!control) e.movImm(.rax, pc);
    std.mem.writeInt(u32, e.buffer[charge..][0..4], @intCast(block.count), .little);
    // Known edges use a fixed block slot. Cross-page edges read the live
    // recent-page cache, so unmapping/remapping never leaves a stale link.
    // Budget and invalidation exits above always return to the run loop.
    var site_immediate: ?usize = null;
    if (shared_mode) {
        if (control) {
            const last_entry = block.entries[block.count - 1];
            if (isCallInstruction(last_entry.op.word)) {
                const ret_pc = last_entry.pc +% 4;
                const ret_base = ret_pc & ~@as(u64, memory.page_size - 1);
                const ret_slot = (ret_pc % memory.page_size) / 4;
                if (target.lookupBlocks(ret_base)) |ret_blocks| {
                    emitRasPush(&e, ret_pc, @intFromPtr(&ret_blocks[@intCast(ret_slot)]), arena_base, pic_required);
                }
            }
        }
    }
    if (!control) {
        chainDirect(&e, target, body, pc, arena_base, pic_required);
    } else if (direct) |branch_target| {
        if (e.branch_condition) |condition| {
            if (branch_target == start) {
                // The entry charge sets RAX to start, including poll exits.
                // A loop therefore needs only the original host condition.
                e.patch(e.jump(condition), body);
                e.movImm(.rax, pc);
                chainDirect(&e, target, body, pc, arena_base, pic_required);
            } else {
                const fallthrough = e.jump(condition ^ 1);
                e.movImm(.rax, branch_target);
                chainDirect(&e, target, body, branch_target, arena_base, pic_required);
                const done = e.jump(null);
                e.patch(fallthrough, e.len);
                e.movImm(.rax, pc);
                chainDirect(&e, target, body, pc, arena_base, pic_required);
                e.patch(done, e.len);
            }
        } else chainDirect(&e, target, body, branch_target, arena_base, pic_required);
    } else if (shared_mode) {
        if (isReturnInstruction(block.entries[block.count - 1].op.word)) {
            chainSharedReturn(&e, body);
        }
        chainSharedIndirect(&e, body);
    } else if (targetCapacity(block.entries[block.count - 1].op.word)) |capacity| {
        site_immediate = chainIndirect(&e, body, capacity);
    } else chain(&e, target.private.page, body, arena_base);
    const epilogue = e.len;
    for (exits[0..exit_count]) |position| e.patch(position, epilogue);
    for (e.links[0..e.link_count]) |link| e.patch(link.position, epilogue);
    e.bytes(if (windows) &.{ 0x48, 0x83, 0xc4, 0x28 } else &.{ 0x48, 0x83, 0xc4, 0x08 });
    e.bytes(&.{ 0x5b, 0x41, 0x5f, 0x41, 0x5e, 0x41, 0x5d, 0x5d, 0x41, 0x5c, 0xc3 });
    for (slow_paths[0..slow_count]) |slow| {
        for (slow.branches[0..slow.branch_count]) |position| e.patch(position, e.len);
        callHandler(&e, slow.op, slow.pc, true, &op_patches, &op_patch_count);
        e.patch(forcedExit(&e), epilogue);
        e.movImm(.rcx, slow.pc +% 4);
        e.rr(0x39, .rax, .rcx, true);
        e.patch(e.jump(5), epilogue);
        e.patch(e.jump(null), slow.continuation);
    }
    const offset = start_offset;
    switch (target) {
        .global => |g| {
            var needed = offset + e.len;
            if (op_patch_count != 0) {
                needed = std.mem.alignForward(usize, needed, @alignOf(dispatch.Op)) + op_patch_count * @sizeOf(dispatch.Op);
            }
            if (needed > arena.len) return error.GlobalCacheFull;
            if (!g.gc.ensureExecCommittedLocked(needed)) return error.GlobalCacheFull;
            @memcpy(arena[offset..][0..e.len], e.buffer[0..e.len]);
            var cur_used = offset + e.len;
            if (op_patch_count != 0) {
                cur_used = std.mem.alignForward(usize, cur_used, @alignOf(dispatch.Op));
                for (op_patches[0..op_patch_count]) |patch| {
                    const op_offset = cur_used;
                    const dst: *dispatch.Op = @ptrCast(@alignCast(arena.ptr + op_offset));
                    dst.* = patch.op;
                    const patch_offset = offset + patch.disp_pos;
                    const disp32: i32 = @intCast(@as(i64, @intCast(op_offset)) - @as(i64, @intCast(patch_offset + 4)));
                    std.mem.writeInt(u32, arena[patch_offset..][0..4], @bitCast(disp32), .little);
                    cur_used += @sizeOf(dispatch.Op);
                }
            }
            if (!g.gc.appendFaultSitesLocked(local_faults[0..local_fault_count])) return error.GlobalCacheFull;
            g.gc.commitExecutableUsedLocked(cur_used);
            return @intCast(offset);
        },
        .shared, .private => {
            const used_ptr = switch (target) {
                .shared => |s| &s.sc.executable_used,
                .private => &m.code.executable_used,
                .global => unreachable,
            };
            @memcpy(arena[offset..][0..e.len], e.buffer[0..e.len]);
            used_ptr.* += e.len;
            if (op_patch_count != 0) {
                used_ptr.* = std.mem.alignForward(usize, used_ptr.*, @alignOf(dispatch.Op));
                for (op_patches[0..op_patch_count]) |patch| {
                    const op_offset = used_ptr.*;
                    const dst: *dispatch.Op = @ptrCast(@alignCast(arena.ptr + op_offset));
                    dst.* = patch.op;
                    const patch_offset = offset + patch.disp_pos;
                    const disp32: i32 = @intCast(@as(i64, @intCast(op_offset)) - @as(i64, @intCast(patch_offset + 4)));
                    std.mem.writeInt(u32, arena[patch_offset..][0..4], @bitCast(disp32), .little);
                    used_ptr.* += @sizeOf(dispatch.Op);
                }
            }
            if (target == .private) {
                const page = target.private.page;
                if (e.link_count != 0) {
                    used_ptr.* = std.mem.alignForward(usize, used_ptr.*, @alignOf(dispatch.PendingLink));
                    for (e.links[0..e.link_count]) |link| {
                        const node: *dispatch.PendingLink = @ptrCast(@alignCast(arena.ptr + used_ptr.*));
                        node.* = .{ .next = page.pending, .patch_offset = @intCast(offset + link.position), .target = link.target };
                        page.pending = node;
                        used_ptr.* += @sizeOf(dispatch.PendingLink);
                    }
                }
                if (site_immediate) |immediate| {
                    used_ptr.* = std.mem.alignForward(usize, used_ptr.*, @alignOf(dispatch.IndirectSite));
                    const site: *dispatch.IndirectSite = @ptrCast(@alignCast(arena.ptr + used_ptr.*));
                    site.* = .{};
                    std.mem.writeInt(u64, arena[offset + immediate ..][0..8], @intFromPtr(site), .little);
                    used_ptr.* += @sizeOf(dispatch.IndirectSite);
                }
                // Compilation happens outside native code under the engine's run lock.
                // Complete incoming edges now; all linked blocks share page invalidation.
                const target_slot = (start % memory.page_size) / 4;
                var incoming = &page.pending;
                while (incoming.*) |link| {
                    if (link.target == target_slot) {
                        const displacement: i32 = @intCast(@as(i64, @intCast(offset + body)) - @as(i64, link.patch_offset + 4));
                        std.mem.writeInt(u32, arena[link.patch_offset..][0..4], @bitCast(displacement), .little);
                        incoming.* = link.next;
                    } else incoming = &link.next;
                }
            }
            return @intCast(offset);
        },
    }
}
/// After an interpreter handler: a budget of one or less is the handlers'
/// forced exit (stop, invalidated code) and returns the handler's next PC.
/// Native instructions never change the budget, so they need no check.
fn forcedExit(e: *Encoder) usize {
    e.bytes(&.{ 0x41, 0x83, 0xbc, 0x24 }); // cmp dword [r12 + budget], 1
    e.dword(@offsetOf(Machine, "budget"));
    e.byte(1);
    return e.jump(0xe); // jle (signed: the entry charge may go negative)
}

/// Emits a direct u32-offset slot check + jump for `slot_addr`.
/// Uses 100% RIP-relative addressing whenever `slot_addr` and `arena_base` are
/// within ±1.5 GiB of `e.origin`. When `pic_required == true` and `slot_addr`
/// is out of RIP-relative range, returns false so the caller falls back to the
/// 100% PIC `m.code.recent` lookup.
fn emitDirectSlotChain(e: *Encoder, slot_addr: usize, arena_base: usize, body: usize, pic_required: bool) bool {
    if (ripDisp32(e.origin + e.len + 6, slot_addr)) |slot_disp| {
        if (ripDisp32(e.origin + e.len + 13, arena_base)) |arena_disp| {
            e.bytes(&.{ 0x8b, 0x0d }); // mov ecx, [rip + slot_disp32]
            e.dword(@bitCast(slot_disp));
            e.bytes(&.{ 0x48, 0x8d, 0x15 }); // lea rdx, [rip + arena_disp32]
            e.dword(@bitCast(arena_disp));
            e.rr(0x85, .rcx, .rcx, false); // test ecx, ecx
            const untranslated = e.jump(4); // jz
            e.rr(0x01, .rcx, .rdx, true); // add rcx, rdx
            e.bytes(&.{ 0x48, 0x83, 0xc1, @intCast(body) }); // add rcx, body
            e.bytes(&.{ 0xff, 0xe1 }); // jmp rcx
            e.patch(untranslated, e.len);
            return true;
        }
    }
    if (pic_required) return false;
    e.movImm(.rdx, slot_addr);
    e.bytes(&.{ 0x8b, 0x0a }); // mov ecx, [rdx]
    e.rr(0x85, .rcx, .rcx, false); // test ecx, ecx
    const untranslated = e.jump(4); // jz
    if (!emitLeaRip(e, .rdx, arena_base)) e.movImm(.rdx, arena_base);
    e.rr(0x01, .rcx, .rdx, true); // add rcx, rdx
    e.bytes(&.{ 0x48, 0x83, 0xc1, @intCast(body) }); // add rcx, body
    e.bytes(&.{ 0xff, 0xe1 }); // jmp rcx
    e.patch(untranslated, e.len);
    return true;
}

/// Resolve a statically known target without recomputing its page and slot.
/// Same-page tables share this block's lifetime. In shared mode, cross-page
/// targets whose `CodePage` already exists in `SharedCodeCache` load directly
/// from `&target_page.blocks[slot]` (RIP-relative when within ±1.5 GiB; retired
/// pages zero their slots and stay allocated until `flushBlocking`). Other pages
/// (and out-of-range targets when `pic_required`) load from the 2048-entry
/// thread-local `recent` cache (100% position-independent).
fn chainDirect(e: *Encoder, compile_target: CompileTarget, body: usize, target: u64, arena_base: usize, pic_required: bool) void {
    if (!windows and aot.global.lookup(target) != null) return;
    const shared_mode = compile_target.isShared();
    const page_base = compile_target.pageBase();
    const page_blocks = compile_target.pageBlocks();
    const base = target & ~@as(u64, memory.page_size - 1);
    const slot = (target % memory.page_size) / 4;
    if (base == page_base) {
        const blk_off = @atomicLoad(u32, &page_blocks[@intCast(slot)], .acquire);
        if (blk_off != 0) {
            // Both entries retire together, so this edge can remain a direct
            // native jump until the entire page (or arena) is invalidated.
            e.jumpNative(arena_base + blk_off + body);
            return;
        }
        if (shared_mode) {
            // Race-free dynamic slot check: never mutate live shared machine code.
            if (emitDirectSlotChain(e, @intFromPtr(&page_blocks[@intCast(slot)]), arena_base, body, pic_required)) {
                return;
            }
        } else {
            // Initially return to translate the target. Publication of that block
            // patches this rel32 edge, so subsequent visits need no table lookup.
            e.links[e.link_count] = .{ .position = e.jump(null), .target = @intCast(slot) };
            e.link_count += 1;
            return;
        }
    } else if (shared_mode) {
        // Cross-page direct slot load: target page lives until flushBlocking (private)
        // or permanently (global), and retired private pages zero their slots atomically.
        if (compile_target.lookupBlocks(base)) |target_blocks| {
            if (emitDirectSlotChain(e, @intFromPtr(&target_blocks[@intCast(slot)]), arena_base, body, pic_required)) {
                return;
            }
        }
    }
    // 100% position-independent `m.code.recent` lookup (32-byte RecentEntry).
    const recent_slot = dispatch.recentIndex(target >> memory.page_shift);
    const entry_off = @offsetOf(Machine, "code") + @offsetOf(dispatch.CodeCache, "recent") + recent_slot * @sizeOf(dispatch.RecentEntry);
    e.movImm(.rcx, base);
    e.bytes(&.{ 0x49, 0x39, 0x8c, 0x24 }); // cmp [r12 + entry_off + base], rcx
    e.dword(@intCast(entry_off + @offsetOf(dispatch.RecentEntry, "base")));
    const collision = e.jump(5); // jne
    e.load(.rdx, entry_off + @offsetOf(dispatch.RecentEntry, "blocks"), true);
    e.rr(0x85, .rdx, .rdx, true);
    const missing = e.jump(4); // jz
    e.bytes(&.{ 0x8b, 0x8a }); // mov ecx, [rdx + slot*4]
    e.dword(@intCast(slot * @sizeOf(u32)));
    e.rr(0x85, .rcx, .rcx, false); // test ecx, ecx
    const untranslated = e.jump(4); // jz
    e.load(.rdx, entry_off + @offsetOf(dispatch.RecentEntry, "arena_base"), true);
    e.rr(0x01, .rcx, .rdx, true); // add rcx, rdx
    e.bytes(&.{ 0x48, 0x83, 0xc1, @intCast(body) }); // add rcx, body
    e.bytes(&.{ 0xff, 0xe1 }); // jmp rcx
    e.patch(collision, e.len);
    e.patch(missing, e.len);
    e.patch(untranslated, e.len);
}

/// Jumps to `arena_base + page.blocks[slot(rax)] + body` when RAX is a 4-byte-aligned PC
/// in `page` with a translated block; otherwise falls through to the return.
/// Pages are freed only after a forced exit, so the embedded table stays valid.
fn chain(e: *Encoder, page: *dispatch.CodePage, body: usize, arena_base: usize) void {
    e.rr(0x89, .rcx, .rax, true); // mov rcx, rax
    e.movImm(.rdx, page.base);
    e.rr(0x31, .rcx, .rdx, true); // xor rcx, page.base
    // Rotating the low alignment bits to the top folds alignment and page
    // identity into one range check; an accepted value is already the slot.
    e.shift(1, .rcx, 2, true); // ror rcx, 2
    e.aluImm(7, .rcx, @intCast(memory.page_size / 4 - 1), true);
    const other_page = e.jump(7); // ja: different page or misaligned target
    e.movImm(.rdx, @intFromPtr(&page.blocks));
    e.bytes(&.{ 0x8b, 0x0c, 0x8a }); // mov ecx, [rdx + rcx*4]
    e.rr(0x85, .rcx, .rcx, false); // test ecx, ecx
    const untranslated = e.jump(4);
    if (!emitLeaRip(e, .rdx, arena_base)) e.movImm(.rdx, arena_base);
    e.rr(0x01, .rcx, .rdx, true); // add rcx, rdx
    e.bytes(&.{ 0x48, 0x83, 0xc1, @intCast(body) }); // add rcx, body
    e.bytes(&.{ 0xff, 0xe1 }); // jmp rcx
    e.patch(other_page, e.len);
    e.patch(untranslated, e.len);
}

fn isCallInstruction(word: u32) bool {
    if (word & 0xfc00_0000 == 0x9400_0000) return true; // BL
    if (word & 0xffff_fc1f == 0xd63f_0000) return true; // BLR
    if (word & 0xfeff_f800 == 0xd63f_0800) return true; // BLRAA, BLRAB, BLRAAZ, BLRABZ
    return false;
}

fn isReturnInstruction(word: u32) bool {
    if (word & 0xffff_fc1f == 0xd65f_0000) return true; // RET
    if (word & 0xffff_fbe0 == 0xd65f_0be0) return true; // RETAA, RETAB, RETAASPPCR, RETABSPPCR
    if (word & 0xffc0_001f == 0x5500_001f) return true; // RETAASPPC, RETABSPPC
    return false;
}

/// Pushes `(ret_pc, ret_slot_ptr, arena_base)` onto the thread-local 8-entry RAS
/// while preserving RAX. Uses RIP-relative `lea` whenever within ±1.5 GiB; when
/// `pic_required == true` and `ret_slot_ptr` is out of range, skips the RAS push
/// so `chainSharedReturn` cleanly falls through to `chainSharedIndirect`.
fn emitRasPush(e: *Encoder, ret_pc: u64, ret_slot_ptr: usize, arena_base: usize, pic_required: bool) void {
    comptime std.debug.assert(machine.ras_size == 8 and @sizeOf(machine.RasEntry) == 32);
    const can_rip = ripDisp32(e.origin + e.len + 128, ret_slot_ptr) != null and
        ripDisp32(e.origin + e.len + 128, arena_base) != null;
    if (!can_rip and pic_required) return;

    const ras_top_off: usize = @offsetOf(Machine, "ras_top");
    const ras_off: u32 = @intCast(@offsetOf(Machine, "ras"));
    e.load(.rcx, ras_top_off, false); // mov ecx, [r12 + ras_top]
    e.rr(0x89, .r8, .rcx, false); // mov r8d, ecx
    e.aluImm(0, .r8, 1, false); // add r8d, 1
    e.aluImm(4, .r8, machine.ras_size - 1, false); // and r8d, 7
    e.store(ras_top_off, .r8, false); // mov [r12 + ras_top], r8d
    e.aluImm(4, .rcx, machine.ras_size - 1, false); // and ecx, 7
    e.shift(4, .rcx, 5, false); // shl ecx, 5 (* 32 bytes)
    e.movImm(.rdx, ret_pc);
    e.bytes(&.{ 0x49, 0x89, 0x94, 0x0c }); // mov [r12 + rcx + ras_off + ret_pc], rdx
    e.dword(ras_off + @offsetOf(machine.RasEntry, "ret_pc"));
    if (!emitLeaRip(e, .rdx, ret_slot_ptr)) {
        std.debug.assert(!pic_required);
        e.movImm(.rdx, ret_slot_ptr);
    }
    e.bytes(&.{ 0x49, 0x89, 0x94, 0x0c }); // mov [r12 + rcx + ras_off + slot_ptr], rdx
    e.dword(ras_off + @offsetOf(machine.RasEntry, "slot_ptr"));
    if (!emitLeaRip(e, .rdx, arena_base)) {
        std.debug.assert(!pic_required);
        e.movImm(.rdx, arena_base);
    }
    e.bytes(&.{ 0x49, 0x89, 0x94, 0x0c }); // mov [r12 + rcx + ras_off + arena_base], rdx
    e.dword(ras_off + @offsetOf(machine.RasEntry, "arena_base"));
}

/// Fast native return prediction via the thread-local 8-entry RAS (32B entries).
/// On hit, pops RAS, loads u32 offset `*slot_ptr`, adds `arena_base + body`, and jumps.
/// On mismatch or untranslated target, falls through to `chainSharedIndirect`.
fn chainSharedReturn(e: *Encoder, body: usize) void {
    comptime std.debug.assert(machine.ras_size == 8 and @sizeOf(machine.RasEntry) == 32);
    const resume_aot: ?usize = if (!windows) blk: {
        e.bytes(&.{ 0x49, 0x3b, 0x84, 0x24 }); // cmp rax, [r12 + aot_return_pc]
        e.dword(@intCast(@offsetOf(Machine, "aot_return_pc")));
        break :blk e.jump(4); // je -> exit to runSubcall
    } else null;
    const ras_top_off: usize = @offsetOf(Machine, "ras_top");
    const ras_off: u32 = @intCast(@offsetOf(Machine, "ras"));
    e.load(.rcx, ras_top_off, false); // mov ecx, [r12 + ras_top]
    e.aluImm(5, .rcx, 1, false); // sub ecx, 1
    e.aluImm(4, .rcx, machine.ras_size - 1, false); // and ecx, 7
    e.rr(0x89, .r8, .rcx, false); // mov r8d, ecx
    e.shift(4, .rcx, 5, false); // shl ecx, 5 (* 32 bytes)
    e.bytes(&.{ 0x49, 0x39, 0x84, 0x0c }); // cmp [r12 + rcx + ras_off + ret_pc], rax
    e.dword(ras_off + @offsetOf(machine.RasEntry, "ret_pc"));
    const mismatch = e.jump(5); // jne
    e.store(ras_top_off, .r8, false); // commit pop on match
    e.bytes(&.{ 0x49, 0x8b, 0x94, 0x0c }); // mov rdx, [r12 + rcx + ras_off + slot_ptr]
    e.dword(ras_off + @offsetOf(machine.RasEntry, "slot_ptr"));
    e.rr(0x85, .rdx, .rdx, true);
    const null_slot = e.jump(4); // jz
    e.bytes(&.{ 0x4d, 0x8b, 0x8c, 0x0c }); // mov r9, [r12 + rcx + ras_off + arena_base]
    e.dword(ras_off + @offsetOf(machine.RasEntry, "arena_base"));
    e.bytes(&.{ 0x8b, 0x0a }); // mov ecx, [rdx]
    e.rr(0x85, .rcx, .rcx, false); // test ecx, ecx
    const untranslated = e.jump(4); // jz
    e.rr(0x01, .rcx, .r9, true); // add rcx, r9
    e.bytes(&.{ 0x48, 0x83, 0xc1, @intCast(body) }); // add rcx, body
    e.bytes(&.{ 0xff, 0xe1 }); // jmp rcx
    e.patch(mismatch, e.len);
    e.patch(null_slot, e.len);
    e.patch(untranslated, e.len);
    if (resume_aot) |pos| e.patch(pos, e.len);
}

/// Thread-safe, 100% position-independent native indirect branch chaining: checks
/// the thread-local 2048-entry `RecentEntry` cache (32 bytes each) without mutating
/// shared state. Handles RET, BLR (objc_msgSend/PLT), and BR.
fn chainSharedIndirect(e: *Encoder, body: usize) void {
    comptime std.debug.assert(@sizeOf(dispatch.RecentEntry) == 32);
    const resume_aot: ?usize = if (!windows) blk: {
        e.bytes(&.{ 0x49, 0x3b, 0x84, 0x24 }); // cmp rax, [r12 + aot_return_pc]
        e.dword(@intCast(@offsetOf(Machine, "aot_return_pc")));
        break :blk e.jump(4); // je -> exit to runSubcall
    } else null;
    const recent_offset: u32 = @intCast(@offsetOf(Machine, "code") + @offsetOf(dispatch.CodeCache, "recent"));
    e.rr(0x89, .rcx, .rax, true);
    // dispatch.recentIndex, with the 32-byte stride folded into the shift.
    e.shift(5, .rcx, memory.page_shift, true);
    e.bytes(&.{ 0x69, 0xc9 }); // imul ecx, ecx, imm32
    e.dword(dispatch.recent_mix);
    e.shift(5, .rcx, 32 - dispatch.recent_bits - 5, false);
    e.aluImm(4, .rcx, @intCast((dispatch.recent_size - 1) * 32), false);
    e.bytes(&.{ 0x4d, 0x8d, 0x84, 0x0c }); // lea r8, [r12 + rcx + recent_offset]
    e.dword(recent_offset);
    e.rr(0x89, .rcx, .rax, true);
    e.bytes(&.{ 0x49, 0x33, 0x08 }); // xor rcx, [r8 + base(0)]
    e.shift(1, .rcx, 2, true); // ror rcx, 2
    e.aluImm(7, .rcx, @intCast(memory.page_size / 4 - 1), true);
    const mismatch = e.jump(7); // ja
    e.bytes(&.{ 0x49, 0x8b, 0x50, @offsetOf(dispatch.RecentEntry, "blocks") }); // mov rdx, [r8 + 8]
    e.rr(0x85, .rdx, .rdx, true);
    const missing = e.jump(4); // jz
    e.bytes(&.{ 0x8b, 0x0c, 0x8a }); // mov ecx, [rdx + rcx*4]
    e.rr(0x85, .rcx, .rcx, false); // test ecx, ecx
    const untranslated = e.jump(4); // jz
    e.bytes(&.{ 0x49, 0x03, 0x48, @offsetOf(dispatch.RecentEntry, "arena_base") }); // add rcx, [r8 + 16]
    e.bytes(&.{ 0x48, 0x83, 0xc1, @intCast(body) }); // add rcx, body
    e.bytes(&.{ 0xff, 0xe1 }); // jmp rcx
    e.patch(mismatch, e.len);
    e.patch(missing, e.len);
    e.patch(untranslated, e.len);
    if (resume_aot) |pos| e.patch(pos, e.len);
}

/// Capacity affects only lookup policy. Decode/execute (including all PAC
/// checks) must finish successfully before reaching this block terminator.
fn targetCapacity(word: u32) ?usize {
    switch (word & 0xfffffc1f) {
        0xd61f0000, 0xd63f0000 => return 2,
        0xd65f0000 => return 4,
        else => {},
    }
    switch (word & 0xfffff800) {
        0xd61f0800, 0xd63f0800, 0xd71f0800, 0xd73f0800 => return 2,
        0xd65f0800 => return 4,
        else => {},
    }
    if (word & 0xffc0001f == 0x5500001f) return 4;
    return null;
}

/// Cross-page indirect edges need no page hash/table walk on a cache hit.
/// Misses publish this site to the existing dispatcher, which fills it only
/// after successfully resolving a live native entry. RAX remains the guest PC.
fn chainIndirect(e: *Encoder, body: usize, capacity: usize) usize {
    e.bytes(&.{ 0x48, 0xba }); // movabs rdx, site (patched after emission)
    const immediate = e.len;
    e.qword(0);
    e.load(.rcx, @offsetOf(Machine, "code") + @offsetOf(dispatch.CodeCache, "generation"), true);
    e.bytes(&.{ 0x48, 0x39, 0x8a }); // cmp [rdx + generation], rcx
    e.dword(@offsetOf(dispatch.IndirectSite, "generation"));
    const stale = e.jump(5);
    var empty: [4]usize = undefined;
    const Target = @typeInfo(@FieldType(dispatch.IndirectSite, "targets")).array.child;
    for (0..capacity) |i| {
        const offset = @offsetOf(dispatch.IndirectSite, "targets") + i * @sizeOf(Target);
        e.bytes(&.{ 0x48, 0x39, 0x82 }); // cmp [rdx + target.pc], rax
        e.dword(@intCast(offset + @offsetOf(Target, "pc")));
        const different = e.jump(5);
        e.bytes(&.{ 0x48, 0x8b, 0x8a }); // mov rcx, [rdx + target.block]
        e.dword(@intCast(offset + @offsetOf(Target, "block")));
        e.rr(0x85, .rcx, .rcx, true);
        empty[i] = e.jump(4);
        e.aluImm(0, .rcx, @intCast(body), true);
        e.bytes(&.{ 0xff, 0xe1 });
        e.patch(different, e.len);
    }
    e.patch(stale, e.len);
    for (empty[0..capacity]) |position| e.patch(position, e.len);
    e.store(@offsetOf(Machine, "code") + @offsetOf(dispatch.CodeCache, "pending_site"), .rdx, true);
    return immediate;
}
