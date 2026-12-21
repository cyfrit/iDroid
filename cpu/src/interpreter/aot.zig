// SPDX-License-Identifier: GPL-3.0-or-later
//! Rosetta 2 (oahd)-style LLVM-18 full-function SSA AOT runtime loader,
//! wait-free O(1) lookup, ZERO-COPY execution bridge (`&m.regs == *AotState`),
//! fault-safe trampoline, and runtime callbacks.
const std = @import("std");
const builtin = @import("builtin");
const machine = @import("machine.zig");
const decode = @import("decode.zig").decode;
const hle = @import("hle.zig");
const jit_run = @import("jit/run.zig");
const shared_cache = @import("shared_cache.zig");
const Machine = machine.Machine;

const linux_x86_64 = builtin.os.tag == .linux and builtin.cpu.arch == .x86_64;

pub const magic_value: u64 = 0x314144494f524449; // "IDROIDA1"
pub const format_version: u32 = 2;
pub const hash_mult: u64 = 0x9e3779b97f4a7c15;

pub const AotFn = *const fn (*AotState) callconv(.c) u64;

pub const AotState = extern struct {
    x: [31]u64 align(16) = @splat(0),
    sp: u64 = 0,
    pc: u64 = 0,
    nzcv: u32 = 0,
    budget: i32 = 0,
    v: [32][2]u64 = @splat(.{ 0, 0 }),
    tpidr_el0: u64 = 0,
    tpidrro_el0: u64 = 0,
    fn_call_fallback: u64 = 0,
    fn_step_one: u64 = 0,
    fn_hle_dispatch: u64 = 0,
    machine_ptr: u64 = 0,
    aot_hash_ptr: u64 = 0,
    aot_hash_mask: u64 = 0,
    aot_code_base: u64 = 0,
    aot_hash_shift: u32 = 0,
    pku_jit_pkru: u32 = 0,
    aot_stats_calls: u64 = 0,
    aot_l1_ptr: u64 = 0,
};

pub const AotSlot = extern struct {
    guest_pc: u64,
    code_off: u32,
    code_size: u32,
};

pub const AotHeader = extern struct {
    magic: u64,
    version: u32,
    flags: u32,
    dsc_uuid_lo: u64,
    dsc_uuid_hi: u64,
    ro_lo: u64,
    ro_hi: u64,
    func_count: u64,
    hash_size: u64,
    hash_offset: u64,
    code_offset: u64,
    code_bytes: u64,
    arm64_bytes: u64,
    total_insns: u64,
    fallback_insns: u64,
    reserved: [8]u64,
};

// Verify ZERO-COPY exact layout match between `machine.Registers` and `AotState`!
comptime {
    const R = machine.Registers;
    std.debug.assert(@offsetOf(R, "x") == 0x000);
    std.debug.assert(@offsetOf(R, "sp") == 0x0F8);
    std.debug.assert(@offsetOf(R, "pc") == 0x100);
    std.debug.assert(@offsetOf(R, "nzcv") == 0x108);
    std.debug.assert(@offsetOf(R, "aot_budget") == 0x10C);
    std.debug.assert(@offsetOf(R, "v") == 0x110);
    std.debug.assert(@offsetOf(R, "tpidr_el0") == 0x310);
    std.debug.assert(@offsetOf(R, "tpidrro_el0") == 0x318);
    std.debug.assert(@offsetOf(R, "aot_fn_call_fallback") == 0x320);
    std.debug.assert(@offsetOf(R, "aot_fn_step_one") == 0x328);
    std.debug.assert(@offsetOf(R, "aot_fn_hle_dispatch") == 0x330);
    std.debug.assert(@offsetOf(R, "aot_machine_ptr") == 0x338);
    std.debug.assert(@offsetOf(R, "aot_hash_ptr") == 0x340);
    std.debug.assert(@offsetOf(R, "aot_hash_mask") == 0x348);
    std.debug.assert(@offsetOf(R, "aot_code_base") == 0x350);
    std.debug.assert(@offsetOf(R, "aot_hash_shift") == 0x358);
    std.debug.assert(@offsetOf(R, "aot_pku_jit_pkru") == 0x35C);
    std.debug.assert(@offsetOf(R, "aot_l1_ptr") == 0x368);
    std.debug.assert(@sizeOf(AotSlot) == 16);
    std.debug.assert(@sizeOf(machine.AotL1Entry) == 16);
    std.debug.assert(@sizeOf(machine.ObjcIcEntry) == 32);
    std.debug.assert(@offsetOf(machine.AotThreadCache, "objc_ic") == 0x20000);
}

const dispatch = @import("dispatch.zig");
const memory = @import("memory.zig");

threadlocal var t_aot_depth: u32 = 0;

extern fn idroid_aot_enter(st: *AotState, fn_ptr: AotFn, rsp_slot: *u64) callconv(.c) u64;
extern fn idroid_aot_fault_recover() callconv(.c) void;
extern fn idroid_gc_aot_fault_recover() callconv(.c) void;

/// Pure pkey=0 fast lookup into `AotImage` hash table using only `st` fields (zero ikernel globals!).
pub inline fn lookupFastFromState(st: *const AotState, pc: u64) ?AotFn {
    const hptr = st.aot_hash_ptr;
    if (hptr == 0 or pc == 0 or (pc & 3) != 0) return null;
    const l1_ptr = st.aot_l1_ptr;
    var l1_ent: ?*machine.AotL1Entry = null;
    if (l1_ptr != 0) {
        const l1: [*]machine.AotL1Entry = @ptrFromInt(l1_ptr);
        const l1_idx: usize = @intCast(((pc >> 2) ^ (pc >> 15)) & (machine.aot_l1_size - 1));
        const e = &l1[l1_idx];
        if (e.guest_pc == pc) {
            const h = e.host_fn;
            return if (h != 0) @ptrFromInt(h) else null;
        }
        l1_ent = e;
    }
    const slots: [*]const AotSlot = @ptrFromInt(hptr);
    const mask: usize = @intCast(st.aot_hash_mask);
    const shift: u6 = @intCast(st.aot_hash_shift & 63);
    var idx: usize = @intCast(((pc >> 2) *% hash_mult) >> shift);
    while (true) {
        const spc = slots[idx].guest_pc;
        if (spc == pc) {
            const fn_addr = st.aot_code_base + slots[idx].code_off;
            if (l1_ent) |e| e.* = .{ .guest_pc = pc, .host_fn = fn_addr };
            return @ptrFromInt(fn_addr);
        }
        if (spc == 0) {
            if (l1_ent) |e| e.* = .{ .guest_pc = pc, .host_fn = 0 };
            return null;
        }
        idx = (idx + 1) & mask;
    }
}

/// Pure pkey=0 fast lookup into `m.code.recent` (zero ikernel globals, zero jit_stats!).
inline fn lookupRecentPkruSafe(m: *const Machine, pc: u64) ?dispatch.Block {
    if (pc == 0 or (pc & 3) != 0) return null;
    const base = pc & ~(memory.page_size - 1);
    const page_number = pc >> memory.page_shift;
    const recent = &m.code.recent[dispatch.recentIndex(page_number)];
    if (recent.base == base) {
        if (recent.blocks) |blocks| {
            const slot_idx: usize = @intCast((pc % memory.page_size) / 4);
            const off = @atomicLoad(u32, &blocks[slot_idx], .acquire);
            if (off != 0) return @ptrFromInt(recent.arena_base + off);
        }
    }
    return null;
}

/// Zero-WRPKRU AOT <-> JIT fusion loop!
/// Caller MUST already be in guest PKRU mode (`pkru` active) with `st` fields initialized.
/// Touches ONLY pkey=0 memory (`m`, `st`, `AotSlot[]`, `m.code.recent`, AOT/JIT code).
/// Runs until `pc == stop_pc` (when `stop_pc != 0`), lookup miss, trap/exit, or `budget <= 1`.
pub noinline fn runFastInPkru(m: *Machine, start_pc: u64, stop_pc: u64, skip_io: *u64, ro_lo: u64, ro_hi: u64) u64 {
    const st: *AotState = @ptrCast(@alignCast(&m.regs));
    var pc = start_pc;
    var skip = skip_io.*;
    const use_aot = (st.aot_hash_ptr != 0 and m.direct_base == 0);
    while (stop_pc == 0 or pc != stop_pc) {
        if (use_aot and pc >= ro_lo and pc < ro_hi and pc != skip and m.aot_depth < 64) {
            if (lookupFastFromState(st, pc)) |aot_fn| {
                st.pc = pc;
                st.budget = @bitCast(m.budget);
                const prev_rsp = m.aot_recovery_rsp;
                m.aot_depth += 1;
                const next = idroid_aot_enter(st, aot_fn, &m.aot_recovery_rsp);
                m.aot_depth -= 1;
                m.aot_recovery_rsp = prev_rsp;
                m.budget = @bitCast(st.budget);
                if ((next & 1) != 0) {
                    pc = next & ~@as(u64, 1);
                    skip = pc;
                    continue;
                }
                skip = 0;
                if (next == 0 and m.exit != .none) {
                    skip_io.* = 0;
                    return m.regs.pc;
                }
                pc = next;
                if (m.force_interpret_one or m.exit != .none or @as(i32, @bitCast(m.budget)) <= 1) {
                    skip_io.* = 0;
                    return pc;
                }
                continue;
            }
        }
        if (lookupRecentPkruSafe(m, pc)) |block| {
            skip = 0;
            pc = block(m);
            if ((pc & 1) != 0) {
                pc &= ~@as(u64, 1);
                skip = pc;
                if (m.exit != .none or m.force_interpret_one or @as(i32, @bitCast(m.budget)) <= 1) {
                    skip_io.* = skip;
                    return pc;
                }
                continue;
            }
            if (pc == 0 and m.exit != .none) {
                skip_io.* = 0;
                return m.regs.pc;
            }
            if (m.force_interpret_one or m.exit != .none or @as(i32, @bitCast(m.budget)) <= 1) {
                skip_io.* = 0;
                return pc;
            }
            continue;
        }
        skip_io.* = skip;
        return pc;
    }
    skip_io.* = 0;
    return pc;
}

fn aotStepOne(st: *AotState, pc: u64) callconv(.c) u64 {
    const pkru = st.pku_jit_pkru;
    if (pkru != 0) machine.writePkru(0);
    const m: *Machine = @ptrFromInt(st.machine_ptr);
    m.budget = @bitCast(st.budget);
    m.regs.pc = pc;
    const word = m.fetch(pc) catch {
        m.regs.pc = pc;
        st.budget = @bitCast(m.budget);
        if (pkru != 0) machine.writePkru(pkru);
        return 0;
    };
    const op = decode(word, pc);
    const next = op.run(m, &op, pc) catch {
        if (m.exit == .supervisor_call and !m.suspended_jit and (m.aot_recovery_rsp & 1) == 0) {
            if (m.in_place_svc_fn) |svc_fn| {
                const expected_pc = pc +% 4;
                m.exit = .none;
                m.regs.pc = expected_pc;
                const was_reader = m.in_shared_reader;
                if (was_reader) {
                    m.in_shared_reader = false;
                    shared_cache.global.exitReader();
                }
                const cont = svc_fn(m.in_place_svc_ctx, expected_pc);
                if (was_reader) {
                    shared_cache.global.enterReader(m);
                    m.in_shared_reader = true;
                    shared_cache.global.syncGlobalInvalidations(m, false);
                }
                m.budget = dispatch.poll_interval;
                st.budget = @bitCast(m.budget);
                if (cont != 0 and m.regs.pc == expected_pc and m.exit == .none) {
                    if (pkru != 0) machine.writePkru(pkru);
                    return expected_pc;
                }
                if (m.exit == .none) m.exit = .preempted;
                if (pkru != 0) machine.writePkru(pkru);
                return 0;
            }
        }
        m.regs.pc = if (m.exit == .supervisor_call) pc +% 4 else pc;
        st.budget = @bitCast(m.budget);
        if (pkru != 0) machine.writePkru(pkru);
        return 0;
    };
    m.regs.pc = next;
    st.budget = @bitCast(m.budget);
    if (pkru != 0) machine.writePkru(pkru);
    return next;
}

fn aotCallFallback(st: *AotState, target_pc: u64, expected_lr: u64) callconv(.c) u64 {
    const m: *Machine = @ptrFromInt(st.machine_ptr);
    m.budget = @bitCast(st.budget);
    var skip_pc: u64 = if ((target_pc & 1) != 0) (target_pc & ~@as(u64, 1)) else 0;
    const real_target = target_pc & ~@as(u64, 1);

    m.budget = @bitCast(@as(i32, @bitCast(m.budget)) - 1);
    if (m.aot_depth >= 60 or expected_lr == 0) {
        m.regs.pc = real_target;
        st.budget = @bitCast(m.budget);
        return target_pc; // preserve bit 0 (| 1) so caller skips AOT instead of infinite-looping!
    }
    // Nested JIT blocks install their own epilogue stack anchor. Restore the
    // caller's anchor before returning through the JIT -> AOT trampoline.
    const outer_rsp = m.host_rsp;
    const suspended = m.suspended_jit;
    m.suspended_jit = suspended or (m.aot_recovery_rsp & 1) != 0;
    const outer_return = m.aot_return_pc;
    m.aot_return_pc = expected_lr;
    m.aot_depth += 1;
    defer {
        m.host_rsp = outer_rsp;
        m.suspended_jit = suspended;
        m.aot_return_pc = outer_return;
        m.aot_depth -= 1;
    }

    // FAST PATH (ZERO WRPKRU!): stay in guest PKRU and chain recent JIT + AOT blocks until expected_lr!
    // Inside guest PKRU: pass full range [0x180000000..~0) for DSC so <non-dsc> skips AotSlot[] with zero ikernel global reads!
    const cur_pc = runFastInPkru(m, real_target, expected_lr, &skip_pc, 0x180000000, ~@as(u64, 0));
    if (cur_pc == expected_lr and m.exit == .none and !m.force_interpret_one) {
        m.regs.pc = expected_lr;
        st.budget = @bitCast(m.budget);
        return expected_lr;
    }
    if (m.exit != .none) {
        m.regs.pc = cur_pc;
        st.budget = @bitCast(m.budget);
        return 0;
    }
    if (@as(i32, @bitCast(m.budget)) <= 1 and m.suspended_jit) {
        m.regs.pc = cur_pc;
        st.budget = @bitCast(m.budget);
        return cur_pc;
    }

    // SLOW PATH: lookupRecent missed or force_interpret_one -> drop PKRU once and finish in runSubcall!
    const pkru = st.pku_jit_pkru;
    if (pkru != 0) machine.writePkru(0);
    m.regs.pc = cur_pc;
    const ret_pc = jit_run.runSubcall(m, cur_pc, expected_lr, skip_pc);
    m.regs.pc = ret_pc;
    st.budget = @bitCast(m.budget);
    if (m.exit != .none) {
        if (pkru != 0) machine.writePkru(pkru);
        return 0;
    }
    if (pkru != 0) machine.writePkru(pkru);
    return ret_pc;
}

fn aotPollBudget(st: *AotState) callconv(.c) u32 {
    const pkru = st.pku_jit_pkru;
    if (pkru != 0) machine.writePkru(0);
    const m: *Machine = @ptrFromInt(st.machine_ptr);
    m.budget = dispatch.poll_interval;
    st.budget = @bitCast(m.budget);
    if (m.suspended_jit or (m.aot_recovery_rsp & 1) != 0) {
        // Unwind all pending JIT returns before a poll can release the reader.
        m.budget = 0;
        st.budget = 0;
        if (pkru != 0) machine.writePkru(pkru);
        return 0;
    }
    if (m.in_shared_reader) {
        shared_cache.global.pollReader(m);
    }
    const stop = m.pause_requested.load(.acquire) or
        m.application_yield.load(.acquire) or
        m.exit != .none;
    if (stop) {
        m.budget = 0;
        st.budget = 0;
        if (m.exit == .none) m.exit = .preempted;
        if (pkru != 0) machine.writePkru(pkru);
        return 0;
    }
    if (pkru != 0) machine.writePkru(pkru);
    return 1;
}

pub const AotImage = struct {
    map_base: std.atomic.Value(usize) = .init(0),
    map_len: usize = 0,
    code_base: usize = 0,
    code_end: usize = 0,
    hash_ptr: ?[*]const AotSlot = null,
    hash_mask: usize = 0,
    hash_shift: u6 = 0,
    func_count: u64 = 0,
    ro_lo: u64 = 0,
    ro_hi: u64 = 0,

    pub inline fn isEnabled(self: *const AotImage) bool {
        return self.map_base.load(.acquire) != 0;
    }

    pub inline fn containsRip(self: *const AotImage, rip: u64) bool {
        if (!self.isEnabled()) return false;
        return rip >= self.code_base and rip < self.code_end;
    }

    pub inline fn lookup(self: *const AotImage, pc: u64) ?AotFn {
        if (pc == 0 or (pc & 3) != 0) return null;
        const slots = self.hash_ptr orelse return null;
        const mask = self.hash_mask;
        var idx: usize = @intCast(((pc >> 2) *% hash_mult) >> self.hash_shift);
        while (true) {
            const spc = slots[idx].guest_pc;
            if (spc == pc) {
                return @ptrFromInt(self.code_base + slots[idx].code_off);
            }
            if (spc == 0) return null;
            idx = (idx + 1) & mask;
        }
    }

    pub fn findFuncPcForRip(self: *const AotImage, rip: u64) u64 {
        if (!self.containsRip(rip)) return 0;
        const rel: u32 = @intCast(rip - self.code_base);
        const slots = self.hash_ptr orelse return 0;
        const count = self.hash_mask + 1;
        for (0..count) |i| {
            const s = slots[i];
            if (s.guest_pc != 0 and rel >= s.code_off and rel < s.code_off + s.code_size) {
                return s.guest_pc;
            }
        }
        return 0;
    }

    pub fn loadFromEnv(self: *AotImage) bool {
        if (comptime !linux_x86_64) return false;
        if (self.isEnabled()) return true;
        const c_path = std.c.getenv("IDROID_AOT_IMAGE") orelse return false;
        const path = std.mem.sliceTo(c_path, 0);
        if (path.len == 0) return false;
        return self.loadPath(path);
    }

    // File-backed THP depends on the filesystem and executable mapping policy.
    // Build one immutable, fork-shared THP view before starting guest processes.
    // The original file mapping remains usable on hosts without this support.
    fn hugeView(src: []align(std.heap.page_size_min) u8) ?[]align(std.heap.page_size_min) u8 {
        if (comptime !linux_x86_64) return null;
        const enabled = std.c.getenv("IDROID_AOT_THP") orelse return null;
        if (enabled[0] != '1') return null;
        const os = std.os.linux;
        const huge = 2 * 1024 * 1024;
        const size = std.mem.alignForward(usize, src.len, huge);
        const addr = os.mmap(null, size, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
        if (os.errno(addr) != .SUCCESS) return null;
        const buf = @as([*]align(std.heap.page_size_min) u8, @ptrFromInt(addr))[0..size];
        if (os.madvise(buf.ptr, size, 14) != 0) {
            _ = os.munmap(buf.ptr, size);
            return null;
        }
        @memcpy(buf[0..src.len], src);
        if (std.c.mprotect(buf.ptr, size, .{ .READ = true, .EXEC = true }) != 0) {
            _ = os.munmap(buf.ptr, size);
            return null;
        }
        // PR_SET_VMA_ANON_NAME is optional on enterprise kernels.
        _ = os.syscall5(.prctl, 0x53564d41, 0, addr, size, @intFromPtr("idroid_aot_v1.bin"));
        return buf;
    }

    pub fn loadPath(self: *AotImage, path: []const u8) bool {
        if (comptime !linux_x86_64) return false;
        if (self.isEnabled()) return true;
        var path_buf: [1024]u8 = undefined;
        if (path.len >= path_buf.len) return false;
        @memcpy(path_buf[0..path.len], path);
        path_buf[path.len] = 0;
        const fd = std.c.open(@ptrCast(&path_buf), .{ .ACCMODE = .RDONLY, .CLOEXEC = true });
        if (fd < 0) return false;
        defer _ = std.c.close(fd);
        const sz_raw = std.os.linux.lseek(fd, 0, 2); // SEEK_END
        const sz_signed: isize = @bitCast(sz_raw);
        if (sz_signed < @as(isize, @sizeOf(AotHeader))) return false;
        const map_len: usize = @intCast(sz_signed);

        const raw_map = std.os.linux.mmap(
            null,
            map_len,
            .{ .READ = true, .EXEC = true },
            .{ .TYPE = .SHARED },
            fd,
            0,
        );
        if (@as(isize, @bitCast(raw_map)) < 0) return false;
        const ptr: []align(std.heap.page_size_min) u8 = @as([*]align(std.heap.page_size_min) u8, @ptrFromInt(raw_map))[0..map_len];

        _ = std.os.linux.madvise(ptr.ptr, map_len, 14); // MADV_HUGEPAGE
        _ = std.os.linux.madvise(ptr.ptr, map_len, 3); // MADV_WILLNEED

        const hdr: *const AotHeader = @ptrCast(@alignCast(ptr.ptr));
        if (hdr.magic != magic_value or hdr.version != format_version or
            hdr.hash_size < 2 or hdr.func_count >= hdr.hash_size or (hdr.hash_size & (hdr.hash_size - 1)) != 0 or
            hdr.hash_offset < @sizeOf(AotHeader) or hdr.hash_offset % @alignOf(AotSlot) != 0 or
            hdr.code_offset > map_len or hdr.hash_offset > hdr.code_offset or
            hdr.hash_size > (hdr.code_offset - hdr.hash_offset) / @sizeOf(AotSlot) or
            hdr.code_bytes > map_len - hdr.code_offset)
        {
            _ = std.os.linux.munmap(ptr.ptr, ptr.len);
            return false;
        }

        const view = hugeView(ptr) orelse ptr;
        const base = @intFromPtr(view.ptr);
        self.map_len = view.len;
        self.code_base = base + @as(usize, @intCast(hdr.code_offset));
        self.code_end = self.code_base + @as(usize, @intCast(hdr.code_bytes));
        self.hash_ptr = @ptrFromInt(base + @as(usize, @intCast(hdr.hash_offset)));
        self.hash_mask = @intCast(hdr.hash_size - 1);
        const log2_sz: u6 = @intCast(@ctz(hdr.hash_size));
        self.hash_shift = @intCast(64 - @as(u7, log2_sz));
        self.func_count = hdr.func_count;
        self.ro_lo = hdr.ro_lo;
        self.ro_hi = hdr.ro_hi;
        if (base != raw_map) _ = std.os.linux.munmap(ptr.ptr, map_len);
        self.map_base.store(base, .release);
        return true;
    }

    pub fn unloadForTest(self: *AotImage) void {
        const base = self.map_base.swap(0, .acq_rel);
        if (base != 0 and self.map_len != 0) {
            const slice: []align(std.heap.page_size_min) u8 = @as([*]align(std.heap.page_size_min) u8, @ptrFromInt(base))[0..self.map_len];
            _ = std.os.linux.munmap(slice.ptr, slice.len);
        }
        self.* = .{};
    }

    pub inline fn prepareState(self: *const AotImage, m: *Machine) void {
        const st: *AotState = @ptrCast(@alignCast(&m.regs));
        if (self.isEnabled() and m.direct_base == 0) {
            const l1_addr = @intFromPtr(&m.aot_cache);
            if (st.aot_code_base != self.code_base or st.machine_ptr != @intFromPtr(m) or st.aot_l1_ptr != l1_addr) {
                st.fn_call_fallback = @intFromPtr(&aotCallFallback);
                st.fn_step_one = @intFromPtr(&aotStepOne);
                st.fn_hle_dispatch = @intFromPtr(&aotPollBudget);
                st.machine_ptr = @intFromPtr(m);
                st.aot_hash_ptr = @intFromPtr(self.hash_ptr.?);
                st.aot_hash_mask = self.hash_mask;
                st.aot_code_base = self.code_base;
                st.aot_hash_shift = self.hash_shift;
                st.aot_stats_calls = resolveLibcClockGettime();
                m.aot_cache = .{};
                st.aot_l1_ptr = l1_addr;
            }
        } else if (st.aot_hash_ptr != 0) {
            st.aot_l1_ptr = 0;
            st.aot_hash_ptr = 0;
        }
        st.pku_jit_pkru = if (m.pku_shield) m.pku_jit_pkru else 0;
    }

    pub fn exec(self: *const AotImage, m: *Machine, entry_pc: u64, fn_ptr: AotFn) u64 {
        const depth = t_aot_depth;
        if (depth >= 16) return entry_pc;
        t_aot_depth = depth + 1;
        defer t_aot_depth = depth;

        self.prepareState(m);
        const st: *AotState = @ptrCast(@alignCast(&m.regs));
        st.pc = entry_pc;
        st.budget = @bitCast(m.budget);
        const pkru = st.pku_jit_pkru;

        const prev_rsp = m.aot_recovery_rsp;
        defer m.aot_recovery_rsp = prev_rsp;

        if (pkru != 0) machine.writePkru(pkru);
        const next_pc = idroid_aot_enter(st, fn_ptr, &m.aot_recovery_rsp);
        if (pkru != 0) machine.writePkru(0);

        m.budget = @bitCast(st.budget);
        if (next_pc == 0 and m.exit != .none) {
            return m.regs.pc;
        }
        return next_pc;
    }

    pub fn handleFault(
        self: *const AotImage,
        m: *Machine,
        rip: u64,
        host_fault_addr: u64,
        is_write: bool,
        out_recovery_rip: ?*u64,
        out_recovery_rax: ?*u64,
    ) bool {
        if (!self.containsRip(rip)) return false;
        const saved_rsp = m.aot_recovery_rsp;
        if (saved_rsp == 0) return false;
        m.aot_recovery_rsp = 0;

        if (m.pku_shield) machine.writePkru(0);
        const fpc = self.findFuncPcForRip(rip);
        const guest_addr = host_fault_addr -% m.direct_base;
        m.regs.pc = if (fpc != 0) fpc else m.regs.pc;
        m.exit = .{ .fault = .{
            .address = guest_addr,
            .access = if (is_write) .write else .read,
            .kind = .translation,
        } };
        if ((saved_rsp & 1) != 0) {
            if (out_recovery_rax) |p| p.* = saved_rsp & ~@as(u64, 1);
            if (out_recovery_rip) |p| p.* = @intFromPtr(&idroid_gc_aot_fault_recover);
        } else {
            if (out_recovery_rax) |p| p.* = saved_rsp;
            if (out_recovery_rip) |p| p.* = @intFromPtr(&idroid_aot_fault_recover);
        }
        return true;
    }
};

pub var global: AotImage = .{};


var g_libc_clock_gettime: std.atomic.Value(u64) = .init(0);
extern "c" fn dlsym(handle: ?*anyopaque, symbol: [*:0]const u8) ?*anyopaque;
fn resolveLibcClockGettime() u64 {
    const cached = g_libc_clock_gettime.load(.acquire);
    if (cached != 0) return cached;
    const rtld_next: ?*anyopaque = @ptrFromInt(@as(usize, @bitCast(@as(isize, -1))));
    const sym = dlsym(rtld_next, "clock_gettime");
    const addr: u64 = if (sym) |p| @intFromPtr(p) else @intFromPtr(&std.c.clock_gettime);
    g_libc_clock_gettime.store(addr, .release);
    return addr;
}

test "nested JIT fallback restores parent stack and guest return address" {
    if (comptime !linux_x86_64) return error.SkipZigTest;
    const child = struct {
        fn enter(m: *Machine) callconv(.c) u64 {
            m.host_rsp = 0x2000;
            m.regs.x[0] = m.aot_return_pc;
            m.regs.x[1] = @intFromBool(m.suspended_jit);
            return m.aot_return_pc;
        }
    };
    var m: Machine = .{};
    m.host_rsp = 0x4000;
    m.aot_recovery_rsp = m.host_rsp | 1;
    m.aot_return_pc = 0x5000;
    const pc = 0x10000;
    const blocks = [_]u32{16};
    m.code.recent[dispatch.recentIndex(pc >> memory.page_shift)] = .{
        .base = pc,
        .blocks = &blocks,
        .arena_base = @intFromPtr(&child.enter) - 16,
    };
    const state: *AotState = @ptrCast(@alignCast(&m.regs));
    state.machine_ptr = @intFromPtr(&m);
    state.budget = 50;
    try std.testing.expectEqual(@as(u64, 0x1234), aotCallFallback(state, pc | 1, 0x1234));
    try std.testing.expectEqual(@as(u64, 0x1234), m.regs.x[0]);
    try std.testing.expectEqual(@as(u64, 1), m.regs.x[1]);
    try std.testing.expectEqual(@as(usize, 0x4000), m.host_rsp);
    try std.testing.expectEqual(@as(u64, 0x5000), m.aot_return_pc);
    try std.testing.expectEqual(@as(u32, 0), m.aot_depth);
    try std.testing.expect(!m.suspended_jit);
}

test "nested poll unwinds before releasing a shared JIT reader" {
    if (comptime !linux_x86_64) return error.SkipZigTest;
    var m: Machine = .{};
    const state: *AotState = @ptrCast(@alignCast(&m.regs));
    state.machine_ptr = @intFromPtr(&m);
    m.suspended_jit = true;
    try std.testing.expectEqual(@as(u32, 0), aotPollBudget(state));
    try std.testing.expectEqual(@as(i32, 0), state.budget);
    try std.testing.expect(m.exit == .none);
}
