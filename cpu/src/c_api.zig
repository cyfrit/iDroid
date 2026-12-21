// SPDX-License-Identifier: GPL-3.0-or-later
//! C ABI implementation for libidroid_cpu.a.
const std = @import("std");
const builtin = @import("builtin");
const machine = @import("interpreter/machine.zig");
const dispatch = @import("interpreter/dispatch.zig");
const shared_cache = @import("interpreter/shared_cache.zig");
const global_cache = @import("interpreter/global_cache.zig");
const jit_stats = @import("interpreter/jit_stats.zig");
const aot = @import("interpreter/aot.zig");
const memory = @import("interpreter/memory.zig");
const direct_mem = @import("direct_mem.zig");
const counter = @import("host/counter.zig");

const allocator = std.heap.c_allocator;
var has_non_shared_direct_engine: std.atomic.Value(bool) = .init(false);

pub const CMode = enum(u32) {
    jit = 0,
    interpreter = 1,
};

pub const CExitKind = enum(u32) {
    none = 0,
    svc = 1,
    preempted = 2,
    fault_translation = 3,
    fault_permission = 4,
    fault_alignment = 5,
    fault_pac = 6,
    breakpoint = 7,
    undefined = 8,
};

pub const CRegs = extern struct {
    x: [31]u64,
    sp: u64,
    pc: u64,
    nzcv: u32,
    _pad0: u32,
    v: [64]u64,
    fpcr: u32,
    fpsr: u32,
    tpidr_el0: u64,
    tpidrro_el0: u64,
};

pub const CExit = extern struct {
    kind: u32,
    access: u32,
    fault_addr: u64,
    imm: u32,
    _pad: u32 = 0,
};

pub const CClockNsFn = *const fn (?*anyopaque, u32) callconv(.c) u64;

pub const CConfig = extern struct {
    mode: u32,
    direct_memory: u32,
    direct_base: u64,
    guest_lo: u64,
    guest_hi: u64,
    clock_ns_fn: ?CClockNsFn,
    clock_ctx: ?*anyopaque,
};

const ClockBridge = struct {
    fn_ptr: CClockNsFn,
    ctx: ?*anyopaque,

    fn read(raw: ?*anyopaque, id: u32) u64 {
        const self: *const ClockBridge = @ptrCast(@alignCast(raw.?));
        return self.fn_ptr(self.ctx, id);
    }
};

pub const EngineWrapper = struct {
    // Architectural registers exposed directly via idroid_cpu_regs()
    c_regs: CRegs = std.mem.zeroes(CRegs),
    mode: CMode = .jit,
    clock_bridge: ?ClockBridge = null,
    svc_cb: ?*const fn (?*anyopaque, u64) callconv(.c) u32 = null,
    svc_ctx: ?*anyopaque = null,
    machine: machine.Machine = .{},

    fn syncToMachine(self: *EngineWrapper) void {
        const r = &self.machine.regs;
        r.x = self.c_regs.x;
        r.sp = self.c_regs.sp;
        r.pc = self.c_regs.pc;
        r.nzcv = self.c_regs.nzcv & 0xf0000000;
        for (0..32) |i| {
            r.v[i] = (@as(u128, self.c_regs.v[i * 2 + 1]) << 64) | self.c_regs.v[i * 2];
        }
        r.fpcr = self.c_regs.fpcr & 0x07c80007;
        r.fpsr = self.c_regs.fpsr & 0xf800009f;
        r.tpidr_el0 = self.c_regs.tpidr_el0;
        r.tpidrro_el0 = self.c_regs.tpidrro_el0;
    }

    fn syncFromMachine(self: *EngineWrapper) void {
        const r = &self.machine.regs;
        self.c_regs.x = r.x;
        self.c_regs.sp = r.sp;
        self.c_regs.pc = r.pc;
        self.c_regs.nzcv = r.nzcv;
        for (0..32) |i| {
            self.c_regs.v[i * 2] = @truncate(r.v[i]);
            self.c_regs.v[i * 2 + 1] = @truncate(r.v[i] >> 64);
        }
        self.c_regs.fpcr = r.fpcr;
        self.c_regs.fpsr = r.fpsr;
        self.c_regs.tpidr_el0 = r.tpidr_el0;
        self.c_regs.tpidrro_el0 = r.tpidrro_el0;
    }
};

export fn idroid_cpu_create(cfg_opt: ?*const CConfig) callconv(.c) ?*EngineWrapper {
    jit_stats.init();
    shared_cache.initTierThreshold();
    const wrapper = allocator.create(EngineWrapper) catch return null;
    wrapper.* = .{};
    if (cfg_opt) |cfg| {
        wrapper.mode = if (cfg.mode == @intFromEnum(CMode.interpreter)) .interpreter else .jit;
        wrapper.machine.direct_memory = cfg.direct_memory != 0;
        wrapper.machine.direct_base = cfg.direct_base;
        wrapper.machine.guest_lo = cfg.guest_lo;
        wrapper.machine.guest_hi = cfg.guest_hi;
        wrapper.machine.seen_epoch = direct_mem.global_epoch.load(.acquire);
        if (wrapper.machine.direct_memory and wrapper.mode == .interpreter) {
            has_non_shared_direct_engine.store(true, .release);
        }
        if (cfg.clock_ns_fn) |fn_ptr| {
            wrapper.clock_bridge = .{ .fn_ptr = fn_ptr, .ctx = cfg.clock_ctx };
            wrapper.machine.clock = .{
                .context = &wrapper.clock_bridge.?,
                .read = ClockBridge.read,
            };
        }
    }
    return wrapper;
}

export fn idroid_cpu_destroy(engine_opt: ?*EngineWrapper) callconv(.c) void {
    const engine = engine_opt orelse return;
    engine.machine.deinit();
    allocator.destroy(engine);
}

export fn idroid_cpu_regs(engine_opt: ?*EngineWrapper) callconv(.c) ?*CRegs {
    const engine = engine_opt orelse return null;
    return &engine.c_regs;
}

export fn idroid_cpu_set_guest_range(engine_opt: ?*EngineWrapper, guest_lo: u64, guest_hi: u64) callconv(.c) void {
    const engine = engine_opt orelse return;
    if (engine.machine.guest_lo != guest_lo or engine.machine.guest_hi != guest_hi) {
        engine.machine.guest_lo = guest_lo;
        engine.machine.guest_hi = guest_hi;
        engine.machine.code.flush(&engine.machine.memory);
    }
}

fn inPlaceSvcTrampoline(wrapper_opaque: ?*anyopaque, expected_pc: u64) callconv(.c) u32 {
    const self: *EngineWrapper = @ptrCast(@alignCast(wrapper_opaque orelse return 0));
    const cb = self.svc_cb orelse return 0;
    self.syncFromMachine();
    const cont = cb(self.svc_ctx, expected_pc);
    self.syncToMachine();
    return cont;
}

export fn idroid_cpu_set_svc_callback(
    engine_opt: ?*EngineWrapper,
    cb: ?*const fn (?*anyopaque, u64) callconv(.c) u32,
    ctx: ?*anyopaque,
) callconv(.c) void {
    const engine = engine_opt orelse return;
    engine.svc_cb = cb;
    engine.svc_ctx = ctx;
    if (cb != null) {
        engine.machine.in_place_svc_fn = &inPlaceSvcTrampoline;
        engine.machine.in_place_svc_ctx = engine;
    } else {
        engine.machine.in_place_svc_fn = null;
        engine.machine.in_place_svc_ctx = null;
    }
}

export fn idroid_cpu_flush_local(engine_opt: ?*EngineWrapper) callconv(.c) void {
    const engine = engine_opt orelse return;
    engine.machine.suspended_jit = false;
    engine.machine.aot_return_pc = 0;
    engine.machine.aot_depth = 0;
    engine.machine.aot_recovery_rsp = 0;
    engine.machine.in_shared_reader = false;
    if (engine.machine.direct_memory and engine.mode == .jit) {
        engine.machine.clearSharedThreadCaches();
        engine.machine.shared_gen = 0;
        return;
    }
    engine.machine.code.flush(&engine.machine.memory);
    engine.machine.seen_epoch = direct_mem.global_epoch.load(.acquire);
}

export fn idroid_cpu_shrink_local(engine_opt: ?*EngineWrapper) callconv(.c) void {
    const engine = engine_opt orelse return;
    if (engine.machine.direct_memory and engine.mode == .jit) {
        shared_cache.global.shrinkIfIdle();
        return;
    }
    engine.machine.code.shrink(&engine.machine.memory);
    engine.machine.seen_epoch = direct_mem.global_epoch.load(.acquire);
}

export fn idroid_cpu_request_pause(engine_opt: ?*EngineWrapper) callconv(.c) void {
    const engine = engine_opt orelse return;
    engine.machine.pause_requested.store(true, .release);
}

export fn idroid_cpu_invalidate_range(guest_addr: u64, len: u64) callconv(.c) void {
    if (len == 0) return;
    // If executable code inside the shared dyld_shared_cache RO ranges is modified in
    // this process, detach this process from the cross-process global JIT cache.
    if (global_cache.global.isEnabled() and global_cache.global.overlapsRange(guest_addr, len)) {
        global_cache.global.setEnabled(false);
    }
    // Fast lock-free filter: skip bumping global_epoch for non-executable data/heap/stack/IOSurface
    // unmaps and mprotects when no compiled CodePage overlaps [guest_addr, guest_addr + len).
    if (!has_non_shared_direct_engine.load(.acquire) and
        !shared_cache.global.overlapsAnyCodePage(guest_addr, len))
    {
        return;
    }
    direct_mem.invalidateRange(guest_addr, len);
}

export fn idroid_cpu_invalidate_all() callconv(.c) void {
    direct_mem.invalidateAll();
}

export fn idroid_cpu_before_fork() callconv(.c) void {
    shared_cache.global.beforeFork();
    direct_mem.beforeFork();
}

export fn idroid_cpu_after_fork(is_child: c_int) callconv(.c) void {
    const child = is_child != 0;
    direct_mem.afterFork(child);
    shared_cache.global.afterFork(child);
    if (child) jit_stats.resetForChild();
}

export fn idroid_cpu_global_cache_init(
    lo_hi_pairs: ?[*]const u64,
    range_count: u32,
    metal_flag: c_int,
    win_section_name: ?[*:0]const u8,
) callconv(.c) c_int {
    _ = aot.global.loadFromEnv();
    const flags: u32 = @bitCast(@as(i32, @intCast(metal_flag)));
    return if (global_cache.global.init(lo_hi_pairs, range_count, flags, win_section_name)) 1 else 0;
}

export fn idroid_cpu_global_cache_attach(win_section_name: ?[*:0]const u8) callconv(.c) c_int {
    return if (global_cache.global.attach(win_section_name)) 1 else 0;
}

export fn idroid_cpu_global_cache_set_enabled(enabled: c_int) callconv(.c) void {
    global_cache.global.setEnabled(enabled != 0);
}

export fn idroid_cpu_map(engine_opt: ?*EngineWrapper, guest_addr: u64, host_ptr: ?*anyopaque, size: usize, prot: u32) callconv(.c) c_int {
    const engine = engine_opt orelse return -1;
    const ptr: [*]u8 = @ptrCast(host_ptr orelse return -1);
    engine.machine.memory.map(guest_addr, ptr[0..size], prot) catch return -1;
    return 0;
}

export fn idroid_cpu_unmap(engine_opt: ?*EngineWrapper, guest_addr: u64, size: usize) callconv(.c) c_int {
    const engine = engine_opt orelse return -1;
    engine.machine.code.invalidateRange(&engine.machine.memory, guest_addr, size);
    engine.machine.code.releaseRetired();
    engine.machine.memory.unmap(guest_addr, size) catch return -1;
    return 0;
}

export fn idroid_cpu_protect(engine_opt: ?*EngineWrapper, guest_addr: u64, size: usize, prot: u32) callconv(.c) c_int {
    const engine = engine_opt orelse return -1;
    engine.machine.code.invalidateRange(&engine.machine.memory, guest_addr, size);
    engine.machine.code.releaseRetired();
    engine.machine.memory.protect(guest_addr, size, prot) catch return -1;
    return 0;
}

export fn idroid_cpu_run(engine_opt: ?*EngineWrapper) callconv(.c) CExit {
    const engine = engine_opt orelse return .{ .kind = @intFromEnum(CExitKind.none), .access = 0, .fault_addr = 0, .imm = 0 };
    const m = &engine.machine;

    const use_jit = builtin.cpu.arch == .x86_64 and engine.mode == .jit;
    engine.syncToMachine();
    if (m.direct_memory and !use_jit) m.syncInvalidations();

    if (m.pause_requested.swap(false, .acq_rel)) {
        engine.syncFromMachine();
        return .{ .kind = @intFromEnum(CExitKind.preempted), .access = 0, .fault_addr = 0, .imm = 0 };
    }

    const run_err = if (use_jit)
        @import("interpreter/jit/run.zig").run(m)
    else
        dispatch.run(m);

    engine.syncFromMachine();

    if (run_err) |_| {} else |_| {
        return .{ .kind = @intFromEnum(CExitKind.preempted), .access = 0, .fault_addr = 0, .imm = 0 };
    }

    return switch (m.exit) {
        .none => .{ .kind = @intFromEnum(CExitKind.none), .access = 0, .fault_addr = 0, .imm = 0 },
        .preempted => .{ .kind = @intFromEnum(CExitKind.preempted), .access = 0, .fault_addr = 0, .imm = 0 },
        .supervisor_call => |imm| .{ .kind = @intFromEnum(CExitKind.svc), .access = 0, .fault_addr = 0, .imm = imm },
        .breakpoint => |imm| .{ .kind = @intFromEnum(CExitKind.breakpoint), .access = 0, .fault_addr = 0, .imm = imm },
        .undefined_instruction => |word| .{ .kind = @intFromEnum(CExitKind.undefined), .access = 0, .fault_addr = 0, .imm = word },
        .fault => |f| .{
            .kind = switch (f.kind) {
                .translation => @intFromEnum(CExitKind.fault_translation),
                .permission => @intFromEnum(CExitKind.fault_permission),
                .alignment => @intFromEnum(CExitKind.fault_alignment),
                .pointer_authentication => @intFromEnum(CExitKind.fault_pac),
            },
            .access = @intCast(f.access.permission()),
            .fault_addr = f.address,
            .imm = 0,
        },
    };
}

export fn idroid_cpu_handle_fault(
    engine_opt: ?*EngineWrapper,
    rip: u64,
    host_fault_addr: u64,
    is_write: bool,
    out_recovery_rip: ?*u64,
    out_recovery_rax: ?*u64,
) callconv(.c) bool {
    const probes = direct_mem.probeRange();
    // 1. Leaf direct-memory probe (interpreter / slow-path load/store/fetch/CAS)
    if (rip >= probes.lo and rip < probes.hi) {
        if (out_recovery_rip) |p| p.* = probes.recover;
        return true;
    }
    if (rip >= probes.cas128_lo and rip < probes.cas128_hi) {
        if (out_recovery_rip) |p| p.* = probes.cas128_recover;
        return true;
    }
    // 2. LLVM-18 AOT or JIT-compiled direct load/store site
    const engine = engine_opt orelse return false;
    const m = &engine.machine;
    if (aot.global.handleFault(m, rip, host_fault_addr, is_write, out_recovery_rip, out_recovery_rax)) {
        return true;
    }
    const site = (if (m.direct_memory and engine.mode == .jit)
        global_cache.global.findFaultSite(@intCast(rip)) orelse shared_cache.global.findFaultSite(@intCast(rip))
    else
        m.code.findFaultSite(@intCast(rip))) orelse return false;
    const guest_addr = host_fault_addr -% m.direct_base;
    const access: memory.Access = if (site.is_store or is_write) .write else .read;
    m.exit = .{
        .fault = .{
            .address = guest_addr,
            .access = access,
            .kind = .permission,
        },
    };
    m.regs.pc = site.guest_pc;
    if (out_recovery_rax) |p| p.* = site.guest_pc;
    if (out_recovery_rip) |p| p.* = if (site.restore_rbx) probes.jit_recover_rbx else probes.jit_recover;
    return true;
}

pub const shared_cache_mod = shared_cache;
pub const global_cache_mod = global_cache;
pub const aot_mod = aot;
pub const dispatch_mod = dispatch;
pub const direct_mem_mod = direct_mem;

comptime {
    _ = counter;
}

export fn idroid_aot_set_app_hash(app_hash: u64) callconv(.c) void {
    aot.global.setAppHash(app_hash);
}
