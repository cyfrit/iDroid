// SPDX-License-Identifier: GPL-3.0-or-later
//! Memory Optimization Phase 1 verification suite:
//! 1. Compact 16-byte FaultSite & 4 KiB u32-offset CodePage + 32-byte RecentEntry/RasEntry.
//! 2. 100% position-independent (PIC) shared-mode translation verified by relocating
//!    compiled native code + inline Ops + contiguous CodePage to a different host address
//!    and unmapping the original buffer before execution.
//! 3. Tiered hotness-gated execution (threshold=4): visits 1-3 cold-interpret with 0 JIT
//!    allocations (including loads/stores, branches, and hardware SIGSEGV faults), visit 4
//!    promotes to native JIT.
const std = @import("std");
const builtin = @import("builtin");
const c_api = @import("c_api.zig");
const machine = @import("interpreter/machine.zig");
const dispatch = @import("interpreter/dispatch.zig");
const shared_cache = @import("interpreter/shared_cache.zig");
const global_cache = @import("interpreter/global_cache.zig");
const translate = @import("interpreter/jit/translate.zig");
const jit_run = @import("interpreter/jit/run.zig");
const mapping = @import("host/mapping.zig");
const memory = @import("interpreter/memory.zig");
const Machine = machine.Machine;

extern fn idroid_cpu_create(cfg: ?*const c_api.CConfig) callconv(.c) ?*c_api.EngineWrapper;
extern fn idroid_cpu_destroy(engine: ?*c_api.EngineWrapper) callconv(.c) void;
extern fn idroid_cpu_regs(engine: ?*c_api.EngineWrapper) callconv(.c) ?*c_api.CRegs;
extern fn idroid_cpu_run(engine: ?*c_api.EngineWrapper) callconv(.c) c_api.CExit;
extern fn idroid_cpu_invalidate_range(guest_addr: u64, len: u64) callconv(.c) void;
extern fn idroid_cpu_global_cache_init(
    lo_hi_pairs: ?[*]const u64,
    range_count: u32,
    metal_flag: c_int,
    win_section_name: ?[*:0]const u8,
) callconv(.c) c_int;
extern fn idroid_cpu_global_cache_attach(win_section_name: ?[*:0]const u8) callconv(.c) c_int;
extern fn idroid_cpu_global_cache_set_enabled(enabled: c_int) callconv(.c) void;
extern fn idroid_cpu_handle_fault(
    engine: ?*c_api.EngineWrapper,
    rip: u64,
    host_fault_addr: u64,
    is_write: bool,
    out_recovery_rip: ?*u64,
    out_recovery_rax: ?*u64,
) callconv(.c) bool;

test "MemOpt Phase 1: compact struct sizes and FaultSite binary search (private & shared)" {
    try std.testing.expectEqual(@as(usize, 16), @sizeOf(dispatch.FaultSite));
    try std.testing.expectEqual(@as(usize, 32), @sizeOf(dispatch.RecentEntry));
    try std.testing.expectEqual(@as(usize, 32), @sizeOf(machine.RasEntry));
    try std.testing.expectEqual(@as(usize, 4096), @sizeOf(@FieldType(dispatch.CodePage, "blocks")));
    try std.testing.expectEqual(@as(usize, 2048), dispatch.recent_size);
    try std.testing.expectEqual(@as(usize, 256 * 1024 * 1024), shared_cache.arena_bytes);
    try std.testing.expect(shared_cache.page_table_size >= 2 * shared_cache.max_pages);
    try std.testing.expect(global_cache.page_table_size >= 2 * global_cache.max_pages);
    try std.testing.expect(std.math.isPowerOfTwo(shared_cache.page_table_size));
    try std.testing.expect(std.math.isPowerOfTwo(global_cache.page_table_size));
    try std.testing.expectEqual(@as(usize, 32768), shared_cache.max_pages);
    try std.testing.expectEqual(@as(usize, 2 * 1024 * 1024), shared_cache.max_fault_sites);

    // 1. Private dispatch.CodeCache.findFaultSite
    var cc: dispatch.CodeCache = .{};
    defer cc.deinit();
    cc.executable = try mapping.Executable.allocate(64 * 1024);
    const priv_base = @intFromPtr(cc.executable.?.bytes.ptr);

    cc.addFaultSite(dispatch.FaultSite.make(100, 12, false, false, 0x1_0000_0010));
    cc.addFaultSite(dispatch.FaultSite.make(200, 24, true, false, 0x1_0000_0020));
    cc.addFaultSite(dispatch.FaultSite.make(500, 8, true, true, 0x1_0000_0030));

    // Misses: below arena, before first site, gaps, exact upper bounds, past arena
    try std.testing.expectEqual(@as(?dispatch.FaultInfo, null), cc.findFaultSite(priv_base - 1));
    try std.testing.expectEqual(@as(?dispatch.FaultInfo, null), cc.findFaultSite(priv_base + 99));
    try std.testing.expectEqual(@as(?dispatch.FaultInfo, null), cc.findFaultSite(priv_base + 112));
    try std.testing.expectEqual(@as(?dispatch.FaultInfo, null), cc.findFaultSite(priv_base + 199));
    try std.testing.expectEqual(@as(?dispatch.FaultInfo, null), cc.findFaultSite(priv_base + 224));
    try std.testing.expectEqual(@as(?dispatch.FaultInfo, null), cc.findFaultSite(priv_base + 508));
    try std.testing.expectEqual(@as(?dispatch.FaultInfo, null), cc.findFaultSite(priv_base + 64 * 1024));

    // Exact hits & flags verification
    const hit0 = cc.findFaultSite(priv_base + 100).?;
    try std.testing.expectEqual(@as(u64, 0x1_0000_0010), hit0.guest_pc);
    try std.testing.expect(!hit0.is_store);
    try std.testing.expect(!hit0.restore_rbx);

    const hit0_end = cc.findFaultSite(priv_base + 111).?;
    try std.testing.expectEqual(@as(u64, 0x1_0000_0010), hit0_end.guest_pc);

    const hit1 = cc.findFaultSite(priv_base + 210).?;
    try std.testing.expectEqual(@as(u64, 0x1_0000_0020), hit1.guest_pc);
    try std.testing.expect(hit1.is_store);
    try std.testing.expect(!hit1.restore_rbx);

    const hit2 = cc.findFaultSite(priv_base + 507).?;
    try std.testing.expectEqual(@as(u64, 0x1_0000_0030), hit2.guest_pc);
    try std.testing.expect(hit2.is_store);
    try std.testing.expect(hit2.restore_rbx);

    // 2. SharedCodeCache.findFaultSite
    var sc: shared_cache.SharedCodeCache = .{};
    sc.executable = try mapping.Executable.reserve(shared_cache.arena_bytes);
    defer sc.executable.?.release();
    sc.arena_base.store(@intFromPtr(sc.executable.?.bytes.ptr), .release);
    sc.fault_arena = try mapping.Arena.reserve(shared_cache.max_fault_sites * @sizeOf(dispatch.FaultSite));
    defer sc.fault_arena.?.release();

    const sh_base = sc.arena_base.load(.acquire);
    sc.addFaultSiteLocked(dispatch.FaultSite.make(64, 16, false, true, 0x2_0000_0100));
    sc.addFaultSiteLocked(dispatch.FaultSite.make(1024, 32, true, false, 0x2_0000_0200));

    try std.testing.expectEqual(@as(?dispatch.FaultInfo, null), sc.findFaultSite(sh_base - 4));
    try std.testing.expectEqual(@as(?dispatch.FaultInfo, null), sc.findFaultSite(sh_base + 63));
    try std.testing.expectEqual(@as(?dispatch.FaultInfo, null), sc.findFaultSite(sh_base + 80));
    try std.testing.expectEqual(@as(?dispatch.FaultInfo, null), sc.findFaultSite(sh_base + 1056));
    try std.testing.expectEqual(@as(?dispatch.FaultInfo, null), sc.findFaultSite(sh_base + shared_cache.arena_bytes));

    const sh_hit0 = sc.findFaultSite(sh_base + 79).?;
    try std.testing.expectEqual(@as(u64, 0x2_0000_0100), sh_hit0.guest_pc);
    try std.testing.expect(!sh_hit0.is_store);
    try std.testing.expect(sh_hit0.restore_rbx);

    const sh_hit1 = sc.findFaultSite(sh_base + 1024).?;
    try std.testing.expectEqual(@as(u64, 0x2_0000_0200), sh_hit1.guest_pc);
    try std.testing.expect(sh_hit1.is_store);
    try std.testing.expect(!sh_hit1.restore_rbx);
}

test "MemOpt Phase 1: position-independent shared translation survives relocation to new host address" {
    if (builtin.os.tag != .linux or builtin.cpu.arch != .x86_64) return;

    const page_size: usize = 4096;
    // Guest memory: page 0 (code), page 1 (callee code), page 2 (RW stack/data)
    const guest_raw = std.c.mmap(null, page_size * 3, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    try std.testing.expect(guest_raw != std.c.MAP_FAILED);
    defer _ = std.c.munmap(@alignCast(guest_raw), page_size * 3);

    const guest_host_base: usize = @intFromPtr(guest_raw);
    const guest_lo: u64 = 0x4_0000_0000;
    const guest_hi: u64 = guest_lo + page_size * 3;
    const direct_base: u64 = @as(u64, guest_host_base) -% guest_lo;

    const p0: [*]u32 = @ptrFromInt(guest_host_base);
    const p1: [*]u32 = @ptrFromInt(guest_host_base + page_size);

    // Page 0:
    //   0x00: add x0, x0, #10        ; 0x91002800
    //   0x04: bl (+4092)             ; 0x94000000 | 1023 -> Page 1 + 0x00 (exercises emitRasPush + cross-page chainDirect!)
    //   0x08: add x0, x0, #5         ; 0x91001400 (return target on Page 0)
    //   0x0c: blr x2                 ; 0xd63f0040 -> Page 1 + 0x10 (exercises chainSharedIndirect + emitRasPush!)
    //   0x10: svc #0x80              ; 0xd4001001 (exercises callHandler RIP-relative Op + [r12 + jit_handler]!)
    p0[0] = 0x91002800;
    p0[1] = 0x94000000 | 1023;
    p0[2] = 0x91001400;
    p0[3] = 0xd63f0040;
    p0[4] = 0xd4001001;

    // Page 1:
    //   0x00: add x0, x0, #7         ; 0x91001c00
    //   0x04: ret                    ; 0xd65f03c0 (exercises chainSharedReturn!)
    //   0x10 (idx 4): add x0, x0, #3 ; 0x91000c00
    //   0x14 (idx 5): ret            ; 0xd65f03c0
    p1[0] = 0x91001c00;
    p1[1] = 0xd65f03c0;
    p1[4] = 0x91000c00;
    p1[5] = 0xd65f03c0;

    // Allocate contiguous region A = [256 KiB executable arena | CodePage 0 | CodePage 1]
    // so CodePages lie within ±1.5 GiB of arena (just like Phase 2's global shared cache!).
    const exec_region_size: usize = 256 * 1024;
    const total_region_size: usize = exec_region_size + 2 * @sizeOf(dispatch.CodePage) + 4096;
    const reg_a_raw = std.c.mmap(null, total_region_size, .{ .READ = true, .WRITE = true, .EXEC = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    try std.testing.expect(reg_a_raw != std.c.MAP_FAILED);
    var reg_a_mapped = true;
    defer if (reg_a_mapped) {
        _ = std.c.munmap(@alignCast(reg_a_raw), total_region_size);
    };
    const reg_a: [*]u8 = @ptrCast(reg_a_raw);
    @memset(reg_a[0..total_region_size], 0);

    const cp0_offset = std.mem.alignForward(usize, exec_region_size, @alignOf(dispatch.CodePage));
    const cp1_offset = std.mem.alignForward(usize, cp0_offset + @sizeOf(dispatch.CodePage), @alignOf(dispatch.CodePage));

    const cp0_a: *dispatch.CodePage = @ptrCast(@alignCast(reg_a + cp0_offset));
    const cp1_a: *dispatch.CodePage = @ptrCast(@alignCast(reg_a + cp1_offset));
    cp0_a.* = .{ .base = guest_lo };
    cp1_a.* = .{ .base = guest_lo + page_size };

    var sc: shared_cache.SharedCodeCache = .{};
    sc.executable = .{ .bytes = reg_a[0..exec_region_size], .committed = exec_region_size };
    sc.arena_base.store(@intFromPtr(reg_a), .release);
    sc.executable_used = dispatch.arena_reserved_bytes;
    try sc.pages.put(std.heap.c_allocator, guest_lo, cp0_a);
    try sc.pages.put(std.heap.c_allocator, guest_lo + page_size, cp1_a);
    defer sc.pages.deinit(std.heap.c_allocator);

    var m: Machine = .{};
    defer m.deinit();
    m.direct_memory = true;
    m.direct_base = direct_base;
    m.guest_lo = guest_lo;
    m.guest_hi = guest_hi;
    m.budget = dispatch.poll_interval;
    translate.initMachineHandlers(&m);

    // Compile all 5 blocks with pic_required = true into region A!
    const off_p1_0 = try translate.compileSharedPic(&m, &sc, cp1_a, guest_lo + page_size);
    cp1_a.blocks[0] = off_p1_0;
    const off_p1_4 = try translate.compileSharedPic(&m, &sc, cp1_a, guest_lo + page_size + 0x10);
    cp1_a.blocks[4] = off_p1_4;
    const off_p0_2 = try translate.compileSharedPic(&m, &sc, cp0_a, guest_lo + 0x08);
    cp0_a.blocks[2] = off_p0_2;
    const off_p0_4 = try translate.compileSharedPic(&m, &sc, cp0_a, guest_lo + 0x10);
    cp0_a.blocks[4] = off_p0_4;
    const off_p0_0 = try translate.compileSharedPic(&m, &sc, cp0_a, guest_lo);
    cp0_a.blocks[0] = off_p0_0;

    try std.testing.expect(off_p0_0 >= dispatch.arena_reserved_bytes);
    try std.testing.expect(off_p1_0 >= dispatch.arena_reserved_bytes);

    // Allocate a completely separate executable region B at a different host address,
    // copy all bytes from A -> B, then UNMAP A completely to prove ZERO references to A!
    const reg_b_raw = std.c.mmap(null, total_region_size, .{ .READ = true, .WRITE = true, .EXEC = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    try std.testing.expect(reg_b_raw != std.c.MAP_FAILED);
    defer _ = std.c.munmap(@alignCast(reg_b_raw), total_region_size);
    try std.testing.expect(@intFromPtr(reg_b_raw) != @intFromPtr(reg_a_raw));

    const reg_b: [*]u8 = @ptrCast(reg_b_raw);
    @memcpy(reg_b[0..total_region_size], reg_a[0..total_region_size]);

    // Unmap region A completely! Any embedded pointer to A would SIGSEGV immediately.
    try std.testing.expectEqual(@as(c_int, 0), std.c.munmap(@alignCast(reg_a_raw), total_region_size));
    reg_a_mapped = false;

    const cp0_b: *const dispatch.CodePage = @ptrCast(@alignCast(reg_b + cp0_offset));
    const cp1_b: *const dispatch.CodePage = @ptrCast(@alignCast(reg_b + cp1_offset));
    const arena_b = @intFromPtr(reg_b);

    // Populate thread-local RecentEntry cache pointing at relocated region B.
    m.clearSharedThreadCaches();
    m.code.recent[dispatch.recentIndex(guest_lo >> 12)] = .{
        .base = guest_lo,
        .blocks = &cp0_b.blocks,
        .arena_base = arena_b,
    };
    m.code.recent[dispatch.recentIndex((guest_lo + page_size) >> 12)] = .{
        .base = guest_lo + page_size,
        .blocks = &cp1_b.blocks,
        .arena_base = arena_b,
    };

    m.regs.pc = guest_lo;
    m.regs.x[0] = 100;
    m.regs.x[2] = guest_lo + page_size + 0x10;
    m.exit = .none;
    m.budget = dispatch.poll_interval;

    // Execute the relocated entry block in region B directly!
    // All 5 blocks chain natively via RIP-relative slots, RIP-relative RAS push/pop,
    // RecentEntry indirect lookup, and RIP-relative callHandler for SVC #0x80!
    const entry_block: dispatch.Block = @ptrFromInt(arena_b + off_p0_0);
    const next_pc = entry_block(&m);
    try std.testing.expectEqual(machine.Exit{ .supervisor_call = 0x80 }, m.exit);
    try std.testing.expectEqual(guest_lo + 0x14, next_pc);
    // 100 + 10 + 7 + 5 + 3 = 125
    try std.testing.expectEqual(@as(u64, 125), m.regs.x[0]);

    // Verify RAS entries recorded arena_b (computed via RIP-relative lea, not arena_a!)
    var saw_relocated_ras = false;
    for (m.ras) |re| {
        if (re.ret_pc != 0) {
            try std.testing.expectEqual(arena_b, re.arena_base);
            try std.testing.expect(re.slot_ptr >= arena_b and re.slot_ptr < arena_b + total_region_size);
            saw_relocated_ras = true;
        }
    }
    try std.testing.expect(saw_relocated_ras);
}

test "MemOpt Phase 1: PIC far-CodePage fallback (RecentEntry chaining + skipped RAS) survives relocation" {
    if (builtin.os.tag != .linux or builtin.cpu.arch != .x86_64) return;

    const page_size: usize = 4096;
    const guest_raw = std.c.mmap(null, page_size * 2, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    try std.testing.expect(guest_raw != std.c.MAP_FAILED);
    defer _ = std.c.munmap(@alignCast(guest_raw), page_size * 2);

    const guest_host_base: usize = @intFromPtr(guest_raw);
    const guest_lo: u64 = 0x4_4000_0000;
    const guest_hi: u64 = guest_lo + page_size * 2;
    const direct_base: u64 = @as(u64, guest_host_base) -% guest_lo;

    const p0: [*]u32 = @ptrFromInt(guest_host_base);
    const p1: [*]u32 = @ptrFromInt(guest_host_base + page_size);
    // Page 0: add x0, x0, #11; bl Page1+0; add x0, x0, #13; svc #0x80
    p0[0] = 0x91002c00;
    p0[1] = 0x94000000 | 1023;
    p0[2] = 0x91003400;
    p0[3] = 0xd4001001;
    // Page 1: add x0, x0, #17; ret
    p1[0] = 0x91004400;
    p1[1] = 0xd65f03c0;

    // Heap-allocated CodePages (likely > 1.5 GiB from mmap'd executable arena; even if within
    // 1.5 GiB on some kernel layout, we still test relocation of arena_a -> arena_b cleanly).
    const cp0 = try std.heap.c_allocator.create(dispatch.CodePage);
    defer cp0.destroy();
    cp0.* = .{ .base = guest_lo };
    const cp1 = try std.heap.c_allocator.create(dispatch.CodePage);
    defer cp1.destroy();
    cp1.* = .{ .base = guest_lo + page_size };

    const arena_size: usize = 64 * 1024;
    const arena_a_raw = std.c.mmap(null, arena_size, .{ .READ = true, .WRITE = true, .EXEC = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    try std.testing.expect(arena_a_raw != std.c.MAP_FAILED);
    var a_mapped = true;
    defer if (a_mapped) {
        _ = std.c.munmap(@alignCast(arena_a_raw), arena_size);
    };
    const arena_a: [*]u8 = @ptrCast(arena_a_raw);

    var sc: shared_cache.SharedCodeCache = .{};
    sc.executable = .{ .bytes = arena_a[0..arena_size], .committed = arena_size };
    sc.arena_base.store(@intFromPtr(arena_a), .release);
    sc.executable_used = dispatch.arena_reserved_bytes;
    try sc.pages.put(std.heap.c_allocator, guest_lo, cp0);
    try sc.pages.put(std.heap.c_allocator, guest_lo + page_size, cp1);
    defer sc.pages.deinit(std.heap.c_allocator);

    var m: Machine = .{};
    defer m.deinit();
    m.direct_memory = true;
    m.direct_base = direct_base;
    m.guest_lo = guest_lo;
    m.guest_hi = guest_hi;
    m.budget = dispatch.poll_interval;
    translate.initMachineHandlers(&m);

    // Compile p1[0] first, then p0[2] (return target), then p0[0] (caller with BL to p1[0]).
    // Because cp0/cp1 are far from arena_a (or even if close, test only copies arena_a when far):
    const delta_cp0 = @abs(@as(i64, @bitCast(@intFromPtr(cp0))) -% @as(i64, @bitCast(@intFromPtr(arena_a))));
    // Only test unmapping arena_a independently when cp0/cp1 are > 1.5 GiB away (standard Linux mmap vs brk heap).
    if (delta_cp0 > 1536 * 1024 * 1024) {
        cp1.blocks[0] = try translate.compileSharedPic(&m, &sc, cp1, guest_lo + page_size);
        cp0.blocks[2] = try translate.compileSharedPic(&m, &sc, cp0, guest_lo + 0x08);
        cp0.blocks[0] = try translate.compileSharedPic(&m, &sc, cp0, guest_lo);

        const arena_b_raw = std.c.mmap(null, arena_size, .{ .READ = true, .WRITE = true, .EXEC = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
        try std.testing.expect(arena_b_raw != std.c.MAP_FAILED);
        defer _ = std.c.munmap(@alignCast(arena_b_raw), arena_size);
        const arena_b: [*]u8 = @ptrCast(arena_b_raw);
        @memcpy(arena_b[0..arena_size], arena_a[0..arena_size]);

        try std.testing.expectEqual(@as(c_int, 0), std.c.munmap(@alignCast(arena_a_raw), arena_size));
        a_mapped = false;

        m.clearSharedThreadCaches();
        m.code.recent[dispatch.recentIndex(guest_lo >> 12)] = .{
            .base = guest_lo,
            .blocks = &cp0.blocks,
            .arena_base = @intFromPtr(arena_b),
        };
        m.code.recent[dispatch.recentIndex((guest_lo + page_size) >> 12)] = .{
            .base = guest_lo + page_size,
            .blocks = &cp1.blocks,
            .arena_base = @intFromPtr(arena_b),
        };

        m.regs.pc = guest_lo;
        m.regs.x[0] = 1;
        m.exit = .none;
        m.budget = dispatch.poll_interval;

        const entry_block: dispatch.Block = @ptrFromInt(@intFromPtr(arena_b) + cp0.blocks[0]);
        const next_pc = entry_block(&m);
        try std.testing.expectEqual(machine.Exit{ .supervisor_call = 0x80 }, m.exit);
        try std.testing.expectEqual(guest_lo + 0x10, next_pc);
        // 1 + 11 + 17 + 13 = 42
        try std.testing.expectEqual(@as(u64, 42), m.regs.x[0]);
        // RAS push was skipped cleanly when far + pic_required!
        for (m.ras) |re| try std.testing.expectEqual(@as(u64, 0), re.ret_pc);
    }
}

var g_tier_test_engine: ?*c_api.EngineWrapper = null;

const LinuxX64UContext = extern struct {
    uc_flags: u64,
    uc_link: ?*anyopaque,
    uc_stack_sp: ?*anyopaque,
    uc_stack_flags: c_int,
    _pad: c_int,
    uc_stack_size: usize,
    gregs: [23]i64,
};
const REG_RAX = 13;
const REG_RIP = 16;
const REG_ERR = 19;

fn tierTestSigsegvHandler(_: std.c.SIG, info: *const std.c.siginfo_t, uctx_raw: ?*anyopaque) callconv(.c) void {
    const uctx: *LinuxX64UContext = @ptrCast(@alignCast(uctx_raw.?));
    const rip: u64 = @bitCast(uctx.gregs[REG_RIP]);
    const fault_addr: u64 = @intFromPtr(info.fields.sigfault.addr);
    const err_reg: u64 = @bitCast(uctx.gregs[REG_ERR]);
    const is_write = (err_reg & 2) != 0;
    var rec_rip: u64 = 0;
    var rec_rax: u64 = 0;
    if (idroid_cpu_handle_fault(g_tier_test_engine, rip, fault_addr, is_write, &rec_rip, &rec_rax)) {
        uctx.gregs[REG_RIP] = @bitCast(rec_rip);
        if (rec_rax != 0) uctx.gregs[REG_RAX] = @bitCast(rec_rax);
        return;
    }
    std.c.abort();
}

test "MemOpt Phase 1: tiered execution (threshold=4) cold-interprets visits 1-3 and promotes on visit 4" {
    if (builtin.os.tag != .linux or builtin.cpu.arch != .x86_64) return;

    const prev_thresh = shared_cache.setTierThreshold(4);
    defer _ = shared_cache.setTierThreshold(prev_thresh);

    const page_size: usize = 4096;
    const raw = std.c.mmap(null, page_size * 3, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    try std.testing.expect(raw != std.c.MAP_FAILED);
    defer _ = std.c.munmap(@alignCast(raw), page_size * 3);

    const host_base: usize = @intFromPtr(raw);
    const guest_lo: u64 = 0x4_2000_0000;
    defer idroid_cpu_invalidate_range(guest_lo, page_size * 3);
    const guest_hi: u64 = guest_lo + page_size * 3;
    const direct_base: u64 = @as(u64, host_base) -% guest_lo;

    // Make page 2 PROT_NONE for fault recovery verification across cold and hot tiers.
    try std.testing.expectEqual(@as(c_int, 0), std.c.mprotect(@ptrFromInt(host_base + page_size * 2), page_size, .{}));

    const code: [*]u32 = @ptrFromInt(host_base);
    // Program at 0x00: loads [x1], adds x0, stores back to [x1], branches over a skipped add, then SVC #0x80:
    //   0x00: ldr x2, [x1]        ; 0xf9400022
    //   0x04: add x2, x2, x0      ; 0x8b000042
    //   0x08: str x2, [x1]        ; 0xf9000022
    //   0x0c: cmp x0, #0          ; 0xf100001f
    //   0x10: b.ne +8 (0x18)      ; 0x54000041
    //   0x14: add x2, x2, #999    ; 0x910f9c42 (skipped when x0 != 0)
    //   0x18: svc #0x80           ; 0xd4001001
    code[0] = 0xf9400022;
    code[1] = 0x8b000042;
    code[2] = 0xf9000022;
    code[3] = 0xf100001f;
    code[4] = 0x54000041;
    code[5] = 0x910f9c42;
    code[6] = 0xd4001001;

    // Program 2 at 0x100 (idx 64): tight loop summing 1..10 (promotes mid-loop on iter 4!):
    //   0x100: mov x2, #0         ; 0xd2800002
    //   0x104: add x2, x2, x0     ; 0x8b000042
    //   0x108: subs x0, x0, #1    ; 0xf1000400
    //   0x10c: b.ne -8 (0x104)    ; 0x54ffffc1
    //   0x110: svc #0x80          ; 0xd4001001
    code[64] = 0xd2800002;
    code[65] = 0x8b000042;
    code[66] = 0xf1000400;
    code[67] = 0x54ffffc1;
    code[68] = 0xd4001001;

    // Program 3 at 0x200 (idx 128): faulting store to [x1]
    //   0x200: str x0, [x1]       ; 0xf9000020
    //   0x204: svc #0x80          ; 0xd4001001
    code[128] = 0xf9000020;
    code[129] = 0xd4001001;

    const sc = &shared_cache.global;
    sc.flushBlocking(false);

    const cfg: c_api.CConfig = .{
        .mode = @intFromEnum(c_api.CMode.jit),
        .direct_memory = 1,
        .direct_base = direct_base,
        .guest_lo = guest_lo,
        .guest_hi = guest_hi,
        .clock_ns_fn = null,
        .clock_ctx = null,
    };
    const eng = idroid_cpu_create(&cfg).?;
    defer idroid_cpu_destroy(eng);
    const regs = idroid_cpu_regs(eng).?;

    const rw_slot: *u64 = @ptrFromInt(host_base + page_size);
    rw_slot.* = 10;

    // Visits 1, 2, 3: MUST cold-interpret with ZERO JIT allocations!
    for (1..4) |visit| {
        regs.pc = guest_lo;
        regs.x[0] = 5;
        regs.x[1] = guest_lo + page_size;
        const exit = idroid_cpu_run(eng);
        try std.testing.expectEqual(@as(u32, @intFromEnum(c_api.CExitKind.svc)), exit.kind);
        try std.testing.expectEqual(@as(u64, 10 + visit * 5), rw_slot.*);
        try std.testing.expectEqual(@as(u64, 10 + visit * 5), regs.x[2]);
        try std.testing.expectEqual(@as(usize, 0), sc.pages.count());
        try std.testing.expectEqual(dispatch.arena_reserved_bytes, sc.executable_used);
        try std.testing.expectEqual(@as(usize, 0), sc.fault_site_count.load(.acquire));
    }

    // Visit 4: MUST promote to native JIT!
    regs.pc = guest_lo;
    regs.x[0] = 5;
    regs.x[1] = guest_lo + page_size;
    const exit4 = idroid_cpu_run(eng);
    try std.testing.expectEqual(@as(u32, @intFromEnum(c_api.CExitKind.svc)), exit4.kind);
    try std.testing.expectEqual(@as(u64, 30), rw_slot.*);
    try std.testing.expectEqual(@as(u64, 30), regs.x[2]);
    try std.testing.expect(sc.pages.count() >= 1);
    try std.testing.expect(sc.executable_used > dispatch.arena_reserved_bytes);
    const pg = sc.lookupPageLockFree(guest_lo).?;
    try std.testing.expect(pg.blocks[0] >= dispatch.arena_reserved_bytes);

    // Visit 5: executes already-compiled native block cleanly.
    regs.pc = guest_lo;
    regs.x[0] = 7;
    regs.x[1] = guest_lo + page_size;
    const exit5 = idroid_cpu_run(eng);
    try std.testing.expectEqual(@as(u32, @intFromEnum(c_api.CExitKind.svc)), exit5.kind);
    try std.testing.expectEqual(@as(u64, 37), rw_slot.*);

    // Single-run loop promotion test: 10 iterations promotes loop body at 0x104 on iter 4!
    regs.pc = guest_lo + 0x100;
    regs.x[0] = 10;
    const exit_loop = idroid_cpu_run(eng);
    try std.testing.expectEqual(@as(u32, @intFromEnum(c_api.CExitKind.svc)), exit_loop.kind);
    try std.testing.expectEqual(@as(u64, 55), regs.x[2]);
    try std.testing.expect(pg.blocks[65] >= dispatch.arena_reserved_bytes); // loop header 0x104 promoted!
    try std.testing.expectEqual(@as(u32, 0), pg.blocks[64]); // 1-shot cold setup 0x100 stayed cold!

    // Hardware SIGSEGV fault recovery in BOTH cold tier (visits 1-3) and promoted JIT tier (visit 4)!
    var sa = std.c.Sigaction{
        .handler = .{ .sigaction = tierTestSigsegvHandler },
        .mask = std.mem.zeroes(std.c.sigset_t),
        .flags = std.c.SA.SIGINFO | std.c.SA.NODEFER,
    };
    var old_sa: std.c.Sigaction = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.sigaction(std.c.SIG.SEGV, &sa, &old_sa));
    defer _ = std.c.sigaction(std.c.SIG.SEGV, &old_sa, null);
    g_tier_test_engine = eng;
    defer g_tier_test_engine = null;

    for (1..5) |visit| {
        regs.pc = guest_lo + 0x200;
        regs.x[0] = 0xcafe;
        regs.x[1] = guest_lo + page_size * 2 + 0x80; // PROT_NONE page 2!
        const fexit = idroid_cpu_run(eng);
        try std.testing.expectEqual(@as(u32, @intFromEnum(c_api.CExitKind.fault_permission)), fexit.kind);
        try std.testing.expectEqual(@as(u32, 2), fexit.access); // WRITE
        try std.testing.expectEqual(guest_lo + page_size * 2 + 0x80, fexit.fault_addr);
        try std.testing.expectEqual(guest_lo + 0x200, regs.pc);
        if (visit < 4) {
            try std.testing.expectEqual(@as(u32, 0), pg.blocks[128]);
        } else {
            try std.testing.expect(pg.blocks[128] >= dispatch.arena_reserved_bytes);
        }
    }
}

var g_dual_va_view_b: ?*const global_cache.GlobalCodeCache = null;
var g_dual_va_machine: ?*Machine = null;

fn dualVaSigsegvHandler(_: std.c.SIG, info: *const std.c.siginfo_t, uctx_raw: ?*anyopaque) callconv(.c) void {
    const uctx: *LinuxX64UContext = @ptrCast(@alignCast(uctx_raw.?));
    const rip: u64 = @bitCast(uctx.gregs[REG_RIP]);
    const fault_addr: u64 = @intFromPtr(info.fields.sigfault.addr);
    const err_reg: u64 = @bitCast(uctx.gregs[REG_ERR]);
    const is_write = (err_reg & 2) != 0;
    const gc = g_dual_va_view_b orelse std.c.abort();
    const m = g_dual_va_machine orelse std.c.abort();
    const site = gc.findFaultSite(@intCast(rip)) orelse std.c.abort();
    const probes = @import("direct_mem.zig").probeRange();
    m.exit = .{
        .fault = .{
            .address = fault_addr -% m.direct_base,
            .access = if (site.is_store or is_write) .write else .read,
            .kind = .permission,
        },
    };
    m.regs.pc = site.guest_pc;
    uctx.gregs[REG_RAX] = @bitCast(site.guest_pc);
    uctx.gregs[REG_RIP] = @bitCast(if (site.restore_rbx) probes.jit_recover_rbx else probes.jit_recover);
}

test "MemOpt Phase 2: Dual-VA relocation (compile in viewA, execute & fault-recover in viewB)" {
    if (builtin.os.tag != .linux or builtin.cpu.arch != .x86_64) return;

    const page_size: usize = 4096;
    // Guest memory: page 0 (RO code), page 1 (RO code), page 2 (RW data), page 3 (PROT_NONE fault page)
    const guest_raw = std.c.mmap(null, page_size * 4, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    try std.testing.expect(guest_raw != std.c.MAP_FAILED);
    defer _ = std.c.munmap(@alignCast(guest_raw), page_size * 4);

    const guest_host_base: usize = @intFromPtr(guest_raw);
    const guest_lo: u64 = 0x5_0000_0000;
    const guest_hi: u64 = guest_lo + page_size * 4;
    const direct_base: u64 = @as(u64, guest_host_base) -% guest_lo;

    try std.testing.expectEqual(@as(c_int, 0), std.c.mprotect(@ptrFromInt(guest_host_base + page_size * 3), page_size, .{}));

    const p0: [*]u32 = @ptrFromInt(guest_host_base);
    const p1: [*]u32 = @ptrFromInt(guest_host_base + page_size);
    const rw_val: *u64 = @ptrFromInt(guest_host_base + page_size * 2);
    rw_val.* = 100;

    // Page 0:
    //   0x00: ldr x3, [x1]        ; 0xf9400023 (load 100 from RW page 2 -> emits FaultSite!)
    //   0x04: add x0, x0, x3      ; 0x8b030000
    //   0x08: b +8 (0x10)         ; 0x14000002 (same-page B!)
    //   0x0c: add x0, x0, #999    ; 0x910f9c00 (skipped)
    //   0x10: bl Page1+0x00       ; 0x94000000 | 1020 (cross-page BL -> RAS push + cross-page direct slot!)
    //   0x14: add x0, x0, #5      ; 0x91001400 (return target)
    //   0x18: blr x2              ; 0xd63f0040 (indirect BLR -> Page1+0x10)
    //   0x1c: str x0, [x1]        ; 0xf9000020 (store result -> emits FaultSite!)
    //   0x20: svc #0x80           ; 0xd4001001 (callHandler RIP-relative Op + [r12 + jit_handler]!)
    p0[0] = 0xf9400023;
    p0[1] = 0x8b030000;
    p0[2] = 0x14000002;
    p0[3] = 0x910f9c00;
    p0[4] = 0x94000000 | 1020;
    p0[5] = 0x91001400;
    p0[6] = 0xd63f0040;
    p0[7] = 0xf9000020;
    p0[8] = 0xd4001001;

    // Page 0 + 0x100 (idx 64): faulting store for FaultSite recovery test through viewB
    //   0x100: str x0, [x1]       ; 0xf9000020
    //   0x104: svc #0x80          ; 0xd4001001
    p0[64] = 0xf9000020;
    p0[65] = 0xd4001001;

    // Page 1:
    //   0x00: add x0, x0, #7      ; 0x91001c00
    //   0x04: b +0x1c (0x20)      ; 0x14000007 (same-page B!)
    //   0x10 (idx 4): add x0, x0, #3 ; 0x91000c00
    //   0x14 (idx 5): ret         ; 0xd65f03c0 (RAS return!)
    //   0x20 (idx 8): add x0, x0, #11 ; 0x91002c00
    //   0x24 (idx 9): ret         ; 0xd65f03c0 (RAS return!)
    p1[0] = 0x91001c00;
    p1[1] = 0x14000007;
    p1[4] = 0x91000c00;
    p1[5] = 0xd65f03c0;
    p1[8] = 0x91002c00;
    p1[9] = 0xd65f03c0;

    const ro_pairs = [_]u64{ guest_lo, guest_lo + page_size * 2 };
    var view_a: global_cache.GlobalCodeCache = .{};
    const fd = try view_a.initTestMemfd(&ro_pairs, 1, 1);
    defer _ = std.c.close(fd);
    defer view_a.deinitView();

    var view_b: global_cache.GlobalCodeCache = .{};
    try view_b.attachTestMemfd(fd);
    defer view_b.deinitView();

    const base_a = view_a.base.load(.acquire);
    const base_b = view_b.base.load(.acquire);
    try std.testing.expect(base_a != 0 and base_b != 0 and base_a != base_b);

    var m_compile: Machine = .{};
    defer m_compile.deinit();
    m_compile.direct_memory = true;
    m_compile.direct_base = direct_base;
    m_compile.guest_lo = guest_lo;
    m_compile.guest_hi = guest_hi;
    m_compile.budget = dispatch.poll_interval;
    translate.initMachineHandlers(&m_compile);

    // Compile all blocks strictly through viewA!
    try std.testing.expect((try view_a.compileAndGet(&m_compile, guest_lo + page_size + 0x20)) != null);
    try std.testing.expect((try view_a.compileAndGet(&m_compile, guest_lo + page_size)) != null);
    try std.testing.expect((try view_a.compileAndGet(&m_compile, guest_lo + page_size + 0x10)) != null);
    try std.testing.expect((try view_a.compileAndGet(&m_compile, guest_lo + 0x14)) != null);
    try std.testing.expect((try view_a.compileAndGet(&m_compile, guest_lo + 0x1c)) != null);
    try std.testing.expect((try view_a.compileAndGet(&m_compile, guest_lo)) != null);
    try std.testing.expect((try view_a.compileAndGet(&m_compile, guest_lo + 0x100)) != null);

    // Now execute on a fresh Machine strictly through viewB (different VA!)
    var m_exec: Machine = .{};
    defer m_exec.deinit();
    m_exec.direct_memory = true;
    m_exec.direct_base = direct_base;
    m_exec.guest_lo = guest_lo;
    m_exec.guest_hi = guest_hi;
    m_exec.budget = dispatch.poll_interval;
    translate.initMachineHandlers(&m_exec);

    // Populate viewB's RecentEntry for page 1 so indirect BLR chains natively too.
    _ = view_b.lookupBlockLockFree(&m_exec, guest_lo + page_size + 0x10).?;
    const entry_b = view_b.lookupBlockLockFree(&m_exec, guest_lo).?;
    const exec_b = view_b.execBase();
    try std.testing.expect(@intFromPtr(entry_b) >= exec_b and @intFromPtr(entry_b) < exec_b + global_cache.arena_bytes);

    m_exec.regs.pc = guest_lo;
    m_exec.regs.x[0] = 10;
    m_exec.regs.x[1] = guest_lo + page_size * 2;
    m_exec.regs.x[2] = guest_lo + page_size + 0x10;
    m_exec.exit = .none;

    const next_pc = entry_b(&m_exec);
    try std.testing.expectEqual(machine.Exit{ .supervisor_call = 0x80 }, m_exec.exit);
    try std.testing.expectEqual(guest_lo + 0x24, next_pc);
    // 10 + 100 (ldr) + 7 (Page1+0) + 11 (Page1+0x20) + 5 (Page0+0x14) + 3 (Page1+0x10) = 136
    try std.testing.expectEqual(@as(u64, 136), m_exec.regs.x[0]);
    try std.testing.expectEqual(@as(u64, 136), rw_val.*);

    // Verify RAS entries recorded viewB's arena_base and viewB's slot_ptr (ZERO viewA pointers!).
    var saw_ras = false;
    for (m_exec.ras) |re| {
        if (re.ret_pc != 0) {
            try std.testing.expectEqual(exec_b, re.arena_base);
            try std.testing.expect(re.slot_ptr >= base_b and re.slot_ptr < base_b + global_cache.total_bytes);
            saw_ras = true;
        }
    }
    try std.testing.expect(saw_ras);

    // Verify real hardware SIGSEGV FaultSite recovery through viewB!
    var sa = std.c.Sigaction{
        .handler = .{ .sigaction = dualVaSigsegvHandler },
        .mask = std.mem.zeroes(std.c.sigset_t),
        .flags = std.c.SA.SIGINFO | std.c.SA.NODEFER,
    };
    var old_sa: std.c.Sigaction = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.sigaction(std.c.SIG.SEGV, &sa, &old_sa));
    defer _ = std.c.sigaction(std.c.SIG.SEGV, &old_sa, null);
    g_dual_va_view_b = &view_b;
    g_dual_va_machine = &m_exec;
    defer {
        g_dual_va_view_b = null;
        g_dual_va_machine = null;
    }

    const fault_block_b = view_b.lookupBlockLockFree(&m_exec, guest_lo + 0x100).?;
    m_exec.regs.pc = guest_lo + 0x100;
    m_exec.regs.x[0] = 0xbeef;
    m_exec.regs.x[1] = guest_lo + page_size * 3 + 0x40; // PROT_NONE page 3!
    m_exec.exit = .none;
    m_exec.budget = dispatch.poll_interval;
    const fault_ret = fault_block_b(&m_exec);
    try std.testing.expectEqual(guest_lo + 0x100, fault_ret);
    try std.testing.expectEqual(machine.Exit{
        .fault = .{
            .address = guest_lo + page_size * 3 + 0x40,
            .access = .write,
            .kind = .permission,
        },
    }, m_exec.exit);
}

test "MemOpt Phase 2: ro_ranges routing, tiering threshold=2, and clean setEnabled(false) detach" {
    if (builtin.os.tag != .linux or builtin.cpu.arch != .x86_64) return;

    const prev_thresh = shared_cache.setTierThreshold(4);
    defer _ = shared_cache.setTierThreshold(prev_thresh);

    const page_size: usize = 4096;
    // Page 0: inside ro_ranges (simulated dyld_shared_cache)
    // Page 1: outside ro_ranges (simulated app executable)
    // Page 2: PROT_NONE for fault recovery verification
    const raw = std.c.mmap(null, page_size * 3, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    try std.testing.expect(raw != std.c.MAP_FAILED);
    defer _ = std.c.munmap(@alignCast(raw), page_size * 3);

    const host_base: usize = @intFromPtr(raw);
    const guest_lo: u64 = 0x5_2000_0000;
    const guest_hi: u64 = guest_lo + page_size * 3;
    const direct_base: u64 = @as(u64, host_base) -% guest_lo;
    try std.testing.expectEqual(@as(c_int, 0), std.c.mprotect(@ptrFromInt(host_base + page_size * 2), page_size, .{}));

    const p0: [*]u32 = @ptrFromInt(host_base);
    const p1: [*]u32 = @ptrFromInt(host_base + page_size);
    // Page 0 (in ro_ranges): add x0, x0, #1; svc #0x80
    p0[0] = 0x91000400;
    p0[1] = 0xd4001001;
    // Page 0 + 0x40 (idx 16): str x0, [x1]; svc #0x80 (faulting store inside global cache!)
    p0[16] = 0xf9000020;
    p0[17] = 0xd4001001;
    // Page 1 (outside ro_ranges): add x0, x0, #2; svc #0x80
    p1[0] = 0x91000800;
    p1[1] = 0xd4001001;

    const sc = &shared_cache.global;
    const gc = &global_cache.global;
    gc.deinitView();
    defer gc.deinitView();
    sc.flushBlocking(false);
    defer sc.flushBlocking(false);

    const ro_pairs = [_]u64{ guest_lo, guest_lo + page_size };
    try std.testing.expectEqual(@as(c_int, 1), idroid_cpu_global_cache_init(&ro_pairs, 1, 1, null));
    try std.testing.expect(gc.isEnabled());
    try std.testing.expect(gc.containsPc(guest_lo));
    try std.testing.expect(!gc.containsPc(guest_lo + page_size));

    const cfg: c_api.CConfig = .{
        .mode = @intFromEnum(c_api.CMode.jit),
        .direct_memory = 1,
        .direct_base = direct_base,
        .guest_lo = guest_lo,
        .guest_hi = guest_hi,
        .clock_ns_fn = null,
        .clock_ctx = null,
    };
    const eng = idroid_cpu_create(&cfg).?;
    defer idroid_cpu_destroy(eng);
    const regs = idroid_cpu_regs(eng).?;

    // Visit 1 to ro_ranges PC: cold-interpreted (global threshold = 2) -> 0 compiled in either cache.
    regs.pc = guest_lo;
    regs.x[0] = 10;
    try std.testing.expectEqual(@as(u32, @intFromEnum(c_api.CExitKind.svc)), idroid_cpu_run(eng).kind);
    try std.testing.expectEqual(@as(u64, 11), regs.x[0]);
    try std.testing.expectEqual(@as(u32, 0), gc.snapshotStats().pages_used);
    try std.testing.expectEqual(@as(usize, 0), sc.pages.count());

    // Visits up to default_global_tier_threshold: promotes into global_cache (NOT private shared_cache!).
    for (1..global_cache.default_global_tier_threshold + 1) |_| {
        regs.pc = guest_lo;
        regs.x[0] = 20;
        try std.testing.expectEqual(@as(u32, @intFromEnum(c_api.CExitKind.svc)), idroid_cpu_run(eng).kind);
        try std.testing.expectEqual(@as(u64, 21), regs.x[0]);
    }
    try std.testing.expectEqual(@as(u32, 1), gc.snapshotStats().pages_used);
    try std.testing.expectEqual(@as(usize, 0), sc.pages.count());

    // Verify hardware SIGSEGV fault recovery in global_cache via idroid_cpu_handle_fault!
    var sa = std.c.Sigaction{
        .handler = .{ .sigaction = tierTestSigsegvHandler },
        .mask = std.mem.zeroes(std.c.sigset_t),
        .flags = std.c.SA.SIGINFO | std.c.SA.NODEFER,
    };
    var old_sa: std.c.Sigaction = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.sigaction(std.c.SIG.SEGV, &sa, &old_sa));
    defer _ = std.c.sigaction(std.c.SIG.SEGV, &old_sa, null);
    g_tier_test_engine = eng;
    defer g_tier_test_engine = null;

    for (0..global_cache.default_global_tier_threshold + 1) |_| {
        regs.pc = guest_lo + 0x40;
        regs.x[0] = 0x1234;
        regs.x[1] = guest_lo + page_size * 2 + 0x10;
        const fexit = idroid_cpu_run(eng);
        try std.testing.expectEqual(@as(u32, @intFromEnum(c_api.CExitKind.fault_permission)), fexit.kind);
        try std.testing.expectEqual(guest_lo + page_size * 2 + 0x10, fexit.fault_addr);
        try std.testing.expectEqual(guest_lo + 0x40, regs.pc);
    }
    try std.testing.expect(gc.snapshotStats().fault_sites >= 1);
    try std.testing.expectEqual(@as(usize, 0), sc.pages.count());

    // Visits 1..4 to non-ro_ranges PC (page 1): promotes into private shared_cache on visit 4!
    for (1..5) |visit| {
        regs.pc = guest_lo + page_size;
        regs.x[0] = 30;
        try std.testing.expectEqual(@as(u32, @intFromEnum(c_api.CExitKind.svc)), idroid_cpu_run(eng).kind);
        try std.testing.expectEqual(@as(u64, 32), regs.x[0]);
        if (visit < 4) {
            try std.testing.expectEqual(@as(usize, 0), sc.pages.count());
        } else {
            try std.testing.expectEqual(@as(usize, 1), sc.pages.count());
        }
    }
    try std.testing.expectEqual(@as(u32, 1), gc.snapshotStats().pages_used);

    // Now detach via idroid_cpu_global_cache_set_enabled(0)!
    // Must invalidate RecentEntry/RAS via generation bump and route ro_ranges PC to private cache!
    const gen_before = sc.generation.load(.acquire);
    idroid_cpu_global_cache_set_enabled(0);
    try std.testing.expect(!gc.isEnabled());
    try std.testing.expect(sc.generation.load(.acquire) > gen_before);

    // 4 visits to guest_lo now promote into private shared_cache!
    for (1..5) |visit| {
        regs.pc = guest_lo;
        regs.x[0] = 40;
        try std.testing.expectEqual(@as(u32, @intFromEnum(c_api.CExitKind.svc)), idroid_cpu_run(eng).kind);
        try std.testing.expectEqual(@as(u64, 41), regs.x[0]);
        if (visit < 4) {
            try std.testing.expect(sc.lookupPageLockFree(guest_lo) == null);
        } else {
            try std.testing.expect(sc.lookupPageLockFree(guest_lo) != null);
        }
    }
}

test "MemOpt Phase 2: crash-safe cross-process compile_lock recovers from dead owner PID" {
    if (builtin.os.tag != .linux or builtin.cpu.arch != .x86_64) return;

    // Fork and reap a trivial child to obtain a 100% guaranteed dead host PID.
    const child_pid = std.c.fork();
    try std.testing.expect(child_pid >= 0);
    if (child_pid == 0) {
        std.c._exit(0);
    }
    var status: c_int = 0;
    try std.testing.expectEqual(child_pid, std.c.waitpid(child_pid, &status, 0));
    const dead_pid: u32 = @intCast(child_pid);

    const ro_pairs = [_]u64{ 0x6_0000_0000, 0x6_0001_0000 };
    var gc: global_cache.GlobalCodeCache = .{};
    const fd = try gc.initTestMemfd(&ro_pairs, 1, 1);
    defer _ = std.c.close(fd);
    defer gc.deinitView();

    const hdr = global_cache.GlobalCodeCache.headerPtr(gc.base.load(.acquire));
    const prev_used = hdr.executable_used.load(.acquire);
    // Simulate a SIGKILL'd compiler process abandoning compile_lock!
    hdr.compile_lock.store(dead_pid, .release);

    const recovered = gc.acquireLock();
    try std.testing.expect(recovered);
    const my_pid: u32 = @intCast(std.c.getpid());
    try std.testing.expectEqual(my_pid, hdr.compile_lock.load(.acquire));
    // Recovery skips past any partially written bytes/FaultSites from the dead compiler.
    try std.testing.expect(hdr.executable_used.load(.acquire) >= prev_used + translate.max_bytes);

    gc.releaseLock();
    try std.testing.expectEqual(@as(u32, 0), hdr.compile_lock.load(.acquire));

    // Normal uncontended fast-path acquire returns false (no recovery).
    try std.testing.expect(!gc.acquireLock());
    gc.releaseLock();
}

test "recent lookup separates aligned and adjacent cross-page targets" {
    const stride = dispatch.recent_size;
    for (0..4096) |i| {
        const page: u64 = 0x100000 + i;
        const idx = dispatch.recentIndex(page);
        try std.testing.expect(idx != dispatch.recentIndex(page + stride));
        try std.testing.expect(idx != dispatch.recentIndex(page + stride + 1));
        try std.testing.expect(idx != dispatch.recentIndex(page + stride - 1));
    }
}
