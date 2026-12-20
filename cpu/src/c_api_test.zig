// SPDX-License-Identifier: GPL-3.0-or-later
const std = @import("std");
const builtin = @import("builtin");
const c_api = @import("c_api.zig");

extern fn idroid_cpu_create(cfg: ?*const c_api.CConfig) callconv(.c) ?*c_api.EngineWrapper;
extern fn idroid_cpu_destroy(engine: ?*c_api.EngineWrapper) callconv(.c) void;
extern fn idroid_cpu_regs(engine: ?*c_api.EngineWrapper) callconv(.c) ?*c_api.CRegs;
extern fn idroid_cpu_run(engine: ?*c_api.EngineWrapper) callconv(.c) c_api.CExit;
extern fn idroid_cpu_invalidate_range(guest_addr: u64, len: u64) callconv(.c) void;
extern fn idroid_cpu_handle_fault(
    engine: ?*c_api.EngineWrapper,
    rip: u64,
    host_fault_addr: u64,
    is_write: bool,
    out_recovery_rip: ?*u64,
    out_recovery_rax: ?*u64,
) callconv(.c) bool;

test "direct memory mode with relocatable base (JIT and Interpreter)" {
    if (builtin.os.tag != .linux) return;

    const guest_lo: u64 = 0x1_0000_0000;
    const guest_hi: u64 = 0x1_0001_0000;
    const page_size: usize = 4096;

    // Allocate 3 host pages:
    //   page 0: RX code + RO data (tests LDP W0, W1 from PROT_READ!)
    //   page 1: RW stack / data
    //   page 2: PROT_NONE (guard page to test SIGSEGV fault recovery)
    const raw = std.c.mmap(null, page_size * 3, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    try std.testing.expect(raw != std.c.MAP_FAILED);
    defer _ = std.c.munmap(@alignCast(raw), page_size * 3);
    defer idroid_cpu_invalidate_range(guest_lo, page_size * 3);

    const host_base: usize = @intFromPtr(raw);
    const direct_base: u64 = @as(u64, host_base) -% guest_lo;

    const code: [*]u32 = @ptrCast(@alignCast(raw));
    // AArch64 program at guest_lo:
    //   0x00: ldr x1, [x0]            ; 0xf9400001 (read 64-bit from data)
    //   0x04: ldp w2, w3, [x4]        ; 0x29400c82 (read 32-bit pair from RO page!)
    //   0x08: add x0, x1, x2          ; 0x8b020020
    //   0x0c: add x0, x0, x3          ; 0x8b030000
    //   0x10: mrs x5, cntfrq_el0      ; 0xd53be005 (must be 24_000_000)
    //   0x14: mrs x6, tpidrro_el0     ; 0xd53bd066
    //   0x18: svc #0x80               ; 0xd4001001
    code[0] = 0xf9400001;
    code[1] = 0x29400c82;
    code[2] = 0x8b020020;
    code[3] = 0x8b030000;
    code[4] = 0xd53be005;
    code[5] = 0xd53bd066;
    code[6] = 0xd4001001;
    // Put pair (100, 200) at offset 0x100 on the RO page!
    const ro_pair: [*]u32 = @ptrFromInt(host_base + 0x100);
    ro_pair[0] = 100;
    ro_pair[1] = 200;

    // Make page 0 strictly PROT_READ (proves LDP W2, W3 never writes to RO memory!)
    try std.testing.expectEqual(@as(c_int, 0), std.c.mprotect(@alignCast(raw), page_size, .{ .READ = true }));
    // Make page 2 PROT_NONE
    try std.testing.expectEqual(@as(c_int, 0), std.c.mprotect(@ptrFromInt(host_base + page_size * 2), page_size, .{}));

    // Put 1000 in page 1 (RW data)
    const rw_data: *u64 = @ptrFromInt(host_base + page_size);
    rw_data.* = 1000;

    for ([_]u32{ 0, 1 }) |mode| {
        const cfg: c_api.CConfig = .{
            .mode = mode,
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
        regs.pc = guest_lo;
        regs.sp = guest_lo + page_size + 0x800;
        regs.x[0] = guest_lo + page_size;
        regs.x[4] = guest_lo + 0x100;
        regs.tpidrro_el0 = 0x1_2345_6780;

        const exit = idroid_cpu_run(eng);
        try std.testing.expectEqual(@as(u32, @intFromEnum(c_api.CExitKind.svc)), exit.kind);
        try std.testing.expectEqual(@as(u32, 0x80), exit.imm);
        try std.testing.expectEqual(@as(u64, 1300), regs.x[0]);
        try std.testing.expectEqual(@as(u64, 24_000_000), regs.x[5]);
        try std.testing.expectEqual(@as(u64, 0x1_2345_6780), regs.x[6]);
        try std.testing.expectEqual(guest_lo + 0x1c, regs.pc);
    }
}

var g_test_engine: ?*c_api.EngineWrapper = null;

// Linux x86-64 glibc ucontext_t prefix up to gregs[23].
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

fn testSigsegvHandler(_: std.c.SIG, info: *const std.c.siginfo_t, uctx_raw: ?*anyopaque) callconv(.c) void {
    const uctx: *LinuxX64UContext = @ptrCast(@alignCast(uctx_raw.?));
    const rip: u64 = @bitCast(uctx.gregs[REG_RIP]);
    const fault_addr: u64 = @intFromPtr(info.fields.sigfault.addr);
    const err_reg: u64 = @bitCast(uctx.gregs[REG_ERR]);
    const is_write = (err_reg & 2) != 0;
    var rec_rip: u64 = 0;
    var rec_rax: u64 = 0;
    if (idroid_cpu_handle_fault(g_test_engine, rip, fault_addr, is_write, &rec_rip, &rec_rax)) {
        uctx.gregs[REG_RIP] = @bitCast(rec_rip);
        if (rec_rax != 0) uctx.gregs[REG_RAX] = @bitCast(rec_rax);
        return;
    }
    std.c.abort();
}

test "hardware SIGSEGV fault recovery in direct mode (JIT and Interpreter)" {
    if (builtin.os.tag != .linux or builtin.cpu.arch != .x86_64) return;
    const prev_tier = c_api.shared_cache_mod.setTierThreshold(0);
    defer _ = c_api.shared_cache_mod.setTierThreshold(prev_tier);

    const guest_lo: u64 = 0x1_0000_0000;
    const guest_hi: u64 = 0x1_0001_0000;
    const page_size: usize = 4096;

    const raw = std.c.mmap(null, page_size * 2, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    try std.testing.expect(raw != std.c.MAP_FAILED);
    defer _ = std.c.munmap(@alignCast(raw), page_size * 2);
    defer idroid_cpu_invalidate_range(guest_lo, page_size * 2);

    const host_base: usize = @intFromPtr(raw);
    const direct_base: u64 = @as(u64, host_base) -% guest_lo;

    const code: [*]u32 = @ptrCast(@alignCast(raw));
    // 0x00: str x1, [x0]  ; 0xf9000001 -> faults on PROT_NONE page 1!
    // 0x04: svc #0x80     ; 0xd4001001
    code[0] = 0xf9000001;
    code[1] = 0xd4001001;

    try std.testing.expectEqual(@as(c_int, 0), std.c.mprotect(@ptrFromInt(host_base + page_size), page_size, .{}));

    var sa = std.c.Sigaction{
        .handler = .{ .sigaction = testSigsegvHandler },
        .mask = std.mem.zeroes(std.c.sigset_t),
        .flags = std.c.SA.SIGINFO | std.c.SA.NODEFER,
    };
    var old_sa: std.c.Sigaction = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.sigaction(std.c.SIG.SEGV, &sa, &old_sa));
    defer _ = std.c.sigaction(std.c.SIG.SEGV, &old_sa, null);

    for ([_]u32{ 0, 1 }) |mode| {
        const cfg: c_api.CConfig = .{
            .mode = mode,
            .direct_memory = 1,
            .direct_base = direct_base,
            .guest_lo = guest_lo,
            .guest_hi = guest_hi,
            .clock_ns_fn = null,
            .clock_ctx = null,
        };
        const eng = idroid_cpu_create(&cfg).?;
        defer idroid_cpu_destroy(eng);
        g_test_engine = eng;
        defer g_test_engine = null;

        const regs = idroid_cpu_regs(eng).?;
        regs.pc = guest_lo;
        regs.x[0] = guest_lo + page_size + 0x40;
        regs.x[1] = 0xdeadbeef;

        const exit = idroid_cpu_run(eng);
        try std.testing.expectEqual(@as(u32, @intFromEnum(c_api.CExitKind.fault_permission)), exit.kind);
        try std.testing.expectEqual(@as(u32, 2), exit.access); // WRITE
        try std.testing.expectEqual(guest_lo + page_size + 0x40, exit.fault_addr);
        try std.testing.expectEqual(guest_lo, regs.pc);
    }
}

test "C API: shared JIT cache multi-threaded indirect call/ret" {
    const page_size: usize = 0x4000;
    const raw = try std.testing.allocator.alignedAlloc(u8, .fromByteUnits(page_size), page_size * 2);
    defer std.testing.allocator.free(raw);
    @memset(raw, 0);

    const guest_lo: u64 = 0x2_0000_0000;
    const direct_base: u64 = @intFromPtr(raw.ptr) -% guest_lo;

    // Page 0: loop N times calling helper on Page 1 via BLR X2, then SVC #0x80
    //   0: mov x3, #0            ; sum
    //   4: mov x4, #500          ; count
    //   8: blr x2                ; call page 1 helper (adds x0 to x3, returns via RET)
    //  12: subs x4, x4, #1
    //  16: b.ne -8               ; back to 8
    //  20: svc #0x80
    const p0: [*]u32 = @ptrCast(@alignCast(raw.ptr));
    p0[0] = 0xd2800003; // mov x3, #0
    p0[1] = 0xd2803e84; // mov x4, #500
    p0[2] = 0xd63f0040; // blr x2
    p0[3] = 0xf1000484; // subs x4, x4, #1
    p0[4] = 0x54ffffc1; // b.ne -8
    p0[5] = 0xd4001001; // svc #0x80

    // Page 1: add x3, x3, x0 ; ret
    const p1: [*]u32 = @ptrCast(@alignCast(raw.ptr + page_size));
    p1[0] = 0x8b000063; // add x3, x3, x0
    p1[1] = 0xd65f03c0; // ret

    const WorkerCtx = struct {
        direct_base: u64,
        guest_lo: u64,
        guest_hi: u64,
        step: u64,
        result: u64 = 0,
        exit_kind: u32 = 0,
    };

    const runWorker = struct {
        fn entry(ctx: *WorkerCtx) void {
            const cfg: c_api.CConfig = .{
                .mode = @intFromEnum(c_api.CMode.jit),
                .direct_memory = 1,
                .direct_base = ctx.direct_base,
                .guest_lo = ctx.guest_lo,
                .guest_hi = ctx.guest_hi,
                .clock_ns_fn = null,
                .clock_ctx = null,
            };
            const eng = idroid_cpu_create(&cfg).?;
            defer idroid_cpu_destroy(eng);
            const regs = idroid_cpu_regs(eng).?;
            regs.pc = ctx.guest_lo;
            regs.x[0] = ctx.step;
            regs.x[2] = ctx.guest_lo + page_size;
            const exit = idroid_cpu_run(eng);
            ctx.exit_kind = exit.kind;
            ctx.result = regs.x[3];
        }
    }.entry;

    var ctxs: [4]WorkerCtx = undefined;
    var threads: [4]std.Thread = undefined;
    for (0..4) |i| {
        ctxs[i] = .{
            .direct_base = direct_base,
            .guest_lo = guest_lo,
            .guest_hi = guest_lo + page_size * 2,
            .step = @as(u64, i + 1) * 3,
        };
        threads[i] = try std.Thread.spawn(.{}, runWorker, .{&ctxs[i]});
    }
    for (&threads) |*t| t.join();

    for (0..4) |i| {
        try std.testing.expectEqual(@as(u32, @intFromEnum(c_api.CExitKind.svc)), ctxs[i].exit_kind);
        try std.testing.expectEqual(@as(u64, (i + 1) * 3 * 500), ctxs[i].result);
    }
}

test "JIT parity: PAC, XPAC, reg-offset loads/stores, LSE atomics, regcache" {
    if (builtin.os.tag != .linux) return;
    const prev_tier = c_api.shared_cache_mod.setTierThreshold(0);
    defer _ = c_api.shared_cache_mod.setTierThreshold(prev_tier);

    const guest_lo: u64 = 0x1_0000_0000;
    const page_size: usize = 4096;
    const raw = std.c.mmap(null, page_size * 2, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    try std.testing.expect(raw != std.c.MAP_FAILED);
    defer _ = std.c.munmap(@alignCast(raw), page_size * 2);
    defer idroid_cpu_invalidate_range(guest_lo, page_size * 2);

    const host_base: usize = @intFromPtr(raw);
    const direct_base: u64 = @as(u64, host_base) -% guest_lo;
    const code: [*]u32 = @ptrCast(@alignCast(raw));

    // Helper callee at offset 0x100:
    //   0x100: pacibsp                  ; 0xd503237f
    //   0x104: add x1, x1, #7           ; 0x91001c21
    //   0x108: autibsp                  ; 0xd50323ff
    //   0x10c: retab                    ; 0xd65f0fff
    const callee_idx = 0x100 / 4;
    code[callee_idx + 0] = 0xd503237f;
    code[callee_idx + 1] = 0x91001c21;
    code[callee_idx + 2] = 0xd50323ff;
    code[callee_idx + 3] = 0xd65f0fff;

    // Main sequence at 0x00:
    //   0x00: pacibsp                          ; 0xd503237f
    //   0x04: stp x29, x30, [sp, #-16]!        ; 0xa9bf7bfd
    //   0x08: blraaz x2                        ; 0xd63f085f (calls 0x100 -> x1 += 7)
    //   0x0c: str x1, [x0, x3, lsl #3]         ; 0xf8237801 (reg-offset store!)
    //   0x10: ldr x4, [x0, x3, lsl #3]         ; 0xf8637804 (reg-offset load!)
    //   0x14: mov x5, #10                      ; 0xd2800145
    //   0x18: ldaddal x5, x6, [x0]             ; 0xf8e50006 (x6 = old [x0], [x0] += 10)
    //   0x1c: mov x7, #99                      ; 0xd2800c67
    //   0x20: casal x6, x7, [x0]               ; 0xc8e6fc07 (expected != [x0], fails, x6 = [x0])
    //   0x24: casal x6, x7, [x0]               ; 0xc8e6fc07 (matches, [x0] = 99)
    //   0x28: mov x8, #0x3                     ; 0xd2800068
    //   0x2c: ldclral x8, x9, [x0]             ; 0xf8e81009 (x9 = 99, [x0] = 99 & ~3 = 96)
    //   0x30: mov x10, #0x5                    ; 0xd28000aa
    //   0x34: ldsetal x10, x11, [x0]           ; 0xf8ea300b (x11 = 96, [x0] = 96 | 5 = 101)
    //   0x38: swpal x1, x12, [x0]              ; 0xf8e1800c (x12 = 101, [x0] = x1)
    //   0x3c: ldraa x13, [x0, #8]              ; 0xf820040d ([x0 + 8])
    //   0x40: xpaci x14                        ; 0xdac143ee
    //   0x44: xpacd x15                        ; 0xdac147ef
    //   0x48: dmb ish                          ; 0xd5033bbf
    //   0x4c: ldar x16, [x0]                   ; 0xc8dffc10
    //   0x50: ldp x29, x30, [sp], #16          ; 0xa8c17bfd
    //   0x54: svc #0x80                        ; 0xd4001001
    const prog = [_]u32{
        0xd503237f,
        0xa9bf7bfd,
        0xd63f085f,
        0xf8237801,
        0xf8637804,
        0xd2800145,
        0xf8e50006,
        0xd2800c67,
        0xc8e6fc07,
        0xc8e6fc07,
        0xd2800068,
        0xf8e81009,
        0xd28000aa,
        0xf8ea300b,
        0xf8e1800c,
        0xf820140d,
        0xdac143ee,
        0xdac147ef,
        0xd5033bbf,
        0xc8dffc10,
        0xa8c17bfd,
        0xd4001001,
    };
    for (prog, 0..) |w, i| code[i] = w;

    var results: [2][20]u64 = undefined;
    var mem_results: [2][2]u64 = undefined;

    for ([_]u32{ 0, 1 }, 0..) |mode, idx| {
        const data: [*]u64 = @ptrFromInt(host_base + page_size);
        data[0] = 40;
        data[1] = 0x1122_3344_5566_7788;
        data[2] = 0;

        const cfg: c_api.CConfig = .{
            .mode = mode,
            .direct_memory = 1,
            .direct_base = direct_base,
            .guest_lo = guest_lo,
            .guest_hi = guest_lo + page_size * 2,
            .clock_ns_fn = null,
            .clock_ctx = null,
        };
        const eng = idroid_cpu_create(&cfg).?;
        defer idroid_cpu_destroy(eng);

        const regs = idroid_cpu_regs(eng).?;
        regs.pc = guest_lo;
        regs.sp = guest_lo + page_size + 0x800;
        regs.x[0] = guest_lo + page_size;
        regs.x[1] = 5;
        regs.x[2] = guest_lo + 0x100;
        regs.x[3] = 2; // index 2 -> offset 16
        regs.x[14] = 0xab12_3456_789a_bcde; // lower PAC ptr
        regs.x[15] = 0xab12_3456_789a_bcde; // lower data PAC ptr with top tag byte 0xab

        const exit = idroid_cpu_run(eng);
        try std.testing.expectEqual(@as(u32, @intFromEnum(c_api.CExitKind.svc)), exit.kind);
        for (0..17) |r| results[idx][r] = regs.x[r];
        results[idx][17] = regs.sp;
        results[idx][18] = regs.pc;
        results[idx][19] = data[2];
        mem_results[idx][0] = data[0];
        mem_results[idx][1] = data[1];
    }

    try std.testing.expectEqualSlices(u64, &results[0], &results[1]);
    try std.testing.expectEqualSlices(u64, &mem_results[0], &mem_results[1]);
    try std.testing.expectEqual(@as(u64, 12), results[1][1]); // 5 + 7
    try std.testing.expectEqual(@as(u64, 12), results[1][4]); // reg-offset load
    try std.testing.expectEqual(@as(u64, 50), results[1][6]); // CAS read 50
    try std.testing.expectEqual(@as(u64, 99), results[1][9]); // LDCLR saw 99
    try std.testing.expectEqual(@as(u64, 96), results[1][11]); // LDSET saw 96
    try std.testing.expectEqual(@as(u64, 101), results[1][12]); // SWP saw 101
    try std.testing.expectEqual(@as(u64, 0x1122_3344_5566_7788), results[1][13]); // LDRAA
    try std.testing.expectEqual(@as(u64, 0x0000_0056_789a_bcde), results[1][14]); // XPACI
    try std.testing.expectEqual(@as(u64, 0xab00_0056_789a_bcde), results[1][15]); // XPACD (preserves TBI tag)
    try std.testing.expectEqual(@as(u64, 12), results[1][16]); // LDAR saw 12
}

test "Wave 1: 2048-entry recent cache, lock-free page table, and fine-grained invalidation" {
    if (builtin.os.tag != .linux) return;
    const prev_tier = c_api.shared_cache_mod.setTierThreshold(0);
    defer _ = c_api.shared_cache_mod.setTierThreshold(prev_tier);

    try std.testing.expectEqual(@as(usize, 2048), c_api.dispatch_mod.recent_size);
    try std.testing.expectEqual(@as(u32, 16384), c_api.dispatch_mod.poll_interval);
    try std.testing.expectEqual(@as(usize, 256 * 1024 * 1024), c_api.shared_cache_mod.arena_bytes);
    try std.testing.expectEqual(@as(usize, 32768), c_api.shared_cache_mod.max_pages);
    try std.testing.expectEqual(@as(usize, 2 * 1024 * 1024), c_api.shared_cache_mod.max_fault_sites);

    const page_size: usize = 4096;
    const num_code_pages: usize = 128; // > old 64-entry recent cache
    const total_pages: usize = num_code_pages + 64; // extra untouched data pages
    const raw = std.c.mmap(null, page_size * total_pages, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    try std.testing.expect(raw != std.c.MAP_FAILED);
    defer _ = std.c.munmap(@alignCast(raw), page_size * total_pages);

    const host_base: usize = @intFromPtr(raw);
    const guest_lo: u64 = 0x3_0000_0000;
    const guest_hi: u64 = guest_lo + page_size * total_pages;
    const direct_base: u64 = @as(u64, host_base) -% guest_lo;

    // Chain 128 code pages: page i does `add x0, x0, #1; b (+4096 - 4)` -> page i+1,
    // and last page returns via `svc #0x80`.
    for (0..num_code_pages) |i| {
        const p: [*]u32 = @ptrFromInt(host_base + i * page_size);
        p[0] = 0x91000400; // add x0, x0, #1
        if (i + 1 < num_code_pages) {
            // B +4092 (+1023 instructions)
            p[1] = 0x14000000 | 1023;
        } else {
            p[1] = 0xd4001001; // svc #0x80
        }
    }

    c_api.shared_cache_mod.global.flushBlocking(false);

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
    regs.pc = guest_lo;
    regs.x[0] = 0;

    const exit = idroid_cpu_run(eng);
    try std.testing.expectEqual(@as(u32, @intFromEnum(c_api.CExitKind.svc)), exit.kind);
    try std.testing.expectEqual(@as(u64, num_code_pages), regs.x[0]);

    // Every one of the 128 pages must be resident in BOTH the 2048-entry recent cache
    // and the lock-free process-wide 16384-slot page table!
    const sc = &c_api.shared_cache_mod.global;
    for (0..num_code_pages) |i| {
        const base = guest_lo + i * page_size;
        const recent_idx: usize = c_api.dispatch_mod.recentIndex(base >> 12);
        const rentry = eng.machine.code.recent[recent_idx];
        try std.testing.expectEqual(base, rentry.base);
        try std.testing.expect(rentry.blocks != null);
        try std.testing.expect(rentry.arena_base != 0);
        const lfpage = sc.lookupPageLockFree(base);
        try std.testing.expect(lfpage != null);
        try std.testing.expectEqual(@as(?[*]const u32, &lfpage.?.blocks), rentry.blocks);
        try std.testing.expect(sc.overlapsAnyCodePage(base, page_size));
    }

    // Untouched data pages (after the 128 code pages, separated by >= 64 KiB) must NOT overlap!
    const data_addr = guest_lo + (num_code_pages + 32) * page_size;
    try std.testing.expect(!sc.overlapsAnyCodePage(data_addr, page_size * 4));
}

test "Wave 1: cross-page direct slot chaining and single-page invalidation safety" {
    if (builtin.os.tag != .linux) return;
    const prev_tier = c_api.shared_cache_mod.setTierThreshold(0);
    defer _ = c_api.shared_cache_mod.setTierThreshold(prev_tier);

    const page_size: usize = 4096;
    const raw = std.c.mmap(null, page_size * 2, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    try std.testing.expect(raw != std.c.MAP_FAILED);
    defer _ = std.c.munmap(@alignCast(raw), page_size * 2);

    const host_base: usize = @intFromPtr(raw);
    const guest_lo: u64 = 0x3_2000_0000;
    defer idroid_cpu_invalidate_range(guest_lo, page_size * 2);
    const guest_hi: u64 = guest_lo + page_size * 2;
    const direct_base: u64 = @as(u64, host_base) -% guest_lo;

    const p0: [*]u32 = @ptrFromInt(host_base);
    const p1: [*]u32 = @ptrFromInt(host_base + page_size);

    // Page 1 (compiled FIRST so Page 0's direct BL uses cross-page direct slot pointer!):
    //   0x00: add x0, x0, #5   ; 0x91001400
    //   0x04: ret              ; 0xd65f03c0
    //   0x08: svc #0x80        ; 0xd4001001 (used only for warm-up call)
    p1[0] = 0x91001400; // add x0, x0, #5
    p1[1] = 0xd65f03c0; // ret

    // Page 0:
    //   0x00: mov x1, #50      ; 0xd2800641
    //   0x04: bl (+4092)       ; 0x94000000 | 1023 -> Page 1 + 0x00
    //   0x08: subs x1, x1, #1  ; 0xf1000421
    //   0x0c: b.ne (-8)        ; 0x54ffffc1
    //   0x10: svc #0x80        ; 0xd4001001
    p0[0] = 0xd2800641;
    p0[1] = 0x94000000 | 1023;
    p0[2] = 0xf1000421;
    p0[3] = 0x54ffffc1;
    p0[4] = 0xd4001001;

    c_api.shared_cache_mod.global.flushBlocking(false);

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
    // Warm up Page 1 first so Page 1's CodePage already exists when Page 0 compiles.
    regs.pc = guest_lo + page_size;
    regs.x[0] = 0;
    regs.x[30] = guest_lo + 16; // return straight to svc #0x80 on Page 0
    _ = idroid_cpu_run(eng);
    try std.testing.expectEqual(@as(u64, 5), regs.x[0]);

    // Now run Page 0 loop (compiles cross-page direct BL slot load -> Page 1 + RAS push/pop!).
    regs.pc = guest_lo;
    regs.x[0] = 0;
    var exit = idroid_cpu_run(eng);
    try std.testing.expectEqual(@as(u32, @intFromEnum(c_api.CExitKind.svc)), exit.kind);
    try std.testing.expectEqual(@as(u64, 250), regs.x[0]);

    // Now patch Page 1 in place (`add x0, x0, #11`) and invalidate ONLY Page 1!
    // Page 0's compiled block still holds &old_page1.blocks[0], which MUST be zeroed!
    p1[0] = 0x91002c00; // add x0, x0, #11
    idroid_cpu_invalidate_range(guest_lo + page_size, page_size);

    regs.pc = guest_lo;
    regs.x[0] = 0;
    exit = idroid_cpu_run(eng);
    try std.testing.expectEqual(@as(u32, @intFromEnum(c_api.CExitKind.svc)), exit.kind);
    try std.testing.expectEqual(@as(u64, 550), regs.x[0]);
}

test "Wave 1: Return Address Stack (RAS) nested calls, tail calls, and deep recursion" {
    if (builtin.os.tag != .linux) return;
    const prev_tier = c_api.shared_cache_mod.setTierThreshold(0);
    defer _ = c_api.shared_cache_mod.setTierThreshold(prev_tier);

    const page_size: usize = 4096;
    const raw = std.c.mmap(null, page_size * 3, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    try std.testing.expect(raw != std.c.MAP_FAILED);
    defer _ = std.c.munmap(@alignCast(raw), page_size * 3);

    const host_base: usize = @intFromPtr(raw);
    const guest_lo: u64 = 0x3_4000_0000;
    defer idroid_cpu_invalidate_range(guest_lo, page_size * 3);
    const guest_hi: u64 = guest_lo + page_size * 3;
    const direct_base: u64 = @as(u64, host_base) -% guest_lo;

    const p0: [*]u32 = @ptrFromInt(host_base);
    const p1: [*]u32 = @ptrFromInt(host_base + page_size);

    // Page 0:
    //   0x00: bl (+4096)          ; call recursive sum(x0) on Page 1 (depth 12 > ras_size=8!)
    //   0x04: blr x5              ; call tail-call trampoline on Page 1 + 0x40 (tests objc_msgSend BR->RETAB!)
    //   0x08: svc #0x80
    p0[0] = 0x94000000 | 1024; // bl +4096 -> p1[0]
    p0[1] = 0xd63f00a0; // blr x5
    p0[2] = 0xd4001001; // svc #0x80

    // Page 1 + 0x00: recursive sum(n=x0) -> x1 += n, if n > 1 recurse(n-1)
    //   0x00: add x1, x1, x0            ; 0x8b000021
    //   0x04: subs x0, x0, #1           ; 0xf1000400
    //   0x08: b.eq +20 (0x1c)           ; 0x540000a0
    //   0x0c: stp x29, x30, [sp, #-16]! ; 0xa9bf7bfd
    //   0x10: bl (-16) -> 0x00          ; 0x97fffffc
    //   0x14: ldp x29, x30, [sp], #16   ; 0xa8c17bfd
    //   0x18: ret                       ; 0xd65f03c0
    //   0x1c: ret                       ; 0xd65f03c0
    p1[0] = 0x8b000021;
    p1[1] = 0xf1000400;
    p1[2] = 0x540000a0;
    p1[3] = 0xa9bf7bfd;
    p1[4] = 0x97fffffc;
    p1[5] = 0xa8c17bfd;
    p1[6] = 0xd65f03c0;
    p1[7] = 0xd65f03c0;

    // Page 1 + 0x40 (idx 16): trampoline `br x6` -> Page 1 + 0x80 (`add x1, x1, #100; retab`)
    p1[16] = 0xd61f00c0; // br x6
    p1[32] = 0x91019021; // add x1, x1, #100
    p1[33] = 0xd65f0fff; // retab

    c_api.shared_cache_mod.global.flushBlocking(false);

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
    // Run twice: first warms up blocks, second exercises full native RAS push/pop hits!
    for (0..2) |_| {
        regs.pc = guest_lo;
        regs.sp = guest_lo + page_size * 2 + 0x800;
        regs.x[0] = 12; // sum(1..12) = 78
        regs.x[1] = 0;
        regs.x[5] = guest_lo + page_size + 0x40;
        regs.x[6] = guest_lo + page_size + 0x80;
        const exit = idroid_cpu_run(eng);
        try std.testing.expectEqual(@as(u32, @intFromEnum(c_api.CExitKind.svc)), exit.kind);
        try std.testing.expectEqual(@as(u64, 178), regs.x[1]); // 78 + 100
    }
    // Verify RAS entries were actively populated during execution.
    var populated: usize = 0;
    for (eng.machine.ras) |entry| {
        if (entry.ret_pc != 0 and entry.slot_ptr != 0 and entry.arena_base != 0) populated += 1;
    }
    try std.testing.expect(populated > 0);
}

test "Wave 3: flag fusion (CMP/CMN/TST + B.cond/CSEL/CCMP), cross-block NZCV, and 5-reg cache" {
    if (builtin.os.tag != .linux or builtin.cpu.arch != .x86_64) return;
    const prev_tier = c_api.shared_cache_mod.setTierThreshold(0);
    defer _ = c_api.shared_cache_mod.setTierThreshold(prev_tier);

    const page_size: usize = 4096;
    const raw = std.c.mmap(null, page_size * 2, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    try std.testing.expect(raw != std.c.MAP_FAILED);
    defer _ = std.c.munmap(@alignCast(raw), page_size * 2);

    const host_base: usize = @intFromPtr(raw);
    const guest_lo: u64 = 0x3_6000_0000;
    defer idroid_cpu_invalidate_range(guest_lo, page_size * 2);
    const guest_hi: u64 = guest_lo + page_size * 2;
    const direct_base: u64 = @as(u64, host_base) -% guest_lo;
    const code: [*]u32 = @ptrCast(@alignCast(raw));

    const encBCond = struct {
        fn f(cond: u4, offset_insns: i19) u32 {
            const imm19: u32 = @as(u19, @bitCast(offset_insns));
            return 0x5400_0000 | (imm19 << 5) | cond;
        }
    }.f;
    const encCsel = struct {
        fn f(wide: bool, op_inv: bool, op_inc: bool, rm: u5, cond: u4, rn: u5, rd: u5) u32 {
            return (@as(u32, @intFromBool(wide)) << 31) | (@as(u32, @intFromBool(op_inv)) << 30) |
                0x1a80_0000 | (@as(u32, rm) << 16) | (@as(u32, cond) << 12) |
                (@as(u32, @intFromBool(op_inc)) << 10) | (@as(u32, rn) << 5) | rd;
        }
    }.f;

    const runParity = struct {
        fn run(
            prog: []const u32,
            init_x: [8]u64,
            code_ptr: [*]u32,
            g_lo: u64,
            g_hi: u64,
            d_base: u64,
            h_base: usize,
        ) ![2]c_api.CRegs {
            for (prog, 0..) |w, i| code_ptr[i] = w;
            idroid_cpu_invalidate_range(g_lo, page_size);
            c_api.shared_cache_mod.global.flushBlocking(false);
            var out: [2]c_api.CRegs = undefined;
            for ([_]u32{ 0, 1 }, 0..) |mode, idx| {
                const data: [*]u64 = @ptrFromInt(h_base + page_size);
                data[0] = 0x1111_2222_3333_4444;
                data[1] = 0x5555_6666_7777_8888;
                const cfg: c_api.CConfig = .{
                    .mode = mode,
                    .direct_memory = 1,
                    .direct_base = d_base,
                    .guest_lo = g_lo,
                    .guest_hi = g_hi,
                    .clock_ns_fn = null,
                    .clock_ctx = null,
                };
                const eng = idroid_cpu_create(&cfg).?;
                defer idroid_cpu_destroy(eng);
                const regs = idroid_cpu_regs(eng).?;
                regs.pc = g_lo;
                regs.sp = g_lo + page_size + 0x800;
                for (0..8) |k| regs.x[k] = init_x[k];
                const exit = idroid_cpu_run(eng);
                try std.testing.expectEqual(@as(u32, @intFromEnum(c_api.CExitKind.svc)), exit.kind);
                out[idx] = regs.*;
            }
            try std.testing.expectEqualSlices(u64, &out[0].x, &out[1].x);
            try std.testing.expectEqual(out[0].nzcv, out[1].nzcv);
            try std.testing.expectEqual(out[0].pc, out[1].pc);
            return out;
        }
    }.run;

    const pairs = [_][2]u64{
        .{ 0, 0 },
        .{ 5, 3 },
        .{ 3, 5 },
        .{ 0x7fff_ffff_ffff_ffff, 0x8000_0000_0000_0000 }, // signed overflow on sub
        .{ 0x8000_0000_0000_0000, 0x7fff_ffff_ffff_ffff }, // signed overflow opposite
        .{ 0xffff_ffff_ffff_ffff, 1 }, // unsigned wrap/carry on add
        .{ 0x0000_0000_ffff_ffff, 0x0000_0000_0000_0001 }, // 32-bit wrap
        .{ 0x8000_0000_0000_0001, 0x8000_0000_0000_0000 }, // high-bit set
    };

    // 1. Test ALL 16 conditions for CMP (sub), CMN (add), and TST (logic) with BOTH B.cond and CSEL/CSINC/CSINV/CSNEG!
    const producers = [_]u32{
        0xeb01_001f, // cmp x0, x1
        0xab01_001f, // cmn x0, x1
        0xea01_001f, // tst x0, x1
        0x6b01_001f, // cmp w0, w1
        0x2b01_001f, // cmn w0, w1
        0x6a01_001f, // tst w0, w1
    };

    for (producers) |prod| {
        for (0..16) |ci| {
            const cond: u4 = @intCast(ci);
            // Program A: prod; b.cond +2 (taken); mov x2, #1; b +2; mov x2, #2; svc #0x80
            const prog_b = [_]u32{
                prod,
                encBCond(cond, 3), // if true -> index 4
                0xd280_0022, // mov x2, #1 (fallthrough)
                0x1400_0002, // b +2 -> index 5
                0xd280_0042, // mov x2, #2 (taken)
                0xd400_1001, // svc #0x80
            };
            // Program B: prod; csel/csinc/csinv/csneg (64-bit & 32-bit) + live flags check via b.lt
            const prog_sel = [_]u32{
                prod,
                encCsel(true, false, false, 3, cond, 2, 4), // csel x4, x2, x3, cond
                encCsel(true, false, true, 3, cond, 2, 5), // csinc x5, x2, x3, cond
                encCsel(true, true, false, 3, cond, 2, 6), // csinv x6, x2, x3, cond
                encCsel(true, true, true, 3, cond, 2, 7), // csneg x7, x2, x3, cond
                encCsel(false, false, true, 3, cond, 2, 8), // csinc w8, w2, w3, cond
                encCsel(false, true, true, 3, cond, 2, 9), // csneg w9, w2, w3, cond
                encBCond(0xb, 3), // b.lt -> verify flags survived ALL 6 CSEL ops!
                0xd280_002a, // mov x10, #1
                0x1400_0002, // b +2
                0xd280_004a, // mov x10, #2
                0xd400_1001, // svc #0x80
            };
            for (pairs) |pair| {
                const init = [8]u64{ pair[0], pair[1], 0x1234_5678_9abc_def0, 0xfedc_ba98_7654_3210, 0, 0, 0, 0 };
                _ = try runParity(&prog_b, init, code, guest_lo, guest_hi, direct_base, host_base);
                _ = try runParity(&prog_sel, init, code, guest_lo, guest_hi, direct_base, host_base);
            }
        }
    }

    // 2. Architectural NZCV persistence across B.cond: `cmp x0, x1; b.lt L1; b.gt L2` and `cmp; b.eq; csel`!
    const prog_chain_b = [_]u32{
        0xeb01_001f, // 0: cmp x0, x1
        encBCond(0xb, 5), // 1: b.lt L_lt (index 6)
        encBCond(0xc, 6), // 2: b.gt L_gt (index 8) -- NEW BLOCK! Must read exact NZCV from cmp!
        encCsel(true, false, false, 3, 0x0, 2, 11), // 3: csel x11, x2, x3, eq -- also reads NZCV!
        0xd280_0004, // 4: mov x4, #0 (equal)
        0x1400_0005, // 5: b done (index 10)
        0xd280_0024, // 6: L_lt: mov x4, #1
        0x1400_0003, // 7: b done (index 10)
        0xd280_0044, // 8: L_gt: mov x4, #2
        0xd503_201f, // 9: nop
        0xd400_1001, // 10: done: svc #0x80
    };
    for (pairs) |pair| {
        const init = [8]u64{ pair[0], pair[1], 0xaaaa, 0xbbbb, 0, 0, 0, 0 };
        _ = try runParity(&prog_chain_b, init, code, guest_lo, guest_hi, direct_base, host_base);
    }

    // 3. CMP + CCMP + B.cond + intervening EFLAGS-clobbering ADD + 5-reg GPR cache pressure + STP/LDP!
    const prog_ccmp_and_cache = [_]u32{
        0xeb01_001f, // cmp x0, x1
        0xfa43_0042, // ccmp x2, x3, #2, eq (fused with CMP!)
        encCsel(true, false, false, 5, 0x2, 4, 12), // csel x12, x4, x5, cs
        0xeb01_001f, // cmp x0, x1
        0x8b02_006d, // add x13, x3, x2 (clobbers host EFLAGS -> must materialize CMP first!)
        0x8b04_00ae, // add x14, x5, x4
        0x8b06_00ef, // add x15, x7, x6
        0x8b0d_01d0, // add x16, x14, x13
        0x8b0f_0211, // add x17, x16, x15 (fills all 5 GPR cache slots incl. rbx!)
        0x8b0d_0212, // add x18, x16, x13
        0x8b0e_0253, // add x19, x18, x14
        0x8b0f_0274, // add x20, x19, x15
        encBCond(0xb, 3), // b.lt taken (must use materialized NZCV from cmp x0, x1!)
        0xd280_0025, // mov x5, #1
        0x1400_0002, // b +2
        0xd280_0045, // mov x5, #2
        0xd400_1001, // svc #0x80
    };
    for (pairs) |pair| {
        const init = [8]u64{ pair[0], pair[1], 10, 20, 30, 40, 50, 60 };
        _ = try runParity(&prog_ccmp_and_cache, init, code, guest_lo, guest_hi, direct_base, host_base);
    }
}

test "Wave 3 tail: FADDP, FMUL Inf, FRSQRTS, FP16 extrema/scalar, LD1/ST1/LD1R single, SQRDMULH, UQADD/SQSUB, UQXTN" {
    if (builtin.os.tag != .linux or builtin.cpu.arch != .x86_64) return;
    const prev_tier = c_api.shared_cache_mod.setTierThreshold(0);
    defer _ = c_api.shared_cache_mod.setTierThreshold(prev_tier);

    const page_size: usize = 4096;
    const raw = std.c.mmap(null, page_size * 2, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    try std.testing.expect(raw != std.c.MAP_FAILED);
    defer _ = std.c.munmap(@alignCast(raw), page_size * 2);

    const host_base: usize = @intFromPtr(raw);
    const guest_lo: u64 = 0x3_8000_0000;
    defer idroid_cpu_invalidate_range(guest_lo, page_size * 2);
    const guest_hi: u64 = guest_lo + page_size * 2;
    const direct_base: u64 = @as(u64, host_base) -% guest_lo;
    const code: [*]u32 = @ptrCast(@alignCast(raw));

    const runTailParity = struct {
        fn run(
            prog: []const u32,
            init_v: [8][2]u64,
            init_fpsr: u32,
            code_ptr: [*]u32,
            g_lo: u64,
            g_hi: u64,
            d_base: u64,
            h_base: usize,
        ) !void {
            for (prog, 0..) |w, i| code_ptr[i] = w;
            idroid_cpu_invalidate_range(g_lo, page_size);
            c_api.shared_cache_mod.global.flushBlocking(false);
            var out: [2]c_api.CRegs = undefined;
            var mem_out: [2][64]u8 = undefined;
            for ([_]u32{ 0, 1 }, 0..) |mode, idx| {
                const data: [*]u8 = @ptrFromInt(h_base + page_size);
                for (0..64) |b| data[b] = @truncate(b * 13 + 7);
                const cfg: c_api.CConfig = .{
                    .mode = mode,
                    .direct_memory = 1,
                    .direct_base = d_base,
                    .guest_lo = g_lo,
                    .guest_hi = g_hi,
                    .clock_ns_fn = null,
                    .clock_ctx = null,
                };
                const eng = idroid_cpu_create(&cfg).?;
                defer idroid_cpu_destroy(eng);
                const regs = idroid_cpu_regs(eng).?;
                regs.pc = g_lo;
                regs.sp = g_lo + page_size + 0x800;
                regs.x[0] = g_lo + page_size;
                regs.x[1] = g_lo + page_size + 16;
                regs.x[2] = g_lo + page_size + 32;
                regs.x[3] = 4; // reg post-index stride
                regs.fpsr = init_fpsr;
                for (0..8) |k| {
                    regs.v[k * 2] = init_v[k][0];
                    regs.v[k * 2 + 1] = init_v[k][1];
                }
                const exit = idroid_cpu_run(eng);
                try std.testing.expectEqual(@as(u32, @intFromEnum(c_api.CExitKind.svc)), exit.kind);
                out[idx] = regs.*;
                @memcpy(&mem_out[idx], data[0..64]);
            }
            try std.testing.expectEqualSlices(u64, &out[0].x, &out[1].x);
            try std.testing.expectEqualSlices(u64, &out[0].v, &out[1].v);
            try std.testing.expectEqual(out[0].fpsr, out[1].fpsr);
            try std.testing.expectEqualSlices(u8, &mem_out[0], &mem_out[1]);
        }
    }.run;

    // 1. FADDP scalar (2s, 2d, 2h) & vector (2s, 4s, 2d)
    const prog_faddp = [_]u32{
        0x7e30_d804, // faddp s4, v0.2s
        0x7e70_d825, // faddp d5, v1.2d
        0x5e30_d846, // faddp h6, v2.2h
        0x2e21_d407, // faddp v7.2s, v0.2s, v1.2s
        0x6e21_d400, // faddp v0.4s, v0.4s, v1.4s
        0x6e61_d421, // faddp v1.2d, v1.2d, v1.2d
        0xd400_1001, // svc #0x80
    };
    const faddp_sets = [_][8][2]u64{
        // Normal finite + exact
        .{
            .{ 0x4020_0000_3fc0_0000, 0xbf80_0000_4040_0000 }, // {1.5f, 2.5f, 3.0f, -1.0f}
            .{ 0x3ff8_0000_0000_0000, 0x4004_0000_0000_0000 }, // {1.5, 2.5}
            .{ 0x4200_3e00_4000_3c00, 0x0000_0000_0000_0000 }, // f16: {1.0, 2.0, 1.5, 3.0}
            .{ 0, 0 }, .{ 0, 0 }, .{ 0, 0 }, .{ 0, 0 }, .{ 0, 0 },
        },
        // Inexact + zero + subnormal + Inf + NaN edge cases
        .{
            .{ 0x0000_0005_0000_0003, 0x7f80_0000_8000_0000 }, // subnormal + subnormal, -0.0 + Inf
            .{ 0x0000_0000_0000_0007, 0x0000_0000_0000_0003 }, // double subnormal + subnormal
            .{ 0x3c01_3c00_0000_0000, 0 }, // f16 {0.0, 0.0, 1.0, 1.0+eps}
            .{ 0, 0 }, .{ 0, 0 }, .{ 0, 0 }, .{ 0, 0 }, .{ 0, 0 },
        },
    };
    for (faddp_sets) |vs| {
        for ([_]u32{ 0, 0x10 }) |fpsr| {
            try runTailParity(&prog_faddp, vs, fpsr, code, guest_lo, guest_hi, direct_base, host_base);
        }
    }

    // 2. FMUL Inf fast paths, FRSQRTS (FP32 & FP16), FP16 FMAXNM/FMINNM, scalar FP16 FADD/FMUL/FDIV/FMINNM/FCVTZS
    const prog_fp_tail = [_]u32{
        0x2e21_dc04, // fmul v4.2s, v0.2s, v1.2s
        0x6e21_dc05, // fmul v5.4s, v0.4s, v1.4s
        0x2e43_1c46, // fmul v6.4h, v2.4h, v3.4h
        0x0ea1_fc07, // frsqrts v7.2s, v0.2s, v1.2s
        0x4ea1_fc00, // frsqrts v0.4s, v0.4s, v1.4s
        0x0ec3_3c41, // frsqrts v1.4h, v2.4h, v3.4h
        0x0e43_0442, // fmaxnm v2.4h, v2.4h, v3.4h
        0x0ec3_0443, // fminnm v3.4h, v2.4h, v3.4h
        0x1ee3_0844, // fmul h4, h2, h3
        0x1ee3_2845, // fadd h5, h2, h3
        0x1ee3_7846, // fminnm h6, h2, h3
        0x1ef8_00a4, // fcvtzs w4, h5
        0xd400_1001, // svc #0x80
    };
    const fp_tail_sets = [_][8][2]u64{
        // Normal finite + zero*Inf + Inf*Inf + exact cancellation (1.5*2.0=3.0)
        .{
            .{ 0x0000_0000_3fc0_0000, 0x7f80_0000_4000_0000 }, // v0.4s: {1.5f, 0.0f, 2.0f, +Inf}
            .{ 0x7f80_0000_4000_0000, 0x0000_0000_3f80_0000 }, // v1.4s: {2.0f, +Inf, 1.0f, 0.0f}
            .{ 0x0000_3e00_4000_3c00, 0x7c00_3c00_0000_4200 }, // v2.4h: {1.0, 2.0, 1.5, 0.0}
            .{ 0x7c00_4000_3e00_3c00, 0x0000_3c00_7c00_4000 }, // v3.4h: {1.0, 1.5, 2.0, +Inf}
            .{ 0, 0 }, .{ 0, 0 }, .{ 0, 0 }, .{ 0, 0 },
        },
        // Inf * Inf, negative zero, NaN, overflow
        .{
            .{ 0xff80_0000_7f80_0000, 0x7f7f_ffff_7fc0_0000 }, // v0.4s: {+Inf, -Inf, qNaN, FLT_MAX}
            .{ 0x7f80_0000_3f80_0000, 0x4000_0000_3f80_0000 }, // v1.4s: {1.0f, +Inf, 1.0f, 2.0f}
            .{ 0x7c00_8000_c200_7bff, 0 }, // v2.4h: {HALF_MAX, -3.0, -0.0, +Inf}
            .{ 0x7c00_0000_3c00_4000, 0 }, // v3.4h: {2.0, 1.0, +0.0, +Inf}
            .{ 0, 0 }, .{ 0, 0 }, .{ 0, 0 }, .{ 0, 0 },
        },
    };
    for (fp_tail_sets) |vs| {
        for ([_]u32{ 0, 0x10 }) |fpsr| {
            try runTailParity(&prog_fp_tail, vs, fpsr, code, guest_lo, guest_hi, direct_base, host_base);
        }
    }

    // 3. Single-element LD1/ST1/LD1R + SQRDMULH (vec & elem & scalar) + UQADD/SQADD/UQSUB/SQSUB + UQXTN/UQXTN2
    const prog_simd_ls = [_]u32{
        0x0d40_0004, // ld1 {v4.b}[0], [x0]
        0x0d40_1004, // ld1 {v4.b}[4], [x0]
        0x4d40_9024, // ld1 {v4.s}[3], [x1]
        0x0d9f_8044, // st1 {v4.s}[0], [x2], #4
        0x0d83_8044, // st1 {v4.s}[0], [x2], x3
        0x4d40_cc05, // ld1r {v5.2d}, [x0]
        0x0d40_c026, // ld1r {v6.8b}, [x1]
        0x2e61_b400, // sqrdmulh v0.4h, v0.4h, v1.4h
        0x4f41_d022, // sqrdmulh v2.8h, v1.8h, v1.h[0]
        0x6e21_0c03, // uqadd v3.16b, v0.16b, v1.16b
        0x2e61_2c04, // sqsub v4.4h, v0.4h, v1.4h
        0x2e21_4825, // uqxtn v5.8b, v1.8h
        0x6e21_4825, // uqxtn2 v5.16b, v1.8h
        0x0f41_2006, // smlal v6.4s, v0.4h, v1.h[0]
        0x4f41_6006, // smlsl2 v6.4s, v0.8h, v1.h[0]
        0x0f81_a007, // smull v7.2d, v0.2s, v1.s[0]
        0x6f81_a007, // umull2 v7.2d, v0.4s, v1.s[0]
        0xd400_1001, // svc #0x80
    };
    const simd_ls_sets = [_][8][2]u64{
        // Includes -32768 * -32768 saturation, UQADD overflow, SQSUB underflow, UQXTN > 255!
        .{
            .{ 0x8000_7fff_1234_8000, 0xffff_8001_00ff_7fff },
            .{ 0x8000_8000_0100_00ff, 0x0200_0001_ffff_8000 },
            .{ 0x0102_0304_0506_0708, 0x1112_1314_1516_1718 },
            .{ 0, 0 }, .{ 0xaabb_ccdd_1122_3344, 0x5566_7788_9900_eeff },
            .{ 0, 0 }, .{ 0, 0 }, .{ 0, 0 },
        },
        // Non-saturating values (verifies FPSR.QC stays 0!)
        .{
            .{ 0x0010_0020_0030_0040, 0x0001_0002_0003_0004 },
            .{ 0x0002_0003_0004_0005, 0x0005_0006_0007_0008 },
            .{ 0, 0 }, .{ 0, 0 }, .{ 0, 0 }, .{ 0, 0 }, .{ 0, 0 }, .{ 0, 0 },
        },
    };
    for (simd_ls_sets) |vs| {
        try runTailParity(&prog_simd_ls, vs, 0, code, guest_lo, guest_hi, direct_base, host_base);
    }
}

comptime {
    _ = c_api;
    _ = @import("jit_wave2a_test.zig");
    _ = @import("jit_wave2b_test.zig");
    _ = @import("jit_wave2c_test.zig");
    _ = @import("jit_memopt_test.zig");
}
