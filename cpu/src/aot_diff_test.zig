const std = @import("std");
const machine = @import("interpreter/machine.zig");
const decode = @import("interpreter/decode.zig").decode;
const aot = @import("interpreter/aot.zig");
const Machine = machine.Machine;

fn readU32(buf: []const u8, off: usize) u32 {
    return std.mem.readInt(u32, buf[off..][0..4], .little);
}
fn readU64(buf: []const u8, off: usize) u64 {
    return std.mem.readInt(u64, buf[off..][0..8], .little);
}

const Mapping = struct { vm_addr: u64, size: u64, file_off: u64, file_idx: usize };

fn mapDscReadOnly(cache_dir: []const u8, out_maps: *std.ArrayList(Mapping), out_bufs: *std.ArrayList([]const u8)) !void {
    const alloc = std.heap.c_allocator;
    for (0..100) |sub| {
        var path_buf: [512]u8 = undefined;
        const path = if (sub == 0)
            try std.fmt.bufPrint(&path_buf, "{s}/dyld_shared_cache_arm64e", .{cache_dir})
        else
            try std.fmt.bufPrint(&path_buf, "{s}/dyld_shared_cache_arm64e.{d:0>2}", .{ cache_dir, sub });
        path_buf[path.len] = 0;
        const fd = std.c.open(@ptrCast(&path_buf), .{ .ACCMODE = .RDONLY, .CLOEXEC = true });
        if (fd < 0) continue;
        defer _ = std.c.close(fd);
        const sz: usize = @intCast(std.os.linux.lseek(fd, 0, 2));
        if (sz < 512) continue;
        const raw = std.os.linux.mmap(null, sz, .{ .READ = true }, .{ .TYPE = .SHARED }, fd, 0);
        if (@as(isize, @bitCast(raw)) < 0) continue;
        const buf: []const u8 = @as([*]const u8, @ptrFromInt(raw))[0..sz];
        const fidx = out_bufs.items.len;
        try out_bufs.append(alloc, buf);
        const m_off: usize = @intCast(readU32(buf, 0x10));
        const m_cnt: usize = @intCast(readU32(buf, 0x14));
        for (0..m_cnt) |i| {
            const p = m_off + i * 32;
            if (p + 32 > sz) break;
            try out_maps.append(alloc, .{
                .vm_addr = readU64(buf, p),
                .size = readU64(buf, p + 8),
                .file_off = readU64(buf, p + 16),
                .file_idx = fidx,
            });
        }
    }
}

fn fetchFromDsc(maps: []const Mapping, bufs: []const []const u8, va: u64) ?u32 {
    for (maps) |mp| {
        if (va >= mp.vm_addr and va + 4 <= mp.vm_addr + mp.size) {
            const off: usize = @intCast(mp.file_off + (va - mp.vm_addr));
            const b = bufs[mp.file_idx];
            if (off + 4 <= b.len) return readU32(b, off);
        }
    }
    return null;
}

fn isPureLeafFunc(maps: []const Mapping, bufs: []const []const u8, start_pc: u64, max_insns: usize) ?usize {
    var pc = start_pc;
    var max_reach = start_pc;
    for (0..max_insns) |i| {
        const w = fetchFromDsc(maps, bufs, pc) orelse return null;
        if ((w & 0xfc000000) == 0x94000000) return null; // BL
        if ((w & 0xfe000000) == 0xd6000000) {
            const is_ret = (w & 0xfffffc1f) == 0xd65f0000 or w == 0xd65f0bff or w == 0xd65f0fff;
            if (!is_ret) return null;
            if (pc >= max_reach) return i + 1;
        }
        if ((w & 0x9f000000) == 0x90000000) return null; // ADRP
        if ((w & 0x9f000000) == 0x10000000) return null; // ADR
        if ((w & 0x3b000000) == 0x18000000) return null; // LDR literal
        if ((w & 0xffe0001f) == 0xd4000001) return null; // SVC
        if ((w & 0xffe0001f) == 0xd4200000) return null; // BRK
        if ((w & 0xfc000000) == 0x14000000) { // B
            const s26: i64 = @as(i64, @as(i26, @truncate(@as(i32, @bitCast(w)))));
            const tgt = @as(u64, @bitCast(@as(i64, @bitCast(pc)) + (s26 << 2)));
            if (tgt < start_pc or tgt >= start_pc + max_insns * 4) return null;
            if (tgt > max_reach) max_reach = tgt;
        } else if ((w & 0xff000010) == 0x54000000 or (w & 0x7e000000) == 0x34000000) { // B.cond / CBZ / CBNZ
            const s19: i64 = @as(i64, @as(i19, @truncate(@as(i32, @bitCast(w >> 5)))));
            const tgt = @as(u64, @bitCast(@as(i64, @bitCast(pc)) + (s19 << 2)));
            if (tgt < start_pc or tgt >= start_pc + max_insns * 4) return null;
            if (tgt > max_reach) max_reach = tgt;
        } else if ((w & 0x7e000000) == 0x36000000) { // TBZ / TBNZ
            const s14: i64 = @as(i64, @as(i14, @truncate(@as(i32, @bitCast(w >> 5)))));
            const tgt = @as(u64, @bitCast(@as(i64, @bitCast(pc)) + (s14 << 2)));
            if (tgt < start_pc or tgt >= start_pc + max_insns * 4) return null;
            if (tgt > max_reach) max_reach = tgt;
        }
        pc += 4;
    }
    return null;
}

fn runDiffOnImage(img_path: []const u8, maps: []const Mapping, bufs: []const []const u8, max_funcs: usize) !void {
    var img: aot.AotImage = .{};
    try std.testing.expect(img.loadPath(img_path));
    defer img.unloadForTest();

    const stack_raw = std.os.linux.mmap(@ptrFromInt(0x0000_0000_6000_0000), 65536, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    try std.testing.expect(@as(isize, @bitCast(stack_raw)) >= 0);
    const stack_mem: [*]u8 = @ptrFromInt(stack_raw);
    defer _ = std.os.linux.munmap(stack_mem, 65536);

    const data_raw = std.os.linux.mmap(@ptrFromInt(0x0000_0000_6100_0000), 65536, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    try std.testing.expect(@as(isize, @bitCast(data_raw)) >= 0);
    const data_mem: [*]u8 = @ptrFromInt(data_raw);
    defer _ = std.os.linux.munmap(data_mem, 65536);

    const sentinel_lr: u64 = 0x0000_0000_dead_bee0;
    var rng = std.Random.DefaultPrng.init(0x123456789abcdef0);
    const rand = rng.random();

    const slots = img.hash_ptr.?;
    const count = img.hash_mask + 1;
    var tested_funcs: usize = 0;
    var tested_runs: usize = 0;
    var mismatches: usize = 0;

    for (0..count) |si| {
        if (tested_funcs >= max_funcs) break;
        const sl = slots[si];
        if (sl.guest_pc == 0 or sl.guest_pc < 0x180400000) continue;
        const ninsns = isPureLeafFunc(maps, bufs, sl.guest_pc, 128) orelse continue;
        if (ninsns < 3) continue;

        var m_interp: Machine = .{};
        defer m_interp.memory.deinit();
        var m_aot: Machine = .{};
        m_aot.direct_memory = true;
        m_aot.direct_base = 0;
        m_aot.guest_lo = 0x10000;
        m_aot.guest_hi = 0x0000_7fff_ffff_f000;

        const page_base = sl.guest_pc & ~@as(u64, 0x3fff);
        const cp_raw = std.os.linux.mmap(@ptrFromInt(page_base), 32768, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true, .FIXED = true }, -1, 0);
        if (@as(isize, @bitCast(cp_raw)) < 0) continue;
        const code_page: *[32768]u8 = @ptrFromInt(cp_raw);
        defer _ = std.os.linux.munmap(code_page, 32768);
        @memset(code_page, 0);
        for (0..8192) |wi| {
            if (fetchFromDsc(maps, bufs, page_base + wi * 4)) |w| {
                std.mem.writeInt(u32, code_page[wi * 4 ..][0..4], w, .little);
            }
        }
        try m_interp.memory.map(page_base, code_page, 5);
        try m_interp.memory.map(stack_raw, stack_mem[0..65536], 3);
        try m_interp.memory.map(data_raw, data_mem[0..65536], 3);

        var func_ok = true;
        for (0..6) |trial| {
            var init_stack: [4096]u8 = undefined;
            var init_data: [4096]u8 = undefined;
            rand.bytes(&init_stack);
            rand.bytes(&init_data);

            var init_regs: machine.Registers = .{};
            for (0..29) |r| {
                init_regs.x[r] = if (trial < 4 and r < 4)
                    data_raw + 1024 + (r * 128)
                else if (r == 4 and trial < 4)
                    (rand.int(u64) & 7) + 1
                else
                    rand.int(u64) & 0xffff;
            }
            init_regs.x[29] = stack_raw + 32768;
            init_regs.x[30] = sentinel_lr;
            init_regs.sp = stack_raw + 32768;
            init_regs.pc = sl.guest_pc;
            init_regs.nzcv = (@as(u32, rand.int(u4))) << 28;
            for (0..32) |r| {
                // Mix normal floats + integer vectors so FP/SIMD ops avoid degenerate NaNs on half the trials
                if (trial < 3) {
                    const f0: u32 = @bitCast(@as(f32, @floatFromInt(@as(i32, @intCast(rand.int(u8))) - 128)) * 0.25);
                    const f1: u32 = @bitCast(@as(f32, @floatFromInt(@as(i32, @intCast(rand.int(u8))) - 128)) * 0.25);
                    const f2: u32 = @bitCast(@as(f32, @floatFromInt(@as(i32, @intCast(rand.int(u8))) - 128)) * 0.25);
                    const f3: u32 = @bitCast(@as(f32, @floatFromInt(@as(i32, @intCast(rand.int(u8))) - 128)) * 0.25);
                    init_regs.v[r] = (@as(u128, f3) << 96) | (@as(u128, f2) << 64) | (@as(u128, f1) << 32) | f0;
                } else {
                    init_regs.v[r] = (@as(u128, rand.int(u64)) << 64) | rand.int(u64);
                }
            }

            // Both engines see the same initial bytes, including large object fields.
            @memset(stack_mem[0..65536], 0);
            @memset(data_mem[0..65536], 0);
            @memcpy(stack_mem[32768 - 2048 .. 32768 + 2048], &init_stack);
            @memcpy(data_mem[0..4096], &init_data);
            m_interp.regs = init_regs;
            m_interp.exit = .none;
            var steps: usize = 0;
            var interp_pc = sl.guest_pc;
            while (interp_pc != sentinel_lr and steps < 500) : (steps += 1) {
                const w = m_interp.fetch(interp_pc) catch break;
                const op = decode(w, interp_pc);
                interp_pc = op.run(&m_interp, &op, interp_pc) catch break;
            }
            if (interp_pc != sentinel_lr or m_interp.exit != .none) {
                func_ok = false;
                break;
            }
            var oracle_stack: [65536]u8 = undefined;
            var oracle_data: [65536]u8 = undefined;
            @memcpy(&oracle_stack, stack_mem[0..65536]);
            @memcpy(&oracle_data, data_mem[0..65536]);

            // Both engines see the same initial bytes, including large object fields.
            @memset(stack_mem[0..65536], 0);
            @memset(data_mem[0..65536], 0);
            @memcpy(stack_mem[32768 - 2048 .. 32768 + 2048], &init_stack);
            @memcpy(data_mem[0..4096], &init_data);
            m_aot.regs = init_regs;
            m_aot.exit = .none;
            m_aot.budget = 65536;
            const fn_ptr = img.lookup(sl.guest_pc).?;
            const aot_ret = img.exec(&m_aot, sl.guest_pc, fn_ptr);

            var bad = false;
            if (aot_ret != sentinel_lr) {
                std.debug.print("MISMATCH [{s}] pc=0x{x} ret: aot=0x{x} interp=0x{x}\n", .{ img_path, sl.guest_pc, aot_ret, interp_pc });
                bad = true;
            }
            for (0..31) |r| {
                if (m_aot.regs.x[r] != m_interp.regs.x[r]) {
                    std.debug.print("MISMATCH [{s}] pc=0x{x} x{d}: aot=0x{x} interp=0x{x}\n", .{ img_path, sl.guest_pc, r, m_aot.regs.x[r], m_interp.regs.x[r] });
                    bad = true;
                }
            }
            if (m_aot.regs.sp != m_interp.regs.sp) {
                std.debug.print("MISMATCH [{s}] pc=0x{x} sp: aot=0x{x} interp=0x{x}\n", .{ img_path, sl.guest_pc, m_aot.regs.sp, m_interp.regs.sp });
                bad = true;
            }
            if (m_aot.regs.nzcv != m_interp.regs.nzcv) {
                std.debug.print("MISMATCH [{s}] pc=0x{x} nzcv: aot=0x{x} interp=0x{x}\n", .{ img_path, sl.guest_pc, m_aot.regs.nzcv, m_interp.regs.nzcv });
                bad = true;
            }
            for (0..32) |r| {
                if (m_aot.regs.v[r] != m_interp.regs.v[r]) {
                    std.debug.print("MISMATCH [{s}] pc=0x{x} v{d}: aot=0x{x} interp=0x{x}\n", .{ img_path, sl.guest_pc, r, m_aot.regs.v[r], m_interp.regs.v[r] });
                    bad = true;
                }
            }
            if (!std.mem.eql(u8, &oracle_stack, stack_mem[0..65536]) or
                !std.mem.eql(u8, &oracle_data, data_mem[0..65536]))
            {
                for (0..65536) |k| {
                    if (oracle_data[k] != data_mem[k] or oracle_stack[k] != stack_mem[k]) {
                        std.debug.print("MISMATCH [{s}] pc=0x{x} offset={d} data={x}/{x} stack={x}/{x}\n", .{img_path, sl.guest_pc, k, data_mem[k], oracle_data[k], stack_mem[k], oracle_stack[k]});
                        break;
                    }
                }
                bad = true;
            }
            if (bad) {
                mismatches += 1;
                if (mismatches >= 50) break;
            }
            tested_runs += 1;
        }
        if (func_ok) tested_funcs += 1;
        if (mismatches >= 50) break;
    }

    std.debug.print("AOT DIFF [{s}]: tested {d} functions ({d} runs), mismatches={d}\n", .{ img_path, tested_funcs, tested_runs, mismatches });
    try std.testing.expect(tested_funcs >= 5);
    try std.testing.expectEqual(@as(usize, 0), mismatches);
}

test "differential AOT vs interpreter on CoreFoundation/QuartzCore/libobjc + libate SIMD" {
    var maps: std.ArrayList(Mapping) = .empty;
    var bufs: std.ArrayList([]const u8) = .empty;
    try mapDscReadOnly("/home/gpu/idroid/data/root/System/Cryptexes/OS/System/Library/Caches/com.apple.dyld", &maps, &bufs);
    const path = std.c.getenv("IDROID_AOT_IMAGE") orelse return error.MissingAotPath;
    try runDiffOnImage(std.mem.span(path), maps.items, bufs.items, 1000);
}
