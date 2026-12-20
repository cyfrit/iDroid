//! Guest address space of one interpreted CPU: a radix page table mapping
//! 4 KiB guest pages to host pages, a software TLB per access kind, and the
//! load/store/atomic primitives instruction handlers use.
//!
//! Page tables change only while the owning engine is paused, so lookups take
//! no locks. Guest data is accessed with host atomics where the architecture
//! requires single-copy atomicity, because other engines share the pages.
const std = @import("std");
const builtin = @import("builtin");
const machine = @import("machine.zig");
const direct_mem = @import("../direct_mem.zig");
const Machine = machine.Machine;
const Stop = machine.Stop;
const allocator = std.heap.c_allocator;

pub const page_shift = 12;
pub const page_size: u64 = 1 << page_shift;
/// Default iOS geometry: 16 KiB granules with a sub-page L1, T0SZ = 25.
/// Vine keeps 4 KiB mapping granularity within this 39-bit address range.
/// XNU: makedefs/MakeInc.def (ARM64_LARGE_MEMORY),
/// pexpert/pexpert/arm64/apple_arm64_common.h (__ARM64_PMAP_SUBPAGE_L1__),
/// osfmk/arm64/proc_reg.h (T0SZ_BOOT).
pub const address_bits = 39;

pub const Access = enum(u2) {
    read,
    write,
    execute,

    /// UC_PROT-compatible permission bit: read 1, write 2, execute 4.
    pub inline fn permission(access: Access) u64 {
        return @as(u64, 1) << @intFromEnum(access);
    }
};

/// XNU's TCR_EL1_BASE sets TBI0 and, with HAS_APPLE_PAC, TBID0: only
/// lower-region data ignores the top byte. Vine models CONFIG_KERNEL_TBI=0
/// (TBI1=TBID1=0); mapping APIs take untagged addresses.
/// https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/arm64/proc_reg.h
/// (TCR_TBID0_ENABLE, TCR_EL1_BASE, TCR_EL1_DTBI); normal iOS builds omit
/// kernel_tbi in config/MASTER.arm64.iPhoneOS (VM_RELEASE).
pub inline fn translationAddress(address: u64, comptime access: Access) u64 {
    return if (access == .execute or address & (@as(u64, 1) << 55) != 0) address else address & 0x00ff_ffff_ffff_ffff;
}

/// Host page address | permission bits 2:0 | code flag. Zero means unmapped;
/// a mapping without permissions keeps its host address and faults.
const Entry = u64;
const permission_mask: u64 = 7;
const code_flag: u64 = 8;
const host_mask: u64 = ~(page_size - 1);

const level_bits = 12;
const level_size = 1 << level_bits;
const Table = [level_size]Entry;
const Directory = [level_size]?*Table;

const tlb_size = 256;
const invalid_page = std.math.maxInt(u64);
const TlbEntry = struct { page: u64 = invalid_page, addend: u64 = 0 };

pub const Resolution = union(enum) {
    host: [*]u8,
    /// Writable page holding decoded instructions; the caller must invalidate
    /// them before writing.
    code: [*]u8,
    fault: machine.Fault.Kind,
};

pub const AddressSpace = struct {
    directories: [level_size]?*Directory = @splat(null),
    tlb: [3][tlb_size]TlbEntry = @splat(@splat(.{})),

    pub fn deinit(self: *AddressSpace) void {
        for (self.directories) |directory| if (directory) |tables| {
            for (tables) |table| if (table) |entries| allocator.destroy(entries);
            allocator.destroy(tables);
        };
        self.* = .{};
    }

    fn find(self: *AddressSpace, page: u64) ?*Entry {
        const tables = self.directories[@intCast(page >> (2 * level_bits))] orelse return null;
        const entries = tables[@intCast((page >> level_bits) % level_size)] orelse return null;
        return &entries[@intCast(page % level_size)];
    }
    fn findOrCreate(self: *AddressSpace, page: u64) !*Entry {
        const directory = &self.directories[@intCast(page >> (2 * level_bits))];
        if (directory.* == null) {
            const tables = try allocator.create(Directory);
            tables.* = @splat(null);
            directory.* = tables;
        }
        const table = &directory.*.?[@intCast((page >> level_bits) % level_size)];
        if (table.* == null) {
            const entries = try allocator.create(Table);
            entries.* = @splat(0);
            table.* = entries;
        }
        return &table.*.?[@intCast(page % level_size)];
    }

    fn validRange(address: u64, size: u64) bool {
        return size != 0 and address % page_size == 0 and size % page_size == 0 and
            address >> address_bits == 0 and size <= (@as(u64, 1) << address_bits) - address;
    }
    fn mappedRange(self: *AddressSpace, address: u64, size: u64) bool {
        if (!validRange(address, size)) return false;
        var page = address >> page_shift;
        while (page < (address + size) >> page_shift) : (page += 1) {
            const entry = self.find(page) orelse return false;
            if (entry.* == 0) return false;
        }
        return true;
    }

    /// Maps guest pages onto page-aligned host storage owned by the caller.
    pub fn map(self: *AddressSpace, address: u64, bytes: []u8, permissions: u32) !void {
        if (!validRange(address, bytes.len) or @intFromPtr(bytes.ptr) % page_size != 0 or permissions & ~@as(u32, 7) != 0)
            return error.InvalidGuestMapping;
        const first = address >> page_shift;
        const count = bytes.len >> page_shift;
        for (0..count) |index| {
            const entry = try self.findOrCreate(first + index);
            if (entry.* != 0) return error.OverlappingGuestMapping;
        }
        for (0..count) |index|
            self.find(first + index).?.* = (@intFromPtr(bytes.ptr) + index * page_size) | permissions;
    }

    pub fn unmap(self: *AddressSpace, address: u64, size: u64) !void {
        if (!self.mappedRange(address, size)) return error.UnmappedGuestRange;
        var page = address >> page_shift;
        while (page < (address + size) >> page_shift) : (page += 1) self.find(page).?.* = 0;
        self.flushTlb();
    }

    pub fn protect(self: *AddressSpace, address: u64, size: u64, permissions: u32) !void {
        if (!self.mappedRange(address, size)) return error.UnmappedGuestRange;
        if (permissions & ~@as(u32, 7) != 0) return error.InvalidGuestProtection;
        var page = address >> page_shift;
        while (page < (address + size) >> page_shift) : (page += 1) {
            const entry = self.find(page).?;
            entry.* = (entry.* & ~permission_mask) | permissions;
        }
        self.flushTlb();
    }

    /// Marks or clears a page as holding decoded instructions. Marked pages
    /// never enter the write TLB, so guest stores reach `Resolution.code`.
    pub fn setCode(self: *AddressSpace, page: u64, code: bool) void {
        const entry = self.find(page) orelse return;
        if (entry.* == 0) return;
        if (code) entry.* |= code_flag else entry.* &= ~code_flag;
        const slot = &self.tlb[@intFromEnum(Access.write)][@intCast(page % tlb_size)];
        if (slot.page == page) slot.* = .{};
    }

    pub fn flushTlb(self: *AddressSpace) void {
        self.tlb = @splat(@splat(.{}));
    }

    /// TLB hit path; null means `resolve` must decide.
    pub inline fn translate(self: *AddressSpace, address: u64, comptime access: Access) ?[*]u8 {
        const translated = translationAddress(address, access);
        const page = translated >> page_shift;
        const slot = &self.tlb[@intFromEnum(access)][@intCast(page % tlb_size)];
        if (slot.page != page) return null;
        return @ptrFromInt(translated +% slot.addend);
    }

    pub fn resolve(self: *AddressSpace, address: u64, comptime access: Access) Resolution {
        const translated = translationAddress(address, access);
        if (translated >> address_bits != 0) return .{ .fault = .translation };
        const page = translated >> page_shift;
        const entry = (self.find(page) orelse return .{ .fault = .translation }).*;
        if (entry == 0) return .{ .fault = .translation };
        if (entry & access.permission() == 0) return .{ .fault = .permission };
        const host_page = entry & host_mask;
        const pointer: [*]u8 = @ptrFromInt(host_page + translated % page_size);
        if (access == .write and entry & code_flag != 0) return .{ .code = pointer };
        self.tlb[@intFromEnum(access)][@intCast(page % tlb_size)] = .{ .page = page, .addend = host_page -% (page << page_shift) };
        return .{ .host = pointer };
    }
};

fn host(m: *Machine, address: u64, comptime access: Access) Stop![*]u8 {
    if (m.direct_memory) {
        const translated = translationAddress(address, access);
        if (translated < m.guest_lo or translated >= m.guest_hi)
            return m.raise(.{ .fault = .{ .address = address, .access = access, .kind = .translation } });
        return @ptrFromInt(m.direct_base +% translated);
    }
    if (m.memory.translate(address, access)) |pointer| return pointer;
    return switch (m.memory.resolve(address, access)) {
        .host => |pointer| pointer,
        .code => |pointer| code: {
            m.code.invalidatePage(&m.memory, translationAddress(address, access) >> page_shift);
            break :code pointer;
        },
        .fault => |kind| m.raise(.{ .fault = .{ .address = address, .access = access, .kind = kind } }),
    };
}

fn directLoad(m: *Machine, comptime T: type, pointer: [*]const u8, address: u64, comptime access: Access) Stop!T {
    const size = @sizeOf(T);
    const U = @Int(.unsigned, @bitSizeOf(T));
    if (size == 1) {
        var out: u8 = 0;
        if (!direct_mem.idroid_probe_load8(pointer, &out))
            return m.raise(.{ .fault = .{ .address = address, .access = access, .kind = .permission } });
        return @bitCast(@as(U, out));
    } else if (size == 2) {
        var out: u16 = 0;
        if (!direct_mem.idroid_probe_load16(pointer, &out))
            return m.raise(.{ .fault = .{ .address = address, .access = access, .kind = .permission } });
        return @bitCast(@as(U, out));
    } else if (size == 4) {
        var out: u32 = 0;
        if (!direct_mem.idroid_probe_load32(pointer, &out))
            return m.raise(.{ .fault = .{ .address = address, .access = access, .kind = .permission } });
        return @bitCast(@as(U, out));
    } else if (size == 8) {
        var out: u64 = 0;
        if (!direct_mem.idroid_probe_load64(pointer, &out))
            return m.raise(.{ .fault = .{ .address = address, .access = access, .kind = .permission } });
        return @bitCast(@as(U, out));
    } else if (size == 16) {
        var out: u128 = 0;
        if (!direct_mem.idroid_probe_load128_aligned(pointer, &out))
            return m.raise(.{ .fault = .{ .address = address, .access = access, .kind = .permission } });
        return @bitCast(@as(U, out));
    } else {
        @compileError("unsupported directLoad size");
    }
}

fn directStore(m: *Machine, comptime T: type, pointer: [*]u8, address: u64, value: T) Stop!void {
    const size = @sizeOf(T);
    const U = @Int(.unsigned, @bitSizeOf(T));
    const bits_val: U = @bitCast(value);
    const ok = switch (size) {
        1 => direct_mem.idroid_probe_store8(pointer, bits_val),
        2 => direct_mem.idroid_probe_store16(pointer, bits_val),
        4 => direct_mem.idroid_probe_store32(pointer, bits_val),
        8 => direct_mem.idroid_probe_store64(pointer, bits_val),
        16 => direct_mem.idroid_probe_store128_aligned(pointer, @truncate(bits_val), @truncate(bits_val >> 64)),
        else => @compileError("unsupported directStore size"),
    };
    if (!ok) return m.raise(.{ .fault = .{ .address = address, .access = .write, .kind = .permission } });
}

fn directCas(m: *Machine, comptime T: type, pointer: [*]u8, address: u64, expected: T, desired: T) Stop!T {
    const size = @sizeOf(T);
    const U = @Int(.unsigned, @bitSizeOf(T));
    var exp_u: U = @bitCast(expected);
    const des_u: U = @bitCast(desired);
    const ok = switch (size) {
        1 => direct_mem.idroid_probe_cas8(pointer, &exp_u, des_u),
        2 => direct_mem.idroid_probe_cas16(pointer, &exp_u, des_u),
        4 => direct_mem.idroid_probe_cas32(pointer, &exp_u, des_u),
        8 => direct_mem.idroid_probe_cas64(pointer, &exp_u, des_u),
        16 => direct_mem.idroid_probe_cas128(pointer, &exp_u, @truncate(des_u), @truncate(des_u >> 64)),
        else => @compileError("unsupported directCas size"),
    };
    if (!ok) return m.raise(.{ .fault = .{ .address = address, .access = .write, .kind = .permission } });
    return @bitCast(exp_u);
}

fn directSingleLoad(m: *Machine, comptime T: type, pointer: [*]u8, address: u64, comptime order: std.lang.AtomicOrder) Stop!T {
    if (@sizeOf(T) <= 8 and address % @sizeOf(T) == 0) {
        const v = try directLoad(m, T, pointer, address, .read);
        if (order == .seq_cst) asm volatile ("mfence" ::: .{ .memory = true });
        return v;
    }
    const U = @Int(.unsigned, @bitSizeOf(T));
    const aligned_ptr = pointer - @as(usize, @intCast(address % 16));
    const container = try directLoad(m, u128, aligned_ptr, address & ~@as(u64, 15), .read);
    if (order == .seq_cst) asm volatile ("mfence" ::: .{ .memory = true });
    return @bitCast(@as(U, @truncate(container >> @as(u7, @intCast(address % 16 * 8)))));
}

fn directSingleStore(m: *Machine, comptime T: type, pointer: [*]u8, address: u64, value: T, comptime order: std.lang.AtomicOrder) Stop!void {
    if (@sizeOf(T) <= 8 and address % @sizeOf(T) == 0) {
        try directStore(m, T, pointer, address, value);
        if (order == .seq_cst) asm volatile ("mfence" ::: .{ .memory = true });
        return;
    }
    if (@sizeOf(T) == 16 and address % 16 == 0) {
        try directStore(m, T, pointer, address, value);
        if (order == .seq_cst) asm volatile ("mfence" ::: .{ .memory = true });
        return;
    }
    const U = @Int(.unsigned, @bitSizeOf(T));
    const shift: u7 = @intCast(address % 16 * 8);
    const mask = @as(u128, std.math.maxInt(U)) << shift;
    const aligned_ptr = pointer - @as(usize, @intCast(address % 16));
    var previous = try directLoad(m, u128, aligned_ptr, address & ~@as(u64, 15), .read);
    while (true) {
        const replacement = (previous & ~mask) | (@as(u128, @as(U, @bitCast(value))) << shift);
        const observed = try directCas(m, u128, aligned_ptr, address, previous, replacement);
        if (observed == previous) return;
        previous = observed;
    }
}

fn directCompareExchange(m: *Machine, comptime T: type, pointer: [*]u8, address: u64, expected: T, desired: T) Stop!T {
    if (@sizeOf(T) <= 8 and address % @sizeOf(T) == 0) {
        return directCas(m, T, pointer, address, expected, desired);
    }
    if (@sizeOf(T) == 16 and address % 16 == 0) {
        return directCas(m, T, pointer, address, expected, desired);
    }
    const U = @Int(.unsigned, @bitSizeOf(T));
    const shift: u7 = @intCast(address % 16 * 8);
    const mask = @as(u128, std.math.maxInt(U)) << shift;
    const aligned_ptr = pointer - @as(usize, @intCast(address % 16));
    var previous = try directLoad(m, u128, aligned_ptr, address & ~@as(u64, 15), .read);
    while (true) {
        const value: T = @bitCast(@as(U, @truncate(previous >> shift)));
        if (value != expected) return value;
        const replacement = (previous & ~mask) | (@as(u128, @as(U, @bitCast(desired))) << shift);
        const observed = try directCas(m, u128, aligned_ptr, address, previous, replacement);
        if (observed == previous) return expected;
        previous = observed;
    }
}

/// Arm CheckSPAlignment(): Apple enables SCTLR_EL1.SA0, so an SP-based
/// data access requires SP[3:0]=0 before address calculation or translation.
/// XNU: https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/arm64/proc_reg.h
/// (SCTLR_EL1_DEFAULT); Arm ARM shared_pseudocode.html, CheckSPAlignment.
pub fn checkSPAlignment(m: *Machine, reg: u5, comptime access: Access) Stop!void {
    if (reg == 31 and m.regs.sp % 16 != 0) return m.raise(.{ .fault = .{ .address = m.regs.sp, .access = access, .kind = .alignment } });
}

fn atomicHost(m: *Machine, comptime T: type, address: u64, comptime access: Access, comptime read_modify_write: bool) Stop![*]u8 {
    // MemSingleGranule() is 16: LSE2 permits unaligned atomic/exclusive
    // accesses only when the complete access stays in this aligned quantity.
    if (address % 16 + @sizeOf(T) > 16) return m.raise(.{ .fault = .{ .address = address, .access = access, .kind = .alignment } });
    if (read_modify_write) _ = try host(m, address, .read);
    return host(m, address, access);
}

/// Little-endian Normal-memory load. LSE2 accesses contained in one aligned
/// 16-byte quantity are single-copy atomic, including 128-bit accesses.
/// A page-crossing access checks both pages before reading.
pub fn load(m: *Machine, comptime T: type, address: u64) Stop!T {
    const size = @sizeOf(T);
    const pointer = try host(m, address, .read);
    if (address % 16 + size <= 16) {
        if (m.direct_memory) return directSingleLoad(m, T, pointer, address, .monotonic);
        return singleLoad(T, pointer, address, .monotonic);
    }
    if (address % page_size + size > page_size) _ = try host(m, address + page_size - address % page_size, .read);
    if (size == 16 and address % 8 == 0) return @as(T, try load(m, u64, address)) | (@as(T, try load(m, u64, address + 8)) << 64);
    var value: T = 0;
    inline for (0..size) |i| value |= @as(T, try load(m, u8, address + i)) << (8 * i);
    return value;
}

/// Little-endian store with LSE2 single-copy atomicity within a 16-byte
/// quantity. A page-crossing store validates both pages before writing.
pub fn store(m: *Machine, comptime T: type, address: u64, value: T) Stop!void {
    const size = @sizeOf(T);
    const pointer = try host(m, address, .write);
    if (address % 16 + size <= 16) {
        if (m.direct_memory) return directSingleStore(m, T, pointer, address, value, .monotonic);
        return singleStore(T, pointer, address, value, .monotonic);
    }
    if (address % page_size + size > page_size) _ = try host(m, address + page_size - address % page_size, .write);
    if (size == 16 and address % 8 == 0) {
        try store(m, u64, address, @truncate(value));
        return store(m, u64, address + 8, @truncate(value >> 64));
    }
    inline for (0..size) |i| try store(m, u8, address + i, @truncate(value >> (8 * i)));
}

/// LSE2 atomic load; crossing a 16-byte quantity raises an alignment fault.
pub fn atomicLoad(m: *Machine, comptime T: type, address: u64, comptime order: std.lang.AtomicOrder) Stop!T {
    const pointer = try atomicHost(m, T, address, .read, false);
    if (m.direct_memory) return directSingleLoad(m, T, pointer, address, order);
    return singleLoad(T, pointer, address, order);
}

/// LSE2 atomic store with the same alignment rule as `atomicLoad`.
pub fn atomicStore(m: *Machine, comptime T: type, address: u64, value: T, comptime order: std.lang.AtomicOrder) Stop!void {
    const pointer = try atomicHost(m, T, address, .write, false);
    if (m.direct_memory) return directSingleStore(m, T, pointer, address, value, order);
    return singleStore(T, pointer, address, value, order);
}

/// Atomic read-modify-write returning the previous value. Signed `T`
/// selects signed `.Max`/`.Min`.
pub fn atomicRmw(m: *Machine, comptime T: type, address: u64, comptime op: std.lang.AtomicRmwOp, operand: T, comptime order: std.lang.AtomicOrder) Stop!T {
    const pointer = try atomicHost(m, T, address, .write, true);
    if (m.direct_memory) {
        var previous = try directSingleLoad(m, T, pointer, address, .monotonic);
        while (true) {
            const desired = switch (op) {
                .Add => previous +% operand,
                .And => previous & operand,
                .Or => previous | operand,
                .Xor => previous ^ operand,
                .Max => @max(previous, operand),
                .Min => @min(previous, operand),
                .Xchg => operand,
                else => @compileError("unsupported guest atomic operation"),
            };
            const observed = try directCompareExchange(m, T, pointer, address, previous, desired);
            if (observed == previous) return previous;
            previous = observed;
        }
    }
    if (wide.lock_free and address % @sizeOf(T) == 0) return @atomicRmw(T, @as(*T, @ptrCast(@alignCast(pointer))), op, operand, order);
    const U = @Int(.unsigned, @bitSizeOf(T));
    const shift: u7 = @intCast(address % 16 * 8);
    const mask = @as(u128, std.math.maxInt(U)) << shift;
    const container = granule(pointer, address);
    const lock: ?*wide.Lock = if (wide.lock_free) null else wide.stripe(pointer);
    if (lock) |l| l.lock();
    defer if (lock) |l| l.unlock();
    var previous = if (wide.lock_free) wide.load(container, .monotonic) else @as(u128, 0);
    while (true) {
        const value: T = if (wide.lock_free) @bitCast(@as(U, @truncate(previous >> shift))) else std.mem.readInt(T, pointer[0..@sizeOf(T)], .little);
        const desired = switch (op) {
            .Add => value +% operand,
            .And => value & operand,
            .Or => value | operand,
            .Xor => value ^ operand,
            .Max => @max(value, operand),
            .Min => @min(value, operand),
            .Xchg => operand,
            else => @compileError("unsupported guest atomic operation"),
        };
        if (!wide.lock_free) {
            std.mem.writeInt(T, pointer[0..@sizeOf(T)], desired, .little);
            return value;
        }
        const replacement = (previous & ~mask) | (@as(u128, @as(U, @bitCast(desired))) << shift);
        const observed = wide.compareExchange(container, previous, replacement, order);
        if (observed == previous) return value;
        previous = observed;
    }
}

/// Atomic compare-and-swap returning the previous value; the swap happened
/// when the result equals `expected`. Supports 8- to 128-bit types.
pub fn compareExchange(m: *Machine, comptime T: type, address: u64, expected: T, desired: T, comptime order: std.lang.AtomicOrder) Stop!T {
    const pointer = try atomicHost(m, T, address, .write, true);
    if (m.direct_memory) return directCompareExchange(m, T, pointer, address, expected, desired);
    return singleCompareExchange(T, pointer, address, expected, desired, order);
}

fn granule(pointer: [*]u8, address: u64) *u128 {
    return @ptrCast(@alignCast(pointer - @as(usize, @intCast(address % 16))));
}

fn singleLoad(comptime T: type, pointer: [*]u8, address: u64, comptime order: std.lang.AtomicOrder) T {
    if (!wide.lock_free) {
        const lock = wide.stripe(pointer);
        lock.lock();
        defer lock.unlock();
        return std.mem.readInt(T, pointer[0..@sizeOf(T)], .little);
    }
    if (wide.lock_free and @sizeOf(T) <= 8 and address % @sizeOf(T) == 0)
        return @atomicLoad(T, @as(*T, @ptrCast(@alignCast(pointer))), order);
    const U = @Int(.unsigned, @bitSizeOf(T));
    return @bitCast(@as(U, @truncate(wide.load(granule(pointer, address), order) >> @as(u7, @intCast(address % 16 * 8)))));
}

fn singleStore(comptime T: type, pointer: [*]u8, address: u64, value: T, comptime order: std.lang.AtomicOrder) void {
    if (!wide.lock_free) {
        const lock = wide.stripe(pointer);
        lock.lock();
        defer lock.unlock();
        return std.mem.writeInt(T, pointer[0..@sizeOf(T)], value, .little);
    }
    if (wide.lock_free and @sizeOf(T) <= 8 and address % @sizeOf(T) == 0)
        return @atomicStore(T, @as(*T, @ptrCast(@alignCast(pointer))), value, order);
    const U = @Int(.unsigned, @bitSizeOf(T));
    const shift: u7 = @intCast(address % 16 * 8);
    const mask = @as(u128, std.math.maxInt(U)) << shift;
    const container = granule(pointer, address);
    var previous = wide.load(container, .monotonic);
    while (true) {
        const replacement = (previous & ~mask) | (@as(u128, @as(U, @bitCast(value))) << shift);
        const observed = wide.compareExchange(container, previous, replacement, order);
        if (observed == previous) return;
        previous = observed;
    }
}

fn singleCompareExchange(comptime T: type, pointer: [*]u8, address: u64, expected: T, desired: T, comptime order: std.lang.AtomicOrder) T {
    if (!wide.lock_free) {
        const lock = wide.stripe(pointer);
        lock.lock();
        defer lock.unlock();
        const previous = std.mem.readInt(T, pointer[0..@sizeOf(T)], .little);
        if (previous == expected) std.mem.writeInt(T, pointer[0..@sizeOf(T)], desired, .little);
        return previous;
    }
    if (wide.lock_free and @sizeOf(T) <= 8 and address % @sizeOf(T) == 0)
        return @cmpxchgStrong(T, @as(*T, @ptrCast(@alignCast(pointer))), expected, desired, order, comptime failureOrder(order)) orelse expected;
    const U = @Int(.unsigned, @bitSizeOf(T));
    const shift: u7 = @intCast(address % 16 * 8);
    const mask = @as(u128, std.math.maxInt(U)) << shift;
    const container = granule(pointer, address);
    var previous = wide.load(container, .monotonic);
    while (true) {
        const value: T = @bitCast(@as(U, @truncate(previous >> shift)));
        if (value != expected) return value;
        const replacement = (previous & ~mask) | (@as(u128, @as(U, @bitCast(desired))) << shift);
        const observed = wide.compareExchange(container, previous, replacement, order);
        if (observed == previous) return expected;
        previous = observed;
    }
}

/// Host view of `size` bytes that must not cross a page, for operations such
/// as DC ZVA that work on aligned blocks.
pub fn hostRange(m: *Machine, address: u64, size: usize, comptime access: Access) Stop![]u8 {
    std.debug.assert(address % page_size + size <= page_size);
    return (try host(m, address, access))[0..size];
}

/// Instruction fetch; the dispatcher has already checked PC alignment.
pub fn fetch(m: *Machine, pc: u64) Stop!u32 {
    const pointer = try host(m, pc, .execute);
    if (m.direct_memory) return directLoad(m, u32, pointer, pc, .execute);
    return std.mem.readInt(u32, pointer[0..4], .little);
}

fn failureOrder(order: std.lang.AtomicOrder) std.lang.AtomicOrder {
    return switch (order) {
        .release => .monotonic,
        .acq_rel => .acquire,
        else => order,
    };
}

/// 128-bit atomic containers. Native compare-and-swap interoperates with
/// overlapping smaller host atomics; other hosts use shared striped locks
/// for every access contained in a 16-byte quantity.
const wide = struct {
    const lock_free = switch (builtin.cpu.arch) {
        .x86_64 => builtin.cpu.has(.x86, .cx16),
        .aarch64 => builtin.cpu.has(.aarch64, .lse),
        else => false,
    };
    const Lock = @import("../host/synchronization.zig").Mutex;
    var locks: [64]Lock = @splat(.{});

    fn stripe(pointer: anytype) *Lock {
        return &locks[(@intFromPtr(pointer) >> 4) % locks.len];
    }
    fn compareExchange(pointer: anytype, expected: anytype, desired: @TypeOf(expected), comptime order: std.lang.AtomicOrder) @TypeOf(expected) {
        const T = @TypeOf(expected);
        return @cmpxchgStrong(T, pointer, expected, desired, order, comptime failureOrder(order)) orelse expected;
    }
    fn load(pointer: *u128, comptime order: std.lang.AtomicOrder) u128 {
        return wide.compareExchange(pointer, @as(u128, 0), @as(u128, 0), order);
    }
};
