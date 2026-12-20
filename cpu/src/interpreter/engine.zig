//! Execution-backend contract (see backend/native_aarch64 for the same
//! surface) implemented by the A64 interpreter.
const std = @import("std");
const arch = @import("../arch/aarch64.zig");
const mapping = @import("../host/mapping.zig");
const synchronization = @import("../host/synchronization.zig");
const counter = @import("../host/counter.zig");
const machine = @import("machine.zig");
const dispatch = @import("dispatch.zig");
const pointer_auth = @import("isa/pointer_auth.zig");
const linear_mapping = @import("builtin").os.tag == .linux;

pub const Mode = enum { interpret, translate };

pub fn Engine(comptime mode: Mode) type {
    return struct {
        pub const unmap_releases_storage = true;
        pub const has_mapping_reservation = linear_mapping;
        pub const Context = machine.Registers;

        machine: machine.Machine = .{},
        arena: ?mapping.Arena = null,
        /// Held while guest code runs or state changes; `pause` acquires it.
        update_guard: synchronization.RecursiveMutex = .{},

        pub fn init(self: *@This()) !void {
            self.* = .{ .arena = try mapping.Arena.reserve(0x8000000000) };
        }
        pub fn initShared(self: *@This()) !void {
            self.* = .{};
        }
        pub fn deinit(self: *@This()) void {
            self.machine.deinit();
            if (self.arena) |arena| arena.release();
        }

        /// Stops guest execution at the next poll and keeps it stopped until
        /// `unpause`.
        pub fn pause(self: *@This()) !void {
            while (!self.update_guard.tryLock()) {
                self.machine.pause_requested.store(true, .release);
                std.Thread.yield() catch {};
            }
        }
        pub fn unpause(self: *@This()) void {
            self.update_guard.unlock();
        }

        pub fn signPointer(self: *@This(), pointer: u64, modifier: u64, key: u8) !u64 {
            self.update_guard.lock();
            defer self.update_guard.unlock();
            if (key > 3) return error.InvalidPointerAuthenticationKey;
            return pointer_auth.sign(&self.machine.regs, pointer, modifier, @fromBackingInt(@intCast(key)));
        }
        /// Host equivalent of FPAC: failure returns PointerAuthenticationFailure.
        pub fn authenticatePointer(self: *@This(), pointer: u64, modifier: u64, key: u8) !u64 {
            self.update_guard.lock();
            defer self.update_guard.unlock();
            if (key > 3) return error.InvalidPointerAuthenticationKey;
            return pointer_auth.authenticate(&self.machine.regs, pointer, modifier, @fromBackingInt(@intCast(key)));
        }
        /// Keys in APIAKeyLo, APIAKeyHi, APIBKey.., APDAKey.., APDBKey..,
        /// APGAKey.. order.
        pub fn initializeAuthentication(self: *@This(), entropy: *const [10]u64) !void {
            self.update_guard.lock();
            defer self.update_guard.unlock();
            self.machine.regs.keys = .{
                .ia = .{ .lo = entropy[0], .hi = entropy[1] },
                .ib = .{ .lo = entropy[2], .hi = entropy[3] },
                .da = .{ .lo = entropy[4], .hi = entropy[5] },
                .db = .{ .lo = entropy[6], .hi = entropy[7] },
                .ga = .{ .lo = entropy[8], .hi = entropy[9] },
            };
            pointer_auth.prepareKeys(&self.machine);
        }
        pub fn setClock(self: *@This(), provider: counter.Clock) void {
            self.machine.clock = provider;
        }
        pub fn clock(self: *@This()) counter.Clock {
            return self.machine.clock;
        }
        pub fn setThreadPointer(self: *@This(), address: u64) !void {
            self.update_guard.lock();
            defer self.update_guard.unlock();
            self.machine.regs.tpidrro_el0 = address;
        }

        pub fn read(self: *@This(), reg: arch.Register) !u64 {
            self.update_guard.lock();
            defer self.update_guard.unlock();
            const regs = &self.machine.regs;
            return switch (reg) {
                .sp => regs.sp,
                .pc => regs.pc,
                .nzcv => regs.nzcv,
                .fpcr => regs.fpcr,
                .fpsr => regs.fpsr,
                else => regs.x[@backingInt(reg)],
            };
        }
        pub fn write(self: *@This(), reg: arch.Register, value: u64) !void {
            self.update_guard.lock();
            defer self.update_guard.unlock();
            const regs = &self.machine.regs;
            switch (reg) {
                .sp => regs.sp = value,
                .pc => regs.pc = value,
                .nzcv => regs.nzcv = @as(u32, @truncate(value)) & @as(u32, @truncate(arch.nzcv_mask)),
                .fpcr => regs.fpcr = @as(u32, @truncate(value)) & 0x07c80007,
                .fpsr => regs.fpsr = @as(u32, @truncate(value)) & 0xf800009f,
                else => regs.x[@backingInt(reg)] = value,
            }
        }
        pub fn readVector(self: *@This(), index: u32) !arch.Vector {
            self.update_guard.lock();
            defer self.update_guard.unlock();
            if (index >= 32) return error.InvalidArm64VectorRegister;
            const value = self.machine.regs.v[index];
            return .{ @truncate(value), @truncate(value >> 64) };
        }
        pub fn writeVector(self: *@This(), index: u32, value: arch.Vector) !void {
            self.update_guard.lock();
            defer self.update_guard.unlock();
            if (index >= 32) return error.InvalidArm64VectorRegister;
            self.machine.regs.v[index] = @as(u128, value[1]) << 64 | value[0];
        }
        pub fn save(self: *@This()) !Context {
            self.update_guard.lock();
            defer self.update_guard.unlock();
            return self.machine.regs;
        }
        pub fn restore(self: *@This(), context: Context) !void {
            self.update_guard.lock();
            defer self.update_guard.unlock();
            self.machine.regs = context;
            pointer_auth.prepareKeys(&self.machine);
            self.machine.exclusive = .{};
        }
        pub fn freeContext(_: Context) void {}

        pub fn mappingAddress(self: *@This(), address: u64) ?u64 {
            return if (linear_mapping) @intFromPtr(self.arena.?.bytes.ptr) + address else null;
        }
        pub fn allocateMapping(self: *@This(), address: u64, size: usize) ![]u8 {
            return self.arena.?.commit(address, size);
        }
        pub fn freeMapping(_: *@This(), bytes: []u8) void {
            mapping.Arena.discard(bytes);
        }
        pub fn map(self: *@This(), address: u64, bytes: []u8, permissions: u32) !void {
            self.update_guard.lock();
            defer self.update_guard.unlock();
            try self.machine.memory.map(address, bytes, permissions);
        }
        pub fn unmap(self: *@This(), address: u64, bytes: []u8) !void {
            self.update_guard.lock();
            defer self.update_guard.unlock();
            const m = &self.machine;
            m.code.invalidateRange(&m.memory, address, bytes.len);
            m.code.releaseRetired();
            try m.memory.unmap(address, bytes.len);
            if (m.exclusive.address >= address and m.exclusive.address - address < bytes.len) m.exclusive = .{};
            if (self.arena) |arena| {
                if (@intFromPtr(bytes.ptr) >= @intFromPtr(arena.bytes.ptr) and @intFromPtr(bytes.ptr) - @intFromPtr(arena.bytes.ptr) < arena.bytes.len) mapping.Arena.discard(bytes);
            }
        }
        pub fn protect(self: *@This(), address: u64, size: u64, permissions: u32) !void {
            self.update_guard.lock();
            defer self.update_guard.unlock();
            const m = &self.machine;
            m.code.invalidateRange(&m.memory, address, size);
            m.code.releaseRetired();
            try m.memory.protect(address, size, permissions);
        }
        pub fn trapInstruction(svc: u16) u32 {
            return 0xd4000001 | (@as(u32, svc) << 5);
        }

        pub fn run(self: *@This()) !arch.Trap {
            self.update_guard.lock();
            defer self.update_guard.unlock();
            const m = &self.machine;
            // Preserve requests arriving just before execution acquires the guard.
            if (m.pause_requested.swap(false, .acq_rel)) return .preempted;
            if (mode == .translate) try @import("jit/run.zig").run(m) else try dispatch.run(m);
            return switch (m.exit) {
                .none => unreachable,
                .preempted => .preempted,
                .supervisor_call => |number| .{ .supervisor_call = number },
                .fault => |fault| .{ .fault = .{ .address = fault.address, .access = @intCast(fault.access.permission()), .cause = switch (fault.kind) {
                    .translation, .permission => error.GuestMemoryFault,
                    .alignment => error.GuestAlignmentFault,
                    .pointer_authentication => error.PointerAuthenticationFailure,
                } } },
                .breakpoint => error.Arm64Breakpoint,
                .undefined_instruction => error.Arm64UndefinedInstruction,
            };
        }
    };
}
