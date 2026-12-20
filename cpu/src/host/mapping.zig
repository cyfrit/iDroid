const std = @import("std");
const windows = @import("builtin").os.tag == .windows;
const posix = struct {
    extern "c" fn mmap(?*anyopaque, usize, c_int, c_int, c_int, i64) ?*anyopaque;
    extern "c" fn munmap(?*anyopaque, usize) c_int;
    extern "c" fn msync(?*anyopaque, usize, c_int) c_int;
    extern "c" fn madvise(?*anyopaque, usize, c_int) c_int;
    extern "c" fn mincore(?*anyopaque, usize, [*]u8) c_int;
    extern "c" fn mlock(?*const anyopaque, usize) c_int;
    extern "c" fn munlock(?*const anyopaque, usize) c_int;
};
const win = struct {
    extern "kernel32" fn CreateFileMappingW(?*anyopaque, ?*anyopaque, u32, u32, u32, ?[*:0]const u16) callconv(.winapi) ?*anyopaque;
    extern "kernel32" fn MapViewOfFile(?*anyopaque, u32, u32, u32, usize) callconv(.winapi) ?*anyopaque;
    extern "kernel32" fn UnmapViewOfFile(?*anyopaque) callconv(.winapi) c_int;
    extern "kernel32" fn FlushViewOfFile(?*const anyopaque, usize) callconv(.winapi) c_int;
    extern "kernel32" fn FlushFileBuffers(?*anyopaque) callconv(.winapi) c_int;
    extern "kernel32" fn CloseHandle(?*anyopaque) callconv(.winapi) c_int;
    extern "kernel32" fn GetCurrentProcess() callconv(.winapi) ?*anyopaque;
    extern "kernel32" fn DuplicateHandle(?*anyopaque, ?*anyopaque, ?*anyopaque, *?*anyopaque, u32, c_int, u32) callconv(.winapi) c_int;
    extern "kernel32" fn GetLastError() callconv(.winapi) u32;
    extern "kernel32" fn GetFileSizeEx(?*anyopaque, *i64) callconv(.winapi) c_int;
    extern "kernel32" fn DiscardVirtualMemory(?*anyopaque, usize) callconv(.winapi) u32;
    extern "kernel32" fn VirtualLock(?*anyopaque, usize) callconv(.winapi) c_int;
    extern "kernel32" fn VirtualUnlock(?*anyopaque, usize) callconv(.winapi) c_int;
    extern "kernel32" fn VirtualAlloc(?*anyopaque, usize, u32, u32) callconv(.winapi) ?*anyopaque;
    extern "kernel32" fn VirtualFree(?*anyopaque, usize, u32) callconv(.winapi) c_int;
    extern "kernel32" fn K32QueryWorkingSetEx(?*anyopaque, *anyopaque, u32) callconv(.winapi) c_int;
    extern "c" fn _get_osfhandle(c_int) isize;
};
pub fn failure() anyerror {
    if (windows) return switch (win.GetLastError()) { 5 => error.AccessDenied, 6 => error.BadFileDescriptor, 8, 14, 1455 => error.OutOfMemory, 87, 1132 => error.InvalidArgument, else => error.HostMappingFailed };
    return switch (std.c._errno().*) {
        1 => error.PermissionDenied, 9 => error.BadFileDescriptor, 11 => error.ResourceUnavailable, 12 => error.OutOfMemory,
        13 => error.AccessDenied, 17 => error.MappingAddressCollision, 19 => error.DeviceDoesNotMap, 22 => error.InvalidArgument, 75 => error.Overflow,
        else => error.HostMappingFailed,
    };
}
pub const File = struct {
    bytes: []u8,
    view: ?*anyopaque = null,
    handle: ?*anyopaque = null,
    shared: bool,
    reserved: bool = false,
    pub fn map(address: ?u64, size: usize, fd: c_int, offset: u64, shared: bool, writable: bool, reserved: bool) !File {
        if (!windows) {
            const protection: c_int = if (!shared or writable) 3 else 1;
            const flags: c_int = (if (shared) @as(c_int, 1) else 2) | (if (address != null) (if (reserved) @as(c_int, 0x10) else 0x100000) else 0);
            const pointer = posix.mmap(if (address) |value| @ptrFromInt(value) else null, size, protection, flags, fd, @bitCast(offset));
            if (@intFromPtr(pointer) == std.math.maxInt(usize)) return failure();
            return .{ .bytes = @as([*]u8, @ptrCast(pointer.?))[0..size], .shared = shared, .reserved = reserved };
        }
        const descriptor = win._get_osfhandle(fd);
        if (descriptor == -1) return error.BadFileDescriptor;
        const file_handle: *anyopaque = @ptrFromInt(@as(usize, @bitCast(descriptor)));
        const protection: u32 = if (!shared) 8 else if (writable) 4 else 2;
        const section = win.CreateFileMappingW(file_handle, null, protection, 0, 0, null) orelse return failure();
        defer _ = win.CloseHandle(section);
        const aligned = offset & ~@as(u64, 65535); const extra: usize = @intCast(offset - aligned);
        const access: u32 = if (!shared) 1 else if (writable) 6 else 4;
        var file_size: i64 = 0;
        if (win.GetFileSizeEx(file_handle, &file_size) == 0) return failure();
        if (file_size < 0 or aligned >= @as(u64, @intCast(file_size))) return error.InvalidArgument;
        const mapped_size = @min(try std.math.add(usize, size, extra), @as(u64, @intCast(file_size)) - aligned);
        const view = win.MapViewOfFile(section, access, @truncate(aligned >> 32), @truncate(aligned), @intCast(mapped_size)) orelse return failure();
        errdefer _ = win.UnmapViewOfFile(view);
        var duplicate: ?*anyopaque = null;
        if (shared) {
            const process = win.GetCurrentProcess();
            if (win.DuplicateHandle(process, file_handle, process, &duplicate, 0, 0, 2) == 0) return failure();
        }
        return .{ .bytes = @as([*]u8, @ptrCast(view))[extra..][0..size], .view = view, .handle = duplicate, .shared = shared };
    }
    pub fn unmap(self: File) void {
        if (windows) { _ = win.UnmapViewOfFile(self.view); if (self.handle) |handle| _ = win.CloseHandle(handle); }
        else if (self.reserved) Arena.discard(self.bytes) else _ = posix.munmap(self.bytes.ptr, self.bytes.len);
    }
    pub fn sync(self: File, bytes: []u8, asynchronous: bool, invalidate: bool) !void {
        if (windows) {
            if (!self.shared) return;
            if (win.FlushViewOfFile(bytes.ptr, bytes.len) == 0) return failure();
            if (!asynchronous and win.FlushFileBuffers(self.handle) == 0) return failure();
        } else if (posix.msync(bytes.ptr, bytes.len, (if (asynchronous) @as(c_int, 1) else 4) | (if (invalidate) @as(c_int, 2) else 0)) != 0) return failure();
    }
};
pub fn advise(bytes: []u8, advice: u32) !void {
    if (windows) {
        if (advice == 4 or advice == 5) { const status = win.DiscardVirtualMemory(bytes.ptr, bytes.len); if (status != 0) return error.InvalidArgument; }
        return;
    }
    const native: c_int = switch (advice) { 0...4 => @intCast(advice), 5, 7 => 8, 6, 8 => 0, else => return error.InvalidArgument };
    if (posix.madvise(bytes.ptr, bytes.len, native) != 0) return failure();
}
pub fn resident(bytes: []u8, pages: []u8) !void {
    if (windows) {
        const Entry = extern struct { address: usize, attributes: usize = 0 };
        const count = (bytes.len + 4095) / 4096;
        const entries = try std.heap.c_allocator.alloc(Entry, count); defer std.heap.c_allocator.free(entries);
        for (entries, 0..) |*entry, index| entry.* = .{ .address = @intFromPtr(bytes.ptr) + index * 4096 };
        if (win.K32QueryWorkingSetEx(win.GetCurrentProcess(), entries.ptr, @intCast(entries.len * @sizeOf(Entry))) == 0) return failure();
        for (entries, 0..) |entry, index| pages[index] = @intCast(entry.attributes & 1);
        return;
    }
    if (posix.mincore(bytes.ptr, bytes.len, pages.ptr) != 0) return failure();
}
pub fn lock(bytes: []u8, locking: bool) !void {
    const status = if (windows) (if (locking) win.VirtualLock(bytes.ptr, bytes.len) else win.VirtualUnlock(bytes.ptr, bytes.len)) else (if (locking) posix.mlock(bytes.ptr, bytes.len) else posix.munlock(bytes.ptr, bytes.len));
    if (windows and !locking and status == 0 and win.GetLastError() == 158) return;
    if ((windows and status == 0) or (!windows and status != 0)) return failure();
}

// A translation CPU reserves a linear host view of its guest address space on
// Linux. Splitting or replacing guest mappings then preserves contiguous host
// spans, including buffers that cross independently mapped guest regions.
pub const Arena = struct {
    bytes: []u8,
    pub fn reserve(size: usize) !Arena {
        if (windows) {
            const pointer = win.VirtualAlloc(null, size, 0x2000, 1) orelse return failure();
            return .{ .bytes = @as([*]u8, @ptrCast(pointer))[0..size] };
        }
        const pointer = posix.mmap(null, size, 0, 0x4022, -1, 0);
        if (@intFromPtr(pointer) == std.math.maxInt(usize)) return failure();
        return .{ .bytes = @as([*]u8, @ptrCast(pointer.?))[0..size] };
    }
    pub fn release(self: Arena) void {
        if (windows) _ = win.VirtualFree(self.bytes.ptr, 0, 0x8000) else _ = posix.munmap(self.bytes.ptr, self.bytes.len);
    }
    pub fn commit(self: Arena, address: u64, size: usize) ![]u8 {
        if (address > self.bytes.len or size > self.bytes.len - address) return error.OutOfMemory;
        const storage = self.bytes.ptr + @as(usize, @intCast(address));
        if (windows) {
            if (win.VirtualAlloc(storage, size, 0x1000, 4) == null) return failure();
            return storage[0..size];
        }
        const pointer = posix.mmap(storage, size, 3, 0x4032, -1, 0);
        if (@intFromPtr(pointer) == std.math.maxInt(usize)) return failure();
        return storage[0..size];
    }
    pub fn discard(bytes: []u8) void {
        // Keep the address reservation while releasing the physical backing.
        if (windows) _ = win.VirtualFree(bytes.ptr, bytes.len, 0x4000) else _ = posix.mmap(bytes.ptr, bytes.len, 0, 0x4032, -1, 0);
    }
};

/// Writable executable storage for the x86-64 translator. The owner controls
/// publication and never rewrites a block while guest execution can reach it.
pub const Executable = struct {
    bytes: []u8,
    committed: usize = 0,
    pub fn allocate(size: usize) !Executable {
        if (windows) {
            const pointer = win.VirtualAlloc(null, size, 0x3000, 0x40) orelse return failure();
            return .{ .bytes = @as([*]u8, @ptrCast(pointer))[0..size], .committed = size };
        }
        const pointer = posix.mmap(null, size, 7, 0x22, -1, 0);
        if (@intFromPtr(pointer) == std.math.maxInt(usize)) return failure();
        return .{ .bytes = @as([*]u8, @ptrCast(pointer.?))[0..size], .committed = size };
    }
    /// Reserves executable address space lazily (0 upfront commit charge on Windows,
    /// MAP_NORESERVE demand-paged on Linux).
    pub fn reserve(size: usize) !Executable {
        if (windows) {
            const pointer = win.VirtualAlloc(null, size, 0x2000, 0x40) orelse return failure();
            return .{ .bytes = @as([*]u8, @ptrCast(pointer))[0..size], .committed = 0 };
        }
        const pointer = posix.mmap(null, size, 7, 0x4022, -1, 0);
        if (@intFromPtr(pointer) == std.math.maxInt(usize)) return failure();
        return .{ .bytes = @as([*]u8, @ptrCast(pointer.?))[0..size], .committed = size };
    }
    pub fn ensureCommitted(self: *Executable, need: usize) !void {
        if (!windows or need <= self.committed) return;
        const clamped = @min(need, self.bytes.len);
        const chunk: usize = 256 * 1024;
        const target = @min((clamped + chunk - 1) & ~(chunk - 1), self.bytes.len);
        if (target <= self.committed) return;
        if (win.VirtualAlloc(self.bytes.ptr + self.committed, target - self.committed, 0x1000, 0x40) == null) {
            return failure();
        }
        self.committed = target;
    }
    pub fn decommitAll(self: *Executable) void {
        if (windows) {
            if (self.committed > 0) {
                _ = win.VirtualFree(self.bytes.ptr, self.committed, 0x4000);
                self.committed = 0;
            }
        } else {
            advise(self.bytes, 4) catch {};
        }
    }
    pub fn release(self: Executable) void {
        if (windows) _ = win.VirtualFree(self.bytes.ptr, 0, 0x8000) else _ = posix.munmap(self.bytes.ptr, self.bytes.len);
    }
};
