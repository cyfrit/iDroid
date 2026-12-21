// SPDX-License-Identifier: GPL-3.0-or-later
//! Cross-process shared JIT code cache for read-only `dyld_shared_cache` ranges.
//!
//! The header, page table, block slots, fault metadata, and executable
//! code share a single mapping. Reserve the address space once and commit
//! in chunks. Keep the whole mapping within the translator's 1.5 GiB
//! disp32 reach), `translate.compileGlobal` emits 100% position-independent x86-64
//! machine code with ZERO absolute host pointers — working identically even when
//! different processes map the backing section at different virtual addresses.
const std = @import("std");
const builtin = @import("builtin");
const dispatch = @import("dispatch.zig");
const machine = @import("machine.zig");
const memory = @import("memory.zig");
const shared_cache = @import("shared_cache.zig");
const translate = @import("jit/translate.zig");
const jit_stats = @import("jit_stats.zig");
const counter = @import("../host/counter.zig");

const windows = builtin.os.tag == .windows;
const linux = builtin.os.tag == .linux;

pub const magic_value: u64 = 0x4944_524F_4944_474A; // "IDROIDGJ"
pub const cache_version: u32 = 16;
pub const max_ro_ranges: usize = 64;

pub const header_offset: usize = 0;
pub const header_size: usize = 4096;

pub const page_table_offset: usize = 4096;
pub const max_pages: usize = 65536;
pub const page_table_size: usize = max_pages * 2;
const page_table_mask: usize = page_table_size - 1;
const page_table_max_probes: usize = 128;
pub const page_table_bytes: usize = page_table_size * @sizeOf(GlobalPageSlot);
pub const pages_offset: usize = std.mem.alignForward(usize, page_table_offset + page_table_bytes, 65536);
pub const pages_bytes: usize = max_pages * @sizeOf(SharedCodePage);
pub const fault_offset: usize = pages_offset + pages_bytes;
pub const max_fault_sites: usize = 4 * 1024 * 1024;
pub const fault_bytes: usize = max_fault_sites * @sizeOf(dispatch.FaultSite);
pub const exec_offset: usize = fault_offset + fault_bytes;
pub const arena_bytes: usize = 1152 * 1024 * 1024;
pub const total_bytes: usize = exec_offset + arena_bytes;

pub const hot_table_size: usize = 16384;
pub const default_global_tier_threshold: u8 = 2;
pub const dead_owner_check_ns: u64 = 50_000_000; // 50 ms

const win_exec_commit_chunk: usize = 512 * 1024;
const win_pages_commit_chunk: usize = 256 * 1024;
const win_fault_commit_chunk: usize = 256 * 1024;

pub const GuestRange = extern struct {
    lo: u64 = 0,
    hi: u64 = 0,
};

pub const GlobalPageSlot = extern struct {
    base: std.atomic.Value(u64) = .init(0),
    page_idx: std.atomic.Value(u32) = .init(0), // 0 = empty, >= 1 indexes code_pages[page_idx - 1]
    _pad: u32 = 0,
};

pub const SharedCodePage = extern struct {
    blocks: [memory.page_size / 4]u32 = @splat(0),
};

pub const GlobalHeader = extern struct {
    magic: u64,
    version: u32,
    metal_flag: u32,
    direct_base_nonzero: u32,
    ro_range_count: u32,
    guest_lo: u64,
    guest_hi: u64,
    handler_ref: u64,
    ro_lo: u64,
    ro_hi: u64,
    compile_lock: std.atomic.Value(u32), // 0 = unlocked, else owner host PID
    config_ready: std.atomic.Value(u32), // 1 once guest_lo/guest_hi/direct_base_nonzero latched
    executable_used: std.atomic.Value(usize),
    page_pool_used: std.atomic.Value(u32),
    _pool_pad: u32,
    fault_site_count: std.atomic.Value(usize),
    exec_committed: std.atomic.Value(usize),
    pages_committed: std.atomic.Value(usize),
    fault_committed: std.atomic.Value(usize),
    blocks_compiled: std.atomic.Value(u64),
    ro_ranges: [max_ro_ranges]GuestRange,
};

comptime {
    std.debug.assert(@sizeOf(GuestRange) == 16);
    std.debug.assert(@sizeOf(GlobalPageSlot) == 16);
    std.debug.assert(@sizeOf(SharedCodePage) == 4096);
    std.debug.assert(@sizeOf(GlobalHeader) <= header_size);
    std.debug.assert(page_table_offset + page_table_bytes <= pages_offset);
    std.debug.assert(pages_offset + pages_bytes == fault_offset);
    std.debug.assert(fault_offset + fault_bytes == exec_offset);
    std.debug.assert(exec_offset + arena_bytes == total_bytes);
    std.debug.assert(total_bytes <= 1536 * 1024 * 1024);
}

const posix = if (!windows) struct {
    extern "c" fn mmap(?*anyopaque, usize, c_int, c_int, c_int, i64) ?*anyopaque;
    extern "c" fn munmap(?*anyopaque, usize) c_int;
    extern "c" fn ftruncate(c_int, i64) c_int;
    extern "c" fn close(c_int) c_int;
    extern "c" fn unlink([*:0]const u8) c_int;
    extern "c" fn kill(c_int, c_int) c_int;
    extern "c" fn sched_yield() c_int;
    extern "c" fn getpid() c_int;
} else struct {};

const win = if (windows) struct {
    const INVALID_HANDLE_VALUE: ?*anyopaque = @ptrFromInt(std.math.maxInt(usize));
    const PAGE_EXECUTE_READWRITE: u32 = 0x40;
    const SEC_RESERVE: u32 = 0x0400_0000;
    const MEM_COMMIT: u32 = 0x1000;
    const FILE_MAP_ALL_ACCESS: u32 = 0x000F_001F;
    const FILE_MAP_EXECUTE: u32 = 0x0000_0020;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const WAIT_OBJECT_0: u32 = 0;
    const ERROR_INVALID_PARAMETER: u32 = 87;

    extern "kernel32" fn CreateFileMappingW(?*anyopaque, ?*anyopaque, u32, u32, u32, ?[*:0]const u16) callconv(.winapi) ?*anyopaque;
    extern "kernel32" fn OpenFileMappingW(u32, c_int, [*:0]const u16) callconv(.winapi) ?*anyopaque;
    extern "kernel32" fn MapViewOfFile(?*anyopaque, u32, u32, u32, usize) callconv(.winapi) ?*anyopaque;
    extern "kernel32" fn UnmapViewOfFile(?*anyopaque) callconv(.winapi) c_int;
    extern "kernel32" fn VirtualAlloc(?*anyopaque, usize, u32, u32) callconv(.winapi) ?*anyopaque;
    extern "kernel32" fn CloseHandle(?*anyopaque) callconv(.winapi) c_int;
    extern "kernel32" fn GetCurrentProcessId() callconv(.winapi) u32;
    extern "kernel32" fn OpenProcess(u32, c_int, u32) callconv(.winapi) ?*anyopaque;
    extern "kernel32" fn WaitForSingleObject(?*anyopaque, u32) callconv(.winapi) u32;
    extern "kernel32" fn GetLastError() callconv(.winapi) u32;
    extern "kernel32" fn Sleep(u32) callconv(.winapi) void;
} else struct {};

fn hostPid() u32 {
    if (windows) {
        const p = win.GetCurrentProcessId();
        return if (p == 0) 1 else p;
    } else {
        const p = posix.getpid();
        return if (p <= 0) 1 else @intCast(p);
    }
}

fn yieldThread() void {
    if (windows) {
        win.Sleep(0);
    } else {
        _ = posix.sched_yield();
    }
}

fn isPidDead(pid: u32) bool {
    if (pid == 0) return false;
    if (windows) {
        const h = win.OpenProcess(win.SYNCHRONIZE, 0, pid);
        if (h == null) {
            return win.GetLastError() == win.ERROR_INVALID_PARAMETER;
        }
        defer _ = win.CloseHandle(h);
        return win.WaitForSingleObject(h, 0) == win.WAIT_OBJECT_0;
    } else {
        if (posix.kill(@intCast(pid), 0) != 0) {
            return std.c._errno().* == @intFromEnum(std.c.E.SRCH);
        }
        if (linux) {
            // Also detect unreaped zombie ('Z') / dead ('X') processes whose PID still
            // responds to kill(pid, 0) with 0.
            var path_buf: [48]u8 = undefined;
            const path_slice = std.fmt.bufPrint(path_buf[0 .. path_buf.len - 1], "/proc/{d}/stat", .{pid}) catch return false;
            path_buf[path_slice.len] = 0;
            const path_z: [*:0]const u8 = @ptrCast(&path_buf);
            const fd = std.c.open(path_z, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, @as(std.c.mode_t, 0));
            if (fd < 0) {
                const err = std.c._errno().*;
                return err == @intFromEnum(std.c.E.NOENT) or err == @intFromEnum(std.c.E.SRCH);
            }
            defer _ = posix.close(fd);
            var stat_buf: [256]u8 = undefined;
            const n = std.c.read(fd, &stat_buf, stat_buf.len - 1);
            if (n <= 0) return true;
            const slice = stat_buf[0..@intCast(n)];
            if (std.mem.lastIndexOfScalar(u8, slice, ')')) |rp| {
                if (rp + 2 < slice.len and slice[rp + 1] == ' ') {
                    const st = slice[rp + 2];
                    if (st == 'Z' or st == 'X') return true;
                }
            }
        }
        return false;
    }
}

const mfd_cloexec: usize = 1;
const linux_prot_rwx: c_int = 7;
const linux_map_shared_noreserve: c_int = 0x4001;

fn createLinuxSharedFd() ?c_int {
    if (linux) {
        const name: [*:0]const u8 = "idroid_global_jit";
        const rc = std.os.linux.syscall2(.memfd_create, @intFromPtr(name), mfd_cloexec);
        if (std.os.linux.errno(rc) == .SUCCESS) {
            const fd: c_int = @intCast(rc);
            if (posix.ftruncate(fd, @intCast(total_bytes)) == 0) return fd;
            _ = posix.close(fd);
        }
    }
    if (!windows) {
        var path_buf: [96]u8 = undefined;
        const path_slice = std.fmt.bufPrint(path_buf[0 .. path_buf.len - 1], "/dev/shm/idroid_global_jit_{d}", .{hostPid()}) catch return null;
        path_buf[path_slice.len] = 0;
        const path_z: [*:0]const u8 = @ptrCast(&path_buf);
        const fd = std.c.open(
            path_z,
            .{ .ACCMODE = .RDWR, .CREAT = true, .EXCL = true, .CLOEXEC = true },
            @as(std.c.mode_t, 0o600),
        );
        if (fd < 0) return null;
        _ = posix.unlink(path_z);
        if (posix.ftruncate(fd, @intCast(total_bytes)) == 0) return fd;
        _ = posix.close(fd);
    }
    return null;
}

fn asciiToUtf16Z(src: [*:0]const u8, out: *[128]u16) ?[*:0]const u16 {
    var i: usize = 0;
    while (src[i] != 0) : (i += 1) {
        if (i + 1 >= out.len) return null;
        out[i] = src[i];
    }
    if (i == 0) return null;
    out[i] = 0;
    return @ptrCast(out.ptr);
}

inline fn hashPageBase(page_base: u64) usize {
    const page_num = page_base >> memory.page_shift;
    return @intCast((page_num *% 0x9e3779b97f4a7c15) >> (64 - @ctz(page_table_size)));
}

pub const StatsSnapshot = struct {
    mapped: bool = false,
    enabled: bool = false,
    exec_used: usize = 0,
    pages_used: u32 = 0,
    fault_sites: usize = 0,
    total_compiled: u64 = 0,
};

pub const GlobalCodeCache = struct {
    base: std.atomic.Value(usize) = .init(0),
    enabled: std.atomic.Value(bool) = .init(false),
    win_handle: ?*anyopaque = null,
    local_exec_committed: std.atomic.Value(usize) = .init(0),
    local_pages_committed: std.atomic.Value(usize) = .init(0),
    local_fault_committed: std.atomic.Value(usize) = .init(0),
    local_hot_counts: [hot_table_size]u8 = @splat(0),

    pub inline fn headerPtr(base_addr: usize) *GlobalHeader {
        return @ptrFromInt(base_addr + header_offset);
    }

    pub inline fn pageTablePtr(base_addr: usize) [*]GlobalPageSlot {
        return @ptrFromInt(base_addr + page_table_offset);
    }

    pub inline fn pagesPtr(base_addr: usize) [*]SharedCodePage {
        return @ptrFromInt(base_addr + pages_offset);
    }

    pub inline fn faultSitesPtr(base_addr: usize) [*]dispatch.FaultSite {
        return @ptrFromInt(base_addr + fault_offset);
    }

    pub inline fn execBaseAddr(base_addr: usize) usize {
        return base_addr + exec_offset;
    }

    pub inline fn execBase(self: *const GlobalCodeCache) usize {
        const b = self.base.load(.acquire);
        return if (b == 0) 0 else execBaseAddr(b);
    }

    pub inline fn execSlice(self: *const GlobalCodeCache) []u8 {
        const b = self.base.load(.acquire);
        const ptr: [*]u8 = @ptrFromInt(execBaseAddr(b));
        return ptr[0..arena_bytes];
    }

    pub inline fn executableUsedLocked(self: *const GlobalCodeCache) usize {
        return headerPtr(self.base.load(.acquire)).executable_used.load(.acquire);
    }

    pub inline fn isEnabled(self: *const GlobalCodeCache) bool {
        return self.enabled.load(.acquire) and self.base.load(.acquire) != 0;
    }

    pub fn setEnabled(self: *GlobalCodeCache, enable: bool) void {
        const target = enable and self.base.load(.acquire) != 0;
        const prev = self.enabled.swap(target, .acq_rel);
        if (prev and !target) {
            // Invalidate every thread's RecentEntry and RAS cache in this process so no
            // thread keeps executing global blocks after RO cache became dirty or remapped.
            _ = shared_cache.global.generation.fetchAdd(1, .acq_rel);
        }
    }

    fn rangesMatchHeader(hdr: *const GlobalHeader, lo_hi_pairs: [*]const u64, count: u32) bool {
        if (hdr.ro_range_count != count) return false;
        var i: usize = 0;
        while (i < count) : (i += 1) {
            if (hdr.ro_ranges[i].lo != lo_hi_pairs[i * 2] or
                hdr.ro_ranges[i].hi != lo_hi_pairs[i * 2 + 1])
            {
                return false;
            }
        }
        return true;
    }

    fn initHeader(base_addr: usize, lo_hi_pairs: [*]const u64, range_count: u32, metal_flag: u32) void {
        const hdr = headerPtr(base_addr);
        hdr.magic = magic_value;
        hdr.version = cache_version;
        hdr.metal_flag = metal_flag;
        hdr.direct_base_nonzero = 0;
        hdr.guest_lo = 0;
        hdr.guest_hi = 0;
        hdr.handler_ref = translate.handlerRef();
        hdr.compile_lock.store(0, .monotonic);
        hdr.config_ready.store(0, .monotonic);
        hdr.executable_used.store(dispatch.arena_reserved_bytes, .monotonic);
        hdr.page_pool_used.store(0, .monotonic);
        hdr._pool_pad = 0;
        hdr.fault_site_count.store(0, .monotonic);
        hdr.exec_committed.store(0, .monotonic);
        hdr.pages_committed.store(0, .monotonic);
        hdr.fault_committed.store(0, .monotonic);
        hdr.blocks_compiled.store(0, .monotonic);

        const clamped: usize = @min(@as(usize, range_count), max_ro_ranges);
        var min_lo: u64 = std.math.maxInt(u64);
        var max_hi: u64 = 0;
        var valid: usize = 0;
        for (0..clamped) |i| {
            const lo = lo_hi_pairs[i * 2];
            const hi = lo_hi_pairs[i * 2 + 1];
            if (hi <= lo) continue;
            hdr.ro_ranges[valid] = .{ .lo = lo, .hi = hi };
            if (lo < min_lo) min_lo = lo;
            if (hi > max_hi) max_hi = hi;
            valid += 1;
        }
        for (valid..max_ro_ranges) |i| {
            hdr.ro_ranges[i] = .{};
        }
        hdr.ro_range_count = @intCast(valid);
        hdr.ro_lo = if (valid > 0) min_lo else 0;
        hdr.ro_hi = if (valid > 0) max_hi else 0;
    }

    /// Initializes the cross-process shared JIT cache in the first process (or
    /// reconciles enablement if already mapped/inherited in a child process).
    pub fn init(
        self: *GlobalCodeCache,
        lo_hi_pairs_opt: ?[*]const u64,
        range_count: u32,
        metal_flag: u32,
        win_section_name: ?[*:0]const u8,
    ) bool {
        if (builtin.cpu.arch != .x86_64) return false;
        const lo_hi_pairs = lo_hi_pairs_opt orelse return false;
        if (range_count == 0 or range_count > max_ro_ranges) {
            self.setEnabled(false);
            return false;
        }

        // If already mapped (inherited across Linux fork or attached in Windows child),
        // never recreate the shared mapping; just validate flags & ranges and toggle enablement.
        const existing = self.base.load(.acquire);
        if (existing != 0) {
            const hdr = headerPtr(existing);
            const ok = hdr.magic == magic_value and
                hdr.version == cache_version and
                hdr.metal_flag == metal_flag and
                hdr.handler_ref == translate.handlerRef() and
                rangesMatchHeader(hdr, lo_hi_pairs, range_count);
            self.setEnabled(ok);
            return ok;
        }

        if (windows) {
            const name_c = win_section_name orelse return false;
            var wbuf: [128]u16 = undefined;
            const name_w = asciiToUtf16Z(name_c, &wbuf) orelse return false;
            const hi: u32 = @truncate(@as(u64, total_bytes) >> 32);
            const lo: u32 = @truncate(@as(u64, total_bytes));
            const h = win.CreateFileMappingW(
                win.INVALID_HANDLE_VALUE,
                null,
                win.PAGE_EXECUTE_READWRITE | win.SEC_RESERVE,
                hi,
                lo,
                name_w,
            ) orelse return false;
            const view = win.MapViewOfFile(
                h,
                win.FILE_MAP_ALL_ACCESS | win.FILE_MAP_EXECUTE,
                0,
                0,
                total_bytes,
            ) orelse {
                _ = win.CloseHandle(h);
                return false;
            };
            const base_addr = @intFromPtr(view);
            // Commit GlobalHeader + GlobalPageTable ([0 .. page_table_offset + page_table_bytes)).
            if (win.VirtualAlloc(
                view,
                page_table_offset + page_table_bytes,
                win.MEM_COMMIT,
                win.PAGE_EXECUTE_READWRITE,
            ) == null) {
                _ = win.UnmapViewOfFile(view);
                _ = win.CloseHandle(h);
                return false;
            }
            initHeader(base_addr, lo_hi_pairs, range_count, metal_flag);
            self.win_handle = h;
            self.local_exec_committed.store(0, .release);
            self.local_pages_committed.store(0, .release);
            self.local_fault_committed.store(0, .release);
            self.base.store(base_addr, .release);
            self.enabled.store(true, .release);
            return true;
        } else {
            const fd = createLinuxSharedFd() orelse return false;
            defer _ = posix.close(fd);
            const raw = posix.mmap(null, total_bytes, linux_prot_rwx, linux_map_shared_noreserve, fd, 0);
            if (@intFromPtr(raw) == std.math.maxInt(usize) or raw == null) return false;
            const base_addr = @intFromPtr(raw.?);
            initHeader(base_addr, lo_hi_pairs, range_count, metal_flag);
            self.base.store(base_addr, .release);
            self.enabled.store(true, .release);
            return true;
        }
    }

    /// Attaches a Windows child process to the boot instance's named shared JIT section.
    /// On Linux, `fork()` inherits the `MAP_SHARED` mapping automatically (no-op).
    pub fn attach(self: *GlobalCodeCache, win_section_name: ?[*:0]const u8) bool {
        if (builtin.cpu.arch != .x86_64) return false;
        if (self.base.load(.acquire) != 0) return true;
        if (!windows) return true;

        const name_c = win_section_name orelse return false;
        var wbuf: [128]u16 = undefined;
        const name_w = asciiToUtf16Z(name_c, &wbuf) orelse return false;
        const h = win.OpenFileMappingW(win.FILE_MAP_ALL_ACCESS | win.FILE_MAP_EXECUTE, 0, name_w) orelse return false;
        const view = win.MapViewOfFile(
            h,
            win.FILE_MAP_ALL_ACCESS | win.FILE_MAP_EXECUTE,
            0,
            0,
            total_bytes,
        ) orelse {
            _ = win.CloseHandle(h);
            return false;
        };
        const base_addr = @intFromPtr(view);
        if (win.VirtualAlloc(
            view,
            page_table_offset + page_table_bytes,
            win.MEM_COMMIT,
            win.PAGE_EXECUTE_READWRITE,
        ) == null) {
            _ = win.UnmapViewOfFile(view);
            _ = win.CloseHandle(h);
            return false;
        }
        const hdr = headerPtr(base_addr);
        if (hdr.magic != magic_value or hdr.version != cache_version or hdr.handler_ref != translate.handlerRef()) {
            _ = win.UnmapViewOfFile(view);
            _ = win.CloseHandle(h);
            return false;
        }
        self.win_handle = h;
        self.local_exec_committed.store(0, .release);
        self.local_pages_committed.store(0, .release);
        self.local_fault_committed.store(0, .release);
        self.base.store(base_addr, .release);
        self.syncLocalCommitted(base_addr);
        return true;
    }

    /// Linux test helper: creates a new memfd-backed GlobalCodeCache and returns its fd
    /// so tests can map the exact same backing at a second independent virtual address.
    pub fn initTestMemfd(
        self: *GlobalCodeCache,
        lo_hi_pairs: [*]const u64,
        range_count: u32,
        metal_flag: u32,
    ) !c_int {
        if (windows) return error.Unsupported;
        const fd = createLinuxSharedFd() orelse return error.OutOfMemory;
        errdefer _ = posix.close(fd);
        const raw = posix.mmap(null, total_bytes, linux_prot_rwx, linux_map_shared_noreserve, fd, 0);
        if (@intFromPtr(raw) == std.math.maxInt(usize) or raw == null) return error.OutOfMemory;
        const base_addr = @intFromPtr(raw.?);
        initHeader(base_addr, lo_hi_pairs, range_count, metal_flag);
        self.base.store(base_addr, .release);
        self.enabled.store(true, .release);
        return fd;
    }

    /// Linux test helper: maps an existing memfd at a fresh OS-chosen virtual address.
    pub fn attachTestMemfd(self: *GlobalCodeCache, fd: c_int) !void {
        if (windows) return error.Unsupported;
        const raw = posix.mmap(null, total_bytes, linux_prot_rwx, linux_map_shared_noreserve, fd, 0);
        if (@intFromPtr(raw) == std.math.maxInt(usize) or raw == null) return error.OutOfMemory;
        const base_addr = @intFromPtr(raw.?);
        const hdr = headerPtr(base_addr);
        if (hdr.magic != magic_value or hdr.version != cache_version) {
            _ = posix.munmap(raw.?, total_bytes);
            return error.InvalidHeader;
        }
        self.base.store(base_addr, .release);
        self.enabled.store(true, .release);
    }

    /// Releases a mapped view (primarily for isolated unit tests).
    pub fn deinitView(self: *GlobalCodeCache) void {
        self.enabled.store(false, .release);
        const b = self.base.swap(0, .acq_rel);
        if (b == 0) return;
        if (windows) {
            _ = win.UnmapViewOfFile(@ptrFromInt(b));
            if (self.win_handle) |h| {
                _ = win.CloseHandle(h);
                self.win_handle = null;
            }
        } else {
            _ = posix.munmap(@ptrFromInt(b), total_bytes);
        }
    }

    fn ensureSectionCommittedWin(
        base_addr: usize,
        section_offset: usize,
        section_limit: usize,
        chunk: usize,
        need: usize,
        global_wm: *std.atomic.Value(usize),
        local_wm: *std.atomic.Value(usize),
    ) bool {
        if (!windows) return true;
        const clamped = @min(need, section_limit);
        if (clamped <= local_wm.load(.acquire)) return true;
        const aligned = @min((clamped + chunk - 1) & ~(chunk - 1), section_limit);
        const start = local_wm.load(.acquire);
        if (aligned > start) {
            const ptr: *anyopaque = @ptrFromInt(base_addr + section_offset + start);
            if (win.VirtualAlloc(ptr, aligned - start, win.MEM_COMMIT, win.PAGE_EXECUTE_READWRITE) == null) {
                return false;
            }
        }
        var lcur = local_wm.load(.acquire);
        while (lcur < aligned) {
            if (local_wm.cmpxchgWeak(lcur, aligned, .release, .acquire)) |actual| {
                lcur = actual;
            } else break;
        }
        var gcur = global_wm.load(.acquire);
        while (gcur < aligned) {
            if (global_wm.cmpxchgWeak(gcur, aligned, .release, .acquire)) |actual| {
                gcur = actual;
            } else break;
        }
        return true;
    }

    fn syncLocalCommitted(self: *GlobalCodeCache, base_addr: usize) void {
        if (!windows) return;
        const hdr = headerPtr(base_addr);
        const p_need = hdr.pages_committed.load(.acquire);
        if (p_need > self.local_pages_committed.load(.acquire)) {
            _ = ensureSectionCommittedWin(base_addr, pages_offset, pages_bytes, win_pages_commit_chunk, p_need, &hdr.pages_committed, &self.local_pages_committed);
        }
        const f_need = hdr.fault_committed.load(.acquire);
        if (f_need > self.local_fault_committed.load(.acquire)) {
            _ = ensureSectionCommittedWin(base_addr, fault_offset, fault_bytes, win_fault_commit_chunk, f_need, &hdr.fault_committed, &self.local_fault_committed);
        }
        const e_need = hdr.exec_committed.load(.acquire);
        if (e_need > self.local_exec_committed.load(.acquire)) {
            _ = ensureSectionCommittedWin(base_addr, exec_offset, arena_bytes, win_exec_commit_chunk, e_need, &hdr.exec_committed, &self.local_exec_committed);
        }
    }

    pub fn ensureExecCommittedLocked(self: *GlobalCodeCache, need: usize) bool {
        if (!windows) return true;
        const b = self.base.load(.acquire);
        const hdr = headerPtr(b);
        return ensureSectionCommittedWin(b, exec_offset, arena_bytes, win_exec_commit_chunk, need, &hdr.exec_committed, &self.local_exec_committed);
    }

    pub fn ensurePagesCommittedLocked(self: *GlobalCodeCache, need: usize) bool {
        if (!windows) return true;
        const b = self.base.load(.acquire);
        const hdr = headerPtr(b);
        return ensureSectionCommittedWin(b, pages_offset, pages_bytes, win_pages_commit_chunk, need, &hdr.pages_committed, &self.local_pages_committed);
    }

    pub fn ensureFaultCommittedLocked(self: *GlobalCodeCache, need: usize) bool {
        if (!windows) return true;
        const b = self.base.load(.acquire);
        const hdr = headerPtr(b);
        return ensureSectionCommittedWin(b, fault_offset, fault_bytes, win_fault_commit_chunk, need, &hdr.fault_committed, &self.local_fault_committed);
    }

    /// Fast O(log N) check whether `pc` lies inside any read-only `dyld_shared_cache` range.
    pub fn containsPc(self: *const GlobalCodeCache, pc: u64) bool {
        const b = self.base.load(.acquire);
        if (b == 0) return false;
        const hdr = headerPtr(b);
        if (pc < hdr.ro_lo or pc >= hdr.ro_hi) return false;
        const n: usize = hdr.ro_range_count;
        var lo: usize = 0;
        var hi: usize = n;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (hdr.ro_ranges[mid].hi <= pc) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        return lo < n and pc >= hdr.ro_ranges[lo].lo and pc < hdr.ro_ranges[lo].hi;
    }

    pub fn overlapsRange(self: *const GlobalCodeCache, addr: u64, len: u64) bool {
        if (len == 0) return false;
        const b = self.base.load(.acquire);
        if (b == 0) return false;
        const hdr = headerPtr(b);
        const end = addr +| len;
        if (end <= hdr.ro_lo or addr >= hdr.ro_hi) return false;
        const n: usize = hdr.ro_range_count;
        var lo: usize = 0;
        var hi: usize = n;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (hdr.ro_ranges[mid].hi <= addr) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        return lo < n and hdr.ro_ranges[lo].lo < end;
    }

    inline fn matchesMachine(hdr: *const GlobalHeader, m: *const machine.Machine) bool {
        if (m.pac_address_keys_enabled) return false;
        if (hdr.config_ready.load(.acquire) == 0) return true;
        const db_nz: u32 = @intFromBool(m.direct_base != 0);
        return hdr.direct_base_nonzero == db_nz and
            hdr.guest_lo == m.guest_lo and
            hdr.guest_hi == m.guest_hi;
    }

    fn recoverAfterDeadOwnerLocked(_: *GlobalCodeCache, hdr: *GlobalHeader) void {
        // Advance executable_used past any partially written block / orphaned FaultSites
        // left behind by the dead compiler so the next block's FaultSites remain sorted
        // and no partial machine code is ever overwritten or jumped to.
        const cur = hdr.executable_used.load(.acquire);
        const bumped = std.mem.alignForward(usize, @min(cur +| translate.max_bytes, arena_bytes), 16);
        hdr.executable_used.store(@min(bumped, arena_bytes), .release);
    }

    /// Acquires the cross-process `compile_lock` storing our host PID.
    /// Recovers automatically if the lock holder died (`SIGKILL` / crash) after 50 ms.
    /// Returns true if recovery from a dead owner occurred.
    pub fn acquireLock(self: *GlobalCodeCache) bool {
        const b = self.base.load(.acquire);
        const hdr = headerPtr(b);
        const my_pid = hostPid();
        if (hdr.compile_lock.cmpxchgWeak(0, my_pid, .acquire, .monotonic) == null) {
            return false;
        }
        var spins: u32 = 0;
        var watched_owner: u32 = 0;
        var watch_start_ns: u64 = 0;
        while (true) {
            const cur = hdr.compile_lock.load(.acquire);
            if (cur == 0) {
                if (hdr.compile_lock.cmpxchgWeak(0, my_pid, .acquire, .monotonic) == null) {
                    return false;
                }
                watched_owner = 0;
                continue;
            }
            if (spins < 64) {
                std.atomic.spinLoopHint();
                spins += 1;
                continue;
            }
            yieldThread();
            if (cur != watched_owner) {
                watched_owner = cur;
                watch_start_ns = counter.hostNanoseconds(null, 0);
            } else {
                const now = counter.hostNanoseconds(null, 0);
                if (now >= watch_start_ns and now - watch_start_ns >= dead_owner_check_ns) {
                    if (cur != my_pid and isPidDead(cur)) {
                        if (hdr.compile_lock.cmpxchgStrong(cur, my_pid, .acq_rel, .acquire) == null) {
                            self.recoverAfterDeadOwnerLocked(hdr);
                            return true;
                        }
                    }
                    watch_start_ns = now;
                }
            }
        }
    }

    /// A cold block can execute in the interpreter while a peer compiles.
    /// Periodic blocking attempts still run the dead-owner recovery path.
    pub inline fn compilerBusy(self: *const GlobalCodeCache) bool {
        const b = self.base.load(.acquire);
        return b != 0 and headerPtr(b).compile_lock.load(.monotonic) != 0;
    }

    pub fn releaseLock(self: *GlobalCodeCache) void {
        const b = self.base.load(.acquire);
        headerPtr(b).compile_lock.store(0, .release);
    }

    /// Lock-free lookup of a `SharedCodePage` by 4 KiB guest page base.
    pub fn lookupPageLockFree(self: *GlobalCodeCache, page_base: u64) ?*SharedCodePage {
        const b = self.base.load(.acquire);
        if (b == 0) return null;
        if (windows) {
            const hdr = headerPtr(b);
            if (hdr.pages_committed.load(.acquire) > self.local_pages_committed.load(.acquire)) {
                self.syncLocalCommitted(b);
            }
        }
        const pt = pageTablePtr(b);
        var idx = hashPageBase(page_base);
        var probe: usize = 0;
        while (probe < page_table_max_probes) : (probe += 1) {
            const slot = &pt[idx];
            const sb = slot.base.load(.acquire);
            if (sb == 0) return null;
            if (sb == page_base) {
                const pidx = slot.page_idx.load(.acquire);
                if (pidx >= 1 and pidx <= max_pages) {
                    return &pagesPtr(b)[pidx - 1];
                }
                return null;
            }
            idx = (idx + 1) & page_table_mask;
        }
        return null;
    }

    fn getOrCreatePageLocked(self: *GlobalCodeCache, page_base: u64) ?*SharedCodePage {
        const b = self.base.load(.acquire);
        const hdr = headerPtr(b);
        const pt = pageTablePtr(b);
        var idx = hashPageBase(page_base);
        var probe: usize = 0;
        while (probe < page_table_max_probes) : (probe += 1) {
            const slot = &pt[idx];
            const sb = slot.base.load(.monotonic);
            if (sb == page_base) {
                const pidx = slot.page_idx.load(.monotonic);
                if (pidx >= 1 and pidx <= max_pages) {
                    return &pagesPtr(b)[pidx - 1];
                }
                return null;
            }
            if (sb == 0) {
                const used = hdr.page_pool_used.load(.monotonic);
                if (used >= max_pages) return null;
                if (!self.ensurePagesCommittedLocked((@as(usize, used) + 1) * @sizeOf(SharedCodePage))) {
                    return null;
                }
                const page = &pagesPtr(b)[used];
                @memset(&page.blocks, 0);
                hdr.page_pool_used.store(used + 1, .release);
                slot.page_idx.store(used + 1, .release);
                // Publish `slot.base` strictly LAST with .release so lock-free readers
                // always observe the initialized page_idx and zeroed blocks array.
                slot.base.store(page_base, .release);
                return page;
            }
            idx = (idx + 1) & page_table_mask;
        }
        return null;
    }

    /// Lock-free lookup of a compiled block in the global cache; updates `m.code.recent`
    /// with this process's local `arena_base` and `SharedCodePage.blocks` pointer on hit.
    pub fn lookupBlockLockFree(self: *GlobalCodeCache, m: *machine.Machine, pc: u64) ?dispatch.Block {
        if (pc % 4 != 0) return null;
        const b = self.base.load(.acquire);
        if (b == 0) return null;
        const hdr = headerPtr(b);
        if (!matchesMachine(hdr, m)) return null;

        const page_base = pc & ~(memory.page_size - 1);
        const page = self.lookupPageLockFree(page_base) orelse return null;
        const slot_idx: usize = @intCast((pc % memory.page_size) / 4);
        const off = @atomicLoad(u32, &page.blocks[slot_idx], .acquire);
        if (off == 0) return null;

        if (windows) {
            if (hdr.exec_committed.load(.acquire) > self.local_exec_committed.load(.acquire) or
                hdr.fault_committed.load(.acquire) > self.local_fault_committed.load(.acquire))
            {
                self.syncLocalCommitted(b);
            }
        }
        const ab = execBaseAddr(b);
        const page_number = pc >> memory.page_shift;
        m.code.recent[dispatch.recentIndex(page_number)] = .{
            .base = page_base,
            .blocks = &page.blocks,
            .arena_base = ab,
        };
        jit_stats.recordGlobalHit();
        return @ptrFromInt(ab + off);
    }

    /// Hotness gate for the global shared cache: threshold = 2 (or 0 if tiering disabled),
    /// because compiling one shared block accelerates all 136 iOS processes.
    pub inline fn shouldCompile(self: *GlobalCodeCache, pc: u64) bool {
        const priv_thresh = shared_cache.getTierThreshold();
        if (priv_thresh == 0) return true;
        const thresh: u8 = @min(default_global_tier_threshold, priv_thresh);
        const idx: usize = @intCast(((pc >> 2) *% 0x9e3779b97f4a7c15) >> (64 - 14));
        const prev = @atomicLoad(u8, &self.local_hot_counts[idx], .monotonic);
        if (prev >= thresh) return true;
        const next = prev +| 1;
        @atomicStore(u8, &self.local_hot_counts[idx], next, .monotonic);
        return next >= thresh;
    }

    /// Appends sorted FaultSite entries under `compile_lock` before advancing
    /// `executable_used` and publishing `page.blocks[slot]`.
    pub fn appendFaultSitesLocked(self: *GlobalCodeCache, sites: []const dispatch.FaultSite) bool {
        if (sites.len == 0) return true;
        const b = self.base.load(.acquire);
        const hdr = headerPtr(b);
        const cur = hdr.fault_site_count.load(.monotonic);
        if (cur + sites.len > max_fault_sites) return false;
        if (!self.ensureFaultCommittedLocked((cur + sites.len) * @sizeOf(dispatch.FaultSite))) {
            return false;
        }
        const dst = faultSitesPtr(b);
        @memcpy(dst[cur..][0..sites.len], sites);
        hdr.fault_site_count.store(cur + sites.len, .release);
        return true;
    }

    /// Publishes `executable_used` under `compile_lock` (after writing machine code,
    /// inline Ops, and FaultSites, and strictly BEFORE publishing `page.blocks[slot]`).
    pub fn commitExecutableUsedLocked(self: *GlobalCodeCache, new_used: usize) void {
        const b = self.base.load(.acquire);
        headerPtr(b).executable_used.store(new_used, .release);
    }

    /// Lock-free capacity check so callers NEVER acquire the cross-process
    /// `compile_lock` once the global arena, page pool, or fault table is full.
    pub inline fn isFull(self: *const GlobalCodeCache) bool {
        const b = self.base.load(.acquire);
        if (b == 0) return true;
        const hdr = headerPtr(b);
        const used = hdr.executable_used.load(.acquire);
        if (used >= arena_bytes or arena_bytes - used < translate.max_bytes) return true;
        if (hdr.fault_site_count.load(.acquire) >= max_fault_sites - 128) return true;
        if (hdr.page_pool_used.load(.acquire) >= max_pages) return true;
        return false;
    }

    /// Compiles (or returns concurrently compiled) 100% PIC native block at `pc` into
    /// the cross-process global cache.
    /// Returns `null` if the global cache is full or incompatible with `m`, allowing
    /// the caller to fall back cleanly to the process-private `SharedCodeCache`.
    pub fn compileAndGet(self: *GlobalCodeCache, m: *machine.Machine, pc: u64) machine.Stop!?dispatch.Block {
        if (pc % 4 != 0) {
            return m.raise(.{ .fault = .{ .address = pc, .access = .execute, .kind = .alignment } });
        }
        const b = self.base.load(.acquire);
        if (b == 0) return null;
        const hdr = headerPtr(b);
        if (!matchesMachine(hdr, m)) return null;
        if (self.isFull()) return null;

        // Verify the guest instruction word is readable before acquiring compile_lock.
        _ = try m.fetch(pc);

        const page_base = pc & ~(memory.page_size - 1);
        const page_number = pc >> memory.page_shift;
        const slot_idx: usize = @intCast((pc % memory.page_size) / 4);

        _ = self.acquireLock();
        defer self.releaseLock();
        jit_stats.recordGlobalLock();

        // Latch guest address-space parameters on first global compile.
        if (hdr.config_ready.load(.acquire) == 0) {
            if (m.pac_address_keys_enabled) return null;
            hdr.direct_base_nonzero = @intFromBool(m.direct_base != 0);
            hdr.guest_lo = m.guest_lo;
            hdr.guest_hi = m.guest_hi;
            hdr.config_ready.store(1, .release);
        } else if (!matchesMachine(hdr, m)) {
            return null;
        }

        const used = hdr.executable_used.load(.acquire);
        if (arena_bytes - used < translate.max_bytes) return null;
        if (hdr.fault_site_count.load(.acquire) >= max_fault_sites - 128) return null;

        const page = self.getOrCreatePageLocked(page_base) orelse return null;
        const ab = execBaseAddr(b);

        const existing_off = @atomicLoad(u32, &page.blocks[slot_idx], .acquire);
        if (existing_off != 0) {
            if (windows) self.syncLocalCommitted(b);
            m.code.recent[dispatch.recentIndex(page_number)] = .{
                .base = page_base,
                .blocks = &page.blocks,
                .arena_base = ab,
            };
            jit_stats.recordGlobalHit();
            return @ptrFromInt(ab + existing_off);
        }

        const compiled_off = translate.compileGlobal(m, self, page_base, page, pc) catch |err| switch (err) {
            error.Stop => return error.Stop,
            error.GlobalCacheFull => return null,
        };
        // Publish `page.blocks[slot_idx]` STRICTLY LAST with .release!
        @atomicStore(u32, &page.blocks[slot_idx], compiled_off, .release);
        _ = hdr.blocks_compiled.fetchAdd(1, .monotonic);
        jit_stats.recordGlobalCompiled();

        m.code.recent[dispatch.recentIndex(page_number)] = .{
            .base = page_base,
            .blocks = &page.blocks,
            .arena_base = ab,
        };
        return @ptrFromInt(ab + compiled_off);
    }

    /// Wait-free, async-signal-safe binary search for JIT fault recovery (Linux SIGSEGV & Windows VEH).
    pub fn findFaultSite(self: *const GlobalCodeCache, rip: usize) ?dispatch.FaultInfo {
        const b = self.base.load(.acquire);
        if (b == 0) return null;
        const ab = execBaseAddr(b);
        if (rip < ab or rip >= ab + arena_bytes) return null;
        const hdr = headerPtr(b);
        const count = hdr.fault_site_count.load(.acquire);
        if (count == 0) return null;
        const clamped = @min(count, max_fault_sites);
        const off: u64 = rip - ab;
        const items = faultSitesPtr(b);
        var lo: usize = 0;
        var hi: usize = clamped;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            const s = items[mid];
            const s_lo: u64 = s.lo_off;
            const s_hi: u64 = s_lo + s.len;
            if (off < s_lo) {
                hi = mid;
            } else if (off >= s_hi) {
                lo = mid + 1;
            } else {
                return s.info();
            }
        }
        return null;
    }

    pub fn snapshotStats(self: *const GlobalCodeCache) StatsSnapshot {
        const b = self.base.load(.acquire);
        if (b == 0) return .{};
        const hdr = headerPtr(b);
        return .{
            .mapped = true,
            .enabled = self.enabled.load(.acquire),
            .exec_used = hdr.executable_used.load(.acquire),
            .pages_used = hdr.page_pool_used.load(.acquire),
            .fault_sites = hdr.fault_site_count.load(.acquire),
            .total_compiled = hdr.blocks_compiled.load(.monotonic),
        };
    }
};

pub var global: GlobalCodeCache = .{};
