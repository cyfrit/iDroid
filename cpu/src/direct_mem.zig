// SPDX-License-Identifier: GPL-3.0-or-later
//! Direct linear host-memory support for Linux and Windows x86-64 hosts:
//! - Process-wide lock-free-read code invalidation epoch ring (safe across threads & fork).
//! - Leaf fault-contained memory access probes for interpreter / slow-path direct accesses.
//! - Shared JIT fault recovery epilogues (unwind JIT frame cleanly on SIGSEGV / VEH without siglongjmp).
const std = @import("std");
const builtin = @import("builtin");
const sync = @import("host/synchronization.zig");
const jit_stats = @import("interpreter/jit_stats.zig");

const windows = builtin.os.tag == .windows;

// ---- Process-wide code invalidation epoch ring ----

pub const InvalidationEntry = struct {
    lo: u64 = 0,
    hi: u64 = 0,
};

pub const ring_size = 256;
var ring_lock: sync.Mutex = .{};
var ring: [ring_size]InvalidationEntry = @splat(.{});
pub var global_epoch: std.atomic.Value(u64) = .init(1);

pub fn invalidateRange(guest_addr: u64, len: u64) void {
    if (len == 0) return;
    ring_lock.lock();
    defer ring_lock.unlock();
    const next = global_epoch.load(.monotonic) +% 1;
    ring[@intCast(next % ring_size)] = .{
        .lo = guest_addr,
        .hi = guest_addr +| len,
    };
    global_epoch.store(next, .release);
    jit_stats.recordGlobalEpochInvalidation();
}

pub fn invalidateAll() void {
    ring_lock.lock();
    defer ring_lock.unlock();
    const next = global_epoch.load(.monotonic) +% 1;
    ring[@intCast(next % ring_size)] = .{
        .lo = 0,
        .hi = std.math.maxInt(u64),
    };
    global_epoch.store(next, .release);
    jit_stats.recordGlobalEpochInvalidation();
}

pub fn beforeFork() void {
    ring_lock.lock();
}

pub fn afterFork(is_child: bool) void {
    if (is_child) {
        // Only the calling thread survives POSIX fork(); reset mutex cleanly.
        ring_lock = .{};
    } else {
        ring_lock.unlock();
    }
}

pub fn readRingRange(from_epoch: u64, to_epoch: u64, out: *[ring_size]InvalidationEntry) ?usize {
    const delta = to_epoch -% from_epoch;
    if (delta == 0) return 0;
    if (delta >= ring_size) return null; // caller should flush all
    ring_lock.lock();
    defer ring_lock.unlock();
    const latest = global_epoch.load(.acquire);
    const actual_delta = latest -% from_epoch;
    if (actual_delta >= ring_size) return null;
    var i: usize = 0;
    while (i < actual_delta) : (i += 1) {
        const e = ring[@intCast((from_epoch +% 1 +% i) % ring_size)];
        if (e.lo == 0 and e.hi == std.math.maxInt(u64)) return null;
        out[i] = e;
    }
    return actual_delta;
}

// ---- Fault-contained leaf memory probes (x86-64 SysV + Win64) ----
// Every probe touches guest memory inside [idroid_direct_probe_lo, idroid_direct_probe_hi).
// On SIGSEGV / VEH inside that range, idroid_cpu_handle_fault redirects RIP to
// idroid_direct_probe_fault, which sets RAX = 0 and returns cleanly to Zig!
// Note: no stack frame or callee-saved registers are modified inside the probe window
// except probe_cas128 which restores RBX in its own recovery label.

pub const ProbeRange = struct {
    lo: usize,
    hi: usize,
    recover: usize,
    cas128_lo: usize,
    cas128_hi: usize,
    cas128_recover: usize,
    jit_recover: usize,
    jit_recover_rbx: usize,
};

extern const idroid_direct_probe_lo: u8;
extern const idroid_direct_probe_hi: u8;
extern const idroid_direct_probe_recover: u8;
extern const idroid_direct_cas128_lo: u8;
extern const idroid_direct_cas128_hi: u8;
extern const idroid_direct_cas128_recover: u8;
extern const idroid_jit_fault_epilogue: u8;
extern const idroid_jit_fault_epilogue_rbx: u8;

// SysV: arg0=rdi, arg1=rsi, arg2=rdx, arg3=rcx
// Win64: arg0=rcx, arg1=rdx, arg2=r8, arg3=r9
pub extern fn idroid_probe_load8(ptr: [*]const u8, out: *u8) callconv(.c) bool;
pub extern fn idroid_probe_load16(ptr: [*]const u8, out: *u16) callconv(.c) bool;
pub extern fn idroid_probe_load32(ptr: [*]const u8, out: *u32) callconv(.c) bool;
pub extern fn idroid_probe_load64(ptr: [*]const u8, out: *u64) callconv(.c) bool;
pub extern fn idroid_probe_load128_aligned(ptr: [*]const u8, out: *u128) callconv(.c) bool;

pub extern fn idroid_probe_store8(ptr: [*]u8, val: u8) callconv(.c) bool;
pub extern fn idroid_probe_store16(ptr: [*]u8, val: u16) callconv(.c) bool;
pub extern fn idroid_probe_store32(ptr: [*]u8, val: u32) callconv(.c) bool;
pub extern fn idroid_probe_store64(ptr: [*]u8, val: u64) callconv(.c) bool;
pub extern fn idroid_probe_store128_aligned(ptr: [*]u8, val_lo: u64, val_hi: u64) callconv(.c) bool;

pub extern fn idroid_probe_cas8(ptr: [*]u8, expected: *u8, desired: u8) callconv(.c) bool;
pub extern fn idroid_probe_cas16(ptr: [*]u8, expected: *u16, desired: u16) callconv(.c) bool;
pub extern fn idroid_probe_cas32(ptr: [*]u8, expected: *u32, desired: u32) callconv(.c) bool;
pub extern fn idroid_probe_cas64(ptr: [*]u8, expected: *u64, desired: u64) callconv(.c) bool;
pub extern fn idroid_probe_cas128(ptr: [*]u8, expected: *u128, desired_lo: u64, desired_hi: u64) callconv(.c) bool;

pub fn probeRange() ProbeRange {
    return .{
        .lo = @intFromPtr(&idroid_direct_probe_lo),
        .hi = @intFromPtr(&idroid_direct_probe_hi),
        .recover = @intFromPtr(&idroid_direct_probe_recover),
        .cas128_lo = @intFromPtr(&idroid_direct_cas128_lo),
        .cas128_hi = @intFromPtr(&idroid_direct_cas128_hi),
        .cas128_recover = @intFromPtr(&idroid_direct_cas128_recover),
        .jit_recover = @intFromPtr(&idroid_jit_fault_epilogue),
        .jit_recover_rbx = @intFromPtr(&idroid_jit_fault_epilogue_rbx),
    };
}
