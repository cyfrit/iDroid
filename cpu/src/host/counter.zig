// SPDX-License-Identifier: GPL-3.0-or-later
//! Unified 24 MHz guest timebase (matching Apple A15 / iDroid commpage)
//! with portable Linux & Windows host clock backing.
const std = @import("std");
const builtin = @import("builtin");

pub const frequency: u64 = 24_000_000;
pub const numerator: u32 = 125;
pub const denominator: u32 = 3;

pub fn ticks(nanos: u64) u64 {
    return @intCast((@as(u128, nanos) * denominator) / numerator);
}

pub fn nanoseconds(value: u64) u128 {
    return (@as(u128, value) * numerator) / denominator;
}

pub fn hostNanoseconds(_: ?*anyopaque, _: u32) u64 {
    if (builtin.os.tag == .windows) {
        const win = struct {
            extern "kernel32" fn QueryPerformanceCounter(*i64) callconv(.winapi) c_int;
            extern "kernel32" fn QueryPerformanceFrequency(*i64) callconv(.winapi) c_int;
        };
        var count: i64 = 0;
        var freq: i64 = 1;
        _ = win.QueryPerformanceCounter(&count);
        _ = win.QueryPerformanceFrequency(&freq);
        if (count <= 0 or freq <= 0) return 0;
        return @intCast((@as(u128, @intCast(count)) * 1_000_000_000) / @as(u128, @intCast(freq)));
    } else {
        var ts: std.c.timespec = undefined;
        // CLOCK_MONOTONIC_RAW = 4 on Linux
        if (std.c.clock_gettime(.MONOTONIC_RAW, &ts) != 0) return 0;
        return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
    }
}

pub const Clock = struct {
    context: ?*anyopaque = null,
    read: *const fn (?*anyopaque, u32) u64 = hostNanoseconds,
    pub fn sample(self: Clock, id: u32) u64 {
        return self.read(self.context, id);
    }
};
