const std = @import("std");

// These helpers use the standard library's native futex implementation without
// creating an asynchronous I/O pool or depending on the windowing subsystem.
pub const Mutex = struct {
    native: std.Io.Mutex = .init,
    pub fn lock(self: *Mutex) void { std.Io.Threaded.mutexLockUncancelable(&self.native); }
    pub fn tryLock(self: *Mutex) bool { return self.native.tryLock(); }
    pub fn unlock(self: *Mutex) void { std.Io.Threaded.mutexUnlock(&self.native); }
};
pub const RecursiveMutex = struct {
    gate: Mutex = .{},
    owner: std.atomic.Value(usize) = .init(0),
    depth: usize = 0,
    pub fn lock(self: *RecursiveMutex) void {
        const id: usize = @intCast(std.Thread.getCurrentId());
        if (self.owner.load(.acquire) == id) { self.depth += 1; return; }
        self.gate.lock(); self.depth = 1; self.owner.store(id, .release);
    }
    pub fn tryLock(self: *RecursiveMutex) bool {
        const id: usize = @intCast(std.Thread.getCurrentId());
        if (self.owner.load(.acquire) == id) { self.depth += 1; return true; }
        if (!self.gate.tryLock()) return false;
        self.depth = 1; self.owner.store(id, .release); return true;
    }
    pub fn unlock(self: *RecursiveMutex) void {
        std.debug.assert(self.owner.load(.acquire) == @as(usize, @intCast(std.Thread.getCurrentId())));
        self.depth -= 1;
        if (self.depth != 0) return;
        self.owner.store(0, .release); self.gate.unlock();
    }
};
pub const Condition = struct {
    native: std.Io.Condition = .init,
    pub fn wait(self: *Condition, mutex: *Mutex) void { self.native.waitUncancelable(std.Io.Threaded.global_single_threaded.io(), &mutex.native); }
    pub fn waitFor(self: *Condition, mutex: *Mutex, nanoseconds: i96) bool {
        self.native.waitTimeout(std.Io.Threaded.global_single_threaded.io(), &mutex.native, .{ .duration = .{ .clock = .awake, .raw = .fromNanoseconds(nanoseconds) } }) catch |failure| switch (failure) {
            error.Timeout => return false,
            error.Canceled => unreachable, // No cancelation operation is exposed by this backend.
        };
        return true;
    }
    pub fn signal(self: *Condition) void { self.native.signal(std.Io.Threaded.global_single_threaded.io()); }
    pub fn broadcast(self: *Condition) void { self.native.broadcast(std.Io.Threaded.global_single_threaded.io()); }
};

pub const Event = struct {
    native: std.Io.Event = .unset,
    pub fn wait(self: *Event) void { self.native.waitUncancelable(std.Io.Threaded.global_single_threaded.io()); }
    pub fn waitFor(self: *Event, nanoseconds: i96) bool {
        const io = std.Io.Threaded.global_single_threaded.io();
        const deadline: std.Io.Clock.Timestamp = .{ .clock = .awake, .raw = .fromNanoseconds(std.Io.Clock.awake.now(io).nanoseconds + nanoseconds) };
        while (true) {
            self.native.waitTimeout(io, .{ .deadline = deadline }) catch |failure| switch (failure) {
                error.Timeout => { if (std.Io.Clock.awake.now(io).nanoseconds >= deadline.raw.nanoseconds) return false; continue; },
                error.Canceled => unreachable,
            };
            return true;
        }
    }
    pub fn set(self: *Event) void { self.native.set(std.Io.Threaded.global_single_threaded.io()); }
};
