//! Per-page decoded-instruction/native-block cache and interpreter loop.
//!
//! Each executable guest page gets a `CodePage` of 1024 operation slots that
//! start as lazy decoders. Executing a slot the first time decodes the word
//! in place, so every later visit costs one indirect call. Invalidation
//! retires pages instead of freeing them, because a guest store may hit the
//! page that is executing; the loop releases retired pages at its next poll.
//! The translating engine stores native entries in these same pages. A bounded
//! executable bump arena is reclaimed on whole-cache flush; retiring a page
//! immediately makes its native entries unreachable and never rewrites code
//! still on the host stack. No direct block links require separate unlinking.
const std = @import("std");
const machine = @import("machine.zig");
const memory = @import("memory.zig");
const decode = @import("decode.zig").decode;
const Machine = machine.Machine;
const Stop = machine.Stop;
const allocator = std.heap.c_allocator;
const mapping = @import("../host/mapping.zig");

/// Native blocks share the decoded page's lifetime and invalidation boundary.
pub const Block = *const fn (*Machine) callconv(.c) u64;

/// Executes one decoded instruction at `pc` and returns the next PC. On
/// `error.Stop` the handler has set `Machine.exit` and committed no
/// architectural state beyond what the exit kind defines.
pub const Handler = *const fn (m: *Machine, op: *const Op, pc: u64) Stop!u64;

/// One decoded instruction. Decoders precompute values that are costly to
/// derive (immediates, bit masks, offsets) into `imm` and `aux`; handlers
/// read register numbers from `word`.
pub const Op = struct {
    run: Handler,
    word: u32,
    aux: u32 = 0,
    imm: u64 = 0,
};

/// Instructions between checks for pause requests and retired pages.
pub const poll_interval = 16384;

const slots = memory.page_size / 4;
pub const recent_size: usize = 2048;
pub const recent_bits = @ctz(recent_size);
pub const recent_mix: u32 = 0x9e3779b9;

/// Multiplicative page hashing spreads regularly spaced destinations.
/// The complete 64-bit page tag is still compared before a jump.
pub inline fn recentIndex(page: u64) usize {
    return (@as(u32, @truncate(page)) *% recent_mix) >> (32 - recent_bits);
}
/// Decoded pages kept per engine before the cache is flushed.
const max_pages = 768;
/// First 16 bytes of every executable arena are reserved so offset 0 always
/// represents "untranslated" and valid block offsets are always >= 16.
pub const arena_reserved_bytes: usize = 16;

/// Fault metadata returned by `findFaultSite` (both private and shared caches).
pub const FaultInfo = struct {
    guest_pc: u64,
    is_store: bool,
    restore_rbx: bool,
};

/// Compact 16-byte native code range for a JIT-emitted direct-memory load/store,
/// sorted by `lo_off` (byte offset from executable arena base).
pub const FaultSite = struct {
    lo_off: u32, // offset from executable arena base
    len: u16, // hi - lo (split if > 65535)
    flags: u16, // bit 0 = is_store, bit 1 = restore_rbx
    guest_pc: u64,

    pub const flag_is_store: u16 = 1 << 0;
    pub const flag_restore_rbx: u16 = 1 << 1;

    pub inline fn isStore(self: FaultSite) bool {
        return (self.flags & flag_is_store) != 0;
    }

    pub inline fn restoreRbx(self: FaultSite) bool {
        return (self.flags & flag_restore_rbx) != 0;
    }

    pub inline fn info(self: FaultSite) FaultInfo {
        return .{
            .guest_pc = self.guest_pc,
            .is_store = self.isStore(),
            .restore_rbx = self.restoreRbx(),
        };
    }

    pub fn make(lo_off: u32, len: u16, is_store: bool, restore_rbx: bool, guest_pc: u64) FaultSite {
        var f: u16 = 0;
        if (is_store) f |= flag_is_store;
        if (restore_rbx) f |= flag_restore_rbx;
        return .{
            .lo_off = lo_off,
            .len = len,
            .flags = f,
            .guest_pc = guest_pc,
        };
    }
};
comptime {
    std.debug.assert(@sizeOf(FaultSite) == 16);
}

/// Position-independent thread-local recent page cache entry (32 bytes exact
/// for fast `shl 5` indexing in generated x86-64 code).
pub const RecentEntry = extern struct {
    base: u64 = 1, // odd value never matches 4KiB-aligned PC
    blocks: ?[*]const u32 = null,
    arena_base: usize = 0,
    _pad: usize = 0,
};
comptime {
    std.debug.assert(@sizeOf(RecentEntry) == 32);
    std.debug.assert(@offsetOf(RecentEntry, "base") == 0);
    std.debug.assert(@offsetOf(RecentEntry, "blocks") == 8);
    std.debug.assert(@offsetOf(RecentEntry, "arena_base") == 16);
}

/// Unresolved same-page edges. Nodes live in the executable arena and are
/// discarded with their page; no separate allocations or unlinking are needed.
pub const PendingLink = struct {
    next: ?*PendingLink,
    patch_offset: u32,
    target: u16,
};

pub const CodePage = struct {
    base: u64,
    ops: ?*[slots]Op = null,
    /// Compact u32 byte offsets into the executable arena (0 = untranslated).
    blocks: [slots]u32 = @splat(0),
    pending: ?*PendingLink = null,

    pub fn ensureOps(self: *CodePage) error{OutOfMemory}!*[slots]Op {
        if (self.ops) |o| return o;
        const o = try allocator.create([slots]Op);
        o.* = @splat(.{ .run = decodeSlot, .word = 0 });
        self.ops = o;
        return o;
    }

    pub fn destroy(self: *CodePage) void {
        if (self.ops) |o| allocator.destroy(o);
        allocator.destroy(self);
    }
};

/// Per-site polymorphic targets, stored alongside their native block in the
/// executable arena. Any code invalidation changes the cache generation.
pub const IndirectSite = struct {
    generation: u64 = 0,
    targets: [4]struct { pc: u64 = 0, block: ?Block = null } = @splat(.{}),
};

pub const CodeCache = struct {
    pages: std.AutoHashMapUnmanaged(u64, *CodePage) = .empty,
    recent: [recent_size]RecentEntry = @splat(.{}),
    retired: std.ArrayList(*CodePage) = .empty,
    executable: ?mapping.Executable = null,
    executable_used: usize = arena_reserved_bytes,
    fault_sites: std.ArrayList(FaultSite) = .empty,
    generation: u64 = 1,
    pending_site: ?*IndirectSite = null,

    pub fn addFaultSite(self: *CodeCache, site: FaultSite) void {
        self.fault_sites.append(allocator, site) catch {};
    }

    pub fn findFaultSite(self: *const CodeCache, rip: usize) ?FaultInfo {
        const exec = self.executable orelse return null;
        const arena_base = @intFromPtr(exec.bytes.ptr);
        if (rip < arena_base or rip >= arena_base + exec.bytes.len) return null;
        const off: u64 = rip - arena_base;
        const items = self.fault_sites.items;
        var lo: usize = 0;
        var hi: usize = items.len;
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

    pub fn remember(self: *CodeCache, pc: u64, block: Block) void {
        const site = self.pending_site orelse return;
        self.pending_site = null;
        // Never revive other entries after their native targets were retired.
        if (site.generation != self.generation) site.targets = @splat(.{});
        var i = site.targets.len - 1;
        while (i != 0) : (i -= 1) site.targets[i] = site.targets[i - 1];
        site.targets[0] = .{ .pc = pc, .block = block };
        site.generation = self.generation;
    }
    fn invalidateTargets(self: *CodeCache) void {
        self.generation +%= 1;
        self.pending_site = null;
    }

    pub fn deinit(self: *CodeCache) void {
        var pages = self.pages.valueIterator();
        while (pages.next()) |page| page.*.destroy();
        self.pages.deinit(allocator);
        self.releaseRetired();
        self.retired.deinit(allocator);
        self.fault_sites.deinit(allocator);
        if (self.executable) |executable| executable.release();
        self.* = .{};
    }

    /// Drops the decoded instructions of guest page number `page`.
    pub fn invalidatePage(self: *CodeCache, space: *memory.AddressSpace, page: u64) void {
        const base = page << memory.page_shift;
        const entry = self.pages.fetchRemove(base) orelse return;
        self.invalidateTargets();
        const slot = &self.recent[recentIndex(page)];
        if (slot.base == base) slot.* = .{};
        space.setCode(page, false);
        // Losing a retired page only leaks it until the next flush; the
        // dispatcher never touches a page after retiring it.
        self.retired.append(allocator, entry.value) catch entry.value.destroy();
    }

    /// Drops decoded instructions overlapping `[address, address + size)`.
    pub fn invalidateRange(self: *CodeCache, space: *memory.AddressSpace, address: u64, size: u64) void {
        const first = address >> memory.page_shift;
        const last = (address +| (size -| 1)) >> memory.page_shift;
        while (true) {
            var found: ?u64 = null;
            var keys = self.pages.keyIterator();
            while (keys.next()) |base| {
                const page = base.* >> memory.page_shift;
                if (page >= first and page <= last) {
                    found = page;
                    break;
                }
            }
            self.invalidatePage(space, found orelse return);
        }
    }

    pub fn flush(self: *CodeCache, space: *memory.AddressSpace) void {
        self.invalidateTargets();
        var pages = self.pages.valueIterator();
        while (pages.next()) |page| {
            space.setCode(page.*.base >> memory.page_shift, false);
            page.*.destroy();
        }
        self.pages.clearRetainingCapacity();
        self.recent = @splat(.{});
        self.releaseRetired();
        self.fault_sites.clearRetainingCapacity();
        self.executable_used = arena_reserved_bytes;
    }

    /// Drops decoded pages and returns physical JIT pages to the host OS when a
    /// worker thread parks idle (MADV_DONTNEED on Linux / DiscardVirtualMemory on Windows).
    pub fn shrink(self: *CodeCache, space: *memory.AddressSpace) void {
        self.flush(space);
        self.pages.clearAndFree(allocator);
        self.fault_sites.clearAndFree(allocator);
        if (self.executable) |exec| {
            mapping.advise(exec.bytes, 4) catch {};
        }
    }

    /// Frees retired pages; callers guarantee none is executing.
    pub fn releaseRetired(self: *CodeCache) void {
        for (self.retired.items) |page| page.destroy();
        self.retired.clearRetainingCapacity();
    }
};

const Error = error{OutOfMemory};

pub fn lookup(m: *Machine, pc: u64, comptime translated: bool) (Stop || Error)!*CodePage {
    if (pc % 4 != 0) return m.raise(.{ .fault = .{ .address = pc, .access = .execute, .kind = .alignment } });
    const base = pc & ~(memory.page_size - 1);
    const page_number = pc >> memory.page_shift;
    const recent = &m.code.recent[recentIndex(page_number)];
    if (m.code.pages.get(base)) |page| {
        if (translated) {
            const arena_base = if (m.code.executable) |exec| @intFromPtr(exec.bytes.ptr) else 0;
            recent.* = .{ .base = base, .blocks = &page.blocks, .arena_base = arena_base };
        }
        return page;
    }
    _ = try m.fetch(pc);
    if (m.code.pages.count() >= max_pages) m.code.flush(&m.memory);
    try m.code.pages.ensureUnusedCapacity(allocator, 1);
    const page = try allocator.create(CodePage);
    // The JIT stores fallback Ops inline in its executable arena, so translated
    // pages never allocate the 24 KiB interpreter Op table.
    page.* = .{ .base = base };
    if (!translated) {
        _ = page.ensureOps() catch |err| {
            page.destroy();
            return err;
        };
    }
    m.code.pages.putAssumeCapacityNoClobber(base, page);
    if (!m.direct_memory) m.memory.setCode(page_number, true);
    if (translated) {
        const arena_base = if (m.code.executable) |exec| @intFromPtr(exec.bytes.ptr) else 0;
        recent.* = .{ .base = base, .blocks = &page.blocks, .arena_base = arena_base };
    }
    return page;
}

fn decodeSlot(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
    const slot: *Op = @constCast(op);
    slot.* = decode(try m.fetch(pc), pc);
    return slot.run(m, slot, pc);
}

/// Runs from `m.regs.pc` until an exit. On return `m.exit` says why and
/// `m.regs.pc` is the PC to resume at.
pub fn run(m: *Machine) Error!void {
    m.exit = .none;
    if (m.application_poll.swap(false, .acq_rel)) { m.exit = .preempted; return; }
    m.budget = poll_interval;
    m.code.releaseRetired();
    var pc = m.regs.pc;
    var page = lookup(m, pc, false) catch |failure| return stop(m, pc, failure);
    var ops = page.ensureOps() catch return error.OutOfMemory;
    while (true) {
        const op = &ops[@intCast((pc >> 2) % slots)];
        pc = op.run(m, op, pc) catch {
            m.regs.pc = if (m.exit == .supervisor_call) pc +% 4 else pc;
            return;
        };
        m.budget -= 1;
        if (m.budget == 0) {
            m.budget = poll_interval;
            if (m.pause_requested.swap(false, .acq_rel) or m.application_yield.load(.acquire)) {
                m.regs.pc = pc;
                m.exit = .preempted;
                return;
            }
            if (m.direct_memory) {
                const prev_epoch = m.seen_epoch;
                m.syncInvalidations();
                if (m.seen_epoch != prev_epoch) {
                    page = lookup(m, pc, false) catch |failure| return stop(m, pc, failure);
                    ops = page.ensureOps() catch return error.OutOfMemory;
                    continue;
                }
            }
            if (m.code.retired.items.len != 0) {
                m.code.releaseRetired();
                page = lookup(m, pc, false) catch |failure| return stop(m, pc, failure);
                ops = page.ensureOps() catch return error.OutOfMemory;
                continue;
            }
        }
        // Also catches misaligned PCs, whose low bits never match a base.
        if (pc & ~(memory.page_size - 4) != page.base) {
            page = lookup(m, pc, false) catch |failure| return stop(m, pc, failure);
            ops = page.ensureOps() catch return error.OutOfMemory;
        }
    }
}

fn stop(m: *Machine, pc: u64, failure: (Stop || Error)) Error!void {
    m.regs.pc = pc;
    if (failure == error.OutOfMemory) return error.OutOfMemory;
}
