// SPDX-License-Identifier: GPL-3.0-or-later
//! Process-wide shared JIT code cache for direct-memory execution.
//!
//! All threads of one guest process share the same guest address space
//! `[guest_lo, guest_hi)` and `direct_base`. Sharing the compiled x86-64
//! blocks and `CodePage` tables eliminates redundant per-thread translation
//! and cuts per-process memory by ~10x, while preserving read-only shared
//! cache translations across `fork()` + `exec()` (`vm::reset_keeping`).
//!
//! Concurrency invariants:
//! - Hot execution path is lock-free: threads increment `active_readers`
//!   around JIT execution and yield at the poll point whenever `flush_pending`
//!   is set.
//! - Thread-local `m.code.recent` (4096-entry direct-mapped cache) misses check
//!   the lock-free process-wide 65536-slot open-addressed `page_table` first
//!   before ever acquiring `compile_lock`.
//! - Compilation acquires `compile_lock`, bumps `executable_used` monotonically,
//!   appends sorted `FaultSite` entries into a fixed virtual reservation with
//!   an atomic length counter, publishes new `CodePage`s into `page_table` with
//!   release semantics, and publishes `page.blocks[slot]` with release semantics.
//!   No live machine code bytes are ever mutated in place.
//! - `CodePage`s retired by fine-grained invalidation have their `blocks` slots
//!   zeroed atomically and remain allocated in `retired` until `flushBlocking`
//!   waits for `active_readers == 0`, so cross-page direct slot pointers and
//!   lock-free `page_table` lookups never dangle or jump to stale code.
//! - `findFaultSite(rip)` is wait-free and async-signal-safe (Linux SIGSEGV
//!   and Windows VEH safe).
//! - Full flushes set `flush_pending`, wait for `active_readers == 0`, then
//!   safely reclaim all pages and reset the bump arena.
const std = @import("std");
const dispatch = @import("dispatch.zig");
const machine = @import("machine.zig");
const memory = @import("memory.zig");
const direct_mem = @import("../direct_mem.zig");
const mapping = @import("../host/mapping.zig");
const translate = @import("jit/translate.zig");
const jit_stats = @import("jit_stats.zig");
const counter = @import("../host/counter.zig");

const allocator = std.heap.c_allocator;

pub const arena_bytes: usize = 256 * 1024 * 1024;
pub const max_pages: usize = 32768;
pub const max_fault_sites: usize = 2 * 1024 * 1024;
const fault_commit_chunk: usize = 64 * 1024;

pub const page_table_size: usize = 2 * max_pages;
const page_table_mask: usize = page_table_size - 1;
const page_table_max_probes: usize = 128;
const empty_base: u64 = 0;
const tombstone_base: u64 = 1;

pub const hot_table_size: usize = 16384;
pub const default_tier_threshold: u8 = 4;

const chunk_shift: u6 = 16; // 64 KiB chunks for fast lock-free overlap filter
const chunk_filter_bits: usize = 65536;
const chunk_filter_words: usize = chunk_filter_bits / 64;
const idle_shrink_ns: u64 = if (@import("builtin").os.tag == .windows) 55_000_000_000 else 5_000_000_000;
const idle_shrink_threshold: usize = 8 * 1024 * 1024; // keep small (<8 MiB) caches warm

const c_env = struct {
    extern "c" fn getenv(name: [*:0]const u8) ?[*:0]const u8;
};

var tier_init_state: std.atomic.Value(u8) = .init(0); // 0=uninit, 1=initing, 2=done
var tier_threshold_val: std.atomic.Value(u8) = .init(default_tier_threshold);

pub fn initTierThreshold() void {
    if (tier_init_state.load(.acquire) == 2) return;
    if (tier_init_state.cmpxchgStrong(0, 1, .acq_rel, .acquire) == null) {
        var thresh: u8 = default_tier_threshold;
        if (c_env.getenv("IDROID_JIT_TIER_THRESHOLD")) |raw| {
            const slice = std.mem.span(raw);
            if (std.fmt.parseUnsigned(u16, slice, 10)) |parsed| {
                thresh = @intCast(@min(parsed, 255));
            } else |_| {}
        }
        tier_threshold_val.store(thresh, .release);
        tier_init_state.store(2, .release);
    } else {
        while (tier_init_state.load(.acquire) != 2) {
            std.atomic.spinLoopHint();
        }
    }
}

pub inline fn getTierThreshold() u8 {
    if (tier_init_state.load(.acquire) != 2) initTierThreshold();
    return tier_threshold_val.load(.monotonic);
}

pub fn setTierThreshold(val: u8) u8 {
    initTierThreshold();
    return tier_threshold_val.swap(val, .acq_rel);
}

pub const PageSlot = struct {
    base: std.atomic.Value(u64) = .init(empty_base),
    page: std.atomic.Value(?*dispatch.CodePage) = .init(null),
};

inline fn hashPageBase(base: u64) usize {
    const page_num = base >> memory.page_shift;
    return @intCast((page_num *% 0x9e3779b97f4a7c15) >> (64 - @ctz(page_table_size)));
}

pub const SharedCodeCache = struct {
    /// Fork-safe spinlock protecting `pages`, `retired`, `page_table` writes,
    /// `executable_used`, and `fault_sites` appends. Never held across guest execution.
    compile_lock: std.atomic.Value(u32) = .init(0),
    /// Threads currently executing inside `executable` or holding pointers to
    /// `CodePage`s from this cache.
    active_readers: std.atomic.Value(u32) = .init(0),
    /// When true, new readers pause and active readers release at poll so a
    /// full flush can safely reclaim the arena.
    flush_pending: std.atomic.Value(bool) = .init(false),
    /// Incremented on every page invalidation or flush; threads compare against
    /// `m.shared_gen` to invalidate their thread-local `recent` & `ras` caches.
    generation: std.atomic.Value(u64) = .init(1),
    /// Last `direct_mem.global_epoch` synced into this cache.
    synced_epoch: std.atomic.Value(u64) = .init(0),
    /// Number of live pages currently in `pages` (lock-free fast check for invalidation).
    live_page_count: std.atomic.Value(usize) = .init(0),
    /// Monotonic activity counter incremented on `exitReader()` so `shrinkIfIdle()`
    /// only reclaims physical RAM after true process-wide idleness (>= 5s).
    activity_seq: std.atomic.Value(u64) = .init(0),
    idle_seen_seq: u64 = 0,
    idle_since_ns: u64 = 0,
    /// Lazily allocated 65536-slot open-addressed lock-free page lookup table.
    page_table_arena: ?mapping.Arena = null,
    page_table: std.atomic.Value(?[*]PageSlot) = .init(null),
    /// 65536-bit (8 KiB) monotonic Bloom filter of 64 KiB guest chunks containing
    /// compiled pages since the last `flushBlocking`. Enables O(1) lock-free
    /// short-circuiting of non-code `munmap`/`mprotect` invalidations.
    chunk_filter: [chunk_filter_words]std.atomic.Value(u64) = @splat(.init(0)),

    configured: bool = false,
    direct_base: u64 = 0,
    guest_lo: u64 = 0,
    guest_hi: u64 = 0,

    pages: std.AutoHashMapUnmanaged(u64, *dispatch.CodePage) = .empty,
    retired: std.ArrayList(*dispatch.CodePage) = .empty,
    executable: ?mapping.Executable = null,
    arena_base: std.atomic.Value(usize) = .init(0),
    executable_used: usize = dispatch.arena_reserved_bytes,

    /// Fixed-size 16 KiB hotness filter for tiered execution (zero heap alloc).
    hot_counts: [hot_table_size]u8 = @splat(0),

    /// Fixed virtual reservation for sorted FaultSite entries so `findFaultSite`
    /// never races with heap reallocation in a SIGSEGV/VEH handler.
    fault_arena: ?mapping.Arena = null,
    fault_committed_bytes: usize = 0,
    fault_site_count: std.atomic.Value(usize) = .init(0),

    fn acquireLock(self: *SharedCodeCache) void {
        // Contending translators should not repeatedly request exclusive
        // ownership of the cache line while another thread emits a block.
        var spins: usize = 0;
        while (self.compile_lock.cmpxchgWeak(0, 1, .acquire, .monotonic) != null) {
            while (self.compile_lock.load(.monotonic) != 0) {
                if (spins < 64) {
                    std.atomic.spinLoopHint();
                    spins += 1;
                } else {
                    std.Thread.yield() catch {};
                }
            }
        }
    }

    fn releaseLock(self: *SharedCodeCache) void {
        self.compile_lock.store(0, .release);
    }

    inline fn markChunkFilterLocked(self: *SharedCodeCache, base: u64) void {
        const bit_idx: usize = @intCast((base >> chunk_shift) & (chunk_filter_bits - 1));
        const word_idx = bit_idx >> 6;
        const mask = @as(u64, 1) << @as(u6, @intCast(bit_idx & 63));
        _ = self.chunk_filter[word_idx].fetchOr(mask, .release);
    }

    inline fn testChunkFilter(self: *const SharedCodeCache, chunk_num: u64) bool {
        const bit_idx: usize = @intCast(chunk_num & (chunk_filter_bits - 1));
        const word_idx = bit_idx >> 6;
        const mask = @as(u64, 1) << @as(u6, @intCast(bit_idx & 63));
        return (self.chunk_filter[word_idx].load(.acquire) & mask) != 0;
    }

    fn clearChunkFilterLocked(self: *SharedCodeCache) void {
        for (&self.chunk_filter) |*w| w.store(0, .release);
    }

    /// Wait-free/lock-free lookup of `base` in the process-wide 65536-slot table.
    /// Caller must hold reader participation (or tolerate non-freed `CodePage`s).
    pub fn lookupPageLockFree(self: *const SharedCodeCache, base: u64) ?*dispatch.CodePage {
        const pt = self.page_table.load(.acquire) orelse return null;
        var idx = hashPageBase(base);
        var probe: usize = 0;
        while (probe < page_table_max_probes) : (probe += 1) {
            const slot = &pt[idx];
            const b = slot.base.load(.acquire);
            if (b == empty_base) return null;
            if (b == base) {
                if (slot.page.load(.acquire)) |pg| {
                    if (pg.base == base) return pg;
                }
                // Slot was concurrently tombstoned or reused; fall back cleanly.
                return null;
            }
            idx = (idx + 1) & page_table_mask;
        }
        return null;
    }

    /// Publishes `(base, page)` into `page_table` while `compile_lock` is held.
    fn insertPageLockFreeLocked(self: *SharedCodeCache, base: u64, page: *dispatch.CodePage) void {
        const pt = self.page_table.load(.monotonic) orelse return;
        var idx = hashPageBase(base);
        var first_tombstone: ?usize = null;
        var probe: usize = 0;
        while (probe < page_table_max_probes) : (probe += 1) {
            const slot = &pt[idx];
            const b = slot.base.load(.monotonic);
            if (b == base) {
                slot.page.store(page, .release);
                return;
            }
            if (b == tombstone_base and first_tombstone == null) {
                first_tombstone = idx;
            } else if (b == empty_base) {
                const target = first_tombstone orelse idx;
                pt[target].page.store(page, .release);
                pt[target].base.store(base, .release);
                return;
            }
            idx = (idx + 1) & page_table_mask;
        }
        if (first_tombstone) |target| {
            pt[target].page.store(page, .release);
            pt[target].base.store(base, .release);
        }
    }

    /// Tombstones `base` in `page_table` while `compile_lock` is held.
    fn removePageLockFreeLocked(self: *SharedCodeCache, base: u64) void {
        const pt = self.page_table.load(.monotonic) orelse return;
        var idx = hashPageBase(base);
        var probe: usize = 0;
        while (probe < page_table_max_probes) : (probe += 1) {
            const slot = &pt[idx];
            const b = slot.base.load(.monotonic);
            if (b == empty_base) return;
            if (b == base) {
                slot.base.store(tombstone_base, .release);
                slot.page.store(null, .release);
                return;
            }
            idx = (idx + 1) & page_table_mask;
        }
    }

    fn clearPageTableLocked(self: *SharedCodeCache) void {
        const pt = self.page_table.load(.monotonic) orelse return;
        for (pt[0..page_table_size]) |*slot| {
            slot.base.store(empty_base, .monotonic);
            slot.page.store(null, .monotonic);
        }
    }

    /// Lock-free check for whether `[guest_addr, guest_addr + len)` overlaps any
    /// live compiled `CodePage` in `SharedCodeCache`. Used to skip unnecessary
    /// `global_epoch` bumps for non-executable data/heap/stack/IOSurface unmaps
    /// and protections.
    pub fn overlapsAnyCodePage(self: *const SharedCodeCache, guest_addr: u64, len: u64) bool {
        if (len == 0) return false;
        if (self.live_page_count.load(.acquire) == 0) return false;
        const hi = guest_addr +| len;
        if (hi <= guest_addr) return false;
        const first_chunk = guest_addr >> chunk_shift;
        const last_chunk = (hi - 1) >> chunk_shift;
        // Very large ranges (e.g. execve reset_keeping >= 16 MiB): conservatively invalidate.
        if (last_chunk - first_chunk >= 256) return true;
        const first_page = guest_addr >> memory.page_shift;
        const last_page = (hi - 1) >> memory.page_shift;
        var c = first_chunk;
        while (c <= last_chunk) : (c += 1) {
            if (!self.testChunkFilter(c)) continue;
            const c_first_page = @max(first_page, c << (chunk_shift - memory.page_shift));
            const c_last_page = @min(last_page, ((c + 1) << (chunk_shift - memory.page_shift)) - 1);
            var p = c_first_page;
            while (p <= c_last_page) : (p += 1) {
                if (self.lookupPageLockFree(p << memory.page_shift) != null) return true;
            }
        }
        return false;
    }

    pub fn enterReader(self: *SharedCodeCache, m: *machine.Machine) void {
        while (true) {
            while (self.flush_pending.load(.acquire)) {
                std.atomic.spinLoopHint();
            }
            _ = self.active_readers.fetchAdd(1, .acq_rel);
            if (!self.flush_pending.load(.acquire)) break;
            _ = self.active_readers.fetchSub(1, .acq_rel);
        }
        const gen = self.generation.load(.acquire);
        if (m.shared_gen != gen) {
            m.clearSharedThreadCaches();
            m.shared_gen = gen;
        }
    }

    pub fn exitReader(self: *SharedCodeCache) void {
        _ = self.activity_seq.fetchAdd(1, .monotonic);
        _ = self.active_readers.fetchSub(1, .acq_rel);
    }

    pub fn pollReader(self: *SharedCodeCache, m: *machine.Machine) void {
        if (self.flush_pending.load(.acquire)) {
            self.exitReader();
            self.enterReader(m);
        }
        if (self.synced_epoch.load(.acquire) != direct_mem.global_epoch.load(.acquire)) {
            self.syncGlobalInvalidations(m, true);
        }
        const gen = self.generation.load(.acquire);
        if (m.shared_gen != gen) {
            m.clearSharedThreadCaches();
            m.shared_gen = gen;
        }
    }

    /// Wait-free, async-signal-safe binary search for JIT fault recovery.
    pub fn findFaultSite(self: *const SharedCodeCache, rip: usize) ?dispatch.FaultInfo {
        const count = self.fault_site_count.load(.acquire);
        if (count == 0) return null;
        const base = self.arena_base.load(.acquire);
        if (base == 0 or rip < base or rip >= base + arena_bytes) return null;
        const arena = self.fault_arena orelse return null;
        const off: u64 = rip - base;
        const items: [*]const dispatch.FaultSite = @ptrCast(@alignCast(arena.bytes.ptr));
        var lo: usize = 0;
        var hi: usize = count;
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

    /// Appends a sorted FaultSite while `compile_lock` is held.
    pub fn addFaultSiteLocked(self: *SharedCodeCache, site: dispatch.FaultSite) void {
        const idx = self.fault_site_count.load(.monotonic);
        if (idx >= max_fault_sites) return;
        const arena = self.fault_arena orelse return;
        const needed = (idx + 1) * @sizeOf(dispatch.FaultSite);
        if (needed > self.fault_committed_bytes) {
            const to_commit = @min(fault_commit_chunk, arena.bytes.len - self.fault_committed_bytes);
            if (to_commit == 0) return;
            _ = arena.commit(self.fault_committed_bytes, to_commit) catch return;
            self.fault_committed_bytes += to_commit;
        }
        const items: [*]dispatch.FaultSite = @ptrCast(@alignCast(arena.bytes.ptr));
        items[idx] = site;
        self.fault_site_count.store(idx + 1, .release);
    }

    fn ensureStorageLocked(self: *SharedCodeCache) error{OutOfMemory}!void {
        if (self.executable == null) {
            self.executable = mapping.Executable.reserve(arena_bytes) catch return error.OutOfMemory;
            self.arena_base.store(@intFromPtr(self.executable.?.bytes.ptr), .release);
        }
        if (self.fault_arena == null) {
            const total_bytes = max_fault_sites * @sizeOf(dispatch.FaultSite);
            self.fault_arena = mapping.Arena.reserve(total_bytes) catch return error.OutOfMemory;
            self.fault_committed_bytes = 0;
            self.fault_site_count.store(0, .release);
        }
        if (self.page_table.load(.monotonic) == null) {
            const pt_bytes = page_table_size * @sizeOf(PageSlot);
            if (self.page_table_arena == null) {
                self.page_table_arena = mapping.Arena.reserve(pt_bytes) catch return error.OutOfMemory;
            }
            const pt_arena = self.page_table_arena.?;
            _ = pt_arena.commit(0, pt_bytes) catch return error.OutOfMemory;
            const pt: [*]PageSlot = @ptrCast(@alignCast(pt_arena.bytes.ptr));
            self.page_table.store(pt, .release);
        }
    }

    fn retirePageLocked(self: *SharedCodeCache, base: u64, page: *dispatch.CodePage) void {
        self.removePageLockFreeLocked(base);
        // Zero all block slots atomically so cross-page direct slot pointers and
        // RAS entries pointing at this retired page immediately miss cleanly.
        for (&page.blocks) |*b| {
            @atomicStore(u32, b, 0, .release);
        }
        self.retired.append(allocator, page) catch {};
    }

    fn invalidateRangeLocked(self: *SharedCodeCache, lo: u64, hi: u64) void {
        if (self.pages.count() == 0 or hi <= lo) return;
        const first = lo >> memory.page_shift;
        const last = (hi - 1) >> memory.page_shift;
        var removed: usize = 0;

        if (last - first <= 256) {
            // Fast O(k) direct lookup for small/medium ranges.
            var p = first;
            while (p <= last) : (p += 1) {
                const base = p << memory.page_shift;
                if (self.pages.fetchRemove(base)) |kv| {
                    self.retirePageLocked(base, kv.value);
                    removed += 1;
                }
            }
        } else {
            var to_remove: [64]u64 = undefined;
            while (true) {
                var n: usize = 0;
                var it = self.pages.keyIterator();
                while (it.next()) |base_ptr| {
                    const page_num = base_ptr.* >> memory.page_shift;
                    if (page_num >= first and page_num <= last) {
                        to_remove[n] = base_ptr.*;
                        n += 1;
                        if (n == to_remove.len) break;
                    }
                }
                if (n == 0) break;
                for (to_remove[0..n]) |base| {
                    if (self.pages.fetchRemove(base)) |kv| {
                        self.retirePageLocked(base, kv.value);
                        removed += 1;
                    }
                }
            }
        }
        if (removed != 0) {
            self.live_page_count.store(self.pages.count(), .release);
            _ = self.generation.fetchAdd(1, .acq_rel);
        }
    }

    /// Applies any pending entries from `direct_mem`'s global invalidation ring.
    /// If `is_reader` is true, temporarily releases reader participation if a full
    /// flush is required.
    pub fn syncGlobalInvalidations(self: *SharedCodeCache, m: *machine.Machine, is_reader: bool) void {
        const cur = direct_mem.global_epoch.load(.acquire);
        const prev = self.synced_epoch.load(.acquire);
        if (cur == prev) return;

        var entries: [direct_mem.ring_size]direct_mem.InvalidationEntry = undefined;
        if (direct_mem.readRingRange(prev, cur, &entries)) |count| {
            self.acquireLock();
            const cur_locked = self.synced_epoch.load(.acquire);
            if (cur_locked < cur) {
                for (entries[0..count]) |e| {
                    self.invalidateRangeLocked(e.lo, e.hi);
                }
                self.synced_epoch.store(cur, .release);
                jit_stats.recordSyncInvalidationApplied();
            }
            self.releaseLock();
            const gen = self.generation.load(.acquire);
            if (m.shared_gen != gen) {
                m.clearSharedThreadCaches();
                m.shared_gen = gen;
            }
        } else {
            if (is_reader) self.exitReader();
            jit_stats.recordFlush(.epoch_overflow);
            self.flushBlocking(false);
            if (is_reader) self.enterReader(m);
        }
    }

    fn decommitAllLocked(self: *SharedCodeCache) void {
        self.page_table.store(null, .release);
        if (self.page_table_arena) |pt_arena| {
            mapping.Arena.discard(pt_arena.bytes);
        }
        self.clearChunkFilterLocked();
        @memset(&self.hot_counts, 0);
        var it = self.pages.valueIterator();
        while (it.next()) |page| page.*.destroy();
        self.pages.clearAndFree(allocator);
        self.live_page_count.store(0, .release);
        for (self.retired.items) |page| page.destroy();
        self.retired.clearAndFree(allocator);
        self.executable_used = dispatch.arena_reserved_bytes;
        self.fault_site_count.store(0, .release);
        if (self.fault_arena) |fa| {
            if (self.fault_committed_bytes > 0) {
                mapping.Arena.discard(fa.bytes[0..self.fault_committed_bytes]);
                self.fault_committed_bytes = 0;
            }
        }
        if (self.executable != null) {
            self.executable.?.decommitAll();
        }
        self.configured = false;
        self.synced_epoch.store(direct_mem.global_epoch.load(.acquire), .release);
        _ = self.generation.fetchAdd(1, .acq_rel);
    }

    /// Quiescent full flush: waits for all active readers to leave JIT code,
    /// then drops all `CodePage`s, resets the executable bump arena, and
    /// optionally returns physical pages to the host OS (`discard_pages`).
    pub fn flushBlocking(self: *SharedCodeCache, discard_pages: bool) void {
        self.flushGeneration(discard_pages, null);
    }

    // Multiple compilers can hit capacity before the first one drains
    // active readers. Only clear the generation that actually filled up.
    fn flushGeneration(self: *SharedCodeCache, discard_pages: bool, expected: ?u64) void {
        // Only one flusher executes the barrier at a time.
        while (self.flush_pending.cmpxchgWeak(false, true, .acq_rel, .acquire) != null) {
            std.atomic.spinLoopHint();
        }
        while (self.active_readers.load(.acquire) != 0) {
            std.atomic.spinLoopHint();
        }
        self.acquireLock();
        if (expected) |generation| {
            if (self.generation.load(.acquire) != generation) {
                self.releaseLock();
                self.flush_pending.store(false, .release);
                return;
            }
        }
        if (discard_pages) {
            self.decommitAllLocked();
        } else {
            self.clearPageTableLocked();
            self.clearChunkFilterLocked();
            @memset(&self.hot_counts, 0);
            var it = self.pages.valueIterator();
            while (it.next()) |page| page.*.destroy();
            self.pages.clearRetainingCapacity();
            self.live_page_count.store(0, .release);
            for (self.retired.items) |page| page.destroy();
            self.retired.clearRetainingCapacity();
            self.executable_used = dispatch.arena_reserved_bytes;
            self.fault_site_count.store(0, .release);
            self.configured = false;
            self.synced_epoch.store(direct_mem.global_epoch.load(.acquire), .release);
            _ = self.generation.fetchAdd(1, .acq_rel);
        }
        self.releaseLock();
        self.flush_pending.store(false, .release);
    }

    /// Reclaims physical JIT memory (executable arena, CodePages, fault_arena,
    /// page_table) ONLY when the entire process has been completely silent
    /// (`active_readers == 0` and zero `activity_seq` progress) for the idle interval.
    /// Keeps active processes (`SpringBoard`, `backboardd`, foreground apps) 100%
    /// warm while preventing 100+ idle background daemons from wasting RAM.
    pub fn shrinkIfIdle(self: *SharedCodeCache) void {
        if (self.active_readers.load(.acquire) != 0) return;
        const cur_seq = self.activity_seq.load(.acquire);
        const now = counter.hostNanoseconds(null, 0);

        if (self.flush_pending.cmpxchgWeak(false, true, .acq_rel, .acquire) != null) return;
        defer self.flush_pending.store(false, .release);
        if (self.active_readers.load(.acquire) != 0) return;

        self.acquireLock();
        defer self.releaseLock();

        if (self.pages.count() == 0) {
            for (self.retired.items) |page| page.destroy();
            self.retired.clearRetainingCapacity();
            return;
        }
        if (self.executable_used <= idle_shrink_threshold and self.pages.count() <= 512) return;

        if (cur_seq != self.idle_seen_seq) {
            self.idle_seen_seq = cur_seq;
            self.idle_since_ns = now;
            return;
        }
        if (now <= self.idle_since_ns or now - self.idle_since_ns < idle_shrink_ns) return;
        if (self.activity_seq.load(.acquire) != cur_seq or self.active_readers.load(.acquire) != 0) return;

        jit_stats.recordFlush(.other);
        self.decommitAllLocked();
        self.idle_since_ns = now;
    }

    /// Acquires `compile_lock` before `fork()` so the child inherits consistent
    /// page tables, executable arena, and fault_sites.
    pub fn beforeFork(self: *SharedCodeCache) void {
        self.acquireLock();
    }

    /// Called in both parent (`is_child == false`) and child (`is_child == true`)
    /// immediately after `fork()`. Parent simply releases `compile_lock` without
    /// disturbing sibling threads; child resets thread counts while preserving
    /// all live compiled blocks (e.g. dyld_shared_cache via CoW!).
    pub fn afterFork(self: *SharedCodeCache, is_child: bool) void {
        if (!is_child) {
            self.releaseLock();
            return;
        }
        self.active_readers.store(0, .release);
        self.flush_pending.store(false, .release);
        self.idle_seen_seq = 0;
        self.idle_since_ns = 0;
        // Only destroy retired pages if no live blocks can reference their zeroed slots.
        if (self.pages.count() == 0) {
            for (self.retired.items) |page| page.destroy();
            self.retired.clearRetainingCapacity();
        }
        self.synced_epoch.store(direct_mem.global_epoch.load(.acquire), .release);
        _ = self.generation.fetchAdd(1, .acq_rel);
        self.releaseLock();
    }

    /// Lock-free lookup of an already-compiled native block in the process-wide
    /// 65536-slot page table (caller already checked `m.code.recent`).
    pub fn lookupBlockTableLockFree(self: *const SharedCodeCache, m: *machine.Machine, pc: u64) ?dispatch.Block {
        if (pc % 4 != 0) return null;
        const base = pc & ~(memory.page_size - 1);
        const page_number = pc >> memory.page_shift;
        const slot_idx: usize = @intCast((pc % memory.page_size) / 4);
        const recent = &m.code.recent[dispatch.recentIndex(page_number)];
        if (self.lookupPageLockFree(base)) |page| {
            const ab = self.arena_base.load(.acquire);
            if (ab != 0) {
                recent.* = .{ .base = base, .blocks = &page.blocks, .arena_base = ab };
                const off = @atomicLoad(u32, &page.blocks[slot_idx], .acquire);
                if (off != 0) {
                    jit_stats.recordLockfreeTableHit();
                    return @ptrFromInt(ab + off);
                }
            }
        }
        return null;
    }

    /// Lock-free lookup of an already-compiled native block without taking
    /// `compile_lock` or allocating a `CodePage`. Returns null if untranslated.
    pub fn lookupBlockLockFree(self: *const SharedCodeCache, m: *machine.Machine, pc: u64) ?dispatch.Block {
        if (pc % 4 != 0) return null;
        const base = pc & ~(memory.page_size - 1);
        const page_number = pc >> memory.page_shift;
        const slot_idx: usize = @intCast((pc % memory.page_size) / 4);
        const recent = &m.code.recent[dispatch.recentIndex(page_number)];

        // 1. Lock-free fast path through thread-local 2048-entry RecentEntry table.
        if (recent.base == base) {
            if (recent.blocks) |blocks| {
                const off = @atomicLoad(u32, &blocks[slot_idx], .acquire);
                if (off != 0) {
                    jit_stats.recordRecentHit();
                    return @ptrFromInt(recent.arena_base + off);
                }
            }
        }
        jit_stats.recordRecentMiss();

        // 2. Lock-free process-wide 65536-slot page table lookup (avoids compile_lock!).
        return self.lookupBlockTableLockFree(m, pc);
    }

    /// Hotness gate for tiered execution: increments the fixed 16 KiB counter
    /// table and returns true once `pc` has reached `tier_threshold`.
    pub inline fn shouldCompile(self: *SharedCodeCache, pc: u64) bool {
        const thresh = getTierThreshold();
        if (thresh == 0) return true;
        const idx: usize = @intCast(((pc >> 2) *% 0x9e3779b97f4a7c15) >> (64 - 14));
        const prev = @atomicLoad(u8, &self.hot_counts[idx], .monotonic);
        if (prev >= thresh) return true;
        const next = prev +| 1;
        @atomicStore(u8, &self.hot_counts[idx], next, .monotonic);
        return next >= thresh;
    }

    /// Compiles (or returns concurrently compiled) native block at `pc`.
    /// Caller must hold an active reader count via `enterReader`.
    pub fn compileAndGet(self: *SharedCodeCache, m: *machine.Machine, pc: u64) (machine.Stop || error{OutOfMemory})!dispatch.Block {
        if (pc % 4 != 0) {
            return m.raise(.{ .fault = .{ .address = pc, .access = .execute, .kind = .alignment } });
        }
        const base = pc & ~(memory.page_size - 1);
        const page_number = pc >> memory.page_shift;
        const slot_idx: usize = @intCast((pc % memory.page_size) / 4);
        const recent = &m.code.recent[dispatch.recentIndex(page_number)];

        // Verify the guest instruction word is readable before acquiring compile_lock.
        _ = try m.fetch(pc);

        while (true) {
            self.acquireLock();
            jit_stats.recordCompileLock();

            const range_mismatch = self.configured and
                (self.direct_base != m.direct_base or self.guest_lo != m.guest_lo or self.guest_hi != m.guest_hi);
            const arena_full = self.executable != null and arena_bytes - self.executable_used < translate.max_bytes;
            const pages_full = self.pages.count() >= max_pages;
            const fault_sites_full = self.fault_site_count.load(.monotonic) >= max_fault_sites - 128;
            const need_flush = range_mismatch or arena_full or pages_full or fault_sites_full;

            if (need_flush) {
                // A nested JIT caller may own a return address in this arena.
                // Unwind to the dispatcher before dropping the reader.
                if (m.suspended_jit) {
                    self.releaseLock();
                    m.budget = 1;
                    return m.raise(.preempted);
                }
                const reason: jit_stats.FlushReason = if (range_mismatch)
                    .range_mismatch
                else if (arena_full)
                    .arena
                else if (pages_full)
                    .pages
                else
                    .fault_sites;
                jit_stats.recordFlush(reason);
                const full_generation = self.generation.load(.monotonic);
                self.releaseLock();
                self.exitReader();
                self.flushGeneration(false, full_generation);
                self.enterReader(m);
                continue;
            }

            if (!self.configured) {
                self.direct_base = m.direct_base;
                self.guest_lo = m.guest_lo;
                self.guest_hi = m.guest_hi;
                self.configured = true;
            }

            self.ensureStorageLocked() catch |err| {
                self.releaseLock();
                return err;
            };

            const ab = self.arena_base.load(.monotonic);

            const page = self.pages.get(base) orelse blk: {
                self.pages.ensureUnusedCapacity(allocator, 1) catch |err| {
                    self.releaseLock();
                    return err;
                };
                const new_page = allocator.create(dispatch.CodePage) catch |err| {
                    self.releaseLock();
                    return err;
                };
                new_page.* = .{ .base = base };
                self.pages.putAssumeCapacityNoClobber(base, new_page);
                self.live_page_count.store(self.pages.count(), .release);
                self.markChunkFilterLocked(base);
                self.insertPageLockFreeLocked(base, new_page);
                break :blk new_page;
            };
            recent.* = .{ .base = base, .blocks = &page.blocks, .arena_base = ab };

            const existing_off = @atomicLoad(u32, &page.blocks[slot_idx], .acquire);
            if (existing_off != 0) {
                self.releaseLock();
                return @ptrFromInt(ab + existing_off);
            }

            self.executable.?.ensureCommitted(self.executable_used + translate.max_bytes) catch {
                self.releaseLock();
                return error.OutOfMemory;
            };
            const compiled_off = translate.compileShared(m, self, page, pc) catch |err| {
                self.releaseLock();
                return err;
            };
            @atomicStore(u32, &page.blocks[slot_idx], compiled_off, .release);
            jit_stats.recordBlockCompiled();
            jit_stats.recordPeaks(self.executable_used, self.pages.count(), self.fault_site_count.load(.monotonic));
            self.releaseLock();
            return @ptrFromInt(ab + compiled_off);
        }
    }

    /// Looks up or compiles the native block at `pc`. Caller must hold an
    /// active reader count via `enterReader`.
    pub fn lookupOrCompile(self: *SharedCodeCache, m: *machine.Machine, pc: u64) (machine.Stop || error{OutOfMemory})!dispatch.Block {
        if (self.lookupBlockLockFree(m, pc)) |blk| return blk;
        return self.compileAndGet(m, pc);
    }
};

pub var global: SharedCodeCache = .{};
