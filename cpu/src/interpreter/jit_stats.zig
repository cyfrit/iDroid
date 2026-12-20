// SPDX-License-Identifier: GPL-3.0-or-later
//! Env-gated (`IDROID_JIT_STATS=1`) lightweight JIT profiling dashboard.
//! Zero overhead in generated native code when disabled.
const std = @import("std");
const builtin = @import("builtin");
const counter = @import("../host/counter.zig");

const windows = builtin.os.tag == .windows;

pub const table_size: usize = 1024;
const table_mask: usize = table_size - 1;
const max_probes: usize = 64;
const periodic_interval_ns: u64 = 5_000_000_000;

pub const FlushReason = enum {
    arena,
    pages,
    fault_sites,
    range_mismatch,
    epoch_overflow,
    other,
};

const Bucket = struct {
    /// Non-zero tag = ((@as(u64, opcode_key) << 1) | @intFromBool(is_slow_path)) + 1.
    /// Zero means empty.
    tag: std.atomic.Value(u64) = .init(0),
    sample_word: std.atomic.Value(u32) = .init(0),
    count: std.atomic.Value(u64) = .init(0),
};

var init_state: std.atomic.Value(u8) = .init(0); // 0=uninit, 1=initing, 2=done
var enabled_flag: std.atomic.Value(bool) = .init(false);
var last_dump_ns: std.atomic.Value(u64) = .init(0);
var poll_ticks: std.atomic.Value(u64) = .init(0);
var dump_seq: std.atomic.Value(u64) = .init(0);

// Fallback invocation counters & hash table
pub var unimpl_calls: std.atomic.Value(u64) = .init(0);
pub var slow_path_calls: std.atomic.Value(u64) = .init(0);
pub var table_overflow: std.atomic.Value(u64) = .init(0);
var buckets: [table_size]Bucket = @splat(.{});

// SharedCodeCache metrics
pub var recent_hits: std.atomic.Value(u64) = .init(0);
pub var recent_misses: std.atomic.Value(u64) = .init(0);
pub var lockfree_table_hits: std.atomic.Value(u64) = .init(0);
pub var compile_lock_acquisitions: std.atomic.Value(u64) = .init(0);
pub var blocks_compiled: std.atomic.Value(u64) = .init(0);
pub var flush_total: std.atomic.Value(u64) = .init(0);
pub var flush_arena: std.atomic.Value(u64) = .init(0);
pub var flush_pages: std.atomic.Value(u64) = .init(0);
pub var flush_fault_sites: std.atomic.Value(u64) = .init(0);
pub var flush_range_mismatch: std.atomic.Value(u64) = .init(0);
pub var flush_epoch_overflow: std.atomic.Value(u64) = .init(0);
pub var flush_other: std.atomic.Value(u64) = .init(0);
pub var peak_executable_used: std.atomic.Value(usize) = .init(0);
pub var peak_pages_count: std.atomic.Value(usize) = .init(0);
pub var peak_fault_site_count: std.atomic.Value(usize) = .init(0);
pub var global_epoch_invalidations: std.atomic.Value(u64) = .init(0);
pub var sync_invalidations_applied: std.atomic.Value(u64) = .init(0);

// GlobalCodeCache metrics (per-process counters; shared arena watermarks queried on dump)
pub var global_hits: std.atomic.Value(u64) = .init(0);
pub var global_compiled: std.atomic.Value(u64) = .init(0);
pub var global_lock_acquisitions: std.atomic.Value(u64) = .init(0);

// runShared loop metrics
pub var block_entries: std.atomic.Value(u64) = .init(0);
pub var block_exits: std.atomic.Value(u64) = .init(0);
pub var cold_blocks_interpreted: std.atomic.Value(u64) = .init(0);
pub var exit_poll_interval: std.atomic.Value(u64) = .init(0);
pub var exit_svc: std.atomic.Value(u64) = .init(0);
pub var exit_other_trap: std.atomic.Value(u64) = .init(0);
pub var exit_lookup_or_compile: std.atomic.Value(u64) = .init(0);

const c = struct {
    extern "c" fn getenv(name: [*:0]const u8) ?[*:0]const u8;
    extern "c" fn atexit(func: *const fn () callconv(.c) void) c_int;
};

const win = if (windows) struct {
    extern "kernel32" fn GetCurrentProcessId() callconv(.winapi) u32;
    extern "kernel32" fn GetStdHandle(nStdHandle: u32) callconv(.winapi) ?*anyopaque;
    extern "kernel32" fn WriteFile(hFile: ?*anyopaque, lpBuffer: [*]const u8, nNumberOfBytesToWrite: u32, lpNumberOfBytesWritten: ?*u32, lpOverlapped: ?*anyopaque) callconv(.winapi) c_int;
} else struct {};

pub inline fn isEnabled() bool {
    return enabled_flag.load(.monotonic);
}

pub fn init() void {
    if (init_state.load(.acquire) == 2) return;
    if (init_state.cmpxchgStrong(0, 1, .acq_rel, .acquire) == null) {
        var on = false;
        if (c.getenv("IDROID_JIT_STATS")) |val| {
            if (val[0] != 0 and val[0] != '0') on = true;
        }
        enabled_flag.store(on, .release);
        if (on) {
            last_dump_ns.store(counter.hostNanoseconds(null, 0), .release);
            _ = c.atexit(dumpOnExit);
        }
        init_state.store(2, .release);
    } else {
        while (init_state.load(.acquire) != 2) {
            std.atomic.spinLoopHint();
        }
    }
}

pub fn resetForChild() void {
    if (!isEnabled()) return;
    unimpl_calls.store(0, .monotonic);
    slow_path_calls.store(0, .monotonic);
    table_overflow.store(0, .monotonic);
    for (&buckets) |*b| {
        b.tag.store(0, .monotonic);
        b.sample_word.store(0, .monotonic);
        b.count.store(0, .monotonic);
    }
    recent_hits.store(0, .monotonic);
    recent_misses.store(0, .monotonic);
    lockfree_table_hits.store(0, .monotonic);
    compile_lock_acquisitions.store(0, .monotonic);
    blocks_compiled.store(0, .monotonic);
    flush_total.store(0, .monotonic);
    flush_arena.store(0, .monotonic);
    flush_pages.store(0, .monotonic);
    flush_fault_sites.store(0, .monotonic);
    flush_range_mismatch.store(0, .monotonic);
    flush_epoch_overflow.store(0, .monotonic);
    flush_other.store(0, .monotonic);
    peak_executable_used.store(0, .monotonic);
    peak_pages_count.store(0, .monotonic);
    peak_fault_site_count.store(0, .monotonic);
    global_epoch_invalidations.store(0, .monotonic);
    sync_invalidations_applied.store(0, .monotonic);
    global_hits.store(0, .monotonic);
    global_compiled.store(0, .monotonic);
    global_lock_acquisitions.store(0, .monotonic);
    block_entries.store(0, .monotonic);
    block_exits.store(0, .monotonic);
    cold_blocks_interpreted.store(0, .monotonic);
    exit_poll_interval.store(0, .monotonic);
    exit_svc.store(0, .monotonic);
    exit_other_trap.store(0, .monotonic);
    exit_lookup_or_compile.store(0, .monotonic);
    poll_ticks.store(0, .monotonic);
    dump_seq.store(0, .monotonic);
    last_dump_ns.store(counter.hostNanoseconds(null, 0), .release);
}

/// Masks an AArch64 instruction word down to its canonical opcode signature
/// (stripping register operands and variable immediates while keeping sub-opcodes,
/// element sizes, and system register encodings).
pub fn opcodeKey(word: u32) u32 {
    const op0 = (word >> 25) & 0xf;
    switch (op0) {
        // Data Processing -- Immediate
        0b1000, 0b1001 => {
            // ADR / ADRP
            if ((word & 0x1f00_0000) == 0x1000_0000) return word & 0x9f00_0000;
            // Extract (EXTR)
            if ((word & 0x7f80_0000) == 0x1380_0000) return word & 0xffe0_0000;
            return word & 0xff80_0000;
        },
        // Branches, Exception Generating and System instructions
        0b1010, 0b1011 => {
            // System instructions (MRS/MSR/SYS/HINT/BARRIER/PAC)
            if ((word & 0xffc0_0000) == 0xd500_0000) return word & 0xffff_ffe0;
            // Exception generation (SVC/BRK/HLT)
            if ((word & 0xff00_0000) == 0xd400_0000) return word & 0xffe0_001f;
            // Unconditional branch (register) including PAC BRAA/BLRAA/RETAB
            if ((word & 0xfe00_0000) == 0xd600_0000) return word & 0xffff_fc00;
            // Direct B / BL / B.cond / CBZ / TBZ
            return word & 0xff00_0000;
        },
        // Loads and Stores
        0b0100, 0b0110, 0b1100, 0b1110 => {
            // Exclusive / ordered atomics (LDXR/STXR/LDAR/STLR/LDAPR/CAS)
            if ((word & 0x3b00_0000) == 0x0800_0000) return word & 0xffe0_8000;
            // Advanced SIMD load/store multiple/single structures
            if ((word & 0x3e00_0000) == 0x0c00_0000) return word & 0xbfe0_fc00;
            // Load register (literal)
            if ((word & 0x3b00_0000) == 0x1800_0000) return word & 0xff00_0000;
            // Load/Store Pair
            if ((word & 0x3a00_0000) == 0x2800_0000) return word & 0xffc0_0000;
            // Load/Store Register (unsigned immediate)
            if ((word & 0x3b00_0000) == 0x3900_0000) return word & 0xffc0_0000;
            // LSE atomics (LDADD/SWP/LDCLR/LDSET/etc.)
            if ((word & 0x3b20_0c00) == 0x3820_0000) return word & 0xffe0_fc00;
            // Unscaled / pre / post / reg-offset / PAC LDRAA
            return word & 0xffe0_0c00;
        },
        // Data Processing -- Register
        0b0101, 0b1101 => {
            // DP 2-source / 1-source / 3-source / cond select / cond cmp / ADC/SBC / RMIF/SETF
            if ((word & 0x1e00_0000) == 0x1a00_0000) {
                // 3-source (MADD/MSUB/SMADDL/UMADDL/SMULH/UMULH): bits[14:10] are Ra
                if ((word & 0x1f00_0000) == 0x1b00_0000) return word & 0xffe0_8000;
                // Conditional select / compare: bits[15:12] are cond
                if ((word & 0x1fe0_0000) == 0x1a80_0000) return word & 0xffe0_0c00;
                if ((word & 0x1fe0_0000) == 0x1a40_0000) return word & 0xffe0_0c10;
                return word & 0xffe0_fc00;
            }
            // Logical / Add-Sub shifted or extended register
            return word & 0xffe0_0000;
        },
        // Data Processing -- Scalar Floating-Point and Advanced SIMD
        0b0111, 0b1111 => {
            // FP data-processing 3-source (FMADD/FMSUB/FNMADD/FNMSUB)
            if ((word & 0x1f00_0000) == 0x1f00_0000) return word & 0xffe0_8000;
            // FP immediate (FMOV imm)
            if ((word & 0x5f20_1c00) == 0x1e20_1000) return word & 0xffe0_1c00;
            // FP conditional select (FCSEL)
            if ((word & 0x5f20_0c00) == 0x1e20_0c00) return word & 0xffe0_0c00;
            // FP conditional compare (FCCMP/FCCMPE)
            if ((word & 0x5f20_0c00) == 0x1e20_0400) return word & 0xffe0_0c10;
            // SIMD modified immediate (MOVI/FMOV/ORR/BIC)
            if ((word & 0x1ff8_0400) == 0x0f00_0400) return word & 0xbff8_fc00;
            // SIMD shift by immediate (SHL/USHR/SSHR/SLI/SRI/SCVTF/FCVTZS)
            if ((word & 0x1f80_0000) == 0x0f00_0000) return word & 0xbf80_fc00;
            // SIMD copy (DUP/INS/UMOV/SMOV)
            if ((word & 0x9fe0_8400) == 0x0e00_0400) return word & 0xbfe0_8400;
            // SIMD EXT
            if ((word & 0xbfe0_8400) == 0x2e00_0000) return word & 0xbfe0_8400;
            // SIMD TBL/TBX
            if ((word & 0xbfe0_9c00) == 0x0e00_0000) return word & 0xbfe0_fc00;
            // General SIMD / FP / Crypto
            return word & 0xffe0_fc00;
        },
        else => return word & 0xffe0_fc00,
    }
}

pub fn recordFallback(word: u32, is_slow_path: bool) void {
    if (is_slow_path) {
        _ = slow_path_calls.fetchAdd(1, .monotonic);
    } else {
        _ = unimpl_calls.fetchAdd(1, .monotonic);
    }
    const key = opcodeKey(word);
    const tag: u64 = ((@as(u64, key) << 1) | @intFromBool(is_slow_path)) + 1;
    var h: u32 = key ^ (if (is_slow_path) @as(u32, 0x5555_5555) else 0);
    h ^= h >> 16;
    h *%= 0x85EBCA6B;
    h ^= h >> 13;
    h *%= 0xC2B2AE35;
    h ^= h >> 16;
    var idx: usize = @intCast(h & table_mask);
    var probe: usize = 0;
    while (probe < max_probes) : (probe += 1) {
        const b = &buckets[idx];
        const cur = b.tag.load(.acquire);
        if (cur == tag) {
            _ = b.count.fetchAdd(1, .monotonic);
            return;
        }
        if (cur == 0) {
            if (b.tag.cmpxchgStrong(0, tag, .acq_rel, .acquire)) |actual| {
                if (actual == tag) {
                    _ = b.count.fetchAdd(1, .monotonic);
                    return;
                }
            } else {
                b.sample_word.store(word, .release);
                _ = b.count.fetchAdd(1, .monotonic);
                return;
            }
        }
        idx = (idx + 1) & table_mask;
    }
    _ = table_overflow.fetchAdd(1, .monotonic);
}

pub inline fn recordRecentHit() void {
    if (!isEnabled()) return;
    _ = recent_hits.fetchAdd(1, .monotonic);
}

pub inline fn recordRecentMiss() void {
    if (!isEnabled()) return;
    _ = recent_misses.fetchAdd(1, .monotonic);
}

pub inline fn recordLockfreeTableHit() void {
    if (!isEnabled()) return;
    _ = lockfree_table_hits.fetchAdd(1, .monotonic);
}

pub inline fn recordCompileLock() void {
    if (!isEnabled()) return;
    _ = compile_lock_acquisitions.fetchAdd(1, .monotonic);
}

pub inline fn recordBlockCompiled() void {
    if (!isEnabled()) return;
    _ = blocks_compiled.fetchAdd(1, .monotonic);
}

pub inline fn recordFlush(reason: FlushReason) void {
    if (!isEnabled()) return;
    _ = flush_total.fetchAdd(1, .monotonic);
    switch (reason) {
        .arena => _ = flush_arena.fetchAdd(1, .monotonic),
        .pages => _ = flush_pages.fetchAdd(1, .monotonic),
        .fault_sites => _ = flush_fault_sites.fetchAdd(1, .monotonic),
        .range_mismatch => _ = flush_range_mismatch.fetchAdd(1, .monotonic),
        .epoch_overflow => _ = flush_epoch_overflow.fetchAdd(1, .monotonic),
        .other => _ = flush_other.fetchAdd(1, .monotonic),
    }
}

pub inline fn recordPeaks(exec_used: usize, pages_cnt: usize, fault_cnt: usize) void {
    if (!isEnabled()) return;
    updatePeak(&peak_executable_used, exec_used);
    updatePeak(&peak_pages_count, pages_cnt);
    updatePeak(&peak_fault_site_count, fault_cnt);
}

fn updatePeak(atom: *std.atomic.Value(usize), val: usize) void {
    var cur = atom.load(.monotonic);
    while (val > cur) {
        if (atom.cmpxchgWeak(cur, val, .monotonic, .monotonic)) |actual| {
            cur = actual;
        } else break;
    }
}

pub inline fn recordGlobalEpochInvalidation() void {
    if (!isEnabled()) return;
    _ = global_epoch_invalidations.fetchAdd(1, .monotonic);
}

pub inline fn recordSyncInvalidationApplied() void {
    if (!isEnabled()) return;
    _ = sync_invalidations_applied.fetchAdd(1, .monotonic);
}

pub inline fn recordGlobalHit() void {
    if (!isEnabled()) return;
    _ = global_hits.fetchAdd(1, .monotonic);
}

pub inline fn recordGlobalCompiled() void {
    if (!isEnabled()) return;
    _ = global_compiled.fetchAdd(1, .monotonic);
}

pub inline fn recordGlobalLock() void {
    if (!isEnabled()) return;
    _ = global_lock_acquisitions.fetchAdd(1, .monotonic);
}

pub inline fn recordBlockEntry() void {
    if (!isEnabled()) return;
    _ = block_entries.fetchAdd(1, .monotonic);
}

pub inline fn recordColdBlockInterpreted() void {
    if (!isEnabled()) return;
    _ = cold_blocks_interpreted.fetchAdd(1, .monotonic);
}

pub inline fn recordBlockExit(kind: enum { poll_interval, svc, other_trap, lookup_or_compile }) void {
    if (!isEnabled()) return;
    _ = block_exits.fetchAdd(1, .monotonic);
    switch (kind) {
        .poll_interval => _ = exit_poll_interval.fetchAdd(1, .monotonic),
        .svc => _ = exit_svc.fetchAdd(1, .monotonic),
        .other_trap => _ = exit_other_trap.fetchAdd(1, .monotonic),
        .lookup_or_compile => _ = exit_lookup_or_compile.fetchAdd(1, .monotonic),
    }
}

pub fn maybePeriodicDump() void {
    if (!isEnabled()) return;
    if ((poll_ticks.fetchAdd(1, .monotonic) & 63) != 0) return;
    const now = counter.hostNanoseconds(null, 0);
    const prev = last_dump_ns.load(.monotonic);
    if (now <= prev or now - prev < periodic_interval_ns) return;
    if (last_dump_ns.cmpxchgStrong(prev, now, .acq_rel, .monotonic) != null) return;
    if (block_entries.load(.monotonic) < 100 and
        poll_ticks.load(.monotonic) < 100 and
        (unimpl_calls.load(.monotonic) + slow_path_calls.load(.monotonic)) < 1000)
    {
        return;
    }
    dump("periodic");
}

fn dumpOnExit() callconv(.c) void {
    if (!isEnabled()) return;
    if (block_entries.load(.monotonic) == 0 and
        compile_lock_acquisitions.load(.monotonic) == 0 and
        unimpl_calls.load(.monotonic) == 0 and
        slow_path_calls.load(.monotonic) == 0)
    {
        return;
    }
    dump("exit");
}

fn getExeName(out: *[64]u8) []const u8 {
    if (!windows) {
        const fd = std.c.open("/proc/self/comm", .{ .ACCMODE = .RDONLY }, @as(std.c.mode_t, 0));
        if (fd >= 0) {
            defer _ = std.c.close(fd);
            const n = std.c.read(fd, out, out.len - 1);
            if (n > 0) {
                var len: usize = @intCast(n);
                while (len > 0 and (out[len - 1] == '\n' or out[len - 1] == '\r' or out[len - 1] == 0)) {
                    len -= 1;
                }
                if (len > 0) return out[0..len];
            }
        }
    }
    return "unknown";
}

fn getPid() u32 {
    if (windows) {
        return win.GetCurrentProcessId();
    } else {
        const p = std.c.getpid();
        return if (p < 0) 0 else @intCast(p);
    }
}

fn writeStderr(slice: []const u8) void {
    if (slice.len == 0) return;
    if (windows) {
        const h = win.GetStdHandle(@bitCast(@as(i32, -12)));
        var written: u32 = 0;
        _ = win.WriteFile(h, slice.ptr, @intCast(slice.len), &written, null);
    } else {
        // ikernel keeps host stderr duplicated on kLogFd (1000) across guest fd closures/redirects.
        var fd: c_int = 1000;
        const first = std.c.write(fd, slice.ptr, slice.len);
        if (first < 0) {
            fd = 2;
            var off: usize = 0;
            while (off < slice.len) {
                const n = std.c.write(fd, slice.ptr + off, slice.len - off);
                if (n <= 0) break;
                off += @intCast(n);
            }
            return;
        }
        var off: usize = @intCast(first);
        while (off < slice.len) {
            const n = std.c.write(fd, slice.ptr + off, slice.len - off);
            if (n <= 0) break;
            off += @intCast(n);
        }
    }
}

const RankedEntry = struct {
    count: u64,
    key: u32,
    sample: u32,
    is_slow_path: bool,
};

fn appendFmt(buf: []u8, pos: *usize, comptime fmt: []const u8, args: anytype) void {
    if (pos.* >= buf.len) return;
    const written = std.fmt.bufPrint(buf[pos.*..], fmt, args) catch {
        pos.* = buf.len;
        return;
    };
    pos.* += written.len;
}

pub fn dump(trigger: []const u8) void {
    var name_buf: [64]u8 = undefined;
    const exe = getExeName(&name_buf);
    const pid = getPid();
    const seq = dump_seq.fetchAdd(1, .monotonic) + 1;

    var ranked: [table_size]RankedEntry = undefined;
    var ranked_len: usize = 0;
    for (&buckets) |*b| {
        const tag = b.tag.load(.acquire);
        if (tag == 0) continue;
        const cnt = b.count.load(.monotonic);
        if (cnt == 0) continue;
        const raw = tag - 1;
        ranked[ranked_len] = .{
            .count = cnt,
            .key = @intCast(raw >> 1),
            .sample = b.sample_word.load(.acquire),
            .is_slow_path = (raw & 1) != 0,
        };
        ranked_len += 1;
    }

    // Partial selection sort for top 25 (fast & zero-allocation).
    const top_n = @min(ranked_len, 25);
    var i: usize = 0;
    while (i < top_n) : (i += 1) {
        var best = i;
        var j = i + 1;
        while (j < ranked_len) : (j += 1) {
            if (ranked[j].count > ranked[best].count) best = j;
        }
        if (best != i) {
            const tmp = ranked[i];
            ranked[i] = ranked[best];
            ranked[best] = tmp;
        }
    }

    var buf: [4096]u8 = undefined;
    var pos: usize = 0;

    const u_calls = unimpl_calls.load(.monotonic);
    const s_calls = slow_path_calls.load(.monotonic);
    const r_hits = recent_hits.load(.monotonic);
    const r_miss = recent_misses.load(.monotonic);
    const lf_hits = lockfree_table_hits.load(.monotonic);
    const cl_acq = compile_lock_acquisitions.load(.monotonic);
    const b_comp = blocks_compiled.load(.monotonic);
    const fl_tot = flush_total.load(.monotonic);
    const fl_arena = flush_arena.load(.monotonic);
    const fl_pages = flush_pages.load(.monotonic);
    const fl_fs = flush_fault_sites.load(.monotonic);
    const fl_rm = flush_range_mismatch.load(.monotonic);
    const fl_eo = flush_epoch_overflow.load(.monotonic);
    const fl_oth = flush_other.load(.monotonic);
    const pk_exec = peak_executable_used.load(.monotonic);
    const pk_pg = peak_pages_count.load(.monotonic);
    const pk_fs = peak_fault_site_count.load(.monotonic);
    const ge_inv = global_epoch_invalidations.load(.monotonic);
    const si_app = sync_invalidations_applied.load(.monotonic);
    const b_ent = block_entries.load(.monotonic);
    const b_ext = block_exits.load(.monotonic);
    const cold_interp = cold_blocks_interpreted.load(.monotonic);
    const ex_poll = exit_poll_interval.load(.monotonic);
    const ex_svc = exit_svc.load(.monotonic);
    const ex_oth = exit_other_trap.load(.monotonic);
    const ex_lc = exit_lookup_or_compile.load(.monotonic);

    appendFmt(&buf, &pos,
        "\n=== IDROID_JIT_STATS #{d} [{s}] pid={d} exe={s} ===\n" ++
            "  callHandler: total={d} unimpl={d} slow_path={d} table_overflow={d} unique_buckets={d}\n" ++
            "  SharedCache: recent_hit={d} recent_miss={d} lockfree_hit={d} compile_lock={d} compiled={d}\n" ++
            "  Flushes: total={d} (arena={d} pages={d} fault_sites={d} range_mismatch={d} epoch_overflow={d} other={d})\n" ++
            "  Peaks: exec_used={d} KiB pages={d} fault_sites={d} | global_epoch_inv={d} sync_applied={d}\n",
        .{
            seq, trigger, pid, exe,
            u_calls + s_calls, u_calls, s_calls, table_overflow.load(.monotonic), ranked_len,
            r_hits, r_miss, lf_hits, cl_acq, b_comp,
            fl_tot, fl_arena, fl_pages, fl_fs, fl_rm, fl_eo, fl_oth,
            pk_exec / 1024, pk_pg, pk_fs, ge_inv, si_app,
        },
    );
    const gc_snap = @import("global_cache.zig").global.snapshotStats();
    const g_hits = global_hits.load(.monotonic);
    const g_comp = global_compiled.load(.monotonic);
    const g_lock = global_lock_acquisitions.load(.monotonic);
    if (gc_snap.mapped) {
        appendFmt(&buf, &pos,
            "  GlobalCache: enabled={d} exec_used={d} KiB pages={d} fault_sites={d} global_compiled={d} | proc_hits={d} proc_compiled={d} lock={d}\n",
            .{
                @intFromBool(gc_snap.enabled),
                gc_snap.exec_used / 1024,
                gc_snap.pages_used,
                gc_snap.fault_sites,
                gc_snap.total_compiled,
                g_hits,
                g_comp,
                g_lock,
            },
        );
    }
    appendFmt(&buf, &pos,
        "  runShared: entries={d} cold_interp={d} exits={d} (poll={d} svc={d} lookup_compile={d} other_trap={d})\n",
        .{ b_ent, cold_interp, b_ext, ex_poll, ex_svc, ex_lc, ex_oth },
    );

    if (top_n > 0) {
        appendFmt(&buf, &pos, "  Top {d} callHandler fallbacks:\n", .{top_n});
        for (ranked[0..top_n], 0..) |e, idx| {
            appendFmt(&buf, &pos, "    #{d: >2}: count={d: >10} kind={s} key=0x{x:0>8} sample=0x{x:0>8}\n", .{
                idx + 1,
                e.count,
                if (e.is_slow_path) "SLOW  " else "UNIMPL",
                e.key,
                e.sample,
            });
        }
    }
    appendFmt(&buf, &pos, "=== END IDROID_JIT_STATS [pid={d} exe={s}] ===\n", .{ pid, exe });
    writeStderr(buf[0..pos]);
}
