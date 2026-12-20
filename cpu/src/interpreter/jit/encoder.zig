//! Small x86-64 encoder. All Machine-relative operands use the preserved r12.
const std = @import("std");
const builtin = @import("builtin");
const machine = @import("../machine.zig");
const has_bmi2 = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .bmi2);
const cache_regs = [_]Reg{ .rbp, .r13, .r14, .r15, .rbx };
pub const Reg = enum(u4) { rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15 };
pub const HostFlags = enum { add, sub, logic };
pub const Encoder = struct {
    buffer: [65536]u8 = undefined,
    len: usize = 0,
    origin: usize = 0,
    links: [2]struct { position: usize, target: u16 } = undefined,
    link_count: usize = 0,
    fallbacks: [32]usize = undefined,
    fallback_count: usize = 0,
    // RAX and XMM0 retain the previous result; five preserved registers hold
    // full-width guest values until an observable boundary or eviction.
    gpr: ?struct { register: u5, full: bool } = null,
    rax_dirty: bool = false,
    vector: ?struct { register: u5, full: bool } = null,
    nzcv_in_r8: bool = false,
    nzcv_dirty: bool = false,
    host_flags: ?HostFlags = null,
    host_flags_dirty: bool = false,
    host_flags_live: u4 = 15,
    flags_live: u4 = 15,
    live_after: u32 = 0xffffffff,
    next_use: [32]u8 = @splat(255),
    // Cache slots can hold dirty or clean guest values; dirty bits track
    // slots that must be written back before any faultable boundary.
    cached: [cache_regs.len]?u5 = @splat(null),
    cached_dirty: u8 = 0,
    // A native conditional branch leaves host flags for the block terminator.
    branch_condition: ?u4 = null,

    fn guestOffset(n: u5) usize {
        return @offsetOf(machine.Machine, "regs") + if (n == 31) @offsetOf(machine.Registers, "sp") else @offsetOf(machine.Registers, "x") + @as(usize, n) * 8;
    }
    fn slot(e: *Encoder, n: u5) ?usize {
        for (e.cached, 0..) |entry, i| if (entry) |value| { if (value == n) return i; };
        return null;
    }
    fn isDirty(e: *const Encoder, i: usize) bool {
        return (e.cached_dirty & (@as(u8, 1) << @intCast(i))) != 0;
    }
    fn setDirty(e: *Encoder, i: usize, dirty: bool) void {
        const bit = @as(u8, 1) << @intCast(i);
        if (dirty) e.cached_dirty |= bit else e.cached_dirty &= ~bit;
    }
    fn allocate(e: *Encoder, n: u5) usize {
        if (e.slot(n)) |i| return i;
        var victim: usize = 0;
        for (e.cached, 0..) |entry, i| {
            if (entry == null) return i;
            const nu = e.next_use[entry.?];
            const vnu = e.next_use[e.cached[victim].?];
            if (nu > vnu or (nu == vnu and !e.isDirty(i) and e.isDirty(victim))) victim = i;
        }
        // Even a value dead after this instruction can be an unread operand.
        // Evictions therefore commit dirty values before slot reuse; clean
        // slots already match Machine.regs and need no writeback.
        if (e.isDirty(victim)) {
            const old = e.cached[victim].?;
            e.store(guestOffset(old), cache_regs[victim], true);
            e.setDirty(victim, false);
        }
        return victim;
    }
    pub fn readGuest(e: *Encoder, dst: Reg, n: u5, sp: bool, wide: bool) void {
        if (n == 31 and !sp) {
            e.movImm(dst, 0);
            if (dst == .rax) e.gpr = null;
            return;
        }
        if (e.gpr) |value| {
            if (value.register == n and (value.full or !wide)) {
                if (dst != .rax or !wide) e.rr(0x89, dst, .rax, wide);
                if (dst == .rax and !wide) e.gpr.?.full = false;
                return;
            }
        }
        if (e.slot(n)) |i| {
            e.rr(0x89, dst, cache_regs[i], wide);
        } else {
            e.load(dst, guestOffset(n), wide);
            if (wide and e.next_use[n] != 255) {
                for (e.cached, 0..) |entry, i| {
                    if (entry == null) {
                        e.rr(0x89, cache_regs[i], dst, true);
                        e.cached[i] = n;
                        e.setDirty(i, false);
                        break;
                    }
                }
            }
        }
        if (dst == .rax) e.gpr = .{ .register = n, .full = wide };
    }
    /// Reads a guest register for non-ALU emitters (loads/stores/branches)
    /// from the clean register cache when present, without disturbing `gpr`.
    pub fn readCached(e: *Encoder, dst: Reg, n: u5, sp: bool, wide: bool) void {
        if (n == 31 and !sp) {
            e.movImm(dst, 0);
            return;
        }
        if (e.slot(n)) |i| {
            e.rr(0x89, dst, cache_regs[i], wide);
        } else {
            e.load(dst, guestOffset(n), wide);
        }
    }
    /// Opportunistically caches a clean 64-bit value already in `src` (e.g. a
    /// load/store base pointer reused later in the block) in a free or farther-
    /// used clean slot.
    pub fn cacheClean(e: *Encoder, src: Reg, n: u5) void {
        if (e.slot(n) != null or e.next_use[n] == 255) return;
        const want = e.next_use[n];
        var best: ?usize = null;
        for (e.cached, 0..) |entry, i| {
            if (entry == null) {
                best = i;
                break;
            }
            if (!e.isDirty(i) and e.next_use[entry.?] > want) {
                if (best == null or e.next_use[entry.?] > e.next_use[e.cached[best.?].?]) best = i;
            }
        }
        if (best) |i| {
            e.rr(0x89, cache_regs[i], src, true);
            e.cached[i] = n;
            e.setDirty(i, false);
        }
    }
    pub fn invalidateGuest(e: *Encoder, n: u5) void {
        if (e.slot(n)) |i| {
            e.cached[i] = null;
            e.setDirty(i, false);
        }
    }
    pub fn invalidateHostReg(e: *Encoder, reg: Reg) void {
        for (cache_regs, 0..) |r, i| {
            if (r == reg) {
                e.cached[i] = null;
                e.setDirty(i, false);
                return;
            }
        }
    }
    pub fn invalidateCache(e: *Encoder) void {
        e.cached = @splat(null);
        e.cached_dirty = 0;
        e.gpr = null;
    }
    pub fn writeGuest(e: *Encoder, n: u5, src: Reg, sp: bool) void {
        if (n == 31 and !sp) { e.gpr = null; return; }
        if (e.live_after & (@as(u32, 1) << n) == 0) {
            e.invalidateGuest(n);
            e.gpr = null;
            return;
        }
        // The result already lives in RAX. Promote it only when the next
        // instruction needs that scratch register for a different guest value.
        e.invalidateGuest(n);
        std.debug.assert(src == .rax);
        e.gpr = .{ .register = n, .full = true };
        e.rax_dirty = true;
    }
    pub fn preserveResult(e: *Encoder, writes: u32, reads: u32, first: ?u5, next: *const [32]u8) void {
        if (!e.rax_dirty) return;
        const n = e.gpr.?.register;
        const bit = @as(u32, 1) << n;
        if (writes & bit != 0 and (reads & bit == 0 or first == n)) {
            // The old result is consumed in RAX (or dead) and replaced there.
            e.rax_dirty = false;
        } else if (first == n and next[n] == 255) {
            // Its final read already uses RAX; a cache promotion would only
            // add a move before the inevitable architectural writeback.
            e.store(guestOffset(n), .rax, true);
            e.rax_dirty = false;
        } else e.commitResult();
    }
    fn commitResult(e: *Encoder) void {
        if (!e.rax_dirty) return;
        const n = e.gpr.?.register;
        if (e.next_use[n] == 255) {
            e.store(guestOffset(n), .rax, true);
        } else {
            const i = e.allocate(n);
            e.rr(0x89, cache_regs[i], .rax, true);
            e.cached[i] = n;
            e.setDirty(i, true);
        }
        e.rax_dirty = false;
    }
    /// Commits all dirty values to Machine.regs so a following faultable
    /// instruction or branch observes exact architectural state, while
    /// retaining clean cached copies in preserved host registers.
    pub fn syncRegisters(e: *Encoder) void {
        if (e.rax_dirty) {
            const n = e.gpr.?.register;
            e.store(guestOffset(n), .rax, true);
            if (e.next_use[n] != 255) {
                const i = e.allocate(n);
                e.rr(0x89, cache_regs[i], .rax, true);
                e.cached[i] = n;
                e.setDirty(i, false);
            }
            e.rax_dirty = false;
        }
        for (e.cached, 0..) |entry, i| {
            if (entry) |value| {
                if (e.isDirty(i)) {
                    e.store(guestOffset(value), cache_regs[i], true);
                    e.setDirty(i, false);
                }
            }
        }
        e.gpr = null;
    }
    pub fn flushRegisters(e: *Encoder) void {
        e.syncRegisters();
        e.invalidateCache();
    }
    /// Maps an AArch64 condition code (0..13) to the equivalent x86-64 Jcc/CMOVcc
    /// opcode nibble (0..15) for the current live host EFLAGS producer.
    /// Returns null if the condition cannot be tested directly from host EFLAGS.
    pub fn armCondToX86(cond: u4, hf: HostFlags) ?u4 {
        return switch (hf) {
            .sub => switch (cond) {
                0x0 => 0x4, // EQ -> E/Z
                0x1 => 0x5, // NE -> NE/NZ
                0x2 => 0x3, // CS/HS (ARM C=1 <=> borrow CF=0) -> AE/NC
                0x3 => 0x2, // CC/LO (ARM C=0 <=> borrow CF=1) -> B/C
                0x4 => 0x8, // MI -> S
                0x5 => 0x9, // PL -> NS
                0x6 => 0x0, // VS -> O
                0x7 => 0x1, // VC -> NO
                0x8 => 0x7, // HI (CF=0 && ZF=0) -> A
                0x9 => 0x6, // LS (CF=1 || ZF=1) -> BE
                0xa => 0xd, // GE (SF==OF) -> GE
                0xb => 0xc, // LT (SF!=OF) -> L
                0xc => 0xf, // GT (ZF=0 && SF==OF) -> G
                0xd => 0xe, // LE (ZF=1 || SF!=OF) -> LE
                else => null,
            },
            .add => switch (cond) {
                0x0 => 0x4, // EQ -> E/Z
                0x1 => 0x5, // NE -> NE/NZ
                0x2 => 0x2, // CS/HS (ARM C=1 <=> carry CF=1) -> B/C
                0x3 => 0x3, // CC/LO (ARM C=0 <=> carry CF=0) -> AE/NC
                0x4 => 0x8, // MI -> S
                0x5 => 0x9, // PL -> NS
                0x6 => 0x0, // VS -> O
                0x7 => 0x1, // VC -> NO
                0x8, 0x9 => null, // HI/LS have no single x86 cc for carry-form CF
                0xa => 0xd, // GE -> GE
                0xb => 0xc, // LT -> L
                0xc => 0xf, // GT -> G
                0xd => 0xe, // LE -> LE
                else => null,
            },
            .logic => switch (cond) {
                0x0 => 0x4, // EQ -> E/Z
                0x1 => 0x5, // NE -> NE/NZ
                0x4 => 0x8, // MI -> S
                0x5 => 0x9, // PL -> NS
                else => null,
            },
        };
    }

    pub fn setHostFlags(e: *Encoder, hf: HostFlags) void {
        if (e.flags_live == 0) {
            e.host_flags = null;
            e.host_flags_dirty = false;
            e.nzcv_in_r8 = false;
            e.nzcv_dirty = false;
            return;
        }
        e.host_flags = hf;
        e.host_flags_dirty = true;
        e.host_flags_live = e.flags_live;
        e.nzcv_in_r8 = false;
        e.nzcv_dirty = false;
    }

    /// Packs live host EFLAGS into ARM64 NZCV format in `r8d`.
    /// When `keep_host` is true and BMI2 (`SHLX`) is available with full NZCV
    /// liveness, host EFLAGS are preserved intact for a following `B.cond`.
    pub fn materializeFlags(e: *Encoder, keep_host: bool) void {
        if (!e.host_flags_dirty) {
            if (!keep_host) e.host_flags = null;
            return;
        }
        const hf = e.host_flags.?;
        const subtract: ?bool = switch (hf) {
            .add => false,
            .sub => true,
            .logic => null,
        };
        const live_mask = e.host_flags_live;
        if (live_mask == 0) {
            e.host_flags = null;
            e.host_flags_dirty = false;
            e.nzcv_in_r8 = false;
            e.nzcv_dirty = false;
            return;
        }
        if (live_mask != 15) {
            const regs = [_]Reg{ .r8, .r9, .r10, .r11 };
            const conditions = [_]u8{ 0x98, 0x94, if (subtract orelse false) 0x93 else 0x92, 0x90 };
            const live = live_mask & @as(u4, if (subtract == null) 12 else 15);
            for (regs, 0..) |reg, i| {
                if (live & (@as(u4, 8) >> @intCast(i)) != 0) {
                    e.movImm(reg, 0);
                    e.bytes(&.{ 0x41, 0x0f, conditions[i], 0xc0 + @as(u8, @intCast(i)) });
                }
            }
            if (live & 8 == 0) e.movImm(.r8, 0);
            for (regs, 0..) |reg, i| {
                if (live & (@as(u4, 8) >> @intCast(i)) != 0) {
                    e.shift(4, reg, @intCast(31 - i), false);
                    if (reg != .r8) e.rr(0x09, .r8, reg, false);
                }
            }
            e.host_flags = null;
            e.host_flags_dirty = false;
            e.nzcv_dirty = true;
            e.nzcv_in_r8 = true;
            return;
        }
        e.movImm(.r8, 0);
        e.movImm(.r9, 0);
        e.bytes(&.{ 0x41, 0x0f, 0x98, 0xc0 }); // SETS r8b
        e.bytes(&.{ 0x41, 0x0f, 0x94, 0xc1 }); // SETZ r9b
        if (subtract) |sub| {
            e.movImm(.r10, 0);
            e.movImm(.r11, 0);
            e.bytes(&.{ 0x41, 0x0f, if (sub) @as(u8, 0x93) else 0x92, 0xc2 });
            e.bytes(&.{ 0x41, 0x0f, 0x90, 0xc3 }); // SETO r11b
        }
        e.bytes(&.{ 0x47, 0x8d, 0x04, 0x41 }); // lea r8d, [r9 + r8*2]: NZ
        if (subtract != null) {
            e.bytes(&.{ 0x47, 0x8d, 0x04, 0x42 }); // lea r8d, [r10 + r8*2]: NZC
            e.bytes(&.{ 0x47, 0x8d, 0x04, 0x43 }); // lea r8d, [r11 + r8*2]: NZCV
        }
        if (keep_host and has_bmi2) {
            e.movImm(.rcx, if (subtract != null) 28 else 30);
            e.bytes(&.{ 0xc4, 0x42, 0x71, 0xf7, 0xc0 }); // shlx r8d, r8d, ecx (preserves EFLAGS)
        } else {
            e.shift(4, .r8, if (subtract != null) 28 else 30, false);
            e.host_flags = null;
        }
        e.host_flags_dirty = false;
        e.nzcv_dirty = true;
        e.nzcv_in_r8 = true;
    }

    pub fn materializeFlagsDrop(e: *Encoder) void {
        e.materializeFlags(false);
    }

    pub fn flushFlags(e: *Encoder) void {
        if (e.host_flags_dirty) e.materializeFlags(true);
        if (e.nzcv_dirty) e.store(@offsetOf(machine.Machine, "regs") + @offsetOf(machine.Registers, "nzcv"), .r8, false);
        e.nzcv_dirty = false;
    }

    pub fn byte(e: *Encoder, value: u8) void { e.buffer[e.len] = value; e.len += 1; }
    pub fn bytes(e: *Encoder, values: []const u8) void { @memcpy(e.buffer[e.len..][0..values.len], values); e.len += values.len; }
    pub fn dword(e: *Encoder, value: u32) void { std.mem.writeInt(u32, e.buffer[e.len..][0..4], value, .little); e.len += 4; }
    pub fn qword(e: *Encoder, value: u64) void { std.mem.writeInt(u64, e.buffer[e.len..][0..8], value, .little); e.len += 8; }
    pub fn rex(e: *Encoder, wide: bool, reg: Reg, base: Reg) void {
        const value: u8 = 0x40 | (if (wide) @as(u8, 8) else 0) | (@as(u8, @intFromEnum(reg) >> 3) << 2) | @as(u8, @intFromEnum(base) >> 3);
        if (value != 0x40) e.byte(value);
    }
    pub fn movImm(e: *Encoder, reg: Reg, value: u64) void {
        // MOV r32 zero-extends without disturbing flags (SETcc callers rely
        // on that). Keep MOVABS only for values requiring all 64 bits.
        if (value <= std.math.maxInt(u32)) {
            e.rex(false, .rax, reg); e.byte(0xb8 + @as(u8, @intFromEnum(reg) & 7)); e.dword(@intCast(value));
        } else if (@as(i64, @bitCast(value)) >= std.math.minInt(i32) and @as(i64, @bitCast(value)) < 0) {
            e.rex(true, .rax, reg); e.byte(0xc7); e.byte(0xc0 | @as(u8, @intFromEnum(reg) & 7)); e.dword(@truncate(value));
        } else {
            e.rex(true, .rax, reg); e.byte(0xb8 + @as(u8, @intFromEnum(reg) & 7)); e.qword(value);
        }
    }
    pub fn load(e: *Encoder, reg: Reg, offset: usize, wide: bool) void {
        e.rex(wide, reg, .r12); e.byte(0x8b); e.byte(0x84 | (@as(u8, @intFromEnum(reg) & 7) << 3)); e.byte(0x24); e.dword(@intCast(offset));
    }
    pub fn store(e: *Encoder, offset: usize, reg: Reg, wide: bool) void {
        e.rex(wide, reg, .r12); e.byte(0x89); e.byte(0x84 | (@as(u8, @intFromEnum(reg) & 7) << 3)); e.byte(0x24); e.dword(@intCast(offset));
    }
    pub fn rr(e: *Encoder, opcode: u8, dst: Reg, src: Reg, wide: bool) void {
        e.rex(wide, src, dst); e.byte(opcode); e.byte(0xc0 | (@as(u8, @intFromEnum(src) & 7) << 3) | @as(u8, @intFromEnum(dst) & 7));
    }
    pub fn shift(e: *Encoder, kind: u3, reg: Reg, count: u8, wide: bool) void {
        e.rex(wide, .rax, reg); e.byte(0xc1); e.byte(0xc0 | (@as(u8, kind) << 3) | @as(u8, @intFromEnum(reg) & 7)); e.byte(count);
    }
    pub fn aluImm(e: *Encoder, kind: u3, reg: Reg, value: u32, wide: bool) void {
        const signed: i32 = @bitCast(value);
        const short = signed >= -128 and signed <= 127;
        e.rex(wide, .rax, reg); e.byte(if (short) 0x83 else 0x81); e.byte(0xc0 | (@as(u8, kind) << 3) | @as(u8, @intFromEnum(reg) & 7));
        if (short) e.byte(@truncate(value)) else e.dword(value);
    }
    pub fn jump(e: *Encoder, condition: ?u4) usize {
        if (condition) |c| { e.byte(0x0f); e.byte(0x80 + @as(u8, c)); } else e.byte(0xe9);
        const position = e.len; e.dword(0); return position;
    }
    pub fn patch(e: *Encoder, position: usize, target: usize) void {
        const displacement: i32 = @intCast(@as(i64, @intCast(target)) - @as(i64, @intCast(position + 4)));
        std.mem.writeInt(u32, e.buffer[position..][0..4], @bitCast(displacement), .little);
    }
    pub fn jumpNative(e: *Encoder, target: usize) void {
        e.byte(0xe9);
        // All native blocks share one arena, smaller than the rel32 range.
        const displacement: i32 = @intCast(@as(i64, @intCast(target)) - @as(i64, @intCast(e.origin + e.len + 4)));
        e.dword(@bitCast(displacement));
    }
    pub fn fallback(e: *Encoder) void { e.fallbacks[e.fallback_count] = e.jump(null); e.fallback_count += 1; }
    pub fn fallbackJump(e: *Encoder, condition: u4) void { e.fallbacks[e.fallback_count] = e.jump(condition); e.fallback_count += 1; }
};
