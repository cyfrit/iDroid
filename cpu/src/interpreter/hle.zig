//! High-Level Emulation (HLE) registry for known guest library functions.
const std = @import("std");

pub const Kind = enum(u8) {
    none = 0,
    memcpy = 1,
    memset = 2,
    bzero = 3,
    memmove = 4,
    strlen = 5,
    strcmp = 6,
    objc_msgSend = 7,
    objc_msgSendSuper2 = 8,
    cache_getImp = 9,
    objc_retain_xN = 10,
    objc_release_xN = 11,
    objc_opt_class = 12,
    objc_opt_isKindOfClass = 13,
    objc_claimAutoreleasedReturnValue = 14,
};

pub const Entry = struct {
    pc: u64 = 0,
    aux: u64 = 0,
    kind: Kind = .none,
};

const hash_size: usize = 1024;
const hash_mask: usize = hash_size - 1;
var hash_table: [hash_size]Entry = @splat(.{});
var table_len: std.atomic.Value(usize) = .init(0);

inline fn hashPc(pc: u64) usize {
    return @intCast(((pc >> 2) *% 0x9e3779b97f4a7c15) >> (64 - 10));
}

pub fn register(kind: Kind, pc: u64, aux: u64) void {
    if (kind == .none or pc == 0 or (pc & 3) != 0) return;
    var idx = hashPc(pc);
    for (0..hash_size) |_| {
        const slot = &hash_table[idx];
        if (slot.pc == pc) {
            slot.kind = kind;
            slot.aux = aux;
            return;
        }
        if (slot.pc == 0) {
            slot.* = .{ .pc = pc, .aux = aux, .kind = kind };
            _ = table_len.fetchAdd(1, .release);
            return;
        }
        idx = (idx + 1) & hash_mask;
    }
}

pub fn clearForTest() void {
    table_len.store(0, .release);
    @memset(&hash_table, .{});
}

pub inline fn lookup(pc: u64) ?Entry {
    if (table_len.load(.acquire) == 0) return null;
    var idx = hashPc(pc);
    for (0..64) |_| {
        const e = hash_table[idx];
        if (e.pc == 0) return null;
        if (e.pc == pc) return e;
        idx = (idx + 1) & hash_mask;
    }
    return null;
}
