const machine = @import("../machine.zig");
const Machine = machine.Machine;
const Stop = machine.Stop;
const dispatch = @import("../dispatch.zig");
const Op = dispatch.Op;
const Handler = dispatch.Handler;
const bits = @import("../bits.zig");
const checkStack = @import("../memory.zig").checkSPAlignment;

const Kind = enum { multiple, lane, replicate };
const Post = enum { none, immediate, register };

/// Decodes AdvSIMD multiple, lane and replicate structure accesses.
pub fn decode(word: u32, _: u64) ?Op {
    if (word & 0xbf000000 != 0x0c000000 and word & 0xbf000000 != 0x0d000000) return null;
    const q = bits.field(word, 30, 1) != 0;
    const load = bits.field(word, 22, 1) != 0;
    const post: Post = if (bits.field(word, 23, 1) == 0) .none else if (bits.rm(word) == 31) .immediate else .register;
    if (post == .none and bits.rm(word) != 0) return null;
    var size = bits.field(word, 10, 2);
    var rpt: u32 = 1;
    var selem: u32 = 1;
    var lane: u32 = 0;
    var kind: Kind = .multiple;
    if (bits.field(word, 24, 1) == 0) {
        if (bits.field(word, 21, 1) != 0) return null;
        switch (bits.field(word, 12, 4)) {
            0 => selem = 4,
            2 => rpt = 4,
            4 => selem = 3,
            6 => rpt = 3,
            7 => {},
            8 => selem = 2,
            10 => rpt = 2,
            else => return null,
        }
        if (size == 3 and !q and selem != 1) return null;
    } else {
        kind = .lane;
        const opcode = bits.field(word, 13, 3);
        const s = bits.field(word, 12, 1);
        selem = (@as(u32, opcode & 1) << 1 | bits.field(word, 21, 1)) + 1;
        const index = @as(u32, @intFromBool(q)) << 3 | @as(u32, s) << 2 | size;
        switch (@as(u2, @truncate(opcode >> 1))) {
            0 => { size = 0; lane = index; },
            1 => {
                if (size & 1 != 0) return null;
                size = 1;
                lane = index >> 1;
            },
            2 => {
                if (size & 2 != 0) return null;
                if (size & 1 != 0) {
                    if (s != 0) return null;
                    size = 3;
                    lane = @intFromBool(q);
                } else {
                    size = 2;
                    lane = index >> 2;
                }
            },
            3 => {
                if (!load or s != 0) return null;
                kind = .replicate;
            },
        }
    }
    const bytes: u64 = if (kind == .multiple) (if (q) @as(u64, 16) else 8) * rpt * selem else (@as(u64, 1) << size) * selem;
    const handler = switch (kind) {
        inline else => |k| switch (load) {
            inline else => |l| switch (q) {
                inline else => |wide| switch (post) {
                    inline else => |p| switch (size) {
                        inline else => |sz| access(k, l, wide, p, @Int(.unsigned, 8 << sz)),
                    },
                },
            },
        },
    };
    const lane_shift = lane << (@as(u5, size) + 3);
    return .{ .run = handler, .word = word, .aux = rpt | selem << 8 | lane_shift << 16 | (rpt * selem) << 24, .imm = bytes };
}

fn access(comptime kind: Kind, comptime load: bool, comptime q: bool, comptime post: Post, comptime T: type) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            try checkStack(m, bits.rn(op.word), if (load) .read else .write);
            const base = m.xsp(bits.rn(op.word));
            const increment = if (post == .register) m.x(bits.rm(op.word)) else op.imm;
            const rpt = op.aux & 0xff;
            const selem = (op.aux >> 8) & 0xff;
            const count = op.aux >> 24;
            var values: [4]u128 = @splat(0);
            if (!load or kind == .lane) {
                for (0..count) |i| values[i] = m.vreg(bits.rd(op.word) +% @as(u5, @intCast(i)));
            }
            var address = base;
            if (kind == .multiple) {
                const elements = (if (q) 128 else 64) / @bitSizeOf(T);
                for (0..rpt) |r| {
                    for (0..elements) |e| {
                        const shift: u7 = @intCast(e * @bitSizeOf(T));
                        for (0..selem) |s| {
                            const i = r + s;
                            if (load) {
                                values[i] |= @as(u128, try m.load(T, address)) << shift;
                            } else {
                                try m.store(T, address, @truncate(values[i] >> shift));
                            }
                            address +%= @sizeOf(T);
                        }
                    }
                }
            } else {
                const shift: u7 = @truncate(op.aux >> 16);
                for (0..selem) |i| {
                    if (load) {
                        const value = try m.load(T, address);
                        if (kind == .replicate) {
                            const elements = (if (q) 128 else 64) / @bitSizeOf(T);
                            for (0..elements) |e| values[i] |= @as(u128, value) << @as(u7, @intCast(e * @bitSizeOf(T)));
                        } else {
                            const mask = @as(u128, @as(T, ~@as(T, 0))) << shift;
                            values[i] = (values[i] & ~mask) | @as(u128, value) << shift;
                        }
                    } else {
                        try m.store(T, address, @truncate(values[i] >> shift));
                    }
                    address +%= @sizeOf(T);
                }
            }
            if (load) {
                for (0..count) |i| m.setVreg(bits.rd(op.word) +% @as(u5, @intCast(i)), values[i]);
            }
            if (post != .none) m.setXsp(bits.rn(op.word), base +% increment);
            return pc + 4;
        }
    }.run;
}
