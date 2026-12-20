//! A64 pointer authentication, using the simplified keyed mix fast path by default.
//! `-Dqarma5-pac=true` selects the Arm ARM QARMA5 primitive.
//! Either way signing, authentication, stripping and FPAC use the Arm layout.
//! Default iOS: 39-bit VA, TBI0=1/TBID0=1; TBI1 is off (CONFIG_KERNEL_TBI=0).
const std = @import("std");
const machine = @import("../machine.zig");
const Machine = machine.Machine;
const Registers = machine.Registers;
const Key = machine.Key;
const Stop = machine.Stop;
const dispatch = @import("../dispatch.zig");
const Op = dispatch.Op;
const Handler = dispatch.Handler;
const bits = @import("../bits.zig");
const checkStack = @import("../memory.zig").checkSPAlignment;

/// Architected instruction and data pointer key selectors.
pub const KeySelect = enum(u2) { ia, ib, da, db };

fn selectedKey(regs: *const Registers, key: KeySelect) Key {
    return switch (key) {
        .ia => regs.keys.ia,
        .ib => regs.keys.ib,
        .da => regs.keys.da,
        .db => regs.keys.db,
    };
}

const address_mask: u64 = (@as(u64, 1) << @import("../memory.zig").address_bits) - 1;
const range_bit: u64 = @as(u64, 1) << 55;

/// Default PAC computation: one keyed 64-bit multiply/xor-shift mix of the
/// canonical pointer and modifier. It is not QARMA5 and not cryptographically
/// strong; PACs still depend on data, modifier and key, so corrupted pointers
/// and changed keys fail authentication.
const simplified = !@import("build_options").qarma5_pac;
fn simplifiedPAC(data: u64, modifier: u64, key: Key) u64 {
    const mixed = (data ^ key.lo ^ std.math.rotl(u64, modifier ^ key.hi, 32)) *% 0x9e3779b97f4a7c15;
    return mixed ^ (mixed >> 29);
}

fn dataKey(key: KeySelect) bool {
    return key == .da or key == .db;
}

fn effectiveTBI(pointer: u64, data: bool) bool {
    return data and pointer & range_bit == 0;
}

fn pacMask(pointer: u64, key: KeySelect) u64 {
    const mask = ~address_mask & ~range_bit;
    return if (effectiveTBI(pointer, dataKey(key))) mask & 0x00ffffffffffffff else mask;
}

fn extend(pointer: u64, upper: bool, tbi: bool) u64 {
    const mask: u64 = if (tbi) ~address_mask & 0x00ffffffffffffff else ~address_mask;
    return (pointer & ~mask) | (if (upper) mask else 0);
}

/// Arm InsertPAC (FEAT_PAuth2): XOR the PAC into the existing extension field.
/// XNU TCR_EL1_BASE enables TBI0 and TBID0; lower-range DA/DB retain the tag byte.
/// https://www.scs.stanford.edu/~zyedidia/arm64/shared_pseudocode.html
/// https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/arm64/proc_reg.h
pub fn sign(regs: *const Registers, pointer: u64, modifier: u64, key: KeySelect) u64 {
    return signWith(pointer, modifier, key, Direct{ .regs = regs, .key = key });
}

fn signWith(pointer: u64, modifier: u64, key: KeySelect, source: anytype) u64 {
    const upper = pointer & (if (dataKey(key)) range_bit else @as(u64, 1) << 63) != 0;
    const canonical = extend(pointer, upper, effectiveTBI(pointer, dataKey(key)));
    const pac = source.compute(canonical, modifier);
    return ((pointer ^ (pac & pacMask(pointer, key))) & ~range_bit) | (if (upper) range_bit else 0);
}

/// Arm Authenticate (PAuth2 + FPAC + FPACCOMBINE). The recovered extension
/// must match bit 55; lower-range data tag bytes are preserved and authenticated.
pub fn authenticate(regs: *const Registers, pointer: u64, modifier: u64, key: KeySelect) error{PointerAuthenticationFailure}!u64 {
    return authenticateWith(pointer, modifier, key, Direct{ .regs = regs, .key = key });
}

fn authenticateWith(pointer: u64, modifier: u64, key: KeySelect, source: anytype) error{PointerAuthenticationFailure}!u64 {
    const original = strip(pointer, dataKey(key));
    const pac = source.compute(original, modifier);
    const mask = pacMask(pointer, key);
    const result = pointer ^ (pac & mask);
    if ((result ^ original) & mask != 0) return error.PointerAuthenticationFailure;
    return result;
}

fn strip(pointer: u64, data: bool) u64 {
    return extend(pointer, pointer & range_bit != 0, effectiveTBI(pointer, data));
}

/// ComputePAC for the Engine API: keys and whitening come from `regs`.
const Direct = struct {
    regs: *const Registers,
    key: KeySelect,
    fn compute(self: Direct, data: u64, modifier: u64) u64 {
        const key = selectedKey(self.regs, self.key);
        if (simplified) return simplifiedPAC(data, modifier, key);
        return computePAC(data, modifier, key, whiteningKey(key));
    }
};

/// ComputePAC for guest instructions through the machine's exact-match cache.
/// ComputePAC is a pure function of (data, modifier, key), and the cache is
/// cleared whenever keys change, so a hit returns exactly the computed value;
/// authentication success, failure and its PC are decided afterwards as before.
/// The default simplified mix is cheaper than a lookup and bypasses the cache.
const Cached = struct {
    m: *Machine,
    key: KeySelect,
    fn compute(self: Cached, data: u64, modifier: u64) u64 {
        return machinePAC(self.m, data, modifier, @intFromEnum(self.key));
    }
};

fn machinePAC(m: *Machine, data: u64, modifier: u64, index: u3) u64 {
    if (simplified) return simplifiedPAC(data, modifier, keyAt(m, index));
    const hash = (data ^ std.math.rotl(u64, modifier, 29) ^ index) *% 0x9e3779b97f4a7c15;
    const slot = &m.pac_cache.entries[@intCast(hash >> (64 - @ctz(@as(u64, machine.PacCache.size))))];
    if (slot.key == index and slot.data == data and slot.modifier == modifier) return slot.pac;
    const pac = computePAC(data, modifier, keyAt(m, index), m.pac_whitening[index]);
    slot.* = .{ .data = data, .modifier = modifier, .key = index, .pac = pac };
    return pac;
}

fn keyAt(m: *const Machine, index: u3) Key {
    return switch (index) {
        0 => m.regs.keys.ia,
        1 => m.regs.keys.ib,
        2 => m.regs.keys.da,
        3 => m.regs.keys.db,
        else => m.regs.keys.ga,
    };
}

fn signInstruction(m: *Machine, pointer: u64, modifier: u64, key: KeySelect) u64 {
    if (!m.pac_address_keys_enabled) return pointer;
    return signWith(pointer, modifier, key, Cached{ .m = m, .key = key });
}

/// PAC-fail exceptions report the faulting instruction PC, including LDRAA/B.
/// No architectural register is changed before authentication succeeds.
fn authenticateInstruction(m: *Machine, pointer: u64, modifier: u64, key: KeySelect, pc: u64) Stop!u64 {
    if (!m.pac_address_keys_enabled) return pointer;
    return authenticateWith(pointer, modifier, key, Cached{ .m = m, .key = key }) catch
        return m.raise(.{ .fault = .{ .address = pc, .access = .execute, .kind = .pointer_authentication } });
}

fn combine(first: u64, second: u64) u64 {
    return (((second >> 5) & 0xffffffff) << 32) | ((first >> 4) & 0xffffffff);
}

const cells = [16]u4{ 13, 6, 11, 0, 7, 12, 1, 10, 8, 3, 14, 5, 2, 9, 4, 15 };
const tweak_cells = [16]u4{ 4, 5, 6, 7, 11, 2, 3, 8, 12, 13, 14, 15, 0, 1, 10, 9 };
const sbox = [16]u4{ 11, 6, 8, 15, 12, 0, 9, 14, 3, 7, 4, 5, 13, 2, 1, 10 };
const inverse_sbox = [16]u4{ 5, 14, 13, 8, 10, 11, 1, 9, 2, 6, 15, 0, 4, 12, 7, 3 };
const round_constants = [_]u64{ 0, 0x13198a2e03707344, 0xa4093822299f31d0, 0x082efa98ec4e6c89, 0x452821e638d01377 };

fn nibble(value: u64, comptime index: usize) u4 {
    return @truncate(value >> (index * 4));
}

fn permute(value: u64, comptime inverse: bool) u64 {
    var result: u64 = 0;
    inline for (cells, 0..) |source, destination| {
        const from = if (inverse) destination else source;
        const to = if (inverse) source else destination;
        result |= @as(u64, nibble(value, from)) << (@as(usize, to) * 4);
    }
    return result;
}

// Two adjacent Arm PACSub cells fit in one byte. The larger tables fuse the
// linear cell shuffle/multiply with byte contributions, keeping each round to
// eight independent lookups instead of sixteen per-cell rotate/shuffle paths.
const substitution = blk: {
    var tables: [2][256]u8 = undefined;
    for ([_][16]u4{ sbox, inverse_sbox }, 0..) |box, direction| {
        for (0..256) |byte| tables[direction][byte] = @as(u8, box[byte & 15]) | (@as(u8, box[byte >> 4]) << 4);
    }
    break :blk tables;
};

fn substitute(value: u64, comptime inverse: bool) u64 {
    var result: u64 = 0;
    inline for (0..8) |i| result |= @as(u64, substitution[@intFromBool(inverse)][@as(u8, @truncate(value >> (i * 8)))]) << (i * 8);
    return result;
}

fn mix(value: u64) u64 {
    // Rotate every nibble in parallel, then combine the three other rows of
    // each column. Row rotation is a 16-bit rotation of the complete word.
    const one = ((value & 0x7777777777777777) << 1) | ((value & 0x8888888888888888) >> 3);
    const two = ((value & 0x3333333333333333) << 2) | ((value & 0xcccccccccccccccc) >> 2);
    return std.math.rotl(u64, one, 16) ^ std.math.rotl(u64, one, 48) ^ std.math.rotl(u64, two, 32);
}

fn tweak(value: u64) u64 {
    var result: u64 = 0;
    inline for (tweak_cells, 0..) |source, destination| {
        result |= @as(u64, nibble(value, source)) << (destination * 4);
    }
    const rotated = comptime blk: {
        var mask: u64 = 0;
        for ([_]u6{ 2, 4, 7, 11, 12, 14, 15 }) |cell| mask |= @as(u64, 15) << (cell * 4);
        break :blk mask;
    };
    // The selected cells use Arm's four-bit LFSR: b3' = b0 XOR b1.
    return (result & ~rotated) | ((result >> 1) & rotated & 0x7777777777777777) |
        (((result ^ (result >> 1)) << 3) & rotated & 0x8888888888888888);
}

const Transform = enum { forward, backward, next_tweak };
const transforms = blk: {
    @setEvalBranchQuota(2000000);
    var tables: [3][8][256]u64 = undefined;
    for (0..8) |byte| {
        for (0..256) |value| {
            const shifted = @as(u64, value) << (byte * 8);
            tables[@intFromEnum(Transform.forward)][byte][value] = mix(permute(shifted, false));
            const substituted = @as(u64, substitution[1][value]) << (byte * 8);
            tables[@intFromEnum(Transform.backward)][byte][value] = permute(mix(substituted), true);
            tables[@intFromEnum(Transform.next_tweak)][byte][value] = tweak(shifted);
        }
    }
    break :blk tables;
};

fn transform(value: u64, comptime kind: Transform) u64 {
    var result: u64 = 0;
    inline for (0..8) |byte| result ^= transforms[@intFromEnum(kind)][byte][@as(u8, @truncate(value >> (byte * 8)))];
    return result;
}

/// Derived values are refreshed whenever the engine installs or restores keys;
/// cached PACs depend on the keys and are dropped with them.
pub fn prepareKeys(m: *Machine) void {
    inline for (.{ "ia", "ib", "da", "db", "ga" }, 0..) |name, index| {
        m.pac_whitening[index] = whiteningKey(@field(m.regs.keys, name));
    }
    m.pac_cache = .{};
}

fn whiteningKey(key: Key) u64 {
    return std.math.rotr(u64, key.hi, 1) ^ (key.hi >> 63);
}

// ComputePACQARMA, PACCellShuffle, PACMult and TweakShuffle from Arm's
// public shared pseudocode: https://www.scs.stanford.edu/~zyedidia/arm64/shared_pseudocode.html
fn computePAC(data: u64, modifier: u64, key: Key, whitening: u64) u64 {
    var state = data ^ key.hi;
    var tweaks: [6]u64 = undefined;
    tweaks[0] = modifier;
    // The reverse rounds consume exactly the forward tweak schedule. Retain
    // its six words instead of applying the inverse LFSR/permutation again.
    for (round_constants, 0..) |constant, round| {
        state ^= key.lo ^ tweaks[round] ^ constant;
        if (round != 0) state = transform(state, .forward);
        state = substitute(state, false);
        tweaks[round + 1] = transform(tweaks[round], .next_tweak);
    }
    state ^= whitening ^ tweaks[5];
    state = substitute(transform(state, .forward), false);
    state = permute(transform(state, .forward) ^ key.lo, true);
    state = transform(state, .backward) ^ key.hi ^ tweaks[5];
    for (0..5) |round| {
        state = if (round != 4) transform(state, .backward) else substitute(state, true);
        state ^= round_constants[4 - round] ^ key.lo ^ tweaks[4 - round] ^ 0xc0ac29b7c97c50dd;
    }
    return state ^ whitening;
}

fn registerPAC(comptime key: KeySelect, comptime auth: bool, comptime zero: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const pointer = m.x(bits.rd(op.word));
            const modifier = if (zero) 0 else m.xsp(bits.rn(op.word));
            m.setX(bits.rd(op.word), if (auth) try authenticateInstruction(m, pointer, modifier, key, pc) else signInstruction(m, pointer, modifier, key));
            return pc +% 4;
        }
    }.run;
}

const Modifier = enum { zero, sp, regs, sp_pc, sp_x16, sp_immediate, sp_rn, sp_rd };
fn fixedPAC(comptime key: KeySelect, comptime auth: bool, comptime destination: u5, comptime modifier_kind: Modifier, comptime gated: bool, comptime returning: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const first = if (modifier_kind == .regs) m.x(16) else if (modifier_kind == .zero) 0 else m.regs.sp;
            const second = switch (modifier_kind) {
                .regs => m.x(15),
                .sp_pc => pc,
                .sp_x16 => m.x(16),
                .sp_immediate => op.imm,
                .sp_rn => m.x(bits.rn(op.word)),
                .sp_rd => m.x(bits.rd(op.word)),
                .zero, .sp => 0,
            };
            const modifier = if (modifier_kind == .zero or modifier_kind == .sp) first else if (gated and !m.regs.pacm) first else combine(first, second);
            const pointer = m.x(destination);
            const result = if (auth) try authenticateInstruction(m, pointer, modifier, key, pc) else signInstruction(m, pointer, modifier, key);
            if (returning) return result;
            m.setX(destination, result);
            return pc +% 4;
        }
    }.run;
}

fn stripRegister(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
    m.setX(bits.rd(op.word), strip(m.x(bits.rd(op.word)), bits.field(op.word, 10, 1) != 0));
    return pc +% 4;
}

fn stripLR(m: *Machine, _: *const Op, pc: u64) Stop!u64 {
    m.setX(30, strip(m.x(30), false));
    return pc +% 4;
}

fn pacm(m: *Machine, _: *const Op, pc: u64) Stop!u64 {
    m.regs.pacm = true;
    return pc +% 4;
}

fn genericPAC(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
    m.setX(bits.rd(op.word), machinePAC(m, m.x(bits.rn(op.word)), m.xsp(bits.rm(op.word)), 4) & 0xffffffff00000000);
    return pc +% 4;
}

fn branchPAC(comptime key: KeySelect, comptime link: bool, comptime zero: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const modifier = if (zero) 0 else m.xsp(bits.rd(op.word));
            const target = try authenticateInstruction(m, m.x(bits.rn(op.word)), modifier, key, pc);
            if (link) m.setX(30, pc +% 4);
            return target;
        }
    }.run;
}

fn loadPAC(comptime key: KeySelect, comptime writeback: bool) Handler {
    return struct {
        fn run(m: *Machine, op: *const Op, pc: u64) Stop!u64 {
            const base = try authenticateInstruction(m, m.xsp(bits.rn(op.word)), 0, key, pc);
            try checkStack(m, bits.rn(op.word), .read);
            const address = base +% op.imm;
            const value = try m.load(u64, address);
            m.setX(bits.rd(op.word), value);
            // CONSTRAINED UNPREDICTABLE WBOVERLAPLD: the address write-back wins.
            if (writeback) m.setXsp(bits.rn(op.word), address);
            return pc +% 4;
        }
    }.run;
}

/// Decode only PAC instructions, before the ordinary A64 major-group routing.
pub fn decode(word: u32, address: u64) ?Op {
    inline for (.{ KeySelect.ia, KeySelect.ib, KeySelect.da, KeySelect.db }, 0..) |key, index| {
        inline for (.{ false, true }) |auth| {
            inline for (.{ false, true }) |zero| {
                const base: u32 = 0xdac10000 | (@as(u32, index) << 10) | (if (auth) @as(u32, 0x1000) else 0) | (if (zero) @as(u32, 0x2000) else 0);
                if (word & 0xfffffc00 == base) {
                    if (zero and bits.rn(word) != 31) return null;
                    return .{ .run = registerPAC(key, auth, zero), .word = word };
                }
            }
        }
    }
    if (word & 0xfffffbe0 == 0xdac143e0) return .{ .run = stripRegister, .word = word };
    if (word & 0xffe0fc00 == 0x9ac03000) return .{ .run = genericPAC, .word = word };
    if (word == 0xd50320ff) return .{ .run = stripLR, .word = word };
    if (word == 0xd50324ff) return .{ .run = pacm, .word = word };
    inline for (.{ KeySelect.ia, KeySelect.ib }, 0..) |key, index| {
        const k: u32 = @as(u32, index);
        inline for (.{ false, true }) |auth| {
            const a: u32 = if (auth) 0x80 else 0;
            if (word == 0xd503211f + k * 0x40 + a) return .{ .run = fixedPAC(key, auth, 17, .regs, true, false), .word = word };
            if (word == 0xd503231f + k * 0x40 + a) return .{ .run = fixedPAC(key, auth, 30, .zero, false, false), .word = word };
            if (word == 0xd503233f + k * 0x40 + a) return .{ .run = fixedPAC(key, auth, 30, if (auth) .sp_x16 else .sp_pc, true, false), .word = word };
            if (word == 0xdac18bfe + k * 0x400 + (if (auth) @as(u32, 0x3000) else 0)) return .{ .run = fixedPAC(key, auth, 17, .regs, false, false), .word = word };
        }
        if (word == 0xdac1a3fe + k * 0x400 or word == 0xdac183fe + k * 0x400) return .{ .run = fixedPAC(key, false, 30, .sp_pc, false, false), .word = word };
        if (word & 0xfffffc1f == 0xdac1901e + k * 0x400) return .{ .run = fixedPAC(key, true, 30, .sp_rn, false, false), .word = word };
        if (word & 0xffffffe0 == 0xd65f0be0 + k * 0x400) return .{ .run = if (bits.rd(word) == 31) fixedPAC(key, true, 30, .sp_x16, true, true) else fixedPAC(key, true, 30, .sp_rd, false, true), .word = word };
        inline for (.{ false, true }) |returning| {
            const base: u32 = (if (returning) @as(u32, 0x5500001f) else @as(u32, 0xf380001f)) | (k << 21);
            if (word & 0xffe0001f == base) return .{ .run = fixedPAC(key, true, 30, .sp_immediate, false, returning), .word = word, .imm = address -% (@as(u64, bits.field(word, 5, 16)) * 4) };
        }
        inline for (.{ false, true }) |link| {
            inline for (.{ false, true }) |zero| {
                const base: u32 = 0xd61f0800 | (k << 10) | (if (link) @as(u32, 0x200000) else 0) | (if (zero) @as(u32, 0) else 0x1000000);
                if (word & 0xfffffc00 == base) {
                    if (zero and bits.rd(word) != 31) return null;
                    return .{ .run = branchPAC(key, link, zero), .word = word };
                }
            }
        }
        if (word == 0xd69f0bff + k * 0x400) return null;
        inline for (.{ false, true }) |writeback| {
            const base: u32 = 0xf8200400 | (k << 23) | (if (writeback) @as(u32, 0x800) else 0);
            if (word & 0xffa00c00 == base) {
                const immediate = (@as(u64, bits.field(word, 22, 1)) << 9) | bits.field(word, 12, 9);
                return .{ .run = loadPAC(if (index == 0) .da else .db, writeback), .word = word, .imm = bits.signExtend(immediate, 10) << 3 };
            }
        }
    }
    return null;
}
