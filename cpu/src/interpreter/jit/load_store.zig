//! Native immediate GPR and SIMD&FP transfers. Every guard precedes guest
//! writes; misses use the instruction's ordinary handler. Naturally aligned
//! singles use host scalar atomics. Pairs within one 16-byte granule use
//! CMPXCHG16B or an AVX 16-byte MOVDQA, preserving the interpreter's combined
//! single-copy-atomic transfer; Q forms are 16-byte aligned MOVDQA transfers.
const std = @import("std");
const builtin = @import("builtin");
const Encoder = @import("encoder.zig").Encoder;
const Reg = @import("encoder.zig").Reg;
const Op = @import("../dispatch.zig").Op;
const machine = @import("../machine.zig");
const Machine = machine.Machine;
const Registers = machine.Registers;
const Exclusive = machine.Exclusive;
const memory = @import("../memory.zig");
const isa = @import("../isa/load_store.zig");
const simd_ls = @import("../isa/simd_load_store.zig");
const branch_sys = @import("../isa/branch_system.zig");
const pauth = @import("../isa/pointer_auth.zig");
const bits = @import("../bits.zig");

const has_cx16 = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .cx16);
const Tlb = @FieldType(memory.AddressSpace, "tlb");
const TlbSet = @typeInfo(Tlb).array.child;
const TlbEntry = @typeInfo(TlbSet).array.child;
const tlb_slots = @typeInfo(TlbSet).array.len;
const regs_offset = @offsetOf(Machine, "regs");
const sp_offset = regs_offset + @offsetOf(Registers, "sp");
const excl_offset = @offsetOf(Machine, "exclusive");
const excl_valid_offset = excl_offset + @offsetOf(Exclusive, "valid");
const excl_addr_offset = excl_offset + @offsetOf(Exclusive, "address");
const excl_size_offset = excl_offset + @offsetOf(Exclusive, "size");
const excl_val_offset = excl_offset + @offsetOf(Exclusive, "value");
comptime {
    std.debug.assert(@sizeOf(bool) == 1);
    std.debug.assert(@sizeOf(u128) == 16);
}

const Transfer = enum { store, load, sign_x, sign_w };
const Mode = enum { offset, pre, post, register, literal };
/// Register file of Rt/Rt2. Vector register 31 is V31, not the zero register.
const Bank = enum { general, vector };

pub const RegUse = struct { reads: u32 = 0, writes: u32 = 0 };
fn regMask(n: u5, sp: bool) u32 {
    return if (n != 31 or sp) @as(u32, 1) << n else 0;
}

/// Approximate GPR reads/writes for dataflow `next_use` propagation across
/// memory ops (never used for dead-code elimination; `live` stays all-1s).
pub fn usedRegs(word: u32) ?RegUse {
    const vector = word & 0x04000000 != 0;
    const rn: u5 = @truncate(word >> 5);
    const rt: u5 = @truncate(word);
    // Paired load/store
    if (word & 0x3a000000 == 0x28000000) {
        const load = word & 0x00400000 != 0;
        const selected: u2 = @truncate(word >> 23);
        const wb = selected == 1 or selected == 3;
        const rt2: u5 = @truncate(word >> 10);
        const data_mask = if (vector) @as(u32, 0) else regMask(rt, false) | regMask(rt2, false);
        return .{
            .reads = regMask(rn, true) | (if (!load) data_mask else 0),
            .writes = (if (load) data_mask else 0) | (if (wb) regMask(rn, true) else 0),
        };
    }
    // Single immediate / register-offset / LDRAA / LDRAB
    if (word & 0x3a000000 == 0x38000000) {
        // Atomic or LDAPR
        if (word & 0x3f200c00 == 0x38200000) {
            if (word & 0x00fff000 == 0x00bfc000) {
                return .{ .reads = regMask(rn, true), .writes = regMask(rt, false) };
            }
            const rs: u5 = @truncate(word >> 16);
            return .{ .reads = regMask(rn, true) | regMask(rs, false), .writes = regMask(rt, false) };
        }
        // LDRAA / LDRAB
        if (word & 0xff200400 == 0xf8200400) {
            const wb = word & 0x800 != 0;
            return .{ .reads = regMask(rn, true), .writes = regMask(rt, false) | (if (wb) regMask(rn, true) else 0) };
        }
        const opc: u2 = @truncate(word >> 22);
        const is_store = if (vector) (opc & 1 == 0) else (opc == 0);
        var reads = regMask(rn, true);
        var writes: u32 = 0;
        if (word & 0x01000000 == 0) {
            if (word & 0x00200000 != 0) {
                reads |= regMask(@truncate(word >> 16), false);
            } else {
                const selected: u2 = @truncate(word >> 10);
                if (selected == 1 or selected == 3) writes |= regMask(rn, true);
            }
        }
        if (!vector) {
            if (is_store) reads |= regMask(rt, false) else writes |= regMask(rt, false);
        }
        return .{ .reads = reads, .writes = writes };
    }
    // Literal load
    if (word & 0x3b000000 == 0x18000000) {
        return .{ .writes = if (vector) 0 else regMask(rt, false) };
    }
    // LDAPUR / STLUR
    if (word & 0x3f200c00 == 0x19000000) {
        const opc: u2 = @truncate(word >> 22);
        const is_store = opc == 0;
        return .{
            .reads = regMask(rn, true) | (if (is_store) regMask(rt, false) else 0),
            .writes = if (is_store) 0 else regMask(rt, false),
        };
    }
    // LDAR / STLR / CAS
    if (word & 0x3f800000 == 0x08800000) {
        if (word & 0x00200000 != 0) {
            const rs: u5 = @truncate(word >> 16);
            return .{ .reads = regMask(rn, true) | regMask(rs, false) | regMask(rt, false), .writes = regMask(rs, false) };
        }
        const load = word & 0x00400000 != 0;
        return .{
            .reads = regMask(rn, true) | (if (!load) regMask(rt, false) else 0),
            .writes = if (load) regMask(rt, false) else 0,
        };
    }
    // Exclusive load/store (LDXR/LDAXR/STXR/STLXR/LDXP/LDAXP/STXP/STLXP) and CASP
    if (word & 0x3f800000 == 0x08000000) {
        const pair_access = word & 0x00200000 != 0;
        const size_bits: u2 = @truncate(word >> 30);
        const rs: u5 = @truncate(word >> 16);
        if (pair_access and size_bits < 2) {
            return .{
                .reads = regMask(rn, true) | regMask(rs, false) | regMask(rs +% 1, false) | regMask(rt, false) | regMask(rt +% 1, false),
                .writes = regMask(rs, false) | regMask(rs +% 1, false),
            };
        }
        const load = word & 0x00400000 != 0;
        const rt2: u5 = @truncate(word >> 10);
        const data_mask = regMask(rt, false) | (if (pair_access) regMask(rt2, false) else 0);
        return .{
            .reads = regMask(rn, true) | (if (!load) data_mask else 0),
            .writes = if (load) data_mask else regMask(rs, false),
        };
    }
    // Contiguous AdvSIMD LD1/ST1 (multiple structures) and single-element LD1/ST1/LD1R
    if (word & 0xbf200000 == 0x0c000000 or word & 0xbf000000 == 0x0d000000) {
        const post = word & 0x00800000 != 0;
        const rm: u5 = @truncate(word >> 16);
        return .{
            .reads = regMask(rn, true) | (if (post and rm != 31) regMask(rm, false) else 0),
            .writes = if (post) regMask(rn, true) else 0,
        };
    }
    // DC ZVA
    if (word & 0xffffffe0 == 0xd50b7420) {
        return .{ .reads = regMask(rt, false) };
    }
    return null;
}

pub const EmitResult = struct {
    emitted: bool = false,
    is_store: bool = false,
    restore_rbx: bool = false,
};

/// Returns .{ .emitted = false } without emitting bytes for unsupported or invalid encodings.
/// RBX is saved in volatile R11 only across inline 128-bit CMPXCHG16B sequences.
pub fn emit(e: *Encoder, m: *const Machine, op: *const Op, pc: u64) EmitResult {
    if (builtin.cpu.arch != .x86_64) return .{};
    const word = op.word;

    // DC ZVA (64-byte aligned zero store)
    if (word & 0xffffffe0 == 0xd50b7420) return emitDcZva(e, m, op, pc);
    // Contiguous AdvSIMD LD1/ST1 (multiple structures)
    if (word & 0xbf200000 == 0x0c000000) return emitSimdLd1St1(e, m, op, pc);
    // Single-element AdvSIMD LD1/ST1 (lane) and LD1R (replicate)
    if (word & 0xbf000000 == 0x0d000000) return emitSimdLd1St1Single(e, m, op, pc);
    // Exclusive load/store (LDXR/LDAXR/STXR/STLXR/LDXP/LDAXP/STXP/STLXP)
    if (word & 0x3f800000 == 0x08000000) return emitExclusive(e, m, op, pc);
    // LSE single CAS* (CAS, CASA, CASL, CASAL)
    if (word & 0x3fa07c00 == 0x08a07c00) return emitCas(e, m, op, pc);
    // LSE atomic memory ops (LDADD/LDCLR/LDEOR/LDSET/SWP) and LDAPR
    if (word & 0x3f200c00 == 0x38200000) {
        if (word & 0x00fff000 != 0x00bfc000) return emitAtomic(e, m, op, pc);
    }

    const vector = word & 0x04000000 != 0;
    const is_literal = word & 0x3b000000 == 0x18000000;
    const is_ldapur = word & 0x3f200c00 == 0x19000000;
    const is_ldar_stlr = word & 0x3fa00000 == 0x08800000;
    const is_ldapr = word & 0x3ffff000 == 0x38bfc000;
    const is_ldraa = !m.pac_address_keys_enabled and (word & 0xff200400 == 0xf8200400);
    const paired = word & 0x3a000000 == 0x28000000;
    const single = !is_ldapr and !is_ldraa and (word & 0x3a000000 == 0x38000000);
    if (!paired and !single and !is_literal and !is_ldapur and !is_ldar_stlr and !is_ldapr and !is_ldraa) return .{};

    // The decoder owns validity, including reserved opc and special subspaces.
    if (is_ldraa) {
        const decoded = pauth.decode(word, pc) orelse return .{};
        if (decoded.run != op.run) return .{};
    } else {
        const decoded = isa.decode(word, pc) orelse return .{};
        if (decoded.run != op.run) return .{};
    }

    const size: u2 = @truncate(word >> 30);
    const opc: u2 = @truncate(word >> 22);
    const bank: Bank = if ((paired or single or is_literal) and vector) .vector else .general;
    var mode: Mode = .offset;
    var transfer: Transfer = undefined;
    var scale: u3 = size;
    if (is_ldraa) {
        mode = if (word & 0x800 != 0) .pre else .offset;
        transfer = .load;
        scale = 3;
    } else if (is_literal) {
        if (!vector and size == 3) return .{ .emitted = true }; // PRFM (literal) no-op
        mode = .literal;
        transfer = if (!vector and size == 2) .sign_x else .load;
        scale = if (vector) 2 + @as(u3, size) else if (size == 1) 3 else 2;
    } else if (is_ldar_stlr) {
        transfer = if (word & 0x00400000 != 0) .load else .store;
        scale = size;
    } else if (is_ldapr) {
        transfer = .load;
        scale = size;
    } else if (is_ldapur) {
        scale = size;
        transfer = switch (opc) {
            0 => .store,
            1 => .load,
            2 => if (size < 3) .sign_x else return .{},
            3 => if (size < 2) .sign_w else return .{},
        };
    } else if (paired) {
        if (size == 3) return .{};
        const load = word & 0x00400000 != 0;
        const selected: u2 = @truncate(word >> 23);
        // Non-temporal LDNP/STNP (selected == 0) uses offset mode with no writeback.
        mode = if (selected == 1) .post else if (selected == 3) .pre else .offset;
        if (vector) {
            transfer = if (load) .load else .store;
            scale = 2 + @as(u3, size);
        } else {
            // The size=1 store encoding is STGP (tag semantics); LDNP has no size=1 form.
            if (size == 1 and (!load or selected == 0)) return .{};
            transfer = if (!load) .store else if (size == 1) .sign_x else .load;
            scale = if (size == 2) 3 else 2;
        }
    } else {
        if (word & 0x01000000 == 0) {
            if (word & 0x00200000 != 0) {
                const selected: u2 = @truncate(word >> 10);
                if (selected != 2 or (word & 0x4000) == 0) return .{};
                mode = .register;
            } else {
                const selected: u2 = @truncate(word >> 10);
                if (selected == 2) return .{}; // Unprivileged LDTR/STTR.
                mode = if (selected == 1) .post else if (selected == 3) .pre else .offset;
            }
        }
        if (vector) {
            transfer = if (opc & 1 == 1) .load else .store;
            scale = if (opc >= 2) 4 else size;
        } else transfer = switch (opc) {
            0 => .store,
            1 => .load,
            2 => if (size < 3) .sign_x else return .{ .emitted = true }, // PRFM no-op
            3 => if (size < 2) .sign_w else return .{},
        };
    }

    const rn: u5 = @truncate(word >> 5);
    const rt: u5 = @truncate(word);
    const rt2: u5 = @truncate(word >> 10);
    if (mode == .literal) {
        e.movImm(.r9, op.imm);
    } else {
        e.readCached(.r8, rn, true, true);
        if (mode == .offset or mode == .register) {
            e.cacheClean(.r8, rn);
        }
        if (rn == 31) {
            e.bytes(&.{ 0x41, 0xf6, 0xc0, 15 }); // test r8b, 15
            e.fallbackJump(5);
        }
        copy(e, .r9, .r8, true);
        if (mode == .register) {
            const rm: u5 = @truncate(word >> 16);
            const option: u3 = @truncate(word >> 13);
            const shift: u3 = if (word & 0x1000 != 0) scale else 0;
            e.readCached(.rcx, rm, false, option == 3 or option == 7);
            if (option == 6) e.bytes(&.{ 0x48, 0x63, 0xc9 }); // movsxd rcx, ecx
            if (shift != 0) e.shift(4, .rcx, shift, true);
            e.rr(0x01, .r9, .rcx, true); // add r9, rcx
        } else {
            const imm = if (is_ldar_stlr or is_ldapr) 0 else op.imm;
            if (mode != .post) addImmediate(e, .r9, imm);
            if (mode != .offset) addImmediate(e, .r8, imm);
        }
    }

    const element_bytes: u32 = @as(u32, 1) << scale;
    const total_bytes: u32 = if (paired) element_bytes * 2 else element_bytes;
    const ordered = is_ldar_stlr or is_ldapr or is_ldapur;
    if (ordered and element_bytes > 1) {
        // Acquire/release singles raise an alignment fault if crossing a 16B granule.
        e.bytes(&.{ 0x41, 0xf6, 0xc1, @intCast(element_bytes - 1) });
        e.fallbackJump(5);
    } else if (paired or !m.direct_memory) {
        // Multi-access pairs and software-TLB unaligned accesses must stay within one 4 KiB page.
        guardSamePage(e, total_bytes);
    }
    if (m.direct_memory) {
        translateDirectSize(e, m, total_bytes);
    } else {
        translate(e, transfer == .store);
    }

    var restore_rbx = false;
    if (scale == 4) {
        const count: u3 = if (paired) 2 else 1;
        const registers = [2]u5{ rt, rt2 };
        // Both memory reads precede register writes; with Rt == Rt2 the
        // second write wins, as for the interpreter's SIMD pairs.
        if (vector_atomic) {
            if (transfer == .store) {
                for (0..count) |i| registerVector(e, false, @intCast(i), registers[i]);
            }
            e.bytes(&.{ 0x41, 0xf6, 0xc1, 15 }); // test r9b, 15
            const unaligned = e.jump(5); // jnz unaligned
            for (0..count) |i| memoryVector(e, transfer == .store, @intCast(i));
            const done = e.jump(null);
            e.patch(unaligned, e.len);
            for (0..count) |i| memoryVectorUnaligned(e, transfer == .store, @intCast(i));
            e.patch(done, e.len);
            if (transfer != .store) {
                for (0..count) |i| registerVector(e, true, @intCast(i), registers[i]);
            }
        } else {
            // Without AVX, 16B-aligned Q falls back for strict LSE2 atomicity;
            // unaligned Q runs natively via MOVDQU.
            e.bytes(&.{ 0x41, 0xf6, 0xc1, 15 }); // test r9b, 15
            e.fallbackJump(4); // jz fallback
            if (transfer == .store) {
                for (0..count) |i| registerVector(e, false, @intCast(i), registers[i]);
                for (0..count) |i| memoryVectorUnaligned(e, true, @intCast(i));
            } else {
                for (0..count) |i| memoryVectorUnaligned(e, false, @intCast(i));
                for (0..count) |i| registerVector(e, true, @intCast(i), registers[i]);
            }
        }
    } else if (paired) {
        if (transfer == .store) {
            restore_rbx = emitStorePair(e, bank, @intCast(scale), rt, rt2);
        } else {
            restore_rbx = emitLoadPair(e, m, bank, @intCast(scale), transfer, rt, rt2);
        }
    } else if (transfer == .store) {
        loadRegister(e, .rax, bank, rt, true);
        storeScalar(e, @intCast(scale));
    } else {
        loadScalar(e, @intCast(scale), transfer);
        writeRegister(e, bank, rt, .rax);
    }
    // The interpreter resolves constrained-unpredictable overlap by allowing
    // writeback to win over either load result, including an SP destination.
    if (mode == .pre or mode == .post) {
        e.store(if (rn == 31) sp_offset else registerOffset(rn), .r8, true);
        e.invalidateGuest(rn);
    }
    return .{ .emitted = true, .is_store = transfer == .store, .restore_rbx = restore_rbx };
}

fn emitStoreByteImm(e: *Encoder, offset: usize, value: u8) void {
    e.bytes(&.{ 0x41, 0xc6, 0x84, 0x24 }); // mov byte [r12 + disp32], imm8
    e.dword(@intCast(offset));
    e.byte(value);
}

fn emitCmpByteImm(e: *Encoder, offset: usize, value: u8) void {
    e.bytes(&.{ 0x41, 0x80, 0xbc, 0x24 }); // cmp byte [r12 + disp32], imm8
    e.dword(@intCast(offset));
    e.byte(value);
}

fn emitStoreZeroQword(e: *Encoder, offset: usize) void {
    e.bytes(&.{ 0x49, 0xc7, 0x84, 0x24 }); // mov qword [r12 + disp32], 0
    e.dword(@intCast(offset));
    e.dword(0);
}

fn emitDcZva(e: *Encoder, m: *const Machine, op: *const Op, pc: u64) EmitResult {
    const word = op.word;
    const decoded = branch_sys.decode(word, pc) orelse return .{};
    if (decoded.run != op.run) return .{};
    const rt: u5 = @truncate(word);
    e.readCached(.r9, rt, false, true);
    e.aluImm(4, .r9, @bitCast(@as(i32, -64)), true); // align down to 64-byte block
    if (m.direct_memory) {
        translateDirectSize(e, m, 64);
    } else {
        translate(e, true);
    }
    e.bytes(&.{ 0x66, 0x0f, 0xef, 0xc0 }); // pxor xmm0, xmm0
    inline for (0..4) |i| {
        e.bytes(&.{ 0x66, 0x41, 0x0f, 0x7f, 0x41, @as(u8, i * 16) }); // movdqa [r9 + i*16], xmm0
    }
    return .{ .emitted = true, .is_store = true };
}

fn emitSimdLd1St1(e: *Encoder, m: *const Machine, op: *const Op, pc: u64) EmitResult {
    const word = op.word;
    const opcode = bits.field(word, 12, 4);
    const rpt: u3 = switch (opcode) {
        7 => 1,
        10 => 2,
        6 => 3,
        2 => 4,
        else => return .{}, // interleaved LD2/LD3/LD4/ST2/ST3/ST4
    };
    const decoded = simd_ls.decode(word, pc) orelse return .{};
    if (decoded.run != op.run) return .{};

    const q = bits.field(word, 30, 1) != 0;
    const load = bits.field(word, 22, 1) != 0;
    const post = bits.field(word, 23, 1) != 0;
    const rn: u5 = @truncate(word >> 5);
    const rt: u5 = @truncate(word);
    const rm: u5 = @truncate(word >> 16);
    const reg_bytes: u32 = if (q) 16 else 8;
    const total_bytes: u32 = reg_bytes * rpt;

    e.readCached(.r8, rn, true, true);
    if (!post) e.cacheClean(.r8, rn);
    if (rn == 31) {
        e.bytes(&.{ 0x41, 0xf6, 0xc0, 15 }); // test r8b, 15
        e.fallbackJump(5);
    }
    copy(e, .r9, .r8, true);
    if (post) {
        if (rm == 31) {
            addImmediate(e, .r8, total_bytes);
        } else {
            e.readCached(.rcx, rm, false, true);
            e.rr(0x01, .r8, .rcx, true);
        }
    }
    guardSamePage(e, total_bytes);
    if (m.direct_memory) {
        translateDirectSize(e, m, total_bytes);
    } else {
        translate(e, !load);
    }
    if (q) {
        if (load) {
            for (0..rpt) |i| memoryVectorUnaligned(e, false, @intCast(i));
            for (0..rpt) |i| registerVector(e, true, @intCast(i), rt +% @as(u5, @intCast(i)));
        } else {
            for (0..rpt) |i| registerVector(e, false, @intCast(i), rt +% @as(u5, @intCast(i)));
            for (0..rpt) |i| memoryVectorUnaligned(e, true, @intCast(i));
        }
    } else {
        if (load) {
            // movq xmm{i}, [r9 + i*8] zeroes the upper 64 bits of xmm{i}.
            for (0..rpt) |i| {
                const xmm: u3 = @intCast(i);
                e.bytes(&.{ 0xf3, 0x41, 0x0f, 0x7e, 0x41 | (@as(u8, xmm) << 3), @as(u8, xmm) * 8 });
            }
            for (0..rpt) |i| registerVector(e, true, @intCast(i), rt +% @as(u5, @intCast(i)));
        } else {
            for (0..rpt) |i| registerVector(e, false, @intCast(i), rt +% @as(u5, @intCast(i)));
            // movq [r9 + i*8], xmm{i}
            for (0..rpt) |i| {
                const xmm: u3 = @intCast(i);
                e.bytes(&.{ 0x66, 0x41, 0x0f, 0xd6, 0x41 | (@as(u8, xmm) << 3), @as(u8, xmm) * 8 });
            }
        }
    }
    if (post) {
        e.store(if (rn == 31) sp_offset else registerOffset(rn), .r8, true);
        e.invalidateGuest(rn);
    }
    return .{ .emitted = true, .is_store = !load };
}

fn emitSimdLd1St1Single(e: *Encoder, m: *const Machine, op: *const Op, pc: u64) EmitResult {
    const word = op.word;
    const opcode = bits.field(word, 13, 3);
    // Only single-structure (selem == 1): (opcode & 1) == 0 and R (bit 21) == 0.
    if ((opcode & 1) != 0 or bits.field(word, 21, 1) != 0) return .{};
    const decoded = simd_ls.decode(word, pc) orelse return .{};
    if (decoded.run != op.run) return .{};

    const q = bits.field(word, 30, 1) != 0;
    const load = bits.field(word, 22, 1) != 0;
    const post = bits.field(word, 23, 1) != 0;
    const s = bits.field(word, 12, 1);
    const size_raw: u2 = @truncate(word >> 10);
    const rn: u5 = @truncate(word >> 5);
    const rt: u5 = @truncate(word);
    const rm: u5 = @truncate(word >> 16);

    const index: u4 = (@as(u4, @intFromBool(q)) << 3) | (@as(u4, s) << 2) | size_raw;
    var replicate = false;
    var scale: u2 = size_raw;
    var lane: u4 = 0;
    switch (@as(u2, @truncate(opcode >> 1))) {
        0 => {
            scale = 0;
            lane = index;
        },
        1 => {
            scale = 1;
            lane = index >> 1;
        },
        2 => {
            if (size_raw & 1 != 0) {
                scale = 3;
                lane = @intFromBool(q);
            } else {
                scale = 2;
                lane = index >> 2;
            }
        },
        3 => {
            replicate = true;
            scale = size_raw;
        },
    }
    const elem_bytes: u32 = @as(u32, 1) << scale;

    e.readCached(.r8, rn, true, true);
    if (!post) e.cacheClean(.r8, rn);
    if (rn == 31) {
        e.bytes(&.{ 0x41, 0xf6, 0xc0, 15 }); // test r8b, 15
        e.fallbackJump(5);
    }
    copy(e, .r9, .r8, true);
    if (post) {
        if (rm == 31) {
            addImmediate(e, .r8, elem_bytes);
        } else {
            e.readCached(.rcx, rm, false, true);
            e.rr(0x01, .r8, .rcx, true);
        }
    }
    guardSamePage(e, elem_bytes);
    if (m.direct_memory) {
        translateDirectSize(e, m, elem_bytes);
    } else {
        translate(e, !load);
    }

    const v_base = vectorOffset(rt);
    if (!load) {
        const lane_off = v_base + @as(usize, lane) * elem_bytes;
        switch (scale) {
            0 => { // movzx eax, byte [r12 + disp32]
                e.bytes(&.{ 0x41, 0x0f, 0xb6, 0x84, 0x24 });
                e.dword(@intCast(lane_off));
            },
            1 => { // movzx eax, word [r12 + disp32]
                e.bytes(&.{ 0x41, 0x0f, 0xb7, 0x84, 0x24 });
                e.dword(@intCast(lane_off));
            },
            2 => e.load(.rax, lane_off, false),
            3 => e.load(.rax, lane_off, true),
        }
        storeScalar(e, scale);
    } else if (!replicate) {
        loadScalar(e, scale, .load);
        const lane_off = v_base + @as(usize, lane) * elem_bytes;
        switch (scale) {
            0 => { // mov byte [r12 + disp32], al
                e.bytes(&.{ 0x41, 0x88, 0x84, 0x24 });
                e.dword(@intCast(lane_off));
            },
            1 => { // mov word [r12 + disp32], ax
                e.bytes(&.{ 0x66, 0x41, 0x89, 0x84, 0x24 });
                e.dword(@intCast(lane_off));
            },
            2 => e.store(lane_off, .rax, false),
            3 => e.store(lane_off, .rax, true),
        }
    } else {
        // LD1R: load scalar and replicate across 64 bits (!q, zero upper) or 128 bits (q).
        loadScalar(e, scale, .load);
        switch (scale) {
            0 => {
                e.movImm(.rcx, 0x0101_0101_0101_0101);
                e.bytes(&.{ 0x48, 0x0f, 0xaf, 0xc1 }); // imul rax, rcx
            },
            1 => {
                e.movImm(.rcx, 0x0001_0001_0001_0001);
                e.bytes(&.{ 0x48, 0x0f, 0xaf, 0xc1 }); // imul rax, rcx
            },
            2 => {
                copy(e, .rcx, .rax, true);
                e.shift(4, .rcx, 32, true);
                e.rr(0x09, .rax, .rcx, true);
            },
            3 => {},
        }
        e.store(v_base, .rax, true);
        if (q) {
            e.store(v_base + 8, .rax, true);
        } else {
            emitStoreZeroQword(e, v_base + 8);
        }
    }
    if (post) {
        e.store(if (rn == 31) sp_offset else registerOffset(rn), .r8, true);
        e.invalidateGuest(rn);
    }
    return .{ .emitted = true, .is_store = !load };
}

fn emitExclusive(e: *Encoder, m: *const Machine, op: *const Op, pc: u64) EmitResult {
    const word = op.word;
    const size: u2 = @truncate(word >> 30);
    const pair_access = word & 0x00200000 != 0;
    if (pair_access and size < 2) return .{}; // CASP
    const decoded = isa.decode(word, pc) orelse return .{};
    if (decoded.run != op.run) return .{};

    const load = word & 0x00400000 != 0;
    const total_bytes: u32 = (@as(u32, 1) << size) * (if (pair_access) @as(u32, 2) else 1);
    if (pair_access and size == 3) {
        if (load) {
            if (!vector_atomic and (m.direct_memory or !has_cx16)) return .{};
        } else {
            if (!has_cx16) return .{};
        }
    }

    const rn: u5 = @truncate(word >> 5);
    const rt: u5 = @truncate(word);
    const rt2: u5 = @truncate(word >> 10);
    const rs: u5 = @truncate(word >> 16);
    e.readCached(.r8, rn, true, true);
    e.cacheClean(.r8, rn);
    if (rn == 31) {
        e.bytes(&.{ 0x41, 0xf6, 0xc0, 15 }); // test r8b, 15
        e.fallbackJump(5);
    }
    copy(e, .r9, .r8, true);
    if (total_bytes > 1) {
        e.bytes(&.{ 0x41, 0xf6, 0xc1, @intCast(total_bytes - 1) });
        e.fallbackJump(5);
    }

    if (load) {
        if (m.direct_memory) {
            translateDirectSize(e, m, total_bytes);
        } else {
            translate(e, false);
        }
        var restore_rbx = false;
        if (!pair_access) {
            loadScalar(e, size, .load);
            emitStoreByteImm(e, excl_valid_offset, 1);
            e.store(excl_addr_offset, .r8, true);
            emitStoreByteImm(e, excl_size_offset, @intCast(total_bytes));
            e.store(excl_val_offset, .rax, true);
            emitStoreZeroQword(e, excl_val_offset + 8);
            writeRegister(e, .general, rt, .rax);
        } else if (size == 2) {
            e.bytes(&.{ 0x49, 0x8b, 0x01 }); // mov rax, [r9] (atomic 8-byte load)
            emitStoreByteImm(e, excl_valid_offset, 1);
            e.store(excl_addr_offset, .r8, true);
            emitStoreByteImm(e, excl_size_offset, 8);
            e.store(excl_val_offset, .rax, true);
            emitStoreZeroQword(e, excl_val_offset + 8);
            copy(e, .rdx, .rax, true);
            e.shift(5, .rdx, 32, true);
            copy(e, .rax, .rax, false);
            // Exclusive pair writes Rt first, then Rt2 (Rt2 wins if Rt == Rt2).
            writeRegister(e, .general, rt, .rax);
            writeRegister(e, .general, rt2, .rdx);
        } else {
            if (vector_atomic) {
                e.bytes(&.{ 0x66, 0x41, 0x0f, 0x6f, 0x01 }); // movdqa xmm0, [r9]
                e.bytes(&.{ 0x66, 0x48, 0x0f, 0x7e, 0xc0 }); // movq rax, xmm0
                e.bytes(&.{ 0x66, 0x0f, 0x6d, 0xc0 }); // punpckhqdq xmm0, xmm0
                e.bytes(&.{ 0x66, 0x48, 0x0f, 0x7e, 0xc2 }); // movq rdx, xmm0
            } else {
                e.invalidateHostReg(.rbx);
                restore_rbx = true;
                e.movImm(.rax, 0);
                e.movImm(.rdx, 0);
                e.movImm(.rbx, 0);
                e.movImm(.rcx, 0);
                e.bytes(&.{ 0xf0, 0x49, 0x0f, 0xc7, 0x09 }); // lock cmpxchg16b [r9]
            }
            emitStoreByteImm(e, excl_valid_offset, 1);
            e.store(excl_addr_offset, .r8, true);
            emitStoreByteImm(e, excl_size_offset, 16);
            e.store(excl_val_offset, .rax, true);
            e.store(excl_val_offset + 8, .rdx, true);
            writeRegister(e, .general, rt, .rax);
            writeRegister(e, .general, rt2, .rdx);
        }
        return .{ .emitted = true, .is_store = false, .restore_rbx = restore_rbx };
    }

    // Store-exclusive: check local monitor before touching memory so a failed
    // monitor never faults and TLB misses preserve the monitor for slow path.
    emitCmpByteImm(e, excl_valid_offset, 0);
    const fail_valid = e.jump(4); // jz
    emitCmpByteImm(e, excl_size_offset, @intCast(total_bytes));
    const fail_size = e.jump(5); // jne
    e.bytes(&.{ 0x4d, 0x39, 0x84, 0x24 }); // cmp [r12 + excl_addr], r8
    e.dword(@intCast(excl_addr_offset));
    const fail_addr = e.jump(5); // jne

    if (m.direct_memory) {
        translateDirectSize(e, m, total_bytes);
    } else {
        translate(e, true);
    }
    emitStoreByteImm(e, excl_valid_offset, 0);
    var restore_rbx = false;
    if (!pair_access) {
        e.load(.rax, excl_val_offset, size == 3);
        e.readCached(.rcx, rt, false, size == 3);
        emitLockCmpxchgR9Rcx(e, size);
    } else if (size == 2) {
        e.load(.rax, excl_val_offset, true);
        e.readCached(.rcx, rt, false, false);
        e.readCached(.rdx, rt2, false, false);
        e.shift(4, .rdx, 32, true);
        e.rr(0x09, .rcx, .rdx, true);
        emitLockCmpxchgR9Rcx(e, 3);
    } else {
        e.invalidateHostReg(.rbx);
        restore_rbx = true;
        e.load(.rax, excl_val_offset, true);
        e.load(.rdx, excl_val_offset + 8, true);
        e.readCached(.rbx, rt, false, true);
        e.readCached(.rcx, rt2, false, true);
        e.bytes(&.{ 0xf0, 0x49, 0x0f, 0xc7, 0x09 }); // lock cmpxchg16b [r9]
    }
    e.movImm(.rax, 0);
    e.bytes(&.{ 0x0f, 0x95, 0xc0 }); // setnz al (0 on CAS success, 1 on failure)
    const done = e.jump(null);

    e.patch(fail_valid, e.len);
    e.patch(fail_size, e.len);
    e.patch(fail_addr, e.len);
    emitStoreByteImm(e, excl_valid_offset, 0);
    e.movImm(.rax, 1);

    e.patch(done, e.len);
    writeRegister(e, .general, rs, .rax);
    return .{ .emitted = true, .is_store = true, .restore_rbx = restore_rbx };
}

fn emitZeroExtendRax(e: *Encoder, scale: u2) void {
    switch (scale) {
        0 => e.bytes(&.{ 0x0f, 0xb6, 0xc0 }), // movzx eax, al
        1 => e.bytes(&.{ 0x0f, 0xb7, 0xc0 }), // movzx eax, ax
        2 => e.bytes(&.{ 0x89, 0xc0 }), // mov eax, eax
        3 => {},
    }
}

fn emitLockCmpxchgR9Rcx(e: *Encoder, scale: u2) void {
    switch (scale) {
        0 => e.bytes(&.{ 0xf0, 0x41, 0x0f, 0xb0, 0x09 }), // lock cmpxchg byte [r9], cl
        1 => e.bytes(&.{ 0xf0, 0x66, 0x41, 0x0f, 0xb1, 0x09 }), // lock cmpxchg word [r9], cx
        2 => e.bytes(&.{ 0xf0, 0x41, 0x0f, 0xb1, 0x09 }), // lock cmpxchg dword [r9], ecx
        3 => e.bytes(&.{ 0xf0, 0x49, 0x0f, 0xb1, 0x09 }), // lock cmpxchg qword [r9], rcx
    }
}

fn emitCas(e: *Encoder, m: *const Machine, op: *const Op, pc: u64) EmitResult {
    const word = op.word;
    const decoded = isa.decode(word, pc) orelse return .{};
    if (decoded.run != op.run) return .{};
    const scale: u2 = @truncate(word >> 30);
    const rn: u5 = @truncate(word >> 5);
    const rs: u5 = @truncate(word >> 16);
    const rt: u5 = @truncate(word);
    e.readCached(.r9, rn, true, true);
    e.cacheClean(.r9, rn);
    if (rn == 31) {
        e.bytes(&.{ 0x41, 0xf6, 0xc1, 15 }); // test r9b, 15
        e.fallbackJump(5);
    }
    const element_bytes: u32 = @as(u32, 1) << scale;
    if (element_bytes > 1) {
        e.bytes(&.{ 0x41, 0xf6, 0xc1, @intCast(element_bytes - 1) });
        e.fallbackJump(5);
    }
    if (m.direct_memory) translateDirect(e, m) else translate(e, true);
    e.readCached(.rax, rs, false, scale == 3);
    e.readCached(.rcx, rt, false, scale == 3);
    emitLockCmpxchgR9Rcx(e, scale);
    emitZeroExtendRax(e, scale);
    if (rs != 31) {
        e.store(registerOffset(rs), .rax, true);
        e.invalidateGuest(rs);
    }
    return .{ .emitted = true, .is_store = true };
}

fn emitAtomic(e: *Encoder, m: *const Machine, op: *const Op, pc: u64) EmitResult {
    const word = op.word;
    const operation: u4 = @truncate(word >> 12);
    // Support LDADD (0), LDCLR (1), LDEOR (2), LDSET (3), SWP (8).
    if (operation > 3 and operation != 8) return .{};
    const decoded = isa.decode(word, pc) orelse return .{};
    if (decoded.run != op.run) return .{};
    const scale: u2 = @truncate(word >> 30);
    const rn: u5 = @truncate(word >> 5);
    const rs: u5 = @truncate(word >> 16);
    const rt: u5 = @truncate(word);
    e.readCached(.r9, rn, true, true);
    e.cacheClean(.r9, rn);
    if (rn == 31) {
        e.bytes(&.{ 0x41, 0xf6, 0xc1, 15 }); // test r9b, 15
        e.fallbackJump(5);
    }
    const element_bytes: u32 = @as(u32, 1) << scale;
    if (element_bytes > 1) {
        e.bytes(&.{ 0x41, 0xf6, 0xc1, @intCast(element_bytes - 1) });
        e.fallbackJump(5);
    }
    if (m.direct_memory) translateDirect(e, m) else translate(e, true);
    if (operation == 0) {
        e.readCached(.rax, rs, false, scale == 3);
        switch (scale) {
            0 => e.bytes(&.{ 0xf0, 0x41, 0x0f, 0xc0, 0x01 }), // lock xadd byte [r9], al
            1 => e.bytes(&.{ 0xf0, 0x66, 0x41, 0x0f, 0xc1, 0x01 }), // lock xadd word [r9], ax
            2 => e.bytes(&.{ 0xf0, 0x41, 0x0f, 0xc1, 0x01 }), // lock xadd dword [r9], eax
            3 => e.bytes(&.{ 0xf0, 0x49, 0x0f, 0xc1, 0x01 }), // lock xadd qword [r9], rax
        }
    } else if (operation == 8) {
        e.readCached(.rax, rs, false, scale == 3);
        switch (scale) {
            0 => e.bytes(&.{ 0x41, 0x86, 0x01 }), // xchg byte [r9], al
            1 => e.bytes(&.{ 0x66, 0x41, 0x87, 0x01 }), // xchg word [r9], ax
            2 => e.bytes(&.{ 0x41, 0x87, 0x01 }), // xchg dword [r9], eax
            3 => e.bytes(&.{ 0x49, 0x87, 0x01 }), // xchg qword [r9], rax
        }
    } else {
        e.readCached(.rdx, rs, false, scale == 3);
        if (operation == 1) {
            if (scale == 3) e.byte(0x48);
            e.bytes(&.{ 0xf7, 0xd2 }); // not rdx/edx
        }
        loadScalar(e, scale, .load);
        const retry = e.len;
        copy(e, .rcx, .rax, scale == 3);
        const alu_op: u8 = switch (operation) {
            1 => 0x21, // and
            2 => 0x31, // xor
            3 => 0x09, // or
            else => unreachable,
        };
        e.rr(alu_op, .rcx, .rdx, scale == 3);
        emitLockCmpxchgR9Rcx(e, scale);
        const failed = e.jump(5);
        e.patch(failed, retry);
    }
    emitZeroExtendRax(e, scale);
    if (rt != 31) {
        e.store(registerOffset(rt), .rax, true);
        e.invalidateGuest(rt);
    }
    return .{ .emitted = true, .is_store = true };
}

fn registerOffset(reg: u5) usize {
    return regs_offset + @offsetOf(Registers, "x") + @as(usize, reg) * @sizeOf(u64);
}

fn copy(e: *Encoder, dst: Reg, src: Reg, wide: bool) void {
    e.rr(0x89, dst, src, wide);
}

fn vectorOffset(reg: u5) usize {
    return regs_offset + @offsetOf(Registers, "v") + @as(usize, reg) * @sizeOf(u128);
}

fn loadRegister(e: *Encoder, dst: Reg, bank: Bank, reg: u5, wide: bool) void {
    switch (bank) {
        .general => e.readCached(dst, reg, false, wide),
        .vector => e.load(dst, vectorOffset(reg), wide),
    }
}

/// Writes a zero-extended transferred value. SIMD&FP loads clear the rest of
/// the vector register: mov qword [r12 + disp32], 0 for its upper half.
fn writeRegister(e: *Encoder, bank: Bank, reg: u5, src: Reg) void {
    switch (bank) {
        .general => if (reg != 31) {
            e.store(registerOffset(reg), src, true);
            e.invalidateGuest(reg);
        },
        .vector => {
            e.store(vectorOffset(reg), src, true);
            e.bytes(&.{ 0x49, 0xc7, 0x84, 0x24 });
            e.dword(@intCast(vectorOffset(reg) + 8));
            e.dword(0);
        },
    }
}

/// Pair results in RAX (Rt) and RDX (Rt2). Constrained-unpredictable Rt ==
/// Rt2 keeps the first value for GPR pairs and the second for SIMD pairs.
fn writePair(e: *Encoder, bank: Bank, rt: u5, rt2: u5) void {
    if (bank == .vector) {
        writeRegister(e, bank, rt, .rax);
        writeRegister(e, bank, rt2, .rdx);
    } else {
        writeRegister(e, bank, rt2, .rdx);
        writeRegister(e, bank, rt, .rax);
    }
}

/// movdqa xmm{xmm}, [r9 + 16*xmm] or the reverse store. The address guards
/// guarantee 16-byte alignment, so each is one single-copy-atomic transfer.
fn memoryVector(e: *Encoder, store: bool, xmm: u3) void {
    e.bytes(&.{ 0x66, 0x41, 0x0f, if (store) @as(u8, 0x7f) else 0x6f, 0x41 | (@as(u8, xmm) << 3), @as(u8, xmm) * 16 });
}

/// movdqu xmm{xmm}, [r9 + 16*xmm] or the reverse store for unaligned Q / LD1 / ST1.
fn memoryVectorUnaligned(e: *Encoder, store: bool, xmm: u3) void {
    e.bytes(&.{ 0xf3, 0x41, 0x0f, if (store) @as(u8, 0x7f) else 0x6f, 0x41 | (@as(u8, xmm) << 3), @as(u8, xmm) * 16 });
}

/// movdqu between xmm{xmm} and V[reg] at [r12 + disp32].
fn registerVector(e: *Encoder, comptime store: bool, xmm: u3, reg: u5) void {
    e.bytes(&.{ 0xf3, 0x41, 0x0f, if (store) 0x7f else 0x6f, 0x84 | (@as(u8, xmm) << 3), 0x24 });
    e.dword(@intCast(vectorOffset(reg)));
}

fn addImmediate(e: *Encoder, dst: Reg, value: u64) void {
    if (value == 0) return;
    // All accepted single/pair displacements fit a signed 32-bit immediate.
    e.aluImm(0, dst, @truncate(value), true);
}

fn guardSamePage(e: *Encoder, total_bytes: u32) void {
    if (total_bytes <= 1) return;
    copy(e, .rax, .r9, false);
    e.aluImm(4, .rax, @intCast(memory.page_size - 1), false);
    e.aluImm(7, .rax, @intCast(memory.page_size - total_bytes), false);
    e.fallbackJump(7); // ja fallback
}

// Direct linear host-VA translation: strip TBI0 top byte, verify
// guest_lo <= r9 and r9 + total_bytes <= guest_hi, and add direct_base when non-zero.
fn translateDirectSize(e: *Encoder, m: *const Machine, total_bytes: u32) void {
    // Strip top byte [63:56]; upper-region addresses (bit 55 set) stay >= 0x0080_0000_0000_0000
    // and fail the upper bound check below.
    e.shift(4, .r9, 8, true); // shl r9, 8
    e.shift(5, .r9, 8, true); // shr r9, 8
    // Compute (r9 - guest_lo) < (guest_hi - guest_lo - (total_bytes - 1)) unsigned.
    copy(e, .rax, .r9, true);
    e.movImm(.rcx, m.guest_lo);
    e.rr(0x29, .rax, .rcx, true); // sub rax, rcx
    const span = m.guest_hi -| m.guest_lo;
    if (span < total_bytes) {
        e.fallback();
        return;
    }
    e.movImm(.rcx, span - (total_bytes - 1));
    e.rr(0x39, .rax, .rcx, true); // cmp rax, rcx
    e.fallbackJump(3); // jae fallback
    if (m.direct_base != 0) {
        e.load(.rcx, @offsetOf(Machine, "direct_base"), true);
        e.rr(0x01, .r9, .rcx, true); // add r9, rcx
    }
}

fn translateDirect(e: *Encoder, m: *const Machine) void {
    translateDirectSize(e, m, 1);
}

// R9 enters with the guest address and leaves with the host pointer. R8 is
// reserved for writeback. The only exits are guards before any guest writes.
fn translate(e: *Encoder, writing: bool) void {
    // Cached mappings are confined to the 39-bit address space. Clearing the
    // tag cannot make an upper-region address (bit 55 set) hit such a page;
    // the ordinary handler then checks TBI and faults using the original VA.
    e.shift(4, .r9, 8, true);
    e.shift(5, .r9, 8, true);
    copy(e, .rax, .r9, true);
    e.shift(5, .rax, memory.page_shift, true);
    copy(e, .rcx, .rax, true);
    e.aluImm(4, .rcx, tlb_slots - 1, true);
    // sizeof(TlbEntry) is a power of two, derived rather than duplicated.
    e.shift(4, .rcx, @intCast(@ctz(@as(usize, @sizeOf(TlbEntry)))), true);
    const set_offset = @offsetOf(Machine, "memory") + @offsetOf(memory.AddressSpace, "tlb") +
        @as(usize, if (writing) @intFromEnum(memory.Access.write) else @intFromEnum(memory.Access.read)) * @sizeOf(TlbSet);
    indexedLoad(e, set_offset + @offsetOf(TlbEntry, "page"));
    e.rr(0x39, .rdx, .rax, true);
    e.fallbackJump(5);
    indexedLoad(e, set_offset + @offsetOf(TlbEntry, "addend"));
    e.rr(0x01, .r9, .rdx, true);
}

// mov rdx, [r12 + rcx + disp32]
fn indexedLoad(e: *Encoder, offset: usize) void {
    e.bytes(&.{ 0x49, 0x8b, 0x94, 0x0c });
    e.dword(@intCast(offset));
}

fn loadScalar(e: *Encoder, scale: u2, transfer: Transfer) void {
    const signed = transfer == .sign_x or transfer == .sign_w;
    const rex: u8 = if (transfer == .sign_x or scale == 3) 0x49 else 0x41;
    e.byte(rex);
    switch (scale) {
        0, 1 => e.bytes(&.{ 0x0f, if (scale == 0) @as(u8, if (signed) 0xbe else 0xb6) else @as(u8, if (signed) 0xbf else 0xb7), 0x01 }),
        2 => e.bytes(&.{ if (signed) @as(u8, 0x63) else 0x8b, 0x01 }),
        3 => e.bytes(&.{ 0x8b, 0x01 }),
    }
}

fn storeScalar(e: *Encoder, scale: u2) void {
    if (scale == 1) e.byte(0x66);
    e.byte(if (scale == 3) 0x49 else 0x41);
    e.bytes(&.{ if (scale == 0) @as(u8, 0x88) else 0x89, 0x01 });
}

/// X-register pairs reach the native path only 16-byte aligned. Intel SDM
/// Vol. 3A 9.1.1: processors enumerating AVX perform 16-byte-aligned (V)MOVDQA
/// accesses atomically, so the LSE2 single-copy-atomic pair needs no CMPXCHG16B.
const vector_atomic = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .avx);

// LOCK CMPXCHG16B [r10]. RBX is borrowed only after the last fallback guard,
// and restored before any architectural register write or instruction exit.
fn compareExchangePair(e: *Encoder) void {
    e.bytes(&.{ 0xf0, 0x49, 0x0f, 0xc7, 0x0a });
}

fn emitLoadPair(e: *Encoder, m: *const Machine, bank: Bank, scale: u2, transfer: Transfer, rt: u5, rt2: u5) bool {
    if (scale == 3) {
        if (vector_atomic) {
            e.bytes(&.{ 0x41, 0xf6, 0xc1, 15 }); // test r9b, 15
            const unaligned = e.jump(5); // jnz
            // 16B-aligned: atomic single-copy MOVDQA.
            e.bytes(&.{ 0x66, 0x41, 0x0f, 0x6f, 0x01 }); // movdqa xmm0, [r9]
            if (bank == .general and rt < 30 and rt2 == rt + 1) {
                e.bytes(&.{ 0xf3, 0x41, 0x0f, 0x7f, 0x84, 0x24 });
                e.dword(@intCast(registerOffset(rt)));
                e.invalidateGuest(rt);
                e.invalidateGuest(rt2);
            } else {
                e.bytes(&.{ 0x66, 0x48, 0x0f, 0x7e, 0xc0 }); // movq rax, xmm0
                e.bytes(&.{ 0x66, 0x0f, 0x6d, 0xc0 }); // punpckhqdq xmm0, xmm0
                e.bytes(&.{ 0x66, 0x48, 0x0f, 0x7e, 0xc2 }); // movq rdx, xmm0
                writePair(e, bank, rt, rt2);
            }
            const done = e.jump(null);
            e.patch(unaligned, e.len);
            // Non-16B-aligned (e.g. 8B-aligned): two consecutive 8-byte loads.
            e.bytes(&.{ 0x49, 0x8b, 0x01 }); // mov rax, [r9]
            e.bytes(&.{ 0x49, 0x8b, 0x51, 0x08 }); // mov rdx, [r9 + 8]
            writePair(e, bank, rt, rt2);
            e.patch(done, e.len);
            return false;
        }
        if (m.direct_memory or !has_cx16) {
            // Cannot execute CMPXCHG16B on read-only pages; fall back only when 16B-aligned.
            e.bytes(&.{ 0x41, 0xf6, 0xc1, 15 }); // test r9b, 15
            e.fallbackJump(4); // jz fallback
            e.bytes(&.{ 0x49, 0x8b, 0x01 }); // mov rax, [r9]
            e.bytes(&.{ 0x49, 0x8b, 0x51, 0x08 }); // mov rdx, [r9 + 8]
            writePair(e, bank, rt, rt2);
            return false;
        }
        e.invalidateHostReg(.rbx);
        e.bytes(&.{ 0x41, 0xf6, 0xc1, 15 }); // test r9b, 15
        const unaligned = e.jump(5);
        copy(e, .r10, .r9, true);
        e.movImm(.rax, 0);
        e.movImm(.rdx, 0);
        e.movImm(.rbx, 0);
        e.movImm(.rcx, 0);
        compareExchangePair(e);
        const done = e.jump(null);
        e.patch(unaligned, e.len);
        e.bytes(&.{ 0x49, 0x8b, 0x01 }); // mov rax, [r9]
        e.bytes(&.{ 0x49, 0x8b, 0x51, 0x08 }); // mov rdx, [r9 + 8]
        e.patch(done, e.len);
        writePair(e, bank, rt, rt2);
        return true;
    }

    // scale == 2 (W/S pairs, 8 bytes total):
    // - r9 & 7 == 0 (offsets 0, 8): naturally aligned 64-bit atomic load.
    // - r9 & 15 > 8 (e.g. offset 12): crosses 16B granule -> two 32-bit loads.
    // - 1 <= r9 & 15 <= 7 (e.g. offset 4): inside 16B granule -> MOVDQA or CMPXCHG16B.
    const use_cmpxchg = !vector_atomic and !m.direct_memory and has_cx16;
    if (use_cmpxchg) e.invalidateHostReg(.rbx);

    e.bytes(&.{ 0x41, 0xf6, 0xc1, 7 }); // test r9b, 7
    const not_aligned8 = e.jump(5); // jnz
    e.bytes(&.{ 0x49, 0x8b, 0x01 }); // mov rax, [r9]
    extractWordPairFromRax(e, transfer);
    const done_aligned8 = e.jump(null);

    e.patch(not_aligned8, e.len);
    copy(e, .rcx, .r9, false);
    e.aluImm(4, .rcx, 15, false); // ecx = r9 & 15
    e.aluImm(7, .rcx, 8, false); // cmp ecx, 8
    const inside_granule = e.jump(6); // jbe (1..7)

    // Crosses 16B granule (offsets 9..15): two 32-bit loads.
    if (transfer == .sign_x) {
        e.bytes(&.{ 0x49, 0x63, 0x01 }); // movsxd rax, dword [r9]
        e.bytes(&.{ 0x49, 0x63, 0x51, 0x04 }); // movsxd rdx, dword [r9 + 4]
    } else {
        e.bytes(&.{ 0x41, 0x8b, 0x01 }); // mov eax, [r9]
        e.bytes(&.{ 0x41, 0x8b, 0x51, 0x04 }); // mov edx, [r9 + 4]
    }
    const done_cross = e.jump(null);

    e.patch(inside_granule, e.len);
    if (vector_atomic) {
        copy(e, .r10, .r9, true);
        e.aluImm(4, .r10, 0xfffffff0, true);
        e.bytes(&.{ 0x66, 0x41, 0x0f, 0x6f, 0x02 }); // movdqa xmm0, [r10]
        e.bytes(&.{ 0x66, 0x48, 0x0f, 0x7e, 0xc0 }); // movq rax, xmm0
        e.bytes(&.{ 0x66, 0x0f, 0x6d, 0xc0 }); // punpckhqdq xmm0, xmm0
        e.bytes(&.{ 0x66, 0x48, 0x0f, 0x7e, 0xc2 }); // movq rdx, xmm0
        e.shift(4, .rcx, 3, false); // cl = (r9 & 15) * 8
        e.bytes(&.{ 0x48, 0x0f, 0xad, 0xd0 }); // shrd rax, rdx, cl
        extractWordPairFromRax(e, transfer);
    } else if (use_cmpxchg) {
        copy(e, .r10, .r9, true);
        e.aluImm(4, .r10, 0xfffffff0, true);
        e.movImm(.rax, 0);
        e.movImm(.rdx, 0);
        e.movImm(.rbx, 0);
        e.movImm(.rcx, 0);
        compareExchangePair(e);
        copy(e, .rcx, .r9, false);
        e.aluImm(4, .rcx, 15, false);
        e.shift(4, .rcx, 3, false);
        e.bytes(&.{ 0x48, 0x0f, 0xad, 0xd0 }); // shrd rax, rdx, cl
        extractWordPairFromRax(e, transfer);
    } else {
        e.fallback();
    }

    e.patch(done_aligned8, e.len);
    e.patch(done_cross, e.len);
    writePair(e, bank, rt, rt2);
    return use_cmpxchg;
}

fn extractWordPairFromRax(e: *Encoder, transfer: Transfer) void {
    copy(e, .rdx, .rax, true);
    e.shift(5, .rdx, 32, true);
    if (transfer == .sign_x) {
        e.bytes(&.{ 0x48, 0x63, 0xc0, 0x48, 0x63, 0xd2 }); // movsxd rax, eax; movsxd rdx, edx
    } else {
        copy(e, .rax, .rax, false);
    }
}

fn emitStorePair(e: *Encoder, bank: Bank, scale: u2, rt: u5, rt2: u5) bool {
    if (scale == 3) {
        if (vector_atomic) {
            e.bytes(&.{ 0x41, 0xf6, 0xc1, 15 }); // test r9b, 15
            const unaligned = e.jump(5);
            if (bank == .general and rt < 30 and rt2 == rt + 1) {
                e.bytes(&.{ 0xf3, 0x41, 0x0f, 0x6f, 0x84, 0x24 }); // movdqu xmm0, [r12 + pair]
                e.dword(@intCast(registerOffset(rt)));
            } else {
                loadRegister(e, .rax, bank, rt, true);
                loadRegister(e, .rdx, bank, rt2, true);
                e.bytes(&.{ 0x66, 0x48, 0x0f, 0x6e, 0xc0 }); // movq xmm0, rax
                e.bytes(&.{ 0x66, 0x48, 0x0f, 0x6e, 0xca }); // movq xmm1, rdx
                e.bytes(&.{ 0x66, 0x0f, 0x6c, 0xc1 }); // punpcklqdq xmm0, xmm1
            }
            e.bytes(&.{ 0x66, 0x41, 0x0f, 0x7f, 0x01 }); // movdqa [r9], xmm0
            const done = e.jump(null);
            e.patch(unaligned, e.len);
            loadRegister(e, .rax, bank, rt, true);
            loadRegister(e, .rdx, bank, rt2, true);
            e.bytes(&.{ 0x49, 0x89, 0x01 }); // mov [r9], rax
            e.bytes(&.{ 0x49, 0x89, 0x51, 0x08 }); // mov [r9 + 8], rdx
            e.patch(done, e.len);
            return false;
        }
        if (!has_cx16) {
            e.bytes(&.{ 0x41, 0xf6, 0xc1, 15 }); // test r9b, 15
            e.fallbackJump(4); // jz fallback
            loadRegister(e, .rax, bank, rt, true);
            loadRegister(e, .rdx, bank, rt2, true);
            e.bytes(&.{ 0x49, 0x89, 0x01 }); // mov [r9], rax
            e.bytes(&.{ 0x49, 0x89, 0x51, 0x08 }); // mov [r9 + 8], rdx
            return false;
        }
        e.invalidateHostReg(.rbx);
        e.bytes(&.{ 0x41, 0xf6, 0xc1, 15 }); // test r9b, 15
        const unaligned = e.jump(5);
        copy(e, .r10, .r9, true);
        e.movImm(.rax, 0);
        e.movImm(.rdx, 0);
        loadRegister(e, .rbx, bank, rt, true);
        loadRegister(e, .rcx, bank, rt2, true);
        const retry = e.len;
        compareExchangePair(e);
        const failed = e.jump(5);
        e.patch(failed, retry);
        const done = e.jump(null);
        e.patch(unaligned, e.len);
        loadRegister(e, .rax, bank, rt, true);
        loadRegister(e, .rdx, bank, rt2, true);
        e.bytes(&.{ 0x49, 0x89, 0x01 }); // mov [r9], rax
        e.bytes(&.{ 0x49, 0x89, 0x51, 0x08 }); // mov [r9 + 8], rdx
        e.patch(done, e.len);
        return true;
    }

    // scale == 2 (W/S pairs, 8 bytes total):
    // - r9 & 7 == 0 (offsets 0, 8): naturally aligned 64-bit atomic store.
    // - r9 & 15 > 8 (e.g. offset 12): crosses 16B granule -> two 32-bit stores.
    // - r9 & 15 == 4: inside 16B granule -> CMPXCHG16B.
    if (has_cx16) e.invalidateHostReg(.rbx);

    e.bytes(&.{ 0x41, 0xf6, 0xc1, 7 }); // test r9b, 7
    const not_aligned8 = e.jump(5); // jnz
    loadRegister(e, .rax, bank, rt, false);
    loadRegister(e, .rdx, bank, rt2, false);
    e.shift(4, .rdx, 32, true);
    e.rr(0x09, .rax, .rdx, true);
    e.bytes(&.{ 0x49, 0x89, 0x01 }); // mov [r9], rax
    const done_aligned8 = e.jump(null);

    e.patch(not_aligned8, e.len);
    copy(e, .rcx, .r9, false);
    e.aluImm(4, .rcx, 15, false);
    e.aluImm(7, .rcx, 8, false);
    const inside_granule = e.jump(6); // jbe (1..7)

    // Crosses 16B granule (offsets 9..15): two 32-bit stores.
    loadRegister(e, .rax, bank, rt, false);
    loadRegister(e, .rdx, bank, rt2, false);
    e.bytes(&.{ 0x41, 0x89, 0x01 }); // mov [r9], eax
    e.bytes(&.{ 0x41, 0x89, 0x51, 0x04 }); // mov [r9 + 4], edx
    const done_cross = e.jump(null);

    e.patch(inside_granule, e.len);
    if (has_cx16) {
        e.aluImm(7, .rcx, 4, false);
        e.fallbackJump(5); // jne fallback (unaligned inside 16B granule; rbx untouched)
        copy(e, .r10, .r9, true);
        e.aluImm(4, .r10, 0xfffffff0, true);
        e.movImm(.rax, 0);
        e.movImm(.rdx, 0);
        storeWordPairAt(e, 4, bank, rt, rt2);
    } else {
        e.fallback();
    }

    e.patch(done_aligned8, e.len);
    e.patch(done_cross, e.len);
    return has_cx16;
}

fn storeWordPairAt(e: *Encoder, comptime position: u4, bank: Bank, rt: u5, rt2: u5) void {
    const retry = e.len;
    if (position == 0) {
        loadRegister(e, .rbx, bank, rt, false);
        loadRegister(e, .rcx, bank, rt2, false);
        e.shift(4, .rcx, 32, true);
        e.rr(0x09, .rbx, .rcx, true);
        copy(e, .rcx, .rdx, true);
    } else if (position == 8) {
        loadRegister(e, .rcx, bank, rt, false);
        loadRegister(e, .r9, bank, rt2, false);
        e.shift(4, .r9, 32, true);
        e.rr(0x09, .rcx, .r9, true);
        copy(e, .rbx, .rax, true);
    } else {
        loadRegister(e, .rbx, bank, rt, false);
        e.shift(4, .rbx, 32, true);
        copy(e, .r9, .rax, false);
        e.rr(0x09, .rbx, .r9, true);
        loadRegister(e, .rcx, bank, rt2, false);
        copy(e, .r9, .rdx, true);
        e.shift(5, .r9, 32, true);
        e.shift(4, .r9, 32, true);
        e.rr(0x09, .rcx, .r9, true);
    }
    compareExchangePair(e);
    const failed = e.jump(5);
    e.patch(failed, retry);
}
