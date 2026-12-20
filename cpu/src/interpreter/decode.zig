//! Top-level A64 decode: routes a word to its encoding group by op0
//! (bits 28:25). Each group module returns null for encodings it does not
//! allocate, which execute as undefined instructions.
const dispatch = @import("dispatch.zig");
const Machine = @import("machine.zig").Machine;
const Op = dispatch.Op;

const data_immediate = @import("isa/data_immediate.zig");
const data_register = @import("isa/data_register.zig");
const branch_system = @import("isa/branch_system.zig");
const load_store = @import("isa/load_store.zig");
const simd_load_store = @import("isa/simd_load_store.zig");
const simd_fp = @import("isa/simd_fp.zig");
const pointer_auth = @import("isa/pointer_auth.zig");

pub fn decode(word: u32, address: u64) Op {
    // Pointer-authentication encodings span the data-processing, branch,
    // hint and load groups; one module owns all of them.
    if (pointer_auth.decode(word, address)) |op| return op;
    const decoded = switch (@as(u4, @truncate(word >> 25))) {
        0b1000, 0b1001 => data_immediate.decode(word, address),
        0b1010, 0b1011 => branch_system.decode(word, address),
        0b0101, 0b1101 => data_register.decode(word, address),
        0b0111, 0b1111 => simd_fp.decode(word, address),
        0b0100, 0b0110, 0b1100, 0b1110 => if (isStructureAccess(word))
            simd_load_store.decode(word, address)
        else
            load_store.decode(word, address),
        // Reserved (UDF), SME, SVE and unallocated space.
        else => null,
    };
    return decoded orelse .{ .run = undefinedInstruction, .word = word };
}

/// Advanced SIMD load/store multiple or single structures: bit 31 is 0 and
/// bits 29:24 are 0b001100 or 0b001101.
fn isStructureAccess(word: u32) bool {
    return word >> 31 == 0 and (word >> 24) & 0x3e == 0x0c;
}

pub fn undefinedInstruction(m: *Machine, op: *const Op, _: u64) error{Stop}!u64 {
    return m.raise(.{ .undefined_instruction = op.word });
}
