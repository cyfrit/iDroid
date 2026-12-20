//! op0 x111: scalar floating point and Advanced SIMD. Each family module
//! claims only its own encodings and returns null for the rest, so the order
//! below does not change results; decoding is cached per instruction.
const Op = @import("../dispatch.zig").Op;

const families = .{
    @import("simd_transfer.zig"),
    @import("fp_scalar.zig"),
    @import("simd_integer.zig"),
    @import("simd_float.zig"),
    @import("simd_crypto.zig"),
};

pub fn decode(word: u32, address: u64) ?Op {
    inline for (families) |family| if (family.decode(word, address)) |op| return op;
    return null;
}
