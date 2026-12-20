//! Advanced SIMD floating-point families. Each decoder rejects reserved forms.
const Op = @import("../dispatch.zig").Op;
const families = .{
    @import("simd_float/same.zig"),
    @import("simd_float/misc.zig"),
    @import("simd_float/extra.zig"),
};

/// Decodes the implemented Apple EL0 Advanced SIMD floating-point encodings.
pub fn decode(word: u32, address: u64) ?Op {
    inline for (families) |family| if (family.decode(word, address)) |op| return op;
    return null;
}
