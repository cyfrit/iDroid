//! First-translation analysis. Faultable instructions and call-outs observe the
//! complete register file, so they bound allocation and flag elimination, while
//! `next_use` propagates across loads/stores so clean cached registers survive.
const machine = @import("../machine.zig");
const dispatch = @import("../dispatch.zig");
const decode = @import("../decode.zig").decode;
const memory = @import("../memory.zig");
const alu = @import("alu.zig");
const loads = @import("load_store.zig");
const branch = @import("branch.zig");

pub const max_instructions = 64;
pub const Entry = struct {
    pc: u64,
    op: dispatch.Op,
    class: ?alu.Class,
    effect: alu.Effects,
    folded: bool,
    live_after: u32 = 0xffffffff,
    flags_after: u4 = 15,
    next_use: [32]u8 = @splat(255),
};
pub const Block = struct {
    entries: [max_instructions]Entry = undefined,
    count: usize = 0,
    end: u64,
    control: bool = false,
};
pub fn analyze(m: *machine.Machine, page: *dispatch.CodePage, start: u64) machine.Stop!Block {
    return analyzeBase(m, page.base, start);
}

pub fn analyzeBase(m: *machine.Machine, page_base: u64, start: u64) machine.Stop!Block {
    var block: Block = .{ .end = start };
    while (block.count < max_instructions) {
        const pc = block.end;
        const op = decode(try m.fetch(pc), pc);
        const folded = op.word & 0xfc000000 == 0x14000000 and op.imm > pc and
            op.imm & ~@as(u64, memory.page_size - 1) == page_base and block.count + 1 < max_instructions;
        const class = if (folded) null else alu.classify(m, &op, pc);
        block.entries[block.count] = .{ .pc = pc, .op = op, .class = class, .effect = if (class) |c| alu.effects(c, op.word) else .{}, .folded = folded };
        block.count += 1;
        block.end = if (folded) op.imm else pc +% 4;
        if (folded) continue;
        // System/PAC no-ops, XPAC, MRS TPIDR, and barriers classified in `alu`
        // fall through to pc + 4 and do not terminate the basic block.
        // DC ZVA is lowered as a memory store in `load_store` and also falls through.
        const is_dc_zva = op.word & 0xffffffe0 == 0xd50b7420;
        block.control = (class == null) and !is_dc_zva and ((op.word >> 25) & 0xe == 0xa);
        if (block.control or block.end % memory.page_size == 0) break;
    }
    var live: u32 = 0xffffffff;
    var flags: u4 = 15;
    var next: [32]u8 = @splat(255);
    var i = block.count;
    while (i != 0) {
        i -= 1;
        const entry = &block.entries[i];
        entry.live_after = live;
        entry.flags_after = flags;
        entry.next_use = next;
        if (entry.folded) continue;
        if (entry.class != null) {
            const effect = entry.effect;
            live = (live & ~effect.writes) | effect.reads;
            flags = (if (effect.flags_write) @as(u4, 0) else flags) | effect.flags_read;
            var written = effect.writes;
            while (written != 0) : (written &= written - 1) next[@ctz(written)] = 255;
            var read = effect.reads;
            while (read != 0) : (read &= read - 1) next[@ctz(read)] = @intCast(i);
        } else {
            // Faultable instructions and call-outs observe full architectural state.
            live = 0xffffffff;
            flags = 15;
            if (loads.usedRegs(entry.op.word)) |use| {
                var written = use.writes;
                while (written != 0) : (written &= written - 1) next[@ctz(written)] = 255;
                var read = use.reads;
                while (read != 0) : (read &= read - 1) next[@ctz(read)] = @intCast(i);
            } else {
                const br_reads = branch.readMask(entry.op.word);
                next = @splat(255);
                var read = br_reads;
                while (read != 0) : (read &= read - 1) next[@ctz(read)] = @intCast(i);
            }
        }
    }
    return block;
}
