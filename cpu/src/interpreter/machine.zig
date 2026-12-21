//! Architectural state of one interpreted A64 hardware thread and the
//! register-access conventions every instruction handler uses.
const std = @import("std");
const memory = @import("memory.zig");
const dispatch = @import("dispatch.zig");
const direct_mem = @import("../direct_mem.zig");
const counter = @import("../host/counter.zig");

/// A pointer-authentication key; `lo` holds bits 63:0, `hi` bits 127:64.
pub const Key = extern struct { lo: u64 = 0, hi: u64 = 0 };

pub const Keys = extern struct {
    ia: Key = .{},
    ib: Key = .{},
    da: Key = .{},
    db: Key = .{},
    ga: Key = .{},
};

/// Everything guest code can observe. Saved and restored as one value; it is
/// also the engine's `Context` type.
/// The prefix (offsets 0x000..0x36F) matches `tools/idroid-aot/aot_format.h`
/// `AotState` byte-for-byte for ZERO-COPY LLVM-18 AOT execution!
pub const Registers = extern struct {
    x: [31]u64 align(16) = @splat(0),
    sp: u64 = 0,
    pc: u64 = 0,
    /// PSTATE.{N,Z,C,V} in bits 31:28; all other bits are zero.
    nzcv: u32 = 0,
    aot_budget: i32 = 0,
    v: [32]u128 align(16) = @splat(0),
    tpidr_el0: u64 = 0,
    tpidrro_el0: u64 = 0,
    // Runtime PIC callbacks & AOT table pointers (populated lazily once per Machine)
    aot_fn_call_fallback: u64 = 0,
    aot_fn_step_one: u64 = 0,
    aot_fn_hle_dispatch: u64 = 0,
    aot_machine_ptr: u64 = 0,
    aot_hash_ptr: u64 = 0,
    aot_hash_mask: u64 = 0,
    aot_code_base: u64 = 0,
    aot_hash_shift: u32 = 0,
    aot_pku_jit_pkru: u32 = 0,
    aot_stats_calls: u64 = 0,
    aot_l1_ptr: u64 = 0,
    fpcr: u32 = 0,
    fpsr: u32 = 0,
    keys: Keys = .{},
    /// PSTATE.PACM enables the second modifier of legacy fixed-register PAC forms.
    pacm: bool = false,
    /// PSTATE.SSBS controls speculative store bypass safety.
    ssbs: bool = false,
    /// PSTATE.DIT requests data-independent instruction timing.
    dit: bool = false,
    /// PSTATE.TCO overrides allocation-tag checks (memory is untagged).
    tco: bool = false,
    /// RGSR_EL1.SEED for IRG; EL0 sees GCR_EL1.Exclude=0 and RRND=0.
    rgsr_seed: u16 = 1,
    /// RGSR_EL1.TAG retained by the architectural deterministic tag generator.
    rgsr_tag: u8 = 0,
};

/// Local exclusive monitor for LDXR/STXR families. `value` is the data
/// observed by the load-exclusive and is compared on the store-exclusive.
pub const Exclusive = struct {
    valid: bool = false,
    address: u64 = 0,
    /// Access size in bytes; pairs record the combined size.
    size: u8 = 0,
    value: u128 = 0,
};

pub const Access = memory.Access;

pub const Fault = struct {
    /// PAC-failure addresses identify the faulting instruction, not its operand.
    pub const Kind = enum { translation, permission, alignment, pointer_authentication };
    address: u64,
    access: Access,
    kind: Kind,
};

/// Why `dispatch.run` returned. The dispatcher stores the PC of the stopping
/// instruction, except after a supervisor call where it stores the next PC.
pub const Exit = union(enum) {
    none,
    supervisor_call: u16,
    breakpoint: u16,
    undefined_instruction: u32,
    fault: Fault,
    preempted,
};

/// Returned by handlers and memory helpers after `Machine.exit` is set.
pub const Stop = error{Stop};

pub const PacCache = struct {
    pub const size = 64;
    pub const Entry = struct { data: u64 = 0, modifier: u64 = 0, key: u8 = invalid, pac: u64 = 0 };
    pub const invalid: u8 = 0xff;
    entries: [size]Entry = @splat(.{}),
};

pub const ras_size: usize = 8;
pub const RasEntry = extern struct {
    ret_pc: u64 = 0,
    slot_ptr: usize = 0, // pointer to u32 block offset slot
    arena_base: usize = 0, // executable arena base for that slot
    _pad: usize = 0, // 32 bytes exact (8 entries = 256 bytes, `shl 5`)
};
comptime {
    std.debug.assert(@sizeOf(RasEntry) == 32);
    std.debug.assert(@offsetOf(RasEntry, "ret_pc") == 0);
    std.debug.assert(@offsetOf(RasEntry, "slot_ptr") == 8);
    std.debug.assert(@offsetOf(RasEntry, "arena_base") == 16);
}

pub const aot_l1_size: usize = 8192;
pub const aot_objc_ic_size: usize = 2048;
pub const AotL1Entry = extern struct { guest_pc: u64 = 1, host_fn: u64 = 0 };
pub const ObjcIcEntry = extern struct { cls: u64 = 1, sel: u64 = 0, cache_word: u64 = 0, host_fn: u64 = 0 };
pub const AotThreadCache = extern struct {
    l1: [aot_l1_size]AotL1Entry = @splat(.{}),
    objc_ic: [aot_objc_ic_size]ObjcIcEntry = @splat(.{}),
};

pub const Machine = struct {
    regs: Registers = .{},
    clock: counter.Clock = .{},
    /// Direct linear host-memory mode: host_ptr = direct_base + guest_va for
    /// guest_va in [guest_lo, guest_hi). Used on Linux (direct_base == 0) and
    /// Windows (direct_base == VirtualAlloc reservation) x86-64 hosts.
    direct_memory: bool = false,
    direct_base: u64 = 0,
    guest_lo: u64 = 0x1_0000_0000,
    guest_hi: u64 = 0x18_0000_0000,
    seen_epoch: u64 = 0,
    shared_gen: u64 = 0,
    /// Mirrors Linux PR_PAC_SET_ENABLED_KEYS: when false (iDroid default),
    /// IA/IB/DA/DB address PAC instructions act as no-ops while PACGA stays active.
    pac_address_keys_enabled: bool = false,
    /// QARMA whitening for IA/IB/DA/DB/GA, refreshed on key install/restore.
    pac_whitening: [5]u64 = @splat(0),
    exclusive: Exclusive = .{},
    exit: Exit = .none,
    /// Instructions left before the dispatcher polls pause requests and
    /// retired code pages. Setting it to 1 forces a poll after the current
    /// instruction.
    budget: u32 = 1,
    /// Thread-local Return Address Stack for shared-cache BL/BLR/BLRAA -> RET/RETAB chaining.
    ras_top: u32 = 0,
    ras: [ras_size]RasEntry = @splat(.{}),
    /// Position-independent host handler entrypoints populated on `jit.run` entry
    /// so generated code never embeds ASLR-dependent function pointers.
    jit_handler: usize = 0,
    jit_handler_unimpl: usize = 0,
    jit_handler_slow: usize = 0,
    pause_requested: std.atomic.Value(bool) = .init(false),
    application_yield: std.atomic.Value(bool) = .init(false),
    application_poll: std.atomic.Value(bool) = .init(false),
    /// Host FP control was ready (see float.hostControlReady) when the JIT
    /// run loop was entered. Neither generated code nor the handlers it calls
    /// write host FP control; bridge calls that may (fesetenv) run outside it.
    host_fp_ready: bool = false,
    memory: memory.AddressSpace = .{},
    code: dispatch.CodeCache = .{},
    /// Exact-match ComputePAC results for the current keys, keyed on the
    /// complete input (data, modifier, key); cleared with `pac_whitening`.
    /// Kept after the hot dispatch and TLB state.
    hle_dispatch: usize align(16) = 0,
    pku_shield: bool = false,
    pku_jit_pkru: u32 = 0,
    force_interpret_one: bool = false,
    host_rsp: u64 = 0,
    aot_depth: u32 = 0,
    /// Guest return address of the innermost AOT -> JIT fallback.
    aot_return_pc: u64 = 0,
    aot_recovery_rsp: u64 = 0,
    in_shared_reader: bool = false,
    // An AOT callback must not retire an arena with a pending native return.
    suspended_jit: bool = false,
    in_place_svc_fn: ?*const fn (?*anyopaque, u64) callconv(.c) u32 = null,
    in_place_svc_ctx: ?*anyopaque = null,
    aot_cache: AotThreadCache = .{},
    aot_dyn_ptr: usize = 0,
    aot_dyn_l1_epoch: u32 = 0,
    aot_hot_poll_ctr: u32 = 0,
    pac_cache: PacCache = .{},

    pub fn clearSharedThreadCaches(m: *Machine) void {
        m.code.recent = @splat(.{});
        m.ras = @splat(.{});
        m.ras_top = 0;
    }

    pub fn deinit(m: *Machine) void {
        m.code.deinit();
        m.memory.deinit();
    }

    pub fn syncInvalidations(m: *Machine) void {
        const cur = direct_mem.global_epoch.load(.acquire);
        if (cur == m.seen_epoch) return;
        var entries: [direct_mem.ring_size]direct_mem.InvalidationEntry = undefined;
        if (direct_mem.readRingRange(m.seen_epoch, cur, &entries)) |count| {
            for (entries[0..count]) |e| {
                m.code.invalidateRange(&m.memory, e.lo, e.hi -| e.lo);
            }
            m.code.releaseRetired();
        } else {
            m.code.flush(&m.memory);
        }
        m.seen_epoch = direct_mem.global_epoch.load(.acquire);
    }

    // General-purpose registers. Encoding 31 is ZR for `x`/`setX` and SP for
    // `xsp`/`setXsp`, as selected by each instruction's pseudocode.
    pub inline fn x(m: *const Machine, n: u5) u64 {
        return if (n == 31) 0 else m.regs.x[n];
    }
    pub inline fn w(m: *const Machine, n: u5) u32 {
        return @truncate(m.x(n));
    }
    pub inline fn xsp(m: *const Machine, n: u5) u64 {
        return if (n == 31) m.regs.sp else m.regs.x[n];
    }
    pub inline fn setX(m: *Machine, n: u5, value: u64) void {
        if (n != 31) m.regs.x[n] = value;
    }
    /// Writes a 32-bit result, zero-extending into the X register.
    pub inline fn setW(m: *Machine, n: u5, value: u32) void {
        m.setX(n, value);
    }
    pub inline fn setXsp(m: *Machine, n: u5, value: u64) void {
        if (n == 31) m.regs.sp = value else m.regs.x[n] = value;
    }

    // SIMD&FP registers. Scalar and 64-bit vector writes clear the upper bits.
    pub inline fn vreg(m: *const Machine, n: u5) u128 {
        return m.regs.v[n];
    }
    pub inline fn setVreg(m: *Machine, n: u5, value: u128) void {
        m.regs.v[n] = value;
    }

    pub inline fn flags(m: *const Machine) Flags {
        return Flags.unpack(m.regs.nzcv);
    }
    pub inline fn setFlags(m: *Machine, value: Flags) void {
        m.regs.nzcv = value.pack();
    }

    /// ConditionHolds() from the Arm ARM.
    pub fn conditionHolds(m: *const Machine, cond: u4) bool {
        const f = m.flags();
        const result = switch (@as(u3, @truncate(cond >> 1))) {
            0 => f.z,
            1 => f.c,
            2 => f.n,
            3 => f.v,
            4 => f.c and !f.z,
            5 => f.n == f.v,
            6 => f.n == f.v and !f.z,
            7 => true,
        };
        return if (cond & 1 == 1 and cond != 0b1111) !result else result;
    }

    /// Records why execution stops; the handler then returns the error.
    pub fn raise(m: *Machine, exit: Exit) error{Stop} {
        m.exit = exit;
        return error.Stop;
    }

    // Guest memory access; see memory.zig for semantics.
    pub const load = memory.load;
    pub const store = memory.store;
    pub const atomicLoad = memory.atomicLoad;
    pub const atomicStore = memory.atomicStore;
    pub const atomicRmw = memory.atomicRmw;
    pub const compareExchange = memory.compareExchange;
    pub const hostRange = memory.hostRange;
    pub const fetch = memory.fetch;
};

pub const Flags = packed struct(u4) {
    v: bool = false,
    c: bool = false,
    z: bool = false,
    n: bool = false,

    pub inline fn unpack(nzcv: u32) Flags {
        return @bitCast(@as(u4, @truncate(nzcv >> 28)));
    }
    pub inline fn pack(f: Flags) u32 {
        return @as(u32, @as(u4, @bitCast(f))) << 28;
    }
};

pub inline fn writePkru(pkru: u32) void {
    if (comptime @import("builtin").cpu.arch == .x86_64) {
        asm volatile ("wrpkru"
            :
            : [_] "{eax}" (pkru),
              [_] "{ecx}" (@as(u32, 0)),
              [_] "{edx}" (@as(u32, 0)),
            : .{ .memory = true }
        );
    }
}
