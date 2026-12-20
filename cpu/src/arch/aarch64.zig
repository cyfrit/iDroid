pub const Vector = [2]u64;
pub const nzcv_mask: u64 = 0xf0000000;
pub const bridge_address: u64 = 0x6fff000000;
pub const Register = enum(u32) {
    x0,
    x1,
    x2,
    x3,
    x4,
    x5,
    x6,
    x7,
    x8,
    x9,
    x10,
    x11,
    x12,
    x13,
    x14,
    x15,
    x16,
    x17,
    x18,
    x19,
    x20,
    x21,
    x22,
    x23,
    x24,
    x25,
    x26,
    x27,
    x28,
    x29,
    x30,
    sp,
    pc,
    nzcv,
    fpcr,
    fpsr,

    pub fn fromId(id: u32) !Register {
        if (id > @backingInt(Register.fpsr)) return error.InvalidArm64Register;
        return @fromBackingInt(@intCast(id));
    }
    pub fn general(index: u32) !Register {
        if (index > 30) return error.InvalidArm64Register;
        return @fromBackingInt(@intCast(index));
    }
};

pub const State = struct {
    x: [31]u64 = @splat(0),
    sp: u64 = 0,
    pc: u64 = 0,
    nzcv: u64 = 0,
    q: [32]Vector = @splat(.{ 0, 0 }),
    fpcr: u32 = 0,
    fpsr: u32 = 0,

    pub fn read(self: *const State, reg: Register) u64 {
        return switch (reg) {
            .sp => self.sp,
            .pc => self.pc,
            .nzcv => self.nzcv,
            .fpcr => self.fpcr,
            .fpsr => self.fpsr,
            else => self.x[@backingInt(reg)],
        };
    }
    pub fn write(self: *State, reg: Register, value: u64) void {
        switch (reg) {
            .sp => self.sp = value,
            .pc => self.pc = value,
            .nzcv => self.nzcv = value & nzcv_mask,
            .fpcr => self.fpcr = @truncate(value),
            .fpsr => self.fpsr = @truncate(value),
            else => self.x[@backingInt(reg)] = value,
        }
    }
};

pub const Trap = union(enum) {
    preempted,
    supervisor_call: u16,
    fault: struct { address: u64, cause: anyerror, access: u8 = 0 },
};

pub fn supervisorCall(instruction: u32) !u16 {
    if (instruction & 0xffe0001f != 0xd4000001) return error.Arm64ExceptionIsNotSvc;
    return @truncate(instruction >> 5);
}
