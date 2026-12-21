// SPDX-License-Identifier: GPL-3.0-or-later
const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const qarma5_pac = b.option(bool, "qarma5-pac", "Use full QARMA5 for PACGA") orelse false;

    const opts = b.addOptions();
    opts.addOption(bool, "qarma5_pac", qarma5_pac);

    const mod = b.createModule(.{
        .root_source_file = b.path("src/c_api.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    mod.addOptions("build_options", opts);
    if (target.result.cpu.arch == .x86_64) {
        mod.addAssemblyFile(b.path("src/direct_probes_x86_64.S"));
    }

    const lib = b.addLibrary(.{
        .name = "idroid_cpu",
        .linkage = .static,
        .root_module = mod,
    });
    lib.bundle_compiler_rt = true;
    b.installArtifact(lib);

    const test_mod = b.createModule(.{
        .root_source_file = b.path("src/c_api_test.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    test_mod.addOptions("build_options", opts);
    if (target.result.cpu.arch == .x86_64) {
        test_mod.addAssemblyFile(b.path("src/direct_probes_x86_64.S"));
    }
    const unit_tests = b.addTest(.{
        .root_module = test_mod,
    });
    const run_tests = b.addRunArtifact(unit_tests);
    const test_step = b.step("test", "Run idroid_cpu unit tests");
    test_step.dependOn(&run_tests.step);

    if (target.result.cpu.arch == .x86_64 and target.result.os.tag == .linux) {
        const diff = b.createModule(.{
            .root_source_file = b.path("src/aot_diff_test.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        });
        diff.addOptions("build_options", opts);
        diff.addAssemblyFile(b.path("src/direct_probes_x86_64.S"));
        const run_diff = b.addRunArtifact(b.addTest(.{ .root_module = diff }));
        run_diff.has_side_effects = true;
        b.step("test-aot", "Compare IDROID_AOT_IMAGE against the interpreter").dependOn(&run_diff.step);
    }
}
