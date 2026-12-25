const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const runner_core_mod = b.createModule(.{
        .root_source_file = b.path("../../../src/runner/mod.zig"),
        .target = target,
        .optimize = optimize,
    });

    const runner_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "runner_core", .module = runner_core_mod },
        },
    });

    const exe = b.addExecutable(.{
        .name = "slugify-runner",
        .root_module = runner_mod,
    });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();
    const run_step = b.step("run", "Run the slugify runner");
    run_step.dependOn(&run_cmd.step);

    // Integration tests need two real subprocesses:
    //   - the fixture's Zig port;
    //   - a deliberately misbehaving test driver.
    const test_options = b.addOptions();

    const test_port = b.addExecutable(.{
        .name = "slugify-test-port",
        .root_module = b.createModule(.{
            .root_source_file = b.path("../zig/src/port.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });

    const slugify_mod = b.createModule(.{
        .root_source_file = b.path("../zig/src/slugify.zig"),
        .target = target,
        .optimize = optimize,
    });

    const helper_mod = b.createModule(.{
        .root_source_file = b.path("test/driver.zig"),
        .target = target,
        .optimize = optimize,
    });
    helper_mod.addImport("slugify", slugify_mod);

    const test_helper = b.addExecutable(.{
        .name = "slugify-test-driver",
        .root_module = helper_mod,
    });

    test_options.addOptionPath("port_path", test_port.getEmittedBin());
    test_options.addOptionPath("helper_path", test_helper.getEmittedBin());
    test_options.addOptionPath("cases_path", b.path("../cases/cases.jsonl"));
    test_options.addOptionPath("recorded_cases_path", b.path("test/recorded_cases.jsonl"));

    const tests_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "runner_core", .module = runner_core_mod },
        },
    });
    tests_mod.addOptions("test_options", test_options);

    const tests = b.addTest(.{
        .root_module = tests_mod,
    });
    const run_tests = b.addRunArtifact(tests);
    run_tests.step.dependOn(&test_port.step);
    run_tests.step.dependOn(&test_helper.step);

    // The shared runner modules live outside the fixture. Run their tests as a
    // separate artifact so fixture and shared coverage stay visible together.
    const core_tests = b.addTest(.{
        .root_module = runner_core_mod,
    });
    const run_core_tests = b.addRunArtifact(core_tests);

    const test_step = b.step("test", "Run runner unit and integration tests");
    test_step.dependOn(&run_tests.step);
    test_step.dependOn(&run_core_tests.step);

    const check_step = b.step("check", "Compile the runner without running it");
    check_step.dependOn(&exe.step);
}
