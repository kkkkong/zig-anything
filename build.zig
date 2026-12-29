const std = @import("std");
const builtin = @import("builtin");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const python = b.option(
        []const u8,
        "python",
        "Python executable used by the protocol-fuzz and fixture-test steps",
    ) orelse if (builtin.os.tag == .windows) "python" else "python3";
    const allow_hang_test = b.option(
        bool,
        "allow-hang-test",
        "Run the hanging-build/process-tree E2E in fixture-test",
    ) orelse std.mem.eql(
        u8,
        b.graph.environ_map.get("ZA_ALLOW_HANG_TEST") orelse "0",
        "1",
    );

    const runner_core_mod = b.createModule(.{
        .root_source_file = b.path("src/runner/mod.zig"),
        .target = target,
        .optimize = optimize,
    });

    const exe_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
    });
    exe_mod.addImport("runner_core", runner_core_mod);

    const exe = b.addExecutable(.{
        .name = "zig-anything",
        .root_module = exe_mod,
    });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();
    const run_step = b.step("run", "Run zig-anything");
    run_step.dependOn(&run_cmd.step);

    const tests = b.addTest(.{
        .root_module = exe.root_module,
    });
    const run_tests = b.addRunArtifact(tests);
    const test_step = b.step("test", "Run unit and protocol tests");
    test_step.dependOn(&run_tests.step);

    const protocol_cmd = b.addSystemCommand(&.{
        "node",
        "tests/protocol_smoke.mjs",
    });
    protocol_cmd.addArtifactArg(exe);
    protocol_cmd.setEnvironmentVariable("PYTHON", python);
    protocol_cmd.setEnvironmentVariable("ZA_ALLOW_HANG_TEST", "0");
    if (b.graph.environ_map.get("ZIG_EXE")) |zig_exe| {
        protocol_cmd.setEnvironmentVariable("ZIG_EXE", zig_exe);
    }
    protocol_cmd.addArg("--no-hang-test");
    protocol_cmd.step.dependOn(b.getInstallStep());
    const protocol_step = b.step("protocol-test", "Run the MCP stdio protocol smoke test");
    protocol_step.dependOn(&protocol_cmd.step);

    const protocol_fuzz_cmd = b.addSystemCommand(&.{
        python,
        "tests/protocol_fuzz.py",
        "--binary",
    });
    protocol_fuzz_cmd.addArtifactArg(exe);
    protocol_fuzz_cmd.setCwd(b.path("."));
    protocol_fuzz_cmd.step.dependOn(b.getInstallStep());
    const protocol_fuzz_step = b.step(
        "protocol-fuzz",
        "Run deterministic MCP transport/protocol fuzz probes",
    );
    protocol_fuzz_step.dependOn(&protocol_fuzz_cmd.step);

    // Security hardening checks are a separate opt-in step, like
    // `protocol-fuzz`; the default build does not depend on them.
    const security_test_cmd = b.addSystemCommand(&.{
        python,
        "tests/security_tests.py",
        "--binary",
    });
    security_test_cmd.addArtifactArg(exe);
    security_test_cmd.setCwd(b.path("."));
    security_test_cmd.setEnvironmentVariable("PYTHON", python);
    if (b.graph.environ_map.get("ZIG_EXE")) |zig_exe| {
        security_test_cmd.setEnvironmentVariable("ZIG_EXE", zig_exe);
    }
    security_test_cmd.step.dependOn(b.getInstallStep());
    const security_test_step = b.step(
        "security-test",
        "Run end-to-end security hardening checks",
    );
    security_test_step.dependOn(&security_test_cmd.step);

    // CLI parity smoke tests are opt-in like the other extra steps; the
    // default build does not run them.
    const cli_test_cmd = b.addSystemCommand(&.{
        "node",
        "tests/cli_smoke.mjs",
    });
    cli_test_cmd.addArtifactArg(exe);
    cli_test_cmd.setCwd(b.path("."));
    if (b.graph.environ_map.get("ZIG_EXE")) |zig_exe| {
        cli_test_cmd.setEnvironmentVariable("ZIG_EXE", zig_exe);
    }
    cli_test_cmd.step.dependOn(b.getInstallStep());
    const cli_test_step = b.step(
        "cli-test",
        "Run end-to-end CLI parity smoke tests",
    );
    cli_test_step.dependOn(&cli_test_cmd.step);

    // Fixture/runner verification is deliberately a separate step. `zig build
    // test` stays fast; CI can invoke `zig build fixture-test` explicitly.
    const python_tests = b.addSystemCommand(&.{
        python,
        "-m",
        "unittest",
        "discover",
        "-s",
        "fixtures/slugify/python",
        "-v",
    });

    const fixture_build = b.addSystemCommand(&.{
        b.graph.zig_exe,
        "build",
        "-Doptimize=ReleaseSafe",
    });
    fixture_build.setCwd(b.path("fixtures/slugify/zig"));

    const echo_build = b.addSystemCommand(&.{
        b.graph.zig_exe,
        "build",
        "-Doptimize=ReleaseSafe",
    });
    echo_build.setCwd(b.path("fixtures/echo/zig"));

    const fixture_tests = b.addSystemCommand(&.{
        b.graph.zig_exe,
        "build",
        "test",
        "-Doptimize=ReleaseSafe",
    });
    fixture_tests.setCwd(b.path("fixtures/slugify/zig"));

    const runner_build = b.addSystemCommand(&.{
        b.graph.zig_exe,
        "build",
        "-Doptimize=ReleaseSafe",
    });
    runner_build.setCwd(b.path("fixtures/slugify/runner"));

    const runner_tests = b.addSystemCommand(&.{
        b.graph.zig_exe,
        "build",
        "test",
        "-Doptimize=ReleaseSafe",
    });
    runner_tests.setCwd(b.path("fixtures/slugify/runner"));

    const live_diff = b.addSystemCommand(&.{
        b.graph.zig_exe,
        "build",
        "run",
        "-Doptimize=ReleaseSafe",
        "--",
        "diff",
    });
    live_diff.addArg("--original-exec");
    live_diff.addArg(python);
    live_diff.setCwd(b.path("fixtures/slugify/runner"));
    live_diff.step.dependOn(&fixture_build.step);
    live_diff.step.dependOn(&fixture_tests.step);
    live_diff.step.dependOn(&runner_build.step);
    live_diff.step.dependOn(&runner_tests.step);

    // End-to-end MCP check: tools/list plus tools/call diff/bench through the
    // real stdio server. The fixture port must be installed first.
    const fixture_mcp = b.addSystemCommand(&.{
        "node",
        "tests/protocol_smoke.mjs",
    });
    fixture_mcp.addArtifactArg(exe);
    fixture_mcp.setEnvironmentVariable("ZA_FIXTURE_SMOKE", "1");
    fixture_mcp.setEnvironmentVariable("PYTHON", python);
    fixture_mcp.setEnvironmentVariable(
        "ZA_ALLOW_HANG_TEST",
        if (allow_hang_test) "1" else "0",
    );
    fixture_mcp.addArg(if (allow_hang_test) "--allow-hang-test" else "--no-hang-test");
    fixture_mcp.setCwd(b.path("."));
    fixture_mcp.step.dependOn(&fixture_build.step);
    fixture_mcp.step.dependOn(&echo_build.step);

    const case_schema = b.addSystemCommand(&.{
        python,
        "tests/validate_cases.py",
        "schemas/case.schema.json",
        "fixtures/slugify/cases/cases.recorded.jsonl",
        "21",
    });
    case_schema.setCwd(b.path("."));
    case_schema.step.dependOn(&fixture_mcp.step);

    const gate_schema = b.addSystemCommand(&.{
        python,
        "tests/validate_gate.py",
        "schemas/gate.evidence.schema.json",
        "fixtures/slugify/evidence/gate.json",
    });
    gate_schema.setCwd(b.path("."));
    gate_schema.step.dependOn(&fixture_mcp.step);

    const echo_gate_schema = b.addSystemCommand(&.{
        python,
        "tests/validate_gate.py",
        "schemas/gate.evidence.schema.json",
        "fixtures/echo/evidence/gate.json",
    });
    echo_gate_schema.setCwd(b.path("."));
    echo_gate_schema.step.dependOn(&fixture_mcp.step);

    const echo_bool_gate_schema = b.addSystemCommand(&.{
        python,
        "tests/validate_gate.py",
        "schemas/gate.evidence.schema.json",
        "fixtures/echo/evidence/gate.echo-bool.json",
    });
    echo_bool_gate_schema.setCwd(b.path("."));
    echo_bool_gate_schema.step.dependOn(&fixture_mcp.step);

    const echo_float_gate_schema = b.addSystemCommand(&.{
        python,
        "tests/validate_gate.py",
        "schemas/gate.evidence.schema.json",
        "fixtures/echo/evidence/gate.echo-float.json",
    });
    echo_float_gate_schema.setCwd(b.path("."));
    echo_float_gate_schema.step.dependOn(&fixture_mcp.step);

    const fixture_step = b.step("fixture-test", "Run Python/Zig fixture and shared runner tests");
    fixture_step.dependOn(&python_tests.step);
    fixture_step.dependOn(&fixture_tests.step);
    fixture_step.dependOn(&runner_tests.step);
    fixture_step.dependOn(&live_diff.step);
    fixture_step.dependOn(&echo_build.step);
    fixture_step.dependOn(&fixture_mcp.step);
    fixture_step.dependOn(&case_schema.step);
    fixture_step.dependOn(&gate_schema.step);
    fixture_step.dependOn(&echo_gate_schema.step);
    fixture_step.dependOn(&echo_bool_gate_schema.step);
    fixture_step.dependOn(&echo_float_gate_schema.step);
}
