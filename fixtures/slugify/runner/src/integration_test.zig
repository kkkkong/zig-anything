//! Integration tests that require real child processes. The build wires the
//! fixture port and the misbehaving test driver in as `test_options`.

const std = @import("std");
const runner_core = @import("runner_core");
const runner = runner_core.runner;
const diff = runner_core.diff;
const bench = runner_core.bench;
const record = runner_core.record;
const hash = runner_core.hash;
const test_options = @import("test_options");

fn newIo(threaded: *std.Io.Threaded) std.Io {
    threaded.* = .init(std.testing.allocator, .{});
    return threaded.io();
}

fn freeLine(allocator: std.mem.Allocator, line: []u8) void {
    allocator.free(line);
}

test "real port answers ping and slugify" {
    var threaded: std.Io.Threaded = undefined;
    const io = newIo(&threaded);
    defer threaded.deinit();

    var driver = try runner.Driver.create(std.testing.allocator, io, .{
        .argv = &.{test_options.port_path},
        .timeout_ms = 5_000,
    });
    defer driver.deinit();

    const ping = try driver.request(std.testing.allocator, "{\"id\":1,\"fn\":\"ping\"}");
    defer freeLine(std.testing.allocator, ping);
    try std.testing.expect(std.mem.indexOf(u8, ping, "\"pong\"") != null);

    const slug = try driver.request(std.testing.allocator, "{\"id\":2,\"fn\":\"slugify\",\"args\":[{\"t\":\"string\",\"v\":\"Hello, World!\"}]}");
    defer freeLine(std.testing.allocator, slug);
    try std.testing.expect(std.mem.indexOf(u8, slug, "\"hello-world\"") != null);
}

test "live diff passes all 21 fixture cases" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var threaded: std.Io.Threaded = undefined;
    const io = newIo(&threaded);
    defer threaded.deinit();

    var failure: diff.Failure = .{};
    const result = try diff.run(arena, io, .{
        .unit = "slugify",
        .cases_path = test_options.cases_path,
        .mode = .live,
        .original_argv = &.{ test_options.helper_path, "ok" },
        .port_argv = &.{test_options.port_path},
        .timeout_ms = 10_000,
    }, &failure);

    try std.testing.expectEqual(@as(u64, 21), result.total);
    try std.testing.expectEqual(@as(u64, 21), result.passed);
    try std.testing.expectEqual(@as(u64, 0), result.failed);
    try std.testing.expectEqual(@as(usize, 0), result.mismatches.len);
}

test "diff result owns its allocations" {
    var threaded: std.Io.Threaded = undefined;
    const io = newIo(&threaded);
    defer threaded.deinit();

    var failure: diff.Failure = .{};
    var result = try diff.run(std.testing.allocator, io, .{
        .unit = "slugify",
        .cases_path = test_options.cases_path,
        .mode = .live,
        .original_argv = &.{ test_options.helper_path, "ok" },
        .port_argv = &.{test_options.port_path},
        .timeout_ms = 10_000,
    }, &failure);
    defer result.deinit(std.testing.allocator);

    try std.testing.expectEqual(@as(u64, 21), result.total);
    try std.testing.expectEqual(@as(u64, 21), result.passed);
}

test "bench result owns its allocations" {
    var threaded: std.Io.Threaded = undefined;
    const io = newIo(&threaded);
    defer threaded.deinit();

    var failure: bench.Failure = .{};
    var result = try bench.run(std.testing.allocator, io, .{
        .unit = "slugify",
        .cases_path = test_options.cases_path,
        .original_argv = &.{ test_options.helper_path, "ok" },
        .port_argv = &.{test_options.port_path},
        .timeout_ms = 10_000,
        .rounds = 1,
        .warmup = 0,
        .ping_samples = 2,
        .cold_runs = 1,
    }, &failure);
    defer result.deinit(std.testing.allocator);

    try std.testing.expect(result.original.samples.per_case == 21);
    try std.testing.expect(result.port.samples.per_case == 21);
}

test "diff failure owns its diagnostic allocations" {
    var threaded: std.Io.Threaded = undefined;
    const io = newIo(&threaded);
    defer threaded.deinit();

    var failure: diff.Failure = .{};
    const result = diff.run(std.testing.allocator, io, .{
        .cases_path = "no-such-cases-file-for-ownership-test.jsonl",
        .mode = .auto,
        .port_argv = &.{test_options.port_path},
        .timeout_ms = 1_000,
    }, &failure);
    try std.testing.expectError(error.Usage, result);
    defer failure.deinit(std.testing.allocator);

    try std.testing.expect(failure.kind == .usage);
    try std.testing.expect(failure.arena != null);
    try std.testing.expect(failure.message.len > 0);
}

test "bench failure owns its diagnostic allocations" {
    var threaded: std.Io.Threaded = undefined;
    const io = newIo(&threaded);
    defer threaded.deinit();

    var failure: bench.Failure = .{};
    const result = bench.run(std.testing.allocator, io, .{
        .cases_path = "no-such-cases-file-for-ownership-test.jsonl",
        .original_argv = &.{ test_options.helper_path, "ok" },
        .port_argv = &.{test_options.port_path},
        .timeout_ms = 1_000,
    }, &failure);
    try std.testing.expectError(error.Usage, result);
    defer failure.deinit(std.testing.allocator);

    try std.testing.expect(failure.kind == .usage);
    try std.testing.expect(failure.arena != null);
    try std.testing.expect(failure.message.len > 0);
}

test "record writes expect and recorded diff never spawns the original" {
    var threaded: std.Io.Threaded = undefined;
    const io = newIo(&threaded);
    defer threaded.deinit();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const output_path = try std.fs.path.join(std.testing.allocator, &.{
        ".zig-cache/tmp",
        tmp.sub_path[0..],
        "cases.recorded.jsonl",
    });
    defer std.testing.allocator.free(output_path);

    var record_failure: record.Failure = .{};
    defer record_failure.deinit(std.testing.allocator);
    var record_result = try record.run(std.testing.allocator, io, .{
        .unit = "slugify",
        .cases_path = test_options.cases_path,
        .output_path = output_path,
        .original_argv = &.{ test_options.helper_path, "ok" },
        .source_paths = &.{test_options.helper_path},
        .timeout_ms = 10_000,
        .lang = "python",
        .runtime = "CPython",
        .missing_fn_placeholder = "__missing__",
    }, &record_failure);
    defer record_result.deinit(std.testing.allocator);

    try std.testing.expectEqual(@as(u64, 21), record_result.recorded);
    try std.testing.expectEqual(@as(u64, 0), record_result.quarantined);
    try std.testing.expect(std.mem.startsWith(u8, record_result.source_hash, "sha256:"));
    try std.testing.expect(std.mem.startsWith(u8, record_result.cases_hash, "sha256:"));

    const bytes = try std.Io.Dir.cwd().readFileAlloc(
        io,
        output_path,
        std.testing.allocator,
        .limited(1024 * 1024),
    );
    defer std.testing.allocator.free(bytes);

    const expected_cases_hash = try hash.bytesSha256(std.testing.allocator, bytes);
    defer std.testing.allocator.free(expected_cases_hash);
    try std.testing.expectEqualStrings(expected_cases_hash, record_result.cases_hash);

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var line_count: usize = 0;
    var lines = std.mem.splitScalar(u8, bytes, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \t\r");
        if (line.len == 0) continue;
        line_count += 1;
        const value = try std.json.parseFromSliceLeaky(
            std.json.Value,
            arena,
            line,
            .{ .allocate = .alloc_always },
        );
        try std.testing.expect(value == .object);
        try std.testing.expect(value.object.get("expect") != null);
        try std.testing.expect(value.object.get("expect").? == .object);
    }
    try std.testing.expectEqual(@as(usize, 21), line_count);

    // A non-existent original argv is a canary: recorded mode must not spawn it.
    var diff_failure: diff.Failure = .{};
    defer diff_failure.deinit(std.testing.allocator);
    var diff_result = try diff.run(std.testing.allocator, io, .{
        .cases_path = output_path,
        .mode = .recorded,
        .original_argv = &.{"definitely-not-a-real-original-driver"},
        .port_argv = &.{test_options.port_path},
        .timeout_ms = 10_000,
        .source_paths = &.{test_options.helper_path},
    }, &diff_failure);
    defer diff_result.deinit(std.testing.allocator);

    try std.testing.expectEqual(@as(u64, 21), diff_result.total);
    try std.testing.expectEqual(@as(u64, 21), diff_result.passed);
    try std.testing.expectEqual(@as(u64, 0), diff_result.failed);
    try std.testing.expect(!diff_result.stale);
}

test "recorded diff detects a stale source" {
    var threaded: std.Io.Threaded = undefined;
    const io = newIo(&threaded);
    defer threaded.deinit();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const output_path = try std.fs.path.join(std.testing.allocator, &.{
        ".zig-cache/tmp",
        tmp.sub_path[0..],
        "stale.jsonl",
    });
    defer std.testing.allocator.free(output_path);

    var record_failure: record.Failure = .{};
    defer record_failure.deinit(std.testing.allocator);
    var record_result = try record.run(std.testing.allocator, io, .{
        .unit = "slugify",
        .cases_path = test_options.cases_path,
        .output_path = output_path,
        .original_argv = &.{ test_options.helper_path, "ok" },
        .source_paths = &.{test_options.helper_path},
        .timeout_ms = 10_000,
        .lang = "python",
        .runtime = "CPython",
        .missing_fn_placeholder = "__missing__",
    }, &record_failure);
    defer record_result.deinit(std.testing.allocator);

    var stale_failure: diff.Failure = .{};
    defer stale_failure.deinit(std.testing.allocator);
    try std.testing.expectError(error.Stale, diff.run(std.testing.allocator, io, .{
        .cases_path = output_path,
        .mode = .recorded,
        .original_argv = null,
        .port_argv = &.{test_options.port_path},
        .timeout_ms = 10_000,
        .source_paths = &.{test_options.port_path},
    }, &stale_failure));
    try std.testing.expect(stale_failure.kind == .stale);
    try std.testing.expect(std.mem.indexOf(u8, stale_failure.message, "stale") != null);

    var auto_failure: diff.Failure = .{};
    defer auto_failure.deinit(std.testing.allocator);
    try std.testing.expectError(error.Stale, diff.run(std.testing.allocator, io, .{
        .cases_path = output_path,
        .mode = .auto,
        .original_argv = null,
        .port_argv = &.{test_options.port_path},
        .timeout_ms = 10_000,
        .source_paths = &.{test_options.port_path},
    }, &auto_failure));
    try std.testing.expect(auto_failure.kind == .stale);

    var allowed_failure: diff.Failure = .{};
    defer allowed_failure.deinit(std.testing.allocator);
    var allowed = try diff.run(std.testing.allocator, io, .{
        .cases_path = output_path,
        .mode = .recorded,
        .original_argv = null,
        .port_argv = &.{test_options.port_path},
        .timeout_ms = 10_000,
        .source_paths = &.{test_options.port_path},
        .allow_stale = true,
    }, &allowed_failure);
    defer allowed.deinit(std.testing.allocator);

    try std.testing.expect(allowed.stale);
    try std.testing.expectEqual(@as(u64, 21), allowed.passed);
}

test "recorded missing-fn replay omits fn from the wire request" {
    var threaded: std.Io.Threaded = undefined;
    const io = newIo(&threaded);
    defer threaded.deinit();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const input_path = try std.fs.path.join(std.testing.allocator, &.{
        ".zig-cache/tmp",
        tmp.sub_path[0..],
        "inputs.jsonl",
    });
    defer std.testing.allocator.free(input_path);
    const output_path = try std.fs.path.join(std.testing.allocator, &.{
        ".zig-cache/tmp",
        tmp.sub_path[0..],
        "recorded.jsonl",
    });
    defer std.testing.allocator.free(output_path);

    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = input_path,
        .data = "{\"id\":1,\"args\":[{\"t\":\"string\",\"v\":\"x\"}]}\n",
    });

    var record_failure: record.Failure = .{};
    defer record_failure.deinit(std.testing.allocator);
    var record_result = try record.run(std.testing.allocator, io, .{
        .unit = "slugify",
        .cases_path = input_path,
        .output_path = output_path,
        .original_argv = &.{ test_options.helper_path, "ok" },
        .source_paths = &.{test_options.helper_path},
        .timeout_ms = 5_000,
        .lang = "python",
        .runtime = "CPython",
        .missing_fn_placeholder = "__missing__",
    }, &record_failure);
    defer record_result.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u64, 1), record_result.recorded);

    var diff_failure: diff.Failure = .{};
    defer diff_failure.deinit(std.testing.allocator);
    var diff_result = try diff.run(std.testing.allocator, io, .{
        .cases_path = output_path,
        .mode = .recorded,
        .original_argv = null,
        // This driver rejects any request that includes `fn`; replay must omit it.
        .port_argv = &.{ test_options.helper_path, "missing-only" },
        .timeout_ms = 5_000,
        .source_paths = &.{test_options.helper_path},
    }, &diff_failure);
    defer diff_result.deinit(std.testing.allocator);

    try std.testing.expectEqual(@as(u64, 1), diff_result.total);
    try std.testing.expectEqual(@as(u64, 1), diff_result.passed);
}

test "recorded stale preflight handles partial and absent source bundles" {
    var threaded: std.Io.Threaded = undefined;
    const io = newIo(&threaded);
    defer threaded.deinit();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const recorded_path = try std.fs.path.join(std.testing.allocator, &.{
        ".zig-cache/tmp",
        tmp.sub_path[0..],
        "recorded.jsonl",
    });
    defer std.testing.allocator.free(recorded_path);

    var record_failure: record.Failure = .{};
    defer record_failure.deinit(std.testing.allocator);
    var record_result = try record.run(std.testing.allocator, io, .{
        .unit = "slugify",
        .cases_path = test_options.cases_path,
        .output_path = recorded_path,
        .original_argv = &.{ test_options.helper_path, "ok" },
        .source_paths = &.{test_options.helper_path},
        .timeout_ms = 10_000,
        .lang = "python",
        .runtime = "CPython",
        .missing_fn_placeholder = "__missing__",
    }, &record_failure);
    defer record_result.deinit(std.testing.allocator);

    // One file exists, one is missing: the bundle is incomplete.
    var partial_failure: diff.Failure = .{};
    defer partial_failure.deinit(std.testing.allocator);
    try std.testing.expectError(error.Stale, diff.run(std.testing.allocator, io, .{
        .cases_path = recorded_path,
        .mode = .recorded,
        .original_argv = null,
        .port_argv = &.{test_options.port_path},
        .timeout_ms = 10_000,
        .source_paths = &.{ test_options.helper_path, "definitely-missing-source.py" },
    }, &partial_failure));
    try std.testing.expect(partial_failure.kind == .stale);
    try std.testing.expect(std.mem.indexOf(u8, partial_failure.message, "incomplete") != null);

    // All files missing: recorded-only workspace, stale check is skipped.
    var absent_failure: diff.Failure = .{};
    defer absent_failure.deinit(std.testing.allocator);
    var absent = try diff.run(std.testing.allocator, io, .{
        .cases_path = recorded_path,
        .mode = .recorded,
        .original_argv = null,
        .port_argv = &.{test_options.port_path},
        .timeout_ms = 10_000,
        .source_paths = &.{ "missing-a.py", "missing-b.py" },
    }, &absent_failure);
    defer absent.deinit(std.testing.allocator);
    try std.testing.expect(!absent.stale);
    try std.testing.expectEqual(@as(u64, 21), absent.passed);

    // Recorded cases without meta.source_hash are rejected instead of skipped.
    const no_meta_path = try std.fs.path.join(std.testing.allocator, &.{
        ".zig-cache/tmp",
        tmp.sub_path[0..],
        "no-meta.jsonl",
    });
    defer std.testing.allocator.free(no_meta_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = no_meta_path,
        .data = "{\"id\":1,\"fn\":\"ping\",\"args\":[],\"expect\":{\"ok\":{\"t\":\"string\",\"v\":\"pong\"}}}\n",
    });

    var no_meta_failure: diff.Failure = .{};
    defer no_meta_failure.deinit(std.testing.allocator);
    try std.testing.expectError(error.Stale, diff.run(std.testing.allocator, io, .{
        .cases_path = no_meta_path,
        .mode = .recorded,
        .original_argv = null,
        .port_argv = &.{test_options.port_path},
        .timeout_ms = 5_000,
        .source_paths = &.{test_options.helper_path},
    }, &no_meta_failure));
    try std.testing.expect(no_meta_failure.kind == .stale);
    try std.testing.expect(std.mem.indexOf(u8, no_meta_failure.message, "source_hash") != null);
}

test "recorded missing-args replay omits args from the wire request" {
    var threaded: std.Io.Threaded = undefined;
    const io = newIo(&threaded);
    defer threaded.deinit();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const input_path = try std.fs.path.join(std.testing.allocator, &.{
        ".zig-cache/tmp",
        tmp.sub_path[0..],
        "inputs.jsonl",
    });
    defer std.testing.allocator.free(input_path);
    const output_path = try std.fs.path.join(std.testing.allocator, &.{
        ".zig-cache/tmp",
        tmp.sub_path[0..],
        "recorded.jsonl",
    });
    defer std.testing.allocator.free(output_path);

    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = input_path,
        .data = "{\"id\":1,\"fn\":\"ping\"}\n",
    });

    var record_failure: record.Failure = .{};
    defer record_failure.deinit(std.testing.allocator);
    var record_result = try record.run(std.testing.allocator, io, .{
        .unit = "slugify",
        .cases_path = input_path,
        .output_path = output_path,
        .original_argv = &.{ test_options.helper_path, "ok" },
        .source_paths = &.{test_options.helper_path},
        .timeout_ms = 5_000,
        .lang = "python",
        .runtime = "CPython",
        .missing_fn_placeholder = "__missing__",
    }, &record_failure);
    defer record_result.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u64, 1), record_result.recorded);

    var diff_failure: diff.Failure = .{};
    defer diff_failure.deinit(std.testing.allocator);
    var diff_result = try diff.run(std.testing.allocator, io, .{
        .cases_path = output_path,
        .mode = .recorded,
        .original_argv = null,
        // This driver rejects any request that includes `args`.
        .port_argv = &.{ test_options.helper_path, "missing-args-only" },
        .timeout_ms = 5_000,
        .source_paths = &.{test_options.helper_path},
    }, &diff_failure);
    defer diff_result.deinit(std.testing.allocator);

    try std.testing.expectEqual(@as(u64, 1), diff_result.total);
    try std.testing.expectEqual(@as(u64, 1), diff_result.passed);
}

test "record reports an original driver exit before writing" {
    var threaded: std.Io.Threaded = undefined;
    const io = newIo(&threaded);
    defer threaded.deinit();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const output_path = try std.fs.path.join(std.testing.allocator, &.{
        ".zig-cache/tmp",
        tmp.sub_path[0..],
        "never-written.jsonl",
    });
    defer std.testing.allocator.free(output_path);

    var failure: record.Failure = .{};
    defer failure.deinit(std.testing.allocator);
    try std.testing.expectError(error.Process, record.run(std.testing.allocator, io, .{
        .unit = "slugify",
        .cases_path = test_options.cases_path,
        .output_path = output_path,
        .original_argv = &.{ test_options.helper_path, "exit" },
        .source_paths = &.{test_options.helper_path},
        .timeout_ms = 5_000,
        .lang = "python",
        .runtime = "CPython",
        .missing_fn_placeholder = "__missing__",
    }, &failure));

    try std.testing.expect(failure.kind == .process);
    try std.testing.expectError(error.FileNotFound, std.Io.Dir.cwd().openFile(io, output_path, .{}));
}

test "recorded diff never needs the original" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var threaded: std.Io.Threaded = undefined;
    const io = newIo(&threaded);
    defer threaded.deinit();

    var failure: diff.Failure = .{};
    const result = try diff.run(arena, io, .{
        .cases_path = test_options.recorded_cases_path,
        .mode = .recorded,
        .original_argv = null,
        .port_argv = &.{ test_options.helper_path, "ok" },
        .timeout_ms = 5_000,
    }, &failure);

    try std.testing.expectEqual(@as(u64, 3), result.total);
    try std.testing.expectEqual(@as(u64, 3), result.passed);
    try std.testing.expectEqual(@as(u64, 0), result.failed);
}

test "diff groups a wrong slug under the expected path" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var threaded: std.Io.Threaded = undefined;
    const io = newIo(&threaded);
    defer threaded.deinit();

    var failure: diff.Failure = .{};
    const result = try diff.run(arena, io, .{
        .cases_path = test_options.cases_path,
        .mode = .live,
        .original_argv = &.{ test_options.helper_path, "ok" },
        .port_argv = &.{ test_options.helper_path, "wrong" },
        .timeout_ms = 5_000,
    }, &failure);

    try std.testing.expectEqual(@as(u64, 16), result.failed);
    try std.testing.expectEqual(@as(usize, 1), result.mismatches.len);
    try std.testing.expectEqualStrings("$.ok.v", result.mismatches[0].path);
    try std.testing.expectEqualStrings(
        "kind=value|path=$.ok.v|expected=string|actual=string",
        result.mismatches[0].signature,
    );
    try std.testing.expectEqual(@as(u64, 16), result.mismatches[0].count);
}

test "wrong response id is rejected before comparison" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var threaded: std.Io.Threaded = undefined;
    const io = newIo(&threaded);
    defer threaded.deinit();

    var failure: diff.Failure = .{};
    try std.testing.expectError(error.Harness, diff.run(arena, io, .{
        .cases_path = test_options.cases_path,
        .mode = .live,
        .original_argv = &.{ test_options.helper_path, "ok" },
        .port_argv = &.{ test_options.helper_path, "wrong-id" },
        .timeout_ms = 5_000,
    }, &failure));

    try std.testing.expect(failure.kind == .protocol);
    try std.testing.expect(std.mem.indexOf(u8, failure.message, "id") != null);
}

test "diff reports a watchdog timeout as timeout" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var threaded: std.Io.Threaded = undefined;
    const io = newIo(&threaded);
    defer threaded.deinit();

    var failure: diff.Failure = .{};
    try std.testing.expectError(error.Process, diff.run(arena, io, .{
        .cases_path = test_options.cases_path,
        .mode = .live,
        .original_argv = &.{ test_options.helper_path, "ok" },
        .port_argv = &.{ test_options.helper_path, "sleep" },
        .timeout_ms = 250,
    }, &failure));

    try std.testing.expect(failure.kind == .timeout);
    try std.testing.expectEqualStrings("1", failure.case_label.?);
    try std.testing.expect(std.mem.indexOf(u8, failure.message, "timed out") != null);
}

test "diff reports driver_exit with a stable case label" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var threaded: std.Io.Threaded = undefined;
    const io = newIo(&threaded);
    defer threaded.deinit();

    var failure: diff.Failure = .{};
    try std.testing.expectError(error.Process, diff.run(arena, io, .{
        .cases_path = test_options.cases_path,
        .mode = .live,
        .original_argv = &.{ test_options.helper_path, "ok" },
        .port_argv = &.{ test_options.helper_path, "exit" },
        .timeout_ms = 5_000,
    }, &failure));

    try std.testing.expect(failure.kind == .process);
    try std.testing.expectEqualStrings("1", failure.case_label.?);
    try std.testing.expect(std.mem.indexOf(u8, failure.message, "driver_exit") != null);
}

test "missing response is driver_exit, not pass" {
    var threaded: std.Io.Threaded = undefined;
    const io = newIo(&threaded);
    defer threaded.deinit();

    var driver = try runner.Driver.create(std.testing.allocator, io, .{
        .argv = &.{ test_options.helper_path, "exit" },
        .timeout_ms = 2_000,
    });
    defer driver.deinit();

    try std.testing.expectError(
        error.EndOfStream,
        driver.request(std.testing.allocator, "{\"id\":1,\"fn\":\"ping\"}"),
    );
    driver.waitForExit();
    try std.testing.expectEqual(@as(u8, 0), driver.term.?.exited);
}

test "non-JSON response is a harness error" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var threaded: std.Io.Threaded = undefined;
    const io = newIo(&threaded);
    defer threaded.deinit();

    var driver = try runner.Driver.create(std.testing.allocator, io, .{
        .argv = &.{ test_options.helper_path, "badjson" },
        .timeout_ms = 2_000,
    });
    defer driver.deinit();

    const line = try driver.request(std.testing.allocator, "{\"id\":1,\"fn\":\"ping\"}");
    defer std.testing.allocator.free(line);
    try std.testing.expectError(error.SyntaxError, diff.parseOutcome(arena, line));
}

test "malformed driver response is reported as malformed, not an id mismatch" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var threaded: std.Io.Threaded = undefined;
    const io = newIo(&threaded);
    defer threaded.deinit();

    var failure: diff.Failure = .{};
    try std.testing.expectError(error.Harness, diff.run(arena, io, .{
        .cases_path = test_options.cases_path,
        .mode = .live,
        .original_argv = &.{ test_options.helper_path, "badjson" },
        .port_argv = &.{ test_options.helper_path, "ok" },
        .timeout_ms = 5_000,
    }, &failure));

    try std.testing.expect(failure.kind == .protocol);
    try std.testing.expect(std.mem.indexOf(u8, failure.message, "malformed") != null);
    try std.testing.expect(std.mem.indexOf(u8, failure.message, "id") == null);
}

test "stderr flood does not deadlock" {
    var threaded: std.Io.Threaded = undefined;
    const io = newIo(&threaded);
    defer threaded.deinit();

    var driver = try runner.Driver.create(std.testing.allocator, io, .{
        .argv = &.{ test_options.helper_path, "stderr-flood" },
        .timeout_ms = 5_000,
    });
    defer driver.deinit();

    const line = try driver.request(std.testing.allocator, "{\"id\":1,\"fn\":\"ping\"}");
    defer std.testing.allocator.free(line);
    try std.testing.expect(std.mem.indexOf(u8, line, "\"pong\"") != null);

    driver.waitForExit();
    const tail = try driver.stderrTail(std.testing.allocator);
    defer std.testing.allocator.free(tail);
    try std.testing.expect(driver.stderrTotal() >= 256 * 1024);
    try std.testing.expect(std.mem.endsWith(u8, tail, "stderr-flood-end\n"));
    try std.testing.expectEqual(@as(usize, runner.stderr_tail_limit), tail.len);
}

test "sleeping driver is killed by the watchdog" {
    var threaded: std.Io.Threaded = undefined;
    const io = newIo(&threaded);
    defer threaded.deinit();

    var driver = try runner.Driver.create(std.testing.allocator, io, .{
        .argv = &.{ test_options.helper_path, "sleep" },
        .timeout_ms = 250,
    });
    defer driver.deinit();

    const started = std.Io.Timestamp.now(io, .awake);
    try std.testing.expectError(
        error.Timeout,
        driver.request(std.testing.allocator, "{\"id\":1,\"fn\":\"ping\"}"),
    );
    const elapsed_ms = started.durationTo(std.Io.Timestamp.now(io, .awake)).toMilliseconds();
    try std.testing.expect(elapsed_ms >= 200);
    try std.testing.expect(elapsed_ms < 5_000);

    driver.waitForExit();
}

test "process-tree mode is terminated as a unit" {
    var threaded: std.Io.Threaded = undefined;
    const io = newIo(&threaded);
    defer threaded.deinit();

    var driver = try runner.Driver.create(std.testing.allocator, io, .{
        .argv = &.{ test_options.helper_path, "tree" },
        .timeout_ms = 250,
    });
    defer driver.deinit();

    try std.testing.expectError(
        error.Timeout,
        driver.request(std.testing.allocator, "{\"id\":1,\"fn\":\"ping\"}"),
    );
    driver.waitForExit();
    // The grandchild inherits stderr; if the tree kill failed, waitForExit
    // would still be blocked here and this test would time out.
}
