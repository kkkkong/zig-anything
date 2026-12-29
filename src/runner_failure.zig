//! Maps runner failures onto the stable MCP tool error envelope.
//!
//! The mapping is deliberately explicit:
//!   - usage errors                -> ZA_E_USAGE
//!   - driver/timeout deadline     -> ZA_E_TIMEOUT
//!   - driver exit/crash           -> ZA_E_ABORT
//!   - malformed response/id       -> ZA_E_ABORT (protocol violation)
//!   - invalid cases/expect data   -> ZA_E_INTERNAL (harness/data problem)
//!
//! A protocol violation is reported as `ZA_E_ABORT` rather than
//! `ZA_E_INTERNAL`: the port or original driver broke its wire contract, which
//! is a defect in the code under test, not in zig-anything.

const std = @import("std");
const tool = @import("tool.zig");
const runner_core = @import("runner_core");
const secret_redact = @import("secret_redact.zig");

pub fn codeFor(kind: runner_core.diff.FailureKind) []const u8 {
    return switch (kind) {
        .usage => "ZA_E_USAGE",
        .timeout => "ZA_E_TIMEOUT",
        .stale => "ZA_E_STALE",
        .process, .protocol => "ZA_E_ABORT",
        .harness, .none => "ZA_E_INTERNAL",
    };
}

pub fn toOutcome(
    ctx: *tool.Context,
    kind: runner_core.diff.FailureKind,
    message: []const u8,
    case_label: ?[]const u8,
    stderr_tail: []const u8,
    stderr_total: u64,
    err: anyerror,
) !tool.Outcome {
    const hint: ?[]const u8 = if (case_label) |label|
        try std.fmt.allocPrint(ctx.arena, "case {s}", .{label})
    else switch (kind) {
        .timeout => "increase timeout_ms or fix the driver's blocking call",
        .process => "check that the original and port drivers start and stay alive",
        .protocol => "the driver must return one JSON object per request with the matching id",
        else => null,
    };

    return buildOutcome(ctx, codeFor(kind), message, stderr_tail, stderr_total, err, hint);
}

/// Record-specific mapping: a failure while running the original is a
/// `ZA_E_RECORD` problem, not a port abort. Write failures are `ZA_E_IO`.
pub fn toRecordOutcome(
    ctx: *tool.Context,
    kind: runner_core.diff.FailureKind,
    message: []const u8,
    case_label: ?[]const u8,
    stderr_tail: []const u8,
    stderr_total: u64,
    err: anyerror,
) !tool.Outcome {
    const code: []const u8 = if (err == error.WriteFailed)
        "ZA_E_IO"
    else switch (kind) {
        .usage => "ZA_E_USAGE",
        .timeout => "ZA_E_TIMEOUT",
        .stale => "ZA_E_STALE",
        .process, .protocol, .harness => "ZA_E_RECORD",
        .none => "ZA_E_INTERNAL",
    };

    const hint: ?[]const u8 = if (case_label) |label|
        try std.fmt.allocPrint(ctx.arena, "case {s}", .{label})
    else switch (kind) {
        .timeout => "increase timeout_ms or fix the original driver's blocking call",
        .stale => "re-record after the original source changes",
        .process, .protocol => "check the original driver and its JSONL responses",
        else => null,
    };

    return buildOutcome(ctx, code, message, stderr_tail, stderr_total, err, hint);
}

fn buildOutcome(
    ctx: *tool.Context,
    code: []const u8,
    message: []const u8,
    stderr_tail: []const u8,
    stderr_total: u64,
    err: anyerror,
    hint: ?[]const u8,
) !tool.Outcome {
    // `message` belongs to the caller's failure arena, which is released when
    // this function returns. Always copy it into the request arena. Redaction
    // is applied to both the message and the stderr tail before composing the
    // diagnostic so neither surface can leak a recognized secret.
    const raw_base = if (message.len > 0)
        message
    else
        try std.fmt.allocPrint(ctx.arena, "runner failed: {s}", .{@errorName(err)});
    const base = try secret_redact.redact(ctx.arena, raw_base);

    const complete = if (stderr_tail.len > 0) blk: {
        const redacted_stderr = try secret_redact.redact(ctx.arena, stderr_tail);
        break :blk try std.fmt.allocPrint(
            ctx.arena,
            "{s}\nstderr (last {d} of {d} bytes):\n{s}",
            .{ base, stderr_tail.len, stderr_total, redacted_stderr },
        );
    } else base;

    return tool.fail(code, complete, hint);
}

test "record failures map to ZA_E_RECORD, ZA_E_TIMEOUT, and ZA_E_IO" {
    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    var environ_map = std.process.Environ.Map.init(std.testing.allocator);
    defer environ_map.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    var ctx = tool.Context{
        .arena = arena.allocator(),
        .gpa = std.testing.allocator,
        .io = threaded.io(),
        .environ_map = &environ_map,
        .tool_count = 5,
    };

    const crashed = try toRecordOutcome(&ctx, .process, "driver exited", "1", "", 0, error.Process);
    try std.testing.expectEqualStrings("ZA_E_RECORD", crashed.fail.code);
    const timed_out = try toRecordOutcome(&ctx, .timeout, "timed out", "1", "", 0, error.Process);
    try std.testing.expectEqualStrings("ZA_E_TIMEOUT", timed_out.fail.code);
    const unmet = try toRecordOutcome(&ctx, .harness, "cannot write", null, "", 0, error.WriteFailed);
    try std.testing.expectEqualStrings("ZA_E_IO", unmet.fail.code);
}

test "runner failure kinds map to stable codes" {
    try std.testing.expectEqualStrings("ZA_E_USAGE", codeFor(.usage));
    try std.testing.expectEqualStrings("ZA_E_TIMEOUT", codeFor(.timeout));
    try std.testing.expectEqualStrings("ZA_E_STALE", codeFor(.stale));
    try std.testing.expectEqualStrings("ZA_E_ABORT", codeFor(.process));
    try std.testing.expectEqualStrings("ZA_E_ABORT", codeFor(.protocol));
    try std.testing.expectEqualStrings("ZA_E_INTERNAL", codeFor(.harness));
    try std.testing.expectEqualStrings("ZA_E_INTERNAL", codeFor(.none));
}

test "a wrong-id protocol failure is ZA_E_ABORT with a case hint" {
    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    var environ_map = std.process.Environ.Map.init(std.testing.allocator);
    defer environ_map.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    var ctx = tool.Context{
        .arena = arena.allocator(),
        .gpa = std.testing.allocator,
        .io = threaded.io(),
        .environ_map = &environ_map,
        .tool_count = 4,
    };

    const outcome = try toOutcome(
        &ctx,
        .protocol,
        "port response id does not match the request id",
        "7",
        "",
        0,
        error.Harness,
    );
    const failure = switch (outcome) {
        .fail => |failure| failure,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_ABORT", failure.code);
    try std.testing.expectEqualStrings("case 7", failure.hint.?);
}

test "toOutcome copies the borrowed failure message" {
    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    var environ_map = std.process.Environ.Map.init(std.testing.allocator);
    defer environ_map.deinit();

    var ctx = tool.Context{
        .arena = std.testing.allocator,
        .gpa = std.testing.allocator,
        .io = threaded.io(),
        .environ_map = &environ_map,
        .tool_count = 4,
    };

    const borrowed = try std.testing.allocator.dupe(u8, "driver exploded");
    const outcome = try toOutcome(&ctx, .process, borrowed, null, "", 0, error.Process);
    // Simulate the runner freeing its result arena before the MCP response is
    // serialized.
    std.testing.allocator.free(borrowed);

    const failure = switch (outcome) {
        .fail => |failure| failure,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_ABORT", failure.code);
    try std.testing.expectEqualStrings("driver exploded", failure.message);
    std.testing.allocator.free(failure.message);
}

test "runner failures redact secrets in the message and stderr tail" {
    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    var environ_map = std.process.Environ.Map.init(std.testing.allocator);
    defer environ_map.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    var ctx = tool.Context{
        .arena = arena.allocator(),
        .gpa = std.testing.allocator,
        .io = threaded.io(),
        .environ_map = &environ_map,
        .tool_count = 4,
    };

    const stderr_tail =
        "fatal: token AKIAIOSFODNN7EXAMPLE\n" ++
        "Authorization: Bearer abcdefgh1234\n" ++
        "password=\"hunter2\"\n" ++
        "kept C:\\repo\\src\\main.zig";
    const outcome = try toOutcome(
        &ctx,
        .process,
        "driver failed with password=hunter2",
        null,
        stderr_tail,
        128,
        error.Process,
    );
    const failure = switch (outcome) {
        .fail => |failure| failure,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_ABORT", failure.code);
    try std.testing.expect(std.mem.indexOf(u8, failure.message, "hunter2") == null);
    try std.testing.expect(std.mem.indexOf(u8, failure.message, "AKIAIOSFODNN7EXAMPLE") == null);
    try std.testing.expect(std.mem.indexOf(u8, failure.message, "abcdefgh1234") == null);
    try std.testing.expect(std.mem.indexOf(u8, failure.message, "driver failed with password=[REDACTED:credential]") != null);
    try std.testing.expect(std.mem.indexOf(u8, failure.message, "fatal: token [REDACTED:aws_access_key_id]") != null);
    try std.testing.expect(std.mem.indexOf(u8, failure.message, "Authorization: Bearer [REDACTED:bearer_token]") != null);
    try std.testing.expect(std.mem.indexOf(u8, failure.message, "password=\"[REDACTED:credential]\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, failure.message, "kept C:\\repo\\src\\main.zig") != null);
    try std.testing.expect(std.mem.indexOf(u8, failure.message, "stderr (last ") != null);
    try std.testing.expect(std.mem.indexOf(u8, failure.message, " of 128 bytes):") != null);
}
