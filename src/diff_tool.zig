//! MCP `diff` tool: live replay of the original and the Zig port.
//!
//! This tool owns the translation between `runner_core.diff.Result` and the
//! response arena. Runner results live in their own arena and are released
//! immediately after the JSON data has been copied into the request arena.

const std = @import("std");
const tool = @import("tool.zig");
const units = @import("units.zig");
const unit_tool = @import("unit_tool.zig");
const diff_data = @import("diff_data.zig");
const runner_core = @import("runner_core");
const runner_failure = @import("runner_failure.zig");

const diff = runner_core.diff;

const default_timeout_ms: u64 = 30_000;
const max_timeout_ms: u64 = 600_000;

const allowed_args = [_][]const u8{ "root", "unit", "only", "mode", "timeout_ms" };

const Args = struct {
    root: []const u8 = ".",
    unit: []const u8 = "slugify",
    only: ?[]const u8 = null,
    mode: diff.Mode = .auto,
    timeout_ms: u64 = default_timeout_ms,
};

pub fn run(ctx: *tool.Context, args: std.json.Value) !tool.Outcome {
    if (args != .object) return usageOutcome(ctx, "arguments must be an object", .{});
    if (tool.unknownKey(args, &allowed_args)) |key| {
        return usageOutcome(ctx, "unknown argument '{s}'", .{key});
    }

    const parsed = parseArgs(args) catch |err| {
        return switch (err) {
            error.ExpectedString => usageOutcome(ctx, "root, unit, only, and mode must be strings", .{}),
            error.ExpectedMode => usageOutcome(ctx, "mode must be one of: auto, live, recorded", .{}),
            error.ExpectedInteger => usageOutcome(ctx, "timeout_ms must be an integer", .{}),
            error.OutOfRange => usageOutcome(ctx, "timeout_ms must be between 1 and {d}", .{max_timeout_ms}),
        };
    };
    if (parsed.root.len == 0) return usageOutcome(ctx, "root must not be empty", .{});
    if (parsed.unit.len == 0) return usageOutcome(ctx, "unit must not be empty", .{});
    if (parsed.only) |only| {
        if (only.len == 0) return usageOutcome(ctx, "only must not be empty", .{});
    }

    const needs: units.Needs = switch (parsed.mode) {
        .recorded => .{ .cases = .recorded, .original = false, .port = true },
        .live, .auto => .{},
    };
    const resolution = try unit_tool.resolve(ctx, parsed.root, parsed.unit, needs);
    const resolved = switch (resolution) {
        .ok => |resolved| resolved,
        .fail => |mapped| return .{ .fail = mapped },
    };

    var failure: diff.Failure = .{};
    var result = diff.run(ctx.gpa, ctx.io, .{
        .unit = resolved.unit,
        .cases_path = resolved.cases_path,
        .mode = parsed.mode,
        .original_argv = if (parsed.mode == .recorded) null else resolved.original_argv,
        .port_argv = resolved.port_argv,
        .timeout_ms = parsed.timeout_ms,
        .only = parsed.only,
        .source_paths = resolved.source_paths,
        .allow_stale = false,
        .repro_command = "zig-anything diff",
    }, &failure) catch |err| {
        defer failure.deinit(ctx.gpa);
        return runner_failure.toOutcome(
            ctx,
            failure.kind,
            failure.message,
            failure.case_label,
            failure.stderr_tail,
            failure.stderr_total,
            err,
        );
    };
    defer result.deinit(ctx.gpa);

    const data = try diff_data.resultData(ctx.arena, &result);
    const summary = if (result.failed == 0)
        try std.fmt.allocPrint(
            ctx.arena,
            "diff: {s} PASS ({d}/{d} cases, {s}, skipped {d})",
            .{ result.unit, result.passed, result.total, @tagName(parsed.mode), result.skipped },
        )
    else
        try std.fmt.allocPrint(
            ctx.arena,
            "diff: {s} FAIL ({d}/{d} cases, {s}, {d} mismatch group(s))",
            .{ result.unit, result.failed, result.total, @tagName(parsed.mode), result.mismatches.len },
        );

    return .{ .ok = .{ .summary = summary, .data = data } };
}

const ParseError = tool.ArgumentError || error{ExpectedMode};

fn parseArgs(args: std.json.Value) ParseError!Args {
    const mode_text = (try tool.strictString(args, "mode")) orelse "auto";
    const mode = std.meta.stringToEnum(diff.Mode, mode_text) orelse return error.ExpectedMode;
    return .{
        .root = (try tool.strictString(args, "root")) orelse ".",
        .unit = (try tool.strictString(args, "unit")) orelse "slugify",
        .only = try tool.strictString(args, "only"),
        .mode = mode,
        .timeout_ms = (try tool.strictUint(args, "timeout_ms", 1, max_timeout_ms)) orelse default_timeout_ms,
    };
}

fn usageOutcome(
    ctx: *tool.Context,
    comptime format: []const u8,
    args: anytype,
) !tool.Outcome {
    const message = try std.fmt.allocPrint(ctx.arena, format, args);
    return tool.fail("ZA_E_USAGE", message, null);
}

const TestHarness = struct {
    threaded: std.Io.Threaded,
    environ_map: std.process.Environ.Map,
    arena: std.heap.ArenaAllocator,

    fn init(self: *TestHarness) !void {
        self.threaded = .init(std.testing.allocator, .{});
        errdefer self.threaded.deinit();
        self.environ_map = std.process.Environ.Map.init(std.testing.allocator);
        errdefer self.environ_map.deinit();
        self.arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    }

    fn deinit(self: *TestHarness) void {
        self.arena.deinit();
        self.environ_map.deinit();
        self.threaded.deinit();
    }

    fn context(self: *TestHarness) tool.Context {
        return .{
            .arena = self.arena.allocator(),
            .gpa = std.testing.allocator,
            .io = self.threaded.io(),
            .environ_map = &self.environ_map,
            .tool_count = 4,
        };
    }
};

test "diff rejects non-object arguments" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();

    const null_outcome = try run(&ctx, .null);
    const null_failure = switch (null_outcome) {
        .fail => |failure| failure,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_USAGE", null_failure.code);

    const string_outcome = try run(&ctx, .{ .string = "not an object" });
    const string_failure = switch (string_outcome) {
        .fail => |failure| failure,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_USAGE", string_failure.code);
}

test "diff rejects unknown arguments" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();

    const outcome = try run(&ctx, .{ .object = try objectWith(&ctx, "bogus", .{ .integer = 1 }) });
    const failure = switch (outcome) {
        .fail => |failure| failure,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_USAGE", failure.code);
}

test "diff rejects non-integer timeout" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();

    const outcome = try run(&ctx, .{ .object = try objectWith(&ctx, "timeout_ms", .{ .string = "soon" }) });
    const failure = switch (outcome) {
        .fail => |failure| failure,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_USAGE", failure.code);
}

test "diff rejects an unknown mode" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();

    const outcome = try run(&ctx, .{ .object = try objectWith(&ctx, "mode", .{ .string = "sideways" }) });
    const failure = switch (outcome) {
        .fail => |failure| failure,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_USAGE", failure.code);
}

test "diff returns ZA_E_NOT_FOUND for an unknown unit" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();

    const outcome = try run(&ctx, .{ .object = try objectWith(&ctx, "unit", .{ .string = "missing" }) });
    const failure = switch (outcome) {
        .fail => |failure| failure,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_NOT_FOUND", failure.code);
}

fn objectWith(ctx: *tool.Context, key: []const u8, value: std.json.Value) !std.json.ObjectMap {
    var object: std.json.ObjectMap = .empty;
    try object.put(ctx.arena, key, value);
    return object;
}
