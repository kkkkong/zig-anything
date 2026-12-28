//! MCP `bench` tool.
//!
//! By default bench measures spawn/IPC/replay speed and stays unverified. With
//! `verify:true` it runs a separate live pass comparing original and port
//! outputs using diff's canonical comparison semantics.

const std = @import("std");
const tool = @import("tool.zig");
const unit_tool = @import("unit_tool.zig");
const runner_core = @import("runner_core");
const runner_failure = @import("runner_failure.zig");

const bench = runner_core.bench;

const default_timeout_ms: u64 = 30_000;
const max_timeout_ms: u64 = 600_000;

const allowed_args = [_][]const u8{
    "root",
    "unit",
    "rounds",
    "warmup",
    "ping_samples",
    "cold_runs",
    "timeout_ms",
    "verify",
};

const Args = struct {
    root: []const u8 = ".",
    unit: []const u8 = "slugify",
    rounds: u64 = 3,
    warmup: u64 = 1,
    ping_samples: u64 = 200,
    cold_runs: u64 = 3,
    timeout_ms: u64 = default_timeout_ms,
    verify: bool = false,
};

const PercentilesOut = struct {
    p50: u64,
    p95: u64,
    p99: u64,
};

const SamplesOut = struct {
    cold_start: u64,
    ipc: u64,
    per_case: u64,
};

const SideOut = struct {
    cold_start_ms: f64,
    ipc_us: PercentilesOut,
    per_case_us: PercentilesOut,
    pure_execution_us: u64,
    throughput: f64,
    elapsed_ms: f64,
    samples: SamplesOut,
};

const BenchOut = struct {
    unit: []const u8,
    original: SideOut,
    port: SideOut,
    verdict: []const u8,
    verified: bool,
    verification: []const u8,
    total_cases: u64,
    verified_cases: u64,
    mismatched_cases: u64,
};

pub fn run(ctx: *tool.Context, args: std.json.Value) !tool.Outcome {
    if (args != .object) return usageOutcome(ctx, "arguments must be an object", .{});
    if (tool.unknownKey(args, &allowed_args)) |key| {
        return usageOutcome(ctx, "unknown argument '{s}'", .{key});
    }

    const parsed = parseArgs(args) catch |err| {
        return switch (err) {
            error.ExpectedString => usageOutcome(ctx, "root and unit must be strings", .{}),
            error.ExpectedBool => usageOutcome(ctx, "verify must be a boolean", .{}),
            error.ExpectedInteger => usageOutcome(
                ctx,
                "rounds, warmup, ping_samples, cold_runs, and timeout_ms must be integers",
                .{},
            ),
            error.OutOfRange => usageOutcome(
                ctx,
                "rounds/warmup/ping_samples/cold_runs/timeout_ms are out of range",
                .{},
            ),
        };
    };
    if (parsed.root.len == 0) return usageOutcome(ctx, "root must not be empty", .{});
    if (parsed.unit.len == 0) return usageOutcome(ctx, "unit must not be empty", .{});

    const resolution = try unit_tool.resolve(ctx, parsed.root, parsed.unit, .{});
    const resolved = switch (resolution) {
        .ok => |resolved| resolved,
        .fail => |mapped| return .{ .fail = mapped },
    };

    var failure: bench.Failure = .{};
    var result = bench.run(ctx.gpa, ctx.io, .{
        .unit = resolved.unit,
        .cases_path = resolved.cases_path,
        .original_argv = resolved.original_argv,
        .port_argv = resolved.port_argv,
        .timeout_ms = parsed.timeout_ms,
        .rounds = @intCast(parsed.rounds),
        .warmup = @intCast(parsed.warmup),
        .ping_samples = @intCast(parsed.ping_samples),
        .cold_runs = @intCast(parsed.cold_runs),
        .verify = parsed.verify,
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

    const data = try resultData(ctx.arena, &result);
    const summary = try summaryText(ctx.arena, parsed.verify, &result);

    return .{ .ok = .{ .summary = summary, .data = data } };
}

fn summaryText(
    arena: std.mem.Allocator,
    verify_requested: bool,
    result: *const bench.Result,
) ![]const u8 {
    if (!verify_requested) {
        return std.fmt.allocPrint(
            arena,
            "bench: {s} (UNVERIFIED: outputs were not compared; run diff first)",
            .{result.unit},
        );
    }
    if (result.verified) {
        return std.fmt.allocPrint(
            arena,
            "bench: {s} (VERIFIED: outputs matched for {d} cases)",
            .{ result.unit, result.total_cases },
        );
    }
    return std.fmt.allocPrint(
        arena,
        "bench: {s} (MISMATCH: {d}/{d} cases differed; run diff for details)",
        .{ result.unit, result.mismatched_cases, result.total_cases },
    );
}

const ParseError = tool.ArgumentError || error{ExpectedBool};

fn parseArgs(args: std.json.Value) ParseError!Args {
    return .{
        .root = (try tool.strictString(args, "root")) orelse ".",
        .unit = (try tool.strictString(args, "unit")) orelse "slugify",
        .rounds = (try tool.strictUint(args, "rounds", 1, 1_000)) orelse 3,
        .warmup = (try tool.strictUint(args, "warmup", 0, 1_000)) orelse 1,
        .ping_samples = (try tool.strictUint(args, "ping_samples", 1, 100_000)) orelse 200,
        .cold_runs = (try tool.strictUint(args, "cold_runs", 1, 100)) orelse 3,
        .timeout_ms = (try tool.strictUint(args, "timeout_ms", 1, max_timeout_ms)) orelse default_timeout_ms,
        .verify = (try strictBool(args, "verify")) orelse false,
    };
}

fn strictBool(value: std.json.Value, key: []const u8) error{ExpectedBool}!?bool {
    const found = tool.get(value, key) orelse return null;
    return switch (found) {
        .bool => |flag| flag,
        else => error.ExpectedBool,
    };
}

fn resultData(arena: std.mem.Allocator, result: *const bench.Result) !std.json.Value {
    const output = try toOutput(arena, result);
    const bytes = try std.json.Stringify.valueAlloc(arena, output, .{});
    return std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        bytes,
        .{ .allocate = .alloc_always },
    );
}

fn toOutput(arena: std.mem.Allocator, result: *const bench.Result) !BenchOut {
    const verification = if (!result.verify)
        "bench measures speed only; run diff to compare outputs"
    else if (result.verified)
        try std.fmt.allocPrint(
            arena,
            "outputs matched for {d} cases (live diff)",
            .{result.total_cases},
        )
    else
        try std.fmt.allocPrint(
            arena,
            "outputs differed for {d} of {d} cases; run diff for details",
            .{ result.mismatched_cases, result.total_cases },
        );
    return .{
        .unit = result.unit,
        .original = toSide(result.original),
        .port = toSide(result.port),
        .verdict = result.verdict,
        .verified = result.verified,
        .verification = verification,
        .total_cases = result.total_cases,
        .verified_cases = result.verified_cases,
        .mismatched_cases = result.mismatched_cases,
    };
}

fn toSide(side: bench.Side) SideOut {
    return .{
        .cold_start_ms = side.cold_start_ms,
        .ipc_us = .{
            .p50 = side.ipc_us.p50,
            .p95 = side.ipc_us.p95,
            .p99 = side.ipc_us.p99,
        },
        .per_case_us = .{
            .p50 = side.per_case_us.p50,
            .p95 = side.per_case_us.p95,
            .p99 = side.per_case_us.p99,
        },
        .pure_execution_us = side.pure_execution_us,
        .throughput = side.throughput,
        .elapsed_ms = side.elapsed_ms,
        .samples = .{
            .cold_start = side.samples.cold_start,
            .ipc = side.samples.ipc,
            .per_case = side.samples.per_case,
        },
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

test "bench rejects non-object arguments" {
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

test "bench rejects unknown arguments" {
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

test "bench returns ZA_E_NOT_FOUND for an unknown unit" {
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

test "bench rejects non-boolean verify" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();

    const string_outcome = try run(&ctx, .{ .object = try objectWith(&ctx, "verify", .{ .string = "yes" }) });
    const string_failure = switch (string_outcome) {
        .fail => |failure| failure,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_USAGE", string_failure.code);
    try std.testing.expect(std.mem.indexOf(u8, string_failure.message, "verify") != null);

    const int_outcome = try run(&ctx, .{ .object = try objectWith(&ctx, "verify", .{ .integer = 1 }) });
    const int_failure = switch (int_outcome) {
        .fail => |failure| failure,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_USAGE", int_failure.code);
}

test "bench parses verify default and explicit booleans" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const empty = try parseArgs(.{ .object = .empty });
    try std.testing.expect(!empty.verify);

    var false_obj: std.json.ObjectMap = .empty;
    try false_obj.put(arena, "verify", .{ .bool = false });
    const explicit_false = try parseArgs(.{ .object = false_obj });
    try std.testing.expect(!explicit_false.verify);

    var true_obj: std.json.ObjectMap = .empty;
    try true_obj.put(arena, "verify", .{ .bool = true });
    const explicit_true = try parseArgs(.{ .object = true_obj });
    try std.testing.expect(explicit_true.verify);
}

fn dummySide() bench.Side {
    return .{
        .cold_start_ms = 1.0,
        .ipc_us = .{ .p50 = 1, .p95 = 2, .p99 = 3 },
        .per_case_us = .{ .p50 = 4, .p95 = 5, .p99 = 6 },
        .pure_execution_us = 3,
        .throughput = 10.0,
        .elapsed_ms = 2.0,
        .samples = .{ .cold_start = 1, .ipc = 2, .per_case = 21 },
    };
}

test "bench output keeps unverified and verified contract fields" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var dummy_arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer dummy_arena.deinit();

    var result = bench.Result{
        .unit = "slugify",
        .original = dummySide(),
        .port = dummySide(),
        .verdict = "ship",
        .verify = false,
        .verified = false,
        .total_cases = 21,
        .verified_cases = 0,
        .mismatched_cases = 0,
        .arena = &dummy_arena,
    };
    const unverified = try toOutput(arena, &result);
    try std.testing.expect(!unverified.verified);
    try std.testing.expectEqualStrings("ship", unverified.verdict);
    try std.testing.expectEqualStrings(
        "bench measures speed only; run diff to compare outputs",
        unverified.verification,
    );
    try std.testing.expectEqual(@as(u64, 21), unverified.total_cases);
    try std.testing.expectEqual(@as(u64, 0), unverified.verified_cases);
    try std.testing.expectEqual(@as(u64, 0), unverified.mismatched_cases);

    result.verify = true;
    result.verified = true;
    result.verified_cases = 21;
    result.verdict = "ship";
    const verified = try toOutput(arena, &result);
    try std.testing.expect(verified.verified);
    try std.testing.expectEqualStrings("ship", verified.verdict);
    try std.testing.expectEqualStrings("outputs matched for 21 cases (live diff)", verified.verification);
    try std.testing.expectEqual(@as(u64, 21), verified.verified_cases);

    result.verified = false;
    result.verified_cases = 18;
    result.mismatched_cases = 3;
    result.verdict = "mismatch";
    const mismatched = try toOutput(arena, &result);
    try std.testing.expect(!mismatched.verified);
    try std.testing.expectEqualStrings("mismatch", mismatched.verdict);
    try std.testing.expectEqualStrings(
        "outputs differed for 3 of 21 cases; run diff for details",
        mismatched.verification,
    );
    try std.testing.expectEqual(@as(u64, 3), mismatched.mismatched_cases);

    result.verified = false;
    result.verified_cases = 20;
    result.mismatched_cases = 0;
    result.verdict = "ship";
    const incomplete = try toOutput(arena, &result);
    try std.testing.expect(!incomplete.verified);
    try std.testing.expectEqualStrings(
        "outputs differed for 0 of 21 cases; run diff for details",
        incomplete.verification,
    );
    try std.testing.expectEqual(@as(u64, 0), incomplete.mismatched_cases);
    try std.testing.expectEqualStrings(
        "bench: slugify (MISMATCH: 0/21 cases differed; run diff for details)",
        try summaryText(arena, true, &result),
    );

    result.verified = false;
    result.verified_cases = 18;
    result.mismatched_cases = 3;
    result.verdict = "mismatch";
    const data = try resultData(arena, &result);
    try std.testing.expectEqualStrings("mismatch", tool.getString(data, "verdict").?);
    try std.testing.expectEqual(false, tool.getBool(data, "verified").?);
    try std.testing.expectEqual(@as(i64, 21), tool.getInt(data, "total_cases").?);
    try std.testing.expectEqual(@as(i64, 18), tool.getInt(data, "verified_cases").?);
    try std.testing.expectEqual(@as(i64, 3), tool.getInt(data, "mismatched_cases").?);
}
