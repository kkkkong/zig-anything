//! MCP `bench` tool.
//!
//! Bench is intentionally marked unverified: it measures spawn/IPC/replay
//! speed, but does not compare outputs. Callers must run `diff` first or use
//! the future `bench --verify` mode.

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
};

const Args = struct {
    root: []const u8 = ".",
    unit: []const u8 = "slugify",
    rounds: u64 = 3,
    warmup: u64 = 1,
    ping_samples: u64 = 200,
    cold_runs: u64 = 3,
    timeout_ms: u64 = default_timeout_ms,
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
    /// Bench measures time only; output equivalence is `diff`'s job.
    verified: bool,
    verification: []const u8,
};

pub fn run(ctx: *tool.Context, args: std.json.Value) !tool.Outcome {
    if (args != .object) return usageOutcome(ctx, "arguments must be an object", .{});
    if (tool.unknownKey(args, &allowed_args)) |key| {
        return usageOutcome(ctx, "unknown argument '{s}'", .{key});
    }

    const parsed = parseArgs(args) catch |err| {
        return switch (err) {
            error.ExpectedString => usageOutcome(ctx, "root and unit must be strings", .{}),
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
    }, &failure) catch |err| {
        defer failure.deinit(ctx.gpa);
        return runner_failure.toOutcome(
            ctx,
            failure.kind,
            failure.message,
            null,
            failure.stderr_tail,
            failure.stderr_total,
            err,
        );
    };
    defer result.deinit(ctx.gpa);

    const data = try resultData(ctx.arena, &result);
    const summary = try std.fmt.allocPrint(
        ctx.arena,
        "bench: {s} (UNVERIFIED: outputs were not compared; run diff first)",
        .{result.unit},
    );

    return .{ .ok = .{ .summary = summary, .data = data } };
}

fn parseArgs(args: std.json.Value) tool.ArgumentError!Args {
    return .{
        .root = (try tool.strictString(args, "root")) orelse ".",
        .unit = (try tool.strictString(args, "unit")) orelse "slugify",
        .rounds = (try tool.strictUint(args, "rounds", 1, 1_000)) orelse 3,
        .warmup = (try tool.strictUint(args, "warmup", 0, 1_000)) orelse 1,
        .ping_samples = (try tool.strictUint(args, "ping_samples", 1, 100_000)) orelse 200,
        .cold_runs = (try tool.strictUint(args, "cold_runs", 1, 100)) orelse 3,
        .timeout_ms = (try tool.strictUint(args, "timeout_ms", 1, max_timeout_ms)) orelse default_timeout_ms,
    };
}

fn resultData(arena: std.mem.Allocator, result: *const bench.Result) !std.json.Value {
    const output = toOutput(result);
    const bytes = try std.json.Stringify.valueAlloc(arena, output, .{});
    return std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        bytes,
        .{ .allocate = .alloc_always },
    );
}

fn toOutput(result: *const bench.Result) BenchOut {
    return .{
        .unit = result.unit,
        .original = toSide(result.original),
        .port = toSide(result.port),
        .verdict = result.verdict,
        .verified = false,
        .verification = "bench measures speed only; run diff to compare outputs",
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
