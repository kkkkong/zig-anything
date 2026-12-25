//! `bench` subcommand.
//!
//! Three numbers are measured separately:
//!   1. cold start: spawn -> first `ping` response;
//!   2. IPC: repeated `ping` roundtrips in a warm process;
//!   3. per-case: one warmup pass, then `rounds` measured passes.
//!
//! Pure execution is reported only as the estimate `per_case_p50 - ipc_p50`,
//! and the raw numbers are always included.

const std = @import("std");
const runner = @import("runner.zig");
const diff = @import("diff.zig");

const Child = std.process.Child;

pub const Options = struct {
    unit: []const u8 = "unit",
    cases_path: []const u8,
    original_argv: []const []const u8,
    port_argv: []const []const u8,
    timeout_ms: u64 = 30_000,
    budget_ms: ?u64 = null,
    rounds: usize = 3,
    warmup: usize = 1,
    ping_samples: usize = 200,
    cold_runs: usize = 3,
};

pub const Percentiles = struct {
    p50: u64,
    p95: u64,
    p99: u64,
};

pub const Samples = struct {
    cold_start: u64,
    ipc: u64,
    per_case: u64,
};

pub const Side = struct {
    cold_start_ms: f64,
    ipc_us: Percentiles,
    per_case_us: Percentiles,
    /// Estimated pure execution: per-case p50 minus IPC p50, floored at zero.
    pure_execution_us: u64,
    throughput: f64,
    elapsed_ms: f64,
    samples: Samples,
};

pub const Result = struct {
    unit: []const u8,
    original: Side,
    port: Side,
    verdict: []const u8,
    /// Owns the replay/case allocations. Call deinit with the parent allocator.
    arena: *std.heap.ArenaAllocator,

    pub fn deinit(self: *Result, gpa: std.mem.Allocator) void {
        const arena = self.arena;
        arena.deinit();
        gpa.destroy(arena);
        self.* = undefined;
    }
};

pub const Failure = struct {
    kind: diff.FailureKind = .none,
    message: []const u8 = "",
    stderr_tail: []const u8 = "",
    stderr_total: u64 = 0,
    arena: ?*std.heap.ArenaAllocator = null,

    pub fn deinit(self: *Failure, gpa: std.mem.Allocator) void {
        if (self.arena) |arena| {
            arena.deinit();
            gpa.destroy(arena);
        }
        self.* = .{};
    }
};

pub const Error = error{ Usage, Process, Harness, WriteFailed } || std.mem.Allocator.Error;

pub fn validate(options: Options) ?[]const u8 {
    if (options.timeout_ms == 0) return "--timeout-ms must be at least 1";
    if (options.rounds == 0) return "--rounds must be at least 1";
    if (options.ping_samples == 0) return "--ping-samples must be at least 1";
    if (options.cold_runs == 0) return "--cold-runs must be at least 1";
    if (options.original_argv.len == 0) return "original driver argv is empty";
    if (options.port_argv.len == 0) return "port driver argv is empty";
    return null;
}

pub fn run(
    gpa: std.mem.Allocator,
    io: std.Io,
    options: Options,
    failure: *Failure,
) Error!Result {
    failure.* = .{};
    if (validate(options)) |message| {
        failure.kind = .usage;
        failure.message = message;
        return error.Usage;
    }

    const arena_state = try gpa.create(std.heap.ArenaAllocator);
    arena_state.* = .init(gpa);
    failure.arena = arena_state;
    const allocator = arena_state.allocator();

    const file_bytes = std.Io.Dir.cwd().readFileAlloc(
        io,
        options.cases_path,
        allocator,
        .limited(256 * 1024 * 1024),
    ) catch |err| {
        failure.kind = .usage;
        failure.message = try std.fmt.allocPrint(
            allocator,
            "cannot read cases file '{s}': {s}",
            .{ options.cases_path, @errorName(err) },
        );
        return error.Usage;
    };
    defer allocator.free(file_bytes);

    var cases = diff.loadCases(allocator, file_bytes) catch |err| {
        failure.kind = .harness;
        failure.message = try std.fmt.allocPrint(
            allocator,
            "invalid cases file '{s}': {s}",
            .{ options.cases_path, @errorName(err) },
        );
        return error.Harness;
    };
    defer diff.freeCases(allocator, &cases);

    if (cases.items.len == 0) {
        failure.kind = .usage;
        failure.message = "cases file contains no cases";
        return error.Usage;
    }

    const deadline: ?std.Io.Timestamp = if (options.budget_ms) |budget|
        std.Io.Timestamp.now(io, .awake).addDuration(std.Io.Duration.fromMilliseconds(@intCast(@min(
            budget,
            @as(u64, std.math.maxInt(i64)),
        ))))
    else
        null;

    const original = try measureSide(allocator, io, .{
        .argv = options.original_argv,
        .timeout_ms = options.timeout_ms,
        .deadline = deadline,
        .rounds = options.rounds,
        .warmup = options.warmup,
        .ping_samples = options.ping_samples,
        .cold_runs = options.cold_runs,
        .cases = cases.items,
        .side_name = "original",
    }, failure);

    const port = try measureSide(allocator, io, .{
        .argv = options.port_argv,
        .timeout_ms = options.timeout_ms,
        .deadline = deadline,
        .rounds = options.rounds,
        .warmup = options.warmup,
        .ping_samples = options.ping_samples,
        .cold_runs = options.cold_runs,
        .cases = cases.items,
        .side_name = "port",
    }, failure);

    failure.arena = null;
    return .{
        .unit = options.unit,
        .original = original,
        .port = port,
        .verdict = verdict(original, port),
        .arena = arena_state,
    };
}

fn verdict(original: Side, port: Side) []const u8 {
    if (original.per_case_us.p50 == 0 or port.per_case_us.p50 == 0) return "inconclusive";
    const ratio = @as(f64, @floatFromInt(port.per_case_us.p50)) /
        @as(f64, @floatFromInt(original.per_case_us.p50));
    // Docs: a difference under 10% is a wash unless the workload says
    // otherwise. This runner only sees the local fixture workload.
    if (ratio <= 0.9) return "ship";
    if (ratio <= 1.1) return "inconclusive";
    return "keep_original";
}

const MeasureConfig = struct {
    argv: []const []const u8,
    timeout_ms: u64,
    deadline: ?std.Io.Timestamp,
    rounds: usize,
    warmup: usize,
    ping_samples: usize,
    cold_runs: usize,
    cases: []const diff.Case,
    side_name: []const u8,
};

fn measureSide(
    allocator: std.mem.Allocator,
    io: std.Io,
    config: MeasureConfig,
    failure: *Failure,
) Error!Side {
    var cold_samples = std.array_list.Managed(u64).init(allocator);
    defer cold_samples.deinit();

    for (0..config.cold_runs) |_| {
        const started = std.Io.Timestamp.now(io, .awake);
        var driver = runner.Driver.create(allocator, io, .{
            .argv = config.argv,
            .timeout_ms = config.timeout_ms,
        }) catch |err| {
            failure.kind = .process;
            failure.message = try std.fmt.allocPrint(
                allocator,
                "cannot spawn {s} driver for cold start: {s}",
                .{ config.side_name, @errorName(err) },
            );
            return error.Process;
        };
        defer driver.deinit();

        const timeout_ms = try effectiveTimeout(
            allocator,
            failure,
            config.deadline,
            config.timeout_ms,
            io,
            config.side_name,
            "cold start",
        );
        driver.setTimeout(timeout_ms);

        const line = driver.request(allocator, "{\"id\":-1,\"fn\":\"ping\"}") catch |err| {
            failure.kind = if (err == error.Timeout) .timeout else .process;
            failure.message = try std.fmt.allocPrint(
                allocator,
                "{s} cold-start ping failed: {s}",
                .{ config.side_name, @errorName(err) },
            );
            driver.waitForExit();
            failure.stderr_total = driver.stderrTotal();
            failure.stderr_tail = driver.stderrTail(allocator) catch "";
            return error.Process;
        };
        defer allocator.free(line);

        verifyPing(allocator, line) catch {
            failure.kind = .protocol;
            failure.message = try std.fmt.allocPrint(
                allocator,
                "{s} returned a malformed ping response",
                .{config.side_name},
            );
            return error.Harness;
        };

        const elapsed = elapsedNs(started, std.Io.Timestamp.now(io, .awake));
        try cold_samples.append(elapsed);
    }

    var driver = runner.Driver.create(allocator, io, .{
        .argv = config.argv,
        .timeout_ms = config.timeout_ms,
    }) catch |err| {
        failure.kind = .process;
        failure.message = try std.fmt.allocPrint(
            allocator,
            "cannot spawn {s} driver for IPC: {s}",
            .{ config.side_name, @errorName(err) },
        );
        return error.Process;
    };
    defer driver.deinit();

    for (0..config.warmup) |_| {
        driver.setTimeout(try effectiveTimeout(
            allocator,
            failure,
            config.deadline,
            config.timeout_ms,
            io,
            config.side_name,
            "IPC warmup",
        ));
        const line = driver.request(allocator, "{\"id\":-1,\"fn\":\"ping\"}") catch |err| {
            return benchRequestFailure(allocator, failure, driver, config.side_name, "IPC warmup", err);
        };
        defer allocator.free(line);
        verifyPing(allocator, line) catch {
            failure.kind = .protocol;
            failure.message = try std.fmt.allocPrint(
                allocator,
                "{s} returned a malformed ping response during warmup",
                .{config.side_name},
            );
            return error.Harness;
        };
    }

    var ipc_samples = std.array_list.Managed(u64).init(allocator);
    defer ipc_samples.deinit();

    for (0..config.ping_samples) |_| {
        driver.setTimeout(try effectiveTimeout(
            allocator,
            failure,
            config.deadline,
            config.timeout_ms,
            io,
            config.side_name,
            "IPC ping",
        ));
        const started = std.Io.Timestamp.now(io, .awake);
        const line = driver.request(allocator, "{\"id\":-1,\"fn\":\"ping\"}") catch |err| {
            return benchRequestFailure(allocator, failure, driver, config.side_name, "IPC ping", err);
        };
        const elapsed = elapsedNs(started, std.Io.Timestamp.now(io, .awake));
        defer allocator.free(line);
        verifyPing(allocator, line) catch {
            failure.kind = .protocol;
            failure.message = try std.fmt.allocPrint(
                allocator,
                "{s} returned a malformed ping response",
                .{config.side_name},
            );
            return error.Harness;
        };
        try ipc_samples.append(elapsed);
    }

    // One untimed full pass keeps first-touch page/cache effects out.
    for (0..config.warmup) |_| {
        for (config.cases) |case| {
            driver.setTimeout(try effectiveTimeout(
                allocator,
                failure,
                config.deadline,
                config.timeout_ms,
                io,
                config.side_name,
                "per-case warmup",
            ));
            const line = driver.request(allocator, case.wire_line) catch |err| {
                return benchRequestFailure(allocator, failure, driver, config.side_name, "per-case warmup", err);
            };
            defer allocator.free(line);
            verifyResponse(allocator, line, case.request) catch {
                failure.kind = .protocol;
                failure.message = try std.fmt.allocPrint(
                    allocator,
                    "{s} returned a malformed response for case {s}",
                    .{ config.side_name, case.label },
                );
                return error.Harness;
            };
        }
    }

    var case_samples = std.array_list.Managed(u64).init(allocator);
    defer case_samples.deinit();

    const measured_start = std.Io.Timestamp.now(io, .awake);
    for (0..config.rounds) |_| {
        for (config.cases) |case| {
            driver.setTimeout(try effectiveTimeout(
                allocator,
                failure,
                config.deadline,
                config.timeout_ms,
                io,
                config.side_name,
                "per-case",
            ));
            const started = std.Io.Timestamp.now(io, .awake);
            const line = driver.request(allocator, case.wire_line) catch |err| {
                return benchRequestFailure(allocator, failure, driver, config.side_name, "per-case", err);
            };
            const elapsed = elapsedNs(started, std.Io.Timestamp.now(io, .awake));
            defer allocator.free(line);
            verifyResponse(allocator, line, case.request) catch {
                failure.kind = .protocol;
                failure.message = try std.fmt.allocPrint(
                    allocator,
                    "{s} returned a malformed response for case {s}",
                    .{ config.side_name, case.label },
                );
                return error.Harness;
            };
            try case_samples.append(elapsed);
        }
    }
    const measured_elapsed = elapsedNs(measured_start, std.Io.Timestamp.now(io, .awake));

    const ipc_ns = nsPercentiles(ipc_samples.items);
    const case_ns = nsPercentiles(case_samples.items);
    const cold_median_ns = medianNs(cold_samples.items);

    const ipc_us = toUs(ipc_ns);
    const case_us = toUs(case_ns);
    const pure = if (case_us.p50 > ipc_us.p50) case_us.p50 - ipc_us.p50 else 0;

    return .{
        .cold_start_ms = @as(f64, @floatFromInt(cold_median_ns)) / 1_000_000.0,
        .ipc_us = ipc_us,
        .per_case_us = case_us,
        .pure_execution_us = pure,
        .throughput = if (measured_elapsed == 0)
            0
        else
            @as(f64, @floatFromInt(case_samples.items.len)) /
                (@as(f64, @floatFromInt(measured_elapsed)) / 1_000_000_000.0),
        .elapsed_ms = @as(f64, @floatFromInt(measured_elapsed)) / 1_000_000.0,
        .samples = .{
            .cold_start = @intCast(cold_samples.items.len),
            .ipc = @intCast(ipc_samples.items.len),
            .per_case = @intCast(case_samples.items.len),
        },
    };
}

fn benchRequestFailure(
    allocator: std.mem.Allocator,
    failure: *Failure,
    driver: *runner.Driver,
    side: []const u8,
    phase: []const u8,
    err: anyerror,
) Error {
    failure.kind = if (err == error.Timeout) .timeout else .process;
    if (err != error.Timeout and err != error.EndOfStream) driver.kill();
    driver.waitForExit();
    failure.stderr_total = driver.stderrTotal();
    failure.stderr_tail = driver.stderrTail(allocator) catch "";
    failure.message = try std.fmt.allocPrint(
        allocator,
        "{s} driver failed during {s}: {s}",
        .{ side, phase, @errorName(err) },
    );
    return error.Process;
}

fn verifyPing(allocator: std.mem.Allocator, line: []const u8) !void {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();

    const value = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena_state.allocator(),
        line,
        .{ .allocate = .alloc_always },
    );
    if (value != .object) return error.MalformedResponse;
    const id = value.object.get("id") orelse return error.MalformedResponse;
    if (id != .integer or id.integer != -1) return error.MalformedResponse;
    const ok = value.object.get("ok") orelse return error.MalformedResponse;
    if (ok != .object) return error.MalformedResponse;
    if (ok.object.get("t")) |tag| {
        if (tag != .string or !std.mem.eql(u8, tag.string, "string")) return error.MalformedResponse;
    } else return error.MalformedResponse;
    if (ok.object.get("v")) |text| {
        if (text != .string or !std.mem.eql(u8, text.string, "pong")) return error.MalformedResponse;
    } else return error.MalformedResponse;
}

fn verifyResponse(
    allocator: std.mem.Allocator,
    line: []const u8,
    request: std.json.Value,
) !void {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try diff.ensureResponseId(arena, line, request);

    const value = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        line,
        .{ .allocate = .alloc_always },
    );
    if (value != .object) return error.MalformedResponse;
    const has_ok = value.object.get("ok") != null;
    const has_err = value.object.get("err") != null;
    if (has_ok == has_err) return error.MalformedResponse;
}

fn effectiveTimeout(
    allocator: std.mem.Allocator,
    failure: *Failure,
    deadline: ?std.Io.Timestamp,
    timeout_ms: u64,
    io: std.Io,
    side: []const u8,
    phase: []const u8,
) Error!u64 {
    const limit = deadline orelse return timeout_ms;
    const remaining_ns = std.Io.Timestamp.now(io, .awake).durationTo(limit).toNanoseconds();
    if (remaining_ns <= 0) {
        failure.kind = .timeout;
        failure.message = try std.fmt.allocPrint(
            allocator,
            "{s} driver: global budget exceeded during {s}",
            .{ side, phase },
        );
        return error.Process;
    }
    const remaining_ms: u64 = @intCast(@divTrunc(remaining_ns, std.time.ns_per_ms));
    return @min(timeout_ms, @max(1, remaining_ms));
}

fn elapsedNs(start: std.Io.Timestamp, end: std.Io.Timestamp) u64 {
    const value = start.durationTo(end).toNanoseconds();
    return if (value > 0) @intCast(value) else 0;
}

fn medianNs(samples: []u64) u64 {
    if (samples.len == 0) return 0;
    std.mem.sort(u64, samples, {}, std.sort.asc(u64));
    return samples[samples.len / 2];
}

fn nsPercentiles(samples: []u64) Percentiles {
    if (samples.len == 0) return .{ .p50 = 0, .p95 = 0, .p99 = 0 };
    std.mem.sort(u64, samples, {}, std.sort.asc(u64));
    return .{
        .p50 = percentileNs(samples, 50),
        .p95 = percentileNs(samples, 95),
        .p99 = percentileNs(samples, 99),
    };
}

fn percentileNs(sorted: []const u64, percent: u64) u64 {
    // Nearest-rank percentile.
    const rank = (percent * sorted.len + 99) / 100;
    const index = if (rank == 0) 0 else @min(rank - 1, sorted.len - 1);
    return sorted[index];
}

fn toUs(ns: Percentiles) Percentiles {
    return .{
        .p50 = (ns.p50 + 500) / 1000,
        .p95 = (ns.p95 + 500) / 1000,
        .p99 = (ns.p99 + 500) / 1000,
    };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "percentiles are monotonic and use nearest rank" {
    var samples = [_]u64{ 40, 10, 30, 20, 50 };
    const p = nsPercentiles(&samples);
    try std.testing.expectEqual(@as(u64, 30), p.p50);
    try std.testing.expectEqual(@as(u64, 50), p.p95);
    try std.testing.expectEqual(@as(u64, 50), p.p99);
    try std.testing.expect(p.p50 <= p.p95);
    try std.testing.expect(p.p95 <= p.p99);
}

test "zero rounds is a usage error" {
    var empty_argv = [_][]const u8{};
    const message = validate(.{
        .cases_path = "x",
        .original_argv = &empty_argv,
        .port_argv = &empty_argv,
        .rounds = 0,
    });
    try std.testing.expect(message != null);
}

test "median uses the middle sample" {
    // The measurement loop appends only measured rounds; this asserts the
    // median math without an even-count ambiguity.
    var case_samples = std.array_list.Managed(u64).init(std.testing.allocator);
    defer case_samples.deinit();
    try case_samples.append(100);
    try case_samples.append(300);
    try case_samples.append(200);
    try std.testing.expectEqual(@as(usize, 3), case_samples.items.len);
    try std.testing.expectEqual(@as(u64, 200), medianNs(case_samples.items));
}
