//! `diff` subcommand: replay cases, compare observable outcomes, and group
//! failures by a stable signature.
//!
//! Two modes are supported:
//!   - live:     request cases are sent to the original and the port;
//!   - recorded: cases already carry `expect`, and the original is never
//!     spawned.
//!
//! `auto` chooses recorded when every case has `expect`; otherwise it uses the
//! original for the cases that still need an expectation.

const std = @import("std");
const runner = @import("runner.zig");
const canonical = @import("canonical.zig");
const hash = @import("hash.zig");

const Child = std.process.Child;

pub const Mode = enum { auto, live, recorded };

pub const Options = struct {
    unit: []const u8 = "unit",
    cases_path: []const u8,
    mode: Mode = .auto,
    original_argv: ?[]const []const u8 = null,
    port_argv: []const []const u8,
    timeout_ms: u64 = 30_000,
    /// Overall wall-clock budget for the whole replay, in milliseconds.
    budget_ms: ?u64 = null,
    /// Restrict execution to one case label (the request `id`).
    only: ?[]const u8 = null,
    /// Original source bundle used for stale detection. Only consulted in
    /// recorded mode; if any file is missing, the check is skipped and the
    /// replay is not considered stale.
    source_paths: []const []const u8 = &.{},
    /// When false (MCP default), stale recorded cases return `error.Stale`.
    /// Tests may set this true to inspect `Result.stale`.
    allow_stale: bool = false,
    /// Full command prefix used in generated repro commands, for example
    /// `"my-runner diff"` or `"zig-anything diff"`.
    repro_command: []const u8 = "zig-anything diff",
};

pub const Coverage = struct {
    lines: f64 = 0,
    branches: f64 = 0,
};

pub const Group = struct {
    signature: []const u8,
    kind: canonical.Kind,
    path: []const u8,
    expected: std.json.Value,
    actual: std.json.Value,
    count: u64,
    first_case: []const u8,
    context: []const u8,
    repro: []const u8,
};

pub const Result = struct {
    unit: []const u8,
    total: u64,
    passed: u64,
    failed: u64,
    skipped: u64,
    mismatches: []const Group,
    coverage: Coverage,
    port_hash: []const u8,
    stale: bool,
    /// Owns every dynamic string/value in this result. Call deinit with the
    /// same parent allocator passed to `run`.
    arena: *std.heap.ArenaAllocator,

    pub fn deinit(self: *Result, gpa: std.mem.Allocator) void {
        const arena = self.arena;
        arena.deinit();
        gpa.destroy(arena);
        self.* = undefined;
    }
};

pub const FailureKind = enum {
    none,
    usage,
    harness,
    process,
    /// A driver exceeded its per-request or global deadline.
    timeout,
    /// A driver response violated the JSONL protocol (malformed JSON or a
    /// response id that does not match the request).
    protocol,
    /// Recorded cases were produced from a different original source.
    stale,
};

pub const Failure = struct {
    kind: FailureKind = .none,
    message: []const u8 = "",
    case_label: ?[]const u8 = null,
    term: ?Child.Term = null,
    stderr_tail: []const u8 = "",
    stderr_total: u64 = 0,
    /// Present when the failure happened after the result arena was created.
    arena: ?*std.heap.ArenaAllocator = null,

    pub fn deinit(self: *Failure, gpa: std.mem.Allocator) void {
        if (self.arena) |arena| {
            arena.deinit();
            gpa.destroy(arena);
        }
        self.* = .{};
    }
};

pub const Error = error{ Usage, Harness, Process, Stale, WriteFailed } || std.mem.Allocator.Error;

pub const Case = struct {
    label: []const u8,
    /// Original file line, kept for diagnostics/repro.
    line: []const u8,
    /// Line actually sent to a driver. Recorded missing-fn cases omit `fn`.
    wire_line: []const u8,
    wire_owned: bool,
    request: std.json.Value,
    expect: ?std.json.Value,
    line_no: usize,
};

const OutcomeKind = enum { ok, err };

const Outcome = struct {
    kind: OutcomeKind,
    value: std.json.Value,
};

const GroupSlot = struct {
    group: *Group,
};

/// Runs a diff. On success, `Result.deinit(gpa)` releases every allocation.
/// On failure, `Failure.deinit(gpa)` releases the diagnostic allocations.
pub fn run(
    gpa: std.mem.Allocator,
    io: std.Io,
    options: Options,
    failure: *Failure,
) Error!Result {
    failure.* = .{};

    if (options.port_argv.len == 0) {
        failure.kind = .usage;
        failure.message = "port argv is empty";
        return error.Usage;
    }
    if (options.timeout_ms == 0) {
        failure.kind = .usage;
        failure.message = "--timeout-ms must be at least 1";
        return error.Usage;
    }

    const arena_state = try gpa.create(std.heap.ArenaAllocator);
    arena_state.* = .init(gpa);
    failure.arena = arena_state;
    const allocator = arena_state.allocator();

    const run_started = std.Io.Timestamp.now(io, .awake);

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

    var cases = loadCases(allocator, file_bytes) catch |err| {
        failure.kind = .harness;
        failure.message = try std.fmt.allocPrint(
            allocator,
            "invalid cases file '{s}': {s}",
            .{ options.cases_path, @errorName(err) },
        );
        return error.Harness;
    };
    defer freeCases(allocator, &cases);

    if (cases.items.len == 0) {
        failure.kind = .usage;
        failure.message = "cases file contains no cases";
        return error.Usage;
    }

    var stale = false;
    var has_recorded_meta = false;
    for (cases.items) |case| {
        if (caseSourceHash(case) != null) {
            has_recorded_meta = true;
            break;
        }
    }
    const check_source = options.mode == .recorded or
        (options.mode == .auto and has_recorded_meta);

    if (options.mode == .recorded or (options.mode == .auto and has_recorded_meta)) {
        for (cases.items) |case| {
            if (caseSourceHash(case) == null) {
                failure.kind = .stale;
                failure.case_label = try allocator.dupe(u8, case.label);
                failure.message = "recorded case has no meta.source_hash; re-record it";
                return error.Stale;
            }
        }
    }

    if (check_source and options.source_paths.len > 0) {
        var existing: usize = 0;
        for (options.source_paths) |path| {
            if (fileExists(io, path)) existing += 1;
        }
        const total = options.source_paths.len;

        if (existing > 0 and existing < total) {
            failure.kind = .stale;
            failure.message = try std.fmt.allocPrint(
                allocator,
                "source bundle is incomplete: {d} of {d} files are present",
                .{ existing, total },
            );
            return error.Stale;
        }

        if (existing == total) {
            if (hash.filesSha256(allocator, io, options.source_paths)) |current| {
                for (cases.items) |case| {
                    const recorded = caseSourceHash(case) orelse continue;
                    if (std.mem.eql(u8, recorded, current)) continue;
                    if (!options.allow_stale) {
                        failure.kind = .stale;
                        failure.case_label = try allocator.dupe(u8, case.label);
                        failure.message = "recorded cases are stale: the source bundle changed";
                        return error.Stale;
                    }
                    stale = true;
                    break;
                }
            } else |err| {
                failure.kind = .stale;
                failure.message = try std.fmt.allocPrint(
                    allocator,
                    "cannot hash the source bundle: {s}",
                    .{@errorName(err)},
                );
                return error.Stale;
            }
        }
    }

    var all_have_expect = true;
    for (cases.items) |case| {
        if (case.expect == null) all_have_expect = false;
    }
    if (options.mode == .recorded and !all_have_expect) {
        failure.kind = .usage;
        failure.message = "recorded mode requires an 'expect' on every case";
        return error.Usage;
    }

    var selected = std.array_list.Managed(Case).init(allocator);
    defer selected.deinit();
    for (cases.items) |case| {
        if (options.only) |only| {
            if (!std.mem.eql(u8, only, case.label)) continue;
        }
        selected.append(case) catch |err| return err;
    }
    if (options.only != null and selected.items.len == 0) {
        failure.kind = .usage;
        failure.message = try std.fmt.allocPrint(
            allocator,
            "no case with id '{s}'",
            .{options.only.?},
        );
        return error.Usage;
    }

    const need_original = options.mode == .live or
        (options.mode == .auto and !all_have_expect and anySelectedMissingExpect(selected.items));
    if (need_original and (options.original_argv == null or options.original_argv.?.len == 0)) {
        failure.kind = .usage;
        failure.message = "live mode requires --original-exec/--original-arg";
        return error.Usage;
    }

    const port_hash = hash.fileSha256(allocator, io, options.port_argv[0]) catch
        try hash.argvSha256(allocator, options.port_argv);
    errdefer allocator.free(port_hash);

    var original: ?*runner.Driver = null;
    defer if (original) |driver| driver.deinit();

    var port: ?*runner.Driver = null;
    defer if (port) |driver| driver.deinit();

    if (need_original) {
        original = spawnDriver(allocator, io, options.original_argv.?, options.timeout_ms) catch |err| {
            failure.kind = .process;
            failure.message = try printArgvError(allocator, "original", options.original_argv.?, err);
            return error.Process;
        };
    }

    port = spawnDriver(allocator, io, options.port_argv, options.timeout_ms) catch |err| {
        failure.kind = .process;
        failure.message = try printArgvError(allocator, "port", options.port_argv, err);
        return error.Process;
    };

    var groups = std.StringHashMap(*Group).init(allocator);
    defer {
        var it = groups.valueIterator();
        while (it.next()) |group| allocator.destroy(group.*);
        groups.deinit();
    }
    var order = std.array_list.Managed(*Group).init(allocator);
    defer order.deinit();

    var passed: u64 = 0;
    var failed: u64 = 0;

    for (selected.items) |case| {
        const remaining_ms = budgetRemainingMs(run_started, options.budget_ms, io) orelse {
            failure.kind = .timeout;
            failure.case_label = try allocator.dupe(u8, case.label);
            failure.message = try std.fmt.allocPrint(
                allocator,
                "global budget exceeded before case {s}",
                .{case.label},
            );
            return error.Process;
        };

        const effective_timeout_ms = if (options.budget_ms == null)
            options.timeout_ms
        else
            @min(options.timeout_ms, remaining_ms);

        if (original) |driver| driver.setTimeout(effective_timeout_ms);
        port.?.setTimeout(effective_timeout_ms);

        const use_recorded = switch (options.mode) {
            .recorded => true,
            .live => false,
            .auto => case.expect != null,
        };

        const expected = if (use_recorded)
            outcomeFromExpect(case.expect.?) catch {
                failure.kind = .harness;
                failure.case_label = try allocator.dupe(u8, case.label);
                failure.message = try std.fmt.allocPrint(
                    allocator,
                    "case {s} has an invalid 'expect' object",
                    .{case.label},
                );
                return error.Harness;
            }
        else blk: {
            const driver = original.?;
            const line = driver.request(allocator, case.wire_line) catch |err| {
                return failRequest(allocator, failure, driver, case.label, "original", err);
            };
            defer allocator.free(line);
            ensureResponseId(allocator, line, case.request) catch |err| {
                failure.kind = .protocol;
                failure.case_label = try allocator.dupe(u8, case.label);
                failure.message = if (err == error.ResponseIdMismatch)
                    "original driver response id does not match the request id"
                else
                    "original driver returned a malformed JSON response";
                attachStderr(allocator, failure, driver) catch {};
                return error.Harness;
            };
            break :blk parseOutcome(allocator, line) catch {
                failure.kind = .protocol;
                failure.case_label = try allocator.dupe(u8, case.label);
                failure.message = "original driver returned a malformed JSON response";
                attachStderr(allocator, failure, driver) catch {};
                return error.Harness;
            };
        };

        const port_line = port.?.request(allocator, case.wire_line) catch |err| {
            return failRequest(allocator, failure, port.?, case.label, "port", err);
        };
        defer allocator.free(port_line);

        ensureResponseId(allocator, port_line, case.request) catch |err| {
            failure.kind = .protocol;
            failure.case_label = try allocator.dupe(u8, case.label);
            failure.message = if (err == error.ResponseIdMismatch)
                "port response id does not match the request id"
            else
                "port returned a malformed JSON response";
            attachStderr(allocator, failure, port.?) catch {};
            return error.Harness;
        };

        const actual = parseOutcome(allocator, port_line) catch {
            failure.kind = .protocol;
            failure.case_label = try allocator.dupe(u8, case.label);
            failure.message = "port returned a malformed JSON response";
            attachStderr(allocator, failure, port.?) catch {};
            return error.Harness;
        };

        const expected_obj = outcomeObject(allocator, expected) catch |err| return err;
        const actual_obj = outcomeObject(allocator, actual) catch |err| return err;

        const mismatches = canonical.collect(allocator, expected_obj, actual_obj) catch |err| return err;
        defer allocator.free(mismatches);
        if (mismatches.len == 0) {
            passed += 1;
            continue;
        }

        failed += 1;
        for (mismatches) |mismatch| {
            const existing = groups.get(mismatch.signature);
            if (existing) |group| {
                group.count += 1;
                allocator.free(mismatch.path);
                allocator.free(mismatch.signature);
                continue;
            }

            const new_group = allocator.create(Group) catch |err| return err;
            new_group.* = .{
                .signature = mismatch.signature,
                .kind = mismatch.kind,
                .path = mismatch.path,
                .expected = mismatch.expected,
                .actual = mismatch.actual,
                .count = 1,
                .first_case = try allocator.dupe(u8, case.label),
                .context = try buildContext(allocator, case, expected_obj, actual_obj),
                .repro = try buildRepro(allocator, options, case.label),
            };
            groups.put(new_group.signature, new_group) catch |err| return err;
            order.append(new_group) catch |err| return err;
        }
    }

    const groups_out = order.toOwnedSlice() catch |err| return err;
    const mismatches_out = allocator.alloc(Group, groups_out.len) catch |err| return err;
    for (groups_out, 0..) |group, index| mismatches_out[index] = group.*;
    allocator.free(groups_out);

    const total: u64 = @intCast(cases.items.len);
    const skipped: u64 = total - @as(u64, @intCast(selected.items.len));

    failure.arena = null;
    return .{
        .unit = options.unit,
        .total = total,
        .passed = passed,
        .failed = failed,
        .skipped = skipped,
        .mismatches = mismatches_out,
        .coverage = .{},
        .port_hash = port_hash,
        .stale = stale,
        .arena = arena_state,
    };
}

fn budgetRemainingMs(
    started: std.Io.Timestamp,
    budget_ms: ?u64,
    io: std.Io,
) ?u64 {
    const budget = budget_ms orelse return std.math.maxInt(u64);
    const elapsed_ns = started.durationTo(std.Io.Timestamp.now(io, .awake)).toNanoseconds();
    const elapsed_ms: u64 = if (elapsed_ns > 0) @intCast(@divTrunc(elapsed_ns, std.time.ns_per_ms)) else 0;
    if (elapsed_ms >= budget) return null;
    return budget - elapsed_ms;
}

fn anySelectedMissingExpect(cases: []const Case) bool {
    for (cases) |case| {
        if (case.expect == null) return true;
    }
    return false;
}

fn spawnDriver(
    allocator: std.mem.Allocator,
    io: std.Io,
    argv: []const []const u8,
    timeout_ms: u64,
) !*runner.Driver {
    return runner.Driver.create(
        allocator,
        io,
        .{ .argv = argv, .timeout_ms = timeout_ms },
    );
}

fn printArgvError(
    allocator: std.mem.Allocator,
    side: []const u8,
    argv: []const []const u8,
    err: anyerror,
) std.mem.Allocator.Error![]u8 {
    const joined = try std.mem.join(allocator, " ", argv);
    defer allocator.free(joined);
    return std.fmt.allocPrint(
        allocator,
        "cannot spawn {s} driver: {s} ({s})",
        .{ side, joined, @errorName(err) },
    );
}

fn failRequest(
    allocator: std.mem.Allocator,
    failure: *Failure,
    driver: *runner.Driver,
    case_label: []const u8,
    side: []const u8,
    err: anyerror,
) Error {
    failure.kind = switch (err) {
        error.Timeout => .timeout,
        error.EndOfStream => .process,
        error.ResponseTooLong, error.ReadFailed, error.WriteFailed => .process,
        else => .protocol,
    };
    failure.case_label = try allocator.dupe(u8, case_label);

    if (err != error.Timeout and err != error.EndOfStream) {
        driver.kill();
    }
    driver.waitForExit();
    failure.term = driver.term;
    attachStderr(allocator, failure, driver) catch {};

    const detail = switch (err) {
        error.Timeout => "timed out",
        error.EndOfStream => "driver_exit: exited before sending a response",
        error.ResponseTooLong => "response exceeded the 1 MiB line buffer",
        error.ReadFailed => "stdout read failed",
        error.WriteFailed => "stdin write failed",
        error.OutOfMemory => "out of memory",
        else => "request failed",
    };
    failure.message = std.fmt.allocPrint(
        allocator,
        "{s} driver: case {s} {s}",
        .{ side, case_label, detail },
    ) catch "";
    return if (failure.kind == .harness) error.Harness else error.Process;
}

fn attachStderr(allocator: std.mem.Allocator, failure: *Failure, driver: *runner.Driver) !void {
    failure.stderr_total = driver.stderrTotal();
    failure.stderr_tail = try driver.stderrTail(allocator);
}

pub fn freeCases(allocator: std.mem.Allocator, cases: *std.array_list.Managed(Case)) void {
    for (cases.items) |case| {
        allocator.free(case.label);
        if (case.wire_owned) allocator.free(case.wire_line);
    }
    cases.deinit();
}

pub fn loadCases(allocator: std.mem.Allocator, bytes: []const u8) !std.array_list.Managed(Case) {
    var cases = std.array_list.Managed(Case).init(allocator);
    errdefer freeCases(allocator, &cases);

    var lines = std.mem.splitScalar(u8, bytes, '\n');
    var line_no: usize = 0;
    while (lines.next()) |raw_line| {
        line_no += 1;
        const line = std.mem.trim(u8, std.mem.trimEnd(u8, raw_line, "\r"), " \t");
        if (line.len == 0) continue;

        const value = try std.json.parseFromSliceLeaky(
            std.json.Value,
            allocator,
            line,
            .{ .allocate = .alloc_always },
        );
        if (value != .object) return error.CaseNotObject;

        const label = try caseLabel(allocator, value, line_no);
        const expect: ?std.json.Value = if (value.object.get("expect")) |expected|
            (if (expected == .null) null else expected)
        else
            null;
        const tagged_wire = if (hasTag(value, "missing-fn") or hasTag(value, "missing-args"))
            try buildTaggedWire(allocator, value)
        else
            null;
        try cases.append(.{
            .label = label,
            .line = line,
            .wire_line = tagged_wire orelse line,
            .wire_owned = tagged_wire != null,
            .request = value,
            .expect = expect,
            .line_no = line_no,
        });
    }
    return cases;
}

fn fileExists(io: std.Io, absolute_or_relative: []const u8) bool {
    const file = std.Io.Dir.cwd().openFile(io, absolute_or_relative, .{}) catch return false;
    file.close(io);
    return true;
}

fn hasTag(request: std.json.Value, wanted: []const u8) bool {
    if (request != .object) return false;
    const meta = request.object.get("meta") orelse return false;
    if (meta != .object) return false;
    const tags = meta.object.get("tags") orelse return false;
    if (tags != .array) return false;
    for (tags.array.items) |tag| {
        if (tag == .string and std.mem.eql(u8, tag.string, wanted)) return true;
    }
    return false;
}

fn buildTaggedWire(allocator: std.mem.Allocator, request: std.json.Value) ![]u8 {
    const omit_fn = hasTag(request, "missing-fn");
    const omit_args = hasTag(request, "missing-args");

    var wire: std.json.ObjectMap = .empty;
    try wire.put(allocator, "id", request.object.get("id") orelse .null);
    if (!omit_fn) {
        if (request.object.get("fn")) |value| try wire.put(allocator, "fn", value);
    }
    if (!omit_args) {
        if (request.object.get("args")) |value| try wire.put(allocator, "args", value);
    }
    if (request.object.get("this")) |value| try wire.put(allocator, "this", value);
    if (request.object.get("setup")) |value| try wire.put(allocator, "setup", value);
    return stringifyAlloc(allocator, .{ .object = wire });
}

fn caseSourceHash(case: Case) ?[]const u8 {
    if (case.request != .object) return null;
    const meta = case.request.object.get("meta") orelse return null;
    if (meta != .object) return null;
    const source_hash = meta.object.get("source_hash") orelse return null;
    return switch (source_hash) {
        .string => |text| text,
        else => null,
    };
}

fn caseLabel(allocator: std.mem.Allocator, request: std.json.Value, line_no: usize) ![]u8 {
    if (request.object.get("id")) |id| {
        switch (id) {
            .string => |text| return allocator.dupe(u8, text),
            .integer => |number| return std.fmt.allocPrint(allocator, "{d}", .{number}),
            else => {},
        }
    }
    return std.fmt.allocPrint(allocator, "line-{d}", .{line_no});
}

/// Verifies the transport id before trusting a response. A driver that returns
/// the right payload under the wrong id has not answered this request.
pub fn ensureResponseId(
    allocator: std.mem.Allocator,
    line: []const u8,
    request: std.json.Value,
) !void {
    const response = try std.json.parseFromSliceLeaky(
        std.json.Value,
        allocator,
        line,
        .{ .allocate = .alloc_always },
    );
    if (response != .object) return error.ResponseNotObject;

    const expected = if (request == .object)
        (request.object.get("id") orelse .null)
    else
        .null;
    const actual = response.object.get("id") orelse .null;

    if (!idEql(expected, actual)) return error.ResponseIdMismatch;
}

fn idEql(expected: std.json.Value, actual: std.json.Value) bool {
    if (std.meta.activeTag(expected) != std.meta.activeTag(actual)) return false;
    return switch (expected) {
        .null => true,
        .integer => |value| value == actual.integer,
        .string => |value| std.mem.eql(u8, value, actual.string),
        .number_string => |value| std.mem.eql(u8, value, actual.number_string),
        else => false,
    };
}

pub fn parseOutcome(allocator: std.mem.Allocator, line: []const u8) !Outcome {
    const value = try std.json.parseFromSliceLeaky(
        std.json.Value,
        allocator,
        line,
        .{ .allocate = .alloc_always },
    );
    if (value != .object) return error.ResponseNotObject;

    const has_ok = value.object.get("ok") != null;
    const has_err = value.object.get("err") != null;
    if (has_ok == has_err) return error.ResponseNeedsExactlyOneOutcome;

    if (has_ok) return .{ .kind = .ok, .value = value.object.get("ok").? };
    return .{ .kind = .err, .value = value.object.get("err").? };
}

/// Extracts the `ok`/`err` outcome from a driver response in the exact shape
/// recorded cases use for `expect`: `{"ok": ...}` or `{"err": ...}`.
pub fn expectFromResponse(allocator: std.mem.Allocator, line: []const u8) !std.json.Value {
    const outcome = try parseOutcome(allocator, line);
    return outcomeObject(allocator, outcome);
}

fn outcomeFromExpect(expect: std.json.Value) !Outcome {
    if (expect != .object) return error.ExpectNotObject;
    const has_ok = expect.object.get("ok") != null;
    const has_err = expect.object.get("err") != null;
    if (has_ok == has_err) return error.ExpectNeedsExactlyOneOutcome;

    if (has_ok) return .{ .kind = .ok, .value = expect.object.get("ok").? };
    return .{ .kind = .err, .value = expect.object.get("err").? };
}

fn outcomeObject(allocator: std.mem.Allocator, outcome: Outcome) !std.json.Value {
    var object = std.json.Value{ .object = .empty };
    try object.object.put(allocator, switch (outcome.kind) {
        .ok => "ok",
        .err => "err",
    }, outcome.value);
    return object;
}

fn buildContext(
    allocator: std.mem.Allocator,
    case: Case,
    expected: std.json.Value,
    actual: std.json.Value,
) ![]u8 {
    const expected_json = try stringifyAlloc(allocator, expected);
    defer allocator.free(expected_json);
    const actual_json = try stringifyAlloc(allocator, actual);
    defer allocator.free(actual_json);

    const full = try std.fmt.allocPrint(
        allocator,
        "request: {s}\nexpected: {s}\nactual: {s}",
        .{ case.wire_line, expected_json, actual_json },
    );
    defer allocator.free(full);
    return truncate(allocator, full, 4096);
}

fn buildRepro(allocator: std.mem.Allocator, options: Options, case_label: []const u8) ![]u8 {
    return std.fmt.allocPrint(
        allocator,
        "{s} --cases {s} --only {s}",
        .{ options.repro_command, options.cases_path, case_label },
    );
}

fn truncate(allocator: std.mem.Allocator, text: []const u8, limit: usize) ![]u8 {
    if (text.len <= limit) return allocator.dupe(u8, text);
    const suffix = "...";
    const keep = limit - suffix.len;
    const out = try allocator.alloc(u8, limit);
    @memcpy(out[0..keep], text[0..keep]);
    @memcpy(out[keep..], suffix);
    return out;
}

pub fn stringifyAlloc(allocator: std.mem.Allocator, value: std.json.Value) ![]u8 {
    var out = std.Io.Writer.Allocating.init(allocator);
    errdefer out.deinit();
    try std.json.Stringify.value(value, .{}, &out.writer);
    return out.toOwnedSlice();
}

/// Wraps a raw JSON value as a tagged value for `mismatches[].expected` and
/// `.actual`. Already-object values are passed through so a tagged driver
/// value keeps its tag.
pub fn taggedValue(allocator: std.mem.Allocator, value: std.json.Value) !std.json.Value {
    switch (value) {
        .object => return value,
        .string => |text| {
            var object = std.json.Value{ .object = .empty };
            try object.object.put(allocator, "t", .{ .string = "string" });
            try object.object.put(allocator, "v", .{ .string = text });
            return object;
        },
        .integer => |number| {
            const text = try std.fmt.allocPrint(allocator, "{d}", .{number});
            var object = std.json.Value{ .object = .empty };
            try object.object.put(allocator, "t", .{ .string = "int" });
            try object.object.put(allocator, "v", .{ .string = text });
            return object;
        },
        .float => |number| {
            const text = try std.fmt.allocPrint(allocator, "{d}", .{number});
            var object = std.json.Value{ .object = .empty };
            try object.object.put(allocator, "t", .{ .string = "float" });
            try object.object.put(allocator, "v", .{ .string = text });
            return object;
        },
        .bool => |flag| {
            var object = std.json.Value{ .object = .empty };
            try object.object.put(allocator, "t", .{ .string = "bool" });
            try object.object.put(allocator, "v", .{ .bool = flag });
            return object;
        },
        .null => {
            var object = std.json.Value{ .object = .empty };
            try object.object.put(allocator, "t", .{ .string = "null" });
            return object;
        },
        .array => |items| {
            var object = std.json.Value{ .object = .empty };
            try object.object.put(allocator, "t", .{ .string = "array" });
            try object.object.put(allocator, "v", .{ .array = items });
            return object;
        },
        .number_string => |text| {
            var object = std.json.Value{ .object = .empty };
            try object.object.put(allocator, "t", .{ .string = "string" });
            try object.object.put(allocator, "v", .{ .string = text });
            return object;
        },
    }
}

pub fn absentValue(allocator: std.mem.Allocator) !std.json.Value {
    var object = std.json.Value{ .object = .empty };
    try object.object.put(allocator, "t", .{ .string = "opaque" });
    try object.object.put(allocator, "type", .{ .string = "absent" });
    try object.object.put(allocator, "b64", .{ .string = "" });
    return object;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "recorded outcome extracts exactly one side" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const expect = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"ok\":{\"t\":\"string\",\"v\":\"hello\"}}",
        .{ .allocate = .alloc_always },
    );

    const outcome = try outcomeFromExpect(expect);
    try std.testing.expectEqual(OutcomeKind.ok, outcome.kind);
    try std.testing.expectEqualStrings("hello", outcome.value.object.get("v").?.string);

    const object = try outcomeObject(arena, outcome);
    try std.testing.expect(object.object.get("ok") != null);
    try std.testing.expect(object.object.get("err") == null);
}

test "invalid response with both ok and err is rejected" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try std.testing.expectError(
        error.ResponseNeedsExactlyOneOutcome,
        parseOutcome(arena, "{\"ok\":{\"t\":\"string\",\"v\":\"x\"},\"err\":{}}"),
    );
}

test "response id must match request id" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const request = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"id\":7,\"fn\":\"ping\"}",
        .{ .allocate = .alloc_always },
    );

    try std.testing.expectError(
        error.ResponseIdMismatch,
        ensureResponseId(arena, "{\"id\":8,\"ok\":{\"t\":\"string\",\"v\":\"pong\"}}", request),
    );
    try ensureResponseId(arena, "{\"id\":7,\"ok\":{\"t\":\"string\",\"v\":\"pong\"}}", request);
}

test "context is bounded" {
    const big = try std.testing.allocator.alloc(u8, 10_000);
    defer std.testing.allocator.free(big);
    @memset(big, 'x');
    const short = try truncate(std.testing.allocator, big, 4096);
    defer std.testing.allocator.free(short);
    try std.testing.expectEqual(@as(usize, 4096), short.len);
    try std.testing.expect(std.mem.endsWith(u8, short, "..."));
}
