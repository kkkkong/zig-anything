//! `record` core: replay existing request cases against the original driver
//! and write a recorded cases file with an `expect` on every line.
//!
//! This is the minimal PR4 recorder: no generated cases, noise classes,
//! quarantine, or coverage instrumentation yet. It never spawns the port.

const std = @import("std");
const runner = @import("runner.zig");
const diff = @import("diff.zig");
const case_identity = @import("case_identity.zig");
const hash = @import("hash.zig");

pub const Options = struct {
    unit: []const u8 = "unit",
    cases_path: []const u8,
    output_path: []const u8,
    original_argv: []const []const u8,
    /// Original source bundle used for `meta.source_hash`: driver plus local
    /// modules, in a stable order. Explicit because an interpreter argv may
    /// contain non-path arguments after the script.
    source_paths: []const []const u8,
    timeout_ms: u64 = 30_000,
    /// case.schema.json meta values.
    lang: []const u8,
    runtime: []const u8,
    provenance: []const u8 = "input",
    /// Optional per-case metadata aligned with the input cases order. Used by
    /// expanded `record` to label generated/input cases and attach a seed.
    case_metas: ?[]const CaseMeta = null,
    seed: u64 = 0,
    /// The case schema requires `fn` to be a non-empty string. For a case whose
    /// wire request omits `fn`, this placeholder keeps the recorded envelope
    /// schema-valid; `meta.tags: ["missing-fn"]` tells replay to omit `fn`
    /// again instead of sending the placeholder.
    missing_fn_placeholder: ?[]const u8 = null,
};

pub const CaseMeta = struct {
    provenance: []const u8 = "input",
    seed: ?u64 = null,
    tags: ?[]const []const u8 = null,
};

pub const Coverage = struct {
    lines: f64 = 0,
    branches: f64 = 0,
    functions: f64 = 0,
};

pub const Result = struct {
    unit: []const u8,
    seed: u64,
    recorded: u64,
    quarantined: u64,
    coverage: Coverage,
    cases: []const u8,
    source_hash: []const u8,
    cases_hash: []const u8,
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

pub const Failure = diff.Failure;
pub const Error = diff.Error;

/// Runs the original for every input case, writes `output_path`, and returns
/// evidence hashes. On success, `Result.deinit(gpa)` releases all allocations.
/// On failure, `Failure.deinit(gpa)` releases the diagnostic allocations.
pub fn run(
    gpa: std.mem.Allocator,
    io: std.Io,
    options: Options,
    failure: *Failure,
) Error!Result {
    failure.* = .{};

    if (options.original_argv.len == 0) {
        failure.kind = .usage;
        failure.message = "original argv is empty";
        return error.Usage;
    }
    if (options.cases_path.len == 0) {
        failure.kind = .usage;
        failure.message = "cases path is empty";
        return error.Usage;
    }
    if (options.output_path.len == 0) {
        failure.kind = .usage;
        failure.message = "output path is empty";
        return error.Usage;
    }
    if (options.source_paths.len == 0) {
        failure.kind = .usage;
        failure.message = "source paths are empty";
        return error.Usage;
    }
    if (options.timeout_ms == 0) {
        failure.kind = .usage;
        failure.message = "--timeout-ms must be at least 1";
        return error.Usage;
    }
    if (options.lang.len == 0 or options.runtime.len == 0 or options.provenance.len == 0) {
        failure.kind = .usage;
        failure.message = "record requires lang, runtime, and provenance for case metadata";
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

    const source_hash = hash.filesSha256(allocator, io, options.source_paths) catch |err| {
        failure.kind = .harness;
        failure.message = try std.fmt.allocPrint(
            allocator,
            "cannot hash original source: {s}",
            .{@errorName(err)},
        );
        return error.Harness;
    };

    var driver = runner.Driver.create(allocator, io, .{
        .argv = options.original_argv,
        .timeout_ms = options.timeout_ms,
    }) catch |err| {
        failure.kind = .process;
        failure.message = try std.fmt.allocPrint(
            allocator,
            "cannot spawn original driver: {s} ({s})",
            .{ @errorName(err), try joinArgv(allocator, options.original_argv) },
        );
        return error.Process;
    };
    defer driver.deinit();

    var output: std.array_list.Managed(u8) = .init(allocator);
    defer output.deinit();

    for (cases.items, 0..) |case, case_index| {
        const case_meta: ?CaseMeta = if (options.case_metas) |metas|
            if (case_index < metas.len) metas[case_index] else null
        else
            null;
        const input = buildInput(allocator, case.request, options.missing_fn_placeholder) catch |err| switch (err) {
            error.RequestNotObject => {
                failure.kind = .harness;
                failure.case_label = try allocator.dupe(u8, case.label);
                failure.message = "case request is not an object";
                return error.Harness;
            },
            error.MissingFn, error.InvalidFn, error.InvalidArgs => {
                failure.kind = .harness;
                failure.case_label = try allocator.dupe(u8, case.label);
                failure.message = "case request cannot be represented by case.schema.json (fn/args)";
                return error.Harness;
            },
            else => |other| return other,
        };

        const wire_line = try buildWireLine(allocator, case.request, input);
        const line = driver.request(allocator, wire_line) catch |err| {
            return failRequest(allocator, failure, driver, case.label, err);
        };
        defer allocator.free(line);

        diff.ensureResponseId(allocator, line, case.request) catch |err| {
            if (err == error.OutOfMemory) return error.OutOfMemory;
            failure.kind = .protocol;
            failure.case_label = try allocator.dupe(u8, case.label);
            failure.message = if (err == error.ResponseIdMismatch)
                "original driver response id does not match the request id"
            else
                "original driver returned a malformed JSON response";
            attachStderr(allocator, failure, driver) catch {};
            return error.Harness;
        };

        const expect = diff.expectFromResponse(allocator, line) catch |err| {
            if (err == error.OutOfMemory) return error.OutOfMemory;
            failure.kind = .protocol;
            failure.case_label = try allocator.dupe(u8, case.label);
            failure.message = "original driver response is not a valid ok/err outcome";
            attachStderr(allocator, failure, driver) catch {};
            return error.Harness;
        };

        const recorded_line = buildCaseLineWithMeta(
            allocator,
            options,
            input,
            expect,
            source_hash,
            case_meta,
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                failure.kind = .harness;
                failure.case_label = try allocator.dupe(u8, case.label);
                failure.message = "case request nesting exceeds the canonical identity depth limit";
                return error.Harness;
            },
        };
        try output.appendSlice(recorded_line);
        try output.append('\n');
    }

    driver.waitForExit();

    const cases_hash = hash.bytesSha256(allocator, output.items) catch |err| return err;
    writeOutput(io, allocator, options.output_path, output.items, failure) catch |err| {
        if (failure.message.len == 0) {
            failure.kind = .harness;
            failure.message = try std.fmt.allocPrint(
                allocator,
                "cannot write recorded cases '{s}': {s}",
                .{ options.output_path, @errorName(err) },
            );
        }
        return error.WriteFailed;
    };

    failure.arena = null;
    return .{
        .unit = options.unit,
        .seed = 0,
        .recorded = @intCast(cases.items.len),
        .quarantined = 0,
        .coverage = .{},
        .cases = options.output_path,
        .source_hash = source_hash,
        .cases_hash = cases_hash,
        .arena = arena_state,
    };
}

const Input = struct {
    /// The schema-visible function name (a placeholder for a missing fn).
    fn_text: []const u8,
    /// The wire function name; null means omit `fn` entirely.
    wire_fn: ?[]const u8,
    /// Schema-visible args (empty array when the request omitted args).
    args: std.json.Value,
    /// Wire args; null means omit `args` entirely.
    wire_args: ?std.json.Value,
    this: ?std.json.Value,
    setup: ?std.json.Value,
    replaced_missing_fn: bool,
    replaced_missing_args: bool,
};

fn buildInput(
    allocator: std.mem.Allocator,
    request: std.json.Value,
    missing_fn_placeholder: ?[]const u8,
) !Input {
    if (request != .object) return error.RequestNotObject;

    var replaced_missing_fn = false;
    const fn_text: []const u8 = if (request.object.get("fn")) |value| blk: {
        if (value != .string or value.string.len == 0) return error.InvalidFn;
        break :blk value.string;
    } else blk: {
        replaced_missing_fn = true;
        break :blk missing_fn_placeholder orelse return error.MissingFn;
    };

    var replaced_missing_args = false;
    const args: std.json.Value = if (request.object.get("args")) |value| blk: {
        if (value != .array) return error.InvalidArgs;
        break :blk value;
    } else blk: {
        replaced_missing_args = true;
        break :blk .{ .array = .init(allocator) };
    };

    return .{
        .fn_text = fn_text,
        .wire_fn = if (replaced_missing_fn) null else fn_text,
        .args = args,
        .wire_args = if (replaced_missing_args) null else args,
        .this = request.object.get("this"),
        .setup = request.object.get("setup"),
        .replaced_missing_fn = replaced_missing_fn,
        .replaced_missing_args = replaced_missing_args,
    };
}

fn putInputFields(
    allocator: std.mem.Allocator,
    object: *std.json.ObjectMap,
    input: Input,
    include_fn: bool,
) !void {
    if (include_fn) try object.put(allocator, "fn", .{ .string = input.fn_text });
    try object.put(allocator, "args", input.args);
    if (input.this) |value| try object.put(allocator, "this", value);
    if (input.setup) |value| try object.put(allocator, "setup", value);
}

fn buildWireLine(
    allocator: std.mem.Allocator,
    request: std.json.Value,
    input: Input,
) ![]u8 {
    var wire: std.json.ObjectMap = .empty;
    try wire.put(allocator, "id", request.object.get("id") orelse .null);
    if (input.wire_fn) |fn_text| try wire.put(allocator, "fn", .{ .string = fn_text });
    if (input.wire_args) |args| try wire.put(allocator, "args", args);
    if (input.this) |value| try wire.put(allocator, "this", value);
    if (input.setup) |value| try wire.put(allocator, "setup", value);
    return diff.stringifyAlloc(allocator, .{ .object = wire });
}

fn buildCaseLine(
    allocator: std.mem.Allocator,
    options: Options,
    input: Input,
    expect: std.json.Value,
    source_hash: []const u8,
) ![]u8 {
    return buildCaseLineWithMeta(allocator, options, input, expect, source_hash, null);
}

fn buildCaseLineWithMeta(
    allocator: std.mem.Allocator,
    options: Options,
    input: Input,
    expect: std.json.Value,
    source_hash: []const u8,
    case_meta: ?CaseMeta,
) ![]u8 {
    var identity: std.json.ObjectMap = .empty;
    try identity.put(allocator, "unit", .{ .string = options.unit });
    try putInputFields(allocator, &identity, input, true);

    const id = try case_identity.canonicalHash(allocator, .{ .object = identity });

    const provenance = if (case_meta) |m| m.provenance else options.provenance;
    var meta: std.json.ObjectMap = .empty;
    try meta.put(allocator, "lang", .{ .string = options.lang });
    try meta.put(allocator, "runtime", .{ .string = options.runtime });
    try meta.put(allocator, "source_hash", .{ .string = source_hash });
    try meta.put(allocator, "provenance", .{ .string = provenance });
    if (case_meta) |m| {
        if (m.seed) |seed| try meta.put(allocator, "seed", .{ .integer = @intCast(seed) });
    }
    const extra_tags: []const []const u8 = if (case_meta) |m| (m.tags orelse &.{}) else &.{};
    if (input.replaced_missing_fn or input.replaced_missing_args or extra_tags.len > 0) {
        var tags: std.json.Value = .{ .array = .init(allocator) };
        if (input.replaced_missing_fn) try tags.array.append(.{ .string = "missing-fn" });
        if (input.replaced_missing_args) try tags.array.append(.{ .string = "missing-args" });
        for (extra_tags) |tag| try tags.array.append(.{ .string = tag });
        try meta.put(allocator, "tags", tags);
    }

    var case: std.json.ObjectMap = .empty;
    try case.put(allocator, "v", .{ .integer = 1 });
    try case.put(allocator, "id", .{ .string = id });
    try case.put(allocator, "unit", .{ .string = options.unit });
    try putInputFields(allocator, &case, input, true);
    try case.put(allocator, "expect", expect);
    try case.put(allocator, "meta", .{ .object = meta });

    return diff.stringifyAlloc(allocator, .{ .object = case });
}

fn writeOutput(
    io: std.Io,
    allocator: std.mem.Allocator,
    output_path: []const u8,
    bytes: []const u8,
    failure: *Failure,
) !void {
    // A random suffix keeps concurrent recorders from sharing a temp file.
    var suffix: [8]u8 = undefined;
    io.random(&suffix);
    const suffix_hex = std.fmt.bytesToHex(suffix, .lower);
    const temp_path = try std.fmt.allocPrint(allocator, "{s}.tmp.{s}", .{ output_path, suffix_hex });
    defer allocator.free(temp_path);

    return writeOutputTo(io, allocator, temp_path, output_path, bytes, failure);
}

fn writeOutputTo(
    io: std.Io,
    allocator: std.mem.Allocator,
    temp_path: []const u8,
    output_path: []const u8,
    bytes: []const u8,
    failure: *Failure,
) !void {
    // Remove a stale temp from a previous crash. Never delete a directory.
    deleteOutput(io, temp_path) catch {};
    errdefer deleteOutput(io, temp_path) catch {};
    {
        var file = createOutput(io, temp_path) catch |err| {
            setWriteFailure(allocator, failure, output_path, err);
            return err;
        };
        defer file.close(io);
        file.writeStreamingAll(io, bytes) catch |err| {
            setWriteFailure(allocator, failure, output_path, err);
            return err;
        };
    }

    renameOutput(io, temp_path, output_path) catch |err| {
        setWriteFailure(allocator, failure, output_path, err);
        return err;
    };
}

fn setWriteFailure(
    allocator: std.mem.Allocator,
    failure: *Failure,
    output_path: []const u8,
    err: anyerror,
) void {
    failure.kind = .harness;
    failure.message = std.fmt.allocPrint(
        allocator,
        "cannot write recorded cases '{s}': {s}",
        .{ output_path, @errorName(err) },
    ) catch "";
}

fn createOutput(io: std.Io, path: []const u8) !std.Io.File {
    return if (std.fs.path.isAbsolute(path))
        std.Io.Dir.createFileAbsolute(io, path, .{})
    else
        std.Io.Dir.cwd().createFile(io, path, .{});
}

fn renameOutput(io: std.Io, old_path: []const u8, new_path: []const u8) !void {
    if (std.fs.path.isAbsolute(old_path) and std.fs.path.isAbsolute(new_path)) {
        return std.Io.Dir.renameAbsolute(old_path, new_path, io);
    }
    return std.Io.Dir.cwd().rename(old_path, std.Io.Dir.cwd(), new_path, io);
}

fn deleteOutput(io: std.Io, path: []const u8) !void {
    return if (std.fs.path.isAbsolute(path))
        std.Io.Dir.deleteFileAbsolute(io, path)
    else
        std.Io.Dir.cwd().deleteFile(io, path);
}

fn joinArgv(allocator: std.mem.Allocator, argv: []const []const u8) ![]u8 {
    return std.mem.join(allocator, " ", argv);
}

fn failRequest(
    allocator: std.mem.Allocator,
    failure: *Failure,
    driver: *runner.Driver,
    case_label: []const u8,
    err: anyerror,
) Error {
    failure.kind = switch (err) {
        error.Timeout => .timeout,
        error.EndOfStream,
        error.ResponseTooLong,
        error.ReadFailed,
        error.WriteFailed,
        => .process,
        else => .protocol,
    };
    failure.case_label = try allocator.dupe(u8, case_label);

    if (err != error.Timeout and err != error.EndOfStream) driver.kill();
    driver.waitForExit();
    failure.term = driver.term;
    attachStderr(allocator, failure, driver) catch {};

    const detail = switch (err) {
        error.Timeout => "timed out",
        error.EndOfStream => "driver_exit: exited before sending a response",
        error.ResponseTooLong => "response exceeded the 1 MiB line buffer",
        error.ReadFailed => "stdout read failed",
        error.WriteFailed => "stdin write failed",
        else => "request failed",
    };
    failure.message = std.fmt.allocPrint(
        allocator,
        "original driver: case {s} {s}",
        .{ case_label, detail },
    ) catch "";

    return if (failure.kind == .timeout or failure.kind == .process)
        error.Process
    else
        error.Harness;
}

fn attachStderr(allocator: std.mem.Allocator, failure: *Failure, driver: *runner.Driver) !void {
    failure.stderr_total = driver.stderrTotal();
    failure.stderr_tail = try driver.stderrTail(allocator);
}

test "atomic write keeps the existing output when temp creation fails" {
    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const output_path = try std.fs.path.join(arena, &.{
        ".zig-cache/tmp",
        tmp.sub_path[0..],
        "recorded.jsonl",
    });
    const temp_path = try std.fmt.allocPrint(arena, "{s}.tmp", .{output_path});

    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = output_path, .data = "old" });
    try std.Io.Dir.cwd().createDir(io, temp_path, .default_dir);

    var failure: Failure = .{};
    if (writeOutputTo(io, arena, temp_path, output_path, "new", &failure)) |_| {
        return error.TestUnexpectedResult;
    } else |_| {}

    try std.testing.expect(failure.kind == .harness);
    try std.testing.expect(failure.message.len > 0);

    const bytes = try std.Io.Dir.cwd().readFileAlloc(
        io,
        output_path,
        arena,
        .limited(1024),
    );
    try std.testing.expectEqualStrings("old", bytes);
}

test "atomic write removes temp when the final rename fails" {
    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const output_path = try std.fs.path.join(arena, &.{
        ".zig-cache/tmp",
        tmp.sub_path[0..],
        "occupied.jsonl",
    });
    const temp_path = try std.fmt.allocPrint(arena, "{s}.tmp", .{output_path});

    try std.Io.Dir.cwd().createDir(io, output_path, .default_dir);

    var failure: Failure = .{};
    if (writeOutputTo(io, arena, temp_path, output_path, "new", &failure)) |_| {
        return error.TestUnexpectedResult;
    } else |_| {}

    try std.testing.expect(failure.kind == .harness);
    try std.testing.expectError(
        error.FileNotFound,
        std.Io.Dir.cwd().openFile(io, temp_path, .{}),
    );
    const dir = try std.Io.Dir.cwd().openDir(io, output_path, .{});
    dir.close(io);
}

test "recorded case is a schema envelope with a stable id" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const source_hash = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const request = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"id\":7,\"fn\":\"echo\",\"args\":[{\"t\":\"string\",\"v\":\"x\"}]}",
        .{ .allocate = .alloc_always },
    );
    const expect_ok = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"ok\":{\"t\":\"string\",\"v\":\"x\"}}",
        .{ .allocate = .alloc_always },
    );
    const expect_other = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"ok\":{\"t\":\"string\",\"v\":\"y\"}}",
        .{ .allocate = .alloc_always },
    );

    var options: Options = .{
        .unit = "demo",
        .cases_path = "in.jsonl",
        .output_path = "out.jsonl",
        .original_argv = &.{"driver"},
        .source_paths = &.{"driver"},
        .lang = "python",
        .runtime = "CPython",
    };
    const input = try buildInput(arena, request, null);
    const first = try buildCaseLine(arena, options, input, expect_ok, source_hash);
    const second = try buildCaseLine(arena, options, input, expect_other, source_hash);

    const parsed_first = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        first,
        .{ .allocate = .alloc_always },
    );
    const parsed_second = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        second,
        .{ .allocate = .alloc_always },
    );

    try std.testing.expectEqual(@as(i64, 1), parsed_first.object.get("v").?.integer);
    try std.testing.expect(std.mem.startsWith(u8, parsed_first.object.get("id").?.string, "sha256:"));
    try std.testing.expectEqualStrings("demo", parsed_first.object.get("unit").?.string);
    try std.testing.expectEqualStrings("echo", parsed_first.object.get("fn").?.string);
    try std.testing.expect(parsed_first.object.get("args").? == .array);
    try std.testing.expect(parsed_first.object.get("expect").? == .object);
    const meta = parsed_first.object.get("meta").?.object;
    try std.testing.expectEqualStrings("python", meta.get("lang").?.string);
    try std.testing.expectEqualStrings("CPython", meta.get("runtime").?.string);
    try std.testing.expectEqualStrings("input", meta.get("provenance").?.string);
    try std.testing.expectEqualStrings(source_hash, meta.get("source_hash").?.string);
    try std.testing.expectEqualStrings(
        parsed_first.object.get("id").?.string,
        parsed_second.object.get("id").?.string,
    );

    const missing_fn = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"id\":8,\"args\":[{\"t\":\"string\",\"v\":\"x\"}]}",
        .{ .allocate = .alloc_always },
    );
    options.missing_fn_placeholder = "__missing__";
    const missing_input = try buildInput(arena, missing_fn, options.missing_fn_placeholder);
    try std.testing.expect(missing_input.replaced_missing_fn);
    const missing_line = try buildCaseLine(arena, options, missing_input, expect_ok, source_hash);
    const parsed_missing = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        missing_line,
        .{ .allocate = .alloc_always },
    );
    try std.testing.expectEqualStrings("__missing__", parsed_missing.object.get("fn").?.string);
    const tags = parsed_missing.object.get("meta").?.object.get("tags").?.array;
    try std.testing.expectEqualStrings("missing-fn", tags.items[0].string);

    const wire_line = try buildWireLine(arena, missing_fn, missing_input);
    const parsed_wire = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        wire_line,
        .{ .allocate = .alloc_always },
    );
    try std.testing.expect(parsed_wire.object.get("fn") == null);
    try std.testing.expect(parsed_wire.object.get("args") != null);

    const missing_args = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"id\":9,\"fn\":\"ping\"}",
        .{ .allocate = .alloc_always },
    );
    const missing_args_input = try buildInput(arena, missing_args, null);
    try std.testing.expect(missing_args_input.replaced_missing_args);
    const missing_args_wire = try buildWireLine(arena, missing_args, missing_args_input);
    const parsed_args_wire = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        missing_args_wire,
        .{ .allocate = .alloc_always },
    );
    try std.testing.expect(parsed_args_wire.object.get("args") == null);
    try std.testing.expectEqualStrings("ping", parsed_args_wire.object.get("fn").?.string);
}
