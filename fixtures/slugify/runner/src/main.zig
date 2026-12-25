//! Standalone behavioral runner for the slugify fixture.
//!
//! Commands:
//!   diff   replay cases, compare the original and the port
//!   bench  cold start, IPC, per-case throughput
//!   check  diff + bench (exit 1 on more than --max-mismatch differences)
//!
//! Exit codes: 0 pass, 1 mismatch/gate failure, 2 usage/config, 3 process or
//! timeout, 4 harness/internal error.

const std = @import("std");
const builtin = @import("builtin");
const runner_core = @import("runner_core");
const canonical = runner_core.canonical;
const diff = runner_core.diff;
const bench = runner_core.bench;

const is_windows = builtin.os.tag == .windows;

const default_cases = "fixtures/slugify/cases/cases.jsonl";
const default_original_arg = "fixtures/slugify/python/driver.py";
const default_python = if (is_windows) "python" else "python3";
const default_port = if (is_windows)
    "fixtures/slugify/zig/zig-out/bin/slugify-port.exe"
else
    "fixtures/slugify/zig/zig-out/bin/slugify-port";

const Command = enum { diff, bench, check, help };

const Options = struct {
    unit: []const u8 = "slugify",
    cases: []const u8 = default_cases,
    cases_touched: bool = false,
    timeout_ms: u64 = 30_000,
    budget_ms: ?u64 = null,
    mode: diff.Mode = .auto,
    only: ?[]const u8 = null,
    json: bool = false,

    rounds: usize = 3,
    warmup: usize = 1,
    ping_samples: usize = 200,
    cold_runs: usize = 3,
    max_mismatch: u64 = 0,

    original_exec: ?[]const u8 = null,
    original_args: std.array_list.Managed([]const u8),
    original_argv_override: ?[]const []const u8 = null,
    original_touched: bool = false,
    original_default_arg: []const u8 = default_original_arg,

    port_exec: ?[]const u8 = null,
    port_args: std.array_list.Managed([]const u8),
    port_argv_override: ?[]const []const u8 = null,
    port_touched: bool = false,
    port_default: []const u8 = default_port,

    fn init(allocator: std.mem.Allocator) Options {
        return .{
            .original_args = std.array_list.Managed([]const u8).init(allocator),
            .port_args = std.array_list.Managed([]const u8).init(allocator),
        };
    }

    fn deinit(self: *Options) void {
        self.original_args.deinit();
        self.port_args.deinit();
    }

    fn originalArgv(self: *const Options, allocator: std.mem.Allocator) ![]const []const u8 {
        if (self.original_argv_override) |argv| return argv;

        var argv = std.array_list.Managed([]const u8).init(allocator);
        try argv.append(self.original_exec orelse default_python);
        try argv.appendSlice(self.original_args.items);
        if (self.original_args.items.len == 0) {
            try argv.append(self.original_default_arg);
        }
        return argv.toOwnedSlice();
    }

    fn portArgv(self: *const Options, allocator: std.mem.Allocator) ![]const []const u8 {
        if (self.port_argv_override) |argv| return argv;

        var argv = std.array_list.Managed([]const u8).init(allocator);
        try argv.append(self.port_exec orelse self.port_default);
        try argv.appendSlice(self.port_args.items);
        return argv.toOwnedSlice();
    }
};

pub fn main(init: std.process.Init) !void {
    const allocator = init.arena.allocator();
    const io = init.io;

    const stdout_buffer = try allocator.alloc(u8, 64 * 1024);
    var stdout = std.Io.File.stdout().writer(io, stdout_buffer);

    const stderr_buffer = try allocator.alloc(u8, 16 * 1024);
    var stderr = std.Io.File.stderr().writer(io, stderr_buffer);

    const code = run(init, allocator, io, &stdout.interface, &stderr.interface) catch |err| {
        stderr.interface.print("slugify-runner: {s}\n", .{@errorName(err)}) catch {};
        stderr.flush() catch {};
        std.process.exit(4);
    };

    stdout.flush() catch {};
    stderr.flush() catch {};
    std.process.exit(code);
}

fn run(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    io: std.Io,
    stdout: *std.Io.Writer,
    stderr: *std.Io.Writer,
) !u8 {
    var args_it = try std.process.Args.Iterator.initAllocator(init.minimal.args, allocator);
    defer args_it.deinit();
    _ = args_it.next(); // executable

    const command_text = args_it.next() orelse {
        try printUsage(stderr);
        return 2;
    };
    const command = parseCommand(command_text) orelse {
        try stderr.print("unknown command: {s}\n", .{command_text});
        try printUsage(stderr);
        return 2;
    };
    if (command == .help) {
        try printUsage(stdout);
        return 0;
    }

    var raw_args = std.array_list.Managed([]const u8).init(allocator);
    defer raw_args.deinit();
    while (args_it.next()) |arg| try raw_args.append(arg);

    var options = Options.init(allocator);
    defer options.deinit();

    if (findConfigPath(raw_args.items)) |config_path| {
        applyConfigFile(allocator, io, config_path, &options) catch |err| {
            try stderr.print("cannot load config '{s}': {s}\n", .{ config_path, @errorName(err) });
            return 2;
        };
    }

    parseFlags(raw_args.items, &options) catch |err| {
        if (err == error.HelpRequested) {
            try printUsage(stdout);
            return 0;
        }
        try stderr.writeAll("invalid arguments; run 'slugify-runner help'\n");
        return 2;
    };

    resolveDefaults(io, &options);

    return switch (command) {
        .diff => runDiff(allocator, io, options, stdout, stderr),
        .bench => runBench(allocator, io, options, stdout, stderr),
        .check => runCheck(allocator, io, options, stdout, stderr),
        .help => 0,
    };
}

/// The runner is usually launched from the repository root, but `zig build
/// run` and direct invocation from `fixtures/slugify/runner` are also common.
/// Resolve defaults by checking a few known-relative locations; explicit
/// flags/config values are never rewritten.
fn resolveDefaults(io: std.Io, options: *Options) void {
    if (!options.cases_touched) {
        if (firstExisting(io, &.{
            default_cases,
            "../cases/cases.jsonl",
        })) |path| options.cases = path;
    }

    if (!options.port_touched and options.port_exec == null) {
        if (firstExisting(io, &.{
            default_port,
            if (is_windows) "../zig/zig-out/bin/slugify-port.exe" else "../zig/zig-out/bin/slugify-port",
        })) |path| options.port_default = path;
    }

    if (options.original_args.items.len == 0) {
        if (firstExisting(io, &.{
            default_original_arg,
            "../python/driver.py",
        })) |path| options.original_default_arg = path;
    }
}

fn firstExisting(io: std.Io, candidates: []const []const u8) ?[]const u8 {
    for (candidates) |candidate| {
        std.Io.Dir.cwd().access(io, candidate, .{}) catch continue;
        return candidate;
    }
    return null;
}

fn parseCommand(text: []const u8) ?Command {
    if (std.mem.eql(u8, text, "diff")) return .diff;
    if (std.mem.eql(u8, text, "bench")) return .bench;
    if (std.mem.eql(u8, text, "check")) return .check;
    if (std.mem.eql(u8, text, "help") or std.mem.eql(u8, text, "--help") or std.mem.eql(u8, text, "-h")) return .help;
    return null;
}

fn runDiff(
    allocator: std.mem.Allocator,
    io: std.Io,
    options: Options,
    stdout: *std.Io.Writer,
    stderr: *std.Io.Writer,
) !u8 {
    const original_argv = try options.originalArgv(allocator);
    const port_argv = try options.portArgv(allocator);

    var failure: diff.Failure = .{};
    var result = diff.run(allocator, io, .{
        .unit = options.unit,
        .cases_path = options.cases,
        .mode = options.mode,
        .original_argv = original_argv,
        .port_argv = port_argv,
        .timeout_ms = options.timeout_ms,
        .budget_ms = options.budget_ms,
        .only = options.only,
        .repro_command = "slugify-runner diff",
    }, &failure) catch |err| {
        try printDiffFailure(stderr, &failure, err);
        failure.deinit(allocator);
        return exitCodeFor(err);
    };
    defer result.deinit(allocator);

    if (options.json) {
        try writeDiffJson(allocator, stdout, &result);
    } else {
        try writeDiffHuman(stdout, &result, options.mode);
    }
    return if (result.failed == 0) 0 else 1;
}

fn runBench(
    allocator: std.mem.Allocator,
    io: std.Io,
    options: Options,
    stdout: *std.Io.Writer,
    stderr: *std.Io.Writer,
) !u8 {
    const original_argv = try options.originalArgv(allocator);
    const port_argv = try options.portArgv(allocator);

    var failure: bench.Failure = .{};
    var result = bench.run(allocator, io, .{
        .unit = options.unit,
        .cases_path = options.cases,
        .original_argv = original_argv,
        .port_argv = port_argv,
        .timeout_ms = options.timeout_ms,
        .budget_ms = options.budget_ms,
        .rounds = options.rounds,
        .warmup = options.warmup,
        .ping_samples = options.ping_samples,
        .cold_runs = options.cold_runs,
    }, &failure) catch |err| {
        try printBenchFailure(stderr, &failure, err);
        failure.deinit(allocator);
        return exitCodeFor(err);
    };
    defer result.deinit(allocator);

    if (options.json) {
        try writeBenchJson(stdout, &result);
    } else {
        try writeBenchHuman(stdout, &result);
    }
    return 0;
}

fn runCheck(
    allocator: std.mem.Allocator,
    io: std.Io,
    options: Options,
    stdout: *std.Io.Writer,
    stderr: *std.Io.Writer,
) !u8 {
    const original_argv = try options.originalArgv(allocator);
    const port_argv = try options.portArgv(allocator);

    var diff_failure: diff.Failure = .{};
    var diff_result = diff.run(allocator, io, .{
        .unit = options.unit,
        .cases_path = options.cases,
        .mode = options.mode,
        .original_argv = original_argv,
        .port_argv = port_argv,
        .timeout_ms = options.timeout_ms,
        .budget_ms = options.budget_ms,
        .only = options.only,
        .repro_command = "slugify-runner diff",
    }, &diff_failure) catch |err| {
        try printDiffFailure(stderr, &diff_failure, err);
        diff_failure.deinit(allocator);
        return exitCodeFor(err);
    };
    defer diff_result.deinit(allocator);

    if (!options.json) {
        try writeDiffHuman(stdout, &diff_result, options.mode);
    }

    if (diff_result.failed > options.max_mismatch) {
        if (options.json) try writeDiffJson(allocator, stdout, &diff_result);
        return 1;
    }

    var bench_failure: bench.Failure = .{};
    var bench_result = bench.run(allocator, io, .{
        .unit = options.unit,
        .cases_path = options.cases,
        .original_argv = original_argv,
        .port_argv = port_argv,
        .timeout_ms = options.timeout_ms,
        .budget_ms = options.budget_ms,
        .rounds = options.rounds,
        .warmup = options.warmup,
        .ping_samples = options.ping_samples,
        .cold_runs = options.cold_runs,
    }, &bench_failure) catch |err| {
        try printBenchFailure(stderr, &bench_failure, err);
        bench_failure.deinit(allocator);
        return exitCodeFor(err);
    };
    defer bench_result.deinit(allocator);

    if (options.json) {
        try writeCheckJson(allocator, stdout, &diff_result, &bench_result);
    } else {
        try writeBenchHuman(stdout, &bench_result);
    }
    return 0;
}

fn exitCodeFor(err: anyerror) u8 {
    return switch (err) {
        error.Usage => 2,
        error.Process => 3,
        error.Harness => 4,
        error.OutOfMemory => 4,
        else => 4,
    };
}

// ---------------------------------------------------------------------------
// CLI parsing
// ---------------------------------------------------------------------------

fn findConfigPath(args: []const []const u8) ?[]const u8 {
    var index: usize = 0;
    while (index < args.len) : (index += 1) {
        if (std.mem.eql(u8, args[index], "--config")) {
            if (index + 1 < args.len) return args[index + 1];
            return null;
        }
    }
    return null;
}

fn parseFlags(
    args: []const []const u8,
    options: *Options,
) !void {
    var index: usize = 0;
    while (index < args.len) {
        const flag = args[index];
        index += 1;

        if (std.mem.eql(u8, flag, "--json")) {
            options.json = true;
        } else if (std.mem.eql(u8, flag, "--help") or std.mem.eql(u8, flag, "-h")) {
            return error.HelpRequested;
        } else if (std.mem.eql(u8, flag, "--unit")) {
            options.unit = try takeValue(args, &index, flag);
        } else if (std.mem.eql(u8, flag, "--cases")) {
            options.cases = try takeValue(args, &index, flag);
            options.cases_touched = true;
        } else if (std.mem.eql(u8, flag, "--timeout-ms")) {
            options.timeout_ms = try parseU64(try takeValue(args, &index, flag));
        } else if (std.mem.eql(u8, flag, "--budget-ms")) {
            options.budget_ms = try parseU64(try takeValue(args, &index, flag));
        } else if (std.mem.eql(u8, flag, "--only")) {
            options.only = try takeValue(args, &index, flag);
        } else if (std.mem.eql(u8, flag, "--mode")) {
            options.mode = try parseMode(try takeValue(args, &index, flag));
        } else if (std.mem.eql(u8, flag, "--rounds")) {
            options.rounds = @intCast(try parseU64(try takeValue(args, &index, flag)));
        } else if (std.mem.eql(u8, flag, "--warmup")) {
            options.warmup = @intCast(try parseU64(try takeValue(args, &index, flag)));
        } else if (std.mem.eql(u8, flag, "--ping-samples")) {
            options.ping_samples = @intCast(try parseU64(try takeValue(args, &index, flag)));
        } else if (std.mem.eql(u8, flag, "--cold-runs")) {
            options.cold_runs = @intCast(try parseU64(try takeValue(args, &index, flag)));
        } else if (std.mem.eql(u8, flag, "--max-mismatch")) {
            options.max_mismatch = try parseU64(try takeValue(args, &index, flag));
        } else if (std.mem.eql(u8, flag, "--original-exec")) {
            try beginOriginalOverride(options);
            options.original_exec = try takeValue(args, &index, flag);
            options.original_touched = true;
        } else if (std.mem.eql(u8, flag, "--original-arg")) {
            try beginOriginalOverride(options);
            try options.original_args.append(try takeValue(args, &index, flag));
            options.original_touched = true;
        } else if (std.mem.eql(u8, flag, "--port-exec")) {
            try beginPortOverride(options);
            options.port_exec = try takeValue(args, &index, flag);
            options.port_touched = true;
        } else if (std.mem.eql(u8, flag, "--port-arg")) {
            try beginPortOverride(options);
            try options.port_args.append(try takeValue(args, &index, flag));
            options.port_touched = true;
        } else if (std.mem.eql(u8, flag, "--config")) {
            _ = try takeValue(args, &index, flag); // handled in the first pass
        } else if (std.mem.startsWith(u8, flag, "--")) {
            return error.UnknownFlag;
        } else {
            return error.UnexpectedArgument;
        }
    }
}

fn beginOriginalOverride(options: *Options) !void {
    if (options.original_touched) return;
    if (options.original_argv_override) |argv| {
        options.original_argv_override = null;
        if (argv.len > 0) options.original_exec = argv[0];
        for (argv[1..]) |arg| try options.original_args.append(arg);
    }
}

fn beginPortOverride(options: *Options) !void {
    if (options.port_touched) return;
    if (options.port_argv_override) |argv| {
        options.port_argv_override = null;
        if (argv.len > 0) options.port_exec = argv[0];
        for (argv[1..]) |arg| try options.port_args.append(arg);
    }
}

fn takeValue(args: []const []const u8, index: *usize, flag: []const u8) ![]const u8 {
    if (index.* >= args.len) {
        _ = flag;
        return error.MissingValue;
    }
    const value = args[index.*];
    index.* += 1;
    return value;
}

fn parseU64(text: []const u8) !u64 {
    return std.fmt.parseInt(u64, text, 10) catch error.InvalidNumber;
}

fn parseMode(text: []const u8) !diff.Mode {
    if (std.mem.eql(u8, text, "auto")) return .auto;
    if (std.mem.eql(u8, text, "live")) return .live;
    if (std.mem.eql(u8, text, "recorded")) return .recorded;
    return error.InvalidMode;
}

fn applyConfigFile(
    allocator: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
    options: *Options,
) !void {
    const bytes = try std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(16 * 1024 * 1024));
    defer allocator.free(bytes);

    const value = try std.json.parseFromSliceLeaky(
        std.json.Value,
        allocator,
        bytes,
        .{ .allocate = .alloc_always },
    );
    if (value != .object) return error.ConfigNotObject;
    const object = value.object;

    if (getString(object, "unit")) |text| options.unit = text;
    if (getString(object, "cases")) |text| {
        options.cases = text;
        options.cases_touched = true;
    }
    if (getU64(object, "timeout_ms")) |number| options.timeout_ms = number;
    if (getU64(object, "budget_ms")) |number| options.budget_ms = number;
    if (getU64(object, "rounds")) |number| options.rounds = @intCast(number);
    if (getU64(object, "warmup")) |number| options.warmup = @intCast(number);
    if (getU64(object, "ping_samples")) |number| options.ping_samples = @intCast(number);
    if (getU64(object, "cold_runs")) |number| options.cold_runs = @intCast(number);
    if (getU64(object, "max_mismatch")) |number| options.max_mismatch = number;
    if (getString(object, "mode")) |text| options.mode = try parseMode(text);

    if (try getStringArray(allocator, object, "original")) |argv| options.original_argv_override = argv;
    if (try getStringArray(allocator, object, "port")) |argv| options.port_argv_override = argv;
}

fn getString(object: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const value = object.get(key) orelse return null;
    return if (value == .string) value.string else null;
}

fn getU64(object: std.json.ObjectMap, key: []const u8) ?u64 {
    const value = object.get(key) orelse return null;
    if (value == .integer and value.integer >= 0) return @intCast(value.integer);
    return null;
}

fn getStringArray(
    allocator: std.mem.Allocator,
    object: std.json.ObjectMap,
    key: []const u8,
) !?[]const []const u8 {
    const value = object.get(key) orelse return null;
    if (value != .object) return error.ConfigNotObject;
    const argv = value.object.get("argv") orelse return error.ConfigMissingArgv;
    if (argv != .array) return error.ConfigArgvNotArray;

    const items = argv.array.items;
    const out = try allocator.alloc([]const u8, items.len);
    for (items, 0..) |item, index| {
        if (item != .string) return error.ConfigArgvNotString;
        out[index] = item.string;
    }
    return out;
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

const MismatchOut = struct {
    signature: []const u8,
    kind: []const u8,
    path: []const u8,
    expected: std.json.Value,
    actual: std.json.Value,
    count: u64,
    first_case: []const u8,
    context: []const u8,
    repro: []const u8,
};

const DiffOut = struct {
    unit: []const u8,
    total: u64,
    passed: u64,
    failed: u64,
    skipped: u64,
    mismatches: []const MismatchOut,
    coverage: diff.Coverage,
    port_hash: []const u8,
    stale: bool,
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
};

const CheckOut = struct {
    diff: DiffOut,
    bench: BenchOut,
};

fn toDiffOut(allocator: std.mem.Allocator, result: *const diff.Result) !DiffOut {
    const mismatches = try allocator.alloc(MismatchOut, result.mismatches.len);
    for (result.mismatches, 0..) |group, index| {
        const expected = if (group.kind == .extra)
            try diff.absentValue(allocator)
        else
            try diff.taggedValue(allocator, group.expected);

        const actual = if (group.kind == .missing)
            try diff.absentValue(allocator)
        else
            try diff.taggedValue(allocator, group.actual);

        mismatches[index] = .{
            .signature = group.signature,
            .kind = canonical.outputName(group.kind),
            .path = group.path,
            .expected = expected,
            .actual = actual,
            .count = group.count,
            .first_case = group.first_case,
            .context = group.context,
            .repro = group.repro,
        };
    }

    return .{
        .unit = result.unit,
        .total = result.total,
        .passed = result.passed,
        .failed = result.failed,
        .skipped = result.skipped,
        .mismatches = mismatches,
        .coverage = result.coverage,
        .port_hash = result.port_hash,
        .stale = result.stale,
    };
}

fn toSideOut(side: bench.Side) SideOut {
    return .{
        .cold_start_ms = side.cold_start_ms,
        .ipc_us = .{ .p50 = side.ipc_us.p50, .p95 = side.ipc_us.p95, .p99 = side.ipc_us.p99 },
        .per_case_us = .{ .p50 = side.per_case_us.p50, .p95 = side.per_case_us.p95, .p99 = side.per_case_us.p99 },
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

fn toBenchOut(result: *const bench.Result) BenchOut {
    return .{
        .unit = result.unit,
        .original = toSideOut(result.original),
        .port = toSideOut(result.port),
        .verdict = result.verdict,
    };
}

fn writeDiffJson(allocator: std.mem.Allocator, writer: *std.Io.Writer, result: *const diff.Result) !void {
    const output = try toDiffOut(allocator, result);
    try std.json.Stringify.value(output, .{ .whitespace = .indent_2 }, writer);
    try writer.writeByte('\n');
}

fn writeBenchJson(writer: *std.Io.Writer, result: *const bench.Result) !void {
    const output = toBenchOut(result);
    try std.json.Stringify.value(output, .{ .whitespace = .indent_2 }, writer);
    try writer.writeByte('\n');
}

fn writeCheckJson(
    allocator: std.mem.Allocator,
    writer: *std.Io.Writer,
    diff_result: *const diff.Result,
    bench_result: *const bench.Result,
) !void {
    const output: CheckOut = .{
        .diff = try toDiffOut(allocator, diff_result),
        .bench = toBenchOut(bench_result),
    };
    try std.json.Stringify.value(output, .{ .whitespace = .indent_2 }, writer);
    try writer.writeByte('\n');
}

fn writeDiffHuman(writer: *std.Io.Writer, result: *const diff.Result, mode: diff.Mode) !void {
    if (result.failed == 0) {
        try writer.print("diff: PASS ({d} cases, {s}, skipped {d})\n", .{
            result.total,
            @tagName(mode),
            result.skipped,
        });
    } else {
        try writer.print("diff: FAIL ({d}/{d} cases, {d} mismatch group(s), skipped {d})\n", .{
            result.failed,
            result.total,
            result.mismatches.len,
            result.skipped,
        });
    }
    try writer.print("port: {s}\n", .{result.port_hash});

    for (result.mismatches) |group| {
        try writer.print("\n[{d}x] {s}\n", .{ group.count, group.signature });
        try writer.print("  first: {s}\n", .{group.first_case});
        try writer.print("  path:  {s}\n", .{group.path});
        var lines = std.mem.splitScalar(u8, group.context, '\n');
        while (lines.next()) |line| try writer.print("  {s}\n", .{line});
        try writer.print("  repro: {s}\n", .{group.repro});
    }
}

fn writeBenchHuman(writer: *std.Io.Writer, result: *const bench.Result) !void {
    try writer.print("bench: {s}\n", .{result.unit});
    try writeSideHuman(writer, "original", result.original);
    try writeSideHuman(writer, "port", result.port);
    try writer.print("verdict: {s}\n", .{result.verdict});
}

fn writeSideHuman(writer: *std.Io.Writer, name: []const u8, side: bench.Side) !void {
    try writer.print(
        "{s}: cold {d:.2} ms | ipc p50 {d} us p95 {d} | per-case p50 {d} us p95 {d} | pure ~{d} us | {d:.0} cases/s ({d} samples)\n",
        .{
            name,
            side.cold_start_ms,
            side.ipc_us.p50,
            side.ipc_us.p95,
            side.per_case_us.p50,
            side.per_case_us.p95,
            side.pure_execution_us,
            side.throughput,
            side.samples.per_case,
        },
    );
}

fn printDiffFailure(writer: *std.Io.Writer, failure: *const diff.Failure, err: anyerror) !void {
    try writer.print("diff: {s}\n", .{@errorName(err)});
    if (failure.message.len > 0) try writer.print("{s}\n", .{failure.message});
    if (failure.case_label) |label| try writer.print("case: {s}\n", .{label});
    if (failure.term) |term| try writer.print("driver: {f}\n", .{term});
    if (failure.stderr_tail.len > 0) {
        try writer.print("stderr (last {d} of {d} bytes):\n{s}\n", .{
            failure.stderr_tail.len,
            failure.stderr_total,
            failure.stderr_tail,
        });
    }
}

fn printBenchFailure(writer: *std.Io.Writer, failure: *const bench.Failure, err: anyerror) !void {
    try writer.print("bench: {s}\n", .{@errorName(err)});
    if (failure.message.len > 0) try writer.print("{s}\n", .{failure.message});
    if (failure.stderr_tail.len > 0) {
        try writer.print("stderr (last {d} of {d} bytes):\n{s}\n", .{
            failure.stderr_tail.len,
            failure.stderr_total,
            failure.stderr_tail,
        });
    }
}

fn printUsage(writer: *std.Io.Writer) !void {
    try writer.writeAll(
        \\usage: slugify-runner <diff|bench|check> [options]
        \\
        \\diff options:
        \\  --original-exec <path>   original interpreter/executable (default: python)
        \\                           keeps ../python/driver.py unless --original-arg is set
        \\  --original-arg <arg>     repeatable; replaces the default driver.py arg
        \\  --port-exec <path>       port executable (default: fixtures/slugify/zig/zig-out/bin/slugify-port)
        \\  --port-arg <arg>         repeatable
        \\  --cases <path>           JSONL cases (default: fixtures/slugify/cases/cases.jsonl)
        \\  --mode <auto|live|recorded>
        \\  --only <id>              run one case by request id
        \\  --timeout-ms <n>         per-request deadline (default: 30000)
        \\  --budget-ms <n>          overall replay budget (optional)
        \\  --json                   print the diff result object
        \\
        \\bench options:
        \\  --rounds <n>             measured passes (default: 3)
        \\  --warmup <n>             warmup passes (default: 1)
        \\  --ping-samples <n>       IPC ping samples (default: 200)
        \\  --cold-runs <n>          cold-start samples (default: 3)
        \\
        \\check options:
        \\  --max-mismatch <n>       allowed differences before exit 1 (default: 0)
        \\
        \\common:
        \\  --unit <name>            unit label (default: slugify)
        \\  --config <path>          JSON config with original.argv/port.argv/cases/...
        \\
        \\exit codes: 0 pass, 1 mismatch, 2 usage, 3 process/timeout, 4 harness
        \\
    );
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test {
    _ = @import("integration_test.zig");
}

test "default port name matches the host" {
    const argv = [_][]const u8{default_port};
    try std.testing.expect(argv[0].len > 0);
    if (is_windows) {
        try std.testing.expect(std.mem.endsWith(u8, default_port, ".exe"));
    }
}

test "mode parser rejects unknown values" {
    try std.testing.expectEqual(diff.Mode.recorded, try parseMode("recorded"));
    try std.testing.expectError(error.InvalidMode, parseMode("other"));
}

test "--original-exec keeps the default driver argument" {
    var options = Options.init(std.testing.allocator);
    defer options.deinit();
    const flags = [_][]const u8{ "--original-exec", "custom-python" };
    try parseFlags(&flags, &options);

    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    resolveDefaults(threaded.io(), &options);

    const argv = try options.originalArgv(std.testing.allocator);
    defer std.testing.allocator.free(argv);
    try std.testing.expectEqual(@as(usize, 2), argv.len);
    try std.testing.expectEqualStrings("custom-python", argv[0]);
    try std.testing.expect(std.mem.endsWith(u8, argv[1], "driver.py"));
}

test "--original-arg replaces the default driver argument" {
    var options = Options.init(std.testing.allocator);
    defer options.deinit();
    const flags = [_][]const u8{
        "--original-exec",
        "custom-python",
        "--original-arg",
        "script.py",
    };
    try parseFlags(&flags, &options);

    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    resolveDefaults(threaded.io(), &options);

    const argv = try options.originalArgv(std.testing.allocator);
    defer std.testing.allocator.free(argv);
    try std.testing.expectEqual(@as(usize, 2), argv.len);
    try std.testing.expectEqualStrings("custom-python", argv[0]);
    try std.testing.expectEqualStrings("script.py", argv[1]);
}
