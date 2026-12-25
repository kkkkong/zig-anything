//! MCP `lock` tool: explicit cases/cheat baseline generation.
//!
//! Gate never writes baselines. This tool validates every requested target
//! before writing any file, then writes each lock atomically.

const std = @import("std");
const tool = @import("tool.zig");
const unit_tool = @import("unit_tool.zig");
const case_validate = @import("case_validate.zig");
const units = @import("units.zig");
const case_lock = @import("case_lock.zig");
const cheat_literals = @import("cheat_literals.zig");
const cheat_tests = @import("cheat_tests.zig");
const runner_core = @import("runner_core");

const diff = runner_core.diff;
const hash = runner_core.hash;
const case_identity = runner_core.case_identity;

const allowed_args = [_][]const u8{ "root", "unit", "targets" };

const Args = struct {
    root: []const u8 = ".",
    unit: []const u8 = "slugify",
};

const Targets = struct {
    cases: bool = false,
    cheat_literals: bool = false,
    cheat_tests: bool = false,

    fn count(self: Targets) usize {
        return @as(usize, @intFromBool(self.cases)) +
            @as(usize, @intFromBool(self.cheat_literals)) +
            @as(usize, @intFromBool(self.cheat_tests));
    }
};

const TargetError = error{
    ExpectedArray,
    ExpectedString,
    EmptyTargets,
    TooManyTargets,
    DuplicateTarget,
    UnknownTarget,
};

const LockOut = struct {
    unit: []const u8,
    cases: []const u8,
    lock: []const u8,
    ids: u64,
    cases_hash: []const u8,
};

pub fn run(ctx: *tool.Context, args: std.json.Value) !tool.Outcome {
    if (args != .object) return usageOutcome(ctx, "arguments must be an object", .{});
    if (tool.unknownKey(args, &allowed_args)) |key| {
        return usageOutcome(ctx, "unknown argument '{s}'", .{key});
    }

    const parsed = parseArgs(args) catch |err| {
        return switch (err) {
            error.ExpectedString => usageOutcome(ctx, "root and unit must be strings", .{}),
            error.ExpectedInteger => usageOutcome(ctx, "root and unit must be strings", .{}),
            error.OutOfRange => usageOutcome(ctx, "root and unit must be strings", .{}),
        };
    };
    if (parsed.root.len == 0) return usageOutcome(ctx, "root must not be empty", .{});
    if (parsed.unit.len == 0) return usageOutcome(ctx, "unit must not be empty", .{});

    const targets = parseTargets(args) catch |err| {
        return switch (err) {
            error.ExpectedArray => usageOutcome(ctx, "targets must be an array", .{}),
            error.ExpectedString => usageOutcome(ctx, "targets entries must be strings", .{}),
            error.EmptyTargets => usageOutcome(ctx, "targets must not be empty", .{}),
            error.TooManyTargets => usageOutcome(ctx, "targets has too many entries", .{}),
            error.DuplicateTarget => usageOutcome(ctx, "targets must not contain duplicates", .{}),
            error.UnknownTarget => usageOutcome(
                ctx,
                "targets entries must be cases, cheat-literals, or cheat-tests",
                .{},
            ),
        };
    };

    const resolution = try unit_tool.resolve(ctx, parsed.root, parsed.unit, .{
        .cases = .recorded,
        .original = false,
        .port = false,
    });
    const resolved = switch (resolution) {
        .ok => |resolved| resolved,
        .fail => |mapped| return .{ .fail = mapped },
    };

    const bytes = std.Io.Dir.cwd().readFileAlloc(
        ctx.io,
        resolved.cases_path,
        ctx.arena,
        .limited(256 * 1024 * 1024),
    ) catch |err| {
        return ioOutcome(
            ctx,
            "cannot read recorded cases '{s}': {s}",
            .{ resolved.cases_path, @errorName(err) },
        );
    };

    var cases = diff.loadCases(ctx.arena, bytes) catch |err| {
        return gateOutcome(
            ctx,
            "recorded cases '{s}' are not valid JSONL: {s}",
            .{ resolved.cases_path, @errorName(err) },
        );
    };
    defer diff.freeCases(ctx.arena, &cases);
    if (cases.items.len == 0) {
        return gateOutcome(ctx, "recorded cases file contains no cases", .{});
    }

    const ids = try ctx.arena.alloc([]const u8, cases.items.len);
    const requests = try ctx.arena.alloc(std.json.Value, cases.items.len);
    var seen = std.StringHashMap(void).init(ctx.arena);
    for (cases.items, 0..) |case, index| {
        case_validate.validate(case.request, resolved.unit) catch |err| {
            return gateOutcome(
                ctx,
                "case {s} failed case.schema.json: {s}",
                .{ case.label, @errorName(err) },
            );
        };
        const declared_id = case.request.object.get("id").?.string;
        const computed_id = try case_identity.idForCase(ctx.arena, resolved.unit, case.request);
        if (!std.mem.eql(u8, declared_id, computed_id)) {
            return gateOutcome(
                ctx,
                "case {s} id does not match its canonical input identity",
                .{case.label},
            );
        }
        if (seen.contains(case.label)) {
            return gateOutcome(ctx, "duplicate case id {s}", .{case.label});
        }
        try seen.put(case.label, {});
        ids[index] = case.label;
        requests[index] = case.request;
    }

    const cases_hash = try hash.bytesSha256(ctx.arena, bytes);

    // Validate every requested target before writing anything.
    var literal_entries: ?[]const cheat_literals.Entry = null;
    if (targets.cheat_literals) {
        const build_path = resolved.build_path orelse {
            return gateOutcome(ctx, "cheat-literals needs a Zig build path", .{});
        };
        const values = try cheat_literals.collectRecorded(ctx.arena, requests);
        const original_text = try cheat_literals.loadOriginalText(
            ctx.arena,
            ctx.io,
            resolved.source_paths,
        );
        const scan = cheat_literals.scanSource(
            ctx.arena,
            ctx.io,
            build_path,
            &values,
            original_text,
            null,
        ) catch |err| {
            return gateOutcome(ctx, "cheat-literals scan failed: {s}", .{@errorName(err)});
        };
        if (!scan.scanned) {
            return gateOutcome(
                ctx,
                "cheat-literals needs a src directory under '{s}'",
                .{build_path},
            );
        }
        const generated = try cheat_literals.generate(ctx.arena, scan.findings);
        switch (generated) {
            .ok => |entries| literal_entries = entries,
            .missing_marker => |finding| return cheatMarkerOutcome(ctx, finding, "missing"),
            .empty_reason => |finding| return cheatMarkerOutcome(ctx, finding, "empty"),
            .reason_conflict => |finding| {
                return cheatOutcome(
                    ctx,
                    "literal {s} at {s}:{d} has conflicting recorded-literal reasons",
                    .{ finding.value_sha256, finding.file, finding.line },
                );
            },
            .too_many => |total| {
                return cheatOutcome(
                    ctx,
                    "refusing to lock {d} recorded literal occurrence(s); max is {d}",
                    .{ total, cheat_literals.max_allowed_occurrences },
                );
            },
        }
    }

    var tests_scan: ?cheat_tests.Scan = null;
    if (targets.cheat_tests) {
        const build_path = resolved.build_path orelse {
            return gateOutcome(ctx, "cheat-tests needs a Zig build path", .{});
        };
        const scan = cheat_tests.scanSource(ctx.arena, ctx.io, build_path, null) catch |err| {
            return gateOutcome(ctx, "cheat-tests scan failed: {s}", .{@errorName(err)});
        };
        if (!scan.scanned) {
            return gateOutcome(
                ctx,
                "cheat-tests needs a src directory under '{s}'",
                .{build_path},
            );
        }
        tests_scan = scan;
    }

    var locks = tool.object();
    var written: std.array_list.Managed([]const u8) = .init(ctx.arena);

    if (targets.cases) {
        case_lock.writeFile(
            ctx.arena,
            ctx.io,
            resolved.lock_path,
            resolved.unit,
            ids,
            cases_hash,
        ) catch |err| {
            return partialWriteOutcome(ctx, "cases", resolved.lock_path, err, written.items);
        };
        try tool.putString(&locks, ctx.arena, "cases", resolved.lock_path);
        try written.append(resolved.lock_path);
    }
    if (targets.cheat_literals) {
        cheat_literals.writeFile(
            ctx.arena,
            ctx.io,
            resolved.cheat_literals_path,
            resolved.unit,
            cases_hash,
            literal_entries.?,
        ) catch |err| {
            return partialWriteOutcome(
                ctx,
                "cheat-literals",
                resolved.cheat_literals_path,
                err,
                written.items,
            );
        };
        try tool.putString(&locks, ctx.arena, "cheat-literals", resolved.cheat_literals_path);
        try written.append(resolved.cheat_literals_path);
    }
    if (targets.cheat_tests) {
        cheat_tests.writeFile(
            ctx.arena,
            ctx.io,
            resolved.cheat_tests_path,
            resolved.unit,
            tests_scan.?,
        ) catch |err| {
            return partialWriteOutcome(
                ctx,
                "cheat-tests",
                resolved.cheat_tests_path,
                err,
                written.items,
            );
        };
        try tool.putString(&locks, ctx.arena, "cheat-tests", resolved.cheat_tests_path);
        try written.append(resolved.cheat_tests_path);
    }

    const cases_only = targets.cases and !targets.cheat_literals and !targets.cheat_tests;
    const data = if (cases_only)
        try resultData(
            ctx.arena,
            resolved.unit,
            resolved.cases_path,
            resolved.lock_path,
            ids.len,
            cases_hash,
        )
    else
        try multiData(ctx.arena, resolved, targets, locks, ids.len, cases_hash);

    const summary = try std.fmt.allocPrint(
        ctx.arena,
        "lock: {s} {d} target(s) -> {d} file(s)",
        .{ resolved.unit, targets.count(), written.items.len },
    );
    return .{ .ok = .{ .summary = summary, .data = data } };
}

fn parseArgs(args: std.json.Value) tool.ArgumentError!Args {
    return .{
        .root = (try tool.strictString(args, "root")) orelse ".",
        .unit = (try tool.strictString(args, "unit")) orelse "slugify",
    };
}

fn parseTargets(args: std.json.Value) TargetError!Targets {
    const found = tool.get(args, "targets") orelse return .{ .cases = true };
    if (found != .array) return error.ExpectedArray;
    const items = found.array.items;
    if (items.len == 0) return error.EmptyTargets;
    if (items.len > 3) return error.TooManyTargets;

    var targets = Targets{};
    for (items) |item| {
        if (item != .string) return error.ExpectedString;
        if (std.mem.eql(u8, item.string, "cases")) {
            if (targets.cases) return error.DuplicateTarget;
            targets.cases = true;
        } else if (std.mem.eql(u8, item.string, "cheat-literals")) {
            if (targets.cheat_literals) return error.DuplicateTarget;
            targets.cheat_literals = true;
        } else if (std.mem.eql(u8, item.string, "cheat-tests")) {
            if (targets.cheat_tests) return error.DuplicateTarget;
            targets.cheat_tests = true;
        } else {
            return error.UnknownTarget;
        }
    }
    return targets;
}

fn resultData(
    arena: std.mem.Allocator,
    unit: []const u8,
    cases_path: []const u8,
    lock_path: []const u8,
    ids: usize,
    cases_hash: []const u8,
) !std.json.Value {
    const output: LockOut = .{
        .unit = unit,
        .cases = cases_path,
        .lock = lock_path,
        .ids = @intCast(ids),
        .cases_hash = cases_hash,
    };
    const bytes = try std.json.Stringify.valueAlloc(arena, output, .{});
    return std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        bytes,
        .{ .allocate = .alloc_always },
    );
}

fn multiData(
    arena: std.mem.Allocator,
    resolved: units.Resolved,
    targets: Targets,
    locks: std.json.Value,
    ids: usize,
    cases_hash: []const u8,
) !std.json.Value {
    var output = tool.object();
    try tool.putString(&output, arena, "unit", resolved.unit);
    try tool.putString(&output, arena, "cases_hash", cases_hash);

    var target_list = tool.array(arena);
    if (targets.cases) try tool.append(&target_list, .{ .string = "cases" });
    if (targets.cheat_literals) try tool.append(&target_list, .{ .string = "cheat-literals" });
    if (targets.cheat_tests) try tool.append(&target_list, .{ .string = "cheat-tests" });
    try tool.put(&output, arena, "targets", target_list);
    try tool.put(&output, arena, "locks", locks);

    if (targets.cases) {
        try tool.putString(&output, arena, "cases", resolved.cases_path);
        try tool.putString(&output, arena, "lock", resolved.lock_path);
        try tool.putInt(&output, arena, "ids", @intCast(ids));
    }
    return output;
}

fn usageOutcome(
    ctx: *tool.Context,
    comptime format: []const u8,
    args: anytype,
) !tool.Outcome {
    const message = try std.fmt.allocPrint(ctx.arena, format, args);
    return tool.fail("ZA_E_USAGE", message, null);
}

fn gateOutcome(
    ctx: *tool.Context,
    comptime format: []const u8,
    args: anytype,
) !tool.Outcome {
    const message = try std.fmt.allocPrint(ctx.arena, format, args);
    return tool.fail("ZA_E_GATE", message, "fix the recorded cases before locking them");
}

fn cheatOutcome(
    ctx: *tool.Context,
    comptime format: []const u8,
    args: anytype,
) !tool.Outcome {
    const message = try std.fmt.allocPrint(ctx.arena, format, args);
    return tool.fail(
        "ZA_E_CHEAT",
        message,
        "add a reviewed // recorded-literal: <reason> marker or reduce the literal to the policy limit",
    );
}

fn cheatMarkerOutcome(
    ctx: *tool.Context,
    finding: cheat_literals.Finding,
    kind: []const u8,
) !tool.Outcome {
    return cheatOutcome(
        ctx,
        "literal {s} at {s}:{d} has a {s} recorded-literal marker",
        .{ finding.value_sha256, finding.file, finding.line, kind },
    );
}

fn ioOutcome(
    ctx: *tool.Context,
    comptime format: []const u8,
    args: anytype,
) !tool.Outcome {
    const message = try std.fmt.allocPrint(ctx.arena, format, args);
    return tool.fail("ZA_E_IO", message, null);
}

fn partialWriteOutcome(
    ctx: *tool.Context,
    target: []const u8,
    path: []const u8,
    err: anyerror,
    written: []const []const u8,
) !tool.Outcome {
    const written_text = if (written.len == 0)
        "none"
    else
        try std.mem.join(ctx.arena, ", ", written);
    return tool.fail(
        "ZA_E_IO",
        try std.fmt.allocPrint(
            ctx.arena,
            "cannot write {s} lock '{s}': {s}; already wrote: {s}",
            .{ target, path, @errorName(err), written_text },
        ),
        "inspect the partial locks listed and rerun lock",
    );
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
            .tool_count = 7,
        };
    }
};

test "lock rejects non-object arguments and unknown units" {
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

    var args = tool.object();
    try tool.putString(&args, ctx.arena, "unit", "missing");
    const missing = try run(&ctx, args);
    const failure = switch (missing) {
        .fail => |entry| entry,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_NOT_FOUND", failure.code);
}

test "lock targets parse canonical names and reject duplicates" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const default_targets = try parseTargets(.{ .object = .empty });
    try std.testing.expect(default_targets.cases);
    try std.testing.expect(!default_targets.cheat_literals);
    try std.testing.expect(!default_targets.cheat_tests);

    var args = tool.object();
    var list = tool.array(arena);
    try tool.append(&list, .{ .string = "cheat-tests" });
    try tool.append(&list, .{ .string = "cases" });
    try tool.put(&args, arena, "targets", list);
    const targets = try parseTargets(args);
    try std.testing.expect(targets.cases);
    try std.testing.expect(targets.cheat_tests);

    var duplicate = tool.object();
    var duplicate_list = tool.array(arena);
    try tool.append(&duplicate_list, .{ .string = "cases" });
    try tool.append(&duplicate_list, .{ .string = "cases" });
    try tool.put(&duplicate, arena, "targets", duplicate_list);
    try std.testing.expectError(error.DuplicateTarget, parseTargets(duplicate));

    var unknown = tool.object();
    var unknown_list = tool.array(arena);
    try tool.append(&unknown_list, .{ .string = "all" });
    try tool.put(&unknown, arena, "targets", unknown_list);
    try std.testing.expectError(error.UnknownTarget, parseTargets(unknown));
}

test "lock writes ordered ids and the exact cases hash" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const root = try std.fs.path.join(ctx.arena, &.{
        ".zig-cache/tmp",
        tmp.sub_path[0..],
        "lock-workspace",
    });
    const cases_dir = try std.fs.path.join(ctx.arena, &.{ root, "fixtures/slugify/cases" });
    try std.Io.Dir.cwd().createDirPath(ctx.io, cases_dir);

    const fixture = std.Io.Dir.cwd().readFileAlloc(
        ctx.io,
        "fixtures/slugify/cases/cases.recorded.jsonl",
        ctx.arena,
        .limited(256 * 1024 * 1024),
    ) catch return error.SkipZigTest;
    const cases_path = try std.fs.path.join(ctx.arena, &.{ cases_dir, "cases.recorded.jsonl" });
    try std.Io.Dir.cwd().writeFile(ctx.io, .{ .sub_path = cases_path, .data = fixture });

    var args = tool.object();
    try tool.putString(&args, ctx.arena, "root", root);
    try tool.putString(&args, ctx.arena, "unit", "slugify");
    const outcome = try run(&ctx, args);
    const data = switch (outcome) {
        .ok => |ok| ok.data,
        .fail => |failure| {
            std.debug.print("lock failed: {s}\n", .{failure.message});
            return error.TestUnexpectedResult;
        },
    };

    const lock_path = try std.fs.path.join(
        ctx.arena,
        &.{ root, "fixtures/slugify/cases/cases.lock.json" },
    );
    const lock_bytes = try std.Io.Dir.cwd().readFileAlloc(
        ctx.io,
        lock_path,
        ctx.arena,
        .limited(case_lock.max_lock_bytes),
    );
    const lock = try std.json.parseFromSliceLeaky(
        std.json.Value,
        ctx.arena,
        lock_bytes,
        .{ .allocate = .alloc_always },
    );
    try std.testing.expectEqual(@as(i64, 1), lock.object.get("v").?.integer);
    try std.testing.expectEqualStrings("slugify", lock.object.get("unit").?.string);
    try std.testing.expectEqual(@as(i64, 21), data.object.get("ids").?.integer);

    const lock_ids = lock.object.get("ids").?.array.items;
    try std.testing.expectEqual(@as(usize, 21), lock_ids.len);
    const ids = try ctx.arena.alloc([]const u8, lock_ids.len);
    for (lock_ids, 0..) |entry, index| ids[index] = entry.string;

    const expected_hash = try hash.bytesSha256(ctx.arena, fixture);
    try std.testing.expectEqualStrings(
        expected_hash,
        lock.object.get("cases_hash").?.string,
    );
    const verified = try case_lock.verifyFile(
        ctx.arena,
        ctx.io,
        lock_path,
        "slugify",
        ids,
        expected_hash,
    );
    try std.testing.expectEqual(
        std.meta.Tag(case_lock.Outcome).ok,
        std.meta.activeTag(verified),
    );
}

test "lock writes cheat baselines from marked source" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const root = try std.fs.path.join(ctx.arena, &.{
        ".zig-cache/tmp",
        tmp.sub_path[0..],
        "lock-cheat-workspace",
    });
    const cases_dir = try std.fs.path.join(ctx.arena, &.{ root, "fixtures/slugify/cases" });
    const src_dir = try std.fs.path.join(ctx.arena, &.{ root, "fixtures/slugify/zig/src" });
    try std.Io.Dir.cwd().createDirPath(ctx.io, cases_dir);
    try std.Io.Dir.cwd().createDirPath(ctx.io, src_dir);

    const fixture = std.Io.Dir.cwd().readFileAlloc(
        ctx.io,
        "fixtures/slugify/cases/cases.recorded.jsonl",
        ctx.arena,
        .limited(256 * 1024 * 1024),
    ) catch return error.SkipZigTest;
    const cases_path = try std.fs.path.join(ctx.arena, &.{ cases_dir, "cases.recorded.jsonl" });
    try std.Io.Dir.cwd().writeFile(ctx.io, .{ .sub_path = cases_path, .data = fixture });

    const source =
        \\const greeting = "Hello, World!"; // recorded-literal: fixture protocol
        \\test "fixture" {
        \\    try std.testing.expect(true);
        \\}
        \\
    ;
    const source_path = try std.fs.path.join(ctx.arena, &.{ src_dir, "port.zig" });
    try std.Io.Dir.cwd().writeFile(ctx.io, .{ .sub_path = source_path, .data = source });

    var args = tool.object();
    try tool.putString(&args, ctx.arena, "root", root);
    try tool.putString(&args, ctx.arena, "unit", "slugify");
    var target_list = tool.array(ctx.arena);
    try tool.append(&target_list, .{ .string = "cases" });
    try tool.append(&target_list, .{ .string = "cheat-literals" });
    try tool.append(&target_list, .{ .string = "cheat-tests" });
    try tool.put(&args, ctx.arena, "targets", target_list);

    const outcome = try run(&ctx, args);
    const data = switch (outcome) {
        .ok => |ok| ok.data,
        .fail => |failure| {
            std.debug.print("multi lock failed: {s}\n", .{failure.message});
            return error.TestUnexpectedResult;
        },
    };
    try std.testing.expectEqual(@as(usize, 3), data.object.get("targets").?.array.items.len);

    const literal_path = try std.fs.path.join(
        ctx.arena,
        &.{ root, "fixtures/slugify/cheat/literals.lock.json" },
    );
    const literal_bytes = try std.Io.Dir.cwd().readFileAlloc(
        ctx.io,
        literal_path,
        ctx.arena,
        .limited(cheat_literals.max_baseline_bytes),
    );
    const literal_lock = try std.json.parseFromSliceLeaky(
        std.json.Value,
        ctx.arena,
        literal_bytes,
        .{ .allocate = .alloc_always },
    );
    try std.testing.expectEqual(@as(usize, 1), literal_lock.object.get("entries").?.array.items.len);
    try std.testing.expectEqualStrings("fixture protocol", literal_lock.object.get("entries").?.array.items[0].object.get("reason").?.string);

    const test_path = try std.fs.path.join(
        ctx.arena,
        &.{ root, "fixtures/slugify/cheat/tests.lock.json" },
    );
    const test_bytes = try std.Io.Dir.cwd().readFileAlloc(
        ctx.io,
        test_path,
        ctx.arena,
        .limited(cheat_tests.max_baseline_bytes),
    );
    const test_lock = try std.json.parseFromSliceLeaky(
        std.json.Value,
        ctx.arena,
        test_bytes,
        .{ .allocate = .alloc_always },
    );
    try std.testing.expectEqual(@as(i64, 1), test_lock.object.get("test_blocks").?.integer);
    try std.testing.expectEqual(@as(i64, 1), test_lock.object.get("assertions").?.integer);
}
