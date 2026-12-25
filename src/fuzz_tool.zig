//! MCP `fuzz` tool (PR10 minimal hardening).
//!
//! Seeded generation, multiple rounds, limited shrinking, and optional keep
//! modes. Generators cover strings, ints, bools, and floats. Gate does not
//! consume fuzz yet.

const std = @import("std");
const tool = @import("tool.zig");
const units = @import("units.zig");
const unit_tool = @import("unit_tool.zig");
const diff_data = @import("diff_data.zig");
const atomic_write = @import("atomic_write.zig");
const runner_core = @import("runner_core");
const runner_failure = @import("runner_failure.zig");

const diff = runner_core.diff;
const record = runner_core.record;
const hash = runner_core.hash;
const case_identity = runner_core.case_identity;

const default_count: u64 = 100;
const max_count: u64 = 10_000;
const default_rounds: u64 = 1;
const max_rounds: u64 = 100;
const max_total: u64 = 100_000;
const default_timeout_ms: u64 = 30_000;
const max_timeout_ms: u64 = 600_000;
const max_seed: u64 = 9_223_372_036_854_775_807;
const shrink_budget: usize = 64;

const allowed_args = [_][]const u8{
    "root", "unit", "count", "seed", "rounds", "keep", "keep_temp", "temp_limit", "timeout_ms",
};

const Keep = enum { none, mismatch, all };

const Args = struct {
    root: []const u8 = ".",
    unit: []const u8 = "slugify",
    count: u64 = default_count,
    seed: u64 = 0,
    rounds: u64 = default_rounds,
    keep: Keep = .none,
    keep_temp: bool = true,
    temp_limit: u64 = 32,
    timeout_ms: u64 = default_timeout_ms,
};

pub const GeneratedCase = struct {
    id: []const u8,
    /// Present only for the string generator (shrinkable).
    text: ?[]const u8,
    line: []const u8,
};

pub const GeneratedSet = struct {
    bytes: []u8,
    cases: []GeneratedCase,
    seeds: []u64,
};

const ShrinkInfo = struct {
    text: []const u8,
    runs: usize,
    reduced: bool,
};

pub fn run(ctx: *tool.Context, args: std.json.Value) !tool.Outcome {
    if (args != .object) return usageOutcome(ctx, "arguments must be an object", .{});
    if (tool.unknownKey(args, &allowed_args)) |key| {
        return usageOutcome(ctx, "unknown argument '{s}'", .{key});
    }

    const parsed = parseArgs(args) catch |err| {
        return switch (err) {
            error.ExpectedString => usageOutcome(ctx, "root, unit, and keep must be strings", .{}),
            error.ExpectedKeep => usageOutcome(ctx, "keep must be one of: none, mismatch, all", .{}),
            error.ExpectedBool => usageOutcome(ctx, "keep_temp must be a boolean", .{}),
            error.ExpectedInteger => usageOutcome(ctx, "count, seed, rounds, temp_limit, and timeout_ms must be integers", .{}),
            error.OutOfRange => usageOutcome(ctx, "count/seed/rounds/temp_limit/timeout_ms are out of range", .{}),
        };
    };
    if (parsed.root.len == 0) return usageOutcome(ctx, "root must not be empty", .{});
    if (parsed.unit.len == 0) return usageOutcome(ctx, "unit must not be empty", .{});
    if (parsed.count * parsed.rounds > max_total) {
        return usageOutcome(ctx, "count * rounds must be at most {d}", .{max_total});
    }

    const resolution = try unit_tool.resolve(ctx, parsed.root, parsed.unit, .{});
    const resolved = switch (resolution) {
        .ok => |resolved| resolved,
        .fail => |mapped| return .{ .fail = mapped },
    };

    if (resolved.fuzz_kind == .bool and parsed.count * parsed.rounds > 2) {
        return usageOutcome(ctx, "bool fuzz supports at most 2 unique cases", .{});
    }

    const generated = try generateAll(
        ctx.arena,
        resolved.unit,
        resolved.fuzz_fn,
        resolved.fuzz_kind,
        @intCast(parsed.count),
        @intCast(parsed.rounds),
        parsed.seed,
    );
    const cases_hash = try hash.bytesSha256(ctx.arena, generated.bytes);

    const tmp_dir = try std.fs.path.join(ctx.arena, &.{ resolved.root, ".zig-anything", "tmp", resolved.unit });
    std.Io.Dir.cwd().createDirPath(ctx.io, tmp_dir) catch |err| {
        return tool.fail(
            "ZA_E_IO",
            try std.fmt.allocPrint(
                ctx.arena,
                "cannot create fuzz temp directory '{s}': {s}",
                .{ tmp_dir, @errorName(err) },
            ),
            null,
        );
    };

    const short_hash = cases_hash["sha256:".len..][0..16];
    const cases_name = try std.fmt.allocPrint(
        ctx.arena,
        "fuzz-{d}-{d}x{d}-{s}.jsonl",
        .{ parsed.seed, parsed.count, parsed.rounds, short_hash },
    );
    const cases_path = try std.fs.path.join(ctx.arena, &.{ tmp_dir, cases_name });
    const shrink_path = try std.fmt.allocPrint(ctx.arena, "{s}/shrink-{d}.jsonl", .{ tmp_dir, parsed.seed });
    const keep_raw_path = try std.fmt.allocPrint(ctx.arena, "{s}/keep-raw-{s}.jsonl", .{ tmp_dir, short_hash });
    const keep_recorded_path = try std.fmt.allocPrint(ctx.arena, "{s}/keep-recorded-{s}.jsonl", .{ tmp_dir, short_hash });

    // Runs on every path, including replay/keep failures.
    defer cleanupTemp(
        ctx.io,
        ctx.arena,
        tmp_dir,
        parsed.temp_limit,
        parsed.keep_temp,
        &.{ cases_path, shrink_path },
        &.{ keep_raw_path, keep_recorded_path },
    ) catch {};

    atomic_write.writeFile(ctx.io, ctx.arena, cases_path, generated.bytes) catch |err| {
        return tool.fail(
            "ZA_E_IO",
            try std.fmt.allocPrint(
                ctx.arena,
                "cannot write fuzz cases '{s}': {s}",
                .{ cases_path, @errorName(err) },
            ),
            null,
        );
    };

    var failure: diff.Failure = .{};
    var result = diff.run(ctx.gpa, ctx.io, .{
        .unit = resolved.unit,
        .cases_path = cases_path,
        .mode = .live,
        .original_argv = resolved.original_argv,
        .port_argv = resolved.port_argv,
        .timeout_ms = parsed.timeout_ms,
        .repro_command = "zig-anything fuzz",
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

    var case_index = std.StringHashMap(usize).init(ctx.arena);
    for (generated.cases, 0..) |case, index| {
        try case_index.put(case.id, index);
    }

    var shrunk = std.StringHashMap(ShrinkInfo).init(ctx.arena);
    var budget = shrink_budget;
    for (result.mismatches) |group| {
        if (budget == 0) break;
        const index = case_index.get(group.first_case) orelse continue;
        const original = generated.cases[index].text orelse continue;
        if (original.len <= 1) continue;
        const info = shrinkText(
            ctx.arena,
            original,
            @min(budget, 32),
            ShrinkContext{
                .ctx = ctx,
                .resolved = resolved,
                .timeout_ms = parsed.timeout_ms,
                .temp_path = shrink_path,
                .target_kind = group.kind,
                .target_path = group.path,
            },
            stillMismatches,
        ) catch continue;
        budget -= info.runs;
        if (info.reduced) try shrunk.put(group.first_case, info);
    }

    const mismatches = try diff_data.mismatchArray(ctx.arena, &result, "fuzz");
    for (mismatches.array.items) |*item| {
        const first_case = item.object.get("first_case").?.string;
        const info = shrunk.get(first_case) orelse continue;
        try tool.put(&item.*, ctx.arena, "shrunk", try diff.taggedValue(ctx.arena, .{ .string = info.text }));
        try tool.putInt(item, ctx.arena, "shrink_runs", @intCast(info.runs));
    }

    var mismatch_ids = std.StringHashMap(void).init(ctx.arena);
    for (result.mismatches) |group| try mismatch_ids.put(group.first_case, {});

    var record_failure: record.Failure = .{};
    defer record_failure.deinit(ctx.gpa);
    const kept = keepCases(
        ctx,
        resolved,
        generated,
        parsed.keep,
        &mismatch_ids,
        &shrunk,
        tmp_dir,
        short_hash,
        parsed.timeout_ms,
        &record_failure,
    ) catch |err| {
        return runner_failure.toRecordOutcome(
            ctx,
            record_failure.kind,
            record_failure.message,
            record_failure.case_label,
            record_failure.stderr_tail,
            record_failure.stderr_total,
            err,
        );
    };

    var coverage = tool.object();
    try tool.put(&coverage, ctx.arena, "lines", .{ .float = result.coverage.lines });
    try tool.put(&coverage, ctx.arena, "branches", .{ .float = result.coverage.branches });

    var seeds = tool.array(ctx.arena);
    for (generated.seeds) |seed| {
        const text = try std.fmt.allocPrint(ctx.arena, "{d}", .{seed});
        try tool.append(&seeds, .{ .string = text });
    }

    var data = tool.object();
    try tool.putString(&data, ctx.arena, "unit", result.unit);
    try tool.putString(&data, ctx.arena, "generator", @tagName(resolved.fuzz_kind));
    try tool.putInt(&data, ctx.arena, "seed", @intCast(parsed.seed));
    try tool.putInt(&data, ctx.arena, "rounds", @intCast(parsed.rounds));
    try tool.put(&data, ctx.arena, "seeds", seeds);
    try tool.putInt(&data, ctx.arena, "generated", @intCast(generated.cases.len));
    try tool.putInt(&data, ctx.arena, "passed", @intCast(result.passed));
    try tool.putInt(&data, ctx.arena, "failed", @intCast(result.failed));
    try tool.putString(&data, ctx.arena, "verdict", if (result.failed == 0) "pass" else "fail");
    try tool.putString(&data, ctx.arena, "provenance", "fuzz");
    try tool.put(&data, ctx.arena, "mismatches", mismatches);
    try tool.put(&data, ctx.arena, "coverage", coverage);
    try tool.putString(&data, ctx.arena, "port_hash", result.port_hash);
    if (parsed.keep_temp) try tool.putString(&data, ctx.arena, "cases", cases_path);
    try tool.putString(&data, ctx.arena, "cases_hash", cases_hash);
    try tool.putInt(&data, ctx.arena, "kept", @intCast(kept.added));
    try tool.putInt(&data, ctx.arena, "refreshed", @intCast(kept.refreshed));
    try tool.putBool(&data, ctx.arena, "temp_kept", parsed.keep_temp);
    try tool.putInt(&data, ctx.arena, "temp_limit", @intCast(parsed.temp_limit));
    if (parsed.keep != .none and fileExists(ctx.io, resolved.fuzz_cases_path)) {
        try tool.putString(&data, ctx.arena, "fuzz_cases", resolved.fuzz_cases_path);
    }

    const summary = if (result.failed == 0)
        try std.fmt.allocPrint(
            ctx.arena,
            "fuzz: {s} PASS ({d} cases, {d} round(s), seed {d})",
            .{ result.unit, generated.cases.len, parsed.rounds, parsed.seed },
        )
    else
        try std.fmt.allocPrint(
            ctx.arena,
            "fuzz: {s} FAIL ({d}/{d} cases, {d} round(s), seed {d}, {d} mismatch group(s))",
            .{ result.unit, result.failed, result.total, parsed.rounds, parsed.seed, result.mismatches.len },
        );

    // Copy all runner-owned strings into the request arena before result.deinit.
    const serialized = try std.json.Stringify.valueAlloc(ctx.arena, data, .{});
    const safe_data = try std.json.parseFromSliceLeaky(
        std.json.Value,
        ctx.arena,
        serialized,
        .{ .allocate = .alloc_always },
    );
    return .{ .ok = .{ .summary = summary, .data = safe_data } };
}

const ParseError = tool.ArgumentError || error{ ExpectedKeep, ExpectedBool };

fn parseArgs(args: std.json.Value) ParseError!Args {
    const keep_text = (try tool.strictString(args, "keep")) orelse "none";
    const keep = std.meta.stringToEnum(Keep, keep_text) orelse return error.ExpectedKeep;
    return .{
        .root = (try tool.strictString(args, "root")) orelse ".",
        .unit = (try tool.strictString(args, "unit")) orelse "slugify",
        .count = (try tool.strictUint(args, "count", 1, max_count)) orelse default_count,
        .seed = (try tool.strictUint(args, "seed", 0, max_seed)) orelse 0,
        .rounds = (try tool.strictUint(args, "rounds", 1, max_rounds)) orelse default_rounds,
        .keep = keep,
        .keep_temp = (try optionalBool(args, "keep_temp")) orelse true,
        .temp_limit = (try tool.strictUint(args, "temp_limit", 0, 1000)) orelse 32,
        .timeout_ms = (try tool.strictUint(args, "timeout_ms", 1, max_timeout_ms)) orelse default_timeout_ms,
    };
}

fn optionalBool(args: std.json.Value, key: []const u8) error{ExpectedBool}!?bool {
    const value = tool.get(args, key) orelse return null;
    return switch (value) {
        .bool => |flag| flag,
        else => error.ExpectedBool,
    };
}

const ascii_pool = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const punct_pool = "-_.!@#$%^&*()[]{};:'\",<>/?\\|+= \t\n";
const unicode_pool = [_][]const u8{
    "é",
    "İ",
    "ß",
    "中",
    "😀",
    "a\u{0301}",
    "—",
    "Ω",
    "ñ",
    "ü",
};

pub fn generateAll(
    allocator: std.mem.Allocator,
    unit: []const u8,
    fn_name: []const u8,
    kind: units.FuzzKind,
    count_per_round: usize,
    rounds: usize,
    base_seed: u64,
) !GeneratedSet {
    var output: std.array_list.Managed(u8) = .init(allocator);
    errdefer output.deinit();
    var cases: std.array_list.Managed(GeneratedCase) = .init(allocator);
    errdefer cases.deinit();
    var seeds: std.array_list.Managed(u64) = .init(allocator);
    errdefer seeds.deinit();
    var seen = std.StringHashMap(void).init(allocator);

    var text: std.array_list.Managed(u8) = .init(allocator);
    defer text.deinit();

    var round_index: usize = 0;
    while (round_index < rounds) : (round_index += 1) {
        const round_seed = deriveSeed(base_seed, round_index);
        try seeds.append(round_seed);
        var prng = std.Random.DefaultPrng.init(round_seed);
        const random = prng.random();

        var generated_this_round: usize = 0;
        var attempts: usize = 0;
        const max_attempts = count_per_round * 100 + 1000;
        while (generated_this_round < count_per_round) {
            if (attempts >= max_attempts) return error.TooManyDuplicates;
            attempts += 1;

            var args_array = std.json.Value{ .array = .init(allocator) };
            var arg: std.json.ObjectMap = .empty;
            var text_copy: ?[]const u8 = null;
            switch (kind) {
                .string => {
                    text.clearRetainingCapacity();
                    try fillText(&text, random);
                    try arg.put(allocator, "t", .{ .string = "string" });
                    try arg.put(allocator, "v", .{ .string = text.items });
                },
                .int => {
                    const edge_values = [_]i64{
                        0, 1, -1, std.math.maxInt(i64), std.math.minInt(i64), 2, -2, 42,
                    };
                    const value: i64 = if (attempts <= edge_values.len)
                        edge_values[attempts - 1]
                    else
                        @bitCast(random.int(u64));
                    const value_text = try std.fmt.allocPrint(allocator, "{d}", .{value});
                    try arg.put(allocator, "t", .{ .string = "int" });
                    try arg.put(allocator, "v", .{ .string = value_text });
                },
                .bool => {
                    try arg.put(allocator, "t", .{ .string = "bool" });
                    try arg.put(allocator, "v", .{ .bool = (random.uintLessThan(u8, 2) == 0) });
                },
                .float => {
                    const edge_values = [_]f64{
                        0.0,
                        -0.0,
                        1.0,
                        -1.0,
                        1.5,
                        3.141592653589793,
                        1e-7,
                        1e21,
                        std.math.inf(f64),
                        -std.math.inf(f64),
                        std.math.nan(f64),
                    };
                    const value: f64 = if (attempts <= edge_values.len)
                        edge_values[attempts - 1]
                    else
                        @bitCast(random.int(u64));
                    const value_text = try formatFloat(allocator, value);
                    try arg.put(allocator, "t", .{ .string = "float" });
                    try arg.put(allocator, "v", .{ .string = value_text });
                },
            }
            try args_array.array.append(.{ .object = arg });

            var request: std.json.ObjectMap = .empty;
            try request.put(allocator, "fn", .{ .string = fn_name });
            try request.put(allocator, "args", args_array);

            const id = try case_identity.idForCase(allocator, unit, .{ .object = request });
            if (seen.contains(id)) continue;

            try request.put(allocator, "id", .{ .string = id });
            const line = try diff.stringifyAlloc(allocator, .{ .object = request });
            if (kind == .string) text_copy = try allocator.dupe(u8, text.items);
            try output.appendSlice(line);
            try output.append('\n');
            try cases.append(.{ .id = id, .text = text_copy, .line = line });
            try seen.put(id, {});
            generated_this_round += 1;
        }
    }

    return .{
        .bytes = try output.toOwnedSlice(),
        .cases = try cases.toOwnedSlice(),
        .seeds = try seeds.toOwnedSlice(),
    };
}

fn formatFloat(allocator: std.mem.Allocator, value: f64) ![]const u8 {
    if (std.math.isNan(value)) return allocator.dupe(u8, "nan");
    if (std.math.isInf(value)) {
        return allocator.dupe(u8, if (std.math.signbit(value)) "-inf" else "inf");
    }
    if (value == 0 and std.math.signbit(value)) return allocator.dupe(u8, "-0");
    return std.fmt.allocPrint(allocator, "{d}", .{value});
}

fn deriveSeed(base: u64, round_index: usize) u64 {
    var z = base +% (0x9e3779b97f4a7c15 *% (@as(u64, @intCast(round_index)) + 1));
    z = (z ^ (z >> 30)) *% 0xbf58476d1ce4e5b9;
    z = (z ^ (z >> 27)) *% 0x94d049bb133111eb;
    return z ^ (z >> 31);
}

fn fillText(text: *std.array_list.Managed(u8), random: std.Random) !void {
    switch (random.uintLessThan(u8, 6)) {
        0 => try appendAscii(text, random, random.uintLessThan(usize, 65)),
        1 => try appendPunct(text, random, random.uintLessThan(usize, 48)),
        2 => try appendUnicode(text, random, 1 + random.uintLessThan(usize, 12)),
        3 => try appendAscii(text, random, 128 + random.uintLessThan(usize, 897)),
        4 => {
            try appendAscii(text, random, random.uintLessThan(usize, 20));
            try appendPunct(text, random, random.uintLessThan(usize, 12));
            try appendUnicode(text, random, random.uintLessThan(usize, 5));
        },
        else => {
            const times = random.uintLessThan(usize, 24);
            for (0..times) |_| {
                try text.append(switch (random.uintLessThan(u8, 4)) {
                    0 => ' ',
                    1 => '\t',
                    2 => '\n',
                    else => '-',
                });
            }
        },
    }
}

fn appendAscii(
    text: *std.array_list.Managed(u8),
    random: std.Random,
    count: usize,
) !void {
    for (0..count) |_| {
        try text.append(ascii_pool[random.uintLessThan(usize, ascii_pool.len)]);
    }
}

fn appendPunct(
    text: *std.array_list.Managed(u8),
    random: std.Random,
    count: usize,
) !void {
    for (0..count) |_| {
        try text.append(punct_pool[random.uintLessThan(usize, punct_pool.len)]);
    }
}

fn appendUnicode(
    text: *std.array_list.Managed(u8),
    random: std.Random,
    count: usize,
) !void {
    for (0..count) |_| {
        try text.appendSlice(unicode_pool[random.uintLessThan(usize, unicode_pool.len)]);
    }
}

const ShrinkContext = struct {
    ctx: *tool.Context,
    resolved: units.Resolved,
    timeout_ms: u64,
    temp_path: []const u8,
    target_kind: runner_core.canonical.Kind,
    target_path: []const u8,
};

fn matchesTarget(
    group: diff.Group,
    target_kind: runner_core.canonical.Kind,
    target_path: []const u8,
) bool {
    // Full signatures include expected/actual values, which legitimately change
    // when the input shrinks. Preserve the root cause: kind + path.
    return group.kind == target_kind and std.mem.eql(u8, group.path, target_path);
}

fn stillMismatches(context: ShrinkContext, text: []const u8) !bool {
    if (!std.unicode.utf8ValidateSlice(text)) return false;

    const line = try buildRawCase(context.ctx.arena, context.resolved.fuzz_fn, text);
    try atomic_write.writeFile(context.ctx.io, context.ctx.arena, context.temp_path, line);

    var failure: diff.Failure = .{};
    var result = diff.run(context.ctx.gpa, context.ctx.io, .{
        .unit = context.resolved.unit,
        .cases_path = context.temp_path,
        .mode = .live,
        .original_argv = context.resolved.original_argv,
        .port_argv = context.resolved.port_argv,
        .timeout_ms = context.timeout_ms,
        .repro_command = "zig-anything fuzz",
    }, &failure) catch |err| {
        failure.deinit(context.ctx.gpa);
        return err;
    };
    defer result.deinit(context.ctx.gpa);

    for (result.mismatches) |group| {
        if (matchesTarget(group, context.target_kind, context.target_path)) return true;
    }
    return false;
}

fn buildRawCase(allocator: std.mem.Allocator, fn_name: []const u8, text: []const u8) ![]u8 {
    var args_array = std.json.Value{ .array = .init(allocator) };
    var arg: std.json.ObjectMap = .empty;
    try arg.put(allocator, "t", .{ .string = "string" });
    try arg.put(allocator, "v", .{ .string = text });
    try args_array.array.append(.{ .object = arg });

    var request: std.json.ObjectMap = .empty;
    try request.put(allocator, "id", .{ .integer = 1 });
    try request.put(allocator, "fn", .{ .string = fn_name });
    try request.put(allocator, "args", args_array);
    const line = try diff.stringifyAlloc(allocator, .{ .object = request });
    return std.fmt.allocPrint(allocator, "{s}\n", .{line});
}

fn shrinkText(
    allocator: std.mem.Allocator,
    original: []const u8,
    max_runs: usize,
    context: anytype,
    comptime still: fn (@TypeOf(context), []const u8) anyerror!bool,
) !ShrinkInfo {
    if (!std.unicode.utf8ValidateSlice(original)) return error.InvalidUtf8;

    var best = try allocator.dupe(u8, original);
    var runs: usize = 0;
    var chunk: usize = 0;

    while (runs < max_runs) {
        const boundaries = try codepointBoundaries(allocator, best);
        const codepoints = boundaries.len - 1;
        if (codepoints <= 1) break;

        if (chunk == 0 or chunk > codepoints / 2) chunk = codepoints / 2;
        if (chunk == 0) break;

        var improved = false;
        var cp_index: usize = 0;
        while (cp_index < codepoints and runs < max_runs) {
            const end_cp = @min(cp_index + chunk, codepoints);
            const start_byte = boundaries[cp_index];
            const end_byte = boundaries[end_cp];

            var candidate: std.array_list.Managed(u8) = .init(allocator);
            try candidate.appendSlice(best[0..start_byte]);
            try candidate.appendSlice(best[end_byte..]);
            if (candidate.items.len < best.len) {
                runs += 1;
                if (std.unicode.utf8ValidateSlice(candidate.items) and try still(context, candidate.items)) {
                    allocator.free(best);
                    best = try candidate.toOwnedSlice();
                    improved = true;
                    break;
                }
            }
            candidate.deinit();
            cp_index += chunk;
        }

        if (improved) continue;
        if (chunk == 1) break;
        chunk /= 2;
    }

    return .{
        .text = best,
        .runs = runs,
        .reduced = best.len < original.len,
    };
}

fn codepointBoundaries(allocator: std.mem.Allocator, text: []const u8) ![]usize {
    if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidUtf8;
    var boundaries: std.array_list.Managed(usize) = .init(allocator);
    try boundaries.append(0);
    var index: usize = 0;
    while (index < text.len) {
        const length = try std.unicode.utf8ByteSequenceLength(text[index]);
        index += length;
        try boundaries.append(index);
    }
    return boundaries.toOwnedSlice();
}

fn keepCases(
    ctx: *tool.Context,
    resolved: units.Resolved,
    generated: GeneratedSet,
    keep: Keep,
    mismatch_ids: *const std.StringHashMap(void),
    shrunk: *const std.StringHashMap(ShrinkInfo),
    tmp_dir: []const u8,
    token: []const u8,
    timeout_ms: u64,
    failure: *record.Failure,
) !Kept {
    if (keep == .none) return .{};

    var selected: std.array_list.Managed(u8) = .init(ctx.arena);
    var selected_count: usize = 0;
    for (generated.cases) |case| {
        if (keep == .mismatch and !mismatch_ids.contains(case.id)) continue;
        if (case.text) |case_text| {
            const text = if (shrunk.get(case.id)) |info| info.text else case_text;
            const line = try buildRawCase(ctx.arena, resolved.fuzz_fn, text);
            try selected.appendSlice(line);
        } else {
            try selected.appendSlice(case.line);
            try selected.append('\n');
        }
        selected_count += 1;
    }
    if (selected_count == 0) return .{};

    const raw_path = try std.fmt.allocPrint(ctx.arena, "{s}/keep-raw-{s}.jsonl", .{ tmp_dir, token });
    try atomic_write.writeFile(ctx.io, ctx.arena, raw_path, selected.items);

    const recorded_path = try std.fmt.allocPrint(ctx.arena, "{s}/keep-recorded-{s}.jsonl", .{ tmp_dir, token });
    var record_result = record.run(ctx.gpa, ctx.io, .{
        .unit = resolved.unit,
        .cases_path = raw_path,
        .output_path = recorded_path,
        .original_argv = resolved.original_argv,
        .source_paths = resolved.source_paths,
        .timeout_ms = timeout_ms,
        .lang = resolved.lang,
        .runtime = resolved.runtime,
        .provenance = "fuzz",
        .missing_fn_placeholder = resolved.missing_fn_placeholder,
    }, failure) catch |err| return err;
    defer record_result.deinit(ctx.gpa);

    const recorded_bytes = try std.Io.Dir.cwd().readFileAlloc(
        ctx.io,
        recorded_path,
        ctx.arena,
        .limited(256 * 1024 * 1024),
    );
    const existing = readExisting(ctx, resolved.fuzz_cases_path) catch return error.FuzzCasesReadFailed;
    const merged = try mergeCaseBytes(ctx.arena, existing, recorded_bytes);
    try atomic_write.writeFile(ctx.io, ctx.arena, resolved.fuzz_cases_path, merged.bytes);
    return .{ .added = merged.added, .refreshed = merged.refreshed };
}

const Kept = struct {
    added: usize = 0,
    refreshed: usize = 0,
};

fn readExisting(ctx: *tool.Context, path: []const u8) ![]const u8 {
    return std.Io.Dir.cwd().readFileAlloc(
        ctx.io,
        path,
        ctx.arena,
        .limited(256 * 1024 * 1024),
    ) catch |err| switch (err) {
        error.FileNotFound => &.{},
        else => return err,
    };
}

const MergeResult = struct {
    bytes: []u8,
    added: usize,
    refreshed: usize,
};

const MergeEntry = struct {
    line: []const u8,
    source_hash: ?[]const u8,
};

fn mergeCaseBytes(
    allocator: std.mem.Allocator,
    existing: []const u8,
    incoming: []const u8,
) !MergeResult {
    var entries: std.array_list.Managed(MergeEntry) = .init(allocator);
    var ids = std.StringHashMap(usize).init(allocator);

    var existing_lines = std.mem.splitScalar(u8, existing, '\n');
    while (existing_lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \t\r");
        if (line.len == 0) continue;
        const value = try std.json.parseFromSliceLeaky(
            std.json.Value,
            allocator,
            line,
            .{ .allocate = .alloc_always },
        );
        const id = try caseId(value);
        try ids.put(id, entries.items.len);
        try entries.append(.{ .line = line, .source_hash = caseSourceHash(value) });
    }

    var added: usize = 0;
    var refreshed: usize = 0;
    var incoming_lines = std.mem.splitScalar(u8, incoming, '\n');
    while (incoming_lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \t\r");
        if (line.len == 0) continue;
        const value = try std.json.parseFromSliceLeaky(
            std.json.Value,
            allocator,
            line,
            .{ .allocate = .alloc_always },
        );
        const id = try caseId(value);
        const incoming_hash = caseSourceHash(value);
        if (ids.get(id)) |index| {
            const existing_hash = entries.items[index].source_hash;
            if (!optionalEql(existing_hash, incoming_hash)) {
                entries.items[index].line = line;
                entries.items[index].source_hash = incoming_hash;
                refreshed += 1;
            }
            continue;
        }
        try ids.put(id, entries.items.len);
        try entries.append(.{ .line = line, .source_hash = incoming_hash });
        added += 1;
    }

    var output: std.array_list.Managed(u8) = .init(allocator);
    for (entries.items) |entry| {
        try output.appendSlice(entry.line);
        try output.append('\n');
    }
    return .{
        .bytes = try output.toOwnedSlice(),
        .added = added,
        .refreshed = refreshed,
    };
}

fn caseId(value: std.json.Value) ![]const u8 {
    if (value != .object) return error.CaseNotObject;
    const id_value = value.object.get("id") orelse return error.CaseMissingId;
    if (id_value != .string or !std.mem.startsWith(u8, id_value.string, "sha256:")) {
        return error.CaseBadId;
    }
    return id_value.string;
}

fn caseSourceHash(value: std.json.Value) ?[]const u8 {
    if (value != .object) return null;
    const meta = value.object.get("meta") orelse return null;
    if (meta != .object) return null;
    const source_hash = meta.object.get("source_hash") orelse return null;
    return switch (source_hash) {
        .string => |text| text,
        else => null,
    };
}

fn optionalEql(a: ?[]const u8, b: ?[]const u8) bool {
    if (a == null or b == null) return a == null and b == null;
    return std.mem.eql(u8, a.?, b.?);
}

fn fileExists(io: std.Io, path: []const u8) bool {
    const file = std.Io.Dir.cwd().openFile(io, path, .{}) catch return false;
    file.close(io);
    return true;
}

const TempEntry = struct {
    full: []const u8,
    mtime: i96,
};

fn cleanupTemp(
    io: std.Io,
    allocator: std.mem.Allocator,
    tmp_dir: []const u8,
    limit: u64,
    keep_temp: bool,
    current: []const []const u8,
    auxiliary: []const []const u8,
) !void {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const temp_allocator = arena_state.allocator();

    for (auxiliary) |path| deleteFile(io, path) catch {};
    if (!keep_temp) {
        for (current) |path| deleteFile(io, path) catch {};
    }

    var preserve: std.array_list.Managed([]const u8) = .init(temp_allocator);
    if (keep_temp) {
        for (current) |path| try preserve.append(path);
    }

    const entries = try collectTempEntries(io, temp_allocator, tmp_dir);
    std.mem.sort(TempEntry, entries, {}, newerFirst);
    for (entries, 0..) |entry, index| {
        if (index < limit) continue;
        if (isPreserved(entry.full, preserve.items)) continue;
        deleteFile(io, entry.full) catch {};
    }
}

fn collectTempEntries(
    io: std.Io,
    allocator: std.mem.Allocator,
    tmp_dir: []const u8,
) ![]TempEntry {
    var entries: std.array_list.Managed(TempEntry) = .init(allocator);
    var dir = std.Io.Dir.cwd().openDir(io, tmp_dir, .{ .iterate = true }) catch return entries.toOwnedSlice();
    defer dir.close(io);

    var iterator = dir.iterate();
    while (try iterator.next(io)) |entry| {
        if (entry.kind != .file or !isTempName(entry.name)) continue;
        const stat = dir.statFile(io, entry.name, .{}) catch continue;
        const full = try std.fs.path.join(allocator, &.{ tmp_dir, entry.name });
        try entries.append(.{ .full = full, .mtime = stat.mtime.nanoseconds });
    }
    return entries.toOwnedSlice();
}

fn isTempName(name: []const u8) bool {
    return std.mem.startsWith(u8, name, "fuzz-") or
        std.mem.startsWith(u8, name, "shrink-") or
        std.mem.startsWith(u8, name, "keep-");
}

fn isPreserved(path: []const u8, preserve: []const []const u8) bool {
    for (preserve) |candidate| {
        if (std.mem.eql(u8, path, candidate)) return true;
    }
    return false;
}

fn newerFirst(_: void, a: TempEntry, b: TempEntry) bool {
    if (a.mtime != b.mtime) return a.mtime > b.mtime;
    return std.mem.lessThan(u8, a.full, b.full);
}

fn deleteFile(io: std.Io, path: []const u8) !void {
    return if (std.fs.path.isAbsolute(path))
        std.Io.Dir.deleteFileAbsolute(io, path)
    else
        std.Io.Dir.cwd().deleteFile(io, path);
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
            .tool_count = 7,
        };
    }
};

test "generated cases are deterministic, unique, and seed-sensitive" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const first = try generateAll(arena, "demo", "demo_fn", .string, 32, 2, 42);
    const second = try generateAll(arena, "demo", "demo_fn", .string, 32, 2, 42);
    const other = try generateAll(arena, "demo", "demo_fn", .string, 32, 2, 43);
    try std.testing.expectEqualStrings(first.bytes, second.bytes);
    try std.testing.expect(!std.mem.eql(u8, first.bytes, other.bytes));
    try std.testing.expectEqual(@as(usize, 64), first.cases.len);
    try std.testing.expectEqual(@as(usize, 2), first.seeds.len);
    try std.testing.expect(first.seeds[0] != first.seeds[1]);

    var ids = std.StringHashMap(void).init(arena);
    for (first.cases) |case| {
        try std.testing.expect(std.mem.startsWith(u8, case.id, "sha256:"));
        try std.testing.expect(!ids.contains(case.id));
        try ids.put(case.id, {});
    }
}

test "merge dedupes by canonical case id" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const a = "{\"id\":\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}\n";
    const b = "{\"id\":\"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"}\n";
    const merged_first = try mergeCaseBytes(arena, a, b);
    try std.testing.expectEqual(@as(usize, 1), merged_first.added);
    const merged_again = try mergeCaseBytes(arena, merged_first.bytes, b);
    try std.testing.expectEqual(@as(usize, 0), merged_again.added);
    try std.testing.expectEqualStrings(merged_first.bytes, merged_again.bytes);
}

fn testStillMismatches(_: void, text: []const u8) !bool {
    return std.mem.indexOfScalar(u8, text, 'x') != null;
}

test "limited shrink removes irrelevant chunks" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const info = try shrinkText(arena, "aaa-x-bbbbb", 64, {}, testStillMismatches);
    try std.testing.expect(info.reduced);
    try std.testing.expect(std.mem.indexOfScalar(u8, info.text, 'x') != null);
    try std.testing.expect(info.text.len < "aaa-x-bbbbb".len);
}

test "int, bool, and float generators honor the requested kind" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const ints = try generateAll(arena, "demo", "demo_fn", .int, 16, 1, 9);
    try std.testing.expectEqual(@as(usize, 16), ints.cases.len);
    for (ints.cases) |case| {
        const value = try std.json.parseFromSliceLeaky(
            std.json.Value,
            arena,
            case.line,
            .{ .allocate = .alloc_always },
        );
        const arg = value.object.get("args").?.array.items[0];
        try std.testing.expectEqualStrings("int", arg.object.get("t").?.string);
        try std.testing.expect(arg.object.get("v").? == .string);
    }

    const bools = try generateAll(arena, "demo", "demo_fn", .bool, 2, 1, 9);
    try std.testing.expectEqual(@as(usize, 2), bools.cases.len);
    var seen_true = false;
    var seen_false = false;
    for (bools.cases) |case| {
        const value = try std.json.parseFromSliceLeaky(
            std.json.Value,
            arena,
            case.line,
            .{ .allocate = .alloc_always },
        );
        const arg = value.object.get("args").?.array.items[0];
        try std.testing.expectEqualStrings("bool", arg.object.get("t").?.string);
        const bool_value = arg.object.get("v").?.bool;
        if (bool_value) seen_true = true else seen_false = true;
    }
    try std.testing.expect(seen_true and seen_false);

    const floats = try generateAll(arena, "demo", "demo_fn", .float, 16, 1, 9);
    try std.testing.expectEqual(@as(usize, 16), floats.cases.len);
    for (floats.cases) |case| {
        const value = try std.json.parseFromSliceLeaky(
            std.json.Value,
            arena,
            case.line,
            .{ .allocate = .alloc_always },
        );
        const arg = value.object.get("args").?.array.items[0];
        try std.testing.expectEqualStrings("float", arg.object.get("t").?.string);
        try std.testing.expect(arg.object.get("v").? == .string);
    }
}

test "merge refreshes the same id when source hash changes" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const old_hash = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const new_hash = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const old = try std.fmt.allocPrint(
        arena,
        "{{\"id\":\"{s}\",\"meta\":{{\"source_hash\":\"{s}\"}}}}\n",
        .{ old_hash, old_hash },
    );
    const new = try std.fmt.allocPrint(
        arena,
        "{{\"id\":\"{s}\",\"meta\":{{\"source_hash\":\"{s}\"}}}}\n",
        .{ old_hash, new_hash },
    );
    const merged = try mergeCaseBytes(arena, old, new);
    try std.testing.expectEqual(@as(usize, 0), merged.added);
    try std.testing.expectEqual(@as(usize, 1), merged.refreshed);
    try std.testing.expect(std.mem.indexOf(u8, merged.bytes, new_hash) != null);
}

test "temp pruning keeps only the newest limit" {
    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try std.fs.path.join(std.testing.allocator, &.{
        ".zig-cache/tmp",
        tmp.sub_path[0..],
        "fuzz-temp-test",
    });
    defer std.testing.allocator.free(dir);
    try std.Io.Dir.cwd().createDirPath(io, dir);

    const names = [_][]const u8{ "fuzz-a.jsonl", "fuzz-b.jsonl", "shrink-c.jsonl" };
    for (names) |name| {
        const path = try std.fs.path.join(std.testing.allocator, &.{ dir, name });
        defer std.testing.allocator.free(path);
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = "x" });
    }

    try cleanupTemp(io, std.testing.allocator, dir, 2, true, &.{}, &.{});

    var remaining: usize = 0;
    for (names) |name| {
        const path = try std.fs.path.join(std.testing.allocator, &.{ dir, name });
        defer std.testing.allocator.free(path);
        if (fileExists(io, path)) remaining += 1;
    }
    try std.testing.expectEqual(@as(usize, 2), remaining);
}

test "shrink keeps UTF-8 valid on unicode input" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const original = "é😀x-é😀";
    const info = try shrinkText(arena, original, 64, {}, testStillMismatches);
    try std.testing.expect(info.reduced);
    try std.testing.expect(std.unicode.utf8ValidateSlice(info.text));
    try std.testing.expect(std.mem.indexOfScalar(u8, info.text, 'x') != null);
    try std.testing.expect(info.text.len < original.len);
}

test "shrink target preserves mismatch kind and path" {
    const group: diff.Group = .{
        .signature = "kind=value|path=$.ok|expected=string|actual=string",
        .kind = .value,
        .path = "$.ok",
        .expected = .null,
        .actual = .null,
        .count = 1,
        .first_case = "case",
        .context = "",
        .repro = "",
    };
    try std.testing.expect(matchesTarget(group, .value, "$.ok"));
    try std.testing.expect(!matchesTarget(group, .type, "$.ok"));
    try std.testing.expect(!matchesTarget(group, .value, "$.err"));
}

test "fuzz rejects non-object arguments" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();

    const outcome = try run(&ctx, .null);
    const failure = switch (outcome) {
        .fail => |failure| failure,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_USAGE", failure.code);
}

test "fuzz returns ZA_E_NOT_FOUND for an unknown unit" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();

    var arguments: std.json.ObjectMap = .empty;
    try arguments.put(ctx.arena, "unit", .{ .string = "missing" });
    const outcome = try run(&ctx, .{ .object = arguments });
    const failure = switch (outcome) {
        .fail => |failure| failure,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_NOT_FOUND", failure.code);
}
