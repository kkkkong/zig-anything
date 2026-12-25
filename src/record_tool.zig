//! MCP `record` tool: run the original on existing, supplied, and generated
//! inputs, detect unstable outcomes, and write recorded cases plus sidecars.
//!
//! Legacy calls (no `count`/`inputs`/`dry_run`) keep the original bytes and do
//! not create sidecars. Expanded calls record primary + input + generated
//! cases, quarantine unstable ones, measure Python line/function coverage via
//! `trace --count`, and write `recorded-from.json`, `noise.json`, `index.json`,
//! and `quarantine.jsonl` next to the recorded cases file.

const std = @import("std");
const tool = @import("tool.zig");
const unit_tool = @import("unit_tool.zig");
const runner_core = @import("runner_core");
const runner_failure = @import("runner_failure.zig");
const fuzz_tool = @import("fuzz_tool.zig");
const path_jail = @import("path_jail.zig");
const typed_value = @import("typed_value.zig");
const atomic_write = @import("atomic_write.zig");

const record = runner_core.record;
const diff = runner_core.diff;
const hash = runner_core.hash;
const case_identity = runner_core.case_identity;

const default_timeout_ms: u64 = 30_000;
const max_timeout_ms: u64 = 600_000;
const max_count: u64 = 10_000;
const max_seed: u64 = 9_223_372_036_854_775_807;

const allowed_args = [_][]const u8{ "root", "unit", "count", "seed", "inputs", "dry_run", "timeout_ms" };

const Args = struct {
    root: []const u8 = ".",
    unit: []const u8 = "slugify",
    count: ?u64 = null,
    seed: ?u64 = null,
    inputs: ?[]const u8 = null,
    dry_run: bool = false,
    timeout_ms: u64 = default_timeout_ms,
};

const SelectedCase = struct {
    id: []const u8,
    raw_line: []const u8,
    request: std.json.Value,
    provenance: []const u8,
    seed: ?u64,
};

pub fn run(ctx: *tool.Context, args: std.json.Value) !tool.Outcome {
    if (args != .object) return usageOutcome(ctx, "arguments must be an object", .{});
    if (tool.unknownKey(args, &allowed_args)) |key| {
        return usageOutcome(ctx, "unknown argument '{s}'", .{key});
    }

    const parsed = parseArgs(args) catch |err| {
        return switch (err) {
            error.ExpectedString => usageOutcome(ctx, "root, unit, and inputs must be strings", .{}),
            error.ExpectedInteger => usageOutcome(ctx, "count, seed, and timeout_ms must be integers", .{}),
            error.OutOfRange => usageOutcome(ctx, "count/seed/timeout_ms are out of range", .{}),
            error.ExpectedBool => usageOutcome(ctx, "dry_run must be a boolean", .{}),
        };
    };
    if (parsed.root.len == 0) return usageOutcome(ctx, "root must not be empty", .{});
    if (parsed.unit.len == 0) return usageOutcome(ctx, "unit must not be empty", .{});
    if (parsed.inputs) |input_path| {
        if (input_path.len == 0) return usageOutcome(ctx, "inputs must not be empty", .{});
    }

    const resolution = try unit_tool.resolve(ctx, parsed.root, parsed.unit, .{
        .cases = .primary,
        .original = true,
        .port = false,
    });
    const resolved = switch (resolution) {
        .ok => |resolved| resolved,
        .fail => |mapped| return .{ .fail = mapped },
    };

    if (parsed.count) |count| {
        if (resolved.fuzz_kind == .bool and count > 2) {
            return generatorExhaustedOutcome(ctx.arena, count, resolved.unit, resolved.fuzz_kind);
        }
    }

    const expanded = parsed.count != null or parsed.inputs != null or parsed.dry_run;
    if (!expanded) {
        return runLegacy(ctx, parsed, &resolved);
    }

    var seed_bytes: [8]u8 = undefined;
    ctx.io.random(&seed_bytes);
    var random_seed: u64 = 0;
    for (seed_bytes) |byte| random_seed = (random_seed << 8) | byte;
    const actual_seed = parsed.seed orelse (random_seed & max_seed);
    return runExpanded(ctx, parsed, &resolved, actual_seed);
}

fn runLegacy(ctx: *tool.Context, parsed: Args, resolved: *const @import("units.zig").Resolved) !tool.Outcome {
    const arena = ctx.arena;
    const tmp_dir = createRecordTempDir(ctx, resolved) catch |err| switch (err) {
        error.PathOutsideRoot => return usageOutcome(ctx, "record temp directory escapes or links outside the workspace root", .{}),
        else => return tool.fail(
            "ZA_E_IO",
            try std.fmt.allocPrint(arena, "cannot create record temp directory: {s}", .{@errorName(err)}),
            null,
        ),
    };
    defer std.Io.Dir.cwd().deleteTree(ctx.io, tmp_dir) catch {};
    const staged_path = try std.fs.path.join(arena, &.{ tmp_dir, "recorded.jsonl" });

    var failure: record.Failure = .{};
    var result = record.run(ctx.gpa, ctx.io, .{
        .unit = resolved.unit,
        .cases_path = resolved.cases_path,
        .output_path = staged_path,
        .original_argv = resolved.original_argv,
        .source_paths = resolved.source_paths,
        .timeout_ms = parsed.timeout_ms,
        .lang = resolved.lang,
        .runtime = resolved.runtime,
        .missing_fn_placeholder = resolved.missing_fn_placeholder,
    }, &failure) catch |err| {
        defer failure.deinit(ctx.gpa);
        return recordFailureOutcome(ctx, resolved, &failure, err);
    };
    defer result.deinit(ctx.gpa);

    const staged_bytes = std.Io.Dir.cwd().readFileAlloc(
        ctx.io,
        staged_path,
        arena,
        .limited(256 * 1024 * 1024),
    ) catch |err| {
        return tool.fail(
            "ZA_E_IO",
            try std.fmt.allocPrint(arena, "cannot read staged recorded cases: {s}", .{@errorName(err)}),
            null,
        );
    };
    const cases_rel = try relativeCasesPath(ctx, resolved);
    if (try writeFinal(ctx, resolved, resolved.recorded_cases_path, staged_bytes)) |outcome| return outcome;

    const seed = parsed.seed orelse 0;
    const coverage = try coverageObject(ctx.arena, result.coverage);
    const data = try buildResultData(
        ctx.arena,
        result.unit,
        seed,
        result.recorded,
        0,
        tool.array(ctx.arena),
        coverage,
        cases_rel,
        try ctx.arena.dupe(u8, result.source_hash),
        try ctx.arena.dupe(u8, result.cases_hash),
        tool.array(ctx.arena),
    );
    const summary = try std.fmt.allocPrint(
        ctx.arena,
        "record: {s} {d} case(s) with expect -> {s}",
        .{ result.unit, result.recorded, cases_rel },
    );
    return .{ .ok = .{ .summary = summary, .data = data } };
}

fn runExpanded(
    ctx: *tool.Context,
    parsed: Args,
    resolved: *const @import("units.zig").Resolved,
    actual_seed: u64,
) !tool.Outcome {
    const arena = ctx.arena;

    var selected = std.array_list.Managed(SelectedCase).init(arena);
    var seen = std.StringHashMap(void).init(arena);
    var warnings = tool.array(arena);

    // 1. Primary cases already shipped with the unit.
    const primary_display = path_jail.relativeToRoot(arena, resolved.root, resolved.cases_path) catch "cases";
    const primary_path = path_jail.resolveInputFile(arena, ctx.io, resolved.root, resolved.cases_path) catch |err| switch (err) {
        error.PathOutsideRoot => return usageOutcome(ctx, "primary cases path escapes the workspace root", .{}),
        error.OutOfMemory => return error.OutOfMemory,
        else => return tool.fail(
            "ZA_E_NOT_FOUND",
            try std.fmt.allocPrint(arena, "cannot read primary cases '{s}': {s}", .{ primary_display, @errorName(err) }),
            "check the unit's primary cases file",
        ),
    };
    const primary_bytes = std.Io.Dir.cwd().readFileAlloc(
        ctx.io,
        primary_path,
        arena,
        .limited(256 * 1024 * 1024),
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return tool.fail(
            "ZA_E_NOT_FOUND",
            try std.fmt.allocPrint(arena, "cannot read primary cases '{s}': {s}", .{ primary_display, @errorName(err) }),
            "check the unit's primary cases file",
        ),
    };
    {
        var lines = std.mem.splitScalar(u8, primary_bytes, '\n');
        while (lines.next()) |raw| {
            const line = trimLine(raw);
            if (line.len == 0) continue;
            const doc = std.json.parseFromSliceLeaky(std.json.Value, arena, line, .{ .allocate = .alloc_always }) catch {
                return harnessOutcome(ctx, "primary cases file contains invalid JSON");
            };
            if (doc != .object) return harnessOutcome(ctx, "primary cases line is not an object");
            const id = primaryIdentity(arena, resolved.unit, doc, resolved.missing_fn_placeholder) catch {
                return harnessOutcome(ctx, "primary case has an invalid identity");
            };
            if (seen.contains(id)) continue;
            try seen.put(id, {});
            const meta = tool.get(doc, "meta");
            const provenance = if (meta) |m| tool.getString(m, "provenance") orelse "input" else "input";
            var seed_opt: ?u64 = null;
            if (meta) |m| {
                if (tool.getInt(m, "seed")) |seed_value| {
                    if (seed_value >= 0) seed_opt = @intCast(seed_value);
                }
            }
            try selected.append(.{
                .id = id,
                .raw_line = line,
                .request = doc,
                .provenance = try arena.dupe(u8, provenance),
                .seed = seed_opt,
            });
        }
    }

    // 2. Extra typed JSONL inputs supplied by the caller.
    if (parsed.inputs) |requested_inputs| {
        const inputs_display = try requestedInputDisplay(arena, resolved.root, requested_inputs);
        const inputs_abs = path_jail.resolveInputFile(ctx.arena, ctx.io, resolved.root, requested_inputs) catch |err| switch (err) {
            error.PathOutsideRoot => return usageOutcome(ctx, "inputs '{s}' must stay inside the workspace root", .{inputs_display}),
            error.PathNotFound => return tool.fail(
                "ZA_E_NOT_FOUND",
                try std.fmt.allocPrint(arena, "inputs file not found: {s}", .{inputs_display}),
                "pass inputs as a workspace-relative JSONL path",
            ),
            error.IsDirectory, error.NotRegularFile => return usageOutcome(ctx, "inputs '{s}' must be a regular file inside the workspace root", .{inputs_display}),
            error.OutOfMemory => return error.OutOfMemory,
            else => return tool.fail(
                "ZA_E_IO",
                try std.fmt.allocPrint(arena, "cannot resolve inputs '{s}': {s}", .{ inputs_display, @errorName(err) }),
                null,
            ),
        };
        const input_bytes = std.Io.Dir.cwd().readFileAlloc(
            ctx.io,
            inputs_abs,
            arena,
            .limited(16 * 1024 * 1024),
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return tool.fail(
                "ZA_E_IO",
                try std.fmt.allocPrint(arena, "cannot read inputs '{s}': {s}", .{ inputs_display, @errorName(err) }),
                null,
            ),
        };
        var lines = std.mem.splitScalar(u8, input_bytes, '\n');
        var line_no: usize = 0;
        while (lines.next()) |raw| {
            line_no += 1;
            const line = trimLine(raw);
            if (line.len == 0) continue;
            const doc = std.json.parseFromSliceLeaky(std.json.Value, arena, line, .{ .allocate = .alloc_always }) catch {
                return usageOutcome(ctx, "inputs line {d} is not valid JSON", .{line_no});
            };
            if (doc != .object) return usageOutcome(ctx, "inputs line {d} must be an object", .{line_no});
            if (tool.unknownKey(doc, &.{ "fn", "args", "this", "setup" })) |key| {
                return usageOutcome(ctx, "inputs line {d} has unknown field '{s}'", .{ line_no, key });
            }
            var fn_text: []const u8 = resolved.fuzz_fn;
            if (tool.get(doc, "fn")) |fn_value| {
                if (fn_value != .string or fn_value.string.len == 0) {
                    return usageOutcome(ctx, "inputs line {d} fn must be a non-empty string", .{line_no});
                }
                fn_text = fn_value.string;
            }
            const args_value = tool.get(doc, "args") orelse {
                return usageOutcome(ctx, "inputs line {d} is missing args", .{line_no});
            };
            if (!typed_value.validateArgs(args_value, typed_value.default_limits)) {
                return usageOutcome(ctx, "inputs line {d} args must be typed value objects", .{line_no});
            }
            if (tool.get(doc, "this")) |this_value| {
                if (!typed_value.validateValue(this_value, typed_value.default_limits)) {
                    return usageOutcome(ctx, "inputs line {d} this must be a typed value object", .{line_no});
                }
            }
            if (tool.get(doc, "setup")) |setup_value| {
                if (!typed_value.validateSetup(setup_value, typed_value.default_limits)) {
                    return usageOutcome(ctx, "inputs line {d} setup must be a valid setup object", .{line_no});
                }
            }
            var request = tool.object();
            try tool.put(&request, arena, "fn", tool.string(fn_text));
            try tool.put(&request, arena, "args", args_value);
            if (tool.get(doc, "this")) |this_value| try tool.put(&request, arena, "this", this_value);
            if (tool.get(doc, "setup")) |setup_value| try tool.put(&request, arena, "setup", setup_value);
            const id = case_identity.idForCase(arena, resolved.unit, request) catch {
                return usageOutcome(ctx, "inputs line {d} has an invalid identity", .{line_no});
            };
            if (seen.contains(id)) continue;
            try seen.put(id, {});
            try tool.put(&request, arena, "id", tool.string(id));
            const request_line = try diff.stringifyAlloc(arena, request);
            try selected.append(.{
                .id = id,
                .raw_line = request_line,
                .request = request,
                .provenance = "input",
                .seed = null,
            });
        }
    }

    // 3. Deterministic generated inputs for the unit's configured fuzz function.
    if (parsed.count) |count| {
        const generated = fuzz_tool.generateAll(
            arena,
            resolved.unit,
            resolved.fuzz_fn,
            resolved.fuzz_kind,
            @intCast(count),
            1,
            actual_seed,
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.TooManyDuplicates => return generatorExhaustedOutcome(arena, count, resolved.unit, resolved.fuzz_kind),
            else => return harnessOutcome(
                ctx,
                try std.fmt.allocPrint(arena, "cannot generate inputs: {s}", .{@errorName(err)}),
            ),
        };
        for (generated.cases) |generated_case| {
            if (seen.contains(generated_case.id)) continue;
            try seen.put(generated_case.id, {});
            const doc = std.json.parseFromSliceLeaky(std.json.Value, arena, generated_case.line, .{ .allocate = .alloc_always }) catch {
                return harnessOutcome(ctx, "generated case is not valid JSON");
            };
            try selected.append(.{
                .id = generated_case.id,
                .raw_line = generated_case.line,
                .request = doc,
                .provenance = "generated",
                .seed = actual_seed,
            });
        }
    }

    if (selected.items.len == 0) return usageOutcome(ctx, "no cases to record", .{});

    var combined: std.array_list.Managed(u8) = .init(arena);
    const metas = try arena.alloc(record.CaseMeta, selected.items.len);
    for (selected.items, 0..) |selected_case, index| {
        try combined.appendSlice(selected_case.raw_line);
        try combined.append('\n');
        metas[index] = .{
            .provenance = selected_case.provenance,
            .seed = selected_case.seed,
        };
    }

    // Temp files live under the workspace cache and are always removed.
    const tmp_dir = createRecordTempDir(ctx, resolved) catch |err| switch (err) {
        error.PathOutsideRoot => return usageOutcome(ctx, "record temp directory escapes or links outside the workspace root", .{}),
        else => return tool.fail(
            "ZA_E_IO",
            try std.fmt.allocPrint(arena, "cannot create record temp directory: {s}", .{@errorName(err)}),
            null,
        ),
    };
    defer std.Io.Dir.cwd().deleteTree(ctx.io, tmp_dir) catch {};

    const raw_path = try std.fs.path.join(arena, &.{ tmp_dir, "inputs.jsonl" });
    const out_a_path = try std.fs.path.join(arena, &.{ tmp_dir, "run-a.jsonl" });
    const out_b_path = try std.fs.path.join(arena, &.{ tmp_dir, "run-b.jsonl" });
    const cover_dir = try std.fs.path.join(arena, &.{ tmp_dir, "cover" });
    std.Io.Dir.cwd().createDir(ctx.io, cover_dir, .default_dir) catch |err| {
        return tool.fail(
            "ZA_E_IO",
            try std.fmt.allocPrint(arena, "cannot create coverage directory: {s}", .{@errorName(err)}),
            null,
        );
    };
    atomic_write.writeFile(ctx.io, arena, raw_path, combined.items) catch |err| {
        return tool.fail(
            "ZA_E_IO",
            try std.fmt.allocPrint(arena, "cannot write record temp input: {s}", .{@errorName(err)}),
            null,
        );
    };

    // First pass runs under Python trace so line/function coverage reflects
    // the same execution that produced the expectations.
    const trace_argv = try buildTraceArgv(ctx, resolved, cover_dir);
    var failure_a: record.Failure = .{};
    var result_a = runRecordPass(ctx, resolved, raw_path, out_a_path, trace_argv, parsed.timeout_ms, metas, actual_seed, &failure_a) catch |trace_err| blk: {
        if (trace_err == error.OutOfMemory) return error.OutOfMemory;
        failure_a.deinit(ctx.gpa);
        failure_a = .{};
        break :blk runRecordPass(ctx, resolved, raw_path, out_a_path, resolved.original_argv, parsed.timeout_ms, metas, actual_seed, &failure_a) catch |err| {
            defer failure_a.deinit(ctx.gpa);
            return recordFailureOutcome(ctx, resolved, &failure_a, err);
        };
    };
    const source_hash = try arena.dupe(u8, result_a.source_hash);
    const out_a_bytes = std.Io.Dir.cwd().readFileAlloc(ctx.io, out_a_path, arena, .limited(256 * 1024 * 1024)) catch |err| {
        result_a.deinit(ctx.gpa);
        return tool.fail(
            "ZA_E_IO",
            try std.fmt.allocPrint(arena, "cannot read first record pass output: {s}", .{@errorName(err)}),
            null,
        );
    };
    result_a.deinit(ctx.gpa);

    const coverage = try measureCoverage(ctx, resolved.source_paths, cover_dir, &warnings);

    // Second pass is the plain original driver; any differing expectation is
    // quarantined as unstable noise.
    var failure_b: record.Failure = .{};
    var result_b = runRecordPass(ctx, resolved, raw_path, out_b_path, resolved.original_argv, parsed.timeout_ms, metas, actual_seed, &failure_b) catch |err| {
        defer failure_b.deinit(ctx.gpa);
        return recordFailureOutcome(ctx, resolved, &failure_b, err);
    };
    const out_b_bytes = std.Io.Dir.cwd().readFileAlloc(ctx.io, out_b_path, arena, .limited(256 * 1024 * 1024)) catch |err| {
        result_b.deinit(ctx.gpa);
        return tool.fail(
            "ZA_E_IO",
            try std.fmt.allocPrint(arena, "cannot read second record pass output: {s}", .{@errorName(err)}),
            null,
        );
    };
    result_b.deinit(ctx.gpa);

    var out_a_lines = std.array_list.Managed([]const u8).init(arena);
    var out_b_lines = std.array_list.Managed([]const u8).init(arena);
    try collectLines(arena, out_a_bytes, &out_a_lines);
    try collectLines(arena, out_b_bytes, &out_b_lines);
    if (out_a_lines.items.len != selected.items.len or out_b_lines.items.len != selected.items.len) {
        return harnessOutcome(ctx, "record passes returned an unexpected number of cases");
    }

    var stable_bytes: std.array_list.Managed(u8) = .init(arena);
    var ids = tool.array(arena);
    var quarantine_text: std.array_list.Managed(u8) = .init(arena);
    var unstable_count: usize = 0;

    for (selected.items, 0..) |selected_case, index| {
        const line_a = out_a_lines.items[index];
        const line_b = out_b_lines.items[index];
        const doc_a = std.json.parseFromSliceLeaky(std.json.Value, arena, line_a, .{ .allocate = .alloc_always }) catch {
            return harnessOutcome(ctx, "record pass A produced invalid JSON");
        };
        const doc_b = std.json.parseFromSliceLeaky(std.json.Value, arena, line_b, .{ .allocate = .alloc_always }) catch {
            return harnessOutcome(ctx, "record pass B produced invalid JSON");
        };
        const expect_a = tool.get(doc_a, "expect") orelse return harnessOutcome(ctx, "record pass A line has no expect");
        const expect_b = tool.get(doc_b, "expect") orelse return harnessOutcome(ctx, "record pass B line has no expect");
        const canon_a = case_identity.canonicalStringify(arena, expect_a) catch return harnessOutcome(ctx, "cannot canonicalize outcome");
        const canon_b = case_identity.canonicalStringify(arena, expect_b) catch return harnessOutcome(ctx, "cannot canonicalize outcome");
        if (std.mem.eql(u8, canon_a, canon_b)) {
            try stable_bytes.appendSlice(line_a);
            try stable_bytes.append('\n');
            const id = tool.getString(doc_a, "id") orelse selected_case.id;
            try tool.append(&ids, tool.string(try arena.dupe(u8, id)));
        } else {
            unstable_count += 1;
            var entry = tool.object();
            try tool.putInt(&entry, arena, "v", 1);
            try tool.putString(&entry, arena, "id", selected_case.id);
            try tool.putString(&entry, arena, "unit", resolved.unit);
            const fn_value = tool.get(doc_a, "fn") orelse tool.get(selected_case.request, "fn") orelse tool.string(resolved.fuzz_fn);
            try tool.put(&entry, arena, "fn", fn_value);
            const args_value = tool.get(doc_a, "args") orelse tool.get(selected_case.request, "args") orelse tool.array(arena);
            try tool.put(&entry, arena, "args", args_value);
            try tool.putString(&entry, arena, "reason", "unstable");
            try tool.put(&entry, arena, "outcome_a", expect_a);
            try tool.put(&entry, arena, "outcome_b", expect_b);
            const entry_line = try diff.stringifyAlloc(arena, entry);
            try quarantine_text.appendSlice(entry_line);
            try quarantine_text.append('\n');
        }
    }

    const recorded_count: u64 = @intCast(ids.array.items.len);
    const quarantined_count: u64 = @intCast(unstable_count);
    const cases_hash = hash.bytesSha256(arena, stable_bytes.items) catch |err| return err;

    var noise = tool.array(arena);
    var noise_patterns = tool.array(arena);
    if (unstable_count > 0) {
        try tool.append(&noise, try unstableNoiseEntry(arena, unstable_count));
        try tool.append(&noise_patterns, try unstableNoiseEntry(arena, unstable_count));
    }

    const coverage_json = try coverageObject(arena, coverage);
    const cases_rel = try relativeCasesPath(ctx, resolved);

    if (!parsed.dry_run) {
        const cases_dir = std.fs.path.dirname(resolved.recorded_cases_path) orelse resolved.root;
        if (try writeFinal(ctx, resolved, resolved.recorded_cases_path, stable_bytes.items)) |outcome| return outcome;

        var recorded_from = tool.object();
        try tool.putInt(&recorded_from, arena, "v", 1);
        try tool.putString(&recorded_from, arena, "unit", resolved.unit);
        try tool.putString(&recorded_from, arena, "source_hash", source_hash);
        try tool.putInt(&recorded_from, arena, "seed", @intCast(actual_seed));
        try tool.putInt(&recorded_from, arena, "count", @intCast(recorded_count));
        try tool.putString(&recorded_from, arena, "cases_hash", cases_hash);
        if (try writeJsonSidecar(ctx, arena, resolved, cases_dir, "recorded-from.json", recorded_from)) |outcome| return outcome;

        var noise_doc = tool.object();
        try tool.putInt(&noise_doc, arena, "v", 1);
        try tool.put(&noise_doc, arena, "patterns", noise_patterns);
        if (try writeJsonSidecar(ctx, arena, resolved, cases_dir, "noise.json", noise_doc)) |outcome| return outcome;

        var index_doc = tool.object();
        try tool.putInt(&index_doc, arena, "v", 1);
        try tool.putString(&index_doc, arena, "unit", resolved.unit);
        try tool.putInt(&index_doc, arena, "count", @intCast(recorded_count));
        try tool.putString(&index_doc, arena, "cases_hash", cases_hash);
        try tool.put(&index_doc, arena, "ids", ids);
        try tool.put(&index_doc, arena, "coverage", coverage_json);
        if (try writeJsonSidecar(ctx, arena, resolved, cases_dir, "index.json", index_doc)) |outcome| return outcome;

        const quarantine_path = try std.fs.path.join(arena, &.{ cases_dir, "quarantine.jsonl" });
        if (try writeFinal(ctx, resolved, quarantine_path, quarantine_text.items)) |outcome| return outcome;
    }

    const data = try buildResultData(
        arena,
        resolved.unit,
        actual_seed,
        recorded_count,
        quarantined_count,
        noise,
        coverage_json,
        cases_rel,
        source_hash,
        cases_hash,
        warnings,
    );
    const summary = try std.fmt.allocPrint(
        arena,
        "record: {s} {d} recorded, {d} quarantined (seed {d}){s}",
        .{
            resolved.unit,
            recorded_count,
            quarantined_count,
            actual_seed,
            if (parsed.dry_run) " [dry_run]" else "",
        },
    );
    return .{ .ok = .{ .summary = summary, .data = data } };
}

fn runRecordPass(
    ctx: *tool.Context,
    resolved: *const @import("units.zig").Resolved,
    raw_path: []const u8,
    out_path: []const u8,
    argv: []const []const u8,
    timeout_ms: u64,
    metas: []const record.CaseMeta,
    seed: u64,
    failure: *record.Failure,
) !record.Result {
    return record.run(ctx.gpa, ctx.io, .{
        .unit = resolved.unit,
        .cases_path = raw_path,
        .output_path = out_path,
        .original_argv = argv,
        .source_paths = resolved.source_paths,
        .timeout_ms = timeout_ms,
        .lang = resolved.lang,
        .runtime = resolved.runtime,
        .missing_fn_placeholder = resolved.missing_fn_placeholder,
        .case_metas = metas,
        .seed = seed,
    }, failure);
}

fn buildTraceArgv(
    ctx: *tool.Context,
    resolved: *const @import("units.zig").Resolved,
    cover_dir: []const u8,
) ![]const []const u8 {
    const original = resolved.original_argv;
    const argv = try ctx.arena.alloc([]const u8, original.len + 4);
    argv[0] = original[0];
    argv[1] = "-m";
    argv[2] = "trace";
    argv[3] = "--count";
    argv[4] = try std.fmt.allocPrint(ctx.arena, "--coverdir={s}", .{cover_dir});
    var index: usize = 1;
    while (index < original.len) : (index += 1) {
        argv[4 + index] = original[index];
    }
    return argv;
}

fn primaryIdentity(
    arena: std.mem.Allocator,
    unit: []const u8,
    doc: std.json.Value,
    missing_fn_placeholder: ?[]const u8,
) ![]u8 {
    if (doc != .object) return error.InvalidPrimary;
    var identity = tool.object();
    try tool.putString(&identity, arena, "unit", unit);
    const fn_text: []const u8 = if (tool.get(doc, "fn")) |value| blk: {
        if (value != .string or value.string.len == 0) return error.InvalidPrimary;
        break :blk value.string;
    } else missing_fn_placeholder orelse return error.InvalidPrimary;
    try tool.putString(&identity, arena, "fn", fn_text);
    const args_value: std.json.Value = if (tool.get(doc, "args")) |value| blk: {
        if (value != .array) return error.InvalidPrimary;
        break :blk value;
    } else tool.array(arena);
    try tool.put(&identity, arena, "args", args_value);
    if (tool.get(doc, "this")) |value| try tool.put(&identity, arena, "this", value);
    if (tool.get(doc, "setup")) |value| try tool.put(&identity, arena, "setup", value);
    return case_identity.canonicalHash(arena, identity);
}

fn createRecordTempDir(
    ctx: *tool.Context,
    resolved: *const @import("units.zig").Resolved,
) ![]const u8 {
    var suffix: [8]u8 = undefined;
    ctx.io.random(&suffix);
    const suffix_hex = std.fmt.bytesToHex(suffix, .lower);
    const lexical = try std.fs.path.join(ctx.arena, &.{
        resolved.root,
        ".zig-cache",
        "tmp",
        try std.fmt.allocPrint(ctx.arena, "za-record-{s}", .{suffix_hex}),
    });
    return path_jail.ensureOutputDir(ctx.arena, ctx.io, resolved.root, lexical);
}

fn relativeCasesPath(
    ctx: *tool.Context,
    resolved: *const @import("units.zig").Resolved,
) ![]const u8 {
    return path_jail.relativeToRoot(ctx.arena, resolved.root, resolved.recorded_cases_path);
}

fn requestedInputDisplay(
    arena: std.mem.Allocator,
    root: []const u8,
    requested: []const u8,
) ![]const u8 {
    const absolute = path_jail.lexicalAbsolute(arena, root, requested) catch {
        return arena.dupe(u8, "<invalid>");
    };
    return path_jail.relativeToRoot(arena, root, absolute) catch {
        return arena.dupe(u8, "<outside>");
    };
}

fn writeFinal(
    ctx: *tool.Context,
    resolved: *const @import("units.zig").Resolved,
    absolute_target: []const u8,
    bytes: []const u8,
) !?tool.Outcome {
    const display = path_jail.relativeToRoot(ctx.arena, resolved.root, absolute_target) catch "output";
    path_jail.writeFile(ctx.io, ctx.arena, resolved.root, absolute_target, bytes, .{ .backup = true }) catch |err| switch (err) {
        error.PathOutsideRoot, error.SymlinkNotAllowed => return try usageOutcome(
            ctx,
            "output path '{s}' escapes or links outside the workspace root",
            .{display},
        ),
        else => return tool.fail(
            "ZA_E_IO",
            try std.fmt.allocPrint(ctx.arena, "cannot write '{s}': {s}", .{ display, @errorName(err) }),
            null,
        ),
    };
    return null;
}

fn recordFailureOutcome(
    ctx: *tool.Context,
    resolved: *const @import("units.zig").Resolved,
    failure: *record.Failure,
    err: anyerror,
) !tool.Outcome {
    const message = try path_jail.redactPaths(ctx.arena, failure.message, resolved.root, resolved.original_argv[0]);
    const stderr_tail = try path_jail.redactPaths(ctx.arena, failure.stderr_tail, resolved.root, resolved.original_argv[0]);
    return runner_failure.toRecordOutcome(
        ctx,
        failure.kind,
        message,
        failure.case_label,
        stderr_tail,
        failure.stderr_total,
        err,
    );
}

fn parseArgs(args: std.json.Value) (tool.ArgumentError || error{ExpectedBool})!Args {
    return .{
        .root = (try tool.strictString(args, "root")) orelse ".",
        .unit = (try tool.strictString(args, "unit")) orelse "slugify",
        .count = try tool.strictUint(args, "count", 1, max_count),
        .seed = try tool.strictUint(args, "seed", 0, max_seed),
        .inputs = try tool.strictString(args, "inputs"),
        .dry_run = (try strictBool(args, "dry_run")) orelse false,
        .timeout_ms = (try tool.strictUint(args, "timeout_ms", 1, max_timeout_ms)) orelse default_timeout_ms,
    };
}

fn strictBool(value: std.json.Value, key: []const u8) error{ExpectedBool}!?bool {
    const found = tool.get(value, key) orelse return null;
    return switch (found) {
        .bool => |flag| flag,
        else => error.ExpectedBool,
    };
}

fn trimLine(raw: []const u8) []const u8 {
    return std.mem.trim(u8, std.mem.trimEnd(u8, raw, "\r"), " \t");
}

fn collectLines(arena: std.mem.Allocator, bytes: []const u8, out: *std.array_list.Managed([]const u8)) !void {
    var lines = std.mem.splitScalar(u8, bytes, '\n');
    while (lines.next()) |raw| {
        const line = trimLine(raw);
        if (line.len == 0) continue;
        try out.append(try arena.dupe(u8, line));
    }
}

fn unstableNoiseEntry(arena: std.mem.Allocator, count: usize) !std.json.Value {
    var entry = tool.object();
    try tool.putString(&entry, arena, "kind", "unstable");
    try tool.putInt(&entry, arena, "count", @intCast(count));
    try tool.putString(&entry, arena, "field", "expect");
    try tool.putBool(&entry, arena, "reviewed", false);
    return entry;
}

fn coverageObject(arena: std.mem.Allocator, coverage: record.Coverage) !std.json.Value {
    var obj = tool.object();
    try tool.put(&obj, arena, "lines", .{ .float = coverage.lines });
    try tool.put(&obj, arena, "branches", .{ .float = coverage.branches });
    try tool.put(&obj, arena, "functions", .{ .float = coverage.functions });
    return obj;
}

fn buildResultData(
    arena: std.mem.Allocator,
    unit: []const u8,
    seed: u64,
    recorded_count: u64,
    quarantined_count: u64,
    noise: std.json.Value,
    coverage: std.json.Value,
    cases: []const u8,
    source_hash: []const u8,
    cases_hash: []const u8,
    warnings: std.json.Value,
) !std.json.Value {
    var data = tool.object();
    try tool.putString(&data, arena, "unit", unit);
    try tool.putInt(&data, arena, "seed", @intCast(seed));
    try tool.putInt(&data, arena, "recorded", @intCast(recorded_count));
    try tool.putInt(&data, arena, "quarantined", @intCast(quarantined_count));
    try tool.put(&data, arena, "noise", noise);
    try tool.put(&data, arena, "coverage", coverage);
    try tool.putString(&data, arena, "cases", cases);
    try tool.putString(&data, arena, "source_hash", source_hash);
    try tool.putString(&data, arena, "cases_hash", cases_hash);
    try tool.put(&data, arena, "warnings", warnings);
    return data;
}

fn writeJsonSidecar(
    ctx: *tool.Context,
    arena: std.mem.Allocator,
    resolved: *const @import("units.zig").Resolved,
    cases_dir: []const u8,
    name: []const u8,
    value: std.json.Value,
) !?tool.Outcome {
    const path = try std.fs.path.join(arena, &.{ cases_dir, name });
    const bytes = try std.json.Stringify.valueAlloc(arena, value, .{ .whitespace = .indent_2 });
    const content = try std.fmt.allocPrint(arena, "{s}\n", .{bytes});
    return writeFinal(ctx, resolved, path, content);
}

const CovAcc = struct {
    hit_lines: usize = 0,
    total_lines: usize = 0,
    hit_branches: usize = 0,
    total_branches: usize = 0,
    hit_functions: usize = 0,
    total_functions: usize = 0,
};

fn measureCoverage(
    ctx: *tool.Context,
    source_paths: []const []const u8,
    cover_dir: []const u8,
    warnings: *std.json.Value,
) !record.Coverage {
    var acc = CovAcc{};
    var dir = std.Io.Dir.cwd().openDir(ctx.io, cover_dir, .{ .iterate = true }) catch return coverageFallback(ctx, warnings);
    defer dir.close(ctx.io);
    var iterator = dir.iterate();
    while (iterator.next(ctx.io) catch null) |entry| {
        if (entry.kind != .file) continue;
        if (!std.mem.endsWith(u8, entry.name, ".cover")) continue;
        if (!coverMatchesSource(entry.name, source_paths)) continue;
        const full_path = try std.fs.path.join(ctx.arena, &.{ cover_dir, entry.name });
        const bytes = std.Io.Dir.cwd().readFileAlloc(ctx.io, full_path, ctx.arena, .limited(64 * 1024 * 1024)) catch continue;
        accumulateCover(&acc, bytes);
    }
    if (acc.total_lines == 0) return coverageFallback(ctx, warnings);
    return .{
        .lines = ratio(acc.hit_lines, acc.total_lines),
        .branches = ratio(acc.hit_branches, acc.total_branches),
        .functions = ratio(acc.hit_functions, acc.total_functions),
    };
}

fn coverageFallback(ctx: *tool.Context, warnings: *std.json.Value) record.Coverage {
    var warning = tool.object();
    tool.putString(&warning, ctx.arena, "code", "ZA_W_COVERAGE_UNAVAILABLE") catch {};
    tool.putString(&warning, ctx.arena, "message", "python trace produced no coverage files; coverage reported as zero") catch {};
    tool.append(warnings, warning) catch {};
    return .{};
}

fn ratio(hit: usize, total: usize) f64 {
    if (total == 0) return 0;
    return @as(f64, @floatFromInt(hit)) / @as(f64, @floatFromInt(total));
}

fn coverMatchesSource(entry_name: []const u8, source_paths: []const []const u8) bool {
    if (entry_name.len <= ".cover".len) return false;
    const stem = entry_name[0 .. entry_name.len - ".cover".len];
    for (source_paths) |source_path| {
        const base = std.fs.path.basename(source_path);
        const dot = std.mem.lastIndexOfScalar(u8, base, '.') orelse base.len;
        if (std.mem.eql(u8, stem, base[0..dot])) return true;
    }
    return false;
}

fn accumulateCover(acc: *CovAcc, bytes: []const u8) void {
    var lines = std.mem.splitScalar(u8, bytes, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trimEnd(u8, raw_line, "\r");
        var hit = false;
        var code: []const u8 = "";
        if (std.mem.startsWith(u8, line, ">>>>>> ")) {
            code = line[7..];
        } else {
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
            if (colon == 0 or colon > 9 or colon + 1 >= line.len or line[colon + 1] != ' ') continue;
            const digits = std.mem.trim(u8, line[0..colon], " ");
            if (digits.len == 0) continue;
            var all_digits = true;
            for (digits) |ch| {
                if (ch < '0' or ch > '9') {
                    all_digits = false;
                    break;
                }
                if (ch != '0') hit = true;
            }
            if (!all_digits) continue;
            code = line[colon + 2 ..];
        }
        const trimmed = std.mem.trim(u8, code, " \t");
        acc.total_lines += 1;
        if (hit) acc.hit_lines += 1;
        if (isBranchLine(trimmed)) {
            acc.total_branches += 1;
            if (hit) acc.hit_branches += 1;
        }
        if (isFunctionDefinition(trimmed)) {
            acc.total_functions += 1;
            if (hit) acc.hit_functions += 1;
        }
    }
}

fn isBranchLine(code: []const u8) bool {
    const prefixes = [_][]const u8{ "if ", "elif ", "for ", "while ", "except", "else:", "case " };
    for (prefixes) |prefix| {
        if (std.mem.startsWith(u8, code, prefix)) return true;
    }
    return false;
}

fn isFunctionDefinition(code: []const u8) bool {
    return std.mem.startsWith(u8, code, "def ") or std.mem.startsWith(u8, code, "async def ");
}

fn usageOutcome(
    ctx: *tool.Context,
    comptime format: []const u8,
    args: anytype,
) !tool.Outcome {
    const message = try std.fmt.allocPrint(ctx.arena, format, args);
    return tool.fail("ZA_E_USAGE", message, null);
}

fn usageOutcomeHint(
    message: []const u8,
    hint: []const u8,
) !tool.Outcome {
    return tool.fail("ZA_E_USAGE", message, hint);
}

fn generatorExhaustedOutcome(
    arena: std.mem.Allocator,
    count: u64,
    unit: []const u8,
    kind: @import("units.zig").FuzzKind,
) !tool.Outcome {
    return usageOutcomeHint(
        try std.fmt.allocPrint(
            arena,
            "cannot generate {d} unique cases for unit '{s}' (fuzz kind {s}): generator exhausted distinct values",
            .{ count, unit, @tagName(kind) },
        ),
        "reduce count or choose a unit with a larger input domain",
    );
}

fn harnessOutcome(ctx: *tool.Context, message: []const u8) !tool.Outcome {
    return tool.fail("ZA_E_INTERNAL", try ctx.arena.dupe(u8, message), null);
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
            .tool_count = 5,
        };
    }
};

test "record rejects non-object arguments" {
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

test "record rejects unknown arguments" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();

    var arguments: std.json.ObjectMap = .empty;
    try arguments.put(ctx.arena, "bogus", .{ .integer = 1 });
    const outcome = try run(&ctx, .{ .object = arguments });
    const failure = switch (outcome) {
        .fail => |failure| failure,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_USAGE", failure.code);
}

test "record returns ZA_E_NOT_FOUND for an unknown unit" {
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

test "record typed args validation rejects raw values" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const typed = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "[{\"t\":\"string\",\"v\":\"x\"},{\"t\":\"null\"},{\"t\":\"bytes\",\"b64\":\"AA==\"}]",
        .{ .allocate = .alloc_always },
    );
    try std.testing.expect(typed_value.validateArgs(typed, typed_value.default_limits));
    const raw = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "[{\"t\":\"string\",\"v\":\"x\"},\"raw\"]",
        .{ .allocate = .alloc_always },
    );
    try std.testing.expect(!typed_value.validateArgs(raw, typed_value.default_limits));
    const missing_v = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "[{\"t\":\"int\"}]",
        .{ .allocate = .alloc_always },
    );
    try std.testing.expect(!typed_value.validateArgs(missing_v, typed_value.default_limits));
}

fn writeRecordTestFile(io: std.Io, root: []const u8, rel: []const u8, content: []const u8) !void {
    const full = try std.fs.path.join(std.testing.allocator, &.{ root, rel });
    defer std.testing.allocator.free(full);
    if (std.fs.path.dirname(full)) |dir| try std.Io.Dir.cwd().createDirPath(io, dir);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = full, .data = content });
}

fn setupRecordWorkspace(arena: std.mem.Allocator, io: std.Io, tmp: *std.testing.TmpDir, name: []const u8) ![]const u8 {
    const root = try std.fs.path.join(arena, &.{ ".zig-cache/tmp", tmp.sub_path[0..], name });
    try std.Io.Dir.cwd().createDirPath(io, root);
    try writeRecordTestFile(io, root, "fixtures/slugify/cases/cases.jsonl", "{\"id\":1,\"fn\":\"slugify\",\"args\":[{\"t\":\"string\",\"v\":\"x\"}]}\n");
    try writeRecordTestFile(io, root, "fixtures/slugify/python/driver.py", "# driver\n");
    try writeRecordTestFile(io, root, "fixtures/slugify/python/slugify.py", "# slugify\n");
    return root;
}

test "primary identity normalizes missing fn and args like the runner" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const missing_args = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"fn\":\"ping\"}",
        .{ .allocate = .alloc_always },
    );
    const empty_args = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"fn\":\"ping\",\"args\":[]}",
        .{ .allocate = .alloc_always },
    );
    const id_a = try primaryIdentity(arena, "demo", missing_args, null);
    const id_b = try primaryIdentity(arena, "demo", empty_args, null);
    try std.testing.expectEqualStrings(id_a, id_b);

    var expected_identity = tool.object();
    try tool.putString(&expected_identity, arena, "unit", "demo");
    try tool.putString(&expected_identity, arena, "fn", "ping");
    try tool.put(&expected_identity, arena, "args", tool.array(arena));
    const expected = try case_identity.canonicalHash(arena, expected_identity);
    try std.testing.expectEqualStrings(id_a, expected);

    const missing_fn = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"args\":[]}",
        .{ .allocate = .alloc_always },
    );
    const id_c = try primaryIdentity(arena, "demo", missing_fn, "__missing__");
    var expected_missing = tool.object();
    try tool.putString(&expected_missing, arena, "unit", "demo");
    try tool.putString(&expected_missing, arena, "fn", "__missing__");
    try tool.put(&expected_missing, arena, "args", tool.array(arena));
    const expected_c = try case_identity.canonicalHash(arena, expected_missing);
    try std.testing.expectEqualStrings(id_c, expected_c);
}

test "record maps generator exhaustion to ZA_E_USAGE with a hint" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try std.fs.path.join(ctx.arena, &.{ ".zig-cache/tmp", tmp.sub_path[0..], "recordbool" });
    try std.Io.Dir.cwd().createDirPath(ctx.io, root);
    try writeRecordTestFile(ctx.io, root, "fixtures/echo/cases/cases.jsonl", "{\"id\":1,\"fn\":\"echo\",\"args\":[{\"t\":\"bool\",\"v\":true}]}\n");
    try writeRecordTestFile(ctx.io, root, "fixtures/echo/python/driver.py", "# driver\n");

    var args = tool.object();
    try tool.putString(&args, ctx.arena, "root", root);
    try tool.putString(&args, ctx.arena, "unit", "echo-bool");
    try tool.putInt(&args, ctx.arena, "count", 10000);
    try tool.putBool(&args, ctx.arena, "dry_run", true);
    const outcome = try run(&ctx, args);
    const failure = switch (outcome) {
        .fail => |f| f,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_USAGE", failure.code);
    try std.testing.expect(failure.hint != null);
    const cache_path = try std.fs.path.join(ctx.arena, &.{ root, ".zig-cache" });
    try std.testing.expectError(error.FileNotFound, std.Io.Dir.cwd().openFile(ctx.io, cache_path, .{}));
    const recorded_path = try std.fs.path.join(ctx.arena, &.{ root, "fixtures/echo/cases/cases.echo-bool.recorded.jsonl" });
    try std.testing.expectError(error.FileNotFound, std.Io.Dir.cwd().openFile(ctx.io, recorded_path, .{}));
}

test "record rejects symlinked inputs and invalid typed input lines" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try setupRecordWorkspace(ctx.arena, ctx.io, &tmp, "recordjail");
    const outside_rel = try std.fs.path.join(ctx.arena, &.{ ".zig-cache/tmp", tmp.sub_path[0..], "recordoutside" });
    try std.Io.Dir.cwd().createDirPath(ctx.io, outside_rel);
    const cwd = try std.process.currentPathAlloc(ctx.io, ctx.arena);
    const root_abs = try std.fs.path.resolveAlloc(ctx.arena, &.{ cwd, root });
    const outside_abs = try std.fs.path.resolveAlloc(ctx.arena, &.{ cwd, outside_rel });
    const outside_inputs = try std.fs.path.join(ctx.arena, &.{ outside_abs, "inputs.jsonl" });
    try std.Io.Dir.cwd().writeFile(ctx.io, .{ .sub_path = outside_inputs, .data = "{\"fn\":\"slugify\",\"args\":[]}\n" });
    const link_path = try std.fs.path.join(ctx.arena, &.{ root_abs, "inputs_link.jsonl" });
    std.Io.Dir.cwd().symLink(ctx.io, outside_inputs, link_path, .{}) catch return;

    var link_args = tool.object();
    try tool.putString(&link_args, ctx.arena, "root", root);
    try tool.putString(&link_args, ctx.arena, "unit", "slugify");
    try tool.putString(&link_args, ctx.arena, "inputs", "inputs_link.jsonl");
    try tool.putBool(&link_args, ctx.arena, "dry_run", true);
    const link_out = try run(&ctx, link_args);
    const link_failure = switch (link_out) {
        .fail => |f| f,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_USAGE", link_failure.code);

    var dir_args = tool.object();
    try tool.putString(&dir_args, ctx.arena, "root", root);
    try tool.putString(&dir_args, ctx.arena, "unit", "slugify");
    try tool.putString(&dir_args, ctx.arena, "inputs", "fixtures");
    try tool.putBool(&dir_args, ctx.arena, "dry_run", true);
    const dir_out = try run(&ctx, dir_args);
    const dir_failure = switch (dir_out) {
        .fail => |f| f,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_USAGE", dir_failure.code);
    try std.testing.expect(std.mem.indexOf(u8, dir_failure.message, cwd) == null);

    var missing_args = tool.object();
    try tool.putString(&missing_args, ctx.arena, "root", root);
    try tool.putString(&missing_args, ctx.arena, "unit", "slugify");
    try tool.putString(&missing_args, ctx.arena, "inputs", "missing.jsonl");
    try tool.putBool(&missing_args, ctx.arena, "dry_run", true);
    const missing_out = try run(&ctx, missing_args);
    const missing_failure = switch (missing_out) {
        .fail => |f| f,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_NOT_FOUND", missing_failure.code);
    try std.testing.expect(std.mem.indexOf(u8, missing_failure.message, "missing.jsonl") != null);
    try std.testing.expect(std.mem.indexOf(u8, missing_failure.message, cwd) == null);

    const abs_missing = try std.fs.path.join(ctx.arena, &.{ root_abs, "missing-abs.jsonl" });
    var abs_missing_args = tool.object();
    try tool.putString(&abs_missing_args, ctx.arena, "root", root_abs);
    try tool.putString(&abs_missing_args, ctx.arena, "unit", "slugify");
    try tool.putString(&abs_missing_args, ctx.arena, "inputs", abs_missing);
    try tool.putBool(&abs_missing_args, ctx.arena, "dry_run", true);
    const abs_missing_out = try run(&ctx, abs_missing_args);
    const abs_missing_failure = switch (abs_missing_out) {
        .fail => |f| f,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_NOT_FOUND", abs_missing_failure.code);
    try std.testing.expect(std.mem.indexOf(u8, abs_missing_failure.message, "missing-abs.jsonl") != null);
    try std.testing.expect(std.mem.indexOf(u8, abs_missing_failure.message, root_abs) == null);
    try std.testing.expect(std.mem.indexOf(u8, abs_missing_failure.message, cwd) == null);

    var outside_missing_args = tool.object();
    try tool.putString(&outside_missing_args, ctx.arena, "root", root_abs);
    try tool.putString(&outside_missing_args, ctx.arena, "unit", "slugify");
    try tool.putString(&outside_missing_args, ctx.arena, "inputs", "../outside-missing.jsonl");
    try tool.putBool(&outside_missing_args, ctx.arena, "dry_run", true);
    const outside_missing_out = try run(&ctx, outside_missing_args);
    const outside_missing_failure = switch (outside_missing_out) {
        .fail => |f| f,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_USAGE", outside_missing_failure.code);
    try std.testing.expect(std.mem.indexOf(u8, outside_missing_failure.message, root_abs) == null);
    try std.testing.expect(std.mem.indexOf(u8, outside_missing_failure.message, cwd) == null);

    const bad_error_cases = [_]struct { name: []const u8, content: []const u8 }{
        .{
            .name = "bad_error_missing_t.jsonl",
            .content = "{\"fn\":\"slugify\",\"args\":[],\"this\":{\"t\":\"error\",\"name\":\"E\",\"message\":\"m\",\"code\":null,\"fields\":{},\"cause\":{\"name\":\"C\",\"message\":\"cm\",\"code\":null,\"fields\":{}}}}\n",
        },
        .{
            .name = "bad_error_wrong_t.jsonl",
            .content = "{\"fn\":\"slugify\",\"args\":[],\"this\":{\"t\":\"error\",\"name\":\"E\",\"message\":\"m\",\"code\":null,\"fields\":{},\"cause\":{\"t\":\"string\",\"name\":\"C\",\"message\":\"cm\",\"code\":null,\"fields\":{}}}}\n",
        },
    };
    for (bad_error_cases) |bad_error| {
        try writeRecordTestFile(ctx.io, root, bad_error.name, bad_error.content);
        var bad_error_args = tool.object();
        try tool.putString(&bad_error_args, ctx.arena, "root", root);
        try tool.putString(&bad_error_args, ctx.arena, "unit", "slugify");
        try tool.putString(&bad_error_args, ctx.arena, "inputs", bad_error.name);
        try tool.putBool(&bad_error_args, ctx.arena, "dry_run", true);
        const bad_error_out = try run(&ctx, bad_error_args);
        const bad_error_failure = switch (bad_error_out) {
            .fail => |f| f,
            .ok => return error.TestUnexpectedResult,
        };
        try std.testing.expectEqualStrings("ZA_E_USAGE", bad_error_failure.code);
        try std.testing.expect(std.mem.indexOf(u8, bad_error_failure.message, "line 1") != null);
    }

    try writeRecordTestFile(ctx.io, root, "bad_this.jsonl", "{\"fn\":\"slugify\",\"args\":[],\"this\":{\"t\":\"int\",\"v\":\"01\"}}\n");
    var bad_this_args = tool.object();
    try tool.putString(&bad_this_args, ctx.arena, "root", root);
    try tool.putString(&bad_this_args, ctx.arena, "unit", "slugify");
    try tool.putString(&bad_this_args, ctx.arena, "inputs", "bad_this.jsonl");
    try tool.putBool(&bad_this_args, ctx.arena, "dry_run", true);
    const bad_this_out = try run(&ctx, bad_this_args);
    const bad_this_failure = switch (bad_this_out) {
        .fail => |f| f,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_USAGE", bad_this_failure.code);
    try std.testing.expect(std.mem.indexOf(u8, bad_this_failure.message, "line 1") != null);

    try writeRecordTestFile(ctx.io, root, "bad_setup.jsonl", "{\"fn\":\"slugify\",\"args\":[],\"setup\":{\"argv\":[1]}}\n");
    var bad_setup_args = tool.object();
    try tool.putString(&bad_setup_args, ctx.arena, "root", root);
    try tool.putString(&bad_setup_args, ctx.arena, "unit", "slugify");
    try tool.putString(&bad_setup_args, ctx.arena, "inputs", "bad_setup.jsonl");
    try tool.putBool(&bad_setup_args, ctx.arena, "dry_run", true);
    const bad_setup_out = try run(&ctx, bad_setup_args);
    const bad_setup_failure = switch (bad_setup_out) {
        .fail => |f| f,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_USAGE", bad_setup_failure.code);
    try std.testing.expect(std.mem.indexOf(u8, bad_setup_failure.message, "line 1") != null);

    var deep = std.array_list.Managed(u8).init(ctx.arena);
    try deep.appendSlice("{\"fn\":\"slugify\",\"args\":[],\"this\":");
    for (0..80) |_| try deep.appendSlice("{\"t\":\"array\",\"v\":[");
    try deep.appendSlice("{\"t\":\"null\"}");
    for (0..80) |_| try deep.appendSlice("]}");
    try deep.appendSlice("}\n");
    try writeRecordTestFile(ctx.io, root, "deep.jsonl", deep.items);
    var deep_args = tool.object();
    try tool.putString(&deep_args, ctx.arena, "root", root);
    try tool.putString(&deep_args, ctx.arena, "unit", "slugify");
    try tool.putString(&deep_args, ctx.arena, "inputs", "deep.jsonl");
    try tool.putBool(&deep_args, ctx.arena, "dry_run", true);
    const deep_out = try run(&ctx, deep_args);
    const deep_failure = switch (deep_out) {
        .fail => |f| f,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_USAGE", deep_failure.code);
    try std.testing.expect(std.mem.indexOf(u8, deep_failure.message, "line 1") != null);
}

test "record final write backs up an existing cases file" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root_rel = try setupRecordWorkspace(ctx.arena, ctx.io, &tmp, "recordbackup");
    const root = (try path_jail.canonicalRoot(ctx.arena, ctx.io, root_rel)).?;
    var resolved: @import("units.zig").Resolved = undefined;
    resolved.root = root;
    resolved.recorded_cases_path = try std.fs.path.join(ctx.arena, &.{ root, "fixtures/slugify/cases/cases.recorded.jsonl" });

    try std.testing.expect((try writeFinal(&ctx, &resolved, resolved.recorded_cases_path, "one\n")) == null);
    try std.testing.expect((try writeFinal(&ctx, &resolved, resolved.recorded_cases_path, "two\n")) == null);
    const target = try std.Io.Dir.cwd().readFileAlloc(ctx.io, resolved.recorded_cases_path, ctx.arena, .limited(1024));
    try std.testing.expectEqualStrings("two\n", target);
    const backup_path = try std.fs.path.join(ctx.arena, &.{ root, "fixtures/slugify/cases/cases.recorded.jsonl.bak" });
    const backup = try std.Io.Dir.cwd().readFileAlloc(ctx.io, backup_path, ctx.arena, .limited(1024));
    try std.testing.expectEqualStrings("one\n", backup);
}
