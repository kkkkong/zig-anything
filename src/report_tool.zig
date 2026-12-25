//! MCP `report` tool: render reviewable report artifacts from existing evidence.
//!
//! Scaffold scope: reads the unit's recorded cases and gate evidence, never
//! executes repository code, and writes deterministic `REPORT.md`, `card.svg`,
//! and (unless disabled) `EVIDENCE.json` under the requested output directory.

const std = @import("std");
const builtin = @import("builtin");
const tool = @import("tool.zig");
const unit_tool = @import("unit_tool.zig");
const evidence = @import("evidence.zig");
const path_jail = @import("path_jail.zig");
const runner_core = @import("runner_core");
const version = @import("version.zig");

const hash = runner_core.hash;

const allowed_args = [_][]const u8{ "root", "unit", "out", "min_ms", "include_evidence" };

const Args = struct {
    root: []const u8,
    unit: []const u8,
    out: ?[]const u8 = null,
    min_ms: u64 = 200,
    include_evidence: bool = true,
};

pub fn run(ctx: *tool.Context, args: std.json.Value) !tool.Outcome {
    if (args != .object) return usageOutcome(ctx, "arguments must be an object", .{});
    if (tool.unknownKey(args, &allowed_args)) |key| {
        return usageOutcome(ctx, "unknown argument '{s}'", .{key});
    }
    const parsed = parseArgs(args) catch |err| return switch (err) {
        error.MissingRoot => usageOutcome(ctx, "root is required", .{}),
        error.MissingUnit => usageOutcome(ctx, "unit is required", .{}),
        error.ExpectedString => usageOutcome(ctx, "root, unit, and out must be strings", .{}),
        error.ExpectedInteger => usageOutcome(ctx, "min_ms must be an integer", .{}),
        error.OutOfRange => usageOutcome(ctx, "min_ms must be between 0 and 600000", .{}),
        error.ExpectedBoolean => usageOutcome(ctx, "include_evidence must be a boolean", .{}),
    };
    if (parsed.root.len == 0) return usageOutcome(ctx, "root must not be empty", .{});
    if (parsed.unit.len == 0) return usageOutcome(ctx, "unit must not be empty", .{});
    if (parsed.out) |out| {
        if (out.len == 0) return usageOutcome(ctx, "out must not be empty", .{});
    }

    const resolution = try unit_tool.resolve(ctx, parsed.root, parsed.unit, .{
        .cases = .recorded,
        .original = false,
        .port = false,
    });
    const resolved = switch (resolution) {
        .ok => |value| value,
        .fail => |mapped| return .{ .fail = mapped },
    };

    const default_out = try std.fmt.allocPrint(ctx.arena, "zig/units/{s}/report", .{resolved.unit});
    const requested_out = parsed.out orelse default_out;
    const out_abs = try path_jail.lexicalAbsolute(ctx.arena, resolved.root, requested_out);
    if (!path_jail.pathWithin(resolved.root, out_abs)) {
        return usageOutcome(ctx, "out must stay inside the workspace root", .{});
    }
    const out_rel = path_jail.relativeToRoot(ctx.arena, resolved.root, out_abs) catch {
        return usageOutcome(ctx, "out must stay inside the workspace root", .{});
    };
    const report_rel = try evidence.joinRelative(ctx.arena, out_rel, "REPORT.md");
    const card_rel = try evidence.joinRelative(ctx.arena, out_rel, "card.svg");
    const evidence_rel = try evidence.joinRelative(ctx.arena, out_rel, "EVIDENCE.json");
    const report_abs = try std.fs.path.join(ctx.arena, &.{ out_abs, "REPORT.md" });
    const card_abs = try std.fs.path.join(ctx.arena, &.{ out_abs, "card.svg" });
    const evidence_abs = try std.fs.path.join(ctx.arena, &.{ out_abs, "EVIDENCE.json" });

    const recorded_path = path_jail.resolveInputFile(
        ctx.arena,
        ctx.io,
        resolved.root,
        resolved.recorded_cases_path,
    ) catch |err| switch (err) {
        error.PathOutsideRoot => return usageOutcome(ctx, "recorded cases path escapes the workspace root", .{}),
        error.PathNotFound, error.IsDirectory, error.NotRegularFile => return reportNotFound(ctx, resolved.unit),
        else => return ioOutcome(ctx, "cannot resolve recorded cases: {s}", .{@errorName(err)}),
    };
    const recorded_bytes = std.Io.Dir.cwd().readFileAlloc(
        ctx.io,
        recorded_path,
        ctx.arena,
        .limited(64 * 1024 * 1024),
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return reportNotFound(ctx, resolved.unit),
    };

    const evidence_bytes: ?[]u8 = path_jail.readFileIfExists(
        ctx.io,
        ctx.arena,
        resolved.root,
        resolved.evidence_path,
        16 * 1024 * 1024,
    ) catch |err| switch (err) {
        error.PathOutsideRoot => return usageOutcome(ctx, "gate evidence path escapes the workspace root", .{}),
        error.OutOfMemory => return error.OutOfMemory,
        else => null,
    };
    const raw_evidence_val: ?std.json.Value = if (evidence_bytes) |bytes| evidence.parseJson(ctx.arena, bytes) else null;
    const gate_doc: ?std.json.Value = if (raw_evidence_val) |raw| blk: {
        if (!evidence.validGateEvidence(raw, resolved.unit)) break :blk null;
        const sanitized = evidence.sanitizeGateEvidence(ctx.arena, raw) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidGate => break :blk null,
        };
        break :blk sanitized;
    } else null;
    const evidence_invalid = evidence_bytes != null and gate_doc == null;

    const current_source_hash = evidence.currentSourceHashWithin(ctx.arena, ctx.io, resolved.root, resolved.source_paths);
    const recorded_source_hash = try evidence.recordedSourceHash(ctx.arena, ctx.io, recorded_path);
    var stale = evidence.evidenceStale(gate_doc) or evidence_invalid;
    if (current_source_hash == null or recorded_source_hash == null) {
        stale = true;
    } else if (!std.mem.eql(u8, current_source_hash.?, recorded_source_hash.?)) {
        stale = true;
    }

    const proof_level: []const u8 = if (stale or gate_doc == null) "L0" else evidence.proofLevel(gate_doc);
    const replay: evidence.ReplayCounts = evidence.recordedReplayCounts(gate_doc) orelse .{
        .passed = @as(i64, 0),
        .total = @as(i64, @intCast(evidence.lineCount(recorded_bytes))),
    };
    const fuzz_passed = if (gate_doc) |doc| tool.getInt(doc, "fuzz_passed") orelse 0 else 0;
    const fuzz_failed = if (gate_doc) |doc| tool.getInt(doc, "fuzz_failed") orelse 0 else 0;
    const fuzz_sum: i128 = @as(i128, fuzz_passed) + @as(i128, fuzz_failed);
    const fuzz_generated: i64 = if (fuzz_sum < 0)
        0
    else if (fuzz_sum > std.math.maxInt(i64))
        std.math.maxInt(i64)
    else
        @intCast(fuzz_sum);

    const bench_info = benchFromEvidence(gate_doc);
    const binary_bytes: i64 = if (path_jail.fileSizeInside(ctx.io, ctx.arena, resolved.root, resolved.port_argv[0])) |size|
        @intCast(@min(size, std.math.maxInt(i64)))
    else
        0;

    const cases_hash = hash.bytesSha256(ctx.arena, recorded_bytes) catch "";
    const evidence_hash: ?[]const u8 = if (evidence_bytes) |bytes| try hash.bytesSha256(ctx.arena, bytes) else null;
    const port_hash: ?[]const u8 = if (gate_doc) |doc| tool.getString(doc, "port_hash") else null;
    const source_hash_text = current_source_hash orelse recorded_source_hash orelse "";
    const gate_passed = evidence.evidencePassed(gate_doc);
    const gate_text: []const u8 = if (evidence_bytes == null) "missing" else if (gate_doc == null) "invalid" else if (gate_passed == true) "pass" else "fail";

    // Data returned in the envelope.
    var cases_obj = tool.object();
    try tool.putInt(&cases_obj, ctx.arena, "passed", replay.passed);
    try tool.putInt(&cases_obj, ctx.arena, "total", replay.total);

    var fuzz_obj = tool.object();
    try tool.putInt(&fuzz_obj, ctx.arena, "generated", fuzz_generated);
    try tool.putInt(&fuzz_obj, ctx.arena, "mismatches", fuzz_failed);

    var bench_obj = tool.object();
    if (bench_info.per_call) |value| {
        try tool.put(&bench_obj, ctx.arena, "per_call", .{ .float = value });
    } else {
        try tool.put(&bench_obj, ctx.arena, "per_call", .null);
    }
    if (bench_info.batch) |value| {
        try tool.put(&bench_obj, ctx.arena, "batch", .{ .float = value });
    } else {
        try tool.put(&bench_obj, ctx.arena, "batch", .null);
    }
    try tool.putString(&bench_obj, ctx.arena, "verdict", bench_info.verdict);

    var binary_obj = tool.object();
    try tool.putInt(&binary_obj, ctx.arena, "bytes", binary_bytes);
    try tool.putBool(&binary_obj, ctx.arena, "static", false);

    var data = tool.object();
    try tool.putString(&data, ctx.arena, "unit", resolved.unit);
    try tool.putString(&data, ctx.arena, "report", report_rel);
    try tool.putString(&data, ctx.arena, "card", card_rel);
    if (parsed.include_evidence) {
        try tool.putString(&data, ctx.arena, "evidence", evidence_rel);
    } else {
        try tool.put(&data, ctx.arena, "evidence", .null);
    }
    try tool.putString(&data, ctx.arena, "proof_level", proof_level);
    try tool.put(&data, ctx.arena, "cases", cases_obj);
    try tool.put(&data, ctx.arena, "fuzz", fuzz_obj);
    try tool.put(&data, ctx.arena, "bench", bench_obj);
    try tool.put(&data, ctx.arena, "binary", binary_obj);

    // Markdown report.
    var report_out = std.Io.Writer.Allocating.init(ctx.arena);
    errdefer report_out.deinit();
    const rw = &report_out.writer;
    try rw.print("# Report: {s}\n\n", .{resolved.unit});
    try rw.print("- Proof level: **{s}**\n", .{proof_level});
    try rw.print("- Gate: {s}\n", .{gate_text});
    try rw.print("- Stale: {s}\n", .{if (stale) "yes" else "no"});
    try rw.print("- Cases: {d}/{d} passed\n", .{ replay.passed, replay.total });
    try rw.print("- Fuzz: {d} generated, {d} mismatch(es)\n", .{ fuzz_generated, fuzz_failed });
    if (bench_info.per_call) |per_call| {
        try rw.print("- Bench: per_call={d:.6} ms, batch={d:.6} ms, verdict=", .{
            per_call,
            bench_info.batch orelse per_call,
        });
        try writeMarkdownInline(rw, bench_info.verdict);
        try rw.writeByte('\n');
    } else {
        try rw.writeAll("- Bench: verdict=");
        try writeMarkdownInline(rw, bench_info.verdict);
        try rw.writeAll(" (no bench timing evidence)\n");
    }
    try rw.print("- Binary: {d} bytes (static link not verified)\n\n", .{binary_bytes});

    try rw.writeAll("## Evidence\n\n");
    if (gate_doc) |doc| {
        const checks = tool.get(doc, "checks");
        if (checks) |list| {
            if (list == .array) {
                try rw.writeAll("| Check | Status |\n|---|---|\n");
                for (list.array.items) |check| {
                    const id = tool.getString(check, "id") orelse "?";
                    const status = tool.getString(check, "status") orelse "?";
                    try rw.writeAll("| ");
                    try writeMarkdownCell(rw, id);
                    try rw.writeAll(" | ");
                    try writeMarkdownCell(rw, status);
                    try rw.writeAll(" |\n");
                }
                try rw.writeByte('\n');
            }
        }
    } else {
        try rw.writeAll("Gate evidence is missing or invalid; proof level is limited to L0.\n\n");
    }

    try rw.writeAll("## Hashes\n\n");
    try rw.writeAll("- `source_hash`: `");
    try writeMarkdownInline(rw, source_hash_text);
    try rw.writeAll("`\n- `cases_hash`: `");
    try writeMarkdownInline(rw, cases_hash);
    try rw.writeAll("`\n");
    if (port_hash) |value| {
        try rw.writeAll("- `port_hash`: `");
        try writeMarkdownInline(rw, value);
        try rw.writeAll("`\n");
    }
    if (evidence_hash) |value| {
        try rw.writeAll("- `evidence_hash`: `");
        try writeMarkdownInline(rw, value);
        try rw.writeAll("`\n");
    }
    try rw.writeAll("\n## Environment\n\n");
    try rw.print("- Platform: {s} {s}\n", .{ @tagName(builtin.os.tag), @tagName(builtin.cpu.arch) });
    try rw.print("- Generator: {s} {s} (Zig {s})\n\n", .{ version.server_name, version.version, version.zig_version });

    try rw.writeAll("## Commands\n\n");
    try rw.writeAll("- `tools/call gate {root, unit}` produced the gate evidence consumed here\n");
    try rw.writeAll("- `tools/call report {root, unit, out}` rendered this bundle\n");
    try rw.writeAll("- This scaffold report reads existing evidence and does not re-run build, replay, fuzz, or bench.\n\n");

    try rw.writeAll("## Limitations\n\n");
    try rw.writeAll("- Proof level is derived from existing gate evidence; stale source hashes downgrade it to L0.\n");
    try rw.writeAll("- Bench timings are `null` with verdict `not_run` unless bench numbers exist in gate evidence.\n");
    try rw.writeAll("- The binary `static` flag is reported as `false` because static linkage is not verified here.\n");
    try rw.writeAll("- Empirical differential evidence is not a formal equivalence proof.\n");
    const report_bytes = try report_out.toOwnedSlice();

    const card_bytes = try renderCard(ctx.arena, resolved.unit, proof_level, gate_text, replay.passed, replay.total, fuzz_generated, fuzz_failed, stale);

    path_jail.writeFile(ctx.io, ctx.arena, resolved.root, report_abs, report_bytes, .{}) catch |err| switch (err) {
        error.PathOutsideRoot, error.SymlinkNotAllowed => return usageOutcome(ctx, "report output path escapes or links outside the workspace root", .{}),
        else => return ioOutcome(ctx, "cannot write '{s}': {s}", .{ report_rel, @errorName(err) }),
    };
    path_jail.writeFile(ctx.io, ctx.arena, resolved.root, card_abs, card_bytes, .{}) catch |err| switch (err) {
        error.PathOutsideRoot, error.SymlinkNotAllowed => return usageOutcome(ctx, "report output path escapes or links outside the workspace root", .{}),
        else => return ioOutcome(ctx, "cannot write '{s}': {s}", .{ card_rel, @errorName(err) }),
    };

    if (parsed.include_evidence) {
        const bundle = try renderEvidenceBundle(
            ctx.arena,
            resolved.unit,
            proof_level,
            stale,
            replay.passed,
            replay.total,
            fuzz_generated,
            fuzz_failed,
            bench_info,
            binary_bytes,
            source_hash_text,
            cases_hash,
            port_hash,
            evidence_hash,
            gate_doc,
            parsed.min_ms,
        );
        path_jail.writeFile(ctx.io, ctx.arena, resolved.root, evidence_abs, bundle, .{}) catch |err| switch (err) {
            error.PathOutsideRoot, error.SymlinkNotAllowed => return usageOutcome(ctx, "report output path escapes or links outside the workspace root", .{}),
            else => return ioOutcome(ctx, "cannot write '{s}': {s}", .{ evidence_rel, @errorName(err) }),
        };
    }

    const summary = try std.fmt.allocPrint(
        ctx.arena,
        "report: {s} {s} -> {s}",
        .{ resolved.unit, proof_level, report_rel },
    );
    return .{ .ok = .{ .summary = summary, .data = data } };
}

const BenchInfo = struct {
    per_call: ?f64 = null,
    batch: ?f64 = null,
    verdict: []const u8 = "not_run",
};

fn benchFromEvidence(evidence_val: ?std.json.Value) BenchInfo {
    const check = evidence.findCheck(evidence_val, "bench") orelse return .{};
    const details = tool.get(check, "details") orelse return .{};
    var info = BenchInfo{};
    if (tool.get(details, "per_call")) |value| {
        info.per_call = numberValue(value);
    }
    if (tool.get(details, "batch")) |value| {
        info.batch = numberValue(value);
    }
    if (tool.getString(details, "verdict")) |verdict| info.verdict = verdict;
    return info;
}

fn numberValue(value: std.json.Value) ?f64 {
    return switch (value) {
        .float => |f| f,
        .integer => |i| @floatFromInt(i),
        else => null,
    };
}

fn writeMarkdownCell(writer: *std.Io.Writer, text: []const u8) !void {
    for (text) |ch| {
        switch (ch) {
            '|' => try writer.writeAll("\\|"),
            '\r', '\n' => try writer.writeByte(' '),
            else => if (ch < 0x20) try writer.writeByte(' ') else try writer.writeByte(ch),
        }
    }
}

fn writeMarkdownInline(writer: *std.Io.Writer, text: []const u8) !void {
    for (text) |ch| {
        switch (ch) {
            '\r', '\n', '`' => try writer.writeByte(' '),
            else => if (ch < 0x20) try writer.writeByte(' ') else try writer.writeByte(ch),
        }
    }
}

fn renderCard(
    arena: std.mem.Allocator,
    unit: []const u8,
    proof_level: []const u8,
    gate_text: []const u8,
    passed: i64,
    total: i64,
    fuzz_generated: i64,
    fuzz_failed: i64,
    stale: bool,
) ![]const u8 {
    var out = std.Io.Writer.Allocating.init(arena);
    errdefer out.deinit();
    const w = &out.writer;
    try w.writeAll("<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"640\" height=\"360\" viewBox=\"0 0 640 360\">\n");
    try w.writeAll("  <rect width=\"640\" height=\"360\" fill=\"#101418\"/>\n");
    try w.writeAll("  <rect x=\"20\" y=\"20\" width=\"600\" height=\"320\" rx=\"18\" fill=\"#182028\" stroke=\"#3a4a5a\" stroke-width=\"2\"/>\n");
    try w.writeAll("  <text x=\"48\" y=\"78\" fill=\"#8fa3b8\" font-family=\"Segoe UI, sans-serif\" font-size=\"18\">zig-anything report card</text>\n");
    try w.writeAll("  <text x=\"48\" y=\"132\" fill=\"#f4f7fa\" font-family=\"Segoe UI, sans-serif\" font-size=\"44\" font-weight=\"700\">");
    try appendXmlEscaped(w, unit);
    try w.writeAll("</text>\n");
    try w.print("  <text x=\"48\" y=\"184\" fill=\"#8fd3a8\" font-family=\"Segoe UI, sans-serif\" font-size=\"28\" font-weight=\"600\">Proof {s} · Gate {s}{s}</text>\n", .{
        proof_level,
        gate_text,
        if (stale) " · STALE" else "",
    });
    try w.print("  <text x=\"48\" y=\"232\" fill=\"#d7e0ea\" font-family=\"Segoe UI, sans-serif\" font-size=\"22\">Cases passed: {d} / {d}</text>\n", .{ passed, total });
    try w.print("  <text x=\"48\" y=\"270\" fill=\"#d7e0ea\" font-family=\"Segoe UI, sans-serif\" font-size=\"22\">Fuzz: {d} generated · {d} mismatch</text>\n", .{ fuzz_generated, fuzz_failed });
    try w.writeAll("  <text x=\"48\" y=\"312\" fill=\"#7e90a3\" font-family=\"Segoe UI, sans-serif\" font-size=\"16\">Rendered from existing gate evidence and recorded cases.</text>\n");
    try w.writeAll("</svg>\n");
    return out.toOwnedSlice();
}

fn appendXmlEscaped(writer: *std.Io.Writer, text: []const u8) !void {
    for (text) |ch| {
        switch (ch) {
            '&' => try writer.writeAll("&amp;"),
            '<' => try writer.writeAll("&lt;"),
            '>' => try writer.writeAll("&gt;"),
            '"' => try writer.writeAll("&quot;"),
            '\'' => try writer.writeAll("&apos;"),
            else => try writer.writeByte(ch),
        }
    }
}

fn renderEvidenceBundle(
    arena: std.mem.Allocator,
    unit: []const u8,
    proof_level: []const u8,
    stale: bool,
    passed: i64,
    total: i64,
    fuzz_generated: i64,
    fuzz_failed: i64,
    bench: BenchInfo,
    binary_bytes: i64,
    source_hash: []const u8,
    cases_hash: []const u8,
    port_hash: ?[]const u8,
    evidence_hash: ?[]const u8,
    evidence_val: ?std.json.Value,
    min_ms: u64,
) ![]const u8 {
    var cases_obj = tool.object();
    try tool.putInt(&cases_obj, arena, "passed", passed);
    try tool.putInt(&cases_obj, arena, "total", total);

    var fuzz_obj = tool.object();
    try tool.putInt(&fuzz_obj, arena, "generated", fuzz_generated);
    try tool.putInt(&fuzz_obj, arena, "mismatches", fuzz_failed);

    var bench_obj = tool.object();
    if (bench.per_call) |value| try tool.put(&bench_obj, arena, "per_call", .{ .float = value }) else try tool.put(&bench_obj, arena, "per_call", .null);
    if (bench.batch) |value| try tool.put(&bench_obj, arena, "batch", .{ .float = value }) else try tool.put(&bench_obj, arena, "batch", .null);
    try tool.putString(&bench_obj, arena, "verdict", bench.verdict);

    var binary_obj = tool.object();
    try tool.putInt(&binary_obj, arena, "bytes", binary_bytes);
    try tool.putBool(&binary_obj, arena, "static", false);

    var hashes_obj = tool.object();
    try tool.putString(&hashes_obj, arena, "source_hash", source_hash);
    try tool.putString(&hashes_obj, arena, "cases_hash", cases_hash);
    if (port_hash) |value| try tool.putString(&hashes_obj, arena, "port_hash", value) else try tool.put(&hashes_obj, arena, "port_hash", .null);
    if (evidence_hash) |value| try tool.putString(&hashes_obj, arena, "evidence_hash", value) else try tool.put(&hashes_obj, arena, "evidence_hash", .null);

    var bundle = tool.object();
    try tool.putInt(&bundle, arena, "v", 1);
    try tool.putString(&bundle, arena, "tool", "report");
    try tool.putString(&bundle, arena, "unit", unit);
    try tool.putString(&bundle, arena, "proof_level", proof_level);
    try tool.putString(&bundle, arena, "evidence_source", "existing gate evidence and recorded cases");
    try tool.putBool(&bundle, arena, "stale", stale);
    try tool.putInt(&bundle, arena, "min_ms", @intCast(min_ms));
    try tool.put(&bundle, arena, "cases", cases_obj);
    try tool.put(&bundle, arena, "fuzz", fuzz_obj);
    try tool.put(&bundle, arena, "bench", bench_obj);
    try tool.put(&bundle, arena, "binary", binary_obj);
    try tool.put(&bundle, arena, "hashes", hashes_obj);
    if (evidence_val) |doc| {
        try tool.put(&bundle, arena, "gate", doc);
    } else {
        try tool.put(&bundle, arena, "gate", .null);
    }
    try tool.put(&bundle, arena, "limitations", tool.array(arena));
    const bytes = try std.json.Stringify.valueAlloc(arena, bundle, .{ .whitespace = .indent_2 });
    return std.fmt.allocPrint(arena, "{s}\n", .{bytes});
}

fn parseArgs(args: std.json.Value) (tool.ArgumentError || error{ MissingRoot, MissingUnit, ExpectedBoolean })!Args {
    const root_value = tool.get(args, "root") orelse return error.MissingRoot;
    if (root_value != .string) return error.ExpectedString;
    const unit_value = tool.get(args, "unit") orelse return error.MissingUnit;
    if (unit_value != .string) return error.ExpectedString;
    const out = try tool.strictString(args, "out");
    const min_ms = (try tool.strictUint(args, "min_ms", 0, 600_000)) orelse 200;
    var include_evidence = true;
    if (tool.get(args, "include_evidence")) |value| {
        include_evidence = switch (value) {
            .bool => |flag| flag,
            else => return error.ExpectedBoolean,
        };
    }
    return .{
        .root = root_value.string,
        .unit = unit_value.string,
        .out = out,
        .min_ms = min_ms,
        .include_evidence = include_evidence,
    };
}

fn usageOutcome(ctx: *tool.Context, comptime format: []const u8, args: anytype) !tool.Outcome {
    return tool.fail("ZA_E_USAGE", try std.fmt.allocPrint(ctx.arena, format, args), null);
}

fn reportNotFound(ctx: *tool.Context, unit: []const u8) !tool.Outcome {
    return tool.fail(
        "ZA_E_NOT_FOUND",
        try std.fmt.allocPrint(ctx.arena, "recorded cases not found for unit '{s}'", .{unit}),
        "run record before report",
    );
}

fn ioOutcome(ctx: *tool.Context, comptime format: []const u8, args: anytype) !tool.Outcome {
    return tool.fail("ZA_E_IO", try std.fmt.allocPrint(ctx.arena, format, args), null);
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
            .tool_count = 12,
        };
    }
};

fn writeTestFile(io: std.Io, root: []const u8, rel: []const u8, content: []const u8) !void {
    const full = try std.fs.path.join(std.testing.allocator, &.{ root, rel });
    defer std.testing.allocator.free(full);
    if (std.fs.path.dirname(full)) |dir| try std.Io.Dir.cwd().createDirPath(io, dir);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = full, .data = content });
}

fn setupReportWorkspace(arena: std.mem.Allocator, io: std.Io, tmp: *std.testing.TmpDir, name: []const u8) ![]const u8 {
    const root = try std.fs.path.join(arena, &.{ ".zig-cache/tmp", tmp.sub_path[0..], name });
    try std.Io.Dir.cwd().createDirPath(io, root);
    try writeTestFile(io, root, "fixtures/slugify/python/driver.py", "# driver\n");
    try writeTestFile(io, root, "fixtures/slugify/python/slugify.py", "# slugify\n");
    const source_paths = [_][]const u8{
        try std.fs.path.join(arena, &.{ root, "fixtures/slugify/python/driver.py" }),
        try std.fs.path.join(arena, &.{ root, "fixtures/slugify/python/slugify.py" }),
    };
    const source_hash = (evidence.currentSourceHash(arena, io, &source_paths)).?;
    const recorded = try std.fmt.allocPrint(
        arena,
        "{{\"v\":1,\"id\":\"sha256:{s}\",\"unit\":\"slugify\",\"fn\":\"slugify\",\"args\":[],\"expect\":{{\"ok\":{{\"t\":\"null\"}}}},\"meta\":{{\"lang\":\"python\",\"runtime\":\"CPython\",\"source_hash\":\"{s}\",\"provenance\":\"input\"}}}}\n",
        .{ "0000000000000000000000000000000000000000000000000000000000000000", source_hash },
    );
    try writeTestFile(io, root, "fixtures/slugify/cases/cases.recorded.jsonl", recorded);
    const evidence_json =
        \\{"v":1,"tool":"gate","unit":"slugify","passed":true,"checks":[{"id":"replay","status":"pass","details":{"passed":21,"total":21}},{"id":"bench","status":"skip","details":{"reason":"informational"}}],"cases_hash":"sha256:670d2a20674d99cbc986d0a0154066f4b7f460652f934f4ae6498f39aa48fa5b","fuzz_cases_hash":null,"fuzz_passed":7,"fuzz_failed":0,"port_hash":"sha256:b2b948749c12fd2f27e3a093c517757f8f1e616baa1e4adf235224ee5ba7f9c8","stale":false}
        \\
    ;
    try writeTestFile(io, root, "fixtures/slugify/evidence/gate.json", evidence_json);
    const port_rel = if (builtin.os.tag == .windows)
        "fixtures/slugify/zig/zig-out/bin/slugify-port.exe"
    else
        "fixtures/slugify/zig/zig-out/bin/slugify-port";
    try writeTestFile(io, root, port_rel, "binary-bytes");
    return root;
}

test "report renders deterministic report, card and evidence bundle" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try setupReportWorkspace(ctx.arena, ctx.io, &tmp, "report");

    var args = tool.object();
    try tool.putString(&args, ctx.arena, "root", root);
    try tool.putString(&args, ctx.arena, "unit", "slugify");
    try tool.putString(&args, ctx.arena, "out", "out/report");
    const outcome = try run(&ctx, args);
    const data = switch (outcome) {
        .ok => |ok| ok.data,
        .fail => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("slugify", tool.getString(data, "unit").?);
    try std.testing.expectEqualStrings("L5", tool.getString(data, "proof_level").?);
    try std.testing.expectEqualStrings("out/report/REPORT.md", tool.getString(data, "report").?);
    try std.testing.expectEqualStrings("out/report/card.svg", tool.getString(data, "card").?);
    try std.testing.expectEqualStrings("out/report/EVIDENCE.json", tool.getString(data, "evidence").?);
    const cases = tool.get(data, "cases").?;
    try std.testing.expectEqual(@as(i64, 21), tool.getInt(cases, "passed").?);
    try std.testing.expectEqual(@as(i64, 21), tool.getInt(cases, "total").?);
    const fuzz = tool.get(data, "fuzz").?;
    try std.testing.expectEqual(@as(i64, 7), tool.getInt(fuzz, "generated").?);
    try std.testing.expectEqual(@as(i64, 0), tool.getInt(fuzz, "mismatches").?);
    try std.testing.expectEqualStrings("not_run", tool.getString(tool.get(data, "bench").?, "verdict").?);
    try std.testing.expectEqual(@as(i64, 12), tool.getInt(tool.get(data, "binary").?, "bytes").?);
    try std.testing.expectEqual(false, tool.getBool(tool.get(data, "binary").?, "static").?);

    const report_path = try std.fs.path.join(ctx.arena, &.{ root, "out/report/REPORT.md" });
    const card_path = try std.fs.path.join(ctx.arena, &.{ root, "out/report/card.svg" });
    const bundle_path = try std.fs.path.join(ctx.arena, &.{ root, "out/report/EVIDENCE.json" });
    const report_first = try std.Io.Dir.cwd().readFileAlloc(ctx.io, report_path, ctx.arena, .limited(64 * 1024));
    const card_first = try std.Io.Dir.cwd().readFileAlloc(ctx.io, card_path, ctx.arena, .limited(64 * 1024));
    const bundle_first = try std.Io.Dir.cwd().readFileAlloc(ctx.io, bundle_path, ctx.arena, .limited(256 * 1024));
    try std.testing.expect(std.mem.indexOf(u8, report_first, "# Report: slugify") != null);
    try std.testing.expect(std.mem.indexOf(u8, report_first, "Proof level: **L5**") != null);
    try std.testing.expect(std.mem.indexOf(u8, card_first, "<svg") != null);
    try std.testing.expect(std.mem.indexOf(u8, card_first, "Proof L5") != null);
    const parsed_bundle = evidence.parseJson(ctx.arena, bundle_first).?;
    try std.testing.expectEqualStrings("report", tool.getString(parsed_bundle, "tool").?);
    try std.testing.expectEqualStrings("slugify", tool.getString(parsed_bundle, "unit").?);

    const second = try run(&ctx, args);
    switch (second) {
        .ok => {},
        .fail => return error.TestUnexpectedResult,
    }
    const report_second = try std.Io.Dir.cwd().readFileAlloc(ctx.io, report_path, ctx.arena, .limited(64 * 1024));
    const card_second = try std.Io.Dir.cwd().readFileAlloc(ctx.io, card_path, ctx.arena, .limited(64 * 1024));
    const bundle_second = try std.Io.Dir.cwd().readFileAlloc(ctx.io, bundle_path, ctx.arena, .limited(256 * 1024));
    try std.testing.expectEqualStrings(report_first, report_second);
    try std.testing.expectEqualStrings(card_first, card_second);
    try std.testing.expectEqualStrings(bundle_first, bundle_second);
}

test "report handles include_evidence false, stale sources and bad output paths" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try setupReportWorkspace(ctx.arena, ctx.io, &tmp, "reportopts");

    var no_ev = tool.object();
    try tool.putString(&no_ev, ctx.arena, "root", root);
    try tool.putString(&no_ev, ctx.arena, "unit", "slugify");
    try tool.putString(&no_ev, ctx.arena, "out", "out/noev");
    try tool.putBool(&no_ev, ctx.arena, "include_evidence", false);
    const no_ev_out = try run(&ctx, no_ev);
    const no_ev_data = switch (no_ev_out) {
        .ok => |ok| ok.data,
        .fail => return error.TestUnexpectedResult,
    };
    try std.testing.expect(tool.get(no_ev_data, "evidence").? == .null);
    const no_ev_bundle = try std.fs.path.join(ctx.arena, &.{ root, "out/noev/EVIDENCE.json" });
    try std.testing.expect(!evidence.fileExists(ctx.io, no_ev_bundle));

    try writeTestFile(ctx.io, root, "fixtures/slugify/python/driver.py", "# changed driver\n");
    var stale_args = tool.object();
    try tool.putString(&stale_args, ctx.arena, "root", root);
    try tool.putString(&stale_args, ctx.arena, "unit", "slugify");
    try tool.putString(&stale_args, ctx.arena, "out", "out/stale");
    const stale_out = try run(&ctx, stale_args);
    const stale_data = switch (stale_out) {
        .ok => |ok| ok.data,
        .fail => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("L0", tool.getString(stale_data, "proof_level").?);

    var escape = tool.object();
    try tool.putString(&escape, ctx.arena, "root", root);
    try tool.putString(&escape, ctx.arena, "unit", "slugify");
    try tool.putString(&escape, ctx.arena, "out", "../outside");
    const escape_out = try run(&ctx, escape);
    const escape_failure = switch (escape_out) {
        .fail => |f| f,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_USAGE", escape_failure.code);

    var missing_unit = tool.object();
    try tool.putString(&missing_unit, ctx.arena, "root", root);
    try tool.putString(&missing_unit, ctx.arena, "unit", "missing");
    const missing_out = try run(&ctx, missing_unit);
    const missing_failure = switch (missing_out) {
        .fail => |f| f,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_NOT_FOUND", missing_failure.code);
}

test "report downgrades to L0 and stale when source or recorded hash is missing or malformed" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try setupReportWorkspace(ctx.arena, ctx.io, &tmp, "reporthash");

    const recorded_path = try std.fs.path.join(ctx.arena, &.{ root, "fixtures/slugify/cases/cases.recorded.jsonl" });
    const malformed = "{\"v\":1,\"id\":\"sha256:0000000000000000000000000000000000000000000000000000000000000000\",\"unit\":\"slugify\",\"fn\":\"slugify\",\"args\":[],\"expect\":{\"ok\":{\"t\":\"null\"}},\"meta\":{\"lang\":\"python\",\"runtime\":\"CPython\",\"source_hash\":null,\"provenance\":\"input\"}}\n";
    try std.Io.Dir.cwd().writeFile(ctx.io, .{ .sub_path = recorded_path, .data = malformed });
    var args = tool.object();
    try tool.putString(&args, ctx.arena, "root", root);
    try tool.putString(&args, ctx.arena, "unit", "slugify");
    try tool.putString(&args, ctx.arena, "out", "out/nullhash");
    const outcome = try run(&ctx, args);
    const data = switch (outcome) {
        .ok => |ok| ok.data,
        .fail => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("L0", tool.getString(data, "proof_level").?);
    const bundle_path = try std.fs.path.join(ctx.arena, &.{ root, "out/nullhash/EVIDENCE.json" });
    const bundle_bytes = try std.Io.Dir.cwd().readFileAlloc(ctx.io, bundle_path, ctx.arena, .limited(256 * 1024));
    const bundle = evidence.parseJson(ctx.arena, bundle_bytes).?;
    try std.testing.expectEqual(true, tool.getBool(bundle, "stale").?);
    try std.testing.expectEqualStrings("L0", tool.getString(bundle, "proof_level").?);

    const root2 = try setupReportWorkspace(ctx.arena, ctx.io, &tmp, "reporthash2");
    try std.Io.Dir.cwd().deleteFile(ctx.io, try std.fs.path.join(ctx.arena, &.{ root2, "fixtures/slugify/python/driver.py" }));
    var args2 = tool.object();
    try tool.putString(&args2, ctx.arena, "root", root2);
    try tool.putString(&args2, ctx.arena, "unit", "slugify");
    try tool.putString(&args2, ctx.arena, "out", "out/missingsource");
    const outcome2 = try run(&ctx, args2);
    const data2 = switch (outcome2) {
        .ok => |ok| ok.data,
        .fail => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("L0", tool.getString(data2, "proof_level").?);
}

test "report sanitizes gate evidence and escapes markdown table cells" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try setupReportWorkspace(ctx.arena, ctx.io, &tmp, "reportescape");

    const weird_gate =
        \\{"v":1,"tool":"gate","unit":"slugify","passed":true,"checks":[{"id":"a|b\nc","status":"pass","details":{"passed":21,"total":21}}],"cases_hash":null,"fuzz_cases_hash":null,"fuzz_passed":0,"fuzz_failed":0,"port_hash":null,"stale":false}
        \\
    ;
    try writeTestFile(ctx.io, root, "fixtures/slugify/evidence/gate.json", weird_gate);
    var args = tool.object();
    try tool.putString(&args, ctx.arena, "root", root);
    try tool.putString(&args, ctx.arena, "unit", "slugify");
    try tool.putString(&args, ctx.arena, "out", "out/weird");
    const outcome = try run(&ctx, args);
    const data = switch (outcome) {
        .ok => |ok| ok.data,
        .fail => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("L5", tool.getString(data, "proof_level").?);
    const report_bytes = try std.Io.Dir.cwd().readFileAlloc(
        ctx.io,
        try std.fs.path.join(ctx.arena, &.{ root, "out/weird/REPORT.md" }),
        ctx.arena,
        .limited(64 * 1024),
    );
    try std.testing.expect(std.mem.indexOf(u8, report_bytes, "| a\\|b c | pass |") != null);

    const extra_gate =
        \\{"v":1,"tool":"gate","unit":"slugify","passed":true,"checks":[],"cases_hash":null,"fuzz_cases_hash":null,"fuzz_passed":0,"fuzz_failed":0,"port_hash":null,"stale":false,"extra":"raw-secret"}
        \\
    ;
    try writeTestFile(ctx.io, root, "fixtures/slugify/evidence/gate.json", extra_gate);
    var args2 = tool.object();
    try tool.putString(&args2, ctx.arena, "root", root);
    try tool.putString(&args2, ctx.arena, "unit", "slugify");
    try tool.putString(&args2, ctx.arena, "out", "out/invalid");
    const outcome2 = try run(&ctx, args2);
    const data2 = switch (outcome2) {
        .ok => |ok| ok.data,
        .fail => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("L0", tool.getString(data2, "proof_level").?);
    const bundle_bytes = try std.Io.Dir.cwd().readFileAlloc(
        ctx.io,
        try std.fs.path.join(ctx.arena, &.{ root, "out/invalid/EVIDENCE.json" }),
        ctx.arena,
        .limited(256 * 1024),
    );
    const bundle = evidence.parseJson(ctx.arena, bundle_bytes).?;
    try std.testing.expect(tool.get(bundle, "gate").? == .null);
    try std.testing.expectEqual(true, tool.getBool(bundle, "stale").?);
    try std.testing.expect(std.mem.indexOf(u8, bundle_bytes, "raw-secret") == null);
}

test "report rejects symlinked output and input paths outside root" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try setupReportWorkspace(ctx.arena, ctx.io, &tmp, "reportjail");
    const outside_rel = try std.fs.path.join(ctx.arena, &.{ ".zig-cache/tmp", tmp.sub_path[0..], "reportoutside" });
    try std.Io.Dir.cwd().createDirPath(ctx.io, outside_rel);
    const cwd = try std.process.currentPathAlloc(ctx.io, ctx.arena);
    const root_abs = try std.fs.path.resolveAlloc(ctx.arena, &.{ cwd, root });
    const outside_abs = try std.fs.path.resolveAlloc(ctx.arena, &.{ cwd, outside_rel });

    const out_link = try std.fs.path.join(ctx.arena, &.{ root_abs, "out_link" });
    std.Io.Dir.cwd().symLink(ctx.io, outside_abs, out_link, .{ .is_directory = true }) catch return;
    var escape = tool.object();
    try tool.putString(&escape, ctx.arena, "root", root);
    try tool.putString(&escape, ctx.arena, "unit", "slugify");
    try tool.putString(&escape, ctx.arena, "out", "out_link");
    const escape_out = try run(&ctx, escape);
    const escape_failure = switch (escape_out) {
        .fail => |f| f,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_USAGE", escape_failure.code);
    try std.testing.expect(!evidence.fileExists(ctx.io, try std.fs.path.join(ctx.arena, &.{ outside_abs, "REPORT.md" })));

    const outside_gate = try std.fs.path.join(ctx.arena, &.{ outside_abs, "gate.json" });
    try std.Io.Dir.cwd().writeFile(ctx.io, .{ .sub_path = outside_gate, .data = "{\"v\":1}" });
    const gate_link = try std.fs.path.join(ctx.arena, &.{ root_abs, "fixtures/slugify/evidence/gate.json" });
    try std.Io.Dir.cwd().deleteFile(ctx.io, gate_link);
    std.Io.Dir.cwd().symLink(ctx.io, outside_gate, gate_link, .{}) catch return;
    var ev_args = tool.object();
    try tool.putString(&ev_args, ctx.arena, "root", root);
    try tool.putString(&ev_args, ctx.arena, "unit", "slugify");
    try tool.putString(&ev_args, ctx.arena, "out", "out/evlink");
    const ev_out = try run(&ctx, ev_args);
    const ev_failure = switch (ev_out) {
        .fail => |f| f,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_USAGE", ev_failure.code);
}

test "report marks mixed recorded source hashes stale and L0" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try setupReportWorkspace(ctx.arena, ctx.io, &tmp, "reportmixed");
    const recorded_path = try std.fs.path.join(ctx.arena, &.{ root, "fixtures/slugify/cases/cases.recorded.jsonl" });
    const first = try std.Io.Dir.cwd().readFileAlloc(ctx.io, recorded_path, ctx.arena, .limited(64 * 1024));
    const second_line =
        "{\"v\":1,\"id\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\",\"unit\":\"slugify\",\"fn\":\"slugify\",\"args\":[],\"expect\":{\"ok\":{\"t\":\"null\"}},\"meta\":{\"lang\":\"python\",\"runtime\":\"CPython\",\"source_hash\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\",\"provenance\":\"input\"}}\n";
    const mixed = try std.fmt.allocPrint(ctx.arena, "{s}{s}", .{ first, second_line });
    try std.Io.Dir.cwd().writeFile(ctx.io, .{ .sub_path = recorded_path, .data = mixed });

    var args = tool.object();
    try tool.putString(&args, ctx.arena, "root", root);
    try tool.putString(&args, ctx.arena, "unit", "slugify");
    try tool.putString(&args, ctx.arena, "out", "out/mixedhash");
    const outcome = try run(&ctx, args);
    const data = switch (outcome) {
        .ok => |ok| ok.data,
        .fail => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("L0", tool.getString(data, "proof_level").?);
    const bundle_path = try std.fs.path.join(ctx.arena, &.{ root, "out/mixedhash/EVIDENCE.json" });
    const bundle_bytes = try std.Io.Dir.cwd().readFileAlloc(ctx.io, bundle_path, ctx.arena, .limited(256 * 1024));
    const bundle = evidence.parseJson(ctx.arena, bundle_bytes).?;
    try std.testing.expectEqual(true, tool.getBool(bundle, "stale").?);
    try std.testing.expectEqualStrings("L0", tool.getString(bundle, "proof_level").?);
}

test "report treats deeply nested gate details as invalid without crashing" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try setupReportWorkspace(ctx.arena, ctx.io, &tmp, "reportdeep");
    var gate = std.array_list.Managed(u8).init(ctx.arena);
    try gate.appendSlice("{\"v\":1,\"tool\":\"gate\",\"unit\":\"slugify\",\"passed\":true,\"checks\":[{\"id\":\"replay\",\"status\":\"pass\",\"details\":");
    for (0..300) |_| try gate.appendSlice("{\"a\":");
    try gate.appendSlice("1");
    for (0..300) |_| try gate.append('}');
    try gate.appendSlice("}],\"cases_hash\":null,\"fuzz_cases_hash\":null,\"fuzz_passed\":0,\"fuzz_failed\":0,\"port_hash\":null,\"stale\":false}");
    try writeTestFile(ctx.io, root, "fixtures/slugify/evidence/gate.json", gate.items);

    var args = tool.object();
    try tool.putString(&args, ctx.arena, "root", root);
    try tool.putString(&args, ctx.arena, "unit", "slugify");
    try tool.putString(&args, ctx.arena, "out", "out/deepgate");
    const outcome = try run(&ctx, args);
    const data = switch (outcome) {
        .ok => |ok| ok.data,
        .fail => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("L0", tool.getString(data, "proof_level").?);
    const bundle_path = try std.fs.path.join(ctx.arena, &.{ root, "out/deepgate/EVIDENCE.json" });
    const bundle_bytes = try std.Io.Dir.cwd().readFileAlloc(ctx.io, bundle_path, ctx.arena, .limited(256 * 1024));
    const bundle = evidence.parseJson(ctx.arena, bundle_bytes).?;
    try std.testing.expectEqual(true, tool.getBool(bundle, "stale").?);
    try std.testing.expect(tool.get(bundle, "gate").? == .null);
}
