//! MCP `map` tool: read-only whole-port status from existing evidence.
//!
//! `write: true` renders the same data to `zig/PORT_MAP.md`. `check: true`
//! returns `ZA_E_STALE` when any recording no longer matches its source bundle.

const std = @import("std");
const builtin = @import("builtin");
const tool = @import("tool.zig");
const units = @import("units.zig");
const evidence = @import("evidence.zig");
const path_jail = @import("path_jail.zig");

const allowed_args = [_][]const u8{ "root", "write", "check" };
const map_rel = "zig/PORT_MAP.md";

const Args = struct {
    root: []const u8 = ".",
    write: bool = false,
    check: bool = false,
};

pub fn run(ctx: *tool.Context, args: std.json.Value) !tool.Outcome {
    if (args != .object) return usageOutcome(ctx, "arguments must be an object", .{});
    if (tool.unknownKey(args, &allowed_args)) |key| {
        return usageOutcome(ctx, "unknown argument '{s}'", .{key});
    }
    const parsed = parseArgs(args) catch |err| return switch (err) {
        error.ExpectedString => usageOutcome(ctx, "root must be a string", .{}),
        error.ExpectedBool => usageOutcome(ctx, "write and check must be booleans", .{}),
        error.ExpectedInteger, error.OutOfRange => usageOutcome(ctx, "invalid arguments", .{}),
    };
    if (parsed.root.len == 0) return usageOutcome(ctx, "root must not be empty", .{});

    const root_abs = (try evidence.resolveRoot(ctx, parsed.root)) orelse {
        return tool.fail(
            "ZA_E_NOT_FOUND",
            try std.fmt.allocPrint(ctx.arena, "workspace root not found: {s}", .{parsed.root}),
            "pass root as an existing workspace directory",
        );
    };

    var unit_values = tool.array(ctx.arena);
    var changed_upstream = tool.array(ctx.arena);
    var next_list = tool.array(ctx.arena);
    var fallback_count: usize = 0;
    var enabled_count: usize = 0;
    var stale_count: usize = 0;

    for (units.registry) |unit| {
        const source_paths = try ctx.arena.alloc([]const u8, unit.source_rels.len);
        for (unit.source_rels, 0..) |rel, index| {
            source_paths[index] = try std.fs.path.join(ctx.arena, &.{ root_abs, rel });
        }
        const recorded_path = try std.fs.path.join(ctx.arena, &.{ root_abs, unit.recorded_cases_rel });
        const evidence_path = try std.fs.path.join(ctx.arena, &.{ root_abs, unit.evidence_rel });
        const port_relative = if (builtin.os.tag == .windows)
            try std.fmt.allocPrint(ctx.arena, "{s}.exe", .{unit.port_rel})
        else
            unit.port_rel;
        const port_path = try std.fs.path.join(ctx.arena, &.{ root_abs, port_relative });
        const port_exists = path_jail.isRegularFileInside(ctx.io, ctx.arena, root_abs, port_path);

        const evidence_bytes: ?[]u8 = path_jail.readFileIfExists(
            ctx.io,
            ctx.arena,
            root_abs,
            evidence_path,
            16 * 1024 * 1024,
        ) catch |err| switch (err) {
            error.PathOutsideRoot => return usageOutcome(ctx, "gate evidence path for unit '{s}' escapes the workspace root", .{unit.name}),
            error.OutOfMemory => return error.OutOfMemory,
            else => null,
        };
        const raw_evidence: ?std.json.Value = if (evidence_bytes) |bytes| evidence.parseJson(ctx.arena, bytes) else null;
        const evidence_val: ?std.json.Value = if (raw_evidence) |raw| blk: {
            if (!evidence.validGateEvidence(raw, unit.name)) break :blk null;
            const sanitized = evidence.sanitizeGateEvidence(ctx.arena, raw) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidGate => break :blk null,
            };
            break :blk sanitized;
        } else null;
        const evidence_invalid = evidence_bytes != null and evidence_val == null;

        const recorded_resolved: ?[]const u8 = path_jail.resolveInputFile(
            ctx.arena,
            ctx.io,
            root_abs,
            recorded_path,
        ) catch |err| switch (err) {
            error.PathOutsideRoot => return usageOutcome(ctx, "recorded cases path for unit '{s}' escapes the workspace root", .{unit.name}),
            error.PathNotFound, error.IsDirectory, error.NotRegularFile => null,
            else => return err,
        };
        const recorded_exists = recorded_resolved != null;

        var stale = evidence.evidenceStale(evidence_val) or evidence_invalid;
        if (recorded_exists) {
            const recorded_hash = try evidence.recordedSourceHash(ctx.arena, ctx.io, recorded_resolved.?);
            const current_hash = evidence.currentSourceHashWithin(ctx.arena, ctx.io, root_abs, source_paths);
            if (recorded_hash == null or current_hash == null or !std.mem.eql(u8, recorded_hash.?, current_hash.?)) {
                stale = true;
            }
        } else if (port_exists) {
            stale = true;
        }

        const gate_passed = evidence.evidencePassed(evidence_val);
        const enabled = port_exists and gate_passed == true;
        if (enabled) enabled_count += 1;
        if (!enabled) fallback_count += 1;
        if (stale) stale_count += 1;

        var unit_obj = tool.object();
        try tool.putString(&unit_obj, ctx.arena, "id", unit.name);
        try tool.putString(&unit_obj, ctx.arena, "source", unit.original_rel);
        if (port_exists) {
            try tool.putString(&unit_obj, ctx.arena, "port", unit.build_rel orelse unit.port_rel);
        } else {
            try tool.put(&unit_obj, ctx.arena, "port", .null);
        }
        try tool.putString(&unit_obj, ctx.arena, "status", if (enabled) "enabled" else "planned");
        try tool.putString(&unit_obj, ctx.arena, "proof_level", if (stale) "L0" else evidence.proofLevel(evidence_val));

        if (evidence.recordedReplayCounts(evidence_val)) |counts| {
            var cases = tool.object();
            try tool.putInt(&cases, ctx.arena, "passed", counts.passed);
            try tool.putInt(&cases, ctx.arena, "total", counts.total);
            try tool.put(&unit_obj, ctx.arena, "cases", cases);
        } else if (recorded_exists) {
            const recorded_bytes = std.Io.Dir.cwd().readFileAlloc(ctx.io, recorded_resolved.?, ctx.arena, .limited(64 * 1024 * 1024)) catch null;
            var cases = tool.object();
            try tool.putInt(&cases, ctx.arena, "passed", 0);
            try tool.putInt(&cases, ctx.arena, "total", @intCast(if (recorded_bytes) |bytes| evidence.lineCount(bytes) else 0));
            try tool.put(&unit_obj, ctx.arena, "cases", cases);
        }
        if (evidence_bytes != null) {
            try tool.putString(&unit_obj, ctx.arena, "gate", if (gate_passed == true) "pass" else "fail");
        }
        try tool.putBool(&unit_obj, ctx.arena, "stale", stale);
        try tool.putBool(&unit_obj, ctx.arena, "fallback", !enabled);
        try tool.put(&unit_obj, ctx.arena, "kept", tool.array(ctx.arena));
        try tool.append(&unit_values, unit_obj);

        if (stale) try tool.append(&changed_upstream, tool.string(unit.name));
        if (!enabled or stale) try tool.append(&next_list, tool.string(unit.name));
    }

    const total_units: f64 = @floatFromInt(units.registry.len);
    const fallback_rate: f64 = @as(f64, @floatFromInt(fallback_count)) / total_units;

    var app = tool.object();
    try tool.putString(&app, ctx.arena, "shape", "library");
    try tool.put(&app, ctx.arena, "fallback_rate", .{ .float = fallback_rate });
    try tool.putBool(&app, ctx.arena, "pure_zig", fallback_count == 0 and stale_count == 0);

    var data = tool.object();
    try tool.put(&data, ctx.arena, "units", unit_values);
    try tool.put(&data, ctx.arena, "app", app);
    try tool.put(&data, ctx.arena, "changed_upstream", changed_upstream);
    try tool.put(&data, ctx.arena, "next", next_list);

    if (parsed.check and stale_count > 0) {
        return tool.fail(
            "ZA_E_STALE",
            try std.fmt.allocPrint(
                ctx.arena,
                "map check failed: {d} unit recording(s) are stale relative to their source bundle",
                .{stale_count},
            ),
            "re-run record and lock for the stale units, then re-run map --check",
        );
    }

    if (parsed.write) {
        const map_path = try std.fs.path.join(ctx.arena, &.{ root_abs, map_rel });
        const markdown = try renderMarkdown(ctx.arena, data);
        path_jail.writeFile(ctx.io, ctx.arena, root_abs, map_path, markdown, .{ .backup = true }) catch |err| switch (err) {
            error.PathOutsideRoot, error.SymlinkNotAllowed => return usageOutcome(ctx, "map output path escapes or links outside the workspace root", .{}),
            else => return ioOutcome(ctx, "cannot write '{s}': {s}", .{ map_rel, @errorName(err) }),
        };
    }

    const summary = try std.fmt.allocPrint(
        ctx.arena,
        "map: {d} unit(s), {d} enabled, {d} fallback, {d} stale",
        .{ units.registry.len, enabled_count, fallback_count, stale_count },
    );
    return .{ .ok = .{ .summary = summary, .data = data } };
}

fn parseArgs(args: std.json.Value) (tool.ArgumentError || error{ExpectedBool})!Args {
    return .{
        .root = (try tool.strictString(args, "root")) orelse ".",
        .write = (try strictBool(args, "write")) orelse false,
        .check = (try strictBool(args, "check")) orelse false,
    };
}

fn strictBool(value: std.json.Value, key: []const u8) error{ExpectedBool}!?bool {
    const found = tool.get(value, key) orelse return null;
    return switch (found) {
        .bool => |flag| flag,
        else => error.ExpectedBool,
    };
}

fn renderMarkdown(arena: std.mem.Allocator, data: std.json.Value) ![]const u8 {
    var out = std.Io.Writer.Allocating.init(arena);
    errdefer out.deinit();
    const writer = &out.writer;
    try writer.writeAll("# Port map\n\n");
    try writer.writeAll("Generated from existing gate evidence and recorded cases by `map --write`.\n\n");
    try writer.writeAll("| Unit | Source | Port | Status | Proof | Cases | Gate | Stale | Fallback |\n");
    try writer.writeAll("|---|---|---|---|---|---|---|---|---|\n");
    for (tool.get(data, "units").?.array.items) |unit| {
        const id = tool.getString(unit, "id").?;
        const source = tool.getString(unit, "source").?;
        const port = tool.getString(unit, "port") orelse "-";
        const status = tool.getString(unit, "status").?;
        const proof = tool.getString(unit, "proof_level").?;
        const gate = tool.getString(unit, "gate") orelse "-";
        const stale = tool.getBool(unit, "stale").?;
        const fallback = tool.getBool(unit, "fallback").?;
        var cases_buf: [64]u8 = undefined;
        const cases_text: []const u8 = if (tool.get(unit, "cases")) |cases| blk: {
            const passed = tool.getInt(cases, "passed").?;
            const total = tool.getInt(cases, "total").?;
            break :blk std.fmt.bufPrint(&cases_buf, "{d}/{d}", .{ passed, total }) catch "-";
        } else "-";
        try writer.writeAll("| ");
        try writeMarkdownCell(writer, id);
        try writer.writeAll(" | ");
        try writeMarkdownCell(writer, source);
        try writer.writeAll(" | ");
        try writeMarkdownCell(writer, port);
        try writer.writeAll(" | ");
        try writeMarkdownCell(writer, status);
        try writer.writeAll(" | ");
        try writeMarkdownCell(writer, proof);
        try writer.writeAll(" | ");
        try writeMarkdownCell(writer, cases_text);
        try writer.writeAll(" | ");
        try writeMarkdownCell(writer, gate);
        try writer.print(" | {s} | {s} |\n", .{
            if (stale) "yes" else "no",
            if (fallback) "yes" else "no",
        });
    }
    const app = tool.get(data, "app").?;
    try writer.print(
        "\nApp: shape={s}, fallback_rate={d:.3}, pure_zig={s}\n",
        .{
            tool.getString(app, "shape").?,
            tool.get(app, "fallback_rate").?.float,
            if (tool.getBool(app, "pure_zig").?) "yes" else "no",
        },
    );
    const changed = tool.get(data, "changed_upstream").?.array.items;
    try writer.writeAll("\nChanged upstream: ");
    if (changed.len == 0) {
        try writer.writeAll("none\n");
    } else {
        for (changed, 0..) |item, index| {
            if (index != 0) try writer.writeAll(", ");
            try writeMarkdownInline(writer, item.string);
        }
        try writer.writeByte('\n');
    }
    const next = tool.get(data, "next").?.array.items;
    try writer.writeAll("Next: ");
    if (next.len == 0) {
        try writer.writeAll("none\n");
    } else {
        for (next, 0..) |item, index| {
            if (index != 0) try writer.writeAll(", ");
            try writeMarkdownInline(writer, item.string);
        }
        try writer.writeByte('\n');
    }
    return out.toOwnedSlice();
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

fn usageOutcome(ctx: *tool.Context, comptime format: []const u8, args: anytype) !tool.Outcome {
    return tool.fail("ZA_E_USAGE", try std.fmt.allocPrint(ctx.arena, format, args), null);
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

fn writeFixtureFile(io: std.Io, root: []const u8, rel: []const u8, content: []const u8) !void {
    const full = try std.fs.path.join(std.testing.allocator, &.{ root, rel });
    defer std.testing.allocator.free(full);
    if (std.fs.path.dirname(full)) |dir| try std.Io.Dir.cwd().createDirPath(io, dir);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = full, .data = content });
}

fn setupWorkspace(arena: std.mem.Allocator, io: std.Io, tmp: *std.testing.TmpDir, name: []const u8) ![]const u8 {
    const root = try std.fs.path.join(arena, &.{ ".zig-cache/tmp", tmp.sub_path[0..], name });
    try std.Io.Dir.cwd().createDirPath(io, root);
    for (units.registry) |unit| {
        for (unit.source_rels) |rel| {
            try writeFixtureFile(io, root, rel, "# source\n");
        }
        const source_paths = try arena.alloc([]const u8, unit.source_rels.len);
        for (unit.source_rels, 0..) |rel, index| source_paths[index] = try std.fs.path.join(arena, &.{ root, rel });
        const source_hash = (evidence.currentSourceHash(arena, io, source_paths)).?;
        const recorded_line = try std.fmt.allocPrint(
            arena,
            "{{\"v\":1,\"id\":\"sha256:{s}\",\"unit\":\"{s}\",\"fn\":\"{s}\",\"args\":[],\"expect\":{{\"ok\":{{\"t\":\"null\"}}}},\"meta\":{{\"lang\":\"python\",\"runtime\":\"CPython\",\"source_hash\":\"{s}\",\"provenance\":\"input\"}}}}\n",
            .{ "0000000000000000000000000000000000000000000000000000000000000000", unit.name, unit.fuzz_fn, source_hash },
        );
        try writeFixtureFile(io, root, unit.recorded_cases_rel, recorded_line);
        const port_rel = if (builtin.os.tag == .windows)
            try std.fmt.allocPrint(arena, "{s}.exe", .{unit.port_rel})
        else
            unit.port_rel;
        try writeFixtureFile(io, root, port_rel, "binary");
        const evidence_line = try std.fmt.allocPrint(
            arena,
            "{{\"v\":1,\"tool\":\"gate\",\"unit\":\"{s}\",\"passed\":true,\"checks\":[{{\"id\":\"replay\",\"status\":\"pass\",\"details\":{{\"passed\":1,\"total\":1}}}}],\"cases_hash\":null,\"fuzz_cases_hash\":null,\"fuzz_passed\":0,\"fuzz_failed\":0,\"port_hash\":null,\"stale\":false}}\n",
            .{unit.name},
        );
        try writeFixtureFile(io, root, unit.evidence_rel, evidence_line);
    }
    return root;
}

test "map reports existing evidence and writes PORT_MAP.md on request" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try setupWorkspace(ctx.arena, ctx.io, &tmp, "map");

    var args = tool.object();
    try tool.putString(&args, ctx.arena, "root", root);
    const outcome = try run(&ctx, args);
    const data = switch (outcome) {
        .ok => |ok| ok.data,
        .fail => return error.TestUnexpectedResult,
    };
    const list = tool.get(data, "units").?.array.items;
    try std.testing.expectEqual(@as(usize, 4), list.len);
    for (list) |unit| {
        try std.testing.expectEqualStrings("enabled", tool.getString(unit, "status").?);
        try std.testing.expectEqualStrings("L5", tool.getString(unit, "proof_level").?);
        try std.testing.expectEqualStrings("pass", tool.getString(unit, "gate").?);
        try std.testing.expectEqual(false, tool.getBool(unit, "stale").?);
        try std.testing.expectEqual(false, tool.getBool(unit, "fallback").?);
    }
    const app = tool.get(data, "app").?;
    try std.testing.expectEqual(true, tool.getBool(app, "pure_zig").?);
    try std.testing.expectEqual(@as(usize, 0), tool.get(data, "next").?.array.items.len);
    const map_path = try std.fs.path.join(ctx.arena, &.{ root, map_rel });
    try std.testing.expect(!evidence.fileExists(ctx.io, map_path));

    var write_args = tool.object();
    try tool.putString(&write_args, ctx.arena, "root", root);
    try tool.putBool(&write_args, ctx.arena, "write", true);
    const written = try run(&ctx, write_args);
    switch (written) {
        .ok => {},
        .fail => return error.TestUnexpectedResult,
    }
    const markdown = try std.Io.Dir.cwd().readFileAlloc(ctx.io, map_path, ctx.arena, .limited(64 * 1024));
    try std.testing.expect(std.mem.indexOf(u8, markdown, "| slugify |") != null);
    try std.testing.expect(std.mem.indexOf(u8, markdown, "| echo-float |") != null);
    try std.testing.expect(std.mem.indexOf(u8, markdown, "fallback_rate=0.000") != null);
}

test "map detects stale recordings and check returns ZA_E_STALE" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try setupWorkspace(ctx.arena, ctx.io, &tmp, "mapstale");

    try writeFixtureFile(ctx.io, root, "fixtures/slugify/python/driver.py", "# changed source\n");

    var args = tool.object();
    try tool.putString(&args, ctx.arena, "root", root);
    const outcome = try run(&ctx, args);
    const data = switch (outcome) {
        .ok => |ok| ok.data,
        .fail => return error.TestUnexpectedResult,
    };
    var found_stale = false;
    for (tool.get(data, "units").?.array.items) |unit| {
        if (std.mem.eql(u8, tool.getString(unit, "id").?, "slugify")) {
            found_stale = true;
            try std.testing.expectEqual(true, tool.getBool(unit, "stale").?);
            try std.testing.expectEqualStrings("L0", tool.getString(unit, "proof_level").?);
        }
    }
    try std.testing.expect(found_stale);
    try std.testing.expectEqual(@as(usize, 1), tool.get(data, "changed_upstream").?.array.items.len);
    try std.testing.expectEqualStrings("slugify", tool.get(data, "changed_upstream").?.array.items[0].string);
    try std.testing.expectEqual(@as(usize, 1), tool.get(data, "next").?.array.items.len);

    var check_args = tool.object();
    try tool.putString(&check_args, ctx.arena, "root", root);
    try tool.putBool(&check_args, ctx.arena, "check", true);
    const checked = try run(&ctx, check_args);
    const failure = switch (checked) {
        .fail => |f| f,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_STALE", failure.code);
}

test "map validates arguments and missing roots" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();

    var bad = tool.object();
    try tool.putString(&bad, ctx.arena, "write", "yes");
    const outcome = try run(&ctx, bad);
    const failure = switch (outcome) {
        .fail => |f| f,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_USAGE", failure.code);

    var missing = tool.object();
    try tool.putString(&missing, ctx.arena, "root", "fixtures/__missing_map_root__");
    const nf_out = try run(&ctx, missing);
    const nf = switch (nf_out) {
        .fail => |f| f,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_NOT_FOUND", nf.code);
}

test "map write backs up an existing PORT_MAP.md" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try setupWorkspace(ctx.arena, ctx.io, &tmp, "mapbackup");

    var args = tool.object();
    try tool.putString(&args, ctx.arena, "root", root);
    try tool.putBool(&args, ctx.arena, "write", true);
    const first = try run(&ctx, args);
    switch (first) {
        .ok => {},
        .fail => return error.TestUnexpectedResult,
    }
    const map_path = try std.fs.path.join(ctx.arena, &.{ root, map_rel });
    const first_bytes = try std.Io.Dir.cwd().readFileAlloc(ctx.io, map_path, ctx.arena, .limited(64 * 1024));
    const second = try run(&ctx, args);
    switch (second) {
        .ok => {},
        .fail => return error.TestUnexpectedResult,
    }
    const backup_path = try std.fs.path.join(ctx.arena, &.{ root, "zig/PORT_MAP.md.bak" });
    const backup_bytes = try std.Io.Dir.cwd().readFileAlloc(ctx.io, backup_path, ctx.arena, .limited(64 * 1024));
    try std.testing.expectEqualStrings(first_bytes, backup_bytes);
}

test "map rejects symlinked output and evidence paths outside root" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try setupWorkspace(ctx.arena, ctx.io, &tmp, "mapjail");
    const outside_rel = try std.fs.path.join(ctx.arena, &.{ ".zig-cache/tmp", tmp.sub_path[0..], "mapoutside" });
    try std.Io.Dir.cwd().createDirPath(ctx.io, outside_rel);
    const cwd = try std.process.currentPathAlloc(ctx.io, ctx.arena);
    const root_abs = try std.fs.path.resolveAlloc(ctx.arena, &.{ cwd, root });
    const outside_abs = try std.fs.path.resolveAlloc(ctx.arena, &.{ cwd, outside_rel });

    const zig_link = try std.fs.path.join(ctx.arena, &.{ root_abs, "zig" });
    std.Io.Dir.cwd().symLink(ctx.io, outside_abs, zig_link, .{ .is_directory = true }) catch return;
    var write_args = tool.object();
    try tool.putString(&write_args, ctx.arena, "root", root);
    try tool.putBool(&write_args, ctx.arena, "write", true);
    const write_out = try run(&ctx, write_args);
    const write_failure = switch (write_out) {
        .fail => |f| f,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_USAGE", write_failure.code);
    try std.testing.expect(!evidence.fileExists(ctx.io, try std.fs.path.join(ctx.arena, &.{ outside_abs, "PORT_MAP.md" })));

    const root2 = try setupWorkspace(ctx.arena, ctx.io, &tmp, "mapjail2");
    const root2_abs = try std.fs.path.resolveAlloc(ctx.arena, &.{ cwd, root2 });
    const outside_gate = try std.fs.path.join(ctx.arena, &.{ outside_abs, "gate.json" });
    try std.Io.Dir.cwd().writeFile(ctx.io, .{ .sub_path = outside_gate, .data = "{\"v\":1}" });
    const gate_path = try std.fs.path.join(ctx.arena, &.{ root2_abs, units.registry[0].evidence_rel });
    try std.Io.Dir.cwd().deleteFile(ctx.io, gate_path);
    std.Io.Dir.cwd().symLink(ctx.io, outside_gate, gate_path, .{}) catch return;
    var read_args = tool.object();
    try tool.putString(&read_args, ctx.arena, "root", root2);
    const read_out = try run(&ctx, read_args);
    const read_failure = switch (read_out) {
        .fail => |f| f,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_USAGE", read_failure.code);
}

test "map marks mixed recorded source hashes stale and L0" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try setupWorkspace(ctx.arena, ctx.io, &tmp, "mapmixed");
    const recorded_path = try std.fs.path.join(ctx.arena, &.{ root, "fixtures/slugify/cases/cases.recorded.jsonl" });
    const first = try std.Io.Dir.cwd().readFileAlloc(ctx.io, recorded_path, ctx.arena, .limited(64 * 1024));
    const second_line =
        "{\"v\":1,\"id\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\",\"unit\":\"slugify\",\"fn\":\"slugify\",\"args\":[],\"expect\":{\"ok\":{\"t\":\"null\"}},\"meta\":{\"lang\":\"python\",\"runtime\":\"CPython\",\"source_hash\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\",\"provenance\":\"input\"}}\n";
    const mixed = try std.fmt.allocPrint(ctx.arena, "{s}{s}", .{ first, second_line });
    try std.Io.Dir.cwd().writeFile(ctx.io, .{ .sub_path = recorded_path, .data = mixed });

    var args = tool.object();
    try tool.putString(&args, ctx.arena, "root", root);
    const outcome = try run(&ctx, args);
    const data = switch (outcome) {
        .ok => |ok| ok.data,
        .fail => return error.TestUnexpectedResult,
    };
    var found = false;
    for (tool.get(data, "units").?.array.items) |unit| {
        if (std.mem.eql(u8, tool.getString(unit, "id").?, "slugify")) {
            found = true;
            try std.testing.expectEqual(true, tool.getBool(unit, "stale").?);
            try std.testing.expectEqualStrings("L0", tool.getString(unit, "proof_level").?);
        }
    }
    try std.testing.expect(found);
}

test "map treats deeply nested gate details as invalid without crashing" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try setupWorkspace(ctx.arena, ctx.io, &tmp, "mapdeep");
    var gate = std.array_list.Managed(u8).init(ctx.arena);
    try gate.appendSlice("{\"v\":1,\"tool\":\"gate\",\"unit\":\"slugify\",\"passed\":true,\"checks\":[{\"id\":\"replay\",\"status\":\"pass\",\"details\":");
    for (0..300) |_| try gate.appendSlice("{\"a\":");
    try gate.appendSlice("1");
    for (0..300) |_| try gate.append('}');
    try gate.appendSlice("}],\"cases_hash\":null,\"fuzz_cases_hash\":null,\"fuzz_passed\":0,\"fuzz_failed\":0,\"port_hash\":null,\"stale\":false}");
    try writeFixtureFile(ctx.io, root, "fixtures/slugify/evidence/gate.json", gate.items);

    var args = tool.object();
    try tool.putString(&args, ctx.arena, "root", root);
    const outcome = try run(&ctx, args);
    const data = switch (outcome) {
        .ok => |ok| ok.data,
        .fail => return error.TestUnexpectedResult,
    };
    var found = false;
    for (tool.get(data, "units").?.array.items) |unit| {
        if (std.mem.eql(u8, tool.getString(unit, "id").?, "slugify")) {
            found = true;
            try std.testing.expectEqual(true, tool.getBool(unit, "stale").?);
            try std.testing.expectEqualStrings("L0", tool.getString(unit, "proof_level").?);
        }
    }
    try std.testing.expect(found);
}
