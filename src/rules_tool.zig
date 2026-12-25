//! MCP `rules` tool: read or append project rules in `zig/RULES.md`.
//!
//! Read-only when `add` is omitted or empty; appending is atomic and skips
//! exact duplicates.

const std = @import("std");
const tool = @import("tool.zig");
const evidence = @import("evidence.zig");
const path_jail = @import("path_jail.zig");

const allowed_args = [_][]const u8{ "root", "add" };
const rules_rel = "zig/RULES.md";
const max_rules_bytes: usize = 4 * 1024 * 1024;
const max_add_entries: usize = 256;

pub fn run(ctx: *tool.Context, args: std.json.Value) !tool.Outcome {
    if (args != .object) return usageOutcome(ctx, "arguments must be an object", .{});
    if (tool.unknownKey(args, &allowed_args)) |key| {
        return usageOutcome(ctx, "unknown argument '{s}'", .{key});
    }

    const root_value = tool.get(args, "root") orelse return usageOutcome(ctx, "root is required", .{});
    if (root_value != .string) return usageOutcome(ctx, "root must be a string", .{});
    if (root_value.string.len == 0) return usageOutcome(ctx, "root must not be empty", .{});

    var additions: std.array_list.Managed([]const u8) = .init(ctx.arena);
    if (tool.get(args, "add")) |add_value| {
        if (add_value != .array) return usageOutcome(ctx, "add must be an array of strings", .{});
        if (add_value.array.items.len > max_add_entries) {
            return usageOutcome(ctx, "add accepts at most {d} entries per call", .{max_add_entries});
        }
        for (add_value.array.items) |item| {
            if (item != .string) return usageOutcome(ctx, "add must be an array of strings", .{});
            if (std.mem.indexOfAny(u8, item.string, "\r\n") != null) {
                return usageOutcome(ctx, "add entries must not contain CR or LF newlines", .{});
            }
            const trimmed = std.mem.trim(u8, item.string, " \t");
            if (trimmed.len == 0) return usageOutcome(ctx, "add entries must not be empty", .{});
            try additions.append(try ctx.arena.dupe(u8, trimmed));
        }
    }

    const root_abs = (try evidence.resolveRoot(ctx, root_value.string)) orelse {
        return tool.fail(
            "ZA_E_NOT_FOUND",
            try std.fmt.allocPrint(ctx.arena, "workspace root not found: {s}", .{root_value.string}),
            "pass root as an existing workspace directory",
        );
    };
    const rules_path = try std.fs.path.join(ctx.arena, &.{ root_abs, rules_rel });

    var rules: std.array_list.Managed([]const u8) = .init(ctx.arena);
    var seen = std.StringHashMap(void).init(ctx.arena);
    const existing = path_jail.readFileIfExists(ctx.io, ctx.arena, root_abs, rules_path, max_rules_bytes) catch |err| switch (err) {
        error.PathOutsideRoot => return usageOutcome(ctx, "rules path escapes the workspace root", .{}),
        error.StreamTooLong => return usageOutcome(ctx, "zig/RULES.md exceeds the {d}-byte limit", .{max_rules_bytes}),
        error.OutOfMemory => return error.OutOfMemory,
        else => return ioOutcome(ctx, "cannot read '{s}': {s}", .{ rules_rel, @errorName(err) }),
    };
    if (existing) |bytes| {
        var lines = std.mem.splitScalar(u8, bytes, '\n');
        while (lines.next()) |raw_line| {
            const line = std.mem.trimEnd(u8, raw_line, "\r");
            if (std.mem.startsWith(u8, line, "- ")) {
                const rule = std.mem.trim(u8, line[2..], " \t");
                if (rule.len > 0) {
                    const owned = try ctx.arena.dupe(u8, rule);
                    try rules.append(owned);
                    try seen.put(owned, {});
                }
            }
        }
    }

    var added: usize = 0;
    var skipped_duplicates: usize = 0;
    for (additions.items) |candidate| {
        if (seen.contains(candidate)) {
            skipped_duplicates += 1;
        } else {
            try seen.put(candidate, {});
            try rules.append(candidate);
            added += 1;
        }
    }

    if (added > 0) {
        var output: std.array_list.Managed(u8) = .init(ctx.arena);
        try output.appendSlice("# Project rules\n\n");
        for (rules.items) |rule| {
            try output.appendSlice("- ");
            try output.appendSlice(rule);
            try output.append('\n');
        }
        if (output.items.len > max_rules_bytes) {
            return usageOutcome(ctx, "rules output would exceed the {d}-byte limit", .{max_rules_bytes});
        }
        path_jail.writeFile(ctx.io, ctx.arena, root_abs, rules_path, output.items, .{ .backup = true }) catch |err| switch (err) {
            error.PathOutsideRoot, error.SymlinkNotAllowed => return usageOutcome(ctx, "rules path escapes or links outside the workspace root", .{}),
            else => return ioOutcome(ctx, "cannot write '{s}': {s}", .{ rules_rel, @errorName(err) }),
        };
    }

    var rules_json = tool.array(ctx.arena);
    for (rules.items) |rule| try tool.append(&rules_json, tool.string(rule));

    var data = tool.object();
    try tool.put(&data, ctx.arena, "rules", rules_json);
    try tool.putString(&data, ctx.arena, "path", rules_rel);
    try tool.putInt(&data, ctx.arena, "added", @intCast(added));
    try tool.putInt(&data, ctx.arena, "skipped_duplicates", @intCast(skipped_duplicates));

    const summary = try std.fmt.allocPrint(
        ctx.arena,
        "rules: {d} rule(s) in {s} ({d} added, {d} duplicate(s) skipped)",
        .{ rules.items.len, rules_rel, added, skipped_duplicates },
    );
    return .{ .ok = .{ .summary = summary, .data = data } };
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

test "rules reads, appends and skips duplicates atomically" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();
    const io = ctx.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try std.fs.path.join(ctx.arena, &.{ ".zig-cache/tmp", tmp.sub_path[0..], "rules" });
    try std.Io.Dir.cwd().createDirPath(io, root);

    var args = tool.object();
    try tool.putString(&args, ctx.arena, "root", root);
    var add = tool.array(ctx.arena);
    try tool.append(&add, tool.string("Dates print in local timezone."));
    try tool.append(&add, tool.string("Empty input exits 0."));
    try tool.append(&add, tool.string("Dates print in local timezone."));
    try tool.put(&args, ctx.arena, "add", add);

    const first = try run(&ctx, args);
    const first_data = switch (first) {
        .ok => |ok| ok.data,
        .fail => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqual(@as(i64, 2), tool.getInt(first_data, "added").?);
    try std.testing.expectEqual(@as(i64, 1), tool.getInt(first_data, "skipped_duplicates").?);
    try std.testing.expectEqualStrings("zig/RULES.md", tool.getString(first_data, "path").?);
    try std.testing.expectEqual(@as(usize, 2), tool.get(first_data, "rules").?.array.items.len);

    var args2 = tool.object();
    try tool.putString(&args2, ctx.arena, "root", root);
    var add2 = tool.array(ctx.arena);
    try tool.append(&add2, tool.string("Empty input exits 0."));
    try tool.append(&add2, tool.string("An empty input prints nothing."));
    try tool.put(&args2, ctx.arena, "add", add2);

    const second = try run(&ctx, args2);
    const second_data = switch (second) {
        .ok => |ok| ok.data,
        .fail => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqual(@as(i64, 1), tool.getInt(second_data, "added").?);
    try std.testing.expectEqual(@as(i64, 1), tool.getInt(second_data, "skipped_duplicates").?);
    try std.testing.expectEqual(@as(usize, 3), tool.get(second_data, "rules").?.array.items.len);

    const file = try std.Io.Dir.cwd().readFileAlloc(io, try std.fs.path.join(ctx.arena, &.{ root, rules_rel }), ctx.arena, .limited(4096));
    try std.testing.expect(std.mem.indexOf(u8, file, "- Dates print in local timezone.\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, file, "- An empty input prints nothing.\n") != null);
    const backup = try std.Io.Dir.cwd().readFileAlloc(io, try std.fs.path.join(ctx.arena, &.{ root, "zig/RULES.md.bak" }), ctx.arena, .limited(4096));
    try std.testing.expect(std.mem.indexOf(u8, backup, "- Dates print in local timezone.\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, backup, "- An empty input prints nothing.\n") == null);
}

test "rules rejects newlines and oversized add batches" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try std.fs.path.join(ctx.arena, &.{ ".zig-cache/tmp", tmp.sub_path[0..], "rulesvalidate" });
    try std.Io.Dir.cwd().createDirPath(ctx.io, root);

    var newline_args = tool.object();
    try tool.putString(&newline_args, ctx.arena, "root", root);
    var add = tool.array(ctx.arena);
    try tool.append(&add, tool.string("ok\n- forged rule"));
    try tool.put(&newline_args, ctx.arena, "add", add);
    const newline_out = try run(&ctx, newline_args);
    const newline_failure = switch (newline_out) {
        .fail => |f| f,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_USAGE", newline_failure.code);
    try std.testing.expect(!std.fs.path.isAbsolute(newline_failure.message));

    var too_many = tool.object();
    try tool.putString(&too_many, ctx.arena, "root", root);
    var many = tool.array(ctx.arena);
    for (0..257) |index| {
        try tool.append(&many, tool.string(try std.fmt.allocPrint(ctx.arena, "rule {d}", .{index})));
    }
    try tool.put(&too_many, ctx.arena, "add", many);
    const many_out = try run(&ctx, too_many);
    const many_failure = switch (many_out) {
        .fail => |f| f,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_USAGE", many_failure.code);
    const rules_file = std.Io.Dir.cwd().statFile(ctx.io, try std.fs.path.join(ctx.arena, &.{ root, rules_rel }), .{}) catch null;
    try std.testing.expect(rules_file == null);
}

test "rules rejects symlinked RULES.md outside root" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root_rel = try std.fs.path.join(ctx.arena, &.{ ".zig-cache/tmp", tmp.sub_path[0..], "rulesjail" });
    const outside_rel = try std.fs.path.join(ctx.arena, &.{ ".zig-cache/tmp", tmp.sub_path[0..], "rulesoutside" });
    try std.Io.Dir.cwd().createDirPath(ctx.io, root_rel);
    try std.Io.Dir.cwd().createDirPath(ctx.io, outside_rel);
    const cwd = try std.process.currentPathAlloc(ctx.io, ctx.arena);
    const root_abs = try std.fs.path.resolveAlloc(ctx.arena, &.{ cwd, root_rel });
    const outside_abs = try std.fs.path.resolveAlloc(ctx.arena, &.{ cwd, outside_rel });
    const outside_rules = try std.fs.path.join(ctx.arena, &.{ outside_abs, "RULES.md" });
    try std.Io.Dir.cwd().writeFile(ctx.io, .{ .sub_path = outside_rules, .data = "# Project rules\n\n- secret outside rule\n" });
    const zig_dir = try std.fs.path.join(ctx.arena, &.{ root_abs, "zig" });
    try std.Io.Dir.cwd().createDirPath(ctx.io, zig_dir);
    const rules_link = try std.fs.path.join(ctx.arena, &.{ zig_dir, "RULES.md" });
    std.Io.Dir.cwd().symLink(ctx.io, outside_rules, rules_link, .{}) catch return;

    var read_args = tool.object();
    try tool.putString(&read_args, ctx.arena, "root", root_rel);
    const read_out = try run(&ctx, read_args);
    const read_failure = switch (read_out) {
        .fail => |f| f,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_USAGE", read_failure.code);
    try std.testing.expect(std.mem.indexOf(u8, read_failure.message, "secret outside rule") == null);
}

test "rules validates arguments and missing roots" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();

    const missing = try run(&ctx, tool.object());
    const failure = switch (missing) {
        .fail => |f| f,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_USAGE", failure.code);

    var bad_add = tool.object();
    try tool.putString(&bad_add, ctx.arena, "root", ".");
    try tool.putString(&bad_add, ctx.arena, "add", "not-an-array");
    const bad = try run(&ctx, bad_add);
    const bad_failure = switch (bad) {
        .fail => |f| f,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_USAGE", bad_failure.code);

    var missing_root = tool.object();
    try tool.putString(&missing_root, ctx.arena, "root", "fixtures/__missing_rules_root__");
    const not_found = try run(&ctx, missing_root);
    const nf = switch (not_found) {
        .fail => |f| f,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_NOT_FOUND", nf.code);
}
