//! Resolver adapter for MCP tools.
//!
//! Keeps the unit registry free of MCP error codes while giving `diff` and
//! `bench` one shared mapping from resolver failures to `tool.Outcome`.

const std = @import("std");
const tool = @import("tool.zig");
const units = @import("units.zig");
const path_jail = @import("path_jail.zig");

pub const Resolution = union(enum) {
    ok: units.Resolved,
    fail: tool.Failure,
};

pub fn resolve(
    ctx: *tool.Context,
    root: []const u8,
    unit: []const u8,
    needs: units.Needs,
) !Resolution {
    const resolved = units.resolveWithPython(
        ctx.arena,
        ctx.io,
        root,
        unit,
        needs,
        ctx.environ_map.get("PYTHON"),
    ) catch |err| {
        return .{ .fail = try failure(ctx, root, unit, err) };
    };
    return .{ .ok = resolved };
}

fn displayRoot(ctx: *tool.Context, root: []const u8) ![]const u8 {
    if (root.len == 0) return root;
    if (!std.fs.path.isAbsolute(root)) return root;
    const cwd = std.process.currentPathAlloc(ctx.io, ctx.arena) catch return "<root>";
    return path_jail.relativeToRoot(ctx.arena, cwd, root) catch "<root>";
}

fn failure(
    ctx: *tool.Context,
    root: []const u8,
    unit: []const u8,
    err: anyerror,
) !tool.Failure {
    const code: []const u8 = switch (err) {
        error.EmptyRoot, error.PathOutsideRoot => "ZA_E_USAGE",
        error.UnknownUnit, error.RootNotFound, error.CaseFileNotFound, error.OriginalDriverNotFound, error.PortNotBuilt => "ZA_E_NOT_FOUND",
        error.OutOfMemory => "ZA_E_INTERNAL",
        else => "ZA_E_IO",
    };
    const root_display = try displayRoot(ctx, root);

    const message = switch (err) {
        error.UnknownUnit => try std.fmt.allocPrint(ctx.arena, "unknown unit '{s}'", .{unit}),
        error.EmptyRoot => try std.fmt.allocPrint(ctx.arena, "root must not be empty", .{}),
        error.PathOutsideRoot => try std.fmt.allocPrint(ctx.arena, "path for unit '{s}' resolves outside the workspace root", .{unit}),
        error.RootNotFound => try std.fmt.allocPrint(ctx.arena, "workspace root not found: {s}", .{root_display}),
        error.CaseFileNotFound => try std.fmt.allocPrint(
            ctx.arena,
            "cases file for unit '{s}' not found under {s}",
            .{ unit, root_display },
        ),
        error.OriginalDriverNotFound => try std.fmt.allocPrint(
            ctx.arena,
            "original driver for unit '{s}' not found under {s}",
            .{ unit, root_display },
        ),
        error.PortNotBuilt => try std.fmt.allocPrint(
            ctx.arena,
            "Zig port for unit '{s}' has not been built under {s}",
            .{ unit, root_display },
        ),
        else => try std.fmt.allocPrint(
            ctx.arena,
            "cannot resolve unit '{s}' under '{s}': {s}",
            .{ unit, root_display, @errorName(err) },
        ),
    };

    const hint: ?[]const u8 = switch (err) {
        error.UnknownUnit => "supported units: slugify",
        error.RootNotFound => "pass root as the zig-anything workspace directory",
        error.CaseFileNotFound => "run record first for recorded cases, or check the fixture layout",
        error.OriginalDriverNotFound => "check the unit's fixture layout",
        error.PortNotBuilt => "run `zig build` in fixtures/slugify/zig",
        else => null,
    };

    return .{
        .code = code,
        .message = message,
        .hint = hint,
        .retryable = false,
    };
}

test "unknown units map to ZA_E_NOT_FOUND" {
    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    var environ_map = std.process.Environ.Map.init(std.testing.allocator);
    defer environ_map.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    var ctx = tool.Context{
        .arena = arena.allocator(),
        .gpa = std.testing.allocator,
        .io = threaded.io(),
        .environ_map = &environ_map,
        .tool_count = 4,
    };

    const resolution = try resolve(&ctx, ".", "missing", .{});
    const mapped = switch (resolution) {
        .fail => |mapped| mapped,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_NOT_FOUND", mapped.code);
}

test "PYTHON overrides the original driver interpreter" {
    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    var environ_map = std.process.Environ.Map.init(std.testing.allocator);
    defer environ_map.deinit();
    try environ_map.put("PYTHON", "custom-python");
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    var ctx = tool.Context{
        .arena = arena.allocator(),
        .gpa = std.testing.allocator,
        .io = threaded.io(),
        .environ_map = &environ_map,
        .tool_count = 7,
    };

    const resolution = try resolve(&ctx, ".", "slugify", .{
        .cases = .primary,
        .original = true,
        .port = false,
    });
    const resolved = switch (resolution) {
        .ok => |resolved| resolved,
        .fail => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqual(@as(usize, 2), resolved.original_argv.len);
    try std.testing.expectEqualStrings("custom-python", resolved.original_argv[0]);
    try std.testing.expect(std.mem.endsWith(u8, resolved.original_argv[1], "driver.py"));
}

test "unit resolution errors do not leak absolute roots" {
    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    var environ_map = std.process.Environ.Map.init(std.testing.allocator);
    defer environ_map.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const io = threaded.io();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root_rel = try std.fs.path.join(arena, &.{ ".zig-cache/tmp", tmp.sub_path[0..], "emptyroot" });
    try std.Io.Dir.cwd().createDirPath(io, root_rel);
    const cwd = try std.process.currentPathAlloc(io, arena);
    const root_abs = try std.fs.path.resolveAlloc(arena, &.{ cwd, root_rel });

    var ctx = tool.Context{
        .arena = arena,
        .gpa = std.testing.allocator,
        .io = io,
        .environ_map = &environ_map,
        .tool_count = 4,
    };
    const missing_cases = try resolve(&ctx, root_abs, "slugify", .{
        .cases = .primary,
        .original = true,
        .port = false,
    });
    const missing_failure = switch (missing_cases) {
        .fail => |mapped| mapped,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_NOT_FOUND", missing_failure.code);
    try std.testing.expect(std.mem.indexOf(u8, missing_failure.message, root_abs) == null);
    try std.testing.expect(std.mem.indexOf(u8, missing_failure.message, cwd) == null);

    const outside_abs = try std.fs.path.resolveAlloc(arena, &.{ cwd, "..", "__za_missing_root_wave9__" });
    const missing_root = try resolve(&ctx, outside_abs, "slugify", .{
        .cases = .primary,
        .original = true,
        .port = false,
    });
    const missing_root_failure = switch (missing_root) {
        .fail => |mapped| mapped,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_NOT_FOUND", missing_root_failure.code);
    try std.testing.expect(std.mem.indexOf(u8, missing_root_failure.message, outside_abs) == null);
    try std.testing.expect(std.mem.indexOf(u8, missing_root_failure.message, cwd) == null);
}
