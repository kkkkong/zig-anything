const std = @import("std");
const builtin = @import("builtin");
const tool = @import("tool.zig");
const version = @import("version.zig");
const zig_env = @import("zig_env.zig");

pub fn run(ctx: *tool.Context, args: std.json.Value) !tool.Outcome {
    const root = tool.getString(args, "root") orelse ".";
    const deep = tool.getBool(args, "deep") orelse false;

    const info = try zig_env.detect(ctx);
    const zig_found = info != null;
    const zig_ok = if (info) |i| zig_env.isPinned(&i) else false;

    var workspace_exists = false;
    if (std.Io.Dir.cwd().openDir(ctx.io, root, .{})) |dir| {
        workspace_exists = true;
        dir.close(ctx.io);
    } else |_| {}

    var data = tool.object();
    try tool.putBool(&data, ctx.arena, "healthy", zig_ok);

    const build_zig = try std.fmt.allocPrint(ctx.arena, "{d}.{d}.{d}", .{
        builtin.zig_version.major,
        builtin.zig_version.minor,
        builtin.zig_version.patch,
    });

    var server = tool.object();
    try tool.putString(&server, ctx.arena, "name", version.server_name);
    try tool.putString(&server, ctx.arena, "version", version.version);
    try tool.putString(&server, ctx.arena, "protocol", version.protocol_version);
    try tool.putString(&server, ctx.arena, "build_zig", build_zig);
    try tool.put(&data, ctx.arena, "server", server);

    var zig = tool.object();
    try tool.putBool(&zig, ctx.arena, "found", zig_found);
    try tool.putOptionalString(&zig, ctx.arena, "version", if (info) |i| i.version else null);
    try tool.putString(&zig, ctx.arena, "required", version.zig_version);
    try tool.putBool(&zig, ctx.arena, "ok", zig_ok);
    try tool.putOptionalString(&zig, ctx.arena, "executable", if (info) |i| i.zig_exe else null);
    try tool.putOptionalString(&zig, ctx.arena, "std_dir", if (info) |i| i.std_dir else null);
    try tool.putBool(&zig, ctx.arena, "deep", deep);
    try tool.put(&data, ctx.arena, "zig", zig);

    var platform = tool.object();
    try tool.putString(&platform, ctx.arena, "os", @tagName(builtin.os.tag));
    try tool.putString(&platform, ctx.arena, "arch", @tagName(builtin.cpu.arch));
    try tool.putInt(&platform, ctx.arena, "pointer_bits", @bitSizeOf(usize));
    try tool.put(&data, ctx.arena, "platform", platform);

    var workspace = tool.object();
    try tool.putString(&workspace, ctx.arena, "root", root);
    try tool.putBool(&workspace, ctx.arena, "exists", workspace_exists);
    try tool.putBool(&workspace, ctx.arena, "trusted", false);
    try tool.putString(&workspace, ctx.arena, "note", "scaffold only: trust is not implemented; exec tools are not trust-gated");
    try tool.put(&data, ctx.arena, "workspace", workspace);

    var sandbox = tool.object();
    try tool.putString(&sandbox, ctx.arena, "tier", "off");
    try tool.putBool(&sandbox, ctx.arena, "network", false);
    try tool.putString(&sandbox, ctx.arena, "note", "scaffold only: sandbox, network policy, and resource limits are not enforced");
    try tool.put(&data, ctx.arena, "sandbox", sandbox);

    var mcp = tool.object();
    try tool.putString(&mcp, ctx.arena, "protocol", version.protocol_version);
    try tool.putInt(&mcp, ctx.arena, "tools", @intCast(ctx.tool_count));
    try tool.put(&data, ctx.arena, "mcp", mcp);

    try tool.putBool(&data, ctx.arena, "zig_ok", zig_ok);
    try tool.putString(&data, ctx.arena, "status", if (zig_ok) "ok" else "zig_missing_or_mismatch");

    const summary = if (info) |i|
        try std.fmt.allocPrint(ctx.arena, "doctor: Zig {s} ({s}), {s}/{s}, workspace {s}", .{
            i.version,
            if (zig_ok) "pinned" else "mismatch",
            @tagName(builtin.os.tag),
            @tagName(builtin.cpu.arch),
            root,
        })
    else
        try std.fmt.allocPrint(ctx.arena, "doctor: Zig not found; expected {s}", .{version.zig_version});

    return .{ .ok = .{ .summary = summary, .data = data } };
}

test "doctor reports a workspace even without zig" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();

    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();

    var environ_map = std.process.Environ.Map.init(std.testing.allocator);
    defer environ_map.deinit();

    var ctx = tool.Context{
        .arena = arena_state.allocator(),
        .gpa = std.testing.allocator,
        .io = threaded.io(),
        .environ_map = &environ_map,
        .tool_count = 2,
    };

    const outcome = try run(&ctx, .{ .object = .empty });
    const data = switch (outcome) {
        .ok => |success| success.data,
        .fail => return error.TestUnexpectedResult,
    };
    try std.testing.expect(tool.get(data, "workspace") != null);
    try std.testing.expect(tool.get(data, "zig") != null);
}
