const std = @import("std");
const mcp = @import("mcp.zig");
const tool = @import("tool.zig");
const tools = @import("tools.zig");
const doctor = @import("doctor.zig");
const zig_api = @import("zig_api.zig");
const version = @import("version.zig");
const secret_redact = @import("secret_redact.zig");

test {
    _ = @import("mcp.zig");
    _ = @import("tool.zig");
    _ = @import("tools.zig");
    _ = @import("doctor.zig");
    _ = @import("zig_api.zig");
    _ = @import("analyze_tool.zig");
    _ = @import("units.zig");
    _ = @import("unit_tool.zig");
    _ = @import("record_tool.zig");
    _ = @import("lock_tool.zig");
    _ = @import("case_lock.zig");
    _ = @import("cheat_literals.zig");
    _ = @import("cheat_tests.zig");
    _ = @import("diff_tool.zig");
    _ = @import("bench_tool.zig");
    _ = @import("fuzz_tool.zig");
    _ = @import("diff_data.zig");
    _ = @import("gate_tool.zig");
    _ = @import("case_validate.zig");
    _ = @import("atomic_write.zig");
    _ = @import("runner_failure.zig");
    _ = @import("evidence.zig");
    _ = @import("rules_tool.zig");
    _ = @import("map_tool.zig");
    _ = @import("report_tool.zig");
}

pub fn main(init: std.process.Init) !void {
    var args_it = try std.process.Args.Iterator.initAllocator(init.minimal.args, init.gpa);
    defer args_it.deinit();

    _ = args_it.next(); // executable
    const command = args_it.next() orelse "mcp";

    if (std.mem.eql(u8, command, "mcp")) {
        return runMcp(init);
    }
    if (std.mem.eql(u8, command, "doctor")) {
        return runCliDoctor(init, &args_it);
    }
    if (std.mem.eql(u8, command, "zig-api")) {
        return runCliZigApi(init, &args_it);
    }
    if (std.mem.eql(u8, command, "version") or std.mem.eql(u8, command, "--version")) {
        return printLine(init, "{s} {s} (Zig {s})", .{ version.server_name, version.version, version.zig_version });
    }
    if (std.mem.eql(u8, command, "help") or std.mem.eql(u8, command, "--help")) {
        return printUsage(init);
    }

    try printUsage(init);
    std.process.exit(2);
}

fn runMcp(init: std.process.Init) !void {
    var server = mcp.Server{
        .gpa = init.gpa,
        .io = init.io,
        .environ_map = init.environ_map,
    };
    defer server.deinit();

    const stdin_buffer = try init.gpa.alloc(u8, mcp.stdin_buffer_bytes);
    defer init.gpa.free(stdin_buffer);
    var stdin_reader = std.Io.File.stdin().reader(init.io, stdin_buffer);

    const stdout_buffer = try init.gpa.alloc(u8, 64 * 1024);
    defer init.gpa.free(stdout_buffer);
    var stdout_writer = std.Io.File.stdout().writer(init.io, stdout_buffer);

    while (true) {
        const input_line = mcp.readInputLine(&stdin_reader.interface) catch |err| {
            std.log.err("stdin read failed: {s}", .{@errorName(err)});
            break;
        };
        switch (input_line) {
            .eof => break,
            .too_large => {
                server.sendRequestTooLarge(&stdout_writer.interface) catch |err| {
                    std.log.err("request failed: {s}", .{@errorName(err)});
                };
            },
            .line => |request_line| {
                if (std.mem.trim(u8, request_line, " \t").len == 0) continue;
                server.handleLine(request_line, &stdout_writer.interface) catch |err| {
                    std.log.err("request failed: {s}", .{@errorName(err)});
                };
            },
        }

        stdout_writer.flush() catch |err| {
            std.log.err("stdout flush failed: {s}", .{@errorName(err)});
            break;
        };
    }
}

fn runCliDoctor(init: std.process.Init, args_it: *std.process.Args.Iterator) !void {
    var args = tool.object();
    const arena = init.arena.allocator();

    while (args_it.next()) |arg| {
        if (std.mem.eql(u8, arg, "--root")) {
            const value = args_it.next() orelse {
                std.log.err("--root requires a value", .{});
                std.process.exit(2);
            };
            try tool.putString(&args, arena, "root", value);
        } else if (std.mem.eql(u8, arg, "--deep")) {
            try tool.putBool(&args, arena, "deep", true);
        } else if (!std.mem.startsWith(u8, arg, "--")) {
            try tool.putString(&args, arena, "root", arg);
        } else {
            std.log.err("unknown doctor argument: {s}", .{arg});
            std.process.exit(2);
        }
    }

    var context = tool.Context{
        .arena = arena,
        .gpa = init.gpa,
        .io = init.io,
        .environ_map = init.environ_map,
        .tool_count = tools.all.len,
    };

    const outcome = try doctor.run(&context, args);
    try printOutcome(init, outcome);
}

fn runCliZigApi(init: std.process.Init, args_it: *std.process.Args.Iterator) !void {
    var args = tool.object();
    const arena = init.arena.allocator();

    while (args_it.next()) |arg| {
        if (std.mem.eql(u8, arg, "--query")) {
            const value = args_it.next() orelse {
                std.log.err("--query requires a value", .{});
                std.process.exit(2);
            };
            try tool.putString(&args, arena, "query", value);
        } else if (std.mem.eql(u8, arg, "--symbol")) {
            const value = args_it.next() orelse {
                std.log.err("--symbol requires a value", .{});
                std.process.exit(2);
            };
            try tool.putString(&args, arena, "symbol", value);
        } else if (std.mem.eql(u8, arg, "--kind")) {
            const value = args_it.next() orelse {
                std.log.err("--kind requires a value", .{});
                std.process.exit(2);
            };
            try tool.putString(&args, arena, "kind", value);
        } else if (std.mem.eql(u8, arg, "--limit")) {
            const value = args_it.next() orelse {
                std.log.err("--limit requires a value", .{});
                std.process.exit(2);
            };
            const limit = std.fmt.parseInt(i64, value, 10) catch {
                std.log.err("--limit must be an integer", .{});
                std.process.exit(2);
            };
            try tool.putInt(&args, arena, "limit", limit);
        } else if (!std.mem.startsWith(u8, arg, "--")) {
            try tool.putString(&args, arena, "symbol", arg);
        } else {
            std.log.err("unknown zig-api argument: {s}", .{arg});
            std.process.exit(2);
        }
    }

    var context = tool.Context{
        .arena = arena,
        .gpa = init.gpa,
        .io = init.io,
        .environ_map = init.environ_map,
        .tool_count = tools.all.len,
    };

    const outcome = try zig_api.run(&context, args);
    try printOutcome(init, outcome);
}

fn printOutcome(init: std.process.Init, outcome: tool.Outcome) !void {
    switch (outcome) {
        .ok => |success| {
            var buffer: [8192]u8 = undefined;
            var out = std.Io.File.stdout().writer(init.io, &buffer);
            try std.json.Stringify.value(success.data, .{ .whitespace = .indent_2 }, &out.interface);
            try out.interface.writeByte('\n');
            try out.flush();
        },
        .fail => |failure| {
            const arena = init.arena.allocator();
            const obj = try cliFailureObject(arena, failure);

            var buffer: [4096]u8 = undefined;
            var out = std.Io.File.stdout().writer(init.io, &buffer);
            try std.json.Stringify.value(obj, .{ .whitespace = .indent_2 }, &out.interface);
            try out.interface.writeByte('\n');
            try out.flush();
            std.process.exit(1);
        },
    }
}

fn cliFailureObject(arena: std.mem.Allocator, failure: tool.Failure) !std.json.Value {
    const message = try secret_redact.redact(arena, failure.message);
    const hint: ?[]const u8 = if (failure.hint) |raw_hint|
        try secret_redact.redact(arena, raw_hint)
    else
        null;

    var obj = tool.object();
    try tool.putBool(&obj, arena, "ok", false);
    try tool.putString(&obj, arena, "code", failure.code);
    try tool.putString(&obj, arena, "message", message);
    if (hint) |value| try tool.putString(&obj, arena, "hint", value);
    return obj;
}

fn printLine(init: std.process.Init, comptime format: []const u8, args: anytype) !void {
    var buffer: [4096]u8 = undefined;
    var out = std.Io.File.stdout().writer(init.io, &buffer);
    try out.interface.print(format, args);
    try out.interface.writeByte('\n');
    try out.flush();
}

fn printUsage(init: std.process.Init) !void {
    try printLine(init, "{s} {s}", .{ version.server_name, version.version });
    try printLine(init, "", .{});
    try printLine(init, "Usage:", .{});
    try printLine(init, "  zig-anything mcp                 MCP server over stdio", .{});
    try printLine(init, "  zig-anything doctor [--root .]   Check Zig and workspace health", .{});
    try printLine(init, "  zig-anything zig-api --symbol NAME | --query TEXT", .{});
    try printLine(init, "  zig-anything version", .{});
    try printLine(init, "", .{});
    try printLine(init, "Environment:", .{});
    try printLine(init, "  ZIG_EXE=/path/to/zig  override the Zig executable", .{});
}

test "CLI failure object redacts secrets in message and hint" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const obj = try cliFailureObject(arena, .{
        .code = "ZA_E_ABORT",
        .message = "password=hunter2 token ghp_ABCDEFGHIJKLMNOPQRST",
        .hint = "DB_PASSWORD=hunter2value",
    });
    try std.testing.expectEqual(false, tool.getBool(obj, "ok").?);
    try std.testing.expectEqualStrings("ZA_E_ABORT", tool.getString(obj, "code").?);
    try std.testing.expectEqualStrings(
        "password=[REDACTED:credential] token [REDACTED:github_token]",
        tool.getString(obj, "message").?,
    );
    try std.testing.expectEqualStrings(
        "DB_PASSWORD=[REDACTED:credential]",
        tool.getString(obj, "hint").?,
    );
}
