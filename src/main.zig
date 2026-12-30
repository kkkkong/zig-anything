const std = @import("std");
const mcp = @import("mcp.zig");
const cli = @import("cli.zig");
const tool = @import("tool.zig");
const tools = @import("tools.zig");
const doctor = @import("doctor.zig");
const zig_api = @import("zig_api.zig");
const version = @import("version.zig");
const secret_redact = @import("secret_redact.zig");

test {
    _ = @import("cli.zig");
    _ = @import("mcp.zig");
    _ = @import("tool.zig");
    _ = @import("tools.zig");
    _ = @import("doctor.zig");
    _ = @import("zig_api.zig");
    _ = @import("analyze_tool.zig");
    _ = @import("profile_tool.zig");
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
    if (cli.commandFromName(command)) |cli_command| {
        return runCliTool(init, &args_it, cli_command);
    }

    return cliUsageErrorAndExit(
        init,
        "zig-anything: unknown command or flag '{s}' (use 'zig-anything help')",
        .{command},
    );
}

fn runCliTool(
    init: std.process.Init,
    args_it: *std.process.Args.Iterator,
    command: cli.Command,
) !void {
    const arena = init.arena.allocator();
    var tokens: std.array_list.Managed([]const u8) = .init(arena);
    while (args_it.next()) |arg| try tokens.append(arg);

    const parsed = try cli.parse(arena, command, tokens.items);
    switch (parsed) {
        .help => try printCliHelp(init, command),
        .usage_error => |message| try cliUsageErrorAndExit(init, "{s}", .{message}),
        .args => |args| try runCliDefinition(init, arena, command, args),
    }
}

fn runCliDefinition(
    init: std.process.Init,
    arena: std.mem.Allocator,
    command: cli.Command,
    args: std.json.Value,
) !void {
    const definition = tools.find(command.name()) orelse return error.UnknownCliTool;
    var context = tool.Context{
        .arena = arena,
        .gpa = init.gpa,
        .io = init.io,
        .environ_map = init.environ_map,
        .tool_count = tools.all.len,
    };
    const outcome = definition.run(&context, args) catch |err| {
        return emitCliToolFailure(init, arena, .{
            .code = "ZA_E_INTERNAL",
            .message = "tool failed unexpectedly",
            .hint = @errorName(err),
            .retryable = false,
        });
    };
    switch (outcome) {
        .ok => |success| {
            const envelope = try cli.successEnvelope(arena, success);
            try printJsonValue(init, envelope);
        },
        .fail => |failure| {
            return emitCliToolFailure(init, arena, failure);
        },
    }
}

fn emitCliToolFailure(init: std.process.Init, arena: std.mem.Allocator, failure: tool.Failure) !void {
    const envelope = try cli.failureEnvelope(arena, failure);
    try printJsonValue(init, envelope);
    std.process.exit(1);
}

fn printJsonValue(init: std.process.Init, value: std.json.Value) !void {
    var buffer: [64 * 1024]u8 = undefined;
    var out = std.Io.File.stdout().writer(init.io, &buffer);
    try std.json.Stringify.value(value, .{ .whitespace = .indent_2 }, &out.interface);
    try out.interface.writeByte('\n');
    try out.flush();
}

fn printCliHelp(init: std.process.Init, command: cli.Command) !void {
    var buffer: [8192]u8 = undefined;
    var out = std.Io.File.stdout().writer(init.io, &buffer);
    const text = cli.helpText(command);
    try out.interface.writeAll(text);
    if (text.len == 0 or text[text.len - 1] != '\n') try out.interface.writeByte('\n');
    try out.flush();
}

fn cliUsageErrorMessage(
    arena: std.mem.Allocator,
    comptime format: []const u8,
    args: anytype,
) ![]const u8 {
    const message = try std.fmt.allocPrint(arena, format, args);
    const redacted = try secret_redact.redact(arena, message);
    return try cli.escapeControls(arena, redacted);
}

fn cliUsageErrorAndExit(init: std.process.Init, comptime format: []const u8, args: anytype) !void {
    const message = try cliUsageErrorMessage(init.arena.allocator(), format, args);
    var buffer: [4096]u8 = undefined;
    var err_out = std.Io.File.stderr().writer(init.io, &buffer);
    try err_out.interface.writeAll(message);
    try err_out.interface.writeByte('\n');
    try err_out.flush();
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
    try printLine(init, "  zig-anything analyze --root PATH [options]", .{});
    try printLine(init, "  zig-anything profile --root PATH --command ARG [options]", .{});
    try printLine(init, "  zig-anything report --root PATH --unit UNIT [options]", .{});
    try printLine(init, "  zig-anything map [--root PATH] [--write] [--check]", .{});
    try printLine(init, "  zig-anything rules --root PATH [--add TEXT]...", .{});
    try printLine(init, "  zig-anything version", .{});
    try printLine(init, "  zig-anything help", .{});
    try printLine(init, "  use '<tool-command> --help' for analyze/report/map/rules flags", .{});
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

test "CLI usage error messages redact secrets and stay one line" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const global_message = try cliUsageErrorMessage(
        arena,
        "zig-anything: unknown command or flag '{s}' (use 'zig-anything help')",
        .{"--token=ghp_ABCDEFGHIJKLMNOPQRST123456"},
    );
    try std.testing.expect(std.mem.indexOf(u8, global_message, "[REDACTED:github_token]") != null);
    try std.testing.expect(std.mem.indexOf(u8, global_message, "ghp_ABCDEFGHIJKLMNOPQRST123456") == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, global_message, '\n') == null);

    const parser_message = try cliUsageErrorMessage(
        arena,
        "zig-anything analyze: {s}",
        .{"invalid integer for --max-units: 'password=CLI_PROBE_SECRET_1234'"},
    );
    try std.testing.expect(std.mem.indexOf(u8, parser_message, "[REDACTED:credential]") != null);
    try std.testing.expect(std.mem.indexOf(u8, parser_message, "CLI_PROBE_SECRET_1234") == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, parser_message, '\n') == null);

    const control_message = try cliUsageErrorMessage(
        arena,
        "zig-anything: unknown command or flag '{s}'",
        .{"evil\nline\r\t\x1b[31mred"},
    );
    try std.testing.expect(std.mem.indexOf(u8, control_message, "evil\\nline\\r\\t\\x1b[31mred") != null);
    for (control_message) |byte| {
        try std.testing.expect(byte >= 0x20 and byte != 0x7f);
    }
}
