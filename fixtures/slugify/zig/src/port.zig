const std = @import("std");
const slugify_mod = @import("slugify.zig");

const missing_value_message = "slugify() missing 1 required positional argument: 'value'"; // recorded-literal: missing-args error message

fn object() std.json.Value {
    return .{ .object = .empty };
}

fn put(obj: *std.json.Value, allocator: std.mem.Allocator, key: []const u8, value: std.json.Value) !void {
    try obj.object.put(allocator, key, value);
}

fn get(value: std.json.Value, key: []const u8) ?std.json.Value {
    if (value != .object) return null;
    return value.object.get(key);
}

fn getString(value: std.json.Value, key: []const u8) ?[]const u8 {
    const found = get(value, key) orelse return null;
    return switch (found) {
        .string => |text| text,
        else => null,
    };
}

fn writeJson(writer: *std.Io.Writer, value: std.json.Value) !void {
    try std.json.Stringify.value(value, .{}, writer);
    try writer.writeByte('\n');
}

fn sendError(
    writer: *std.Io.Writer,
    allocator: std.mem.Allocator,
    id: std.json.Value,
    name: []const u8,
    message: []const u8,
) !void {
    var response = object();
    try put(&response, allocator, "id", id);

    var error_value = object();
    try put(&error_value, allocator, "t", .{ .string = "error" });
    try put(&error_value, allocator, "name", .{ .string = name });
    try put(&error_value, allocator, "message", .{ .string = message });
    try put(&error_value, allocator, "code", .null);
    try put(&error_value, allocator, "fields", object());
    try put(&response, allocator, "err", error_value);

    try writeJson(writer, response);
}

fn sendResult(
    writer: *std.Io.Writer,
    allocator: std.mem.Allocator,
    id: std.json.Value,
    result: []const u8,
) !void {
    var response = object();
    try put(&response, allocator, "id", id);

    var ok_value = object();
    try put(&ok_value, allocator, "t", .{ .string = "string" });
    try put(&ok_value, allocator, "v", .{ .string = result });
    try put(&response, allocator, "ok", ok_value);

    try writeJson(writer, response);
}

fn handleLine(
    writer: *std.Io.Writer,
    allocator: std.mem.Allocator,
    line: []const u8,
) !void {
    const request = std.json.parseFromSliceLeaky(
        std.json.Value,
        allocator,
        line,
        .{ .allocate = .alloc_always },
    ) catch {
        try sendError(writer, allocator, .null, "ParseError", "invalid JSON request");
        return;
    };

    if (request != .object) {
        try sendError(writer, allocator, .null, "TypeError", "request must be an object");
        return;
    }

    const id: std.json.Value = if (get(request, "id")) |value| value else .null;
    const function = getString(request, "fn") orelse {
        try sendError(writer, allocator, id, "ValueError", "unsupported function: None"); // recorded-literal: missing-fn error message
        return;
    };

    if (std.mem.eql(u8, function, "ping")) {
        try sendResult(writer, allocator, id, "pong");
        return;
    }

    if (!std.mem.eql(u8, function, "slugify")) {
        const message = try std.fmt.allocPrint(allocator, "unsupported function: {s}", .{function});
        try sendError(writer, allocator, id, "ValueError", message);
        return;
    }

    const args = get(request, "args") orelse {
        try sendError(
            writer,
            allocator,
            id,
            "TypeError",
            missing_value_message,
        );
        return;
    };
    if (args != .array or args.array.items.len == 0) {
        try sendError(
            writer,
            allocator,
            id,
            "TypeError",
            missing_value_message,
        );
        return;
    }

    const first = args.array.items[0];
    if (first != .object) {
        try sendError(writer, allocator, id, "TypeError", "slugify expects str");
        return;
    }

    const tag = getString(first, "t") orelse {
        try sendError(writer, allocator, id, "TypeError", "slugify expects str");
        return;
    };
    if (!std.mem.eql(u8, tag, "string")) {
        try sendError(writer, allocator, id, "TypeError", "slugify expects str");
        return;
    }

    const input = getString(first, "v") orelse {
        try sendError(writer, allocator, id, "TypeError", "slugify expects str");
        return;
    };

    const result = slugify_mod.slugify(allocator, input) catch {
        try sendError(writer, allocator, id, "MemoryError", "out of memory");
        return;
    };

    try sendResult(writer, allocator, id, result);
}

pub fn main(init: std.process.Init) !void {
    const stdin_buffer = try init.gpa.alloc(u8, 1024 * 1024);
    defer init.gpa.free(stdin_buffer);
    var stdin_reader = std.Io.File.stdin().reader(init.io, stdin_buffer);

    const stdout_buffer = try init.gpa.alloc(u8, 64 * 1024);
    defer init.gpa.free(stdout_buffer);
    var stdout_writer = std.Io.File.stdout().writer(init.io, stdout_buffer);

    while (true) {
        const maybe_line = stdin_reader.interface.takeDelimiter('\n') catch |err| {
            std.log.err("stdin read failed: {s}", .{@errorName(err)});
            break;
        };
        const line = maybe_line orelse break;
        const request_line = std.mem.trimEnd(u8, line, "\r");
        if (std.mem.trim(u8, request_line, " \t").len == 0) continue;

        var arena_state = std.heap.ArenaAllocator.init(init.gpa);
        defer arena_state.deinit();

        handleLine(&stdout_writer.interface, arena_state.allocator(), request_line) catch |err| {
            std.log.err("request failed: {s}", .{@errorName(err)});
        };
        stdout_writer.flush() catch |err| {
            std.log.err("stdout flush failed: {s}", .{@errorName(err)});
            break;
        };
    }
}
