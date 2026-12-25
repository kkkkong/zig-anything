//! Deliberately small test driver for the runner's supervision tests.
//!
//! Modes (argv[1]):
//!   ok             normal ping/slugify JSONL driver
//!   exit           read one request, exit without a response
//!   badjson        read one request, print a non-JSON line, then exit
//!   stderr-flood   write 256 KiB to stderr, then behave like `ok`
//!   sleep          read one request, then sleep until killed
//!   tree           spawn a sleeping grandchild, then sleep until killed
//!   sleep-grandchild  just sleep
//!   missing-only   succeed only when the request omits `fn`
//!   missing-args-only  pong only when the request omits `args`

const std = @import("std");
const slugify_mod = @import("slugify");

var wrong_mode = false;
var wrong_error_mode = false;
var wrong_id_mode = false;
var missing_only_mode = false;
var missing_args_only_mode = false;

fn responseId(id: std.json.Value) std.json.Value {
    if (wrong_id_mode and id == .integer) {
        return .{ .integer = id.integer + 1 };
    }
    return id;
}

fn typeErrorName() []const u8 {
    return if (wrong_error_mode) "ValueError" else "TypeError";
}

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

fn sendError(
    writer: *std.Io.Writer,
    allocator: std.mem.Allocator,
    id: std.json.Value,
    name: []const u8,
    message: []const u8,
) !void {
    var response = object();
    try put(&response, allocator, "id", responseId(id));

    var error_value = object();
    try put(&error_value, allocator, "t", .{ .string = "error" });
    try put(&error_value, allocator, "name", .{ .string = name });
    try put(&error_value, allocator, "message", .{ .string = message });
    try put(&error_value, allocator, "code", .null);
    try put(&error_value, allocator, "fields", object());
    try put(&response, allocator, "err", error_value);

    try std.json.Stringify.value(response, .{}, writer);
    try writer.writeByte('\n');
}

fn sendResult(writer: *std.Io.Writer, allocator: std.mem.Allocator, id: std.json.Value, result: []const u8) !void {
    var response = object();
    try put(&response, allocator, "id", responseId(id));

    var ok_value = object();
    try put(&ok_value, allocator, "t", .{ .string = "string" });
    try put(&ok_value, allocator, "v", .{ .string = result });
    try put(&response, allocator, "ok", ok_value);

    try std.json.Stringify.value(response, .{}, writer);
    try writer.writeByte('\n');
}

fn handleLine(writer: *std.Io.Writer, allocator: std.mem.Allocator, line: []const u8) !void {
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
    if (missing_only_mode) {
        if (get(request, "fn") != null) {
            try sendError(writer, allocator, id, "ValueError", "fn must be absent");
        } else {
            try sendError(writer, allocator, id, "ValueError", "unsupported function: None");
        }
        return;
    }
    if (missing_args_only_mode) {
        if (get(request, "args") != null) {
            try sendError(writer, allocator, id, "ValueError", "args must be absent");
            return;
        }
        if (getString(request, "fn")) |function| {
            if (std.mem.eql(u8, function, "ping")) {
                try sendResult(writer, allocator, id, "pong");
                return;
            }
        }
        try sendError(writer, allocator, id, "ValueError", "unsupported function: None");
        return;
    }
    const function = getString(request, "fn") orelse {
        try sendError(writer, allocator, id, "ValueError", "unsupported function: None");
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
            "slugify() missing 1 required positional argument: 'value'",
        );
        return;
    };
    if (args != .array or args.array.items.len == 0) {
        try sendError(
            writer,
            allocator,
            id,
            "TypeError",
            "slugify() missing 1 required positional argument: 'value'",
        );
        return;
    }

    const first = args.array.items[0];
    if (first != .object) {
        try sendError(writer, allocator, id, typeErrorName(), "slugify expects str");
        return;
    }
    const tag = getString(first, "t") orelse {
        try sendError(writer, allocator, id, typeErrorName(), "slugify expects str");
        return;
    };
    if (!std.mem.eql(u8, tag, "string")) {
        try sendError(writer, allocator, id, typeErrorName(), "slugify expects str");
        return;
    }
    const input = getString(first, "v") orelse {
        try sendError(writer, allocator, id, typeErrorName(), "slugify expects str");
        return;
    };

    const result = slugify_mod.slugify(allocator, input) catch {
        try sendError(writer, allocator, id, "MemoryError", "out of memory");
        return;
    };
    if (wrong_mode) {
        const broken = try std.fmt.allocPrint(allocator, "{s}x", .{result});
        try sendResult(writer, allocator, id, broken);
        return;
    }
    try sendResult(writer, allocator, id, result);
}

pub fn main(init: std.process.Init) !void {
    var args_it = try std.process.Args.Iterator.initAllocator(init.minimal.args, init.gpa);
    defer args_it.deinit();
    const self_path = args_it.next() orelse "slugify-test-driver";
    const mode = args_it.next() orelse "ok";

    const stdin_buffer = try init.gpa.alloc(u8, 64 * 1024);
    defer init.gpa.free(stdin_buffer);
    var stdin_reader = std.Io.File.stdin().reader(init.io, stdin_buffer);

    const stdout_buffer = try init.gpa.alloc(u8, 64 * 1024);
    defer init.gpa.free(stdout_buffer);
    var stdout_writer = std.Io.File.stdout().writer(init.io, stdout_buffer);

    if (std.mem.eql(u8, mode, "sleep-grandchild")) {
        std.Io.sleep(init.io, .fromSeconds(60), .awake) catch {};
        return;
    }

    if (std.mem.eql(u8, mode, "wrong")) wrong_mode = true;
    if (std.mem.eql(u8, mode, "wrong-error")) wrong_error_mode = true;
    if (std.mem.eql(u8, mode, "wrong-id")) wrong_id_mode = true;
    if (std.mem.eql(u8, mode, "missing-only")) missing_only_mode = true;
    if (std.mem.eql(u8, mode, "missing-args-only")) missing_args_only_mode = true;

    if (std.mem.eql(u8, mode, "stderr-flood")) {
        const stderr_buffer = try init.gpa.alloc(u8, 64 * 1024);
        defer init.gpa.free(stderr_buffer);
        var stderr_writer = std.Io.File.stderr().writer(init.io, stderr_buffer);
        var chunk: [4096]u8 = undefined;
        @memset(&chunk, 'E');
        for (0..64) |_| {
            try stderr_writer.interface.writeAll(&chunk);
            try stderr_writer.flush();
        }
        try stderr_writer.interface.writeAll("stderr-flood-end\n");
        try stderr_writer.flush();
    }

    if (std.mem.eql(u8, mode, "exit")) {
        _ = try stdin_reader.interface.takeDelimiter('\n');
        return;
    }

    if (std.mem.eql(u8, mode, "badjson")) {
        _ = try stdin_reader.interface.takeDelimiter('\n');
        try stdout_writer.interface.writeAll("this is not json\n");
        try stdout_writer.flush();
        return;
    }

    if (std.mem.eql(u8, mode, "sleep")) {
        _ = try stdin_reader.interface.takeDelimiter('\n');
        std.Io.sleep(init.io, .fromSeconds(60), .awake) catch {};
        return;
    }

    if (std.mem.eql(u8, mode, "tree")) {
        var child = try std.process.spawn(init.io, .{
            .argv = &.{ self_path, "sleep-grandchild" },
            .stdin = .inherit,
            .stdout = .inherit,
            .stderr = .inherit,
            .create_no_window = true,
        });
        // Keep the child handle open until this process is killed; the runner's
        // Job Object/process-group kill must reach it.
        defer child.kill(init.io);
        std.Io.sleep(init.io, .fromSeconds(60), .awake) catch {};
        return;
    }

    var arena_state = std.heap.ArenaAllocator.init(init.gpa);
    defer arena_state.deinit();

    while (true) {
        const maybe_line = stdin_reader.interface.takeDelimiter('\n') catch break;
        const raw = maybe_line orelse break;
        const line = std.mem.trimEnd(u8, raw, "\r");
        if (std.mem.trim(u8, line, " \t").len == 0) continue;

        _ = arena_state.reset(.retain_capacity);
        handleLine(&stdout_writer.interface, arena_state.allocator(), line) catch |err| {
            std.log.err("driver request failed: {s}", .{@errorName(err)});
        };
        stdout_writer.flush() catch break;
    }
}
