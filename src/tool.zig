const std = @import("std");

/// Request-scoped context. Every JSON value built by a tool is allocated from
/// `arena` and freed when the request finishes. Process/allocator work may use
/// `gpa`; anything long-lived belongs in the server, not here.
pub const Context = struct {
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: std.Io,
    environ_map: *std.process.Environ.Map,
    tool_count: usize,
};

pub const Failure = struct {
    code: []const u8,
    message: []const u8,
    hint: ?[]const u8 = null,
    retryable: bool = false,
};

pub const Success = struct {
    summary: []const u8,
    data: std.json.Value,
};

pub const Outcome = union(enum) {
    ok: Success,
    fail: Failure,
};

pub const Tool = struct {
    name: []const u8,
    title: []const u8,
    description: []const u8,
    input_schema: []const u8,
    read_only: bool = false,
    destructive: bool = false,
    idempotent: bool = true,
    open_world: bool = false,
    run: *const fn (*Context, std.json.Value) anyerror!Outcome,
};

pub fn object() std.json.Value {
    return .{ .object = .empty };
}

pub fn array(allocator: std.mem.Allocator) std.json.Value {
    return .{ .array = .init(allocator) };
}

pub fn string(value: []const u8) std.json.Value {
    return .{ .string = value };
}

pub fn integer(value: i64) std.json.Value {
    return .{ .integer = value };
}

pub fn boolean(value: bool) std.json.Value {
    return .{ .bool = value };
}

pub fn nullValue() std.json.Value {
    return .null;
}

pub fn put(obj: *std.json.Value, allocator: std.mem.Allocator, key: []const u8, value: std.json.Value) !void {
    try obj.object.put(allocator, key, value);
}

pub fn append(arr: *std.json.Value, value: std.json.Value) !void {
    try arr.array.append(value);
}

pub fn get(value: std.json.Value, key: []const u8) ?std.json.Value {
    if (value != .object) return null;
    return value.object.get(key);
}

pub fn getString(value: std.json.Value, key: []const u8) ?[]const u8 {
    const found = get(value, key) orelse return null;
    return switch (found) {
        .string => |s| s,
        else => null,
    };
}

pub fn getInt(value: std.json.Value, key: []const u8) ?i64 {
    const found = get(value, key) orelse return null;
    return switch (found) {
        .integer => |i| i,
        else => null,
    };
}

pub fn getBool(value: std.json.Value, key: []const u8) ?bool {
    const found = get(value, key) orelse return null;
    return switch (found) {
        .bool => |b| b,
        else => null,
    };
}

pub const ArgumentError = error{ ExpectedString, ExpectedInteger, OutOfRange };

/// Strict optional string: missing means null, but a present non-string value
/// is an error instead of silently falling back to a default.
pub fn strictString(value: std.json.Value, key: []const u8) ArgumentError!?[]const u8 {
    const found = get(value, key) orelse return null;
    return switch (found) {
        .string => |s| s,
        else => error.ExpectedString,
    };
}

/// Strict bounded unsigned integer. Negative values and values outside
/// `[min, max]` are rejected.
pub fn strictUint(
    value: std.json.Value,
    key: []const u8,
    min: u64,
    max: u64,
) ArgumentError!?u64 {
    const found = get(value, key) orelse return null;
    if (found != .integer) return error.ExpectedInteger;
    const number = found.integer;
    if (number < 0) return error.OutOfRange;
    const unsigned: u64 = @intCast(number);
    if (unsigned < min or unsigned > max) return error.OutOfRange;
    return unsigned;
}

/// Returns the first key not present in `allowed`, or null. Used by tools to
/// reject arguments the published schema does not expose.
pub fn unknownKey(value: std.json.Value, allowed: []const []const u8) ?[]const u8 {
    if (value != .object) return null;
    for (value.object.keys()) |key| {
        var known = false;
        for (allowed) |candidate| {
            if (std.mem.eql(u8, key, candidate)) {
                known = true;
                break;
            }
        }
        if (!known) return key;
    }
    return null;
}

pub fn putString(obj: *std.json.Value, allocator: std.mem.Allocator, key: []const u8, value: []const u8) !void {
    try put(obj, allocator, key, string(value));
}

pub fn putOptionalString(obj: *std.json.Value, allocator: std.mem.Allocator, key: []const u8, value: ?[]const u8) !void {
    if (value) |s| {
        try putString(obj, allocator, key, s);
    } else {
        try put(obj, allocator, key, nullValue());
    }
}

pub fn putInt(obj: *std.json.Value, allocator: std.mem.Allocator, key: []const u8, value: i64) !void {
    try put(obj, allocator, key, integer(value));
}

pub fn putBool(obj: *std.json.Value, allocator: std.mem.Allocator, key: []const u8, value: bool) !void {
    try put(obj, allocator, key, boolean(value));
}

pub fn fail(code: []const u8, message: []const u8, hint: ?[]const u8) Outcome {
    return .{ .fail = .{
        .code = code,
        .message = message,
        .hint = hint,
        .retryable = false,
    } };
}

test "json helpers" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    var obj = object();
    try putString(&obj, a, "name", "zig-anything");
    try putInt(&obj, a, "count", 2);
    try putBool(&obj, a, "ok", true);

    try std.testing.expectEqualStrings("zig-anything", getString(obj, "name").?);
    try std.testing.expectEqual(@as(i64, 2), getInt(obj, "count").?);
    try std.testing.expectEqual(true, getBool(obj, "ok").?);
    try std.testing.expect(getString(obj, "missing") == null);

    try std.testing.expectEqualStrings("zig-anything", (try strictString(obj, "name")).?);
    try std.testing.expectEqual(@as(u64, 2), (try strictUint(obj, "count", 1, 10)).?);
    try std.testing.expectError(error.ExpectedString, strictString(obj, "count"));
    try std.testing.expectError(error.ExpectedInteger, strictUint(obj, "name", 0, 10));
    try std.testing.expectError(error.OutOfRange, strictUint(obj, "count", 3, 10));

    try std.testing.expect(unknownKey(obj, &.{ "name", "count", "ok" }) == null);
    try std.testing.expectEqualStrings("ok", unknownKey(obj, &.{ "name", "count" }).?);
}
