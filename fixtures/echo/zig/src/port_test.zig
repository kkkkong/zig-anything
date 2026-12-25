const std = @import("std");
const port = @import("port.zig");

fn exchange(allocator: std.mem.Allocator, request: []const u8) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    errdefer out.deinit();
    try port.handleLine(&out.writer, allocator, request);
    return out.toOwnedSlice();
}

fn response(allocator: std.mem.Allocator, request: []const u8) !std.json.Value {
    const bytes = try exchange(allocator, request);
    return std.json.parseFromSliceLeaky(
        std.json.Value,
        allocator,
        bytes,
        .{ .allocate = .alloc_always },
    );
}

fn expectEcho(allocator: std.mem.Allocator, request: []const u8, expected: []const u8) !void {
    const echoed = try response(allocator, request);
    try std.testing.expectEqualStrings(
        expected,
        echoed.object.get("ok").?.object.get("v").?.string,
    );
    try std.testing.expect(echoed.object.get("ok") != null);
}

test "echo returns tagged string and int values" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const hello = try response(
        allocator,
        "{\"id\":1,\"fn\":\"echo\",\"args\":[{\"t\":\"string\",\"v\":\"hello\"}]}",
    );
    try std.testing.expectEqualStrings(
        "hello",
        hello.object.get("ok").?.object.get("v").?.string,
    );

    const number = try response(
        allocator,
        "{\"id\":2,\"fn\":\"echo\",\"args\":[{\"t\":\"int\",\"v\":\"42\"}]}",
    );
    try std.testing.expectEqualStrings(
        "42",
        number.object.get("ok").?.object.get("v").?.string,
    );
}

test "echo returns tagged float values" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const pi = try response(
        allocator,
        "{\"id\":6,\"fn\":\"echo\",\"args\":[{\"t\":\"float\",\"v\":\"3.14159\"}]}",
    );
    try std.testing.expectEqualStrings(
        "3.14159",
        pi.object.get("ok").?.object.get("v").?.string,
    );

    const negative_zero = try response(
        allocator,
        "{\"id\":7,\"fn\":\"echo\",\"args\":[{\"t\":\"float\",\"v\":\"-0\"}]}",
    );
    try std.testing.expectEqualStrings(
        "-0",
        negative_zero.object.get("ok").?.object.get("v").?.string,
    );
}

test "ping and errors are stable" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const pong = try response(allocator, "{\"id\":3,\"fn\":\"ping\"}");
    try std.testing.expectEqualStrings(
        "pong",
        pong.object.get("ok").?.object.get("v").?.string,
    );

    const missing = try response(
        allocator,
        "{\"id\":4,\"fn\":\"echo\",\"args\":[]}",
    );
    try std.testing.expectEqualStrings(
        "echo() missing 1 required positional argument: 'value'",
        missing.object.get("err").?.object.get("message").?.string,
    );

    const unsupported = try response(
        allocator,
        "{\"id\":5,\"fn\":\"nope\",\"args\":[]}",
    );
    try std.testing.expectEqualStrings(
        "unsupported function: nope",
        unsupported.object.get("err").?.object.get("message").?.string,
    );
}

test "helper-driven echo keeps float values" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    try expectEcho(
        allocator,
        "{\"id\":8,\"fn\":\"echo\",\"args\":[{\"t\":\"float\",\"v\":\"2.5\"}]}",
        "2.5",
    );
}
