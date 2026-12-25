//! Canonical case identity for `cases.lock.json`/gate anti-tamper.
//!
//! `id = sha256(canonical_json({unit, fn, args, this, setup}))`. The expected
//! outcome, metadata, and schema version are deliberately excluded.

const std = @import("std");
const hash = @import("hash.zig");

pub fn canonicalHash(allocator: std.mem.Allocator, value: std.json.Value) ![]u8 {
    const canonical = try canonicalStringify(allocator, value);
    return hash.bytesSha256(allocator, canonical);
}

pub fn idForCase(
    allocator: std.mem.Allocator,
    unit: []const u8,
    case: std.json.Value,
) ![]u8 {
    if (case != .object) return error.CaseNotObject;

    var identity: std.json.ObjectMap = .empty;
    try identity.put(allocator, "unit", .{ .string = unit });
    if (case.object.get("fn")) |value| try identity.put(allocator, "fn", value);
    if (case.object.get("args")) |value| try identity.put(allocator, "args", value);
    if (case.object.get("this")) |value| try identity.put(allocator, "this", value);
    if (case.object.get("setup")) |value| try identity.put(allocator, "setup", value);

    return canonicalHash(allocator, .{ .object = identity });
}

/// Maximum container nesting accepted by the canonical writer. Callers that
/// accept untrusted JSON validate depth first; this is the independent guard
/// that keeps identity calculation from overflowing the stack.
pub const max_depth: usize = 128;

/// Canonical JSON: UTF-8, no whitespace, object keys sorted lexicographically
/// by UTF-8 bytes. Tagged numbers are already decimal strings.
pub fn canonicalStringify(allocator: std.mem.Allocator, value: std.json.Value) ![]u8 {
    var out = std.Io.Writer.Allocating.init(allocator);
    errdefer out.deinit();
    try canonicalWrite(allocator, value, &out.writer, 0);
    return out.toOwnedSlice();
}

fn canonicalWrite(
    allocator: std.mem.Allocator,
    value: std.json.Value,
    writer: *std.Io.Writer,
    depth: usize,
) !void {
    switch (value) {
        .object => |object| {
            if (depth >= max_depth) return error.DepthExceeded;
            const keys = try allocator.dupe([]const u8, object.keys());
            defer allocator.free(keys);
            std.mem.sort([]const u8, keys, {}, lessThanString);
            try writer.writeByte('{');
            for (keys, 0..) |key, index| {
                if (index != 0) try writer.writeByte(',');
                try writeJsonString(writer, key);
                try writer.writeByte(':');
                try canonicalWrite(allocator, object.get(key).?, writer, depth + 1);
            }
            try writer.writeByte('}');
        },
        .array => |array| {
            if (depth >= max_depth) return error.DepthExceeded;
            try writer.writeByte('[');
            for (array.items, 0..) |item, index| {
                if (index != 0) try writer.writeByte(',');
                try canonicalWrite(allocator, item, writer, depth + 1);
            }
            try writer.writeByte(']');
        },
        .string => |text| try writeJsonString(writer, text),
        else => try std.json.Stringify.value(value, .{}, writer),
    }
}

fn writeJsonString(writer: *std.Io.Writer, text: []const u8) !void {
    try std.json.Stringify.value(std.json.Value{ .string = text }, .{}, writer);
}

fn lessThanString(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.lessThan(u8, a, b);
}

test "canonical identity sorts object keys recursively" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const a = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"b\":1,\"a\":{\"d\":2,\"c\":3}}",
        .{ .allocate = .alloc_always },
    );
    const b = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"a\":{\"c\":3,\"d\":2},\"b\":1}",
        .{ .allocate = .alloc_always },
    );

    const canonical_a = try canonicalStringify(arena, a);
    const canonical_b = try canonicalStringify(arena, b);
    try std.testing.expectEqualStrings("{\"a\":{\"c\":3,\"d\":2},\"b\":1}", canonical_a);
    try std.testing.expectEqualStrings(canonical_a, canonical_b);
}

test "case id ignores outcome/meta and changes with args" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const first = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        \\{"v":1,"id":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","unit":"demo","fn":"ping","args":[],"expect":{"ok":{"t":"string","v":"a"}},"meta":{"lang":"python","runtime":"CPython","source_hash":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","provenance":"input"}}
    ,
        .{ .allocate = .alloc_always },
    );
    const second = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        \\{"id":"other","v":1,"unit":"demo","fn":"ping","args":[],"expect":{"ok":{"t":"string","v":"b"}},"meta":{"lang":"python","runtime":"CPython","source_hash":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","provenance":"test"}}
    ,
        .{ .allocate = .alloc_always },
    );
    const changed = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        \\{"v":1,"unit":"demo","fn":"ping","args":[{"t":"string","v":"x"}],"expect":{"ok":{"t":"null"}},"meta":{"lang":"python","runtime":"CPython","source_hash":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","provenance":"input"}}
    ,
        .{ .allocate = .alloc_always },
    );

    const id_first = try idForCase(arena, "demo", first);
    const id_second = try idForCase(arena, "demo", second);
    const id_changed = try idForCase(arena, "demo", changed);
    try std.testing.expectEqualStrings(id_first, id_second);
    try std.testing.expect(!std.mem.eql(u8, id_first, id_changed));
    try std.testing.expect(std.mem.startsWith(u8, id_first, "sha256:"));
}
