//! Structural comparison for the tagged JSON values spoken by the fixture
//! drivers.
//!
//! Rules (from RUNNER_CONTRACT.md):
//!   - object key order is irrelevant;
//!   - array order is relevant;
//!   - strings compare byte-for-byte;
//!   - integers compare numerically;
//!   - floats compare by IEEE-754 bits by default;
//!   - `null` is distinct from a missing key;
//!   - the first differing path is reported in `$`-notation.

const std = @import("std");

pub const Kind = enum {
    value,
    type,
    length,
    host_error,
    effect,
    exit,
    missing,
    extra,
};

pub const Mismatch = struct {
    kind: Kind,
    /// JSON path such as `$.err.name`.
    path: []const u8,
    /// The value at `path`, wrapped as a tagged value by consumers.
    expected: std.json.Value,
    actual: std.json.Value,
    /// Grouping key; stable for the same kind/path/shape across cases.
    signature: []const u8,
};

pub const Collector = struct {
    allocator: std.mem.Allocator,
    mismatches: std.array_list.Managed(Mismatch),
    path: std.array_list.Managed(u8),

    pub fn init(allocator: std.mem.Allocator) !Collector {
        var path = std.array_list.Managed(u8).init(allocator);
        errdefer path.deinit();
        try path.append('$');
        return .{
            .allocator = allocator,
            .mismatches = std.array_list.Managed(Mismatch).init(allocator),
            .path = path,
        };
    }

    pub fn deinit(self: *Collector) void {
        for (self.mismatches.items) |mismatch| {
            self.allocator.free(mismatch.path);
            self.allocator.free(mismatch.signature);
        }
        self.mismatches.deinit();
        self.path.deinit();
    }

    pub fn compare(self: *Collector, expected: std.json.Value, actual: std.json.Value) !void {
        try self.compareValue(expected, actual, false, false);
    }

    pub fn items(self: *const Collector) []const Mismatch {
        return self.mismatches.items;
    }

    fn compareValue(
        self: *Collector,
        expected: std.json.Value,
        actual: std.json.Value,
        expected_absent: bool,
        actual_absent: bool,
    ) !void {
        if (expected_absent or actual_absent) {
            try self.add(.missing, expected, actual, expected_absent, actual_absent);
            return;
        }

        if (std.meta.activeTag(expected) != std.meta.activeTag(actual)) {
            try self.add(.type, expected, actual, false, false);
            return;
        }

        switch (expected) {
            .null => {},
            .bool => |left| {
                if (left != actual.bool) try self.add(.value, expected, actual, false, false);
            },
            .integer => |left| {
                if (left != actual.integer) try self.add(.value, expected, actual, false, false);
            },
            .float => |left| {
                const left_bits: u64 = @bitCast(left);
                const right_bits: u64 = @bitCast(actual.float);
                if (left_bits != right_bits) try self.add(.value, expected, actual, false, false);
            },
            .number_string => |left| {
                if (!std.mem.eql(u8, left, actual.number_string)) {
                    try self.add(.value, expected, actual, false, false);
                }
            },
            .string => |left| {
                if (!std.mem.eql(u8, left, actual.string)) {
                    try self.add(.value, expected, actual, false, false);
                }
            },
            .array => |left| {
                const right = actual.array;
                if (left.items.len != right.items.len) {
                    try self.add(.length, expected, actual, false, false);
                    return;
                }
                for (left.items, right.items, 0..) |left_item, right_item, index| {
                    try self.path.append('[');
                    const mark = self.path.items.len;
                    var digits: [32]u8 = undefined;
                    const rendered = std.fmt.bufPrint(&digits, "{d}", .{index}) catch unreachable;
                    try self.path.appendSlice(rendered);
                    try self.path.append(']');
                    defer self.path.shrinkRetainingCapacity(mark - 1);

                    try self.compareValue(left_item, right_item, false, false);
                }
            },
            .object => |left| {
                const right = actual.object;

                var it = left.iterator();
                while (it.next()) |entry| {
                    const key = entry.key_ptr.*;
                    const mark = self.path.items.len;
                    try self.pushKey(key);
                    defer self.path.shrinkRetainingCapacity(mark);

                    if (right.get(key)) |right_value| {
                        try self.compareValue(entry.value_ptr.*, right_value, false, false);
                    } else {
                        try self.compareValue(entry.value_ptr.*, .null, false, true);
                    }
                }

                var right_it = right.iterator();
                while (right_it.next()) |entry| {
                    const key = entry.key_ptr.*;
                    if (left.contains(key)) continue;

                    const mark = self.path.items.len;
                    try self.pushKey(key);
                    defer self.path.shrinkRetainingCapacity(mark);
                    try self.compareValue(.null, entry.value_ptr.*, true, false);
                }
            },
        }
    }

    fn add(
        self: *Collector,
        kind: Kind,
        expected: std.json.Value,
        actual: std.json.Value,
        expected_absent: bool,
        actual_absent: bool,
    ) !void {
        const path = try self.allocator.dupe(u8, self.path.items);
        errdefer self.allocator.free(path);

        const base_kind = if (kind == .missing and !expected_absent)
            Kind.missing
        else if (kind == .missing)
            Kind.extra
        else
            kind;

        // Any difference inside an error object groups as an error shape, even
        // when the concrete leaf is a string/type/length difference.
        const effective_kind = if (kindForPath(path) == .host_error) Kind.host_error else base_kind;
        const expected_desc = if (expected_absent) "absent" else describe(expected, effective_kind);
        const actual_desc = if (actual_absent) "absent" else describe(actual, effective_kind);
        const signature_kind = signatureKind(effective_kind, path);
        const signature = try std.fmt.allocPrint(
            self.allocator,
            "kind={s}|path={s}|expected={s}|actual={s}",
            .{ signature_kind, path, expected_desc, actual_desc },
        );
        errdefer self.allocator.free(signature);

        try self.mismatches.append(.{
            .kind = effective_kind,
            .path = path,
            .expected = expected,
            .actual = actual,
            .signature = signature,
        });
    }

    fn pushKey(self: *Collector, key: []const u8) !void {
        if (isSimpleKey(key)) {
            try self.path.append('.');
            try self.path.appendSlice(key);
        } else {
            try self.path.appendSlice("[\"");
            for (key) |byte| {
                switch (byte) {
                    '"' => try self.path.appendSlice("\\\""),
                    '\\' => try self.path.appendSlice("\\\\"),
                    else => try self.path.append(byte),
                }
            }
            try self.path.appendSlice("\"]");
        }
    }
};

pub fn collect(
    allocator: std.mem.Allocator,
    expected: std.json.Value,
    actual: std.json.Value,
) ![]Mismatch {
    var collector = try Collector.init(allocator);
    errdefer collector.deinit();
    try collector.compare(expected, actual);

    const result = try allocator.dupe(Mismatch, collector.mismatches.items);
    // Ownership moves to the caller; release only the collector's bookkeeping.
    collector.mismatches.deinit();
    collector.path.deinit();
    return result;
}

pub fn freeMismatches(allocator: std.mem.Allocator, mismatches: []Mismatch) void {
    for (mismatches) |mismatch| {
        allocator.free(mismatch.path);
        allocator.free(mismatch.signature);
    }
    allocator.free(mismatches);
}

pub fn eql(a: std.json.Value, b: std.json.Value) bool {
    var arena_state = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena_state.deinit();
    var collector = Collector.init(arena_state.allocator()) catch return false;
    defer collector.deinit();
    collector.compare(a, b) catch return false;
    return collector.mismatches.items.len == 0;
}

fn isSimpleKey(key: []const u8) bool {
    if (key.len == 0) return false;
    for (key) |byte| {
        const ok = (byte >= 'a' and byte <= 'z') or
            (byte >= 'A' and byte <= 'Z') or
            (byte >= '0' and byte <= '9') or
            byte == '_';
        if (!ok) return false;
    }
    return true;
}

fn signatureKind(kind: Kind, path: []const u8) []const u8 {
    if (kind != .host_error) return @tagName(kind);
    if (std.mem.endsWith(u8, path, ".name")) return "error_name";
    if (std.mem.endsWith(u8, path, ".message")) return "error_message";
    return "error";
}

/// The `mismatch.kind` value used in the diff result schema.
pub fn outputName(kind: Kind) []const u8 {
    return if (kind == .host_error) "error" else @tagName(kind);
}

fn describe(value: std.json.Value, kind: Kind) []const u8 {
    if (kind == .host_error) {
        if (value == .string) return value.string;
    }
    return typeName(value);
}

pub fn typeName(value: std.json.Value) []const u8 {
    return switch (value) {
        .null => "null",
        .bool => "bool",
        .integer => "int",
        .float => "float",
        .number_string => "number_string",
        .string => "string",
        .array => "array",
        .object => |object| blk: {
            if (object.get("t")) |tag| {
                if (tag == .string) break :blk tag.string;
            }
            break :blk "object";
        },
    };
}

/// Returns the mismatch kind for a concrete JSON path. Error fields are
/// classified as `error` so a diff groups by the error shape, not by the
/// surrounding transport line.
pub fn kindForPath(path: []const u8) Kind {
    if (std.mem.indexOf(u8, path, ".err.") != null or std.mem.eql(u8, path, "$.err")) {
        return .host_error;
    }
    return .value;
}

test "key order and whitespace do not matter" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const a = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"id\":1,\"ok\":{\"t\":\"string\",\"v\":\"hello\"}}",
        .{ .allocate = .alloc_always },
    );
    const b = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"ok\":{\"v\":\"hello\",\"t\":\"string\"},\"id\":1}",
        .{ .allocate = .alloc_always },
    );

    const mismatches = try collect(arena, a, b);
    try std.testing.expectEqual(@as(usize, 0), mismatches.len);
}

test "value mismatch reports the exact path and signature" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const a = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"ok\":{\"t\":\"string\",\"v\":\"hello\"}}",
        .{ .allocate = .alloc_always },
    );
    const b = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"ok\":{\"t\":\"string\",\"v\":\"hullo\"}}",
        .{ .allocate = .alloc_always },
    );

    const mismatches = try collect(arena, a, b);
    try std.testing.expectEqual(@as(usize, 1), mismatches.len);
    try std.testing.expectEqualStrings("$.ok.v", mismatches[0].path);
    try std.testing.expectEqual(Kind.value, mismatches[0].kind);
    try std.testing.expectEqualStrings(
        "kind=value|path=$.ok.v|expected=string|actual=string",
        mismatches[0].signature,
    );
}

test "error name mismatch is classified as error" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const a = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"err\":{\"t\":\"error\",\"name\":\"TypeError\",\"message\":\"m\",\"code\":null,\"fields\":{}}}",
        .{ .allocate = .alloc_always },
    );
    const b = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"err\":{\"t\":\"error\",\"name\":\"ValueError\",\"message\":\"m\",\"code\":null,\"fields\":{}}}",
        .{ .allocate = .alloc_always },
    );

    const mismatches = try collect(arena, a, b);
    try std.testing.expectEqual(@as(usize, 1), mismatches.len);
    try std.testing.expectEqualStrings("$.err.name", mismatches[0].path);
    try std.testing.expectEqual(Kind.host_error, mismatches[0].kind);
    try std.testing.expectEqualStrings(
        "kind=error_name|path=$.err.name|expected=TypeError|actual=ValueError",
        mismatches[0].signature,
    );
}

test "missing and extra keys are distinct" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const a = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"ok\":{\"t\":\"string\",\"v\":\"x\"}}",
        .{ .allocate = .alloc_always },
    );
    const b = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"ok\":{\"t\":\"string\",\"v\":\"x\",\"extra\":1}}",
        .{ .allocate = .alloc_always },
    );

    const mismatches = try collect(arena, a, b);
    try std.testing.expectEqual(@as(usize, 1), mismatches.len);
    try std.testing.expectEqual(Kind.extra, mismatches[0].kind);
    try std.testing.expectEqualStrings("$.ok.extra", mismatches[0].path);
    try std.testing.expectEqualStrings(
        "kind=extra|path=$.ok.extra|expected=absent|actual=int",
        mismatches[0].signature,
    );
}

test "non-identifier object keys use bracket paths" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const a = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"ok\":{\"t\":\"string\",\"v\":\"x\"}}",
        .{ .allocate = .alloc_always },
    );
    const b = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"ok\":{\"t\":\"string\",\"v\":\"x\",\"a b\":1}}",
        .{ .allocate = .alloc_always },
    );

    const mismatches = try collect(arena, a, b);
    try std.testing.expectEqual(@as(usize, 1), mismatches.len);
    try std.testing.expectEqualStrings("$.ok[\"a b\"]", mismatches[0].path);
}

test "array order matters" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const a = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"ok\":{\"t\":\"array\",\"v\":[1,2]}}",
        .{ .allocate = .alloc_always },
    );
    const b = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"ok\":{\"t\":\"array\",\"v\":[2,1]}}",
        .{ .allocate = .alloc_always },
    );

    const mismatches = try collect(arena, a, b);
    try std.testing.expectEqual(@as(usize, 2), mismatches.len);
    try std.testing.expectEqualStrings("$.ok.v[0]", mismatches[0].path);
}
