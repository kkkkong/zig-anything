const std = @import("std");

pub const SlugifyError = error{OutOfMemory};

/// ASCII-only slugify fixture. The contract is deliberately byte-observable:
///
/// 1. Drop non-ASCII bytes (the Python original encodes ascii/ignore).
/// 2. Lowercase ASCII A-Z.
/// 3. Keep ASCII a-z and 0-9.
/// 4. Collapse every non-empty run of other ASCII bytes to one '-'.
/// 5. Strip leading/trailing '-'.
///
/// The returned slice is owned by the caller and must be freed with the same
/// allocator.
pub fn slugify(allocator: std.mem.Allocator, input: []const u8) SlugifyError![]u8 {
    var out = std.array_list.Managed(u8).init(allocator);
    errdefer out.deinit();

    var last_dash = false;

    for (input) |byte| {
        if (byte >= 0x80) {
            // Non-ASCII: Python's ascii/ignore drops it entirely.
            continue;
        }

        if (byte >= 'a' and byte <= 'z') {
            try out.append(byte);
            last_dash = false;
        } else if (byte >= 'A' and byte <= 'Z') {
            try out.append(byte + ('a' - 'A'));
            last_dash = false;
        } else if (byte >= '0' and byte <= '9') {
            try out.append(byte);
            last_dash = false;
        } else if (out.items.len > 0 and !last_dash) {
            try out.append('-');
            last_dash = true;
        }
    }

    if (out.items.len > 0 and out.items[out.items.len - 1] == '-') {
        _ = out.pop();
    }

    return out.toOwnedSlice();
}

fn expectSlug(input: []const u8, expected: []const u8) !void {
    const result = try slugify(std.testing.allocator, input);
    defer std.testing.allocator.free(result);
    try std.testing.expectEqualStrings(expected, result);
}

test "slugify uses the caller allocator and frees cleanly" {
    const cases = [_]struct { input: []const u8, expected: []const u8 }{
        .{ .input = "", .expected = "" },
        .{ .input = "Hello, World!", .expected = "hello-world" },
        .{ .input = "  Hello   World  ", .expected = "hello-world" },
        .{ .input = "---", .expected = "" },
        .{ .input = "Café déjà vu", .expected = "caf-dj-vu" },
        .{ .input = "İstanbul", .expected = "stanbul" },
        .{ .input = "emoji 😀 test", .expected = "emoji-test" },
        .{ .input = "中文", .expected = "" },
        .{ .input = "a--b", .expected = "a-b" },
        .{ .input = "ABC123", .expected = "abc123" },
        .{ .input = "Zebra z 0", .expected = "zebra-z-0" },
        .{ .input = "foo_bar", .expected = "foo-bar" },
        .{ .input = "already-slug", .expected = "already-slug" },
        .{ .input = "a\nb\tc", .expected = "a-b-c" },
        .{ .input = "ß", .expected = "" },
        // Non-ASCII bytes are dropped, not treated as separators.
        .{ .input = "aé😀b", .expected = "ab" },
    };

    for (cases) |case| {
        const result = try slugify(std.testing.allocator, case.input);
        defer std.testing.allocator.free(result);
        try std.testing.expectEqualStrings(case.expected, result);
    }
}

test "helper keeps slugify behavior for one more input" {
    try expectSlug("Hello Helper", "hello-helper");
    try expectSlug("  spaced  out  ", "spaced-out");
}

test "slugify long input" {
    var input: [1024]u8 = undefined;
    var expected: [1024]u8 = undefined;
    @memset(&input, 'A');
    @memset(&expected, 'a');

    const result = try slugify(std.testing.allocator, &input);
    defer std.testing.allocator.free(result);
    try std.testing.expectEqual(@as(usize, 1024), result.len);
    try std.testing.expectEqualStrings(&expected, result);
}
