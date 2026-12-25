const std = @import("std");
const tool = @import("tool.zig");
const version = @import("version.zig");

pub const Info = struct {
    version: []const u8,
    zig_exe: ?[]const u8 = null,
    std_dir: ?[]const u8 = null,
    lib_dir: ?[]const u8 = null,
    global_cache_dir: ?[]const u8 = null,
};

/// Locate the pinned Zig toolchain through PATH or ZIG_EXE.
///
/// `zig env` emits ZON, not JSON, in 0.17.1. We deliberately parse only the
/// fields we need instead of depending on a ZON parser. ZON string escapes are
/// decoded because Windows paths contain backslashes.
pub fn detect(ctx: *tool.Context) !?Info {
    const exe = ctx.environ_map.get("ZIG_EXE") orelse "zig";

    const version_result = std.process.run(ctx.gpa, ctx.io, .{
        .argv = &[_][]const u8{ exe, "version" },
        .stdout_limit = .limited(4096),
        .stderr_limit = .limited(4096),
        .timeout = .{ .duration = .{
            .raw = .{ .nanoseconds = 10 * std.time.ns_per_s },
            .clock = .awake,
        } },
    }) catch return null;
    defer ctx.gpa.free(version_result.stdout);
    defer ctx.gpa.free(version_result.stderr);

    if (!version_result.term.success()) return null;

    const found_version = try ctx.arena.dupe(
        u8,
        std.mem.trim(u8, version_result.stdout, " \t\r\n"),
    );

    const env_result = std.process.run(ctx.gpa, ctx.io, .{
        .argv = &[_][]const u8{ exe, "env" },
        .stdout_limit = .limited(256 * 1024),
        .stderr_limit = .limited(64 * 1024),
        .timeout = .{ .duration = .{
            .raw = .{ .nanoseconds = 10 * std.time.ns_per_s },
            .clock = .awake,
        } },
    }) catch {
        return .{ .version = found_version, .zig_exe = try ctx.arena.dupe(u8, exe) };
    };
    defer ctx.gpa.free(env_result.stdout);
    defer ctx.gpa.free(env_result.stderr);

    if (!env_result.term.success()) {
        return .{ .version = found_version, .zig_exe = try ctx.arena.dupe(u8, exe) };
    }

    return .{
        .version = found_version,
        .zig_exe = (try parseField(ctx.arena, env_result.stdout, ".zig_exe")) orelse
            try ctx.arena.dupe(u8, exe),
        .std_dir = try parseField(ctx.arena, env_result.stdout, ".std_dir"),
        .lib_dir = try parseField(ctx.arena, env_result.stdout, ".lib_dir"),
        .global_cache_dir = try parseField(ctx.arena, env_result.stdout, ".global_cache_dir"),
    };
}

fn parseField(allocator: std.mem.Allocator, text: []const u8, field: []const u8) !?[]const u8 {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \t\r");
        if (!std.mem.startsWith(u8, line, field)) continue;

        const first_quote = std.mem.indexOfScalar(u8, line, '"') orelse continue;
        const last_quote = std.mem.lastIndexOfScalar(u8, line, '"') orelse continue;
        if (last_quote <= first_quote) continue;

        return try unescapeZonString(allocator, line[first_quote + 1 .. last_quote]);
    }
    return null;
}

fn unescapeZonString(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    var out = try allocator.alloc(u8, input.len);
    var input_index: usize = 0;
    var out_index: usize = 0;

    while (input_index < input.len) : (input_index += 1) {
        if (input[input_index] == '\\' and input_index + 1 < input.len) {
            input_index += 1;
            out[out_index] = switch (input[input_index]) {
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                '\\' => '\\',
                '"' => '"',
                else => input[input_index],
            };
        } else {
            out[out_index] = input[input_index];
        }
        out_index += 1;
    }

    return out[0..out_index];
}

pub fn isPinned(info: *const Info) bool {
    return std.mem.eql(u8, info.version, version.zig_version);
}

test "parse zig env fields" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    const sample =
        \\.{
        \\    .zig_exe = "C:\\zig\\zig.exe",
        \\    .std_dir = "C:\\zig\\lib\\std",
        \\    .global_cache_dir = "C:\\zig\\cache",
        \\    .version = "0.17.1",
        \\}
    ;

    try std.testing.expectEqualStrings("C:\\zig\\zig.exe", (try parseField(a, sample, ".zig_exe")).?);
    try std.testing.expectEqualStrings("C:\\zig\\lib\\std", (try parseField(a, sample, ".std_dir")).?);
    try std.testing.expectEqualStrings("C:\\zig\\cache", (try parseField(a, sample, ".global_cache_dir")).?);
    try std.testing.expect((try parseField(a, sample, ".missing")) == null);
}
