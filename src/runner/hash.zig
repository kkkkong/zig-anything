//! SHA-256 helpers for the runner's `port_hash` evidence.
//!
//! The hash is always taken over the port binary that was actually spawned, not
//! over the source tree, so a rebuilt artifact invalidates old evidence.

const std = @import("std");

/// Returns a caller-owned `"sha256:<64 lowercase hex>"` string.
pub fn bytesSha256(allocator: std.mem.Allocator, bytes: []const u8) std.mem.Allocator.Error![]u8 {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update(bytes);
    var digest: [32]u8 = undefined;
    hasher.final(&digest);

    const hex = std.fmt.bytesToHex(digest, .lower);
    return std.fmt.allocPrint(allocator, "sha256:{s}", .{hex});
}

/// Hashes a file by path. The caller owns the returned string.
pub fn fileSha256(
    allocator: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
) ![]u8 {
    const bytes = try std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(1024 * 1024 * 1024));
    defer allocator.free(bytes);
    return bytesSha256(allocator, bytes);
}

/// Hashes an ordered bundle of source file contents. Only bytes are hashed, so
/// the evidence is independent of the checkout's absolute path. The unit
/// registry fixes the file order. This covers a driver plus its imported local
/// modules without hashing the interpreter.
pub fn filesSha256(
    allocator: std.mem.Allocator,
    io: std.Io,
    paths: []const []const u8,
) ![]u8 {
    if (paths.len == 0) return error.NoSourceFiles;

    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    for (paths) |path| {
        const bytes = try std.Io.Dir.cwd().readFileAlloc(
            io,
            path,
            allocator,
            .limited(1024 * 1024 * 1024),
        );
        hasher.update(bytes);
        hasher.update(&.{0});
        allocator.free(bytes);
    }
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    const hex = std.fmt.bytesToHex(digest, .lower);
    return std.fmt.allocPrint(allocator, "sha256:{s}", .{hex});
}

/// Best-effort hash for an argv when the executable cannot be read as a file
/// (for example when the port is resolved through `PATH`). This keeps the
/// evidence field schema-valid while making the fallback explicit at call
/// sites.
pub fn argvSha256(allocator: std.mem.Allocator, argv: []const []const u8) std.mem.Allocator.Error![]u8 {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    for (argv, 0..) |arg, index| {
        if (index != 0) hasher.update(&.{0});
        hasher.update(arg);
    }
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    const hex = std.fmt.bytesToHex(digest, .lower);
    return std.fmt.allocPrint(allocator, "sha256:{s}", .{hex});
}

test "sha256 of abc matches the FIPS vector" {
    const got = try bytesSha256(std.testing.allocator, "abc");
    defer std.testing.allocator.free(got);
    try std.testing.expectEqualStrings(
        "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        got,
    );
}

test "filesSha256 covers source bundles in order" {
    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const first = try std.fs.path.join(std.testing.allocator, &.{
        ".zig-cache/tmp",
        tmp.sub_path[0..],
        "a.py",
    });
    defer std.testing.allocator.free(first);
    const second = try std.fs.path.join(std.testing.allocator, &.{
        ".zig-cache/tmp",
        tmp.sub_path[0..],
        "b.py",
    });
    defer std.testing.allocator.free(second);

    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = first, .data = "a" });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = second, .data = "b" });

    const forward = try filesSha256(std.testing.allocator, io, &.{ first, second });
    defer std.testing.allocator.free(forward);
    const reverse = try filesSha256(std.testing.allocator, io, &.{ second, first });
    defer std.testing.allocator.free(reverse);
    try std.testing.expect(!std.mem.eql(u8, forward, reverse));
    try std.testing.expect(std.mem.startsWith(u8, forward, "sha256:"));
}

test "argv hash separates arguments" {
    const a = try argvSha256(std.testing.allocator, &.{ "ab", "c" });
    defer std.testing.allocator.free(a);
    const b = try argvSha256(std.testing.allocator, &.{ "a", "bc" });
    defer std.testing.allocator.free(b);
    try std.testing.expect(!std.mem.eql(u8, a, b));
}
