//! Small atomic file writer: temp in the target directory, then rename.
//! Errors never leave a partial target; a failed attempt removes its temp.

const std = @import("std");

pub fn writeFile(
    io: std.Io,
    allocator: std.mem.Allocator,
    output_path: []const u8,
    bytes: []const u8,
) !void {
    var suffix: [8]u8 = undefined;
    io.random(&suffix);
    const suffix_hex = std.fmt.bytesToHex(suffix, .lower);
    const temp_path = try std.fmt.allocPrint(allocator, "{s}.tmp.{s}", .{ output_path, suffix_hex });
    defer allocator.free(temp_path);

    delete(io, temp_path) catch {};
    errdefer delete(io, temp_path) catch {};

    {
        var file = (if (std.fs.path.isAbsolute(temp_path))
            std.Io.Dir.createFileAbsolute(io, temp_path, .{})
        else
            std.Io.Dir.cwd().createFile(io, temp_path, .{})) catch |err| return err;
        defer file.close(io);
        try file.writeStreamingAll(io, bytes);
    }

    if (std.fs.path.isAbsolute(temp_path) and std.fs.path.isAbsolute(output_path)) {
        try std.Io.Dir.renameAbsolute(temp_path, output_path, io);
    } else {
        try std.Io.Dir.cwd().rename(temp_path, std.Io.Dir.cwd(), output_path, io);
    }
}

fn delete(io: std.Io, path: []const u8) !void {
    return if (std.fs.path.isAbsolute(path))
        std.Io.Dir.deleteFileAbsolute(io, path)
    else
        std.Io.Dir.cwd().deleteFile(io, path);
}

/// Atomically writes `name` relative to an already-opened directory handle.
/// Temp file and rename both use the handle, so a path swap above the handle
/// cannot redirect the write.
pub fn writeFileAt(
    dir: std.Io.Dir,
    io: std.Io,
    allocator: std.mem.Allocator,
    name: []const u8,
    bytes: []const u8,
) !void {
    var suffix: [8]u8 = undefined;
    io.random(&suffix);
    const suffix_hex = std.fmt.bytesToHex(suffix, .lower);
    const temp_name = try std.fmt.allocPrint(allocator, "{s}.tmp.{s}", .{ name, suffix_hex });

    dir.deleteFile(io, temp_name) catch {};
    errdefer dir.deleteFile(io, temp_name) catch {};

    {
        var file = try dir.createFile(io, temp_name, .{});
        defer file.close(io);
        try file.writeStreamingAll(io, bytes);
    }

    try dir.rename(temp_name, dir, name, io);
}
