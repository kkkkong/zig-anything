//! Central realpath-based path jail for tool inputs, outputs, and temp dirs.
//!
//! Every root is canonicalized once. Inputs are resolved with realpath and
//! must be regular files inside the canonical root. Outputs resolve their
//! deepest existing ancestor with realpath, reject final symlinks, and write
//! through an opened directory handle. On Windows, path comparisons are
//! case-insensitive and accept both separators; junction/reparse points are
//! resolved by `realPathFileAlloc`.

const std = @import("std");
const builtin = @import("builtin");
const atomic_write = @import("atomic_write.zig");

const max_backup_bytes: usize = 256 * 1024 * 1024;

pub const WriteOptions = struct {
    backup: bool = false,
};

fn trimTrailingSlashes(buffer: []u8, len_in: usize) usize {
    var len = len_in;
    while (len > 1 and buffer[len - 1] == '/') {
        if (len == 3 and buffer[1] == ':') break;
        len -= 1;
    }
    return len;
}

fn normalizeInto(buffer: []u8, input: []const u8) ?usize {
    if (input.len > buffer.len) return null;
    for (input, 0..) |raw, index| {
        buffer[index] = if (raw == '\\') '/' else raw;
    }
    return trimTrailingSlashes(buffer, input.len);
}

fn asciiEqlIgnoreCase(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |lhs, rhs| {
        const l = if (lhs >= 'A' and lhs <= 'Z') lhs + ('a' - 'A') else lhs;
        const r = if (rhs >= 'A' and rhs <= 'Z') rhs + ('a' - 'A') else rhs;
        if (l != r) return false;
    }
    return true;
}

fn pathsEqual(a: []const u8, b: []const u8) bool {
    if (builtin.os.tag == .windows) return asciiEqlIgnoreCase(a, b);
    return std.mem.eql(u8, a, b);
}

/// Path-prefix containment with a component boundary, case-insensitive on
/// Windows. Both paths may be relative or absolute as long as they use the
/// same base.
pub fn pathWithin(base: []const u8, candidate: []const u8) bool {
    if (base.len == 0 or candidate.len == 0) return false;
    var base_buf: [4096]u8 = undefined;
    var cand_buf: [4096]u8 = undefined;
    const base_len = normalizeInto(&base_buf, base) orelse return false;
    const cand_len = normalizeInto(&cand_buf, candidate) orelse return false;
    const b = base_buf[0..base_len];
    const c = cand_buf[0..cand_len];
    if (b.len == c.len) return pathsEqual(b, c);
    if (c.len < b.len) return false;
    const prefix = c[0..b.len];
    if (!pathsEqual(b, prefix)) return false;
    if (b[b.len - 1] == '/') return true;
    return c[b.len] == '/';
}

pub fn samePath(a: []const u8, b: []const u8) bool {
    var a_buf: [4096]u8 = undefined;
    var b_buf: [4096]u8 = undefined;
    const a_len = normalizeInto(&a_buf, a) orelse return false;
    const b_len = normalizeInto(&b_buf, b) orelse return false;
    return pathsEqual(a_buf[0..a_len], b_buf[0..b_len]);
}

/// Returns a `/`-separated path relative to `root` (canonical or lexical).
pub fn relativeToRoot(arena: std.mem.Allocator, root: []const u8, abs: []const u8) ![]const u8 {
    var root_buf: [4096]u8 = undefined;
    var abs_buf: [4096]u8 = undefined;
    const root_norm = try normalizePathBuf(&root_buf, root);
    const abs_norm = try normalizePathBuf(&abs_buf, abs);
    if (samePath(root_norm, abs_norm)) return arena.dupe(u8, ".");
    if (!pathWithin(root_norm, abs_norm)) return error.PathOutsideRoot;
    var start = root_norm.len;
    if (start < abs_norm.len and abs_norm[start] == '/') start += 1;
    return arena.dupe(u8, abs_norm[start..]);
}

fn normalizePathBuf(buffer: []u8, input: []const u8) ![]const u8 {
    if (input.len > buffer.len) return error.NameTooLong;
    for (input, 0..) |raw, index| buffer[index] = if (raw == '\\') '/' else raw;
    return buffer[0..trimTrailingSlashes(buffer, input.len)];
}

/// Canonical absolute root, or null when the path does not exist or is not a
/// directory. Symlinks/junctions in the root itself are resolved.
pub fn canonicalRoot(arena: std.mem.Allocator, io: std.Io, requested: []const u8) !?[]const u8 {
    if (requested.len == 0) return null;
    const cwd = try std.process.currentPathAlloc(io, arena);
    const absolute = try std.fs.path.resolveAlloc(arena, &.{ cwd, requested });
    const stat = std.Io.Dir.cwd().statFile(io, absolute, .{}) catch |err| switch (err) {
        error.FileNotFound, error.NotDir, error.AccessDenied, error.PermissionDenied => return null,
        else => return err,
    };
    if (stat.kind != .directory) return null;
    const canonical = std.Io.Dir.cwd().realPathFileAlloc(io, absolute, arena) catch |err| switch (err) {
        error.FileNotFound, error.NotDir => return null,
        else => return err,
    };
    return canonical;
}

pub fn lexicalAbsolute(arena: std.mem.Allocator, root: []const u8, requested: []const u8) ![]const u8 {
    if (std.fs.path.isAbsolute(requested)) {
        return std.fs.path.resolveAlloc(arena, &.{requested});
    }
    return std.fs.path.resolveAlloc(arena, &.{ root, requested });
}

/// Resolves an existing input through realpath and requires a regular file
/// inside the canonical root. In-root symlinks are allowed because the jail
/// check is applied to the resolved target.
pub fn resolveInputFile(
    arena: std.mem.Allocator,
    io: std.Io,
    root: []const u8,
    requested: []const u8,
) ![]const u8 {
    if (requested.len == 0) return error.PathNotFound;
    const absolute = try lexicalAbsolute(arena, root, requested);
    // Reject lexical escapes before touching the filesystem so a missing
    // outside path and an existing outside path behave identically.
    if (!pathWithin(root, absolute)) return error.PathOutsideRoot;
    const canonical_z = std.Io.Dir.cwd().realPathFileAlloc(io, absolute, arena) catch |err| switch (err) {
        error.FileNotFound, error.NotDir, error.SymLinkLoop => return error.PathNotFound,
        else => return err,
    };
    const canonical: []const u8 = canonical_z;
    if (!pathWithin(root, canonical)) return error.PathOutsideRoot;
    const stat = std.Io.Dir.cwd().statFile(io, canonical, .{}) catch |err| switch (err) {
        error.FileNotFound, error.NotDir => return error.PathNotFound,
        else => return err,
    };
    return switch (stat.kind) {
        .file => canonical,
        .directory => error.IsDirectory,
        else => error.NotRegularFile,
    };
}

/// Reads an existing regular file inside the root; returns null when missing.
/// Escaping paths and non-regular files return errors instead of reading.
pub fn readFileIfExists(
    io: std.Io,
    allocator: std.mem.Allocator,
    root: []const u8,
    requested: []const u8,
    max_bytes: usize,
) !?[]u8 {
    const canonical = resolveInputFile(allocator, io, root, requested) catch |err| switch (err) {
        error.PathNotFound => return null,
        else => return err,
    };
    return std.Io.Dir.cwd().readFileAlloc(io, canonical, allocator, .limited(max_bytes)) catch |err| switch (err) {
        error.FileNotFound, error.NotDir => null,
        else => return err,
    };
}

pub fn readFile(
    io: std.Io,
    allocator: std.mem.Allocator,
    root: []const u8,
    requested: []const u8,
    max_bytes: usize,
) ![]u8 {
    const canonical = try resolveInputFile(allocator, io, root, requested);
    return std.Io.Dir.cwd().readFileAlloc(io, canonical, allocator, .limited(max_bytes));
}

/// Returns true only for a regular file inside root. Missing, directories,
/// devices, or escaping symlinks return false.
pub fn isRegularFileInside(io: std.Io, arena: std.mem.Allocator, root: []const u8, requested: []const u8) bool {
    _ = resolveInputFile(arena, io, root, requested) catch return false;
    return true;
}

pub fn fileSizeInside(io: std.Io, arena: std.mem.Allocator, root: []const u8, requested: []const u8) ?u64 {
    const canonical = resolveInputFile(arena, io, root, requested) catch return null;
    const stat = std.Io.Dir.cwd().statFile(io, canonical, .{}) catch return null;
    if (stat.kind != .file) return null;
    return stat.size;
}

const ResolvedComponent = enum { directory, symlink };

fn classifyComponent(
    io: std.Io,
    candidate: []const u8,
) !ResolvedComponent {
    const st = std.Io.Dir.cwd().statFile(io, candidate, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound, error.NotDir => return error.PathNotFound,
        else => return err,
    };
    if (st.kind == .directory) return .directory;
    if (st.kind == .sym_link) return .symlink;
    return error.NotDir;
}

fn resolveExistingDirComponent(
    arena: std.mem.Allocator,
    io: std.Io,
    root: []const u8,
    candidate: []const u8,
) ![]const u8 {
    const resolved_z = std.Io.Dir.cwd().realPathFileAlloc(io, candidate, arena) catch |err| switch (err) {
        error.FileNotFound, error.NotDir, error.SymLinkLoop => return error.PathOutsideRoot,
        else => return err,
    };
    const resolved: []const u8 = resolved_z;
    if (!pathWithin(root, resolved)) return error.PathOutsideRoot;
    const stat = std.Io.Dir.cwd().statFile(io, resolved, .{}) catch |err| switch (err) {
        error.FileNotFound, error.NotDir => return error.PathOutsideRoot,
        else => return err,
    };
    if (stat.kind != .directory) return error.NotDir;
    return resolved;
}

/// Ensures an output directory exists under root without following any
/// symlink/junction component that leaves root. Returns the canonical path of
/// the verified directory. Missing components are created one at a time and
/// re-checked.
pub fn ensureOutputDir(
    arena: std.mem.Allocator,
    io: std.Io,
    root: []const u8,
    target: []const u8,
) ![]const u8 {
    const absolute = try std.fs.path.resolveAlloc(arena, &.{target});
    if (!pathWithin(root, absolute)) return error.PathOutsideRoot;
    const rel = try relativeToRoot(arena, root, absolute);
    if (std.mem.eql(u8, rel, ".")) return root;

    var prefix: []const u8 = root;
    var parts = std.mem.splitScalar(u8, rel, '/');
    while (parts.next()) |segment| {
        if (segment.len == 0 or std.mem.eql(u8, segment, ".")) continue;
        if (std.mem.eql(u8, segment, "..")) return error.PathOutsideRoot;
        const candidate = try std.fs.path.join(arena, &.{ prefix, segment });
        const kind = classifyComponent(io, candidate) catch |err| switch (err) {
            error.PathNotFound => blk: {
                std.Io.Dir.cwd().createDir(io, candidate, .default_dir) catch |create_err| switch (create_err) {
                    error.PathAlreadyExists => {},
                    else => return create_err,
                };
                break :blk classifyComponent(io, candidate) catch |stat_err| switch (stat_err) {
                    error.PathNotFound => return error.PathOutsideRoot,
                    else => return stat_err,
                };
            },
            else => return err,
        };
        switch (kind) {
            .directory => prefix = candidate,
            .symlink => prefix = try resolveExistingDirComponent(arena, io, root, candidate),
        }
    }
    const resolved_z = std.Io.Dir.cwd().realPathFileAlloc(io, prefix, arena) catch |err| switch (err) {
        error.FileNotFound, error.NotDir, error.SymLinkLoop => return error.PathOutsideRoot,
        else => return err,
    };
    const resolved: []const u8 = resolved_z;
    if (!pathWithin(root, resolved)) return error.PathOutsideRoot;
    return resolved;
}

/// Atomically writes `bytes` to `absolute_target` inside root. Creates parent
/// directories after realpath checks, rejects a symlink or non-regular final
/// target, optionally backs up an existing file to `<name>.bak` atomically,
/// then writes via an opened directory handle so a later path swap cannot
/// redirect the write.
pub fn writeFile(
    io: std.Io,
    arena: std.mem.Allocator,
    root: []const u8,
    absolute_target: []const u8,
    bytes: []const u8,
    options: WriteOptions,
) !void {
    const absolute = try std.fs.path.resolveAlloc(arena, &.{absolute_target});
    if (!pathWithin(root, absolute)) return error.PathOutsideRoot;
    const name = std.fs.path.basename(absolute);
    if (name.len == 0 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..") or
        std.mem.indexOfAny(u8, name, "/\\") != null)
    {
        return error.InvalidPath;
    }
    const parent = std.fs.path.dirname(absolute) orelse return error.InvalidPath;
    const dir_canon = try ensureOutputDir(arena, io, root, parent);
    const parent_stat = try std.Io.Dir.cwd().statFile(io, dir_canon, .{});
    if (parent_stat.kind != .directory) return error.NotDir;
    if (!pathWithin(root, dir_canon)) return error.PathOutsideRoot;

    if (std.Io.Dir.cwd().statFile(io, try std.fs.path.join(arena, &.{ dir_canon, name }), .{ .follow_symlinks = false })) |st| {
        if (st.kind == .sym_link) return error.SymlinkNotAllowed;
        if (st.kind != .file) return error.NotRegularFile;
    } else |err| switch (err) {
        error.FileNotFound, error.NotDir => {},
        else => return err,
    }

    var dir = try std.Io.Dir.cwd().openDir(io, dir_canon, .{});
    defer dir.close(io);

    if (options.backup) {
        const existing = dir.readFileAlloc(io, name, arena, .limited(max_backup_bytes)) catch |err| switch (err) {
            error.FileNotFound => null,
            else => return err,
        };
        if (existing) |old_bytes| {
            const backup_name = try std.fmt.allocPrint(arena, "{s}.bak", .{name});
            try atomic_write.writeFileAt(dir, io, arena, backup_name, old_bytes);
        }
    }
    try atomic_write.writeFileAt(dir, io, arena, name, bytes);
}

/// Replaces occurrences of root and absolute interpreter paths with stable
/// placeholders so error surfaces do not leak machine-specific paths.
pub fn redactPaths(
    arena: std.mem.Allocator,
    text: []const u8,
    root: []const u8,
    interpreter: ?[]const u8,
) ![]const u8 {
    var current: []const u8 = try arena.dupe(u8, text);
    current = try replaceAll(arena, current, root, "<root>");
    if (builtin.os.tag == .windows) {
        const root_forward = try replaceByte(arena, root, '\\', '/');
        if (!std.mem.eql(u8, root_forward, root)) {
            current = try replaceAll(arena, current, root_forward, "<root>");
        }
    } else {
        const root_back = try replaceByte(arena, root, '/', '\\');
        if (!std.mem.eql(u8, root_back, root)) {
            current = try replaceAll(arena, current, root_back, "<root>");
        }
    }
    if (interpreter) |exe| {
        if (exe.len > 0 and (std.mem.indexOfAny(u8, exe, "/\\:") != null)) {
            current = try replaceAll(arena, current, exe, "<interpreter>");
        }
    }
    return current;
}

fn replaceByte(arena: std.mem.Allocator, input: []const u8, from: u8, to: u8) ![]const u8 {
    const out = try arena.dupe(u8, input);
    for (out) |*ch| {
        if (ch.* == from) ch.* = to;
    }
    return out;
}

fn replaceAll(arena: std.mem.Allocator, input: []const u8, needle: []const u8, replacement: []const u8) ![]const u8 {
    if (needle.len == 0) return input;
    if (std.mem.indexOf(u8, input, needle) == null) return input;
    var out = std.array_list.Managed(u8).init(arena);
    var index: usize = 0;
    while (index < input.len) {
        if (index + needle.len <= input.len and std.mem.eql(u8, input[index .. index + needle.len], needle)) {
            try out.appendSlice(replacement);
            index += needle.len;
        } else {
            try out.append(input[index]);
            index += 1;
        }
    }
    return out.toOwnedSlice();
}

const TestHarness = struct {
    threaded: std.Io.Threaded,

    fn init(self: *TestHarness) !void {
        self.threaded = .init(std.testing.allocator, .{});
    }

    fn deinit(self: *TestHarness) void {
        self.threaded.deinit();
    }
};

fn joinTmp(arena: std.mem.Allocator, tmp: *std.testing.TmpDir, name: []const u8) ![]const u8 {
    return std.fs.path.join(arena, &.{ ".zig-cache/tmp", tmp.sub_path[0..], name });
}

test "path jail resolves roots and rejects lexical escapes" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    const io = harness.threaded.io();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root_rel = try joinTmp(arena, &tmp, "root");
    try std.Io.Dir.cwd().createDirPath(io, root_rel);
    const root = (try canonicalRoot(arena, io, root_rel)).?;
    try std.testing.expect(std.fs.path.isAbsolute(root));
    try std.testing.expect(pathWithin(root, try std.fs.path.join(arena, &.{ root, "out/file" })));
    const escaped = try std.fs.path.resolveAlloc(arena, &.{ root, "../outside" });
    try std.testing.expect(!pathWithin(root, escaped));
}

test "output jail rejects symlinked directory outside root and writes inside root" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    const io = harness.threaded.io();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root_rel = try joinTmp(arena, &tmp, "win");
    const outside_rel = try joinTmp(arena, &tmp, "outside");
    try std.Io.Dir.cwd().createDirPath(io, root_rel);
    try std.Io.Dir.cwd().createDirPath(io, outside_rel);
    const root = (try canonicalRoot(arena, io, root_rel)).?;
    const outside = (try canonicalRoot(arena, io, outside_rel)).?;
    const link_abs = try std.fs.path.join(arena, &.{ root, "out_link" });
    std.Io.Dir.cwd().symLink(io, outside, link_abs, .{ .is_directory = true }) catch return;

    const target = try std.fs.path.join(arena, &.{ link_abs, "REPORT.md" });
    try std.testing.expectError(error.PathOutsideRoot, writeFile(io, arena, root, target, "x", .{}));
    const escaped = try std.fs.path.join(arena, &.{ outside, "REPORT.md" });
    try std.testing.expectError(error.FileNotFound, std.Io.Dir.cwd().openFile(io, escaped, .{}));

    const ok_target = try std.fs.path.join(arena, &.{ root, "out", "REPORT.md" });
    try writeFile(io, arena, root, ok_target, "one", .{});
    try writeFile(io, arena, root, ok_target, "two", .{ .backup = true });
    const read_back = try std.Io.Dir.cwd().readFileAlloc(io, ok_target, arena, .limited(1024));
    try std.testing.expectEqualStrings("two", read_back);
    const backup_path = try std.fs.path.join(arena, &.{ root, "out", "REPORT.md.bak" });
    const backup = try std.Io.Dir.cwd().readFileAlloc(io, backup_path, arena, .limited(1024));
    try std.testing.expectEqualStrings("one", backup);

    const final_link = try std.fs.path.join(arena, &.{ root, "out", "linked.md" });
    const in_root_target = try std.fs.path.join(arena, &.{ root, "out", "real.md" });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = in_root_target, .data = "keep" });
    std.Io.Dir.cwd().symLink(io, in_root_target, final_link, .{}) catch return;
    try std.testing.expectError(error.SymlinkNotAllowed, writeFile(io, arena, root, final_link, "overwrite", .{}));
    const real_bytes = try std.Io.Dir.cwd().readFileAlloc(io, in_root_target, arena, .limited(1024));
    try std.testing.expectEqualStrings("keep", real_bytes);
}

test "input jail rejects symlinked inputs outside root" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    const io = harness.threaded.io();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root_rel = try joinTmp(arena, &tmp, "inroot");
    const outside_rel = try joinTmp(arena, &tmp, "outside_in");
    try std.Io.Dir.cwd().createDirPath(io, root_rel);
    try std.Io.Dir.cwd().createDirPath(io, outside_rel);
    const root = (try canonicalRoot(arena, io, root_rel)).?;
    const outside = (try canonicalRoot(arena, io, outside_rel)).?;
    const secret_path = try std.fs.path.join(arena, &.{ outside, "secret.txt" });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = secret_path, .data = "secret" });
    const link_abs = try std.fs.path.join(arena, &.{ root, "secret_link.txt" });
    std.Io.Dir.cwd().symLink(io, secret_path, link_abs, .{}) catch return;
    try std.testing.expectError(error.PathOutsideRoot, resolveInputFile(arena, io, root, link_abs));
    try std.testing.expectError(error.PathOutsideRoot, readFileIfExists(io, arena, root, link_abs, 1024));

    // Lexical escapes are rejected before realpath, whether or not the target exists.
    const missing_outside = try std.fs.path.join(arena, &.{ outside, "missing.txt" });
    try std.testing.expectError(error.PathOutsideRoot, resolveInputFile(arena, io, root, missing_outside));
    try std.testing.expectError(error.PathOutsideRoot, readFileIfExists(io, arena, root, missing_outside, 1024));
    try std.testing.expectError(error.PathOutsideRoot, resolveInputFile(arena, io, root, "../outside_in/missing.txt"));

    const inside_path = try std.fs.path.join(arena, &.{ root, "inside.txt" });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = inside_path, .data = "ok" });
    const inside_link = try std.fs.path.join(arena, &.{ root, "inside_link.txt" });
    std.Io.Dir.cwd().symLink(io, inside_path, inside_link, .{}) catch return;
    const bytes = (try readFileIfExists(io, arena, root, inside_link, 1024)).?;
    try std.testing.expectEqualStrings("ok", bytes);
}

test "redactPaths replaces root and absolute interpreter paths" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const out = try redactPaths(
        arena,
        "cannot read 'E:/Work/root/a' with C:/Python/python.exe",
        "E:/Work/root",
        "C:/Python/python.exe",
    );
    try std.testing.expectEqualStrings("cannot read '<root>/a' with <interpreter>", out);
}
