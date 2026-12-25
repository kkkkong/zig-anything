//! Best-effort static gate checks over a unit's Zig source tree.
//!
//! These checks are intentionally conservative and deterministic. They catch
//! the common guardrail failures before the build matrix runs; compiler and
//! runtime tests remain authoritative for semantics and memory behavior.

const std = @import("std");
const runner_core = @import("runner_core");

const hash = runner_core.hash;

pub const Finding = struct {
    file: []const u8,
    line: u32,
    token: []const u8,
};

pub const Scan = struct {
    /// Relative paths accepted by `zig fmt --check` from the build directory.
    files: []const []const u8 = &.{},
    memory: []const Finding = &.{},
    oop: []const Finding = &.{},
    safety: []const Finding = &.{},
    test_allocator_refs: u64 = 0,
    api_symbols: u64 = 0,
    api_hash: []const u8 = "",
    cheat_scanned: bool = false,
    cheat_files: u64 = 0,
    cheat: []const Finding = &.{},
};

/// Cooperative checkpoint deadline. The scanner checks it between files and
/// periodically between lines; it cannot preempt a single huge line parse.
pub const Budget = struct {
    io: std.Io,
    started: std.Io.Timestamp,
    budget_ms: u64,

    pub fn expired(self: Budget) bool {
        const elapsed_ns = self.started.durationTo(
            std.Io.Timestamp.now(self.io, .awake),
        ).toNanoseconds();
        const elapsed_ms: u64 = if (elapsed_ns > 0)
            @intCast(@divTrunc(elapsed_ns, std.time.ns_per_ms))
        else
            0;
        return elapsed_ms >= self.budget_ms;
    }
};

const max_file_bytes: usize = 4 * 1024 * 1024;

const forbidden_allocators = [_][]const u8{
    "std.heap.page_allocator",
    "std.heap.smp_allocator",
    "std.heap.c_allocator",
    "std.heap.raw_c_allocator",
    "std.heap.wasm_allocator",
};

const unsafe_operations = [_][]const u8{
    "@ptrCast",
    "@intFromPtr",
    "@ptrFromInt",
    "@alignCast",
};

/// Production `src/` must not read its oracle, load the original, or reach the
/// network. These are best-effort string scans; compiler and tests stay
/// authoritative for behavior.
const cheat_tokens = [_][]const u8{
    "cases.recorded.jsonl",
    "cases.fuzz.jsonl",
    "cases.lock.json",
    "recorded-from.json",
    "cases.jsonl",
    "unit.json",
    "driver.py",
    "std.process.Child",
    "std.process.spawn",
    "std.process.run",
    "std.process.exec",
    "std.DynLib",
    "std.net",
    "std.http",
    ".jsonl",
};

pub const CheatScan = struct {
    present: bool = false,
    files: u64 = 0,
    findings: []Finding = &.{},
};

pub fn scan(
    allocator: std.mem.Allocator,
    io: std.Io,
    build_path: []const u8,
    budget: ?Budget,
) !Scan {
    if (budget) |b| if (b.expired()) return error.GateBudgetExceeded;

    var dir = try std.Io.Dir.cwd().openDir(io, build_path, .{ .iterate = true });
    defer dir.close(io);

    var walker = try dir.walk(allocator);
    defer walker.deinit();

    var files: std.array_list.Managed([]const u8) = .init(allocator);
    var memory: std.array_list.Managed(Finding) = .init(allocator);
    var oop: std.array_list.Managed(Finding) = .init(allocator);
    var safety: std.array_list.Managed(Finding) = .init(allocator);
    var api: std.array_list.Managed([]const u8) = .init(allocator);
    var test_allocator_refs: u64 = 0;

    while (try walker.next(io)) |entry| {
        if (budget) |b| if (b.expired()) return error.GateBudgetExceeded;
        if (entry.kind != .file) continue;
        if (!std.mem.endsWith(u8, entry.path, ".zig")) continue;
        if (isGeneratedPath(entry.path)) continue;

        const relative_path = try normalizePath(allocator, entry.path);
        try files.append(relative_path);
        const content = try entry.dir.readFileAlloc(
            io,
            entry.basename,
            allocator,
            .limited(max_file_bytes),
        );
        const is_test = isTestFile(relative_path);

        var lines = std.mem.splitScalar(u8, content, '\n');
        var previous: []const u8 = "";
        var line_number: u32 = 1;
        var lines_since_check: u32 = 0;
        while (lines.next()) |raw_line| : (line_number += 1) {
            lines_since_check += 1;
            if (lines_since_check >= 256) {
                lines_since_check = 0;
                if (budget) |b| if (b.expired()) return error.GateBudgetExceeded;
            }
            const line = std.mem.trimEnd(u8, raw_line, "\r");
            try scanLine(
                relative_path,
                line,
                line_number,
                previous,
                is_test,
                &memory,
                &oop,
                &safety,
                &test_allocator_refs,
            );
            if (!is_test and isUnderSrc(relative_path)) {
                try scanApiLine(allocator, relative_path, line, &api);
            }
            previous = line;
        }
    }

    const cheat_scan = try scanCheatRuntime(allocator, io, build_path, budget);

    std.mem.sort([]const u8, files.items, {}, lessThanString);
    std.mem.sort(Finding, memory.items, {}, lessThanFinding);
    std.mem.sort(Finding, oop.items, {}, lessThanFinding);
    std.mem.sort(Finding, safety.items, {}, lessThanFinding);
    std.mem.sort([]const u8, api.items, {}, lessThanString);
    std.mem.sort(Finding, cheat_scan.findings, {}, lessThanFinding);

    var manifest: std.array_list.Managed(u8) = .init(allocator);
    for (api.items, 0..) |entry, index| {
        if (index > 0) try manifest.append('\n');
        try manifest.appendSlice(entry);
    }
    const api_hash = if (api.items.len == 0)
        ""
    else
        try hash.bytesSha256(allocator, manifest.items);

    return .{
        .files = try files.toOwnedSlice(),
        .memory = try memory.toOwnedSlice(),
        .oop = try oop.toOwnedSlice(),
        .safety = try safety.toOwnedSlice(),
        .test_allocator_refs = test_allocator_refs,
        .api_symbols = @intCast(api.items.len),
        .api_hash = api_hash,
        .cheat_scanned = cheat_scan.present,
        .cheat_files = cheat_scan.files,
        .cheat = cheat_scan.findings,
    };
}

pub fn scanCheatRuntime(
    allocator: std.mem.Allocator,
    io: std.Io,
    build_path: []const u8,
    budget: ?Budget,
) !CheatScan {
    if (budget) |b| if (b.expired()) return error.GateBudgetExceeded;

    const src_path = try std.fs.path.join(allocator, &.{ build_path, "src" });
    defer allocator.free(src_path);

    var dir = std.Io.Dir.cwd().openDir(io, src_path, .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => return .{},
        else => return err,
    };
    defer dir.close(io);

    var walker = try dir.walk(allocator);
    defer walker.deinit();

    var findings: std.array_list.Managed(Finding) = .init(allocator);
    var files: u64 = 0;

    while (try walker.next(io)) |entry| {
        if (budget) |b| if (b.expired()) return error.GateBudgetExceeded;
        if (entry.kind != .file) continue;
        if (!std.mem.endsWith(u8, entry.path, ".zig")) continue;
        // Production sources only: test-only files are allowed to reference
        // recorded cases for regression fixtures.
        if (std.mem.endsWith(u8, entry.path, "_test.zig")) continue;
        if (isGeneratedPath(entry.path)) continue;

        files += 1;
        const relative_path = try normalizePath(allocator, entry.path);
        const display_path = try std.fmt.allocPrint(allocator, "src/{s}", .{relative_path});
        const content = try entry.dir.readFileAlloc(
            io,
            entry.basename,
            allocator,
            .limited(max_file_bytes),
        );

        var lines = std.mem.splitScalar(u8, content, '\n');
        var line_number: u32 = 1;
        var lines_since_check: u32 = 0;
        while (lines.next()) |raw_line| : (line_number += 1) {
            lines_since_check += 1;
            if (lines_since_check >= 256) {
                lines_since_check = 0;
                if (budget) |b| if (b.expired()) return error.GateBudgetExceeded;
            }
            const line = std.mem.trimEnd(u8, raw_line, "\r");
            const trimmed = std.mem.trim(u8, line, " \t");
            if (std.mem.startsWith(u8, trimmed, "//")) continue;

            for (cheat_tokens) |token| {
                if (std.mem.indexOf(u8, line, token) != null) {
                    try findings.append(.{
                        .file = display_path,
                        .line = line_number,
                        .token = token,
                    });
                    break;
                }
            }
        }
    }

    return .{
        .present = true,
        .files = files,
        .findings = try findings.toOwnedSlice(),
    };
}

fn scanLine(
    file: []const u8,
    line: []const u8,
    line_number: u32,
    previous: []const u8,
    is_test: bool,
    memory: *std.array_list.Managed(Finding),
    oop: *std.array_list.Managed(Finding),
    safety: *std.array_list.Managed(Finding),
    test_allocator_refs: *u64,
) !void {
    const trimmed = std.mem.trim(u8, line, " \t");
    if (std.mem.startsWith(u8, trimmed, "//")) return;

    test_allocator_refs.* += std.mem.count(u8, line, "std.testing.allocator");

    const infallible = hasCommentMarker(line, "INFALLIBLE:") or
        hasCommentMarker(previous, "INFALLIBLE:");
    const safety_comment = hasCommentMarker(line, "SAFETY:") or
        hasCommentMarker(previous, "SAFETY:");

    for (forbidden_allocators) |token| {
        if (std.mem.indexOf(u8, line, token) != null) {
            try memory.append(.{ .file = file, .line = line_number, .token = token });
            break;
        }
    }

    if (!is_test) {
        if (std.mem.indexOf(u8, line, "@panic(") != null) {
            if (!infallible) {
                try oop.append(.{ .file = file, .line = line_number, .token = "@panic" });
            }
        } else if (containsWord(line, "unreachable") and !infallible) {
            try oop.append(.{ .file = file, .line = line_number, .token = "unreachable" });
        }
    }

    if (std.mem.indexOf(u8, line, "@setRuntimeSafety(false)") != null) {
        try safety.append(.{
            .file = file,
            .line = line_number,
            .token = "@setRuntimeSafety(false)",
        });
        return;
    }
    if (!safety_comment) {
        for (unsafe_operations) |token| {
            if (std.mem.indexOf(u8, line, token) != null) {
                try safety.append(.{ .file = file, .line = line_number, .token = token });
                break;
            }
        }
        if (std.mem.indexOf(u8, line, "extern ") != null) {
            try safety.append(.{ .file = file, .line = line_number, .token = "extern" });
        } else if (std.mem.indexOf(u8, line, "@cImport") != null) {
            try safety.append(.{ .file = file, .line = line_number, .token = "@cImport" });
        }
    }
}

fn scanApiLine(
    allocator: std.mem.Allocator,
    file: []const u8,
    line: []const u8,
    api: *std.array_list.Managed([]const u8),
) !void {
    const trimmed = std.mem.trim(u8, line, " \t");
    var kind: []const u8 = undefined;
    var rest: []const u8 = undefined;

    if (std.mem.startsWith(u8, trimmed, "pub fn ")) {
        kind = "fn";
        rest = trimmed["pub fn ".len..];
    } else if (std.mem.startsWith(u8, trimmed, "pub const ")) {
        kind = "const";
        rest = trimmed["pub const ".len..];
    } else if (std.mem.startsWith(u8, trimmed, "pub var ")) {
        kind = "var";
        rest = trimmed["pub var ".len..];
    } else {
        return;
    }

    const name = takeIdentifier(rest);
    if (name.len == 0) return;

    try api.append(try std.fmt.allocPrint(
        allocator,
        "{s} {s} {s}",
        .{ file, kind, name },
    ));
}

fn takeIdentifier(text: []const u8) []const u8 {
    var index: usize = 0;
    while (index < text.len and isIdentifierByte(text[index])) : (index += 1) {}
    return text[0..index];
}

fn containsWord(text: []const u8, word: []const u8) bool {
    if (word.len == 0) return false;

    var start: usize = 0;
    while (std.mem.indexOfPos(u8, text, start, word)) |index| {
        const before_ok = index == 0 or !isIdentifierByte(text[index - 1]);
        const after = index + word.len;
        const after_ok = after == text.len or !isIdentifierByte(text[after]);
        if (before_ok and after_ok) return true;
        start = index + 1;
    }
    return false;
}

fn isIdentifierByte(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or byte == '_';
}

fn hasCommentMarker(line: []const u8, marker: []const u8) bool {
    const comment = std.mem.indexOf(u8, line, "//") orelse return false;
    return std.mem.indexOf(u8, line[comment..], marker) != null;
}

fn isUnderSrc(relative_path: []const u8) bool {
    var components = std.mem.splitAny(u8, relative_path, "/\\");
    const first = components.next() orelse return false;
    return std.mem.eql(u8, first, "src");
}

fn isTestFile(relative_path: []const u8) bool {
    return std.mem.endsWith(u8, relative_path, "_test.zig");
}

fn isGeneratedPath(relative_path: []const u8) bool {
    var components = std.mem.splitAny(u8, relative_path, "/\\");
    while (components.next()) |component| {
        if (std.mem.eql(u8, component, ".zig-cache") or
            std.mem.eql(u8, component, "zig-cache") or
            std.mem.eql(u8, component, "zig-out") or
            std.mem.eql(u8, component, ".git"))
        {
            return true;
        }
    }
    return false;
}

fn normalizePath(allocator: std.mem.Allocator, path: []const u8) ![]const u8 {
    const copy = try allocator.dupe(u8, path);
    for (copy) |*byte| {
        if (byte.* == '\\') byte.* = '/';
    }
    return copy;
}

fn lessThanString(_: void, lhs: []const u8, rhs: []const u8) bool {
    return std.mem.lessThan(u8, lhs, rhs);
}

fn lessThanFinding(_: void, lhs: Finding, rhs: Finding) bool {
    const file_order = std.mem.order(u8, lhs.file, rhs.file);
    if (file_order != .eq) return file_order == .lt;
    if (lhs.line != rhs.line) return lhs.line < rhs.line;
    return std.mem.lessThan(u8, lhs.token, rhs.token);
}

test "static scan finds guardrail violations and canonicalizes API symbols" {
    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const allocator = std.testing.allocator;
    const root = try std.fs.path.join(allocator, &.{
        ".zig-cache/tmp",
        tmp.sub_path[0..],
        "static-scan",
    });
    defer allocator.free(root);
    try std.Io.Dir.cwd().createDirPath(io, root);

    const src_dir = try std.fs.path.join(allocator, &.{ root, "src" });
    defer allocator.free(src_dir);
    try std.Io.Dir.cwd().createDirPath(io, src_dir);

    const source =
        \\pub fn demo(allocator: std.mem.Allocator) !void {
        \\    _ = allocator;
        \\    const page = std.heap.page_allocator;
        \\    _ = page;
        \\}
        \\
        \\pub fn unsafeDemo(ptr: *const u8) void {
        \\    @setRuntimeSafety(false);
        \\    const cast = @as(*u8, @ptrCast(ptr));
        \\    _ = cast;
        \\    if (false) unreachable;
        \\}
        \\
        \\pub fn justified(ptr: *const u8) void {
        \\    // INFALLIBLE: test invariant
        \\    if (false) unreachable;
        \\    // SAFETY: test cast
        \\    const cast = @as(*u8, @ptrCast(ptr));
        \\    _ = cast;
        \\}
        \\
    ;
    const source_path = try std.fs.path.join(allocator, &.{ src_dir, "main.zig" });
    defer allocator.free(source_path);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = source_path, .data = source });

    const ignored_dir = try std.fs.path.join(allocator, &.{ root, ".zig-cache" });
    defer allocator.free(ignored_dir);
    try std.Io.Dir.cwd().createDirPath(io, ignored_dir);
    const ignored_path = try std.fs.path.join(allocator, &.{ ignored_dir, "ignored.zig" });
    defer allocator.free(ignored_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = ignored_path,
        .data = "pub fn ignored() void {}\n",
    });

    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const report = try scan(arena_state.allocator(), io, root, null);

    const expired_budget = Budget{
        .io = io,
        .started = std.Io.Timestamp.now(io, .awake)
            .subDuration(std.Io.Duration.fromMilliseconds(50)),
        .budget_ms = 10,
    };
    try std.testing.expectError(
        error.GateBudgetExceeded,
        scan(arena_state.allocator(), io, root, expired_budget),
    );

    try std.testing.expectEqual(@as(usize, 1), report.files.len);
    try std.testing.expectEqualStrings("src/main.zig", report.files[0]);
    try std.testing.expectEqual(@as(usize, 1), report.memory.len);
    try std.testing.expectEqualStrings("std.heap.page_allocator", report.memory[0].token);
    try std.testing.expectEqual(@as(usize, 1), report.oop.len);
    try std.testing.expectEqualStrings("unreachable", report.oop[0].token);
    try std.testing.expectEqual(@as(usize, 2), report.safety.len);
    try std.testing.expectEqualStrings("@setRuntimeSafety(false)", report.safety[0].token);
    try std.testing.expectEqualStrings("@ptrCast", report.safety[1].token);
    try std.testing.expectEqual(@as(u64, 3), report.api_symbols);
    try std.testing.expect(std.mem.startsWith(u8, report.api_hash, "sha256:"));
    try std.testing.expectEqual(@as(u64, 0), report.test_allocator_refs);
    try std.testing.expect(report.cheat_scanned);
    try std.testing.expectEqual(@as(u64, 1), report.cheat_files);
    try std.testing.expectEqual(@as(usize, 0), report.cheat.len);
}

test "cheat-runtime scan ignores tests and comments but flags oracle access" {
    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const allocator = std.testing.allocator;
    const root = try std.fs.path.join(allocator, &.{
        ".zig-cache/tmp",
        tmp.sub_path[0..],
        "cheat-scan",
    });
    defer allocator.free(root);
    try std.Io.Dir.cwd().createDirPath(io, root);

    const src_dir = try std.fs.path.join(allocator, &.{ root, "src" });
    defer allocator.free(src_dir);
    try std.Io.Dir.cwd().createDirPath(io, src_dir);

    const good_path = try std.fs.path.join(allocator, &.{ src_dir, "good.zig" });
    defer allocator.free(good_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = good_path,
        .data =
        \\pub fn ok() void {}
        \\// comments may mention cases.jsonl without reading it
        \\
        ,
    });

    const cheat_path = try std.fs.path.join(allocator, &.{ src_dir, "cheat.zig" });
    defer allocator.free(cheat_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = cheat_path,
        .data =
        \\const oracle = "cases.jsonl";
        \\const spawn = std.process.Child;
        \\const spawn2 = std.process.spawn;
        \\const run = std.process.run;
        \\const copied = "oracle.jsonl";
        \\
        ,
    });

    const test_path = try std.fs.path.join(allocator, &.{ src_dir, "cheat_test.zig" });
    defer allocator.free(test_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = test_path,
        .data =
        \\const oracle = "cases.jsonl";
        \\
        ,
    });

    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const report = try scanCheatRuntime(arena_state.allocator(), io, root, null);

    try std.testing.expect(report.present);
    try std.testing.expectEqual(@as(u64, 2), report.files);
    try std.testing.expectEqual(@as(usize, 5), report.findings.len);
    try std.testing.expectEqualStrings("src/cheat.zig", report.findings[0].file);
    try std.testing.expectEqual(@as(u32, 1), report.findings[0].line);
    try std.testing.expectEqualStrings("cases.jsonl", report.findings[0].token);
    try std.testing.expectEqualStrings("std.process.Child", report.findings[1].token);
    try std.testing.expectEqualStrings("std.process.spawn", report.findings[2].token);
    try std.testing.expectEqualStrings("std.process.run", report.findings[3].token);
    try std.testing.expectEqualStrings(".jsonl", report.findings[4].token);
}
