const std = @import("std");
const tool = @import("tool.zig");
const version = @import("version.zig");
const zig_env = @import("zig_env.zig");

pub const Entry = struct {
    name: []const u8,
    kind: []const u8,
    signature: []const u8,
    summary: []const u8,
    path: []const u8,
    line: usize,
    is_reexport: bool = false,
};

const Index = struct {
    entries: std.array_list.Managed(Entry),
    bundle_hash: [64]u8,
    file_count: usize,
};

const ParsedArgs = struct {
    query: ?[]const u8,
    symbol: ?[]const u8,
    kind: []const u8,
    limit: usize,
};

const ParseResult = union(enum) {
    ok: ParsedArgs,
    fail: tool.Failure,
};

const Prepared = struct {
    query: ?[]const u8,
    symbol: ?[]const u8,
    kind: []const u8,
    limit: usize,
    info: zig_env.Info,
    std_dir: []const u8,
};

const PrepareResult = union(enum) {
    ok: Prepared,
    fail: tool.Failure,
};

/// Long-lived API index for the MCP server. One scan, many queries.
pub const Cache = struct {
    arena: *std.heap.ArenaAllocator,
    entries: []Entry,
    bundle_hash: [64]u8,
    file_count: usize,
    api_version: []const u8,
    std_dir: []const u8,

    pub fn deinit(self: *Cache, gpa: std.mem.Allocator) void {
        const arena = self.arena;
        arena.deinit();
        gpa.destroy(arena);
        self.* = undefined;
    }
};

pub fn run(ctx: *tool.Context, args: std.json.Value) !tool.Outcome {
    const prepared = switch (try prepare(ctx, args)) {
        .ok => |value| value,
        .fail => |failure| return .{ .fail = failure },
    };

    const index = try buildIndex(ctx, ctx.arena, prepared.std_dir);
    return execute(ctx, prepared, index.entries.items, &index.bundle_hash, index.file_count);
}

pub fn runWithCache(ctx: *tool.Context, args: std.json.Value, cache_slot: *?Cache) !tool.Outcome {
    const parsed = switch (try parseArgs(args)) {
        .ok => |value| value,
        .fail => |failure| return .{ .fail = failure },
    };

    // The cache already records the pinned version and std_dir. Avoid running
    // `zig version`/`zig env` on every query; restart the server if the
    // toolchain changes underneath it.
    if (cache_slot.*) |*cache| {
        if (!std.mem.eql(u8, cache.api_version, version.zig_version)) {
            cache.deinit(ctx.gpa);
            cache_slot.* = null;
        } else {
            const prepared = Prepared{
                .query = parsed.query,
                .symbol = parsed.symbol,
                .kind = parsed.kind,
                .limit = parsed.limit,
                .info = .{ .version = cache.api_version, .std_dir = cache.std_dir },
                .std_dir = cache.std_dir,
            };
            return execute(ctx, prepared, cache.entries, &cache.bundle_hash, cache.file_count);
        }
    }

    const prepared = switch (try prepare(ctx, args)) {
        .ok => |value| value,
        .fail => |failure| return .{ .fail = failure },
    };

    if (cache_slot.* == null) {
        var arena_ptr = try ctx.gpa.create(std.heap.ArenaAllocator);
        arena_ptr.* = .init(ctx.gpa);
        errdefer {
            arena_ptr.deinit();
            ctx.gpa.destroy(arena_ptr);
        }

        const cache_allocator = arena_ptr.allocator();
        const index = try buildIndex(ctx, cache_allocator, prepared.std_dir);
        const entries = try cache_allocator.dupe(Entry, index.entries.items);
        const api_version = try cache_allocator.dupe(u8, prepared.info.version);
        const std_dir = try cache_allocator.dupe(u8, prepared.std_dir);

        cache_slot.* = .{
            .arena = arena_ptr,
            .entries = entries,
            .bundle_hash = index.bundle_hash,
            .file_count = index.file_count,
            .api_version = api_version,
            .std_dir = std_dir,
        };
    }

    const cache = if (cache_slot.*) |*value| value else unreachable;
    return execute(ctx, prepared, cache.entries, &cache.bundle_hash, cache.file_count);
}

fn parseArgs(args: std.json.Value) !ParseResult {
    const query = tool.getString(args, "query");
    const symbol = tool.getString(args, "symbol");
    if (query == null and symbol == null) {
        return .{ .fail = .{
            .code = "ZA_E_USAGE",
            .message = "provide query or symbol",
            .hint = "Example: {\"symbol\":\"std.heap.ArenaAllocator\"}",
        } };
    }

    const requested_version = tool.getString(args, "version") orelse version.zig_version;
    if (!std.mem.eql(u8, requested_version, version.zig_version)) {
        return .{ .fail = .{
            .code = "ZA_E_UNSUPPORTED",
            .message = "this scaffold only serves the pinned Zig 0.17.1 API",
            .hint = "Remove version or set it to 0.17.1.",
        } };
    }

    const kind = tool.getString(args, "kind") orelse "any";
    const limit_i = tool.getInt(args, "limit") orelse 8;
    const limit: usize = @intCast(@max(@as(i64, 1), @min(limit_i, 25)));

    return .{ .ok = .{
        .query = query,
        .symbol = symbol,
        .kind = kind,
        .limit = limit,
    } };
}

fn prepare(ctx: *tool.Context, args: std.json.Value) !PrepareResult {
    const parsed = switch (try parseArgs(args)) {
        .ok => |value| value,
        .fail => |failure| return .{ .fail = failure },
    };

    const info = (try zig_env.detect(ctx)) orelse {
        return .{ .fail = .{
            .code = "ZA_E_NOT_FOUND",
            .message = "Zig 0.17.1 was not found",
            .hint = "Put zig on PATH or set ZIG_EXE to the 0.17.1 executable.",
        } };
    };

    if (!zig_env.isPinned(&info)) {
        return .{ .fail = .{
            .code = "ZA_E_UNSUPPORTED",
            .message = "Zig version does not match the pinned API bundle",
            .hint = "Install Zig 0.17.1 or point ZIG_EXE at it.",
        } };
    }

    const std_dir = info.std_dir orelse {
        return .{ .fail = .{
            .code = "ZA_E_NOT_FOUND",
            .message = "zig env did not report std_dir",
            .hint = "Run `zig env` and verify the 0.17.1 installation.",
        } };
    };

    return .{ .ok = .{
        .query = parsed.query,
        .symbol = parsed.symbol,
        .kind = parsed.kind,
        .limit = parsed.limit,
        .info = info,
        .std_dir = std_dir,
    } };
}

fn execute(
    ctx: *tool.Context,
    prepared: Prepared,
    entries: []const Entry,
    bundle_hash: []const u8,
    file_count: usize,
) !tool.Outcome {
    var matches = tool.array(ctx.arena);
    var scored = std.array_list.Managed(Scored).init(ctx.arena);
    var truncated = false;

    const wanted_name = if (prepared.symbol) |s| lastComponent(s) else null;
    const has_exact = if (wanted_name) |wanted| blk: {
        for (entries) |entry| {
            if (std.mem.eql(u8, entry.name, wanted)) break :blk true;
        }
        break :blk false;
    } else false;

    const has_non_reexport_exact = if (wanted_name) |wanted| blk: {
        for (entries) |entry| {
            if (std.mem.eql(u8, entry.name, wanted) and !entry.is_reexport) break :blk true;
        }
        break :blk false;
    } else false;

    for (entries) |entry| {
        if (!kindMatches(prepared.kind, entry)) continue;
        const score = scoreEntry(entry, prepared.query, prepared.symbol, wanted_name, has_exact, has_non_reexport_exact);
        if (score <= 0) continue;
        try scored.append(.{ .entry = entry, .score = score });
    }

    std.mem.sort(Scored, scored.items, {}, scoredLessThan);

    const found = @min(prepared.limit, scored.items.len);
    truncated = scored.items.len > prepared.limit;

    for (scored.items[0..found]) |item| {
        const entry = item.entry;
        var match_obj = tool.object();
        try tool.putString(&match_obj, ctx.arena, "symbol", entry.name);
        try tool.putString(&match_obj, ctx.arena, "kind", entry.kind);
        try tool.putString(&match_obj, ctx.arena, "signature", entry.signature);
        try tool.putString(&match_obj, ctx.arena, "summary", entry.summary);
        try tool.putString(&match_obj, ctx.arena, "path", entry.path);
        try tool.putInt(&match_obj, ctx.arena, "line", @intCast(entry.line));
        try tool.putString(&match_obj, ctx.arena, "stability", "unknown");
        try tool.append(&matches, match_obj);
    }

    const bundle_hash_display = try std.fmt.allocPrint(ctx.arena, "sha256:{s}", .{bundle_hash});

    var data = tool.object();
    try tool.putString(&data, ctx.arena, "version", prepared.info.version);
    try tool.putString(&data, ctx.arena, "bundle_hash", bundle_hash_display);
    try tool.putOptionalString(&data, ctx.arena, "query", prepared.query);
    try tool.putOptionalString(&data, ctx.arena, "symbol", prepared.symbol);
    try tool.put(&data, ctx.arena, "matches", matches);
    try tool.putBool(&data, ctx.arena, "truncated", truncated);
    try tool.putBool(&data, ctx.arena, "not_found", found == 0);
    try tool.putString(&data, ctx.arena, "source", "installed stdlib");
    try tool.putInt(&data, ctx.arena, "files_scanned", @intCast(file_count));

    const subject = prepared.symbol orelse prepared.query.?;
    const summary = try std.fmt.allocPrint(
        ctx.arena,
        "zig_api: {d} match(es) for {s} in Zig {s} ({d} files)",
        .{ found, subject, prepared.info.version, file_count },
    );

    return .{ .ok = .{ .summary = summary, .data = data } };
}

fn buildIndex(ctx: *tool.Context, allocator: std.mem.Allocator, std_dir: []const u8) !Index {
    var entries = std.array_list.Managed(Entry).init(allocator);
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    var file_count: usize = 0;

    var dir = try std.Io.Dir.openDirAbsolute(ctx.io, std_dir, .{ .iterate = true });
    defer dir.close(ctx.io);

    var walker = try dir.walk(allocator);
    defer walker.deinit();

    while (try walker.next(ctx.io)) |entry| {
        if (entry.kind != .file) continue;
        if (!std.mem.endsWith(u8, entry.path, ".zig")) continue;

        const content = entry.dir.readFileAlloc(
            ctx.io,
            entry.basename,
            allocator,
            .limited(4 * 1024 * 1024),
        ) catch continue;
        file_count += 1;

        const path = try allocator.dupe(u8, entry.path);
        var lines = std.mem.splitScalar(u8, content, '\n');
        var line_number: usize = 0;
        var doc_lines: [8][]const u8 = undefined;
        var doc_count: usize = 0;

        while (lines.next()) |raw_line| {
            line_number += 1;
            const line = std.mem.trim(u8, raw_line, " \t\r");

            if (std.mem.startsWith(u8, line, "///") or std.mem.startsWith(u8, line, "//!")) {
                if (doc_count == doc_lines.len) {
                    var i: usize = 1;
                    while (i < doc_lines.len) : (i += 1) doc_lines[i - 1] = doc_lines[i];
                    doc_count = doc_lines.len - 1;
                }
                doc_lines[doc_count] = std.mem.trim(u8, line[3..], " \t");
                doc_count += 1;
                continue;
            }

            const decl = parseDeclaration(line) orelse {
                if (line.len == 0 or !std.mem.startsWith(u8, line, "//")) doc_count = 0;
                continue;
            };

            const summary = if (doc_count == 0)
                ""
            else
                try std.mem.join(allocator, " ", doc_lines[0..doc_count]);
            doc_count = 0;

            const name = try allocator.dupe(u8, decl.name);
            const signature = try allocator.dupe(u8, line);
            const kind = try allocator.dupe(u8, decl.kind);

            hasher.update(name);
            hasher.update(path);
            hasher.update(signature);
            if (summary.len != 0) hasher.update(summary);

            try entries.append(.{
                .name = name,
                .kind = kind,
                .signature = signature,
                .summary = summary,
                .path = path,
                .line = line_number,
                .is_reexport = decl.is_reexport,
            });
        }
    }

    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    var hex: [64]u8 = undefined;
    const hex_chars = "0123456789abcdef";
    for (digest, 0..) |byte, i| {
        hex[i * 2] = hex_chars[byte >> 4];
        hex[i * 2 + 1] = hex_chars[byte & 0x0f];
    }

    return .{ .entries = entries, .bundle_hash = hex, .file_count = file_count };
}

const Declaration = struct {
    name: []const u8,
    kind: []const u8,
    is_reexport: bool = false,
};

fn parseDeclaration(line: []const u8) ?Declaration {
    // File-root declarations are private by convention, e.g.
    // `const ArenaAllocator = @This();`. Index them as types so an exact symbol
    // points at the implementation file, not only at the re-export.
    if (std.mem.startsWith(u8, line, "const ") and
        std.mem.indexOf(u8, line, "= @This();") != null)
    {
        const after_keyword = std.mem.trimStart(u8, line[6..], " \t");
        const name = parseName(after_keyword) orelse return null;
        return .{ .name = name, .kind = "type" };
    }

    var rest = line;
    if (std.mem.startsWith(u8, rest, "pub ")) {
        rest = rest[4..];
    } else if (std.mem.startsWith(u8, rest, "export ")) {
        rest = rest[7..];
    } else {
        return null;
    }

    if (std.mem.startsWith(u8, rest, "inline ")) rest = rest[7..];
    if (std.mem.startsWith(u8, rest, "extern ")) rest = rest[7..];

    const kind: []const u8 = if (std.mem.startsWith(u8, rest, "fn "))
        "function"
    else if (std.mem.startsWith(u8, rest, "const "))
        "type_or_constant"
    else if (std.mem.startsWith(u8, rest, "var "))
        "variable"
    else if (std.mem.startsWith(u8, rest, "usingnamespace "))
        "module"
    else
        return null;

    const keyword_len: usize = if (std.mem.startsWith(u8, rest, "fn "))
        3
    else if (std.mem.startsWith(u8, rest, "const "))
        6
    else if (std.mem.startsWith(u8, rest, "var "))
        4
    else
        15; // "usingnamespace "

    const after_keyword = std.mem.trimStart(u8, rest[keyword_len..], " \t");
    const name = parseName(after_keyword) orelse return null;
    const is_reexport = std.mem.indexOf(u8, line, "= @import(") != null;

    // Generic type constructors are functions in Zig, but callers search for
    // them as types: `pub fn ArrayList(...) type`.
    if (std.mem.eql(u8, kind, "function") and std.mem.indexOf(u8, line, ") type") != null) {
        return .{ .name = name, .kind = "type" };
    }

    if (std.mem.eql(u8, kind, "type_or_constant")) {
        if (std.mem.indexOf(u8, line, "= struct") != null or
            std.mem.indexOf(u8, line, "= enum") != null or
            std.mem.indexOf(u8, line, "= union") != null or
            std.mem.indexOf(u8, line, "= opaque") != null or
            is_reexport or
            std.ascii.isUpper(name[0]))
        {
            return .{ .name = name, .kind = "type", .is_reexport = is_reexport };
        }
        return .{ .name = name, .kind = "constant" };
    }

    return .{ .name = name, .kind = kind };
}

fn parseName(after_keyword: []const u8) ?[]const u8 {
    var name_end: usize = 0;
    while (name_end < after_keyword.len) : (name_end += 1) {
        const c = after_keyword[name_end];
        if (!(std.ascii.isAlphanumeric(c) or c == '_')) break;
    }
    if (name_end == 0) return null;
    return after_keyword[0..name_end];
}

const Scored = struct {
    entry: Entry,
    score: i32,
};

fn scoredLessThan(_: void, a: Scored, b: Scored) bool {
    return a.score > b.score;
}

fn scoreEntry(
    entry: Entry,
    query: ?[]const u8,
    symbol: ?[]const u8,
    wanted_name: ?[]const u8,
    has_exact: bool,
    has_non_reexport_exact: bool,
) i32 {
    if (symbol) |sym| {
        if (wanted_name) |wanted| {
            if (std.mem.eql(u8, entry.name, wanted)) {
                if (has_non_reexport_exact and entry.is_reexport) return 0;
                return if (entry.is_reexport) 900 else 1000;
            }
            if (has_exact) return 0;
            if (std.mem.endsWith(u8, entry.path, wanted)) return 500;
        }
        // Fallback: allow the symbol text to match the declaration path/signature.
        if (containsIgnoreCase(entry.signature, sym)) return 100;
        if (containsIgnoreCase(entry.path, sym)) return 80;
        return 0;
    }

    if (query) |q| {
        var score: i32 = 0;
        if (eqlIgnoreCase(entry.name, q)) {
            score += 1000;
        } else if (startsWithIgnoreCase(entry.name, q)) {
            score += 800;
        } else if (containsIgnoreCase(entry.name, q)) {
            score += 700;
        }
        if (containsIgnoreCase(entry.path, q)) score += 500;
        if (containsIgnoreCase(entry.summary, q)) score += 400;
        if (containsIgnoreCase(entry.signature, q)) score += 300;

        if (score == 0) {
            // Natural-language queries such as "arena allocator" should match
            // `ArenaAllocator` even when the exact phrase is not present.
            var tokens = std.mem.tokenizeScalar(u8, q, ' ');
            var token_score: i32 = 0;
            var saw_token = false;
            var all_in_name = true;
            while (tokens.next()) |token| {
                saw_token = true;
                const part = tokenScore(entry, token);
                if (part == 0) return 0;
                token_score += part;
                if (!containsIgnoreCase(entry.name, token)) all_in_name = false;
            }
            if (saw_token) score = token_score + 100;
            if (all_in_name) score += 1000;
        }

        return score;
    }

    return 0;
}

fn tokenScore(entry: Entry, token: []const u8) i32 {
    if (eqlIgnoreCase(entry.name, token)) return 500;
    if (containsIgnoreCase(entry.name, token)) return 300;
    if (containsIgnoreCase(entry.path, token)) return 200;
    if (containsIgnoreCase(entry.summary, token)) return 150;
    if (containsIgnoreCase(entry.signature, token)) return 100;
    return 0;
}

fn eqlIgnoreCase(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |a_char, b_char| {
        if (std.ascii.toLower(a_char) != std.ascii.toLower(b_char)) return false;
    }
    return true;
}

fn startsWithIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len > haystack.len) return false;
    return eqlIgnoreCase(haystack[0..needle.len], needle);
}

fn kindMatches(filter: []const u8, entry: Entry) bool {
    if (std.mem.eql(u8, filter, "any")) return true;
    if (std.mem.eql(u8, filter, "type")) return std.mem.eql(u8, entry.kind, "type");
    if (std.mem.eql(u8, filter, "function")) return std.mem.eql(u8, entry.kind, "function");
    if (std.mem.eql(u8, filter, "method")) return std.mem.eql(u8, entry.kind, "function");
    if (std.mem.eql(u8, filter, "constant")) return std.mem.eql(u8, entry.kind, "constant");
    if (std.mem.eql(u8, filter, "build")) {
        return containsIgnoreCase(entry.path, "Build") or
            containsIgnoreCase(entry.signature, "Build") or
            containsIgnoreCase(entry.name, "Build");
    }
    return false;
}

fn lastComponent(text: []const u8) []const u8 {
    if (std.mem.lastIndexOfScalar(u8, text, '.')) |index| return text[index + 1 ..];
    return text;
}

fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0) return true;
    if (needle.len > haystack.len) return false;

    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        var equal = true;
        for (needle, 0..) |needle_char, j| {
            if (std.ascii.toLower(haystack[i + j]) != std.ascii.toLower(needle_char)) {
                equal = false;
                break;
            }
        }
        if (equal) return true;
    }
    return false;
}

test "parseDeclaration" {
    const a = parseDeclaration("pub const ArenaAllocator = struct {").?;
    try std.testing.expectEqualStrings("ArenaAllocator", a.name);
    try std.testing.expectEqualStrings("type", a.kind);

    const b = parseDeclaration("pub fn init(allocator: Allocator) ArenaAllocator {").?;
    try std.testing.expectEqualStrings("init", b.name);
    try std.testing.expectEqualStrings("function", b.kind);

    try std.testing.expect(parseDeclaration("const private = 1;") == null);

    const root = parseDeclaration("const ArenaAllocator = @This();").?;
    try std.testing.expectEqualStrings("ArenaAllocator", root.name);
    try std.testing.expectEqualStrings("type", root.kind);
}

test "natural-language query ranks the type above signature matches" {
    const type_entry = Entry{
        .name = "ArenaAllocator",
        .kind = "type",
        .signature = "const ArenaAllocator = @This();",
        .summary = "An allocator that frees everything at once.",
        .path = "heap/ArenaAllocator.zig",
        .line = 8,
    };
    const function_entry = Entry{
        .name = "allocator",
        .kind = "function",
        .signature = "pub fn allocator(arena: *ArenaAllocator) Allocator {",
        .summary = "",
        .path = "heap/ArenaAllocator.zig",
        .line = 34,
    };

    const type_score = scoreEntry(type_entry, "arena allocator", null, null, false, false);
    const function_score = scoreEntry(function_entry, "arena allocator", null, null, false, false);
    try std.testing.expect(type_score > function_score);
}

test "containsIgnoreCase" {
    try std.testing.expect(containsIgnoreCase("ArenaAllocator", "arena"));
    try std.testing.expect(!containsIgnoreCase("ArenaAllocator", "zzz"));
}
