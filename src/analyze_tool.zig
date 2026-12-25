//! MCP `analyze` tool: read-only static unit map.
//!
//! This scanner only reads source files as text. It never imports, compiles,
//! or executes repository code, and it never writes files or caches.
//!
//! The only language adapter in this scaffold is Python. Other documented
//! `lang` values return an empty unit list plus a clear warning instead of
//! failing. The unit `bridge` field is `jsonl-subprocess` because no ctypes
//! bridge exists yet: the runner talks to originals and ports over tagged
//! JSONL subprocesses.

const std = @import("std");
const tool = @import("tool.zig");

const allowed_args = [_][]const u8{
    "root",
    "lang",
    "whole_app",
    "unit_globs",
    "include_tests",
    "max_units",
};

const lang_values = [_][]const u8{
    "auto",
    "python",
    "c",
    "cpp",
    "typescript",
    "javascript",
    "go",
    "ruby",
    "java",
    "kotlin",
    "csharp",
    "php",
    "powershell",
    "rust",
    "swift",
};

const skipped_dirs = [_][]const u8{
    ".zig-cache",
    "zig-out",
    "__pycache__",
    ".zig-anything",
    ".git",
    ".venv",
    "venv",
    ".tox",
    ".nox",
    "site-packages",
};

const bridge_name = "jsonl-subprocess";
const max_file_bytes: usize = 4 * 1024 * 1024;

const Limits = struct {
    max_files: usize = 2000,
    max_bytes: usize = 16 * 1024 * 1024,
    max_file_bytes: usize = 4 * 1024 * 1024,
    max_depth: usize = 64,
};

const BudgetState = struct {
    hit_files: bool = false,
    hit_bytes: bool = false,
    hit_depth: bool = false,
    hit_file_size: bool = false,
    bytes_used: usize = 0,
};

const TestRef = struct {
    rel: []const u8,
    stem: []const u8,
    modules: []const []const u8,
};

const EntryInfo = struct {
    name: []const u8,
    kind: std.Io.File.Kind,
};

const Args = struct {
    root: []const u8,
    lang: []const u8 = "auto",
    whole_app: bool = false,
    include_tests: bool = true,
    max_units: usize = 500,
    unit_globs: ?[]const []const u8 = null,
};

const ParseError = tool.ArgumentError || error{
    MissingRoot,
    ExpectedBoolean,
    ExpectedArray,
    InvalidLang,
    EmptyRoot,
    OutOfMemory,
};

const RiskSeverity = enum {
    low,
    medium,
    high,

    fn label(self: RiskSeverity) []const u8 {
        return switch (self) {
            .low => "low",
            .medium => "medium",
            .high => "high",
        };
    }
};

const Risk = struct {
    id: []const u8,
    severity: RiskSeverity,
    line: u32,
    note: []const u8,
};

const Export = struct {
    name: []const u8,
    /// "function" or "class".
    kind: []const u8 = "function",
    args: []const []const u8 = &.{},
    returns: ?[]const u8 = null,
    bridgeable: bool,
    reason: ?[]const u8 = null,
};

const Unit = struct {
    id: []const u8,
    path: []const u8,
    stem: []const u8,
    lines: u32,
    exports: []const Export,
    tests: []const []const u8,
    wave: u32,
    readiness: u8,
    priority: u8,
    risks: []const Risk,
    bridge: []const u8 = bridge_name,
};

const RiskRule = struct {
    id: []const u8,
    severity: RiskSeverity,
    patterns: []const []const u8,
    note: []const u8,
    requires_ascii_literal: bool = false,
};

const risk_rules = [_]RiskRule{
    .{
        .id = "unicode-case",
        .severity = .high,
        .patterns = &.{ ".lower()", ".upper()", ".casefold()", ".title()", ".swapcase()" },
        .note = "unicode case mapping can diverge from ASCII-only Zig",
    },
    .{
        .id = "ascii-encoding",
        .severity = .medium,
        .patterns = &.{ ".encode(", ".decode(" },
        .note = "ASCII encode/decode drops or rejects non-ASCII input",
        .requires_ascii_literal = true,
    },
    .{
        .id = "unicode-normalization",
        .severity = .medium,
        .patterns = &.{ "unicodedata", ".normalize(" },
        .note = "Unicode normalization depends on tables and ordering",
    },
    .{
        .id = "regex",
        .severity = .low,
        .patterns = &.{ "re.sub(", "re.compile(", "re.match(", "re.search(" },
        .note = "regular-expression behavior is hard to reproduce byte-for-byte",
    },
    .{
        .id = "dynamic-reflection",
        .severity = .medium,
        .patterns = &.{ "getattr(", "setattr(", "importlib", "__dict__" },
        .note = "dynamic attribute/import lookup may need to stay in the host",
    },
};

const SourceScan = struct {
    exports: []const Export,
    risks: []const Risk,
    lines: u32,
    is_script: bool,
};

const PathEntry = struct {
    rel: []const u8,
    abs: []const u8,
};

pub fn run(ctx: *tool.Context, args: std.json.Value) !tool.Outcome {
    return runWithLimits(ctx, args, .{});
}

fn runWithLimits(ctx: *tool.Context, args: std.json.Value, limits: Limits) !tool.Outcome {
    if (args != .object) return usageOutcome(ctx, "arguments must be an object", .{});
    if (tool.unknownKey(args, &allowed_args)) |key| {
        return usageOutcome(ctx, "unknown argument '{s}'", .{key});
    }

    const parsed = parseArgs(ctx.arena, args) catch |err| return switch (err) {
        error.MissingRoot => usageOutcome(ctx, "root is required", .{}),
        error.EmptyRoot => usageOutcome(ctx, "root must not be empty", .{}),
        error.ExpectedString => usageOutcome(ctx, "root, lang, and unit_globs entries must be strings", .{}),
        error.InvalidLang => usageOutcome(ctx, "lang is not one of the documented languages", .{}),
        error.ExpectedInteger => usageOutcome(ctx, "max_units must be an integer", .{}),
        error.OutOfRange => usageOutcome(ctx, "max_units must be between 1 and 5000", .{}),
        error.ExpectedBoolean => usageOutcome(ctx, "whole_app and include_tests must be booleans", .{}),
        error.ExpectedArray => usageOutcome(ctx, "unit_globs must be an array of strings", .{}),
        error.OutOfMemory => return error.OutOfMemory,
    };

    const cwd = std.process.currentPathAlloc(ctx.io, ctx.arena) catch |err| {
        return ioOutcome(ctx, "cannot resolve current directory: {s}", .{@errorName(err)});
    };
    const workspace_real = std.Io.Dir.cwd().realPathFileAlloc(ctx.io, cwd, ctx.arena) catch |err| {
        return ioOutcome(ctx, "cannot resolve workspace root: {s}", .{@errorName(err)});
    };
    const lexical_root = std.fs.path.resolveAlloc(ctx.arena, &.{ cwd, parsed.root }) catch |err| {
        return ioOutcome(ctx, "cannot resolve root '{s}': {s}", .{ parsed.root, @errorName(err) });
    };
    const resolved_root = std.Io.Dir.cwd().realPathFileAlloc(ctx.io, lexical_root, ctx.arena) catch |err| switch (err) {
        error.FileNotFound, error.NotDir, error.AccessDenied, error.PermissionDenied => {
            if (!pathWithinWorkspace(workspace_real, lexical_root)) return jailOutcome(ctx, parsed.root);
            return notFoundOutcome(ctx, parsed.root);
        },
        error.SymLinkLoop => {
            if (!pathWithinWorkspace(workspace_real, lexical_root)) return jailOutcome(ctx, parsed.root);
            return notFoundOutcome(ctx, parsed.root);
        },
        else => {
            if (!pathWithinWorkspace(workspace_real, lexical_root)) return jailOutcome(ctx, parsed.root);
            return ioOutcome(ctx, "cannot resolve root '{s}': {s}", .{ parsed.root, @errorName(err) });
        },
    };
    if (!pathWithinWorkspace(workspace_real, resolved_root)) return jailOutcome(ctx, parsed.root);

    const root_stat = std.Io.Dir.cwd().statFile(ctx.io, resolved_root, .{}) catch |err| switch (err) {
        error.FileNotFound, error.NotDir => return notFoundOutcome(ctx, parsed.root),
        else => return ioOutcome(ctx, "cannot stat root '{s}': {s}", .{ parsed.root, @errorName(err) }),
    };
    if (root_stat.kind != .directory) return notFoundOutcome(ctx, parsed.root);
    const abs_root: []const u8 = resolved_root;

    var warnings = tool.array(ctx.arena);
    if (parsed.whole_app) {
        try appendWarning(
            ctx.arena,
            &warnings,
            "whole_app_unsupported",
            "whole_app app-shape analysis is not implemented in this scaffold; returning the unit map only",
        );
    }

    const supported_lang = std.mem.eql(u8, parsed.lang, "auto") or std.mem.eql(u8, parsed.lang, "python");
    if (!supported_lang) {
        try appendWarning(
            ctx.arena,
            &warnings,
            "unsupported_language",
            try std.fmt.allocPrint(
                ctx.arena,
                "no static adapter for lang '{s}' yet; supported: python",
                .{parsed.lang},
            ),
        );
        return finish(ctx, parsed, parsed.lang, &.{}, &.{}, warnings);
    }

    var files: std.array_list.Managed(PathEntry) = .init(ctx.arena);
    var visited_dirs = std.StringHashMap(void).init(ctx.arena);
    try visited_dirs.put(abs_root, {});
    var budget = BudgetState{};
    walkDirectory(
        ctx.arena,
        ctx.gpa,
        ctx.io,
        abs_root,
        "",
        workspace_real,
        &visited_dirs,
        limits,
        &warnings,
        &files,
        &budget,
        0,
    ) catch |err| {
        return ioOutcome(ctx, "cannot walk root '{s}': {s}", .{ parsed.root, @errorName(err) });
    };
    std.mem.sort(PathEntry, files.items, {}, lessThanPathEntry);

    const discovered_python = files.items.len;
    var production_discovered: usize = 0;
    var selected_production: usize = 0;
    for (files.items) |file| {
        if (isTestFile(file.rel)) continue;
        production_discovered += 1;
        if (matchesGlobs(parsed.unit_globs, file.rel)) selected_production += 1;
    }

    const effective_lang: []const u8 = if (discovered_python > 0) "python" else if (std.mem.eql(u8, parsed.lang, "auto")) "auto" else parsed.lang;

    // Production sources are scanned before test files so test reads can never
    // consume the byte budget that production analysis needs. The test index
    // uses only the budget left after production has been read.
    const ScannedProduction = struct {
        rel: []const u8,
        stem: []const u8,
        source: SourceScan,
    };
    var scanned: std.array_list.Managed(ScannedProduction) = .init(ctx.arena);
    if (selected_production > 0) {
        for (files.items) |file| {
            if (isTestFile(file.rel)) continue;
            if (!matchesGlobs(parsed.unit_globs, file.rel)) continue;
            if (budget.hit_bytes) break;
            var scratch_state = std.heap.ArenaAllocator.init(ctx.gpa);
            defer scratch_state.deinit();
            const scratch = scratch_state.allocator();
            const content = (try readFileWithinBudget(
                ctx.io,
                file.abs,
                file.rel,
                scratch,
                limits,
                &budget,
                ctx.arena,
                &warnings,
            )) orelse continue;
            const source = try scanPythonSource(ctx.arena, scratch, content);
            try scanned.append(.{
                .rel = file.rel,
                .stem = fileStem(file.rel),
                .source = source,
            });
        }
    }

    var tests_index: std.array_list.Managed(TestRef) = .init(ctx.arena);
    if (parsed.include_tests and scanned.items.len > 0) {
        for (files.items) |file| {
            if (!isTestFile(file.rel)) continue;
            if (budget.hit_bytes) break;
            var scratch_state = std.heap.ArenaAllocator.init(ctx.gpa);
            defer scratch_state.deinit();
            const scratch = scratch_state.allocator();
            const content = (try readFileWithinBudget(
                ctx.io,
                file.abs,
                file.rel,
                scratch,
                limits,
                &budget,
                ctx.arena,
                &warnings,
            )) orelse continue;
            const modules = try collectModuleReferences(ctx.arena, scratch, content);
            try tests_index.append(.{
                .rel = file.rel,
                .stem = fileStem(file.rel),
                .modules = modules,
            });
        }
    }

    var units: std.array_list.Managed(Unit) = .init(ctx.arena);
    var used_ids = std.StringHashMap(void).init(ctx.arena);
    for (scanned.items) |item| {
        const source = item.source;
        const stem = item.stem;

        var unit_tests: std.array_list.Managed([]const u8) = .init(ctx.arena);
        if (parsed.include_tests) {
            for (tests_index.items) |test_ref| {
                if (testMatchesUnit(test_ref, stem)) {
                    try unit_tests.append(test_ref.rel);
                }
            }
        }

        const id = try uniqueUnitId(ctx.arena, stem, &used_ids);
        const scores = computeScores(source.exports, unit_tests.items.len, source.risks, source.lines, source.is_script);
        const wave = waveForPriority(scores.priority);
        try units.append(.{
            .id = id,
            .path = item.rel,
            .stem = stem,
            .lines = source.lines,
            .exports = source.exports,
            .tests = try unit_tests.toOwnedSlice(),
            .wave = wave,
            .readiness = scores.readiness,
            .priority = scores.priority,
            .risks = source.risks,
        });
    }

    const budget_hit = budget.hit_files or budget.hit_bytes or budget.hit_depth or budget.hit_file_size;
    if (budget_hit) {
        try appendWarning(
            ctx.arena,
            &warnings,
            "budget",
            try std.fmt.allocPrint(
                ctx.arena,
                "scan budget reached (collected_files={d}, max_files={d}, bytes_read={d}, max_bytes={d}, max_file_bytes={d}, max_depth={d}); remaining paths were skipped",
                .{
                    discovered_python,
                    limits.max_files,
                    budget.bytes_used,
                    limits.max_bytes,
                    limits.max_file_bytes,
                    limits.max_depth,
                },
            ),
        );
    }

    if (units.items.len == 0) {
        if (discovered_python == 0) {
            if (std.mem.eql(u8, parsed.lang, "auto")) {
                try appendWarning(
                    ctx.arena,
                    &warnings,
                    "no_units",
                    try std.fmt.allocPrint(
                        ctx.arena,
                        "no supported source files found under '{s}' for lang=auto (supported: python)",
                        .{parsed.root},
                    ),
                );
            } else {
                try appendWarning(
                    ctx.arena,
                    &warnings,
                    "no_units",
                    try std.fmt.allocPrint(
                        ctx.arena,
                        "no Python source files found under '{s}'",
                        .{parsed.root},
                    ),
                );
            }
        } else if (production_discovered == 0) {
            try appendWarning(
                ctx.arena,
                &warnings,
                "no_units",
                try std.fmt.allocPrint(
                    ctx.arena,
                    "no non-test Python source files found under '{s}'",
                    .{parsed.root},
                ),
            );
        } else if (selected_production == 0) {
            try appendWarning(
                ctx.arena,
                &warnings,
                "no_units",
                try std.fmt.allocPrint(
                    ctx.arena,
                    "no Python units matched unit_globs under '{s}'",
                    .{parsed.root},
                ),
            );
        } else if (!budget_hit) {
            try appendWarning(
                ctx.arena,
                &warnings,
                "no_units",
                try std.fmt.allocPrint(
                    ctx.arena,
                    "no analyzable Python units found under '{s}'",
                    .{parsed.root},
                ),
            );
        }
    }

    std.mem.sort(Unit, units.items, {}, lessThanUnit);

    if (units.items.len > parsed.max_units) {
        const total = units.items.len;
        try appendWarning(
            ctx.arena,
            &warnings,
            "truncated",
            try std.fmt.allocPrint(
                ctx.arena,
                "found {d} units; returning the top {d} (max_units={d})",
                .{ total, parsed.max_units, parsed.max_units },
            ),
        );
        units.shrinkRetainingCapacity(parsed.max_units);
    }

    var start_list: std.array_list.Managed([]const u8) = .init(ctx.arena);
    for (units.items) |unit| {
        if (unit.wave == 0 and start_list.items.len < 3) try start_list.append(unit.id);
    }
    if (start_list.items.len == 0 and units.items.len > 0) {
        try start_list.append(units.items[0].id);
    }

    return finish(ctx, parsed, effective_lang, units.items, start_list.items, warnings);
}
fn parseArgs(allocator: std.mem.Allocator, args: std.json.Value) ParseError!Args {
    const root_value = tool.get(args, "root") orelse return error.MissingRoot;
    if (root_value != .string) return error.ExpectedString;
    if (root_value.string.len == 0) return error.EmptyRoot;

    const lang = (try tool.strictString(args, "lang")) orelse "auto";
    if (!isValidLang(lang)) return error.InvalidLang;

    const whole_app = (try strictBool(args, "whole_app")) orelse false;
    const include_tests = (try strictBool(args, "include_tests")) orelse true;

    const max_units_u64 = (try tool.strictUint(args, "max_units", 1, 5000)) orelse 500;
    const max_units: usize = @intCast(max_units_u64);

    var unit_globs: ?[]const []const u8 = null;
    if (tool.get(args, "unit_globs")) |found| {
        if (found != .array) return error.ExpectedArray;
        const items = found.array.items;
        const globs = try allocator.alloc([]const u8, items.len);
        for (items, 0..) |item, index| {
            if (item != .string) return error.ExpectedString;
            const copy = try allocator.dupe(u8, item.string);
            for (copy) |*byte| {
                if (byte.* == '\\') byte.* = '/';
            }
            globs[index] = copy;
        }
        unit_globs = globs;
    }

    return .{
        .root = root_value.string,
        .lang = lang,
        .whole_app = whole_app,
        .include_tests = include_tests,
        .max_units = max_units,
        .unit_globs = unit_globs,
    };
}

fn strictBool(value: std.json.Value, key: []const u8) error{ExpectedBoolean}!?bool {
    const found = tool.get(value, key) orelse return null;
    return switch (found) {
        .bool => |b| b,
        else => error.ExpectedBoolean,
    };
}

fn isValidLang(lang: []const u8) bool {
    for (lang_values) |candidate| {
        if (std.mem.eql(u8, candidate, lang)) return true;
    }
    return false;
}

fn finish(
    ctx: *tool.Context,
    parsed: Args,
    effective_lang: []const u8,
    units: []const Unit,
    start_here: []const []const u8,
    warnings: std.json.Value,
) !tool.Outcome {
    var unit_values = tool.array(ctx.arena);
    for (units) |unit| {
        try tool.append(&unit_values, try unitToJson(ctx.arena, unit, parsed.include_tests));
    }

    var start_values = tool.array(ctx.arena);
    for (start_here) |id| try tool.append(&start_values, tool.string(id));

    var data = tool.object();
    try tool.putString(&data, ctx.arena, "lang", effective_lang);
    try tool.putString(&data, ctx.arena, "root", parsed.root);
    try tool.put(&data, ctx.arena, "units", unit_values);
    try tool.put(&data, ctx.arena, "start_here", start_values);
    try tool.put(&data, ctx.arena, "decisions", tool.array(ctx.arena));
    try tool.put(&data, ctx.arena, "warnings", warnings);

    const summary = if (start_here.len > 0)
        try std.fmt.allocPrint(
            ctx.arena,
            "analyze: {d} unit(s) in {s} under '{s}'; start_here: {s}",
            .{ units.len, effective_lang, parsed.root, start_here[0] },
        )
    else
        try std.fmt.allocPrint(
            ctx.arena,
            "analyze: 0 units in {s} under '{s}'",
            .{ effective_lang, parsed.root },
        );
    return .{ .ok = .{ .summary = summary, .data = data } };
}

fn unitToJson(arena: std.mem.Allocator, unit: Unit, include_tests: bool) !std.json.Value {
    var obj = tool.object();
    try tool.putString(&obj, arena, "id", unit.id);
    try tool.putString(&obj, arena, "path", unit.path);
    try tool.putInt(&obj, arena, "lines", @intCast(unit.lines));

    var exports = tool.array(arena);
    for (unit.exports) |entry| {
        var item = tool.object();
        try tool.putString(&item, arena, "name", entry.name);
        if (!std.mem.eql(u8, entry.kind, "function")) {
            try tool.putString(&item, arena, "kind", entry.kind);
        }
        if (std.mem.eql(u8, entry.kind, "function")) {
            var args = tool.array(arena);
            for (entry.args) |arg| try tool.append(&args, tool.string(arg));
            try tool.put(&item, arena, "args", args);
            if (entry.returns) |returns| try tool.putString(&item, arena, "returns", returns);
        }
        try tool.putBool(&item, arena, "bridgeable", entry.bridgeable);
        if (entry.reason) |reason| try tool.putString(&item, arena, "reason", reason);
        try tool.append(&exports, item);
    }
    try tool.put(&obj, arena, "exports", exports);

    if (include_tests) {
        var tests = tool.array(arena);
        for (unit.tests) |path| try tool.append(&tests, tool.string(path));
        try tool.put(&obj, arena, "tests", tests);
    }

    try tool.putInt(&obj, arena, "wave", @intCast(unit.wave));
    try tool.putInt(&obj, arena, "readiness", @intCast(unit.readiness));
    try tool.putInt(&obj, arena, "priority", @intCast(unit.priority));
    try tool.putString(&obj, arena, "bridge", unit.bridge);

    var risks = tool.array(arena);
    for (unit.risks) |risk| {
        var item = tool.object();
        try tool.putString(&item, arena, "id", risk.id);
        try tool.putString(&item, arena, "severity", risk.severity.label());
        try tool.putString(&item, arena, "file", unit.path);
        try tool.putInt(&item, arena, "line", @intCast(risk.line));
        try tool.putString(&item, arena, "note", risk.note);
        try tool.append(&risks, item);
    }
    try tool.put(&obj, arena, "risks", risks);
    try tool.put(&obj, arena, "kept", tool.array(arena));
    return obj;
}

fn appendWarning(
    arena: std.mem.Allocator,
    list: *std.json.Value,
    code: []const u8,
    message: []const u8,
) !void {
    var item = tool.object();
    try tool.putString(&item, arena, "code", code);
    try tool.putString(&item, arena, "message", message);
    try tool.append(list, item);
}

fn usageOutcome(ctx: *tool.Context, comptime format: []const u8, args: anytype) !tool.Outcome {
    const message = try std.fmt.allocPrint(ctx.arena, format, args);
    return tool.fail("ZA_E_USAGE", message, null);
}

fn notFoundOutcome(ctx: *tool.Context, root: []const u8) !tool.Outcome {
    return tool.fail(
        "ZA_E_NOT_FOUND",
        try std.fmt.allocPrint(ctx.arena, "workspace root not found or not a directory: {s}", .{root}),
        "pass root as an existing project directory",
    );
}

fn jailOutcome(ctx: *tool.Context, root: []const u8) !tool.Outcome {
    return tool.fail(
        "ZA_E_USAGE",
        try std.fmt.allocPrint(
            ctx.arena,
            "root '{s}' resolves outside the workspace jail; symlinks are resolved before the jail check",
            .{root},
        ),
        "pass root inside the server's active workspace root (relative paths resolve from it)",
    );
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

fn pathWithinWorkspace(workspace: []const u8, candidate: []const u8) bool {
    if (workspace.len == 0 or candidate.len == 0) return false;
    const case_insensitive = @import("builtin").os.tag == .windows;

    var ws_buf: [4096]u8 = undefined;
    var cand_buf: [4096]u8 = undefined;
    const ws_len = normJailPath(&ws_buf, workspace) orelse return false;
    const cand_len = normJailPath(&cand_buf, candidate) orelse return false;
    const ws = ws_buf[0..ws_len];
    const cand = cand_buf[0..cand_len];

    if (ws.len == cand.len) {
        return if (case_insensitive) asciiEqlIgnoreCase(ws, cand) else std.mem.eql(u8, ws, cand);
    }
    if (cand.len < ws.len) return false;
    const prefix = cand[0..ws.len];
    const prefix_ok = if (case_insensitive) asciiEqlIgnoreCase(ws, prefix) else std.mem.eql(u8, ws, prefix);
    if (!prefix_ok) return false;
    if (ws[ws.len - 1] == '/') return true;
    return cand[ws.len] == '/';
}

fn normJailPath(buffer: []u8, input: []const u8) ?usize {
    if (input.len > buffer.len) return null;
    for (input, 0..) |raw, index| {
        buffer[index] = if (raw == '\\') '/' else raw;
    }
    var len = input.len;
    while (len > 1 and buffer[len - 1] == '/') {
        if (len == 3 and buffer[1] == ':') break;
        len -= 1;
    }
    return len;
}

fn ioOutcome(ctx: *tool.Context, comptime format: []const u8, args: anytype) !tool.Outcome {
    const message = try std.fmt.allocPrint(ctx.arena, format, args);
    return tool.fail("ZA_E_IO", message, null);
}
fn lessThanEntryInfo(_: void, lhs: EntryInfo, rhs: EntryInfo) bool {
    return std.mem.lessThan(u8, lhs.name, rhs.name);
}

fn joinRel(arena: std.mem.Allocator, prefix: []const u8, name: []const u8) ![]const u8 {
    if (prefix.len == 0) return arena.dupe(u8, name);
    return std.fmt.allocPrint(arena, "{s}/{s}", .{ prefix, name });
}

fn walkDirectory(
    result_arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: std.Io,
    abs_dir: []const u8,
    rel_prefix: []const u8,
    workspace_real: []const u8,
    visited_dirs: *std.StringHashMap(void),
    limits: Limits,
    warnings: *std.json.Value,
    files: *std.array_list.Managed(PathEntry),
    budget: *BudgetState,
    depth: usize,
) !void {
    if (depth > limits.max_depth) {
        budget.hit_depth = true;
        return;
    }
    if (budget.hit_files) return;

    var dir = try std.Io.Dir.cwd().openDir(io, abs_dir, .{ .iterate = true });
    defer dir.close(io);

    var local_state = std.heap.ArenaAllocator.init(gpa);
    defer local_state.deinit();
    const local = local_state.allocator();

    var entries: std.array_list.Managed(EntryInfo) = .init(local);
    var iterator = dir.iterate();
    while (try iterator.next(io)) |entry| {
        try entries.append(.{
            .name = try local.dupe(u8, entry.name),
            .kind = entry.kind,
        });
    }
    std.mem.sort(EntryInfo, entries.items, {}, lessThanEntryInfo);

    for (entries.items) |info| {
        if (budget.hit_files) return;
        if (info.kind == .file and !std.mem.endsWith(u8, info.name, ".py")) continue;
        const rel = try joinRel(result_arena, rel_prefix, info.name);
        const child_abs = try std.fs.path.join(local, &.{ abs_dir, info.name });

        switch (info.kind) {
            .directory => {
                if (isSkippedDir(info.name)) continue;
                const real = try std.Io.Dir.cwd().realPathFileAlloc(io, child_abs, result_arena);
                if (!pathWithinWorkspace(workspace_real, real)) {
                    try appendWarning(
                        result_arena,
                        warnings,
                        "directory_outside_jail",
                        try std.fmt.allocPrint(result_arena, "skipped directory '{s}': resolves outside the workspace jail", .{rel}),
                    );
                    continue;
                }
                if (pathHasSkippedComponent(workspace_real, abs_dir, real)) continue;
                if (visited_dirs.contains(real)) {
                    try appendWarning(
                        result_arena,
                        warnings,
                        "directory_cycle",
                        try std.fmt.allocPrint(result_arena, "skipped directory '{s}': already visited", .{rel}),
                    );
                    continue;
                }
                try visited_dirs.put(real, {});
                try walkDirectory(
                    result_arena,
                    gpa,
                    io,
                    real,
                    rel,
                    workspace_real,
                    visited_dirs,
                    limits,
                    warnings,
                    files,
                    budget,
                    depth + 1,
                );
            },
            .file => {
                if (!std.mem.endsWith(u8, info.name, ".py")) continue;
                if (files.items.len >= limits.max_files) {
                    budget.hit_files = true;
                    return;
                }
                try files.append(.{ .rel = rel, .abs = try result_arena.dupe(u8, child_abs) });
            },
            .sym_link => {
                const real = std.Io.Dir.cwd().realPathFileAlloc(io, child_abs, result_arena) catch |err| {
                    try appendWarning(
                        result_arena,
                        warnings,
                        "symlink_unresolvable",
                        try std.fmt.allocPrint(
                            result_arena,
                            "skipped symlink '{s}': target cannot be resolved ({s})",
                            .{ rel, @errorName(err) },
                        ),
                    );
                    continue;
                };
                if (!pathWithinWorkspace(workspace_real, real)) {
                    try appendWarning(
                        result_arena,
                        warnings,
                        "symlink_outside_jail",
                        try std.fmt.allocPrint(
                            result_arena,
                            "skipped symlink '{s}': target resolves outside the workspace jail",
                            .{rel},
                        ),
                    );
                    continue;
                }
                if (pathHasSkippedComponent(workspace_real, abs_dir, real)) continue;
                const target_stat = std.Io.Dir.cwd().statFile(io, real, .{}) catch |err| {
                    try appendWarning(
                        result_arena,
                        warnings,
                        "symlink_unresolvable",
                        try std.fmt.allocPrint(
                            result_arena,
                            "skipped symlink '{s}': target cannot be statted ({s})",
                            .{ rel, @errorName(err) },
                        ),
                    );
                    continue;
                };
                if (target_stat.kind == .directory) {
                    if (isSkippedDir(info.name)) continue;
                    if (visited_dirs.contains(real)) {
                        try appendWarning(
                            result_arena,
                            warnings,
                            "symlink_cycle",
                            try std.fmt.allocPrint(
                                result_arena,
                                "skipped symlink '{s}': directory cycle",
                                .{rel},
                            ),
                        );
                        continue;
                    }
                    try visited_dirs.put(real, {});
                    try walkDirectory(
                        result_arena,
                        gpa,
                        io,
                        real,
                        rel,
                        workspace_real,
                        visited_dirs,
                        limits,
                        warnings,
                        files,
                        budget,
                        depth + 1,
                    );
                } else if (target_stat.kind == .file) {
                    if (!std.mem.endsWith(u8, info.name, ".py")) continue;
                    if (files.items.len >= limits.max_files) {
                        budget.hit_files = true;
                        return;
                    }
                    try files.append(.{ .rel = rel, .abs = real });
                }
            },
            else => {},
        }
    }
}

fn readFileWithinBudget(
    io: std.Io,
    file_abs: []const u8,
    file_rel: []const u8,
    scratch: std.mem.Allocator,
    limits: Limits,
    budget: *BudgetState,
    result_arena: std.mem.Allocator,
    warnings: *std.json.Value,
) !?[]const u8 {
    const st = std.Io.Dir.cwd().statFile(io, file_abs, .{}) catch |err| {
        try appendWarning(
            result_arena,
            warnings,
            "unreadable_file",
            try std.fmt.allocPrint(result_arena, "skipped '{s}': {s}", .{ file_rel, @errorName(err) }),
        );
        return null;
    };
    if (st.kind != .file) return null;
    if (st.size > @as(u64, limits.max_file_bytes)) {
        budget.hit_file_size = true;
        return null;
    }
    if (st.size > @as(u64, limits.max_bytes) or
        @as(u64, budget.bytes_used) + st.size > @as(u64, limits.max_bytes))
    {
        budget.hit_bytes = true;
        return null;
    }
    const content = std.Io.Dir.cwd().readFileAlloc(
        io,
        file_abs,
        scratch,
        .limited(limits.max_file_bytes),
    ) catch |err| {
        try appendWarning(
            result_arena,
            warnings,
            "unreadable_file",
            try std.fmt.allocPrint(result_arena, "skipped '{s}': {s}", .{ file_rel, @errorName(err) }),
        );
        return null;
    };
    budget.bytes_used += content.len;
    return content;
}

fn normalizePath(arena: std.mem.Allocator, path: []const u8) ![]const u8 {
    const copy = try arena.dupe(u8, path);
    for (copy) |*byte| {
        if (byte.* == '\\') byte.* = '/';
    }
    return copy;
}

fn lessThanPathEntry(_: void, lhs: PathEntry, rhs: PathEntry) bool {
    return std.mem.lessThan(u8, lhs.rel, rhs.rel);
}

fn isSkippedDir(name: []const u8) bool {
    for (skipped_dirs) |candidate| {
        if (std.mem.eql(u8, candidate, name)) return true;
    }
    return false;
}

fn relativeJailPath(workspace_norm: []const u8, path_norm: []const u8) []const u8 {
    if (path_norm.len <= workspace_norm.len) return "";
    var start = workspace_norm.len;
    if (workspace_norm.len > 0 and workspace_norm[workspace_norm.len - 1] != '/') start += 1;
    if (start >= path_norm.len) return "";
    return path_norm[start..];
}

/// True when `candidate` reaches a skipped directory component below `base_dir`
/// (or below the workspace when it lies outside `base_dir`). Components shared
/// with `base_dir` itself are ignored so a workspace or temp root that happens
/// to live under a skipped-looking ancestor still scans normally.
fn pathHasSkippedComponent(workspace: []const u8, base_dir: []const u8, candidate: []const u8) bool {
    var ws_buf: [4096]u8 = undefined;
    var base_buf: [4096]u8 = undefined;
    var cand_buf: [4096]u8 = undefined;
    const ws = ws_buf[0..(normJailPath(&ws_buf, workspace) orelse return false)];
    const base_n = base_buf[0..(normJailPath(&base_buf, base_dir) orelse return false)];
    const cand = cand_buf[0..(normJailPath(&cand_buf, candidate) orelse return false)];
    if (!pathWithinWorkspace(ws, cand)) return false;

    const case_insensitive = @import("builtin").os.tag == .windows;
    const base_rel = relativeJailPath(ws, base_n);
    const cand_rel = relativeJailPath(ws, cand);
    var base_it = std.mem.splitScalar(u8, base_rel, '/');
    var cand_it = std.mem.splitScalar(u8, cand_rel, '/');
    var diverged = false;
    while (cand_it.next()) |part| {
        if (part.len == 0) continue;
        if (!diverged) {
            if (base_it.next()) |base_part| {
                if (base_part.len > 0) {
                    const same = if (case_insensitive) asciiEqlIgnoreCase(base_part, part) else std.mem.eql(u8, base_part, part);
                    if (same) continue;
                }
            }
            diverged = true;
        }
        if (isSkippedDir(part)) return true;
    }
    return false;
}

fn isTestFile(rel: []const u8) bool {
    const base = std.fs.path.basename(rel);
    if (std.mem.startsWith(u8, base, "test_")) return true;
    if (std.mem.endsWith(u8, base, "_test.py")) return true;
    var parts = std.mem.splitScalar(u8, rel, '/');
    while (parts.next()) |part| {
        if (std.mem.eql(u8, part, "tests") or std.mem.eql(u8, part, "test")) return true;
    }
    return false;
}

fn fileStem(rel: []const u8) []const u8 {
    const base = std.fs.path.basename(rel);
    if (std.mem.endsWith(u8, base, ".py")) return base[0 .. base.len - 3];
    return base;
}

fn globMatch(pattern: []const u8, text: []const u8) bool {
    return globMatchAt(pattern, 0, text, 0, 0);
}

fn globMatchAt(pattern: []const u8, p: usize, text: []const u8, t: usize, depth: usize) bool {
    if (depth > 512) return false;
    if (p == pattern.len) return t == text.len;
    const ch = pattern[p];
    if (ch == '*') {
        if (p + 1 < pattern.len and pattern[p + 1] == '*') {
            var q = p + 2;
            while (q < pattern.len and pattern[q] == '*') q += 1;
            if (q < pattern.len and pattern[q] == '/') {
                if (globMatchAt(pattern, q + 1, text, t, depth + 1)) return true;
                var i = t;
                while (i < text.len) : (i += 1) {
                    if (text[i] == '/' and globMatchAt(pattern, q + 1, text, i + 1, depth + 1)) return true;
                }
                return false;
            }
            var i = t;
            while (i <= text.len) : (i += 1) {
                if (globMatchAt(pattern, q, text, i, depth + 1)) return true;
            }
            return false;
        }
        var i = t;
        while (i <= text.len) : (i += 1) {
            if (globMatchAt(pattern, p + 1, text, i, depth + 1)) return true;
            if (i < text.len and text[i] == '/') break;
        }
        return false;
    }
    if (t >= text.len) return false;
    if (ch == '?') {
        if (text[t] == '/') return false;
        return globMatchAt(pattern, p + 1, text, t + 1, depth + 1);
    }
    if (ch != text[t]) return false;
    return globMatchAt(pattern, p + 1, text, t + 1, depth + 1);
}

fn matchesGlobs(globs: ?[]const []const u8, rel: []const u8) bool {
    const list = globs orelse return true;
    if (list.len == 0) return true;
    for (list) |pattern| {
        if (globMatch(pattern, rel)) return true;
    }
    return false;
}

fn isIdentChar(ch: u8) bool {
    return (ch >= 'a' and ch <= 'z') or (ch >= 'A' and ch <= 'Z') or
        (ch >= '0' and ch <= '9') or ch == '_';
}

fn sanitizeId(arena: std.mem.Allocator, stem: []const u8) ![]const u8 {
    var out: std.array_list.Managed(u8) = .init(arena);
    var pending_dash = false;
    for (stem) |raw| {
        const ch = if (raw >= 'A' and raw <= 'Z') raw + ('a' - 'A') else raw;
        if ((ch >= 'a' and ch <= 'z') or (ch >= '0' and ch <= '9')) {
            if (pending_dash and out.items.len > 0) try out.append('-');
            pending_dash = false;
            try out.append(ch);
        } else {
            pending_dash = true;
        }
    }
    if (out.items.len == 0) return "unit";
    return out.items;
}

fn uniqueUnitId(
    arena: std.mem.Allocator,
    stem: []const u8,
    used: *std.StringHashMap(void),
) ![]const u8 {
    const base = try sanitizeId(arena, stem);
    if (!used.contains(base)) {
        try used.put(base, {});
        return base;
    }
    var suffix: usize = 2;
    while (true) : (suffix += 1) {
        const candidate = try std.fmt.allocPrint(arena, "{s}-{d}", .{ base, suffix });
        if (!used.contains(candidate)) {
            try used.put(candidate, {});
            return candidate;
        }
    }
}

fn testMatchesUnit(test_ref: TestRef, unit_stem: []const u8) bool {
    if (std.mem.eql(u8, test_ref.stem, unit_stem)) return true;
    if (test_ref.stem.len >= 5 and std.mem.startsWith(u8, test_ref.stem, "test_") and std.mem.eql(u8, test_ref.stem[5..], unit_stem)) return true;
    if (test_ref.stem.len >= 5 and std.mem.endsWith(u8, test_ref.stem, "_test") and std.mem.eql(u8, test_ref.stem[0 .. test_ref.stem.len - 5], unit_stem)) return true;
    for (test_ref.modules) |module| {
        if (std.mem.eql(u8, module, unit_stem)) return true;
    }
    return false;
}

fn moduleTokenEnd(text: []const u8) usize {
    var end: usize = 0;
    while (end < text.len and (isIdentChar(text[end]) or text[end] == '.')) end += 1;
    return end;
}

fn addModuleComponents(
    refs: *std.array_list.Managed([]const u8),
    result_arena: std.mem.Allocator,
    module: []const u8,
) !void {
    var start: usize = 0;
    while (start < module.len and module[start] == '.') start += 1;
    var parts = std.mem.splitScalar(u8, module[start..], '.');
    while (parts.next()) |part| {
        if (part.len == 0) continue;
        var seen = false;
        for (refs.items) |existing| {
            if (std.mem.eql(u8, existing, part)) {
                seen = true;
                break;
            }
        }
        if (!seen) try refs.append(try result_arena.dupe(u8, part));
    }
}

fn collectImportedModules(
    refs: *std.array_list.Managed([]const u8),
    result_arena: std.mem.Allocator,
    rest: []const u8,
) !void {
    var segments = std.mem.splitScalar(u8, rest, ',');
    while (segments.next()) |segment| {
        const trimmed = std.mem.trim(u8, segment, " \t\r");
        if (trimmed.len == 0) continue;
        const end = moduleTokenEnd(trimmed);
        if (end == 0) continue;
        try addModuleComponents(refs, result_arena, trimmed[0..end]);
    }
}

fn collectModuleReferences(
    result_arena: std.mem.Allocator,
    scratch: std.mem.Allocator,
    content: []const u8,
) ![]const []const u8 {
    var refs: std.array_list.Managed([]const u8) = .init(result_arena);
    var triple_state: ?u8 = null;
    var lines = std.mem.splitScalar(u8, content, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trimEnd(u8, raw_line, "\r");
        const lex = try lexLine(scratch, line, &triple_state);
        const code = std.mem.trim(u8, lex.code, " \t\r");
        if (code.len == 0) continue;
        if (std.mem.startsWith(u8, code, "import ")) {
            try collectImportedModules(&refs, result_arena, code[7..]);
        } else if (std.mem.startsWith(u8, code, "from ")) {
            const rest = std.mem.trim(u8, code[5..], " \t");
            const end = moduleTokenEnd(rest);
            if (end == 0) continue;
            const module = rest[0..end];
            const after = std.mem.trim(u8, rest[end..], " \t");
            if (after.len >= 6 and std.mem.startsWith(u8, after, "import") and
                (after.len == 6 or !isIdentChar(after[6])))
            {
                try addModuleComponents(&refs, result_arena, module);
            }
        }
    }
    return refs.toOwnedSlice();
}

const LexLine = struct {
    code: []const u8,
    ascii_encode: bool,
    ascii_decode: bool,
};

const LexState = struct {
    out: std.array_list.Managed(u8),
    ascii_encode: bool = false,
    ascii_decode: bool = false,
    triple_state: *?u8,
};

const StringStart = struct {
    content_start: usize,
    quote: u8,
    is_f: bool,
    triple: bool,
};

const AsciiCodecContext = enum { none, encode, decode };

fn isStringPrefixChar(ch: u8) bool {
    return switch (ch) {
        'r', 'R', 'b', 'B', 'u', 'U', 'f', 'F', 't', 'T' => true,
        else => false,
    };
}

fn lowerAscii(ch: u8) u8 {
    return if (ch >= 'A' and ch <= 'Z') ch + ('a' - 'A') else ch;
}

fn validTwoCharPrefix(a: u8, b: u8) bool {
    const la = lowerAscii(a);
    const lb = lowerAscii(b);
    return (la == 'b' and lb == 'r') or (la == 'r' and lb == 'b') or
        (la == 'f' and lb == 'r') or (la == 'r' and lb == 'f') or
        (la == 't' and lb == 'r') or (la == 'r' and lb == 't');
}

fn stringStartAt(line: []const u8, i: usize) ?StringStart {
    if (i >= line.len) return null;
    const ch = line[i];
    var quote_index: usize = undefined;
    var is_f = false;
    if (ch == '"' or ch == '\'') {
        quote_index = i;
    } else {
        if (i > 0 and isIdentChar(line[i - 1])) return null;
        if (i + 2 < line.len and validTwoCharPrefix(ch, line[i + 1]) and
            (line[i + 2] == '"' or line[i + 2] == '\''))
        {
            is_f = ch == 'f' or ch == 'F' or line[i + 1] == 'f' or line[i + 1] == 'F';
            quote_index = i + 2;
        } else if (i + 1 < line.len and isStringPrefixChar(ch) and
            (line[i + 1] == '"' or line[i + 1] == '\''))
        {
            is_f = ch == 'f' or ch == 'F';
            quote_index = i + 1;
        } else {
            return null;
        }
    }
    const quote = line[quote_index];
    const triple = quote_index + 2 < line.len and line[quote_index + 1] == quote and line[quote_index + 2] == quote;
    return .{
        .content_start = quote_index + if (triple) @as(usize, 3) else 1,
        .quote = quote,
        .is_f = is_f,
        .triple = triple,
    };
}

fn trimTrailingSpaces(text: []const u8, end_in: usize) usize {
    var end = end_in;
    while (end > 0 and (text[end - 1] == ' ' or text[end - 1] == '\t')) end -= 1;
    return end;
}

/// Classify a literal `"ascii"` only when it is the direct codec argument of
/// `.encode(...)` or `.decode(...)` (positional first argument or `encoding=`),
/// rather than any `"ascii"` string elsewhere on the same line.
fn asciiArgContext(emitted: []const u8) AsciiCodecContext {
    var end = trimTrailingSpaces(emitted, emitted.len);
    if (end == 0) return .none;
    if (emitted[end - 1] == '=') {
        end = trimTrailingSpaces(emitted, end - 1);
        const keyword = "encoding";
        if (end < keyword.len) return .none;
        if (!std.mem.eql(u8, emitted[end - keyword.len .. end], keyword)) return .none;
        end -= keyword.len;
        if (end > 0 and isIdentChar(emitted[end - 1])) return .none;
        end = trimTrailingSpaces(emitted, end);
    }
    if (end >= 8 and std.mem.eql(u8, emitted[end - 8 .. end], ".encode(")) return .encode;
    if (end >= 8 and std.mem.eql(u8, emitted[end - 8 .. end], ".decode(")) return .decode;
    return .none;
}

fn consumeNonFString(line: []const u8, start: StringStart, index: *usize, st: *LexState) std.mem.Allocator.Error!void {
    if (start.triple) {
        var i = start.content_start;
        var closed = false;
        while (i < line.len) {
            if (line[i] == '\\' and i + 1 < line.len) {
                i += 2;
                continue;
            }
            if (i + 2 < line.len and line[i] == start.quote and line[i + 1] == start.quote and line[i + 2] == start.quote) {
                i += 3;
                closed = true;
                break;
            }
            i += 1;
        }
        if (closed) {
            index.* = i;
        } else {
            st.triple_state.* = start.quote;
            index.* = line.len;
        }
        return;
    }
    var j = start.content_start;
    var closed = false;
    while (j < line.len) {
        if (line[j] == '\\') {
            j += 2;
            continue;
        }
        if (line[j] == start.quote) {
            closed = true;
            break;
        }
        j += 1;
    }
    if (closed and std.mem.eql(u8, line[start.content_start..j], "ascii")) {
        switch (asciiArgContext(st.out.items)) {
            .encode => st.ascii_encode = true,
            .decode => st.ascii_decode = true,
            .none => {},
        }
    }
    try st.out.appendSlice("\"\"");
    index.* = if (closed) j + 1 else line.len;
}

fn lexFormatSpec(line: []const u8, index: *usize, st: *LexState, depth: usize) std.mem.Allocator.Error!void {
    while (index.* < line.len) {
        const ch = line[index.*];
        if (ch == '}') {
            index.* += 1;
            return;
        }
        if (ch == '{') {
            index.* += 1;
            try st.out.append(' ');
            try lexFExpr(line, index, st, depth + 1);
            try st.out.append(' ');
            continue;
        }
        index.* += 1;
    }
}

fn lexFExpr(line: []const u8, index: *usize, st: *LexState, depth: usize) std.mem.Allocator.Error!void {
    if (depth > 32) {
        index.* = line.len;
        return;
    }
    var bracket_depth: i32 = 0;
    while (index.* < line.len) {
        if (stringStartAt(line, index.*) != null) {
            try lexStringToken(line, index, st, depth);
            continue;
        }
        const i = index.*;
        const ch = line[i];
        if (ch == '#') {
            index.* = line.len;
            return;
        }
        if (ch == '{' or ch == '(' or ch == '[') {
            bracket_depth += 1;
            try st.out.append(ch);
            index.* += 1;
            continue;
        }
        if (ch == '}') {
            if (bracket_depth <= 0) {
                index.* += 1;
                return;
            }
            bracket_depth -= 1;
            try st.out.append(ch);
            index.* += 1;
            continue;
        }
        if (ch == ')' or ch == ']') {
            if (bracket_depth > 0) bracket_depth -= 1;
            try st.out.append(ch);
            index.* += 1;
            continue;
        }
        if (ch == ':' and bracket_depth == 0) {
            index.* += 1;
            try lexFormatSpec(line, index, st, depth);
            return;
        }
        if (ch == '!' and bracket_depth == 0 and (i + 1 >= line.len or line[i + 1] != '=')) {
            index.* += 1;
            if (index.* < line.len and (line[index.*] == 'r' or line[index.*] == 's' or line[index.*] == 'a')) {
                index.* += 1;
            }
            if (index.* < line.len and line[index.*] == ':') {
                index.* += 1;
                try lexFormatSpec(line, index, st, depth);
            } else if (index.* < line.len and line[index.*] == '}') {
                index.* += 1;
            } else {
                try lexFormatSpec(line, index, st, depth);
            }
            return;
        }
        try st.out.append(ch);
        index.* += 1;
    }
}

fn lexFString(line: []const u8, start: StringStart, index: *usize, st: *LexState, depth: usize) std.mem.Allocator.Error!bool {
    try st.out.appendSlice("\"\"");
    var i = start.content_start;
    while (i < line.len) {
        const ch = line[i];
        if (ch == '\\') {
            i = @min(i + 2, line.len);
            continue;
        }
        if (start.triple) {
            if (i + 2 < line.len and line[i] == start.quote and line[i + 1] == start.quote and line[i + 2] == start.quote) {
                index.* = i + 3;
                return true;
            }
        } else if (ch == start.quote) {
            index.* = i + 1;
            return true;
        }
        if (ch == '{') {
            if (i + 1 < line.len and line[i + 1] == '{') {
                i += 2;
                continue;
            }
            index.* = i + 1;
            try st.out.append(' ');
            try lexFExpr(line, index, st, depth + 1);
            try st.out.append(' ');
            i = index.*;
            continue;
        }
        if (ch == '}') {
            if (i + 1 < line.len and line[i + 1] == '}') {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        i += 1;
    }
    index.* = line.len;
    return false;
}

fn lexStringToken(line: []const u8, index: *usize, st: *LexState, depth: usize) std.mem.Allocator.Error!void {
    const start = stringStartAt(line, index.*) orelse {
        index.* += 1;
        return;
    };
    if (start.is_f) {
        const closed = try lexFString(line, start, index, st, depth);
        if (!closed and start.triple) st.triple_state.* = start.quote;
        return;
    }
    try consumeNonFString(line, start, index, st);
}

fn lexTopCode(line: []const u8, index: *usize, st: *LexState, depth: usize) std.mem.Allocator.Error!void {
    while (index.* < line.len) {
        if (stringStartAt(line, index.*) != null) {
            try lexStringToken(line, index, st, depth);
            continue;
        }
        const ch = line[index.*];
        if (ch == '#') {
            index.* = line.len;
            return;
        }
        try st.out.append(ch);
        index.* += 1;
    }
}

/// Lex one line, updating the persistent triple-quote state. The returned
/// `code` keeps only code outside comments and docstrings; ordinary string
/// literals are replaced with `""` so their contents cannot trigger risks or
/// confuse signature parsing. f-string expression segments are lexed as code
/// so real calls inside {...} still produce risk hits. Comments and
/// single-line triple strings never change declaration/risk scans for other
/// lines.
fn lexLine(arena: std.mem.Allocator, line: []const u8, triple_state: *?u8) !LexLine {
    var st = LexState{
        .out = .init(arena),
        .triple_state = triple_state,
    };
    var i: usize = 0;
    if (triple_state.*) |quote| {
        var closed = false;
        while (i < line.len) {
            if (line[i] == '\\' and i + 1 < line.len) {
                i += 2;
                continue;
            }
            if (i + 2 < line.len and line[i] == quote and line[i + 1] == quote and line[i + 2] == quote) {
                triple_state.* = null;
                i += 3;
                closed = true;
                break;
            }
            i += 1;
        }
        if (!closed) {
            return .{ .code = "", .ascii_encode = false, .ascii_decode = false };
        }
    }
    try lexTopCode(line, &i, &st, 0);
    return .{
        .code = std.mem.trimEnd(u8, st.out.items, " \t\r"),
        .ascii_encode = st.ascii_encode,
        .ascii_decode = st.ascii_decode,
    };
}

fn hasRegexImport(code: []const u8) bool {
    const trimmed = std.mem.trim(u8, code, " \t\r");
    if (std.mem.startsWith(u8, trimmed, "import ")) {
        const rest = trimmed[7..];
        var segments = std.mem.splitScalar(u8, rest, ',');
        while (segments.next()) |segment| {
            const seg = std.mem.trim(u8, segment, " \t\r");
            const end = moduleTokenEnd(seg);
            if (end > 0 and std.mem.eql(u8, seg[0..end], "re")) return true;
        }
        return false;
    }
    if (std.mem.startsWith(u8, trimmed, "from ")) {
        const rest = std.mem.trim(u8, trimmed[5..], " \t");
        const end = moduleTokenEnd(rest);
        if (end == 0 or !std.mem.eql(u8, rest[0..end], "re")) return false;
        const after = std.mem.trim(u8, rest[end..], " \t");
        return after.len >= 6 and std.mem.startsWith(u8, after, "import") and
            (after.len == 6 or !isIdentChar(after[6]));
    }
    return false;
}

fn countLines(content: []const u8) u32 {
    if (content.len == 0) return 0;
    var count: u32 = @intCast(std.mem.countScalar(u8, content, '\n'));
    if (content[content.len - 1] != '\n') count += 1;
    return count;
}

fn containsMainGuard(content: []const u8) bool {
    return std.mem.indexOf(u8, content, "__name__") != null and
        std.mem.indexOf(u8, content, "__main__") != null;
}

fn normalizeWhitespace(arena: std.mem.Allocator, text: []const u8) ![]const u8 {
    var out: std.array_list.Managed(u8) = .init(arena);
    var last_space = false;
    for (text) |ch| {
        if (ch == ' ' or ch == '\t' or ch == '\r' or ch == '\n') {
            if (!last_space and out.items.len > 0) try out.append(' ');
            last_space = true;
        } else {
            try out.append(ch);
            last_space = false;
        }
    }
    return std.mem.trimEnd(u8, out.items, " ");
}

fn bracketDelta(code: []const u8) i32 {
    var delta: i32 = 0;
    for (code) |ch| {
        if (ch == '(' or ch == '[' or ch == '{') {
            delta += 1;
        } else if (ch == ')' or ch == ']' or ch == '}') {
            delta -= 1;
        }
    }
    return delta;
}

fn hasTopLevelColon(code: []const u8) bool {
    var depth: i32 = 0;
    for (code) |ch| {
        if (ch == '(' or ch == '[' or ch == '{') {
            depth += 1;
        } else if (ch == ')' or ch == ']' or ch == '}') {
            if (depth > 0) depth -= 1;
        } else if (ch == ':' and depth == 0) {
            return true;
        }
    }
    return false;
}

fn scanPythonSource(
    result_arena: std.mem.Allocator,
    scratch: std.mem.Allocator,
    content: []const u8,
) !SourceScan {
    var exports: std.array_list.Managed(Export) = .init(result_arena);
    var risks: std.array_list.Managed(Risk) = .init(result_arena);
    var decl_buf: std.array_list.Managed(u8) = .init(scratch);
    var decl_active = false;
    var decl_depth: i32 = 0;

    var triple_state: ?u8 = null;
    var line_number: u32 = 1;
    var it = std.mem.splitScalar(u8, content, '\n');
    while (it.next()) |raw_line| : (line_number += 1) {
        const line = std.mem.trimEnd(u8, raw_line, "\r");
        const lex = try lexLine(scratch, line, &triple_state);
        const code = lex.code;
        const trimmed = std.mem.trim(u8, code, " \t\r");

        if (trimmed.len > 0) {
            for (risk_rules) |rule| {
                var matched: ?[]const u8 = null;
                if (rule.requires_ascii_literal) {
                    if (lex.ascii_encode) {
                        matched = ".encode(\"ascii\"";
                    } else if (lex.ascii_decode) {
                        matched = ".decode(\"ascii\"";
                    }
                } else {
                    for (rule.patterns) |pattern| {
                        if (std.mem.indexOf(u8, trimmed, pattern) != null) {
                            matched = pattern;
                            break;
                        }
                    }
                    if (matched == null and std.mem.eql(u8, rule.id, "regex") and hasRegexImport(trimmed)) {
                        matched = if (std.mem.startsWith(u8, trimmed, "from ")) "from re import" else "import re";
                    }
                }
                if (matched) |token| {
                    try risks.append(.{
                        .id = rule.id,
                        .severity = rule.severity,
                        .line = line_number,
                        .note = try std.fmt.allocPrint(result_arena, "{s} ('{s}')", .{ rule.note, token }),
                    });
                }
            }
        }

        const top_level = code.len > 0 and code[0] != ' ' and code[0] != '\t';
        if (decl_active) {
            var piece = trimmed;
            var backslash = false;
            if (std.mem.endsWith(u8, piece, "\\")) {
                backslash = true;
                piece = std.mem.trimEnd(u8, piece[0 .. piece.len - 1], " \t");
            }
            try decl_buf.append(' ');
            try decl_buf.appendSlice(piece);
            decl_depth += bracketDelta(piece);
            if (!backslash and decl_depth <= 0 and hasTopLevelColon(decl_buf.items)) {
                decl_active = false;
                try parseTopLevelDeclaration(result_arena, decl_buf.items, &exports);
                decl_buf.clearRetainingCapacity();
                decl_depth = 0;
            }
        } else if (top_level) {
            if (std.mem.startsWith(u8, trimmed, "def ") or std.mem.startsWith(u8, trimmed, "async def ")) {
                var piece = trimmed;
                var backslash = false;
                if (std.mem.endsWith(u8, piece, "\\")) {
                    backslash = true;
                    piece = std.mem.trimEnd(u8, piece[0 .. piece.len - 1], " \t");
                }
                decl_buf.clearRetainingCapacity();
                try decl_buf.appendSlice(piece);
                decl_depth = bracketDelta(piece);
                if (!backslash and decl_depth <= 0 and hasTopLevelColon(decl_buf.items)) {
                    try parseTopLevelDeclaration(result_arena, decl_buf.items, &exports);
                    decl_buf.clearRetainingCapacity();
                    decl_depth = 0;
                } else {
                    decl_active = true;
                }
            } else if (std.mem.startsWith(u8, trimmed, "class ")) {
                try parseTopLevelDeclaration(result_arena, trimmed, &exports);
            }
        }
    }

    return .{
        .exports = try exports.toOwnedSlice(),
        .risks = try risks.toOwnedSlice(),
        .lines = countLines(content),
        .is_script = containsMainGuard(content),
    };
}
fn parseTopLevelDeclaration(
    arena: std.mem.Allocator,
    line: []const u8,
    exports: *std.array_list.Managed(Export),
) !void {
    var rest: []const u8 = undefined;
    var is_class = false;
    if (std.mem.startsWith(u8, line, "def ")) {
        rest = line[4..];
    } else if (std.mem.startsWith(u8, line, "async def ")) {
        rest = line[10..];
    } else if (std.mem.startsWith(u8, line, "class ")) {
        rest = line[6..];
        is_class = true;
    } else {
        return;
    }

    var name_end: usize = 0;
    while (name_end < rest.len and isIdentChar(rest[name_end])) name_end += 1;
    if (name_end == 0) return;
    const name = try arena.dupe(u8, rest[0..name_end]);
    if (name[0] == '_') return;

    if (is_class) {
        try exports.append(.{
            .name = name,
            .kind = "class",
            .bridgeable = false,
            .reason = "mutable object graph",
        });
        return;
    }

    var cursor = name_end;
    while (cursor < rest.len and (rest[cursor] == ' ' or rest[cursor] == '\t')) cursor += 1;
    if (cursor >= rest.len or rest[cursor] != '(') return;
    const open = cursor;
    const close = findMatchingParen(rest, open) orelse return;

    var args: std.array_list.Managed([]const u8) = .init(arena);
    var has_varargs = false;
    var has_untyped = false;
    try parseParams(arena, rest[open + 1 .. close], &args, &has_varargs, &has_untyped);

    var returns: ?[]const u8 = null;
    var tail = std.mem.trim(u8, rest[close + 1 ..], " \t");
    if (tail.len > 0 and tail[0] == ':') tail = std.mem.trim(u8, tail[1..], " \t");
    if (std.mem.startsWith(u8, tail, "->")) {
        var ret = std.mem.trim(u8, tail[2..], " \t");
        if (ret.len > 0 and ret[ret.len - 1] == ':') ret = std.mem.trim(u8, ret[0 .. ret.len - 1], " \t");
        if (ret.len > 0) returns = try normalizeWhitespace(arena, ret);
    }

    var bridgeable = true;
    var reason: ?[]const u8 = null;
    if (has_varargs) {
        bridgeable = false;
        reason = "variadic parameters";
    } else if (has_untyped) {
        bridgeable = false;
        reason = "untyped parameter";
    } else {
        for (args.items) |arg_type| {
            if (!isSimpleType(arg_type)) {
                bridgeable = false;
                reason = try std.fmt.allocPrint(arena, "parameter type '{s}' is not a scalar", .{arg_type});
                break;
            }
        }
    }
    if (bridgeable) {
        if (returns == null) {
            bridgeable = false;
            reason = "missing return annotation";
        } else if (!isSimpleType(returns.?)) {
            bridgeable = false;
            reason = try std.fmt.allocPrint(arena, "return type '{s}' is not a scalar", .{returns.?});
        }
    }

    try exports.append(.{
        .name = name,
        .kind = "function",
        .args = try args.toOwnedSlice(),
        .returns = returns,
        .bridgeable = bridgeable,
        .reason = reason,
    });
}

fn findMatchingParen(text: []const u8, open: usize) ?usize {
    var depth: i32 = 1;
    var quote: u8 = 0;
    var escape = false;
    var i = open + 1;
    while (i < text.len) : (i += 1) {
        const ch = text[i];
        if (quote != 0) {
            if (escape) {
                escape = false;
            } else if (ch == '\\') {
                escape = true;
            } else if (ch == quote) {
                quote = 0;
            }
            continue;
        }
        if (ch == '"' or ch == '\'') {
            quote = ch;
        } else if (ch == '(') {
            depth += 1;
        } else if (ch == ')') {
            depth -= 1;
            if (depth == 0) return i;
        }
    }
    return null;
}

fn parseParams(
    arena: std.mem.Allocator,
    raw: []const u8,
    args: *std.array_list.Managed([]const u8),
    has_varargs: *bool,
    has_untyped: *bool,
) !void {
    var start: usize = 0;
    var depth: i32 = 0;
    var quote: u8 = 0;
    var escape = false;
    var i: usize = 0;
    while (i <= raw.len) : (i += 1) {
        if (i == raw.len) {
            try appendParam(arena, raw[start..], args, has_varargs, has_untyped);
            break;
        }
        const ch = raw[i];
        if (quote != 0) {
            if (escape) {
                escape = false;
            } else if (ch == '\\') {
                escape = true;
            } else if (ch == quote) {
                quote = 0;
            }
            continue;
        }
        if (ch == '"' or ch == '\'') {
            quote = ch;
            continue;
        }
        if (ch == '(' or ch == '[' or ch == '{') {
            depth += 1;
            continue;
        }
        if (ch == ')' or ch == ']' or ch == '}') {
            if (depth > 0) depth -= 1;
            continue;
        }
        if (ch == ',' and depth == 0) {
            try appendParam(arena, raw[start..i], args, has_varargs, has_untyped);
            start = i + 1;
        }
    }
}

fn appendParam(
    arena: std.mem.Allocator,
    segment: []const u8,
    args: *std.array_list.Managed([]const u8),
    has_varargs: *bool,
    has_untyped: *bool,
) !void {
    var seg = std.mem.trim(u8, segment, " \t\r\n");
    if (seg.len == 0) return;

    var stars: usize = 0;
    while (stars < seg.len and seg[stars] == '*') : (stars += 1) {}
    if (stars > 0) {
        seg = std.mem.trim(u8, seg[stars..], " \t");
        if (seg.len == 0) return;
        if (!std.mem.eql(u8, seg, "/")) has_varargs.* = true;
    }
    if (std.mem.eql(u8, seg, "/")) return;

    if (findTopLevelChar(seg, ':')) |colon| {
        var annotation = std.mem.trim(u8, seg[colon + 1 ..], " \t");
        if (findTopLevelChar(annotation, '=')) |eq| {
            annotation = std.mem.trim(u8, annotation[0..eq], " \t");
        }
        if (annotation.len == 0) {
            has_untyped.* = true;
            try args.append("any");
        } else {
            const normalized = try normalizeWhitespace(arena, annotation);
            try args.append(normalized);
        }
    } else {
        has_untyped.* = true;
        try args.append("any");
    }
}

fn findTopLevelChar(text: []const u8, target: u8) ?usize {
    var depth: i32 = 0;
    var quote: u8 = 0;
    var escape = false;
    for (text, 0..) |ch, index| {
        if (quote != 0) {
            if (escape) {
                escape = false;
            } else if (ch == '\\') {
                escape = true;
            } else if (ch == quote) {
                quote = 0;
            }
            continue;
        }
        if (ch == '"' or ch == '\'') {
            quote = ch;
            continue;
        }
        if (ch == '(' or ch == '[' or ch == '{') {
            depth += 1;
            continue;
        }
        if (ch == ')' or ch == ']' or ch == '}') {
            if (depth > 0) depth -= 1;
            continue;
        }
        if (ch == target and depth == 0) return index;
    }
    return null;
}

fn isSimpleType(type_name: []const u8) bool {
    const simple_types = [_][]const u8{ "str", "int", "float", "bool", "bytes", "bytearray", "None" };
    for (simple_types) |candidate| {
        if (std.mem.eql(u8, candidate, type_name)) return true;
    }
    return false;
}

const Scores = struct {
    readiness: u8,
    priority: u8,
};

fn clampScore(value: i32) u8 {
    if (value < 0) return 0;
    if (value > 100) return 100;
    return @intCast(value);
}

fn computeScores(
    exports: []const Export,
    test_count: usize,
    risks: []const Risk,
    lines: u32,
    is_script: bool,
) Scores {
    var bridgeable: i32 = 0;
    var unbridgeable: i32 = 0;
    for (exports) |entry| {
        if (entry.bridgeable) bridgeable += 1 else unbridgeable += 1;
    }

    var high: i32 = 0;
    var medium: i32 = 0;
    var low: i32 = 0;
    for (risks) |risk| {
        switch (risk.severity) {
            .high => high += 1,
            .medium => medium += 1,
            .low => low += 1,
        }
    }

    const capped_bridgeable = @min(bridgeable, 3);
    const capped_unbridgeable = @min(unbridgeable, 4);

    var readiness: i32 = 50;
    if (test_count > 0) readiness += 10;
    if (exports.len > 0) {
        readiness += capped_bridgeable * 8;
        readiness -= capped_unbridgeable * 5;
        if (unbridgeable == 0 and bridgeable > 0) readiness += 5;
    } else {
        readiness -= 10;
    }
    readiness += if (lines <= 200) 5 else -5;
    readiness -= high * 8 + medium * 4 + low * 2;

    var priority: i32 = 40;
    if (test_count > 0) priority += 25;
    priority += capped_bridgeable * 10;
    priority -= high * 6 + medium * 3 + low;
    priority += if (lines <= 150) 10 else 0;
    if (exports.len == 1) priority += 10;
    if (exports.len == 0) priority -= 10;
    if (is_script) priority -= 20;

    return .{
        .readiness = clampScore(readiness),
        .priority = clampScore(priority),
    };
}

fn waveForPriority(priority: u8) u32 {
    if (priority >= 70) return 0;
    if (priority >= 40) return 1;
    return 2;
}

fn lessThanUnit(_: void, lhs: Unit, rhs: Unit) bool {
    if (lhs.priority != rhs.priority) return lhs.priority > rhs.priority;
    if (lhs.readiness != rhs.readiness) return lhs.readiness > rhs.readiness;
    return std.mem.lessThan(u8, lhs.path, rhs.path);
}
const TestHarness = struct {
    threaded: std.Io.Threaded,
    environ_map: std.process.Environ.Map,

    fn init(self: *TestHarness) !void {
        self.threaded = .init(std.testing.allocator, .{});
        errdefer self.threaded.deinit();
        self.environ_map = std.process.Environ.Map.init(std.testing.allocator);
    }

    fn deinit(self: *TestHarness) void {
        self.environ_map.deinit();
        self.threaded.deinit();
    }

    fn call(self: *TestHarness, arena: std.mem.Allocator, args: std.json.Value) !tool.Outcome {
        return self.callLimits(arena, args, .{});
    }

    fn callLimits(self: *TestHarness, arena: std.mem.Allocator, args: std.json.Value, limits: Limits) !tool.Outcome {
        var ctx = tool.Context{
            .arena = arena,
            .gpa = std.testing.allocator,
            .io = self.threaded.io(),
            .environ_map = &self.environ_map,
            .tool_count = 9,
        };
        return runWithLimits(&ctx, args, limits);
    }
};

fn parseJsonValue(arena: std.mem.Allocator, text: []const u8) !std.json.Value {
    return std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        text,
        .{ .allocate = .alloc_always },
    );
}

fn expectFailureCode(harness: *TestHarness, args_text: []const u8, expected: []const u8) !void {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const args = try parseJsonValue(arena, args_text);
    const outcome = try harness.call(arena, args);
    const failure = switch (outcome) {
        .fail => |f| f,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings(expected, failure.code);
}

fn analyzeJson(harness: *TestHarness, args_text: []const u8) ![]u8 {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const args = try parseJsonValue(arena, args_text);
    const outcome = try harness.call(arena, args);
    const data = switch (outcome) {
        .ok => |success| success.data,
        .fail => |failure| {
            std.debug.print("analyze failed: {s}: {s}\n", .{ failure.code, failure.message });
            return error.TestUnexpectedResult;
        },
    };
    return std.json.Stringify.valueAlloc(std.testing.allocator, data, .{});
}

test "analyze validates arguments strictly" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();

    try expectFailureCode(&harness, "null", "ZA_E_USAGE");
    try expectFailureCode(&harness, "{}", "ZA_E_USAGE");
    try expectFailureCode(&harness, "{\"root\":5}", "ZA_E_USAGE");
    try expectFailureCode(&harness, "{\"root\":\"\"}", "ZA_E_USAGE");
    try expectFailureCode(&harness, "{\"root\":\".\",\"extra\":true}", "ZA_E_USAGE");
    try expectFailureCode(&harness, "{\"root\":\".\",\"lang\":\"cobol\"}", "ZA_E_USAGE");
    try expectFailureCode(&harness, "{\"root\":\".\",\"lang\":5}", "ZA_E_USAGE");
    try expectFailureCode(&harness, "{\"root\":\".\",\"whole_app\":\"yes\"}", "ZA_E_USAGE");
    try expectFailureCode(&harness, "{\"root\":\".\",\"include_tests\":1}", "ZA_E_USAGE");
    try expectFailureCode(&harness, "{\"root\":\".\",\"max_units\":0}", "ZA_E_USAGE");
    try expectFailureCode(&harness, "{\"root\":\".\",\"max_units\":5001}", "ZA_E_USAGE");
    try expectFailureCode(&harness, "{\"root\":\".\",\"max_units\":\"5\"}", "ZA_E_USAGE");
    try expectFailureCode(&harness, "{\"root\":\".\",\"unit_globs\":\"*.py\"}", "ZA_E_USAGE");
    try expectFailureCode(&harness, "{\"root\":\".\",\"unit_globs\":[1]}", "ZA_E_USAGE");
    try expectFailureCode(&harness, "{\"root\":\"definitely-not-a-real-root-xyz\"}", "ZA_E_NOT_FOUND");
}

test "analyze finds slugify export tests risks and start_here" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const args = try parseJsonValue(arena, "{\"root\":\"fixtures/slugify/python\"}");
    const outcome = try harness.call(arena, args);
    const data = switch (outcome) {
        .ok => |success| success.data,
        .fail => |failure| {
            std.debug.print("fixture analyze failed: {s}: {s}\n", .{ failure.code, failure.message });
            return error.TestUnexpectedResult;
        },
    };

    try std.testing.expectEqualStrings("python", tool.getString(data, "lang").?);
    try std.testing.expectEqualStrings("fixtures/slugify/python", tool.getString(data, "root").?);

    const units = tool.get(data, "units").?.array.items;
    try std.testing.expect(units.len >= 1);
    try std.testing.expectEqualStrings("slugify", tool.getString(units[0], "id").?);

    const start_here = tool.get(data, "start_here").?.array.items;
    try std.testing.expect(start_here.len >= 1);
    try std.testing.expectEqualStrings("slugify", start_here[0].string);

    const unit = units[0];
    try std.testing.expectEqualStrings("slugify.py", tool.getString(unit, "path").?);
    try std.testing.expectEqual(@as(i64, 30), tool.getInt(unit, "lines").?);
    try std.testing.expectEqualStrings("jsonl-subprocess", tool.getString(unit, "bridge").?);
    try std.testing.expect(tool.getInt(unit, "readiness").? >= 0 and tool.getInt(unit, "readiness").? <= 100);
    try std.testing.expect(tool.getInt(unit, "priority").? >= 0 and tool.getInt(unit, "priority").? <= 100);

    const tests = tool.get(unit, "tests").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), tests.len);
    try std.testing.expectEqualStrings("test_slugify.py", tests[0].string);

    var found_slugify = false;
    for (tool.get(unit, "exports").?.array.items) |entry| {
        if (!std.mem.eql(u8, tool.getString(entry, "name").?, "slugify")) continue;
        found_slugify = true;
        try std.testing.expectEqual(true, tool.getBool(entry, "bridgeable").?);
        try std.testing.expectEqualStrings("str", tool.getString(entry, "returns").?);
        const export_args = tool.get(entry, "args").?.array.items;
        try std.testing.expectEqual(@as(usize, 1), export_args.len);
        try std.testing.expectEqualStrings("str", export_args[0].string);
    }
    try std.testing.expect(found_slugify);

    const fixture_path = try std.fs.path.join(arena, &.{ "fixtures", "slugify", "python", "slugify.py" });
    const fixture_source = try std.Io.Dir.cwd().readFileAlloc(
        harness.threaded.io(),
        fixture_path,
        arena,
        .limited(1024 * 1024),
    );
    var fixture_lines = std.mem.splitScalar(u8, fixture_source, '\n');
    var line18: []const u8 = "";
    var line_no: u32 = 1;
    while (fixture_lines.next()) |line| : (line_no += 1) {
        if (line_no == 18) {
            line18 = std.mem.trimEnd(u8, line, "\r");
            break;
        }
    }

    var found_unicode = false;
    var found_ascii = false;
    for (tool.get(unit, "risks").?.array.items) |risk| {
        const line = tool.getInt(risk, "line").?;
        try std.testing.expect(line >= 1);
        try std.testing.expectEqualStrings("slugify.py", tool.getString(risk, "file").?);
        const severity = tool.getString(risk, "severity").?;
        try std.testing.expect(std.mem.eql(u8, severity, "low") or std.mem.eql(u8, severity, "medium") or std.mem.eql(u8, severity, "high"));
        if (std.mem.eql(u8, tool.getString(risk, "id").?, "unicode-case")) {
            found_unicode = true;
            try std.testing.expectEqual(@as(i64, 18), line);
            try std.testing.expect(std.mem.indexOf(u8, line18, ".lower()") != null);
        }
        if (std.mem.eql(u8, tool.getString(risk, "id").?, "ascii-encoding")) {
            found_ascii = true;
            try std.testing.expectEqual(@as(i64, 18), line);
            try std.testing.expect(std.mem.indexOf(u8, line18, ".encode(\"ascii\"") != null);
        }
    }
    try std.testing.expect(found_unicode);
    try std.testing.expect(found_ascii);

    // include_tests=false omits the tests field but still finds the unit.
    const no_tests_args = try parseJsonValue(arena, "{\"root\":\"fixtures/slugify/python\",\"include_tests\":false}");
    const no_tests_outcome = try harness.call(arena, no_tests_args);
    const no_tests_data = switch (no_tests_outcome) {
        .ok => |success| success.data,
        .fail => return error.TestUnexpectedResult,
    };
    const no_tests_unit = tool.get(no_tests_data, "units").?.array.items[0];
    try std.testing.expect(tool.get(no_tests_unit, "tests") == null);
}
fn lessThanString(_: void, lhs: []const u8, rhs: []const u8) bool {
    return std.mem.lessThan(u8, lhs, rhs);
}

fn snapshotDir(arena: std.mem.Allocator, io: std.Io, root: []const u8) ![]const u8 {
    var dir = try std.Io.Dir.cwd().openDir(io, root, .{ .iterate = true });
    defer dir.close(io);
    var walker = try dir.walk(arena);
    defer walker.deinit();
    var rows: std.array_list.Managed([]const u8) = .init(arena);
    while (try walker.next(io)) |entry| {
        if (entry.kind != .file) continue;
        const rel = try normalizePath(arena, entry.path);
        const content = try entry.dir.readFileAlloc(io, entry.basename, arena, .limited(max_file_bytes));
        try rows.append(try std.fmt.allocPrint(arena, "{s}\x00{s}", .{ rel, content }));
    }
    std.mem.sort([]const u8, rows.items, {}, lessThanString);
    return std.mem.join(arena, "\x01", rows.items);
}

test "analyze temp project is deterministic, read-only, and glob/max_units aware" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    const io = harness.threaded.io();
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const root = try std.fs.path.join(allocator, &.{ ".zig-cache/tmp", tmp.sub_path[0..], "project" });
    defer allocator.free(root);
    const src_dir = try std.fs.path.join(allocator, &.{ root, "src" });
    defer allocator.free(src_dir);
    const tests_dir = try std.fs.path.join(allocator, &.{ root, "tests" });
    defer allocator.free(tests_dir);
    try std.Io.Dir.cwd().createDirPath(io, src_dir);
    try std.Io.Dir.cwd().createDirPath(io, tests_dir);

    const calc_path = try std.fs.path.join(allocator, &.{ src_dir, "calc.py" });
    defer allocator.free(calc_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = calc_path,
        .data =
        \\"""Calculator module."""
        \\def add(a: int, b: int) -> int:
        \\    return a + b
        \\
        \\def _hidden(x: int) -> int:
        \\    return x
        \\
        \\class Counter:
        \\    def bump(self) -> int:
        \\        return 1
        \\
        ,
    });

    const beta_path = try std.fs.path.join(allocator, &.{ src_dir, "beta.py" });
    defer allocator.free(beta_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = beta_path,
        .data =
        \\def shout(value: str) -> str:
        \\    return value.upper()
        \\
        ,
    });

    const calc_test_path = try std.fs.path.join(allocator, &.{ tests_dir, "test_calc.py" });
    defer allocator.free(calc_test_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = calc_test_path,
        .data =
        \\from calc import add
        \\
        \\def test_add():
        \\    assert add(1, 2) == 3
        \\
        ,
    });

    const skipped = [_][]const u8{ ".zig-cache", "zig-out", "__pycache__", ".zig-anything" };
    for (skipped) |name| {
        const dir_path = try std.fs.path.join(allocator, &.{ root, name });
        defer allocator.free(dir_path);
        try std.Io.Dir.cwd().createDirPath(io, dir_path);
        const ignored_path = try std.fs.path.join(allocator, &.{ dir_path, "ignored.py" });
        defer allocator.free(ignored_path);
        try std.Io.Dir.cwd().writeFile(io, .{
            .sub_path = ignored_path,
            .data = "def ignored(value: str) -> str:\n    return value.lower()\n",
        });
    }

    const before = try snapshotDir(arena, io, root);
    const root_json = try normalizePath(arena, root);
    const base_args = try std.fmt.allocPrint(arena, "{{\"root\":\"{s}\"}}", .{root_json});

    const first = try analyzeJson(&harness, base_args);
    defer allocator.free(first);
    const second = try analyzeJson(&harness, base_args);
    defer allocator.free(second);
    try std.testing.expectEqualStrings(first, second);

    const after = try snapshotDir(arena, io, root);
    try std.testing.expectEqualStrings(before, after);

    const first_copy = try allocator.dupe(u8, first);
    defer allocator.free(first_copy);
    const data = try parseJsonValue(arena, first_copy);
    const units = tool.get(data, "units").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), units.len);
    try std.testing.expectEqualStrings("calc", tool.getString(units[0], "id").?);
    try std.testing.expectEqualStrings("src/calc.py", tool.getString(units[0], "path").?);
    try std.testing.expectEqualStrings("src/beta.py", tool.getString(units[1], "path").?);

    const calc_unit = units[0];
    const calc_tests = tool.get(calc_unit, "tests").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), calc_tests.len);
    try std.testing.expectEqualStrings("tests/test_calc.py", calc_tests[0].string);
    try std.testing.expectEqual(@as(usize, 2), tool.get(calc_unit, "exports").?.array.items.len);

    var has_add = false;
    var has_class = false;
    for (tool.get(calc_unit, "exports").?.array.items) |entry| {
        const name = tool.getString(entry, "name").?;
        if (std.mem.eql(u8, name, "_hidden")) return error.TestUnexpectedResult;
        if (std.mem.eql(u8, name, "add")) {
            has_add = true;
            try std.testing.expectEqual(true, tool.getBool(entry, "bridgeable").?);
            try std.testing.expectEqualStrings("int", tool.getString(entry, "returns").?);
            const arg_items = tool.get(entry, "args").?.array.items;
            try std.testing.expectEqual(@as(usize, 2), arg_items.len);
            try std.testing.expectEqualStrings("int", arg_items[0].string);
        }
        if (std.mem.eql(u8, name, "Counter")) {
            has_class = true;
            try std.testing.expectEqualStrings("class", tool.getString(entry, "kind").?);
            try std.testing.expectEqual(false, tool.getBool(entry, "bridgeable").?);
        }
    }
    try std.testing.expect(has_add);
    try std.testing.expect(has_class);

    const beta_unit = units[1];
    const beta_risks = tool.get(beta_unit, "risks").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), beta_risks.len);
    try std.testing.expectEqualStrings("unicode-case", tool.getString(beta_risks[0], "id").?);
    try std.testing.expectEqual(@as(i64, 2), tool.getInt(beta_risks[0], "line").?);

    const glob_args = try std.fmt.allocPrint(arena, "{{\"root\":\"{s}\",\"unit_globs\":[\"**/beta.py\"]}}", .{root_json});
    const glob_json = try analyzeJson(&harness, glob_args);
    defer allocator.free(glob_json);
    const glob_data = try parseJsonValue(arena, glob_json);
    const glob_units = tool.get(glob_data, "units").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), glob_units.len);
    try std.testing.expectEqualStrings("src/beta.py", tool.getString(glob_units[0], "path").?);

    const max_args = try std.fmt.allocPrint(arena, "{{\"root\":\"{s}\",\"max_units\":1}}", .{root_json});
    const max_json = try analyzeJson(&harness, max_args);
    defer allocator.free(max_json);
    const max_data = try parseJsonValue(arena, max_json);
    try std.testing.expectEqual(@as(usize, 1), tool.get(max_data, "units").?.array.items.len);
    try std.testing.expectEqual(@as(usize, 1), tool.get(max_data, "start_here").?.array.items.len);
    var saw_truncated = false;
    for (tool.get(max_data, "warnings").?.array.items) |warning| {
        if (std.mem.eql(u8, tool.getString(warning, "code").?, "truncated")) saw_truncated = true;
    }
    try std.testing.expect(saw_truncated);

    // Unsupported language returns an empty map plus a warning, not an error.
    const rust_args = try std.fmt.allocPrint(arena, "{{\"root\":\"{s}\",\"lang\":\"rust\"}}", .{root_json});
    const rust_json = try analyzeJson(&harness, rust_args);
    defer allocator.free(rust_json);
    const rust_data = try parseJsonValue(arena, rust_json);
    try std.testing.expectEqualStrings("rust", tool.getString(rust_data, "lang").?);
    try std.testing.expectEqual(@as(usize, 0), tool.get(rust_data, "units").?.array.items.len);
    try std.testing.expect(tool.get(rust_data, "warnings").?.array.items.len > 0);

    // Empty directory under lang=auto and lang=python returns a clear warning.
    const empty_dir = try std.fs.path.join(allocator, &.{ ".zig-cache/tmp", tmp.sub_path[0..], "empty" });
    defer allocator.free(empty_dir);
    try std.Io.Dir.cwd().createDirPath(io, empty_dir);
    const empty_json_path = try normalizePath(arena, empty_dir);
    const empty_args = try std.fmt.allocPrint(arena, "{{\"root\":\"{s}\"}}", .{empty_json_path});
    const empty_json = try analyzeJson(&harness, empty_args);
    defer allocator.free(empty_json);
    const empty_data = try parseJsonValue(arena, empty_json);
    try std.testing.expectEqualStrings("auto", tool.getString(empty_data, "lang").?);
    try std.testing.expectEqual(@as(usize, 0), tool.get(empty_data, "units").?.array.items.len);
    var empty_warned = false;
    for (tool.get(empty_data, "warnings").?.array.items) |warning| {
        if (std.mem.eql(u8, tool.getString(warning, "code").?, "no_units")) empty_warned = true;
    }
    try std.testing.expect(empty_warned);

    const python_args = try std.fmt.allocPrint(arena, "{{\"root\":\"{s}\",\"lang\":\"python\"}}", .{empty_json_path});
    const python_json = try analyzeJson(&harness, python_args);
    defer allocator.free(python_json);
    const python_data = try parseJsonValue(arena, python_json);
    try std.testing.expectEqualStrings("python", tool.getString(python_data, "lang").?);
    try std.testing.expectEqual(@as(usize, 0), tool.get(python_data, "units").?.array.items.len);
}

test "analyze whole_app is accepted with a warning" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();

    const text = try analyzeJson(&harness, "{\"root\":\"fixtures/slugify/python\",\"whole_app\":true,\"include_tests\":false}");
    defer std.testing.allocator.free(text);

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const data = try parseJsonValue(arena_state.allocator(), text);
    var saw = false;
    for (tool.get(data, "warnings").?.array.items) |warning| {
        if (std.mem.eql(u8, tool.getString(warning, "code").?, "whole_app_unsupported")) saw = true;
    }
    try std.testing.expect(saw);
    const unit = tool.get(data, "units").?.array.items[0];
    try std.testing.expect(tool.get(unit, "tests") == null);
}

fn baseArgs(arena: std.mem.Allocator, root: []const u8) !std.json.Value {
    var args = tool.object();
    try tool.putString(&args, arena, "root", root);
    return args;
}

fn expectOutcomeFailure(harness: *TestHarness, arena: std.mem.Allocator, args: std.json.Value, expected: []const u8) !tool.Failure {
    const outcome = try harness.call(arena, args);
    const failure = switch (outcome) {
        .fail => |f| f,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings(expected, failure.code);
    return failure;
}

fn analyzeData(harness: *TestHarness, arena: std.mem.Allocator, args: std.json.Value) !std.json.Value {
    const outcome = try harness.call(arena, args);
    return switch (outcome) {
        .ok => |success| success.data,
        .fail => |failure| {
            std.debug.print("analyze failed: {s}: {s}\n", .{ failure.code, failure.message });
            return error.TestUnexpectedResult;
        },
    };
}

fn findUnit(data: std.json.Value, id: []const u8) ?std.json.Value {
    for (tool.get(data, "units").?.array.items) |unit| {
        if (std.mem.eql(u8, tool.getString(unit, "id").?, id)) return unit;
    }
    return null;
}

fn hasWarningCode(data: std.json.Value, code: []const u8) bool {
    for (tool.get(data, "warnings").?.array.items) |warning| {
        if (std.mem.eql(u8, tool.getString(warning, "code").?, code)) return true;
    }
    return false;
}

fn lineNumberOf(content: []const u8, needle: []const u8) !i64 {
    var line_no: i64 = 1;
    var lines = std.mem.splitScalar(u8, content, '\n');
    while (lines.next()) |line| : (line_no += 1) {
        if (std.mem.indexOf(u8, line, needle) != null) return line_no;
    }
    return error.TestUnexpectedResult;
}

fn writeTestFile(io: std.Io, root: []const u8, rel: []const u8, content: []const u8) !void {
    const allocator = std.testing.allocator;
    const full = try std.fs.path.join(allocator, &.{ root, rel });
    defer allocator.free(full);
    if (std.fs.path.dirname(full)) |dir| {
        try std.Io.Dir.cwd().createDirPath(io, dir);
    }
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = full, .data = content });
}

fn tempProjectRoot(arena: std.mem.Allocator, tmp: *std.testing.TmpDir, name: []const u8) ![]const u8 {
    return std.fs.path.join(arena, &.{ ".zig-cache/tmp", tmp.sub_path[0..], name });
}

test "analyze jails root to workspace and handles absolute, trailing slash, file root" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    const io = harness.threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const cwd = try std.process.currentPathAlloc(io, arena);

    const parent_failure = try expectOutcomeFailure(&harness, arena, try baseArgs(arena, ".."), "ZA_E_USAGE");
    try std.testing.expect(parent_failure.hint != null);
    const parent_abs = std.fs.path.dirname(cwd) orelse cwd;
    const parent_abs_fwd = try normalizePath(arena, parent_abs);
    _ = try expectOutcomeFailure(&harness, arena, try baseArgs(arena, parent_abs_fwd), "ZA_E_USAGE");

    _ = try expectOutcomeFailure(&harness, arena, try baseArgs(arena, "fixtures/slugify/python/slugify.py"), "ZA_E_NOT_FOUND");
    _ = try expectOutcomeFailure(&harness, arena, try baseArgs(arena, "fixtures/slugify/python/__missing_root__"), "ZA_E_NOT_FOUND");

    const dot_data = try analyzeData(&harness, arena, try baseArgs(arena, "."));
    const dot_slugify = findUnit(dot_data, "slugify") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("fixtures/slugify/python/slugify.py", tool.getString(dot_slugify, "path").?);

    const slash_data = try analyzeData(&harness, arena, try baseArgs(arena, "fixtures/slugify/python/"));
    try std.testing.expect(findUnit(slash_data, "slugify") != null);

    const inside_abs = try std.fs.path.resolveAlloc(arena, &.{ cwd, "fixtures/slugify/python" });
    const inside_data = try analyzeData(&harness, arena, try baseArgs(arena, inside_abs));
    try std.testing.expectEqualStrings(inside_abs, tool.getString(inside_data, "root").?);
    try std.testing.expect(findUnit(inside_data, "slugify") != null);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const link_rel = try std.fs.path.join(arena, &.{ ".zig-cache/tmp", tmp.sub_path[0..], "link_out" });
    const link_abs = try std.fs.path.resolveAlloc(arena, &.{ cwd, link_rel });
    std.Io.Dir.cwd().symLink(io, parent_abs, link_abs, .{ .is_directory = true }) catch return;
    _ = try expectOutcomeFailure(&harness, arena, try baseArgs(arena, link_rel), "ZA_E_USAGE");
}

test "analyze parses multi-line and backslash-continued signatures" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    const io = harness.threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tempProjectRoot(arena, &tmp, "multiline");

    const source =
        \\"""Module docstring mentions .lower() and import re."""
        \\def collapsed(
        \\    value: str,  # comment with quote marker
        \\) -> str:
        \\    return value.lower()
        \\
        \\def joined(first: str, \
        \\    second: int) -> str:
        \\    return first * second
        \\
        \\async def fetched(
        \\    value: str,
        \\) -> str:
        \\    return value
        \\
        \\class Box(
        \\    object,
        \\):
        \\    pass
        \\
    ;
    try writeTestFile(io, root, "src/multi.py", source);

    const data = try analyzeData(&harness, arena, try baseArgs(arena, root));
    const unit = findUnit(data, "multi") orelse return error.TestUnexpectedResult;
    const exports = tool.get(unit, "exports").?.array.items;
    try std.testing.expectEqual(@as(usize, 4), exports.len);

    var has_collapsed = false;
    var has_joined = false;
    var has_fetched = false;
    var has_box = false;
    for (exports) |entry| {
        const name = tool.getString(entry, "name").?;
        if (std.mem.eql(u8, name, "collapsed")) {
            has_collapsed = true;
            try std.testing.expectEqual(true, tool.getBool(entry, "bridgeable").?);
            try std.testing.expectEqualStrings("str", tool.getString(entry, "returns").?);
            const args = tool.get(entry, "args").?.array.items;
            try std.testing.expectEqual(@as(usize, 1), args.len);
            try std.testing.expectEqualStrings("str", args[0].string);
        } else if (std.mem.eql(u8, name, "joined")) {
            has_joined = true;
            try std.testing.expectEqual(true, tool.getBool(entry, "bridgeable").?);
            const args = tool.get(entry, "args").?.array.items;
            try std.testing.expectEqual(@as(usize, 2), args.len);
            try std.testing.expectEqualStrings("str", args[0].string);
            try std.testing.expectEqualStrings("int", args[1].string);
        } else if (std.mem.eql(u8, name, "fetched")) {
            has_fetched = true;
            try std.testing.expectEqual(true, tool.getBool(entry, "bridgeable").?);
        } else if (std.mem.eql(u8, name, "Box")) {
            has_box = true;
            try std.testing.expectEqualStrings("class", tool.getString(entry, "kind").?);
        }
    }
    try std.testing.expect(has_collapsed and has_joined and has_fetched and has_box);

    const risks = tool.get(unit, "risks").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), risks.len);
    try std.testing.expectEqualStrings("unicode-case", tool.getString(risks[0], "id").?);
    try std.testing.expectEqual(try lineNumberOf(source, "return value.lower()"), tool.getInt(risks[0], "line").?);
}

test "analyze lexer ignores comments strings and docstrings for declarations and risks" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    const io = harness.threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tempProjectRoot(arena, &tmp, "lexer");

    const source =
        \\# fence marker: """
        \\QUOTE = '"""'
        \\MULTI = """
        \\def fake(value: str) -> str:
        \\    return value.lower()
        \\"""
        \\def real(value: str) -> str:
        \\    return value.upper()
        \\
        \\def doc_only() -> str:
        \\    """Return x.lower() and value.encode("ascii") for display."""
        \\    return "x.lower() and value.encode('ascii')"
        \\
        \\def real_ascii(value: str) -> str:
        \\    return value.encode("ascii", "ignore").decode("ascii")
        \\
    ;
    try writeTestFile(io, root, "src/quotes.py", source);

    const data = try analyzeData(&harness, arena, try baseArgs(arena, root));
    const unit = findUnit(data, "quotes") orelse return error.TestUnexpectedResult;
    const exports = tool.get(unit, "exports").?.array.items;
    try std.testing.expectEqual(@as(usize, 3), exports.len);
    var saw_real = false;
    var saw_doc = false;
    var saw_ascii = false;
    for (exports) |entry| {
        const name = tool.getString(entry, "name").?;
        if (std.mem.eql(u8, name, "fake")) return error.TestUnexpectedResult;
        if (std.mem.eql(u8, name, "real")) saw_real = true;
        if (std.mem.eql(u8, name, "doc_only")) saw_doc = true;
        if (std.mem.eql(u8, name, "real_ascii")) saw_ascii = true;
    }
    try std.testing.expect(saw_real and saw_doc and saw_ascii);

    const real_line = try lineNumberOf(source, "return value.upper()");
    const ascii_line = try lineNumberOf(source, "value.encode(\"ascii\", \"ignore\")");
    const doc_line = try lineNumberOf(source, "Return x.lower()");
    const risks = tool.get(unit, "risks").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), risks.len);

    var saw_real_risk = false;
    var saw_ascii_encoding = false;
    for (risks) |risk| {
        const line = tool.getInt(risk, "line").?;
        try std.testing.expect(line != doc_line);
        const id = tool.getString(risk, "id").?;
        if (line == real_line and std.mem.eql(u8, id, "unicode-case")) saw_real_risk = true;
        if (line == ascii_line and std.mem.eql(u8, id, "ascii-encoding")) saw_ascii_encoding = true;
    }
    try std.testing.expect(saw_real_risk and saw_ascii_encoding);
}

test "analyze regex risk uses exact import statement matching" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    const io = harness.threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tempProjectRoot(arena, &tmp, "imports");

    const source =
        \\import readline
        \\from itertools import repeat
        \\from re import sub
        \\import os, re
        \\
        \\def uses_re(x: str) -> str:
        \\    return re.sub("a", "b", x)
        \\
    ;
    try writeTestFile(io, root, "src/imports.py", source);

    const data = try analyzeData(&harness, arena, try baseArgs(arena, root));
    const unit = findUnit(data, "imports") orelse return error.TestUnexpectedResult;
    const risks = tool.get(unit, "risks").?.array.items;
    try std.testing.expectEqual(@as(usize, 3), risks.len);
    const expected_lines = [_]i64{ 3, 4, 7 };
    for (risks, 0..) |risk, index| {
        try std.testing.expectEqualStrings("regex", tool.getString(risk, "id").?);
        try std.testing.expectEqual(expected_lines[index], tool.getInt(risk, "line").?);
    }
}

test "analyze test matching uses filename convention and import statements only" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    const io = harness.threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tempProjectRoot(arena, &tmp, "testmatch");

    try writeTestFile(io, root, "src/foo.py",
        \\def foo(value: str) -> str:
        \\    return value
        \\
    );
    try writeTestFile(io, root, "tests/test_misc.py",
        \\# TODO: foo
        \\NOTE = "foo"
        \\"""
        \\foo appears in a docstring
        \\"""
        \\def helper():
        \\    return "foo"
        \\
    );
    try writeTestFile(io, root, "tests/check.py",
        \\from foo import foo
        \\
    );
    try writeTestFile(io, root, "tests/other_check.py",
        \\import foo as f
        \\
    );
    try writeTestFile(io, root, "tests/test_foo.py",
        \\def test_something():
        \\    pass
        \\
    );

    const data = try analyzeData(&harness, arena, try baseArgs(arena, root));
    const unit = findUnit(data, "foo") orelse return error.TestUnexpectedResult;
    const tests = tool.get(unit, "tests").?.array.items;
    try std.testing.expectEqual(@as(usize, 3), tests.len);
    try std.testing.expectEqualStrings("tests/check.py", tests[0].string);
    try std.testing.expectEqualStrings("tests/other_check.py", tests[1].string);
    try std.testing.expectEqualStrings("tests/test_foo.py", tests[2].string);
}

fn globArgs(arena: std.mem.Allocator, root: []const u8, patterns: []const []const u8) !std.json.Value {
    var args = try baseArgs(arena, root);
    var list = tool.array(arena);
    for (patterns) |pattern| try tool.append(&list, tool.string(pattern));
    try tool.put(&args, arena, "unit_globs", list);
    return args;
}

test "analyze globs separate star from double-star and normalize backslashes" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    const io = harness.threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tempProjectRoot(arena, &tmp, "globs");

    try writeTestFile(io, root, "src/main.py", "def main() -> int:\n    return 1\n");
    try writeTestFile(io, root, "src/sub/deep.py", "def deep() -> int:\n    return 2\n");

    const star_data = try analyzeData(&harness, arena, try globArgs(arena, root, &.{"src/*.py"}));
    const star_units = tool.get(star_data, "units").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), star_units.len);
    try std.testing.expectEqualStrings("src/main.py", tool.getString(star_units[0], "path").?);

    const double_data = try analyzeData(&harness, arena, try globArgs(arena, root, &.{"src/**/*.py"}));
    const double_units = tool.get(double_data, "units").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), double_units.len);

    const backslash_data = try analyzeData(&harness, arena, try globArgs(arena, root, &.{"src\\*.py"}));
    const backslash_units = tool.get(backslash_data, "units").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), backslash_units.len);
    try std.testing.expectEqualStrings("src/main.py", tool.getString(backslash_units[0], "path").?);
}

test "analyze skips virtualenv dirs and enforces scan budget" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    const io = harness.threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tempProjectRoot(arena, &tmp, "budget");

    try writeTestFile(io, root, "src/real.py", "def real() -> int:\n    return 1\n");
    try writeTestFile(io, root, "src/second.py", "def second() -> int:\n    return 2\n");
    const skipped = [_][]const u8{ ".venv", "venv", ".tox", ".nox", "site-packages" };
    for (skipped, 0..) |name, index| {
        const rel = try std.fmt.allocPrint(arena, "{s}/lib/hidden{d}.py", .{ name, index });
        try writeTestFile(io, root, rel, "def hidden() -> int:\n    return 3\n");
    }

    const all_data = try analyzeData(&harness, arena, try baseArgs(arena, root));
    const all_units = tool.get(all_data, "units").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), all_units.len);
    for (all_units) |unit| {
        try std.testing.expect(!std.mem.startsWith(u8, tool.getString(unit, "path").?, ".venv/"));
        try std.testing.expect(!std.mem.startsWith(u8, tool.getString(unit, "path").?, "site-packages/"));
    }

    const limited_args = try baseArgs(arena, root);
    const limited_outcome = try harness.callLimits(arena, limited_args, .{ .max_files = 1 });
    const limited_data = switch (limited_outcome) {
        .ok => |success| success.data,
        .fail => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqual(@as(usize, 1), tool.get(limited_data, "units").?.array.items.len);
    try std.testing.expect(hasWarningCode(limited_data, "budget"));

    const byte_limited = try harness.callLimits(arena, try baseArgs(arena, root), .{ .max_bytes = 8 });
    const byte_data = switch (byte_limited) {
        .ok => |success| success.data,
        .fail => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqual(@as(usize, 0), tool.get(byte_data, "units").?.array.items.len);
    try std.testing.expect(hasWarningCode(byte_data, "budget"));
}

test "analyze duplicate stems across directories get unique deterministic ids" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    const io = harness.threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tempProjectRoot(arena, &tmp, "dups");

    try writeTestFile(io, root, "a/util.py", "def a() -> int:\n    return 1\n");
    try writeTestFile(io, root, "b/util.py", "def b() -> int:\n    return 2\n");

    const first = try analyzeJson(&harness, try std.fmt.allocPrint(arena, "{{\"root\":\"{s}\"}}", .{try normalizePath(arena, root)}));
    defer std.testing.allocator.free(first);
    const second = try analyzeJson(&harness, try std.fmt.allocPrint(arena, "{{\"root\":\"{s}\"}}", .{try normalizePath(arena, root)}));
    defer std.testing.allocator.free(second);
    try std.testing.expectEqualStrings(first, second);

    const copy = try std.testing.allocator.dupe(u8, first);
    defer std.testing.allocator.free(copy);
    const data = try parseJsonValue(arena, copy);
    const units = tool.get(data, "units").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), units.len);
    try std.testing.expectEqualStrings("a/util.py", tool.getString(units[0], "path").?);
    try std.testing.expectEqualStrings("util", tool.getString(units[0], "id").?);
    try std.testing.expectEqualStrings("b/util.py", tool.getString(units[1], "path").?);
    try std.testing.expectEqualStrings("util-2", tool.getString(units[1], "id").?);
}

test "analyze follows in-jail symlinks and skips outside or cyclic symlinks with warnings" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    const io = harness.threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const cwd = try std.process.currentPathAlloc(io, arena);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tempProjectRoot(arena, &tmp, "symlinks");
    const root_abs = try std.fs.path.resolveAlloc(arena, &.{ cwd, root });

    try writeTestFile(io, root, "proj/src/in_jail.py", "def in_jail() -> int:\n    return 1\n");
    try writeTestFile(io, root, "shared/shared_mod.py", "def shared_mod() -> int:\n    return 2\n");
    try writeTestFile(io, root, "shared/file_target.py", "def file_target() -> int:\n    return 3\n");

    const proj_abs = try std.fs.path.join(arena, &.{ root_abs, "proj" });
    const shared_abs = try std.fs.path.join(arena, &.{ root_abs, "shared" });
    const shared_link_abs = try std.fs.path.join(arena, &.{ proj_abs, "shared_link" });
    const file_target_abs = try std.fs.path.join(arena, &.{ shared_abs, "file_target.py" });
    const file_link_abs = try std.fs.path.join(arena, &.{ proj_abs, "src", "file_link.py" });
    const out_link_abs = try std.fs.path.join(arena, &.{ proj_abs, "out_link" });
    const cycle_link_abs = try std.fs.path.join(arena, &.{ proj_abs, "cycle" });

    std.Io.Dir.cwd().symLink(io, shared_abs, shared_link_abs, .{ .is_directory = true }) catch return;
    std.Io.Dir.cwd().symLink(io, file_target_abs, file_link_abs, .{}) catch return;
    std.Io.Dir.cwd().symLink(io, std.fs.path.dirname(cwd) orelse cwd, out_link_abs, .{ .is_directory = true }) catch return;
    std.Io.Dir.cwd().symLink(io, proj_abs, cycle_link_abs, .{ .is_directory = true }) catch return;

    const proj_rel = try std.fs.path.join(arena, &.{ root, "proj" });
    const data = try analyzeData(&harness, arena, try baseArgs(arena, proj_rel));
    const units = tool.get(data, "units").?.array.items;
    try std.testing.expectEqual(@as(usize, 4), units.len);
    var saw_in_jail = false;
    var saw_shared_link = false;
    var saw_shared_file_target = false;
    var saw_file_link = false;
    for (units) |unit| {
        const path = tool.getString(unit, "path").?;
        if (std.mem.eql(u8, path, "src/in_jail.py")) saw_in_jail = true;
        if (std.mem.eql(u8, path, "shared_link/shared_mod.py")) saw_shared_link = true;
        if (std.mem.eql(u8, path, "shared_link/file_target.py")) saw_shared_file_target = true;
        if (std.mem.eql(u8, path, "src/file_link.py")) saw_file_link = true;
    }
    try std.testing.expect(saw_in_jail and saw_shared_link and saw_shared_file_target and saw_file_link);
    try std.testing.expect(hasWarningCode(data, "symlink_outside_jail"));
    try std.testing.expect(hasWarningCode(data, "symlink_cycle"));
}

test "analyze scans production before test files so test budget cannot starve units" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    const io = harness.threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tempProjectRoot(arena, &tmp, "budgetorder");

    const prod_source = "def app(value: str) -> str:\n    return value\n";
    const test_a = "from app import app\n\ndef test_a():\n    assert app(\"x\") == \"x\"\n";
    const test_b = "from app import app\n\ndef test_b():\n    assert app(\"y\") == \"y\"\n";
    const test_c = "from app import app\n\ndef test_c():\n    assert app(\"z\") == \"z\"\n";
    try writeTestFile(io, root, "src/app.py", prod_source);
    try writeTestFile(io, root, "tests/app_test.py", test_a);
    try writeTestFile(io, root, "tests/test_app.py", test_b);
    try writeTestFile(io, root, "tests/test_app_zip.py", test_c);

    const limit = prod_source.len + test_a.len + test_b.len;
    const outcome = try harness.callLimits(arena, try baseArgs(arena, root), .{ .max_bytes = limit });
    const data = switch (outcome) {
        .ok => |success| success.data,
        .fail => return error.TestUnexpectedResult,
    };
    const units = tool.get(data, "units").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), units.len);
    try std.testing.expectEqualStrings("src/app.py", tool.getString(units[0], "path").?);
    try std.testing.expectEqualStrings("app", tool.getString(units[0], "id").?);
    try std.testing.expect(hasWarningCode(data, "budget"));
    const tests = tool.get(units[0], "tests").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), tests.len);
    try std.testing.expectEqualStrings("tests/app_test.py", tests[0].string);
    try std.testing.expectEqualStrings("tests/test_app.py", tests[1].string);
}

test "analyze lexes f-string expressions as code for risks" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    const io = harness.threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tempProjectRoot(arena, &tmp, "fstrings");

    const source =
        \\def fmt_lower(value: str) -> str:
        \\    return f"{value.lower()}"
        \\
        \\def fmt_ascii(value: str) -> bytes:
        \\    return f"{value.encode('ascii')}"
        \\
        \\def fmt_plain(value: str) -> str:
        \\    return f"{{value.lower()}} literal .encode('ascii')"
        \\
        \\def fmt_spec(value: int) -> str:
        \\    return f"{value:04d} and {value!r}"
        \\
        \\def fmt_nested(value: str) -> str:
        \\    return f"{f'{value.lower()}'}"
        \\
    ;
    try writeTestFile(io, root, "src/fstrings.py", source);

    const data = try analyzeData(&harness, arena, try baseArgs(arena, root));
    const unit = findUnit(data, "fstrings") orelse return error.TestUnexpectedResult;
    const exports = tool.get(unit, "exports").?.array.items;
    try std.testing.expectEqual(@as(usize, 5), exports.len);

    const lower_line = try lineNumberOf(source, "return f\"{value.lower()}\"");
    const ascii_line = try lineNumberOf(source, "return f\"{value.encode('ascii')}\"");
    const plain_line = try lineNumberOf(source, "literal .encode('ascii')");
    const nested_line = try lineNumberOf(source, "return f\"{f'{value.lower()}'}\"");
    const risks = tool.get(unit, "risks").?.array.items;
    try std.testing.expectEqual(@as(usize, 3), risks.len);
    var saw_lower = false;
    var saw_ascii = false;
    var saw_nested = false;
    for (risks) |risk| {
        const line = tool.getInt(risk, "line").?;
        const id = tool.getString(risk, "id").?;
        try std.testing.expect(line != plain_line);
        if (line == lower_line and std.mem.eql(u8, id, "unicode-case")) saw_lower = true;
        if (line == ascii_line and std.mem.eql(u8, id, "ascii-encoding")) saw_ascii = true;
        if (line == nested_line and std.mem.eql(u8, id, "unicode-case")) saw_nested = true;
    }
    try std.testing.expect(saw_lower and saw_ascii and saw_nested);
}

test "analyze accumulates bracketed return annotations across lines" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    const io = harness.threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tempProjectRoot(arena, &tmp, "bracketsig");

    const source =
        \\def make() -> dict[
        \\    str, int
        \\]:
        \\    return {}
        \\
        \\async def wrap(
        \\    value: dict[
        \\        str,
        \\        int,
        \\    ],
        \\    count: int,
        \\) -> dict[
        \\    str, int
        \\]:
        \\    return {}
        \\
        \\def scalar(value: int) -> str:
        \\    return str(value)
        \\
    ;
    try writeTestFile(io, root, "src/bracketsig.py", source);

    const data = try analyzeData(&harness, arena, try baseArgs(arena, root));
    const unit = findUnit(data, "bracketsig") orelse return error.TestUnexpectedResult;
    const exports = tool.get(unit, "exports").?.array.items;
    try std.testing.expectEqual(@as(usize, 3), exports.len);

    var saw_make = false;
    var saw_wrap = false;
    var saw_scalar = false;
    for (exports) |entry| {
        const name = tool.getString(entry, "name").?;
        if (std.mem.eql(u8, name, "make")) {
            saw_make = true;
            try std.testing.expectEqualStrings("dict[ str, int ]", tool.getString(entry, "returns").?);
            try std.testing.expectEqual(false, tool.getBool(entry, "bridgeable").?);
        } else if (std.mem.eql(u8, name, "wrap")) {
            saw_wrap = true;
            try std.testing.expectEqualStrings("dict[ str, int ]", tool.getString(entry, "returns").?);
            const args = tool.get(entry, "args").?.array.items;
            try std.testing.expectEqual(@as(usize, 2), args.len);
            try std.testing.expectEqualStrings("dict[ str, int, ]", args[0].string);
            try std.testing.expectEqualStrings("int", args[1].string);
            try std.testing.expectEqual(false, tool.getBool(entry, "bridgeable").?);
        } else if (std.mem.eql(u8, name, "scalar")) {
            saw_scalar = true;
            try std.testing.expectEqual(true, tool.getBool(entry, "bridgeable").?);
        }
    }
    try std.testing.expect(saw_make and saw_wrap and saw_scalar);
}

test "analyze ascii-encoding risk requires ascii as direct encode or decode argument" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    const io = harness.threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tempProjectRoot(arena, &tmp, "asciiarg");

    const source =
        \\def mode_name(value: str, mode: str) -> str:
        \\    result = value.encode("utf-8") if mode == "ascii" else value
        \\    return result
        \\
        \\def decode_real(value: bytes) -> str:
        \\    return value.decode("ascii")
        \\
        \\def keyword_real(value: str) -> bytes:
        \\    return value.encode(encoding="ascii")
        \\
        \\def unrelated_ascii(value: str) -> str:
        \\    return value.encode("utf-8") + "ascii"
        \\
    ;
    try writeTestFile(io, root, "src/asciiarg.py", source);

    const data = try analyzeData(&harness, arena, try baseArgs(arena, root));
    const unit = findUnit(data, "asciiarg") orelse return error.TestUnexpectedResult;
    const exports = tool.get(unit, "exports").?.array.items;
    try std.testing.expectEqual(@as(usize, 4), exports.len);

    const mode_line = try lineNumberOf(source, "result = value.encode(\"utf-8\") if mode == \"ascii\" else value");
    const decode_line = try lineNumberOf(source, "return value.decode(\"ascii\")");
    const keyword_line = try lineNumberOf(source, "return value.encode(encoding=\"ascii\")");
    const unrelated_line = try lineNumberOf(source, "return value.encode(\"utf-8\") + \"ascii\"");
    const risks = tool.get(unit, "risks").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), risks.len);
    var saw_decode = false;
    var saw_keyword = false;
    for (risks) |risk| {
        const line = tool.getInt(risk, "line").?;
        try std.testing.expectEqualStrings("ascii-encoding", tool.getString(risk, "id").?);
        try std.testing.expect(line != mode_line);
        try std.testing.expect(line != unrelated_line);
        if (line == decode_line) saw_decode = true;
        if (line == keyword_line) saw_keyword = true;
    }
    try std.testing.expect(saw_decode and saw_keyword);
}

test "analyze skip list checks symlink target components" {
    try std.testing.expect(pathHasSkippedComponent(
        "E:/Work-Master/zig-anything",
        "E:/Work-Master/zig-anything/.zig-cache/tmp/run/proj/src",
        "E:/Work-Master/zig-anything/.zig-cache/tmp/run/proj/.venv",
    ));
    try std.testing.expect(pathHasSkippedComponent(
        "E:/Work-Master/zig-anything",
        "E:/Work-Master/zig-anything/.zig-cache/tmp/run/proj/src",
        "E:/Work-Master/zig-anything/.zig-cache/tmp/run/proj/src/.venv/lib/x.py",
    ));
    try std.testing.expect(pathHasSkippedComponent(
        "E:/Work-Master/zig-anything",
        "E:/Work-Master/zig-anything/.zig-cache/tmp/run/proj/src",
        "E:/Work-Master/zig-anything/.zig-cache/tmp/run/shared/site-packages/pkg.py",
    ));
    try std.testing.expect(!pathHasSkippedComponent(
        "E:/Work-Master/zig-anything",
        "E:/Work-Master/zig-anything/.zig-cache/tmp/run/proj/src",
        "E:/Work-Master/zig-anything/.zig-cache/tmp/run/proj/shared/mod.py",
    ));
    try std.testing.expect(!pathHasSkippedComponent(
        "E:/Work-Master/zig-anything",
        "E:/Work-Master/zig-anything/.zig-cache/tmp/run/proj/.venv",
        "E:/Work-Master/zig-anything/.zig-cache/tmp/run/proj/.venv/lib/mod.py",
    ));

    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    const io = harness.threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const cwd = try std.process.currentPathAlloc(io, arena);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tempProjectRoot(arena, &tmp, "skiptarget");
    const root_abs = try std.fs.path.resolveAlloc(arena, &.{ cwd, root });
    const proj_abs = try std.fs.path.join(arena, &.{ root_abs, "proj" });
    const venv_abs = try std.fs.path.join(arena, &.{ proj_abs, ".venv" });
    const vendor_abs = try std.fs.path.join(arena, &.{ proj_abs, "vendor" });

    try writeTestFile(io, root, "proj/src/app.py", "def app() -> int:\n    return 1\n");
    try writeTestFile(io, root, "proj/.venv/dep.py", "def dep() -> int:\n    return 2\n");
    std.Io.Dir.cwd().symLink(io, venv_abs, vendor_abs, .{ .is_directory = true }) catch return;

    const proj_rel = try std.fs.path.join(arena, &.{ root, "proj" });
    const data = try analyzeData(&harness, arena, try baseArgs(arena, proj_rel));
    const units = tool.get(data, "units").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), units.len);
    try std.testing.expectEqualStrings("src/app.py", tool.getString(units[0], "path").?);
}
