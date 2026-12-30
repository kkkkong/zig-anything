//! Wave 15 CLI parity helpers: argument parsing for the tool-backed
//! subcommands and JSON envelopes matching MCP `structuredContent`.

const std = @import("std");
const tool = @import("tool.zig");
const secret_redact = @import("secret_redact.zig");

pub const Command = enum {
    analyze,
    profile,
    report,
    map,
    rules,

    pub fn name(self: Command) []const u8 {
        return @tagName(self);
    }
};

pub fn commandFromName(name: []const u8) ?Command {
    if (std.mem.eql(u8, name, "analyze")) return .analyze;
    if (std.mem.eql(u8, name, "profile")) return .profile;
    if (std.mem.eql(u8, name, "report")) return .report;
    if (std.mem.eql(u8, name, "map")) return .map;
    if (std.mem.eql(u8, name, "rules")) return .rules;
    return null;
}

pub const Parsed = union(enum) {
    help,
    args: std.json.Value,
    usage_error: []const u8,
};

fn usageError(
    allocator: std.mem.Allocator,
    command: Command,
    comptime format: []const u8,
    args: anytype,
) !Parsed {
    const detail = try std.fmt.allocPrint(allocator, format, args);
    const message = try std.fmt.allocPrint(allocator, "zig-anything {s}: {s}", .{ command.name(), detail });
    // Argv errors may echo a malformed value or unknown flag token; redact
    // recognized secrets, then escape control bytes so stderr is one line with
    // no raw CR/LF/ESC/ANSI sequences.
    const redacted = try secret_redact.redact(allocator, message);
    const escaped = try escapeControls(allocator, redacted);
    return .{ .usage_error = escaped };
}

/// Escapes bytes below 0x20 and DEL (0x7f) so caller-controlled argv cannot
/// split or spoof the single usage-error stderr line. Common whitespace gets
/// readable escapes; other control bytes use `\\xNN`.
pub fn escapeControls(allocator: std.mem.Allocator, text: []const u8) ![]const u8 {
    var needs_escape = false;
    for (text) |byte| {
        if (byte < 0x20 or byte == 0x7f) {
            needs_escape = true;
            break;
        }
    }
    if (!needs_escape) return text;

    const hex = "0123456789abcdef";
    var out: std.array_list.Managed(u8) = .init(allocator);
    errdefer out.deinit();
    for (text) |byte| {
        switch (byte) {
            '\n' => try out.appendSlice("\\n"),
            '\r' => try out.appendSlice("\\r"),
            '\t' => try out.appendSlice("\\t"),
            else => {
                if (byte < 0x20 or byte == 0x7f) {
                    try out.appendSlice("\\x");
                    try out.append(hex[byte >> 4]);
                    try out.append(hex[byte & 0x0f]);
                } else {
                    try out.append(byte);
                }
            },
        }
    }
    return out.toOwnedSlice();
}

pub fn parse(
    allocator: std.mem.Allocator,
    command: Command,
    raw_args: []const []const u8,
) std.mem.Allocator.Error!Parsed {
    return switch (command) {
        .analyze => parseAnalyze(allocator, raw_args),
        .profile => parseProfile(allocator, raw_args),
        .report => parseReport(allocator, raw_args),
        .map => parseMap(allocator, raw_args),
        .rules => parseRules(allocator, raw_args),
    };
}

fn nextValue(
    command: Command,
    raw_args: []const []const u8,
    index: *usize,
    flag: []const u8,
) ?[]const u8 {
    _ = command;
    _ = flag;
    if (index.* + 1 >= raw_args.len) return null;
    const candidate = raw_args[index.* + 1];
    // Flags are separate tokens; a following `--...` token is another flag,
    // never the value of this one. Literal values starting with `--` can be
    // passed with a `./` prefix (for example `./--name`).
    if (std.mem.startsWith(u8, candidate, "--")) return null;
    index.* += 1;
    return candidate;
}

fn parseAnalyze(allocator: std.mem.Allocator, raw_args: []const []const u8) !Parsed {
    var obj = tool.object();
    var seen_root = false;
    var seen_lang = false;
    var seen_whole_app = false;
    var seen_include_tests = false;
    var seen_max_units = false;
    var globs = tool.array(allocator);
    var has_globs = false;

    var index: usize = 0;
    while (index < raw_args.len) : (index += 1) {
        const arg = raw_args[index];
        if (std.mem.eql(u8, arg, "--help")) return .help;
        if (!std.mem.startsWith(u8, arg, "--")) {
            return usageError(allocator, .analyze, "unexpected positional argument '{s}'", .{arg});
        }
        if (std.mem.eql(u8, arg, "--root")) {
            if (seen_root) return usageError(allocator, .analyze, "duplicate flag --root", .{});
            const value = nextValue(.analyze, raw_args, &index, arg) orelse
                return usageError(allocator, .analyze, "--root requires a value", .{});
            try tool.putString(&obj, allocator, "root", value);
            seen_root = true;
        } else if (std.mem.eql(u8, arg, "--lang")) {
            if (seen_lang) return usageError(allocator, .analyze, "duplicate flag --lang", .{});
            const value = nextValue(.analyze, raw_args, &index, arg) orelse
                return usageError(allocator, .analyze, "--lang requires a value", .{});
            try tool.putString(&obj, allocator, "lang", value);
            seen_lang = true;
        } else if (std.mem.eql(u8, arg, "--whole-app")) {
            if (seen_whole_app) return usageError(allocator, .analyze, "duplicate flag --whole-app", .{});
            try tool.putBool(&obj, allocator, "whole_app", true);
            seen_whole_app = true;
        } else if (std.mem.eql(u8, arg, "--unit-glob")) {
            const value = nextValue(.analyze, raw_args, &index, arg) orelse
                return usageError(allocator, .analyze, "--unit-glob requires a value", .{});
            try tool.append(&globs, tool.string(value));
            has_globs = true;
        } else if (std.mem.eql(u8, arg, "--include-tests") or std.mem.eql(u8, arg, "--no-include-tests")) {
            if (seen_include_tests) {
                return usageError(allocator, .analyze, "duplicate --include-tests/--no-include-tests flag", .{});
            }
            try tool.putBool(&obj, allocator, "include_tests", std.mem.eql(u8, arg, "--include-tests"));
            seen_include_tests = true;
        } else if (std.mem.eql(u8, arg, "--max-units")) {
            if (seen_max_units) return usageError(allocator, .analyze, "duplicate flag --max-units", .{});
            const value = nextValue(.analyze, raw_args, &index, arg) orelse
                return usageError(allocator, .analyze, "--max-units requires a value", .{});
            const parsed_int = std.fmt.parseInt(i64, value, 10) catch
                return usageError(allocator, .analyze, "invalid integer for --max-units: '{s}'", .{value});
            try tool.putInt(&obj, allocator, "max_units", parsed_int);
            seen_max_units = true;
        } else {
            return usageError(allocator, .analyze, "unknown flag '{s}'", .{arg});
        }
    }

    if (!seen_root) return usageError(allocator, .analyze, "missing required flag --root", .{});
    if (has_globs) try tool.put(&obj, allocator, "unit_globs", globs);
    return .{ .args = obj };
}

fn parseProfile(allocator: std.mem.Allocator, raw_args: []const []const u8) !Parsed {
    var obj = tool.object();
    var seen_root = false;
    var seen_lang = false;
    var seen_timeout_ms = false;
    var seen_allow_network = false;
    var commands = tool.array(allocator);
    var has_command = false;

    var index: usize = 0;
    while (index < raw_args.len) : (index += 1) {
        const arg = raw_args[index];
        if (std.mem.eql(u8, arg, "--help")) return .help;
        if (!std.mem.startsWith(u8, arg, "--")) {
            return usageError(allocator, .profile, "unexpected positional argument '{s}'", .{arg});
        }
        if (std.mem.eql(u8, arg, "--root")) {
            if (seen_root) return usageError(allocator, .profile, "duplicate flag --root", .{});
            const value = nextValue(.profile, raw_args, &index, arg) orelse
                return usageError(allocator, .profile, "--root requires a value", .{});
            try tool.putString(&obj, allocator, "root", value);
            seen_root = true;
        } else if (std.mem.eql(u8, arg, "--command")) {
            const value = nextValue(.profile, raw_args, &index, arg) orelse
                return usageError(allocator, .profile, "--command requires a value", .{});
            try tool.append(&commands, tool.string(value));
            has_command = true;
        } else if (std.mem.startsWith(u8, arg, "--command=")) {
            // Exact argv item, including values that begin with `--` (which
            // the separate-token form rejects as a following flag) or an
            // empty string. Other flags keep separate-token strictness.
            const value = arg["--command=".len..];
            try tool.append(&commands, tool.string(value));
            has_command = true;
        } else if (std.mem.eql(u8, arg, "--lang")) {
            if (seen_lang) return usageError(allocator, .profile, "duplicate flag --lang", .{});
            const value = nextValue(.profile, raw_args, &index, arg) orelse
                return usageError(allocator, .profile, "--lang requires a value", .{});
            try tool.putString(&obj, allocator, "lang", value);
            seen_lang = true;
        } else if (std.mem.eql(u8, arg, "--timeout-ms")) {
            if (seen_timeout_ms) return usageError(allocator, .profile, "duplicate flag --timeout-ms", .{});
            const value = nextValue(.profile, raw_args, &index, arg) orelse
                return usageError(allocator, .profile, "--timeout-ms requires a value", .{});
            const parsed_int = std.fmt.parseInt(i64, value, 10) catch
                return usageError(allocator, .profile, "invalid integer for --timeout-ms: '{s}'", .{value});
            try tool.putInt(&obj, allocator, "timeout_ms", parsed_int);
            seen_timeout_ms = true;
        } else if (std.mem.eql(u8, arg, "--allow-network")) {
            if (seen_allow_network) return usageError(allocator, .profile, "duplicate flag --allow-network", .{});
            try tool.putBool(&obj, allocator, "allow_network", true);
            seen_allow_network = true;
        } else {
            return usageError(allocator, .profile, "unknown flag '{s}'", .{arg});
        }
    }

    if (!seen_root) return usageError(allocator, .profile, "missing required flag --root", .{});
    if (!has_command) return usageError(allocator, .profile, "missing required flag --command", .{});
    try tool.put(&obj, allocator, "command", commands);
    return .{ .args = obj };
}

fn parseReport(allocator: std.mem.Allocator, raw_args: []const []const u8) !Parsed {
    var obj = tool.object();
    var seen_root = false;
    var seen_unit = false;
    var seen_out = false;
    var seen_min_ms = false;
    var seen_include_evidence = false;

    var index: usize = 0;
    while (index < raw_args.len) : (index += 1) {
        const arg = raw_args[index];
        if (std.mem.eql(u8, arg, "--help")) return .help;
        if (!std.mem.startsWith(u8, arg, "--")) {
            return usageError(allocator, .report, "unexpected positional argument '{s}'", .{arg});
        }
        if (std.mem.eql(u8, arg, "--root")) {
            if (seen_root) return usageError(allocator, .report, "duplicate flag --root", .{});
            const value = nextValue(.report, raw_args, &index, arg) orelse
                return usageError(allocator, .report, "--root requires a value", .{});
            try tool.putString(&obj, allocator, "root", value);
            seen_root = true;
        } else if (std.mem.eql(u8, arg, "--unit")) {
            if (seen_unit) return usageError(allocator, .report, "duplicate flag --unit", .{});
            const value = nextValue(.report, raw_args, &index, arg) orelse
                return usageError(allocator, .report, "--unit requires a value", .{});
            try tool.putString(&obj, allocator, "unit", value);
            seen_unit = true;
        } else if (std.mem.eql(u8, arg, "--out")) {
            if (seen_out) return usageError(allocator, .report, "duplicate flag --out", .{});
            const value = nextValue(.report, raw_args, &index, arg) orelse
                return usageError(allocator, .report, "--out requires a value", .{});
            try tool.putString(&obj, allocator, "out", value);
            seen_out = true;
        } else if (std.mem.eql(u8, arg, "--min-ms")) {
            if (seen_min_ms) return usageError(allocator, .report, "duplicate flag --min-ms", .{});
            const value = nextValue(.report, raw_args, &index, arg) orelse
                return usageError(allocator, .report, "--min-ms requires a value", .{});
            const parsed_int = std.fmt.parseInt(i64, value, 10) catch
                return usageError(allocator, .report, "invalid integer for --min-ms: '{s}'", .{value});
            try tool.putInt(&obj, allocator, "min_ms", parsed_int);
            seen_min_ms = true;
        } else if (std.mem.eql(u8, arg, "--include-evidence") or std.mem.eql(u8, arg, "--no-include-evidence")) {
            if (seen_include_evidence) {
                return usageError(allocator, .report, "duplicate --include-evidence/--no-include-evidence flag", .{});
            }
            try tool.putBool(&obj, allocator, "include_evidence", std.mem.eql(u8, arg, "--include-evidence"));
            seen_include_evidence = true;
        } else {
            return usageError(allocator, .report, "unknown flag '{s}'", .{arg});
        }
    }

    if (!seen_root) return usageError(allocator, .report, "missing required flag --root", .{});
    if (!seen_unit) return usageError(allocator, .report, "missing required flag --unit", .{});
    return .{ .args = obj };
}

fn parseMap(allocator: std.mem.Allocator, raw_args: []const []const u8) !Parsed {
    var obj = tool.object();
    var seen_root = false;
    var seen_write = false;
    var seen_check = false;

    var index: usize = 0;
    while (index < raw_args.len) : (index += 1) {
        const arg = raw_args[index];
        if (std.mem.eql(u8, arg, "--help")) return .help;
        if (!std.mem.startsWith(u8, arg, "--")) {
            return usageError(allocator, .map, "unexpected positional argument '{s}'", .{arg});
        }
        if (std.mem.eql(u8, arg, "--root")) {
            if (seen_root) return usageError(allocator, .map, "duplicate flag --root", .{});
            const value = nextValue(.map, raw_args, &index, arg) orelse
                return usageError(allocator, .map, "--root requires a value", .{});
            try tool.putString(&obj, allocator, "root", value);
            seen_root = true;
        } else if (std.mem.eql(u8, arg, "--write")) {
            if (seen_write) return usageError(allocator, .map, "duplicate flag --write", .{});
            try tool.putBool(&obj, allocator, "write", true);
            seen_write = true;
        } else if (std.mem.eql(u8, arg, "--check")) {
            if (seen_check) return usageError(allocator, .map, "duplicate flag --check", .{});
            try tool.putBool(&obj, allocator, "check", true);
            seen_check = true;
        } else {
            return usageError(allocator, .map, "unknown flag '{s}'", .{arg});
        }
    }

    return .{ .args = obj };
}

fn parseRules(allocator: std.mem.Allocator, raw_args: []const []const u8) !Parsed {
    var obj = tool.object();
    var seen_root = false;
    var additions = tool.array(allocator);
    var has_additions = false;

    var index: usize = 0;
    while (index < raw_args.len) : (index += 1) {
        const arg = raw_args[index];
        if (std.mem.eql(u8, arg, "--help")) return .help;
        if (!std.mem.startsWith(u8, arg, "--")) {
            return usageError(allocator, .rules, "unexpected positional argument '{s}'", .{arg});
        }
        if (std.mem.eql(u8, arg, "--root")) {
            if (seen_root) return usageError(allocator, .rules, "duplicate flag --root", .{});
            const value = nextValue(.rules, raw_args, &index, arg) orelse
                return usageError(allocator, .rules, "--root requires a value", .{});
            try tool.putString(&obj, allocator, "root", value);
            seen_root = true;
        } else if (std.mem.eql(u8, arg, "--add")) {
            const value = nextValue(.rules, raw_args, &index, arg) orelse
                return usageError(allocator, .rules, "--add requires a value", .{});
            try tool.append(&additions, tool.string(value));
            has_additions = true;
        } else {
            return usageError(allocator, .rules, "unknown flag '{s}'", .{arg});
        }
    }

    if (!seen_root) return usageError(allocator, .rules, "missing required flag --root", .{});
    if (has_additions) try tool.put(&obj, allocator, "add", additions);
    return .{ .args = obj };
}

pub fn helpText(command: Command) []const u8 {
    return switch (command) {
        .analyze =>
        \\Usage: zig-anything analyze --root PATH [options]
        \\
        \\Map repository units statically (read-only).
        \\
        \\Options:
        \\  --root PATH             Workspace root (required)
        \\  --lang LANG             Language adapter (default: auto)
        \\  --whole-app             Request whole-app mode (adds a warning)
        \\  --unit-glob GLOB        Repeatable unit path filter
        \\  --include-tests         Include test references (default)
        \\  --no-include-tests      Exclude test references
        \\  --max-units N           Maximum units 1..5000 (default: 500)
        \\  --help                  Show this help
        \\
        ,
        .profile =>
        \\Usage: zig-anything profile --root PATH --command ARG [--command ARG]... [options]
        \\
        \\Run a Python workload under cProfile in a child process (trusted workspace).
        \\
        \\Options:
        \\  --root PATH             Workspace root (required)
        \\  --command ARG           Workload argv item, repeatable (required; e.g. python bench.py)
        \\  --command=ARG           Exact argv item for values starting with -- (e.g. --command=--vendor)
        \\  --lang LANG             Language adapter (default: auto; only auto/python in scaffold)
        \\  --timeout-ms N          Wall-clock timeout 1..3600000 ms (default: 300000)
        \\  --allow-network         Unsupported in scaffold (tool returns ZA_E_USAGE)
        \\  --help                  Show this help
        \\
        ,
        .report =>
        \\Usage: zig-anything report --root PATH --unit UNIT [options]
        \\
        \\Render deterministic report artifacts from existing evidence.
        \\
        \\Options:
        \\  --root PATH             Workspace root (required)
        \\  --unit UNIT             Unit ID (required)
        \\  --out PATH              Output directory under root (default zig/units/<unit>/report)
        \\  --min-ms N              Minimum bench milliseconds, 0..600000 (default: 200)
        \\  --include-evidence      Include EVIDENCE.json (default)
        \\  --no-include-evidence   Omit EVIDENCE.json
        \\  --help                  Show this help
        \\
        ,
        .map =>
        \\Usage: zig-anything map [options]
        \\
        \\Show whole-port status from existing gate evidence and recorded cases.
        \\
        \\Options:
        \\  --root PATH             Workspace root (default: .)
        \\  --write                 Write zig/PORT_MAP.md (backs up existing file)
        \\  --check                 Return ZA_E_STALE when any recording is stale
        \\  --help                  Show this help
        \\
        ,
        .rules =>
        \\Usage: zig-anything rules --root PATH [--add TEXT]...
        \\
        \\Read project rules from zig/RULES.md, or append new rules with --add.
        \\
        \\Options:
        \\  --root PATH             Workspace root (required)
        \\  --add TEXT              Repeatable rule to append (exact duplicates skipped)
        \\  --help                  Show this help
        \\
        ,
    };
}

pub fn successEnvelope(allocator: std.mem.Allocator, success: tool.Success) !std.json.Value {
    var envelope = tool.object();
    try tool.putInt(&envelope, allocator, "schema_version", 1);
    try tool.putBool(&envelope, allocator, "ok", true);
    try tool.put(&envelope, allocator, "data", success.data);
    try tool.put(&envelope, allocator, "warnings", tool.array(allocator));
    try tool.put(&envelope, allocator, "next", tool.array(allocator));
    try tool.put(&envelope, allocator, "artifacts", tool.array(allocator));
    return envelope;
}

pub fn failureEnvelope(allocator: std.mem.Allocator, failure: tool.Failure) !std.json.Value {
    const message = try secret_redact.redact(allocator, failure.message);
    const hint: ?[]const u8 = if (failure.hint) |raw_hint|
        try secret_redact.redact(allocator, raw_hint)
    else
        null;

    var error_obj = tool.object();
    try tool.putString(&error_obj, allocator, "code", failure.code);
    try tool.putString(&error_obj, allocator, "message", message);
    if (hint) |value| try tool.putString(&error_obj, allocator, "hint", value);
    try tool.putBool(&error_obj, allocator, "retryable", failure.retryable);
    try tool.put(&error_obj, allocator, "details", tool.object());

    var envelope = tool.object();
    try tool.putInt(&envelope, allocator, "schema_version", 1);
    try tool.putBool(&envelope, allocator, "ok", false);
    try tool.put(&envelope, allocator, "error", error_obj);
    try tool.put(&envelope, allocator, "warnings", tool.array(allocator));
    try tool.put(&envelope, allocator, "next", tool.array(allocator));
    try tool.put(&envelope, allocator, "artifacts", tool.array(allocator));
    return envelope;
}

fn expectArgs(
    allocator: std.mem.Allocator,
    command: Command,
    raw_args: []const []const u8,
) !std.json.Value {
    const parsed = try parse(allocator, command, raw_args);
    switch (parsed) {
        .args => |args| return args,
        else => return error.TestUnexpectedResult,
    }
}

fn expectUsageError(
    allocator: std.mem.Allocator,
    command: Command,
    raw_args: []const []const u8,
    needle: []const u8,
) !void {
    const parsed = try parse(allocator, command, raw_args);
    switch (parsed) {
        .usage_error => |message| try std.testing.expect(std.mem.indexOf(u8, message, needle) != null),
        else => return error.TestUnexpectedResult,
    }
}

test "analyze parser handles defaults flags repeatables booleans and integers" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const base = try expectArgs(arena, .analyze, &.{ "--root", "fixtures/slugify" });
    try std.testing.expectEqualStrings("fixtures/slugify", tool.getString(base, "root").?);
    try std.testing.expect(tool.get(base, "lang") == null);
    try std.testing.expect(tool.get(base, "whole_app") == null);
    try std.testing.expect(tool.get(base, "unit_globs") == null);
    try std.testing.expect(tool.get(base, "include_tests") == null);
    try std.testing.expect(tool.get(base, "max_units") == null);

    const full = try expectArgs(arena, .analyze, &.{
        "--root",      "fixtures/slugify",
        "--lang",      "python",
        "--whole-app", "--unit-glob",
        "*.py",        "--unit-glob",
        "python/*.py", "--no-include-tests",
        "--max-units", "7",
    });
    try std.testing.expectEqualStrings("python", tool.getString(full, "lang").?);
    try std.testing.expectEqual(true, tool.getBool(full, "whole_app").?);
    try std.testing.expectEqual(false, tool.getBool(full, "include_tests").?);
    try std.testing.expectEqual(@as(i64, 7), tool.getInt(full, "max_units").?);
    const globs = tool.get(full, "unit_globs").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), globs.len);
    try std.testing.expectEqualStrings("*.py", globs[0].string);
    try std.testing.expectEqualStrings("python/*.py", globs[1].string);

    const include = try expectArgs(arena, .analyze, &.{
        "--include-tests", "--root", "fixtures/slugify",
    });
    try std.testing.expectEqual(true, tool.getBool(include, "include_tests").?);
}

test "profile parser handles repeatable command and flags" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const base = try expectArgs(arena, .profile, &.{
        "--root", "root", "--command", "python", "--command", "bench.py",
    });
    try std.testing.expectEqualStrings("root", tool.getString(base, "root").?);
    const base_command = tool.get(base, "command").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), base_command.len);
    try std.testing.expectEqualStrings("python", base_command[0].string);
    try std.testing.expectEqualStrings("bench.py", base_command[1].string);
    try std.testing.expect(tool.get(base, "lang") == null);
    try std.testing.expect(tool.get(base, "timeout_ms") == null);
    try std.testing.expect(tool.get(base, "allow_network") == null);

    const full = try expectArgs(arena, .profile, &.{
        "--root",
        "root",
        "--command",
        "python",
        "--command",
        "-m",
        "--command",
        "bench",
        "--lang",
        "python",
        "--timeout-ms",
        "5000",
        "--allow-network",
    });
    try std.testing.expectEqualStrings("python", tool.getString(full, "lang").?);
    try std.testing.expectEqual(@as(i64, 5000), tool.getInt(full, "timeout_ms").?);
    try std.testing.expectEqual(true, tool.getBool(full, "allow_network").?);
    const full_command = tool.get(full, "command").?.array.items;
    try std.testing.expectEqual(@as(usize, 3), full_command.len);
    try std.testing.expectEqualStrings("-m", full_command[1].string);
    try std.testing.expectEqualStrings("bench", full_command[2].string);

    // Exact `--command=ARG` passes verbose workload args verbatim, including
    // values starting with `--` and empty argv entries, without changing flag
    // parsing for following tokens or other flags.
    const exact = try expectArgs(arena, .profile, &.{
        "--root",             "root",
        "--command",          "python",
        "--command",          "pkg/run.py",
        "--command=--vendor", "--command=--count=5",
        "--command=",         "--timeout-ms",
        "5000",               "--lang",
        "python",
    });
    const exact_command = tool.get(exact, "command").?.array.items;
    try std.testing.expectEqual(@as(usize, 5), exact_command.len);
    try std.testing.expectEqualStrings("python", exact_command[0].string);
    try std.testing.expectEqualStrings("pkg/run.py", exact_command[1].string);
    try std.testing.expectEqualStrings("--vendor", exact_command[2].string);
    try std.testing.expectEqualStrings("--count=5", exact_command[3].string);
    try std.testing.expectEqualStrings("", exact_command[4].string);
    try std.testing.expectEqual(@as(i64, 5000), tool.getInt(exact, "timeout_ms").?);
    try std.testing.expectEqualStrings("python", tool.getString(exact, "lang").?);
}

test "report map and rules parsers map flags to tool arguments" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const report = try expectArgs(arena, .report, &.{
        "--root",                "root",
        "--unit",                "slugify",
        "--out",                 "out/report",
        "--min-ms",              "0",
        "--no-include-evidence",
    });
    try std.testing.expectEqualStrings("root", tool.getString(report, "root").?);
    try std.testing.expectEqualStrings("slugify", tool.getString(report, "unit").?);
    try std.testing.expectEqualStrings("out/report", tool.getString(report, "out").?);
    try std.testing.expectEqual(@as(i64, 0), tool.getInt(report, "min_ms").?);
    try std.testing.expectEqual(false, tool.getBool(report, "include_evidence").?);

    const report_include = try expectArgs(arena, .report, &.{
        "--include-evidence", "--unit", "slugify", "--root", "root",
    });
    try std.testing.expectEqual(true, tool.getBool(report_include, "include_evidence").?);
    try std.testing.expect(tool.get(report_include, "out") == null);
    try std.testing.expect(tool.get(report_include, "min_ms") == null);

    const map_empty = try expectArgs(arena, .map, &.{});
    try std.testing.expect(tool.get(map_empty, "root") == null);
    try std.testing.expect(tool.get(map_empty, "write") == null);
    try std.testing.expect(tool.get(map_empty, "check") == null);
    const map_flags = try expectArgs(arena, .map, &.{ "--root", "", "--write", "--check" });
    try std.testing.expectEqualStrings("", tool.getString(map_flags, "root").?);
    try std.testing.expectEqual(true, tool.getBool(map_flags, "write").?);
    try std.testing.expectEqual(true, tool.getBool(map_flags, "check").?);

    const rules_read = try expectArgs(arena, .rules, &.{ "--root", "root" });
    try std.testing.expect(tool.get(rules_read, "add") == null);
    const rules_add = try expectArgs(arena, .rules, &.{
        "--add", "Rule one", "--root", "root", "--add", "Rule two",
    });
    const additions = tool.get(rules_add, "add").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), additions.len);
    try std.testing.expectEqualStrings("Rule one", additions[0].string);
    try std.testing.expectEqualStrings("Rule two", additions[1].string);
}

test "CLI parser rejects argv errors with concise usage messages" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try expectUsageError(arena, .analyze, &.{}, "--root");
    try expectUsageError(arena, .analyze, &.{"--root"}, "requires a value");
    try expectUsageError(arena, .analyze, &.{ "--root", "x", "--nope" }, "unknown flag");
    try expectUsageError(arena, .analyze, &.{"fixtures/slugify"}, "positional");
    try expectUsageError(arena, .analyze, &.{ "--root", "x", "extra" }, "positional");
    try expectUsageError(arena, .analyze, &.{ "--root", "x", "--root", "y" }, "duplicate flag --root");
    try expectUsageError(arena, .analyze, &.{ "--root", "x", "--max-units", "1", "--max-units", "2" }, "duplicate flag --max-units");
    try expectUsageError(arena, .analyze, &.{ "--root", "x", "--whole-app", "--whole-app" }, "duplicate flag --whole-app");
    try expectUsageError(arena, .analyze, &.{ "--root", "x", "--include-tests", "--no-include-tests" }, "duplicate");
    try expectUsageError(arena, .analyze, &.{ "--root", "x", "--unit-glob" }, "requires a value");
    try expectUsageError(arena, .analyze, &.{ "--root", "x", "--max-units", "abc" }, "invalid integer");
    try expectUsageError(arena, .analyze, &.{ "--root", "x", "--max-units", "1.5" }, "invalid integer");

    try expectUsageError(arena, .report, &.{}, "--root");
    try expectUsageError(arena, .report, &.{ "--root", "x" }, "--unit");
    try expectUsageError(arena, .report, &.{ "--unit", "slugify" }, "--root");
    try expectUsageError(arena, .report, &.{ "--root", "x", "--unit" }, "requires a value");
    try expectUsageError(arena, .report, &.{ "--root", "x", "--unit", "slugify", "--out" }, "requires a value");
    try expectUsageError(arena, .report, &.{ "--root", "x", "--unit", "slugify", "--out", "a", "--out", "b" }, "duplicate flag --out");
    try expectUsageError(arena, .report, &.{ "--root", "x", "--unit", "slugify", "--include-evidence", "--include-evidence" }, "duplicate");
    try expectUsageError(arena, .report, &.{ "--root", "x", "--unit", "slugify", "--include-evidence", "--no-include-evidence" }, "duplicate");
    try expectUsageError(arena, .report, &.{ "--root", "x", "--unit", "slugify", "--min-ms", "nope" }, "invalid integer");
    try expectUsageError(arena, .report, &.{ "--root", "x", "--unit", "slugify", "--min-ms", "12x" }, "invalid integer");
    try expectUsageError(arena, .report, &.{ "--root", "x", "--unit", "slugify", "extra" }, "positional");
    try expectUsageError(arena, .report, &.{ "--root", "x", "--unit", "slugify", "--nope" }, "unknown flag");

    try expectUsageError(arena, .map, &.{"--root"}, "requires a value");
    try expectUsageError(arena, .map, &.{"extra"}, "positional");
    try expectUsageError(arena, .map, &.{ "--root", ".", "--root", "." }, "duplicate flag --root");
    try expectUsageError(arena, .map, &.{ "--write", "--write" }, "duplicate flag --write");
    try expectUsageError(arena, .map, &.{ "--check", "--check" }, "duplicate flag --check");
    try expectUsageError(arena, .map, &.{"--nope"}, "unknown flag");

    try expectUsageError(arena, .rules, &.{}, "--root");
    try expectUsageError(arena, .rules, &.{ "--add", "Rule x" }, "--root");
    try expectUsageError(arena, .rules, &.{ "--root", "x", "--add" }, "requires a value");
    try expectUsageError(arena, .rules, &.{ "--root", "x", "--root", "y" }, "duplicate flag --root");
    try expectUsageError(arena, .rules, &.{ "--root", "x", "extra" }, "positional");
    try expectUsageError(arena, .rules, &.{ "--root", "x", "--nope" }, "unknown flag");

    try expectUsageError(arena, .profile, &.{}, "--root");
    try expectUsageError(arena, .profile, &.{ "--root", "x" }, "--command");
    try expectUsageError(arena, .profile, &.{ "--command", "python" }, "--root");
    try expectUsageError(arena, .profile, &.{"--root"}, "requires a value");
    try expectUsageError(arena, .profile, &.{ "--root", "--command", "python" }, "requires a value");
    try expectUsageError(arena, .profile, &.{ "--root", "x", "--command" }, "requires a value");
    try expectUsageError(arena, .profile, &.{ "--root", "x", "--command", "--help" }, "requires a value");
    try expectUsageError(arena, .profile, &.{ "--root", "x", "--root", "y", "--command", "python" }, "duplicate flag --root");
    try expectUsageError(arena, .profile, &.{ "--root", "x", "--command", "python", "--lang", "a", "--lang", "b" }, "duplicate flag --lang");
    try expectUsageError(arena, .profile, &.{ "--root", "x", "--command", "python", "--timeout-ms", "1", "--timeout-ms", "2" }, "duplicate flag --timeout-ms");
    try expectUsageError(arena, .profile, &.{ "--root", "x", "--command", "python", "--allow-network", "--allow-network" }, "duplicate flag --allow-network");
    try expectUsageError(arena, .profile, &.{ "--root", "x", "--command", "python", "--timeout-ms", "nope" }, "invalid integer");
    try expectUsageError(arena, .profile, &.{ "--root", "x", "--command", "python", "--nope" }, "unknown flag");
    try expectUsageError(arena, .profile, &.{ "--root", "x", "--command", "python", "extra" }, "positional");
    // Only profile --command=ARG is accepted as an attached value; the other
    // flags remain separate-token only.
    try expectUsageError(arena, .profile, &.{ "--root=root", "--command", "python" }, "unknown flag");
    try expectUsageError(arena, .profile, &.{ "--root", "x", "--command", "python", "--lang=python" }, "unknown flag");
    try expectUsageError(arena, .profile, &.{ "--root", "x", "--command", "python", "--timeout-ms=1" }, "unknown flag");
    try expectUsageError(arena, .profile, &.{ "--root", "x", "--command", "python", "--allow-network=true" }, "unknown flag");
    try expectUsageError(arena, .profile, &.{ "--root", "x", "--command", "--vendor" }, "requires a value");
    try expectUsageError(arena, .profile, &.{ "--root", "x", "--command", "python", "--command=--vendor", "--command", "--other" }, "requires a value");
}

test "usage errors escape control bytes into one stderr line" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const cases = [_]struct {
        command: Command,
        tokens: []const []const u8,
        needles: []const []const u8,
    }{
        .{
            .command = .analyze,
            .tokens = &.{ "--root", "x", "--max-units", "abc\ndef" },
            .needles = &.{ "abc\\ndef", "\\n" },
        },
        .{
            .command = .rules,
            .tokens = &.{ "--root", "x", "line1\r\nline2" },
            .needles = &.{"line1\\r\\nline2"},
        },
        .{
            .command = .analyze,
            .tokens = &.{ "--root", "x", "--max-units", "tab\there" },
            .needles = &.{"tab\\there"},
        },
        .{
            .command = .analyze,
            .tokens = &.{ "--root", "x", "--bad\x1b[31mred" },
            .needles = &.{"--bad\\x1b[31mred"},
        },
    };
    for (cases) |case| {
        const parsed = try parse(arena, case.command, case.tokens);
        switch (parsed) {
            .usage_error => |message| {
                for (message) |byte| {
                    try std.testing.expect(byte >= 0x20 and byte != 0x7f);
                }
                for (case.needles) |needle| {
                    try std.testing.expect(std.mem.indexOf(u8, message, needle) != null);
                }
            },
            else => return error.TestUnexpectedResult,
        }
    }

    const secret_case = try parse(arena, .analyze, &.{
        "--root", "x", "--max-units", "password=CLI_PROBE_SECRET_1234\nspoof",
    });
    switch (secret_case) {
        .usage_error => |message| {
            try std.testing.expect(std.mem.indexOf(u8, message, "CLI_PROBE_SECRET_1234") == null);
            try std.testing.expect(std.mem.indexOf(u8, message, "[REDACTED:credential]") != null);
            try std.testing.expect(std.mem.indexOf(u8, message, "\\nspoof") != null);
            for (message) |byte| {
                try std.testing.expect(byte >= 0x20 and byte != 0x7f);
            }
        },
        else => return error.TestUnexpectedResult,
    }
}

test "subcommand help lists every flag and exits through help result" {
    const cases = [_]struct {
        command: Command,
        tokens: []const []const u8,
    }{
        .{ .command = .analyze, .tokens = &.{ "--root", "--lang", "--whole-app", "--unit-glob", "--include-tests", "--no-include-tests", "--max-units" } },
        .{ .command = .profile, .tokens = &.{ "--root", "--command", "--lang", "--timeout-ms", "--allow-network" } },
        .{ .command = .report, .tokens = &.{ "--root", "--unit", "--out", "--min-ms", "--include-evidence", "--no-include-evidence" } },
        .{ .command = .map, .tokens = &.{ "--root", "--write", "--check" } },
        .{ .command = .rules, .tokens = &.{ "--root", "--add" } },
    };
    for (cases) |case| {
        const parsed = try parse(std.testing.allocator, case.command, &.{"--help"});
        try std.testing.expect(parsed == .help);
        const text = helpText(case.command);
        try std.testing.expect(std.mem.indexOf(u8, text, case.command.name()) != null);
        for (case.tokens) |token| {
            try std.testing.expect(std.mem.indexOf(u8, text, token) != null);
        }
    }
}

test "success envelope matches MCP structuredContent shape" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var data = tool.object();
    try tool.putString(&data, arena, "unit", "slugify");
    const envelope = try successEnvelope(arena, .{ .summary = "summary stays out of envelope", .data = data });
    try std.testing.expectEqual(@as(i64, 1), tool.getInt(envelope, "schema_version").?);
    try std.testing.expectEqual(true, tool.getBool(envelope, "ok").?);
    try std.testing.expectEqualStrings("slugify", tool.getString(tool.get(envelope, "data").?, "unit").?);
    try std.testing.expect(tool.get(envelope, "error") == null);
    for ([_][]const u8{ "warnings", "next", "artifacts" }) |key| {
        const value = tool.get(envelope, key).?;
        try std.testing.expect(value == .array);
        try std.testing.expectEqual(@as(usize, 0), value.array.items.len);
    }
}

test "failure envelope mirrors MCP error shape and redacts secrets" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const envelope = try failureEnvelope(arena, .{
        .code = "ZA_E_NOT_FOUND",
        .message = "unit password=hunter2 token ghp_ABCDEFGHIJKLMNOPQRST missing",
        .hint = "try DB_PASSWORD=hunter2value",
        .retryable = false,
    });
    try std.testing.expectEqual(@as(i64, 1), tool.getInt(envelope, "schema_version").?);
    try std.testing.expectEqual(false, tool.getBool(envelope, "ok").?);
    try std.testing.expect(tool.get(envelope, "data") == null);
    const error_obj = tool.get(envelope, "error").?;
    try std.testing.expectEqualStrings("ZA_E_NOT_FOUND", tool.getString(error_obj, "code").?);
    try std.testing.expectEqualStrings(
        "unit password=[REDACTED:credential] token [REDACTED:github_token] missing",
        tool.getString(error_obj, "message").?,
    );
    try std.testing.expectEqualStrings(
        "try DB_PASSWORD=[REDACTED:credential]",
        tool.getString(error_obj, "hint").?,
    );
    try std.testing.expectEqual(false, tool.getBool(error_obj, "retryable").?);
    const details = tool.get(error_obj, "details").?;
    try std.testing.expect(details == .object);
    try std.testing.expectEqual(@as(usize, 0), details.object.count());
    for ([_][]const u8{ "warnings", "next", "artifacts" }) |key| {
        const value = tool.get(envelope, key).?;
        try std.testing.expect(value == .array);
        try std.testing.expectEqual(@as(usize, 0), value.array.items.len);
    }

    const no_hint = try failureEnvelope(arena, .{
        .code = "ZA_E_USAGE",
        .message = "bad arguments",
        .hint = null,
        .retryable = false,
    });
    const no_hint_error = tool.get(no_hint, "error").?;
    try std.testing.expect(tool.get(no_hint_error, "hint") == null);
    try std.testing.expectEqualStrings("bad arguments", tool.getString(no_hint_error, "message").?);
}

test "value-taking flags reject a following flag token as a missing value" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try expectUsageError(arena, .map, &.{ "--root", "--write" }, "requires a value");
    try expectUsageError(arena, .map, &.{ "--root", "--check" }, "requires a value");
    try expectUsageError(arena, .analyze, &.{ "--root", "--help" }, "requires a value");
    try expectUsageError(arena, .analyze, &.{ "--root", "x", "--lang", "--help" }, "requires a value");
    try expectUsageError(arena, .analyze, &.{ "--root", "x", "--unit-glob", "--whole-app" }, "requires a value");
    try expectUsageError(arena, .analyze, &.{ "--root", "x", "--max-units", "--root" }, "requires a value");
    try expectUsageError(arena, .analyze, &.{ "--root", "--lang", "python" }, "requires a value");
    try expectUsageError(arena, .report, &.{ "--root", "--unit", "slugify" }, "requires a value");
    try expectUsageError(arena, .report, &.{ "--root", "x", "--unit", "--help" }, "requires a value");
    try expectUsageError(arena, .report, &.{ "--root", "x", "--unit", "slugify", "--out", "--no-include-evidence" }, "requires a value");
    try expectUsageError(arena, .report, &.{ "--root", "x", "--unit", "slugify", "--min-ms", "--unit" }, "requires a value");
    try expectUsageError(arena, .rules, &.{ "--root", "--add" }, "requires a value");
    try expectUsageError(arena, .rules, &.{ "--root", "x", "--add", "--help" }, "requires a value");
}

test "literal values beginning with -- work when prefixed, and --flag=value is rejected" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const map_args = try expectArgs(arena, .map, &.{ "--root", "./--root" });
    try std.testing.expectEqualStrings("./--root", tool.getString(map_args, "root").?);
    const report_args = try expectArgs(arena, .report, &.{
        "--root", "./--root", "--unit", "slugify", "--out", "./--out-ok",
    });
    try std.testing.expectEqualStrings("./--out-ok", tool.getString(report_args, "out").?);
    const analyze_args = try expectArgs(arena, .analyze, &.{ "--root", "./--repo", "--lang", "python" });
    try std.testing.expectEqualStrings("./--repo", tool.getString(analyze_args, "root").?);
    const rules_args = try expectArgs(arena, .rules, &.{ "--root", "./--root", "--add", "./--rule-ok" });
    try std.testing.expectEqualStrings("./--rule-ok", tool.get(rules_args, "add").?.array.items[0].string);
    try expectUsageError(arena, .analyze, &.{"--root=fixtures/slugify"}, "unknown flag");
}

test "usage errors redact secrets echoed from malformed argv" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const cases = [_]struct {
        tokens: []const []const u8,
        secret: []const u8,
        placeholder: []const u8,
    }{
        .{
            .tokens = &.{ "--root", "x", "--max-units", "password=CLI_PROBE_SECRET_1234" },
            .secret = "CLI_PROBE_SECRET_1234",
            .placeholder = "[REDACTED:credential]",
        },
        .{
            .tokens = &.{"--token=ghp_ABCDEFGHIJKLMNOPQRST123456"},
            .secret = "ghp_ABCDEFGHIJKLMNOPQRST123456",
            .placeholder = "[REDACTED:github_token]",
        },
        .{
            .tokens = &.{ "--root", "x", "password=CLI_POSITIONAL_SECRET" },
            .secret = "CLI_POSITIONAL_SECRET",
            .placeholder = "[REDACTED:credential]",
        },
    };
    for (cases) |case| {
        const parsed = try parse(arena, .analyze, case.tokens);
        switch (parsed) {
            .usage_error => |message| {
                try std.testing.expect(std.mem.indexOf(u8, message, case.placeholder) != null);
                try std.testing.expect(std.mem.indexOf(u8, message, case.secret) == null);
                try std.testing.expect(std.mem.indexOfScalar(u8, message, '\n') == null);
            },
            else => return error.TestUnexpectedResult,
        }
    }
}
