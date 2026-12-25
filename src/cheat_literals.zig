//! `cheat-literals` scan and baseline (PR22).
//!
//! Records string/integer/float literals from the original's behavior, then
//! checks production Zig sources for the same values. Only reviewed values with
//! a `// recorded-literal: <reason>` marker may appear, and at most two
//! occurrences are allowed.

const std = @import("std");
const runner_core = @import("runner_core");
const static_checks = @import("static_checks.zig");
const atomic_write = @import("atomic_write.zig");

const hash = runner_core.hash;

pub const max_baseline_bytes: usize = 4 * 1024 * 1024;
pub const max_source_bytes: usize = 4 * 1024 * 1024;
pub const max_allowed_occurrences: u32 = 2;
pub const min_string_bytes: usize = 8;
pub const min_int_digits: usize = 5;
pub const min_float_digits: usize = 3;

const marker_prefix = "// recorded-literal:";

pub const Kind = enum {
    string,
    int,
    float,
    float_bits,
    float_bits32,

    pub fn prefix(self: Kind) []const u8 {
        return switch (self) {
            .string => "s",
            .int => "i",
            .float => "f",
            .float_bits => "b",
            .float_bits32 => "b32",
        };
    }
};

pub const Finding = struct {
    file: []const u8,
    line: u32,
    kind: Kind,
    value_sha256: []const u8,
    reason: ?[]const u8 = null,
};

pub const Scan = struct {
    scanned: bool = false,
    findings: []const Finding = &.{},
};

pub const Entry = struct {
    kind: Kind,
    value_sha256: []const u8,
    count: u32,
    reason: []const u8,
};

pub const lock_version: u32 = 2;

pub const Lock = struct {
    v: u32,
    unit: []const u8,
    cases_hash: []const u8,
    entries: []const Entry,
    lock_hash: []const u8,
};

const LockPayload = struct {
    v: u32,
    unit: []const u8,
    cases_hash: []const u8,
    entries: []const Entry,
};

pub const Mismatch = struct {
    code: []const u8,
    detail: []const u8,
    finding: ?Finding = null,
};

pub const Outcome = union(enum) {
    missing,
    ok: struct {
        entries: usize,
        occurrences: usize,
    },
    malformed: []const u8,
    mismatch: Mismatch,
};

pub const Generate = union(enum) {
    ok: []const Entry,
    missing_marker: Finding,
    empty_reason: Finding,
    reason_conflict: Finding,
    too_many: u32,
};

pub const ValueSet = struct {
    map: std.StringHashMap(Kind),

    pub fn init(allocator: std.mem.Allocator) ValueSet {
        return .{ .map = std.StringHashMap(Kind).init(allocator) };
    }

    pub fn contains(self: *const ValueSet, value_sha256: []const u8) bool {
        return self.map.contains(value_sha256);
    }
};

/// Collects string/int/float values from a recorded case's `args` and `expect`.
/// Every float also contributes an exact `float_bits` entry. Only values above
/// the documented length/significance thresholds are kept for text kinds.
pub fn collectRecorded(
    allocator: std.mem.Allocator,
    requests: []const std.json.Value,
) !ValueSet {
    var values = ValueSet.init(allocator);
    for (requests) |request| {
        if (request != .object) continue;
        if (request.object.get("args")) |args| {
            try walkArgs(allocator, args, &values);
        }
        if (request.object.get("expect")) |expect| {
            try walkExpect(allocator, expect, &values);
        }
    }
    return values;
}

fn walkArgs(
    allocator: std.mem.Allocator,
    value: std.json.Value,
    values: *ValueSet,
) !void {
    if (value != .array) return;
    for (value.array.items) |item| try walkTagged(allocator, item, values);
}

fn walkExpect(
    allocator: std.mem.Allocator,
    value: std.json.Value,
    values: *ValueSet,
) !void {
    if (value != .object) return;
    if (value.object.get("ok")) |ok| try walkTagged(allocator, ok, values);
    if (value.object.get("err")) |err_value| try walkTagged(allocator, err_value, values);
}

fn walkTagged(
    allocator: std.mem.Allocator,
    value: std.json.Value,
    values: *ValueSet,
) !void {
    if (value != .object) return;
    const kind = value.object.get("t") orelse return;
    if (kind != .string) return;

    if (std.mem.eql(u8, kind.string, "string")) {
        const text = getString(value, "v") orelse return;
        if (text.len >= min_string_bytes) {
            try addValue(allocator, values, .string, text);
        }
        return;
    }
    if (std.mem.eql(u8, kind.string, "int") or std.mem.eql(u8, kind.string, "uint")) {
        const text = getString(value, "v") orelse return;
        const canonical = try canonicalInt(allocator, text);
        if (significantDigits(canonical) >= min_int_digits) {
            try addValue(allocator, values, .int, canonical);
        }
        return;
    }
    if (std.mem.eql(u8, kind.string, "float")) {
        const text = getString(value, "v") orelse return;
        const canonical = (try canonicalFloatText(allocator, text)) orelse return;
        const float_value = std.fmt.parseFloat(f64, canonical) catch return;
        const bits: u64 = @bitCast(float_value);
        const bits_text = try std.fmt.allocPrint(allocator, "0x{x:0>16}", .{bits});
        try addValue(allocator, values, .float_bits, bits_text);
        if (std.math.isNan(float_value)) {
            const f32_bits: u32 = @bitCast(std.math.nan(f32));
            const f32_text = try std.fmt.allocPrint(allocator, "0x{x:0>8}", .{f32_bits});
            try addValue(allocator, values, .float_bits32, f32_text);
        } else {
            const f32_value: f32 = @floatCast(float_value);
            if (@as(f64, f32_value) == float_value) {
                const f32_bits: u32 = @bitCast(f32_value);
                const f32_text = try std.fmt.allocPrint(allocator, "0x{x:0>8}", .{f32_bits});
                try addValue(allocator, values, .float_bits32, f32_text);
            }
        }
        if (floatDigits(canonical) >= min_float_digits) {
            try addValue(allocator, values, .float, canonical);
        }
        return;
    }
    if (std.mem.eql(u8, kind.string, "float_bits")) {
        const text = getString(value, "v") orelse return;
        const canonical = (try canonicalFloatBits(allocator, text)) orelse return;
        try addValue(allocator, values, .float_bits, canonical);
        return;
    }
    if (std.mem.eql(u8, kind.string, "float_bits32")) {
        const text = getString(value, "v") orelse return;
        const canonical = (try canonicalFloatBits32(allocator, text)) orelse return;
        try addValue(allocator, values, .float_bits32, canonical);
        return;
    }
    if (std.mem.eql(u8, kind.string, "array") or std.mem.eql(u8, kind.string, "set")) {
        if (value.object.get("v")) |items| {
            if (items == .array) {
                for (items.array.items) |item| try walkTagged(allocator, item, values);
            }
        }
        return;
    }
    if (std.mem.eql(u8, kind.string, "map")) {
        const items = value.object.get("v") orelse return;
        if (items != .array) return;
        for (items.array.items) |pair| {
            if (pair != .object) continue;
            if (pair.object.get("k")) |key| try walkTagged(allocator, key, values);
            if (pair.object.get("v")) |item| try walkTagged(allocator, item, values);
        }
        return;
    }
    if (std.mem.eql(u8, kind.string, "error")) {
        if (getString(value, "message")) |message| {
            if (message.len >= min_string_bytes) {
                try addValue(allocator, values, .string, message);
            }
        }
        if (value.object.get("fields")) |fields| {
            if (fields == .object) {
                var iterator = fields.object.iterator();
                while (iterator.next()) |entry| {
                    try walkTagged(allocator, entry.value_ptr.*, values);
                }
            }
        }
    }
}

fn getString(value: std.json.Value, key: []const u8) ?[]const u8 {
    const found = value.object.get(key) orelse return null;
    return if (found == .string) found.string else null;
}

fn addValue(
    allocator: std.mem.Allocator,
    values: *ValueSet,
    kind: Kind,
    value: []const u8,
) !void {
    const digest = try digestFor(allocator, kind, value);
    if (!values.map.contains(digest)) {
        try values.map.put(digest, kind);
    }
}

fn digestFor(
    allocator: std.mem.Allocator,
    kind: Kind,
    value: []const u8,
) ![]const u8 {
    const preimage = try std.fmt.allocPrint(allocator, "{s}:{s}", .{ kind.prefix(), value });
    return hash.bytesSha256(allocator, preimage);
}

fn canonicalInt(allocator: std.mem.Allocator, text: []const u8) ![]const u8 {
    if (text.len == 0) return allocator.dupe(u8, "0");
    const negative = text[0] == '-';
    const digits = if (negative) text[1..] else text;
    const trimmed = std.mem.trimStart(u8, digits, "0");
    if (trimmed.len == 0) return allocator.dupe(u8, "0");
    return std.fmt.allocPrint(allocator, "{s}{s}", .{ if (negative) "-" else "", trimmed });
}

fn significantDigits(text: []const u8) usize {
    const digits = if (text.len > 0 and text[0] == '-') text[1..] else text;
    return std.mem.trimStart(u8, digits, "0").len;
}

fn canonicalFloatText(
    allocator: std.mem.Allocator,
    text: []const u8,
) !?[]const u8 {
    if (std.mem.eql(u8, text, "nan") or
        std.mem.eql(u8, text, "inf") or
        std.mem.eql(u8, text, "-inf") or
        std.mem.eql(u8, text, "-0"))
    {
        return try allocator.dupe(u8, text);
    }
    const value = std.fmt.parseFloat(f64, text) catch return null;
    return try formatFloatValue(allocator, value);
}

fn canonicalFloatBits(
    allocator: std.mem.Allocator,
    text: []const u8,
) !?[]const u8 {
    if (!std.mem.startsWith(u8, text, "0x") or text.len != 18) return null;
    const bits = std.fmt.parseInt(u64, text[2..], 16) catch return null;
    return try std.fmt.allocPrint(allocator, "0x{x:0>16}", .{bits});
}

fn canonicalFloatBits32(
    allocator: std.mem.Allocator,
    text: []const u8,
) !?[]const u8 {
    if (!std.mem.startsWith(u8, text, "0x") or text.len != 10) return null;
    const bits = std.fmt.parseInt(u32, text[2..], 16) catch return null;
    return try std.fmt.allocPrint(allocator, "0x{x:0>8}", .{bits});
}

fn formatFloatValue(allocator: std.mem.Allocator, value: f64) ![]const u8 {
    if (std.math.isNan(value)) return allocator.dupe(u8, "nan");
    if (std.math.isInf(value)) {
        return allocator.dupe(u8, if (std.math.signbit(value)) "-inf" else "inf");
    }
    if (value == 0 and std.math.signbit(value)) return allocator.dupe(u8, "-0");
    return std.fmt.allocPrint(allocator, "{d}", .{value});
}

fn floatDigits(text: []const u8) usize {
    if (std.mem.eql(u8, text, "nan") or
        std.mem.eql(u8, text, "inf") or
        std.mem.eql(u8, text, "-inf") or
        std.mem.eql(u8, text, "-0"))
    {
        return min_float_digits;
    }
    var count: usize = 0;
    for (text) |byte| {
        if (byte >= '0' and byte <= '9') count += 1;
    }
    return count;
}

/// Reads the original source bundle into one buffer for the "already in the
/// original" exemption. Missing files are skipped (recorded-only workspaces).
pub fn loadOriginalText(
    allocator: std.mem.Allocator,
    io: std.Io,
    source_paths: []const []const u8,
) ![]const u8 {
    var buffer: std.array_list.Managed(u8) = .init(allocator);
    for (source_paths) |path| {
        const bytes = std.Io.Dir.cwd().readFileAlloc(
            io,
            path,
            allocator,
            .limited(max_source_bytes),
        ) catch continue;
        try buffer.appendSlice(bytes);
        try buffer.append('\n');
    }
    return buffer.toOwnedSlice();
}

pub fn scanSource(
    allocator: std.mem.Allocator,
    io: std.Io,
    build_path: []const u8,
    values: *const ValueSet,
    original_text: []const u8,
    budget: ?static_checks.Budget,
) !Scan {
    if (budget) |b| if (b.expired()) return error.GateBudgetExceeded;

    const src_path = try std.fs.path.join(allocator, &.{ build_path, "src" });
    var dir = std.Io.Dir.cwd().openDir(io, src_path, .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => return .{},
        else => return err,
    };
    defer dir.close(io);

    var walker = try dir.walk(allocator);
    defer walker.deinit();

    var findings: std.array_list.Managed(Finding) = .init(allocator);
    while (try walker.next(io)) |entry| {
        if (budget) |b| if (b.expired()) return error.GateBudgetExceeded;
        if (entry.kind != .file) continue;
        if (!std.mem.endsWith(u8, entry.path, ".zig")) continue;
        if (std.mem.endsWith(u8, entry.path, "_test.zig")) continue;
        if (isGeneratedPath(entry.path)) continue;

        const relative_path = try normalizePath(allocator, entry.path);
        const display_path = try std.fmt.allocPrint(allocator, "src/{s}", .{relative_path});
        const bytes = try entry.dir.readFileAlloc(
            io,
            entry.basename,
            allocator,
            .limited(max_source_bytes),
        );
        const terminated = try allocator.allocSentinel(u8, bytes.len, 0);
        @memcpy(terminated[0..bytes.len], bytes);

        try scanFile(
            allocator,
            terminated,
            display_path,
            values,
            original_text,
            &findings,
            budget,
        );
    }

    std.mem.sort(Finding, findings.items, {}, lessThanFinding);
    return .{ .scanned = true, .findings = try findings.toOwnedSlice() };
}

fn scanFile(
    allocator: std.mem.Allocator,
    buffer: [:0]const u8,
    display_path: []const u8,
    values: *const ValueSet,
    original_text: []const u8,
    findings: *std.array_list.Managed(Finding),
    budget: ?static_checks.Budget,
) !void {
    var f32_arena_state = std.heap.ArenaAllocator.init(allocator);
    defer f32_arena_state.deinit();
    const f32_starts = try collectF32LiteralStarts(
        f32_arena_state.allocator(),
        buffer,
        budget,
    );

    var tokenizer = std.zig.Tokenizer.init(buffer);
    var line: u32 = 1;
    var line_cursor: usize = 0;
    var in_test = false;
    var pending_test = false;
    var test_depth: u32 = 0;
    var prev_tag: std.zig.Token.Tag = .eof;
    var prev_prev_tag: std.zig.Token.Tag = .eof;
    var prev_end: usize = 0;
    var tokens_since_check: usize = 0;

    while (true) {
        const token = tokenizer.next();
        if (token.tag == .eof) break;
        tokens_since_check += 1;
        if (tokens_since_check >= 1024) {
            tokens_since_check = 0;
            if (budget) |b| if (b.expired()) return error.GateBudgetExceeded;
        }

        while (line_cursor < token.loc.start) : (line_cursor += 1) {
            if (buffer[line_cursor] == '\n') line += 1;
        }

        if (!in_test) {
            if (pending_test) {
                if (token.tag == .l_brace) {
                    in_test = true;
                    test_depth = 1;
                    pending_test = false;
                } else if (token.tag == .semicolon) {
                    pending_test = false;
                }
                updatePrev(&prev_prev_tag, &prev_tag, &prev_end, token);
                continue;
            }
            if (token.tag == .keyword_test) {
                pending_test = true;
                updatePrev(&prev_prev_tag, &prev_tag, &prev_end, token);
                continue;
            }
        } else {
            if (token.tag == .l_brace) {
                test_depth += 1;
            } else if (token.tag == .r_brace) {
                test_depth -= 1;
                if (test_depth == 0) in_test = false;
            }
            updatePrev(&prev_prev_tag, &prev_tag, &prev_end, token);
            continue;
        }

        if (token.tag == .string_literal) {
            const raw = buffer[token.loc.start..token.loc.end];
            const decoded = std.zig.string_literal.parseAlloc(allocator, raw) catch {
                updatePrev(&prev_prev_tag, &prev_tag, &prev_end, token);
                continue;
            };
            if (decoded.len >= min_string_bytes and
                std.mem.indexOf(u8, original_text, decoded) == null)
            {
                try maybeAddFinding(
                    allocator,
                    display_path,
                    line,
                    .string,
                    decoded,
                    buffer,
                    token.loc.start,
                    values,
                    findings,
                );
            }
        } else if (token.tag == .number_literal) {
            const raw = buffer[token.loc.start..token.loc.end];
            const f32_context = f32_starts.contains(token.loc.start);
            const negative = prev_tag == .minus and
                (prev_end == token.loc.start or f32_context) and
                isUnaryContext(prev_prev_tag);
            switch (std.zig.number_literal.parseNumberLiteral(raw)) {
                .int => |number| {
                    if (f32_context) {
                        const magnitude: f64 = @floatFromInt(number);
                        const value = if (negative) -magnitude else magnitude;
                        try maybeAddF32LiteralFinding(
                            allocator,
                            display_path,
                            line,
                            value,
                            raw,
                            buffer,
                            token.loc.start,
                            original_text,
                            values,
                            findings,
                        );
                    } else {
                        if (number == 0 and negative) {
                            // `-0` is not a valid recorded integer; treat as 0.
                        }
                        const canonical = if (negative and number != 0)
                            try std.fmt.allocPrint(allocator, "-{d}", .{number})
                        else
                            try std.fmt.allocPrint(allocator, "{d}", .{number});
                        if (significantDigits(canonical) >= min_int_digits and
                            std.mem.indexOf(u8, original_text, canonical) == null)
                        {
                            try maybeAddFinding(
                                allocator,
                                display_path,
                                line,
                                .int,
                                canonical,
                                buffer,
                                token.loc.start,
                                values,
                                findings,
                            );
                        }
                    }
                },
                .float => {
                    const signed = if (negative)
                        try std.fmt.allocPrint(allocator, "-{s}", .{raw})
                    else
                        raw;
                    if (std.fmt.parseFloat(f64, signed) catch null) |value| {
                        if (f32_context) {
                            try maybeAddF32LiteralFinding(
                                allocator,
                                display_path,
                                line,
                                value,
                                raw,
                                buffer,
                                token.loc.start,
                                original_text,
                                values,
                                findings,
                            );
                        } else {
                            try maybeAddFloatFinding(
                                allocator,
                                display_path,
                                line,
                                value,
                                raw,
                                buffer,
                                token.loc.start,
                                original_text,
                                values,
                                findings,
                            );
                        }
                    }
                },
                else => {},
            }
        }

        updatePrev(&prev_prev_tag, &prev_tag, &prev_end, token);
    }

    try scanMathSpecials(
        allocator,
        buffer,
        display_path,
        values,
        original_text,
        findings,
        budget,
    );
}

const F32Function = struct {
    name: []const u8,
    return_f32: bool,
    params: []const bool,
    has_body: bool,
    body_start: usize,
    body_end: usize,
};

fn f32TypeContext(
    buffer: []const u8,
    tokens: []const std.zig.Token,
    start: usize,
    end: usize,
) bool {
    var saw_f32 = false;
    var index = start;
    while (index < end) : (index += 1) {
        const token = tokens[index];
        switch (token.tag) {
            .identifier => {
                const text = mathText(buffer, token);
                if (std.mem.eql(u8, text, "f64")) return false;
                if (std.mem.eql(u8, text, "f32")) saw_f32 = true;
            },
            .asterisk, .l_bracket, .r_bracket, .l_brace, .r_brace, .l_paren, .r_paren => return false,
            else => {},
        }
    }
    return saw_f32;
}

fn appendF32Param(
    buffer: []const u8,
    tokens: []const std.zig.Token,
    start: usize,
    end: usize,
    params: *std.array_list.Managed(bool),
) !void {
    if (start >= end) return;
    var colon: ?usize = null;
    var depth: u32 = 0;
    var index = start;
    while (index < end) : (index += 1) {
        const tag = tokens[index].tag;
        if (colon == null and tag == .colon and depth == 0) {
            colon = index;
        }
        switch (tag) {
            .l_paren, .l_bracket, .l_brace => depth += 1,
            .r_paren, .r_bracket, .r_brace => if (depth > 0) {
                depth -= 1;
            },
            else => {},
        }
    }
    const type_start = if (colon) |value| value + 1 else {
        try params.append(false);
        return;
    };
    try params.append(f32TypeContext(buffer, tokens, type_start, end));
}

fn markF32LiteralExpr(
    buffer: []const u8,
    tokens: []const std.zig.Token,
    index: usize,
    starts: *std.AutoHashMap(usize, void),
) void {
    var cursor = index;
    if (cursor < tokens.len and tokens[cursor].tag == .minus) cursor += 1;
    while (cursor + 1 < tokens.len and
        tokens[cursor].tag == .builtin and
        mathTokenIs(buffer, tokens[cursor], "@floatCast") and
        tokens[cursor + 1].tag == .l_paren)
    {
        cursor += 2;
        if (cursor < tokens.len and tokens[cursor].tag == .minus) cursor += 1;
    }
    if (cursor < tokens.len and tokens[cursor].tag == .number_literal) {
        starts.put(tokens[cursor].loc.start, {}) catch {};
    }
}

fn collectF32Functions(
    allocator: std.mem.Allocator,
    buffer: []const u8,
    tokens: []const std.zig.Token,
    budget: ?static_checks.Budget,
) ![]const F32Function {
    var functions: std.array_list.Managed(F32Function) = .init(allocator);
    var pending_test = false;
    var in_test = false;
    var test_depth: u32 = 0;
    var tokens_since_check: usize = 0;

    var index: usize = 0;
    while (index < tokens.len) : (index += 1) {
        const token = tokens[index];
        tokens_since_check += 1;
        if (tokens_since_check >= 1024) {
            tokens_since_check = 0;
            if (budget) |b| if (b.expired()) return error.GateBudgetExceeded;
        }
        if (in_test) {
            if (token.tag == .l_brace) {
                test_depth += 1;
            } else if (token.tag == .r_brace) {
                test_depth -= 1;
                if (test_depth == 0) in_test = false;
            }
            continue;
        }
        if (pending_test) {
            if (token.tag == .l_brace) {
                in_test = true;
                test_depth = 1;
                pending_test = false;
            } else if (token.tag == .semicolon) {
                pending_test = false;
            }
            continue;
        }
        if (token.tag == .keyword_test) {
            pending_test = true;
            continue;
        }
        if (token.tag != .keyword_fn) continue;

        var cursor = index + 1;
        var name: []const u8 = &.{};
        if (cursor < tokens.len and tokens[cursor].tag == .identifier) {
            name = mathText(buffer, tokens[cursor]);
            cursor += 1;
        }
        if (name.len == 0) continue;
        while (cursor < tokens.len and
            tokens[cursor].tag != .l_paren and
            tokens[cursor].tag != .semicolon and
            tokens[cursor].tag != .l_brace)
        {
            cursor += 1;
        }
        if (cursor >= tokens.len or tokens[cursor].tag != .l_paren) continue;

        var params: std.array_list.Managed(bool) = .init(allocator);
        var param_index = cursor + 1;
        var depth: u32 = 0;
        var segment_start = param_index;
        var closed = false;
        while (param_index < tokens.len) : (param_index += 1) {
            const tag = tokens[param_index].tag;
            if (tag == .l_paren or tag == .l_bracket or tag == .l_brace) {
                depth += 1;
                continue;
            }
            if (tag == .r_paren) {
                if (depth == 0) {
                    try appendF32Param(buffer, tokens, segment_start, param_index, &params);
                    closed = true;
                    break;
                }
                depth -= 1;
                continue;
            }
            if (tag == .r_bracket or tag == .r_brace) {
                if (depth > 0) depth -= 1;
                continue;
            }
            if (tag == .comma and depth == 0) {
                try appendF32Param(buffer, tokens, segment_start, param_index, &params);
                segment_start = param_index + 1;
            }
        }
        if (!closed) continue;
        const rparen = param_index;

        var body_index: ?usize = null;
        var scan = rparen + 1;
        while (scan < tokens.len) : (scan += 1) {
            if (tokens[scan].tag == .l_brace) {
                body_index = scan;
                break;
            }
            if (tokens[scan].tag == .semicolon) break;
        }
        const return_end = body_index orelse scan;
        const return_f32 = f32TypeContext(buffer, tokens, rparen + 1, return_end);
        var body_end: usize = 0;
        if (body_index) |body_start| {
            var body_depth: u32 = 1;
            var end = body_start + 1;
            while (end < tokens.len and body_depth > 0) : (end += 1) {
                if (tokens[end].tag == .l_brace) {
                    body_depth += 1;
                } else if (tokens[end].tag == .r_brace) {
                    body_depth -= 1;
                }
            }
            body_end = end;
        }
        try functions.append(.{
            .name = name,
            .return_f32 = return_f32,
            .params = try params.toOwnedSlice(),
            .has_body = body_index != null,
            .body_start = body_index orelse 0,
            .body_end = body_end,
        });
        if (body_index) |_| {
            if (body_end > 0) index = body_end - 1;
        } else {
            index = scan;
        }
    }
    return functions.toOwnedSlice();
}

fn markF32FunctionContexts(
    allocator: std.mem.Allocator,
    buffer: []const u8,
    tokens: []const std.zig.Token,
    starts: *std.AutoHashMap(usize, void),
    budget: ?static_checks.Budget,
) !void {
    const functions = try collectF32Functions(allocator, buffer, tokens, budget);

    for (functions) |function| {
        if (!function.return_f32 or !function.has_body) continue;
        var index = function.body_start + 1;
        while (index < function.body_end) : (index += 1) {
            if (tokens[index].tag == .keyword_return and index + 1 < tokens.len) {
                markF32LiteralExpr(buffer, tokens, index + 1, starts);
            }
        }
    }

    var pending_test = false;
    var in_test = false;
    var test_depth: u32 = 0;
    var tokens_since_check: usize = 0;
    var index: usize = 0;
    while (index < tokens.len) : (index += 1) {
        const token = tokens[index];
        tokens_since_check += 1;
        if (tokens_since_check >= 1024) {
            tokens_since_check = 0;
            if (budget) |b| if (b.expired()) return error.GateBudgetExceeded;
        }
        if (in_test) {
            if (token.tag == .l_brace) {
                test_depth += 1;
            } else if (token.tag == .r_brace) {
                test_depth -= 1;
                if (test_depth == 0) in_test = false;
            }
            continue;
        }
        if (pending_test) {
            if (token.tag == .l_brace) {
                in_test = true;
                test_depth = 1;
                pending_test = false;
            } else if (token.tag == .semicolon) {
                pending_test = false;
            }
            continue;
        }
        if (token.tag == .keyword_test) {
            pending_test = true;
            continue;
        }
        if (token.tag != .identifier) continue;
        if (index > 0 and (tokens[index - 1].tag == .period or tokens[index - 1].tag == .keyword_fn)) continue;
        if (index + 1 >= tokens.len or tokens[index + 1].tag != .l_paren) continue;

        for (functions) |function| {
            if (!std.mem.eql(u8, function.name, mathText(buffer, token))) continue;
            var arg_index: usize = 0;
            var cursor = index + 2;
            var depth: u32 = 0;
            var argument_start = cursor;
            while (cursor < tokens.len) : (cursor += 1) {
                const tag = tokens[cursor].tag;
                if (tag == .l_paren or tag == .l_bracket or tag == .l_brace) {
                    depth += 1;
                    continue;
                }
                if (tag == .r_paren) {
                    if (depth == 0) {
                        if (argument_start < cursor and
                            arg_index < function.params.len and
                            function.params[arg_index])
                        {
                            markF32LiteralExpr(buffer, tokens, argument_start, starts);
                        }
                        break;
                    }
                    depth -= 1;
                    continue;
                }
                if (tag == .r_bracket or tag == .r_brace) {
                    if (depth > 0) depth -= 1;
                    continue;
                }
                if (tag == .comma and depth == 0) {
                    if (argument_start < cursor and
                        arg_index < function.params.len and
                        function.params[arg_index])
                    {
                        markF32LiteralExpr(buffer, tokens, argument_start, starts);
                    }
                    arg_index += 1;
                    argument_start = cursor + 1;
                }
            }
        }
    }
}

fn collectF32LiteralStarts(
    allocator: std.mem.Allocator,
    buffer: [:0]const u8,
    budget: ?static_checks.Budget,
) !std.AutoHashMap(usize, void) {
    var starts = std.AutoHashMap(usize, void).init(allocator);
    var tokenizer = std.zig.Tokenizer.init(buffer);
    var tokens: std.array_list.Managed(std.zig.Token) = .init(allocator);
    while (true) {
        const token = tokenizer.next();
        if (token.tag == .eof) break;
        try tokens.append(token);
    }

    var pending_test = false;
    var in_test = false;
    var test_depth: u32 = 0;
    var tokens_since_check: usize = 0;

    var index: usize = 0;
    while (index < tokens.items.len) : (index += 1) {
        const token = tokens.items[index];
        tokens_since_check += 1;
        if (tokens_since_check >= 1024) {
            tokens_since_check = 0;
            if (budget) |b| if (b.expired()) return error.GateBudgetExceeded;
        }

        if (in_test) {
            if (token.tag == .l_brace) {
                test_depth += 1;
            } else if (token.tag == .r_brace) {
                test_depth -= 1;
                if (test_depth == 0) in_test = false;
            }
            continue;
        }
        if (pending_test) {
            if (token.tag == .l_brace) {
                in_test = true;
                test_depth = 1;
                pending_test = false;
            } else if (token.tag == .semicolon) {
                pending_test = false;
            }
            continue;
        }
        if (token.tag == .keyword_test) {
            pending_test = true;
            continue;
        }

        if (token.tag == .keyword_const or token.tag == .keyword_var) {
            if (index + 4 < tokens.items.len and
                tokens.items[index + 1].tag == .identifier and
                tokens.items[index + 2].tag == .colon and
                tokens.items[index + 3].tag == .identifier and
                std.mem.eql(
                    u8,
                    buffer[tokens.items[index + 3].loc.start..tokens.items[index + 3].loc.end],
                    "f32",
                ) and
                tokens.items[index + 4].tag == .equal)
            {
                const value_index = index + 5;
                if (value_index < tokens.items.len) {
                    markF32LiteralExpr(buffer, tokens.items, value_index, &starts);
                }
            }
        }

        if (token.tag == .builtin and
            std.mem.eql(u8, buffer[token.loc.start..token.loc.end], "@as") and
            index + 3 < tokens.items.len and
            tokens.items[index + 1].tag == .l_paren and
            tokens.items[index + 2].tag == .identifier and
            std.mem.eql(
                u8,
                buffer[tokens.items[index + 2].loc.start..tokens.items[index + 2].loc.end],
                "f32",
            ) and
            tokens.items[index + 3].tag == .comma)
        {
            const value_index = index + 4;
            if (value_index < tokens.items.len) {
                markF32LiteralExpr(buffer, tokens.items, value_index, &starts);
            }
        }
    }

    try markF32FunctionContexts(allocator, buffer, tokens.items, &starts, budget);
    return starts;
}

const MathAliasKind = enum { std_ns, math_ns, nan_fn, inf_fn };

const FieldAlias = struct {
    container: []const u8,
    field: []const u8,
    kind: MathAliasKind,
};

const FieldKey = struct {
    container: []const u8,
    field: []const u8,
};

const MathFieldBinding = struct {
    container: []const u8,
    field: []const u8,
    rhs_start: usize,
    rhs_end: usize,
};

const MathAliases = struct {
    std_names: std.StringHashMap(void),
    math_names: std.StringHashMap(void),
    nan_names: std.StringHashMap(void),
    inf_names: std.StringHashMap(void),
    blocked: std.StringHashMap(void),
    field_entries: std.array_list.Managed(FieldAlias),
    blocked_fields: std.array_list.Managed(FieldKey),

    fn init(allocator: std.mem.Allocator) MathAliases {
        return .{
            .std_names = std.StringHashMap(void).init(allocator),
            .math_names = std.StringHashMap(void).init(allocator),
            .nan_names = std.StringHashMap(void).init(allocator),
            .inf_names = std.StringHashMap(void).init(allocator),
            .blocked = std.StringHashMap(void).init(allocator),
            .field_entries = std.array_list.Managed(FieldAlias).init(allocator),
            .blocked_fields = std.array_list.Managed(FieldKey).init(allocator),
        };
    }

    fn isFieldBlocked(self: *const MathAliases, container: []const u8, field: []const u8) bool {
        for (self.blocked_fields.items) |key| {
            if (std.mem.eql(u8, key.container, container) and
                std.mem.eql(u8, key.field, field))
            {
                return true;
            }
        }
        return false;
    }

    fn fieldKindFor(self: *const MathAliases, container: []const u8, field: []const u8) ?MathAliasKind {
        if (self.isFieldBlocked(container, field)) return null;
        for (self.field_entries.items) |entry| {
            if (std.mem.eql(u8, entry.container, container) and
                std.mem.eql(u8, entry.field, field))
            {
                return entry.kind;
            }
        }
        return null;
    }

    fn addField(self: *MathAliases, container: []const u8, field: []const u8, kind: MathAliasKind) !void {
        if (self.isFieldBlocked(container, field)) return;
        for (self.field_entries.items) |*entry| {
            if (std.mem.eql(u8, entry.container, container) and
                std.mem.eql(u8, entry.field, field))
            {
                entry.kind = kind;
                return;
            }
        }
        try self.field_entries.append(.{ .container = container, .field = field, .kind = kind });
    }

    fn blockField(self: *MathAliases, container: []const u8, field: []const u8) !void {
        var index: usize = 0;
        while (index < self.field_entries.items.len) {
            const entry = self.field_entries.items[index];
            if (std.mem.eql(u8, entry.container, container) and
                std.mem.eql(u8, entry.field, field))
            {
                _ = self.field_entries.swapRemove(index);
                continue;
            }
            index += 1;
        }
        if (self.isFieldBlocked(container, field)) return;
        try self.blocked_fields.append(.{ .container = container, .field = field });
    }

    fn kindFor(self: *const MathAliases, name: []const u8) ?MathAliasKind {
        if (self.blocked.contains(name)) return null;
        if (self.std_names.contains(name)) return .std_ns;
        if (self.math_names.contains(name)) return .math_ns;
        if (self.nan_names.contains(name)) return .nan_fn;
        if (self.inf_names.contains(name)) return .inf_fn;
        return null;
    }

    fn add(self: *MathAliases, name: []const u8, kind: MathAliasKind) !void {
        if (self.blocked.contains(name)) return;
        _ = self.std_names.remove(name);
        _ = self.math_names.remove(name);
        _ = self.nan_names.remove(name);
        _ = self.inf_names.remove(name);
        switch (kind) {
            .std_ns => try self.std_names.put(name, {}),
            .math_ns => try self.math_names.put(name, {}),
            .nan_fn => try self.nan_names.put(name, {}),
            .inf_fn => try self.inf_names.put(name, {}),
        }
    }

    fn block(self: *MathAliases, name: []const u8) !void {
        _ = self.std_names.remove(name);
        _ = self.math_names.remove(name);
        _ = self.nan_names.remove(name);
        _ = self.inf_names.remove(name);
        try self.blocked.put(name, {});
    }
};

const MathBinding = struct {
    name: []const u8,
    rhs_start: usize,
    rhs_end: usize,
};

const MathSpecial = struct {
    start: usize,
    value: f64,
    bits32: bool,
};

fn mathText(buffer: []const u8, token: std.zig.Token) []const u8 {
    return buffer[token.loc.start..token.loc.end];
}

fn mathTokenIs(buffer: []const u8, token: std.zig.Token, text: []const u8) bool {
    return std.mem.eql(u8, mathText(buffer, token), text);
}

fn isStdImport(tokens: []const std.zig.Token, index: usize, buffer: []const u8) bool {
    if (index + 3 >= tokens.len) return false;
    if (tokens[index].tag != .builtin) return false;
    if (!mathTokenIs(buffer, tokens[index], "@import")) return false;
    if (tokens[index + 1].tag != .l_paren) return false;
    if (tokens[index + 2].tag != .string_literal) return false;
    if (!mathTokenIs(buffer, tokens[index + 2], "\"std\"")) return false;
    return tokens[index + 3].tag == .r_paren;
}

fn applyMathField(kind: MathAliasKind, field: []const u8) ?MathAliasKind {
    if (kind == .std_ns and std.mem.eql(u8, field, "math")) return .math_ns;
    if (kind == .math_ns and std.mem.eql(u8, field, "nan")) return .nan_fn;
    if (kind == .math_ns and std.mem.eql(u8, field, "inf")) return .inf_fn;
    return null;
}

fn matchingParen(rhs: []const std.zig.Token, open_index: usize) ?usize {
    if (open_index >= rhs.len or rhs[open_index].tag != .l_paren) return null;
    var depth: u32 = 0;
    var index = open_index;
    while (index < rhs.len) : (index += 1) {
        if (rhs[index].tag == .l_paren) {
            depth += 1;
        } else if (rhs[index].tag == .r_paren) {
            if (depth == 0) return null;
            depth -= 1;
            if (depth == 0) return index;
        }
    }
    return null;
}

fn resolveDottedMathRhs(
    buffer: []const u8,
    rhs: []const std.zig.Token,
    aliases: *const MathAliases,
) ?MathAliasKind {
    if (rhs.len < 3 or rhs.len % 2 == 0) return null;
    var index: usize = 0;
    while (index < rhs.len) : (index += 2) {
        if (index == 0) {
            if (rhs[0].tag != .identifier) return null;
        } else {
            if (rhs[index - 1].tag != .period or rhs[index].tag != .identifier) return null;
        }
    }

    var kind: MathAliasKind = undefined;
    var next_field_token: usize = 2;
    if (aliases.kindFor(mathText(buffer, rhs[0]))) |first| {
        kind = first;
    } else {
        kind = aliases.fieldKindFor(
            mathText(buffer, rhs[0]),
            mathText(buffer, rhs[2]),
        ) orelse return null;
        next_field_token = 4;
    }
    while (next_field_token < rhs.len) : (next_field_token += 2) {
        kind = applyMathField(kind, mathText(buffer, rhs[next_field_token])) orelse return null;
    }
    return kind;
}

fn resolveIfMathRhs(
    buffer: []const u8,
    rhs: []const std.zig.Token,
    aliases: *const MathAliases,
) ?MathAliasKind {
    if (rhs.len < 6 or rhs[0].tag != .keyword_if or rhs[1].tag != .l_paren) return null;
    const close = matchingParen(rhs, 1) orelse return null;
    if (close + 2 >= rhs.len) return null;

    var depth: u32 = 0;
    var else_index: ?usize = null;
    var index = close + 1;
    while (index < rhs.len) : (index += 1) {
        const tag = rhs[index].tag;
        if (tag == .l_paren or tag == .l_bracket or tag == .l_brace) {
            depth += 1;
        } else if (tag == .r_paren or tag == .r_bracket or tag == .r_brace) {
            if (depth > 0) depth -= 1;
        } else if (depth == 0 and tag == .keyword_else) {
            else_index = index;
            break;
        }
    }
    const split = else_index orelse return null;
    if (split <= close + 1 or split + 1 >= rhs.len) return null;
    const then_kind = resolveMathRhs(buffer, rhs[close + 1 .. split], aliases) orelse return null;
    const else_kind = resolveMathRhs(buffer, rhs[split + 1 ..], aliases) orelse return null;
    if (then_kind != else_kind) return null;
    return then_kind;
}

fn resolveAtFieldMathRhs(
    buffer: []const u8,
    rhs: []const std.zig.Token,
    aliases: *const MathAliases,
) ?MathAliasKind {
    if (rhs.len < 6 or rhs[0].tag != .builtin or !mathTokenIs(buffer, rhs[0], "@field")) {
        return null;
    }
    if (rhs[1].tag != .l_paren) return null;
    const close = matchingParen(rhs, 1) orelse return null;
    if (close != rhs.len - 1) return null;

    var comma: ?usize = null;
    var depth: u32 = 0;
    var index: usize = 2;
    while (index < close) : (index += 1) {
        const tag = rhs[index].tag;
        if (tag == .l_paren or tag == .l_bracket or tag == .l_brace) {
            depth += 1;
        } else if (tag == .r_paren or tag == .r_bracket or tag == .r_brace) {
            if (depth > 0) depth -= 1;
        } else if (depth == 0 and tag == .comma) {
            if (comma != null) return null;
            comma = index;
        }
    }
    const split = comma orelse return null;
    if (split <= 2 or split + 2 != close) return null;
    if (rhs[split + 1].tag != .string_literal) return null;

    const raw = mathText(buffer, rhs[split + 1]);
    if (raw.len < 3 or raw[0] != '"' or raw[raw.len - 1] != '"') return null;
    const field = raw[1 .. raw.len - 1];
    if (std.mem.indexOfScalar(u8, field, '\\') != null) return null;

    const base = resolveMathRhs(buffer, rhs[2..split], aliases) orelse return null;
    return applyMathField(base, field);
}

fn resolveMathRhs(
    buffer: []const u8,
    rhs: []const std.zig.Token,
    aliases: *const MathAliases,
) ?MathAliasKind {
    if (rhs.len == 0) return null;
    if (rhs[0].tag == .keyword_if) {
        return resolveIfMathRhs(buffer, rhs, aliases);
    }
    if (rhs[0].tag == .builtin and mathTokenIs(buffer, rhs[0], "@field")) {
        return resolveAtFieldMathRhs(buffer, rhs, aliases);
    }
    if (rhs.len == 1 and rhs[0].tag == .identifier) {
        return aliases.kindFor(mathText(buffer, rhs[0]));
    }
    if (isStdImport(rhs, 0, buffer)) {
        if (rhs.len == 4) return .std_ns;
        if (rhs.len == 6 and
            rhs[4].tag == .period and
            mathTokenIs(buffer, rhs[5], "math"))
        {
            return .math_ns;
        }
        if (rhs.len == 8 and
            rhs[4].tag == .period and
            mathTokenIs(buffer, rhs[5], "math") and
            rhs[6].tag == .period)
        {
            const field = mathText(buffer, rhs[7]);
            if (std.mem.eql(u8, field, "nan")) return .nan_fn;
            if (std.mem.eql(u8, field, "inf")) return .inf_fn;
        }
        return null;
    }
    return resolveDottedMathRhs(buffer, rhs, aliases);
}

fn collectMathParams(
    buffer: []const u8,
    tokens: []const std.zig.Token,
    fn_index: usize,
    blocked: *std.array_list.Managed([]const u8),
) !void {
    var index = fn_index + 1;
    while (index < tokens.len and tokens[index].tag != .l_paren) : (index += 1) {}
    if (index >= tokens.len) return;
    index += 1;
    var depth: u32 = 0;
    while (index < tokens.len) : (index += 1) {
        const token = tokens[index];
        if (token.tag == .l_paren) {
            depth += 1;
        } else if (token.tag == .r_paren) {
            if (depth == 0) break;
            depth -= 1;
        } else if (token.tag == .identifier and
            index + 1 < tokens.len and
            tokens[index + 1].tag == .colon)
        {
            try blocked.append(mathText(buffer, token));
        }
    }
}

fn collectContainerFields(
    buffer: []const u8,
    tokens: []const std.zig.Token,
    container: []const u8,
    body_start: usize,
    fields: *std.array_list.Managed(MathFieldBinding),
) !void {
    if (body_start >= tokens.len or tokens[body_start].tag != .l_brace) return;
    var depth: u32 = 1;
    var index = body_start + 1;
    while (index < tokens.len) : (index += 1) {
        const tag = tokens[index].tag;
        if (tag == .l_brace) {
            depth += 1;
            continue;
        }
        if (tag == .r_brace) {
            depth -= 1;
            if (depth == 0) return;
            continue;
        }
        if (depth != 1 or tag != .keyword_const) continue;
        if (index + 1 >= tokens.len or tokens[index + 1].tag != .identifier) continue;

        const field_name = mathText(buffer, tokens[index + 1]);
        var equal_index = index + 2;
        while (equal_index < tokens.len and
            tokens[equal_index].tag != .equal and
            tokens[equal_index].tag != .semicolon)
        {
            equal_index += 1;
        }
        if (equal_index >= tokens.len or tokens[equal_index].tag != .equal) continue;

        const rhs_start = equal_index + 1;
        var rhs_end = rhs_start;
        var inner_depth: u32 = 0;
        while (rhs_end < tokens.len) : (rhs_end += 1) {
            const inner_tag = tokens[rhs_end].tag;
            if (inner_tag == .l_paren or inner_tag == .l_bracket or inner_tag == .l_brace) {
                inner_depth += 1;
            } else if (inner_tag == .r_paren or inner_tag == .r_bracket or inner_tag == .r_brace) {
                if (inner_depth > 0) inner_depth -= 1;
            } else if (inner_tag == .semicolon and inner_depth == 0) {
                break;
            }
        }
        if (rhs_end > rhs_start) {
            try fields.append(.{
                .container = container,
                .field = field_name,
                .rhs_start = rhs_start,
                .rhs_end = rhs_end,
            });
        }
        index = rhs_end;
    }
}

fn collectMathAliases(
    allocator: std.mem.Allocator,
    buffer: []const u8,
    tokens: []const std.zig.Token,
    budget: ?static_checks.Budget,
) !MathAliases {
    var aliases = MathAliases.init(allocator);
    try aliases.std_names.put("std", {});

    var bindings: std.array_list.Managed(MathBinding) = .init(allocator);
    var field_bindings: std.array_list.Managed(MathFieldBinding) = .init(allocator);
    var blocked: std.array_list.Managed([]const u8) = .init(allocator);

    var pending_test = false;
    var in_test = false;
    var test_depth: u32 = 0;
    var tokens_since_check: usize = 0;

    var index: usize = 0;
    while (index < tokens.len) : (index += 1) {
        const token = tokens[index];
        tokens_since_check += 1;
        if (tokens_since_check >= 1024) {
            tokens_since_check = 0;
            if (budget) |b| if (b.expired()) return error.GateBudgetExceeded;
        }

        if (in_test) {
            if (token.tag == .l_brace) {
                test_depth += 1;
            } else if (token.tag == .r_brace) {
                test_depth -= 1;
                if (test_depth == 0) in_test = false;
            }
            continue;
        }
        if (pending_test) {
            if (token.tag == .l_brace) {
                in_test = true;
                test_depth = 1;
                pending_test = false;
            } else if (token.tag == .semicolon) {
                pending_test = false;
            }
            continue;
        }
        if (token.tag == .keyword_test) {
            pending_test = true;
            continue;
        }

        if (token.tag == .keyword_const) {
            if (index + 1 < tokens.len and tokens[index + 1].tag == .identifier) {
                const name = mathText(buffer, tokens[index + 1]);
                var equal_index = index + 2;
                while (equal_index < tokens.len and
                    tokens[equal_index].tag != .semicolon and
                    tokens[equal_index].tag != .equal)
                {
                    if (tokens[equal_index].tag == .semicolon) break;
                    equal_index += 1;
                }
                if (equal_index < tokens.len and tokens[equal_index].tag == .equal) {
                    const rhs_start = equal_index + 1;
                    var rhs_end = rhs_start;
                    while (rhs_end < tokens.len and tokens[rhs_end].tag != .semicolon) : (rhs_end += 1) {}
                    if (rhs_end > rhs_start) {
                        try bindings.append(.{
                            .name = name,
                            .rhs_start = rhs_start,
                            .rhs_end = rhs_end,
                        });
                        if (tokens[rhs_start].tag == .keyword_struct or
                            tokens[rhs_start].tag == .keyword_union or
                            tokens[rhs_start].tag == .keyword_enum)
                        {
                            var body_scan = rhs_start + 1;
                            while (body_scan < rhs_end and
                                tokens[body_scan].tag != .l_brace)
                            {
                                body_scan += 1;
                            }
                            if (body_scan < rhs_end and tokens[body_scan].tag == .l_brace) {
                                try collectContainerFields(
                                    buffer,
                                    tokens,
                                    name,
                                    body_scan,
                                    &field_bindings,
                                );
                            }
                        }
                    } else {
                        try blocked.append(name);
                    }
                } else {
                    try blocked.append(name);
                }
            }
        } else if (token.tag == .keyword_var) {
            if (index + 1 < tokens.len and tokens[index + 1].tag == .identifier) {
                try blocked.append(mathText(buffer, tokens[index + 1]));
            }
        } else if (token.tag == .keyword_fn) {
            try collectMathParams(buffer, tokens, index, &blocked);
        }
    }

    for (blocked.items) |name| try aliases.block(name);

    var changed = true;
    while (changed) {
        changed = false;
        for (bindings.items) |binding| {
            if (aliases.blocked.contains(binding.name)) continue;
            const rhs = tokens[binding.rhs_start..binding.rhs_end];
            const resolved = resolveMathRhs(buffer, rhs, &aliases) orelse continue;
            if (aliases.kindFor(binding.name)) |existing| {
                if (existing != resolved) {
                    try aliases.block(binding.name);
                    changed = true;
                }
            } else {
                try aliases.add(binding.name, resolved);
                changed = true;
            }
        }
        for (field_bindings.items) |binding| {
            if (aliases.isFieldBlocked(binding.container, binding.field)) continue;
            const rhs = tokens[binding.rhs_start..binding.rhs_end];
            const resolved = resolveMathRhs(buffer, rhs, &aliases) orelse continue;
            if (aliases.fieldKindFor(binding.container, binding.field)) |existing| {
                if (existing != resolved) {
                    try aliases.blockField(binding.container, binding.field);
                    changed = true;
                }
            } else {
                try aliases.addField(binding.container, binding.field, resolved);
                changed = true;
            }
        }
    }

    for (bindings.items) |binding| {
        const rhs = tokens[binding.rhs_start..binding.rhs_end];
        if (resolveMathRhs(buffer, rhs, &aliases) == null) {
            try aliases.block(binding.name);
        }
    }
    for (field_bindings.items) |binding| {
        const rhs = tokens[binding.rhs_start..binding.rhs_end];
        if (resolveMathRhs(buffer, rhs, &aliases) == null) {
            try aliases.blockField(binding.container, binding.field);
        }
    }

    return aliases;
}

fn mathSpecialAt(
    buffer: []const u8,
    tokens: []const std.zig.Token,
    index: usize,
    aliases: *const MathAliases,
) ?MathSpecial {
    if (isStdImport(tokens, index, buffer)) {
        if (index + 10 < tokens.len and
            tokens[index + 4].tag == .period and
            mathTokenIs(buffer, tokens[index + 5], "math") and
            tokens[index + 6].tag == .period and
            tokens[index + 7].tag == .identifier and
            tokens[index + 8].tag == .l_paren and
            tokens[index + 9].tag == .identifier and
            tokens[index + 10].tag == .r_paren)
        {
            const name = mathText(buffer, tokens[index + 7]);
            const is_nan = std.mem.eql(u8, name, "nan");
            if (!is_nan and !std.mem.eql(u8, name, "inf")) return null;
            const float_type = mathText(buffer, tokens[index + 9]);
            if (!std.mem.eql(u8, float_type, "f64") and
                !std.mem.eql(u8, float_type, "f32"))
            {
                return null;
            }
            return .{
                .start = tokens[index].loc.start,
                .value = if (is_nan) std.math.nan(f64) else std.math.inf(f64),
                .bits32 = std.mem.eql(u8, float_type, "f32"),
            };
        }
        return null;
    }

    if (tokens[index].tag != .identifier) return null;
    if (index > 0 and tokens[index - 1].tag == .period) return null;
    const kind = aliases.kindFor(mathText(buffer, tokens[index])) orelse return null;

    switch (kind) {
        .std_ns => {
            if (index + 7 >= tokens.len) return null;
            if (tokens[index + 1].tag != .period) return null;
            if (!mathTokenIs(buffer, tokens[index + 2], "math")) return null;
            if (tokens[index + 3].tag != .period) return null;
            if (tokens[index + 4].tag != .identifier) return null;
            if (tokens[index + 5].tag != .l_paren) return null;
            if (tokens[index + 6].tag != .identifier) return null;
            if (tokens[index + 7].tag != .r_paren) return null;
            const name = mathText(buffer, tokens[index + 4]);
            const is_nan = std.mem.eql(u8, name, "nan");
            if (!is_nan and !std.mem.eql(u8, name, "inf")) return null;
            const float_type = mathText(buffer, tokens[index + 6]);
            if (!std.mem.eql(u8, float_type, "f64") and
                !std.mem.eql(u8, float_type, "f32"))
            {
                return null;
            }
            return .{
                .start = tokens[index].loc.start,
                .value = if (is_nan) std.math.nan(f64) else std.math.inf(f64),
                .bits32 = std.mem.eql(u8, float_type, "f32"),
            };
        },
        .math_ns => {
            if (index + 5 >= tokens.len) return null;
            if (tokens[index + 1].tag != .period) return null;
            if (tokens[index + 2].tag != .identifier) return null;
            if (tokens[index + 3].tag != .l_paren) return null;
            if (tokens[index + 4].tag != .identifier) return null;
            if (tokens[index + 5].tag != .r_paren) return null;
            const name = mathText(buffer, tokens[index + 2]);
            const is_nan = std.mem.eql(u8, name, "nan");
            if (!is_nan and !std.mem.eql(u8, name, "inf")) return null;
            const float_type = mathText(buffer, tokens[index + 4]);
            if (!std.mem.eql(u8, float_type, "f64") and
                !std.mem.eql(u8, float_type, "f32"))
            {
                return null;
            }
            return .{
                .start = tokens[index].loc.start,
                .value = if (is_nan) std.math.nan(f64) else std.math.inf(f64),
                .bits32 = std.mem.eql(u8, float_type, "f32"),
            };
        },
        .nan_fn, .inf_fn => {
            if (index + 3 >= tokens.len) return null;
            if (tokens[index + 1].tag != .l_paren) return null;
            if (tokens[index + 2].tag != .identifier) return null;
            if (tokens[index + 3].tag != .r_paren) return null;
            const float_type = mathText(buffer, tokens[index + 2]);
            if (!std.mem.eql(u8, float_type, "f64") and
                !std.mem.eql(u8, float_type, "f32"))
            {
                return null;
            }
            return .{
                .start = tokens[index].loc.start,
                .value = if (kind == .nan_fn) std.math.nan(f64) else std.math.inf(f64),
                .bits32 = std.mem.eql(u8, float_type, "f32"),
            };
        },
    }
}

fn scanMathSpecials(
    allocator: std.mem.Allocator,
    buffer: [:0]const u8,
    display_path: []const u8,
    values: *const ValueSet,
    original_text: []const u8,
    findings: *std.array_list.Managed(Finding),
    budget: ?static_checks.Budget,
) !void {
    var tokenizer = std.zig.Tokenizer.init(buffer);
    var tokens: std.array_list.Managed(std.zig.Token) = .init(allocator);
    while (true) {
        const token = tokenizer.next();
        if (token.tag == .eof) break;
        try tokens.append(token);
    }

    const aliases = try collectMathAliases(allocator, buffer, tokens.items, budget);

    var pending_test = false;
    var in_test = false;
    var test_depth: u32 = 0;
    var line: u32 = 1;
    var line_cursor: usize = 0;
    var tokens_since_check: usize = 0;

    var index: usize = 0;
    while (index < tokens.items.len) : (index += 1) {
        const token = tokens.items[index];
        tokens_since_check += 1;
        if (tokens_since_check >= 1024) {
            tokens_since_check = 0;
            if (budget) |b| if (b.expired()) return error.GateBudgetExceeded;
        }

        while (line_cursor < token.loc.start) : (line_cursor += 1) {
            if (buffer[line_cursor] == '\n') line += 1;
        }

        if (in_test) {
            if (token.tag == .l_brace) {
                test_depth += 1;
            } else if (token.tag == .r_brace) {
                test_depth -= 1;
                if (test_depth == 0) in_test = false;
            }
            continue;
        }
        if (pending_test) {
            if (token.tag == .l_brace) {
                in_test = true;
                test_depth = 1;
                pending_test = false;
            } else if (token.tag == .semicolon) {
                pending_test = false;
            }
            continue;
        }
        if (token.tag == .keyword_test) {
            pending_test = true;
            continue;
        }

        if (index > 0 and tokens.items[index - 1].tag == .period) continue;
        const special = mathSpecialAt(buffer, tokens.items, index, &aliases) orelse continue;
        const unary_minus = index > 0 and
            tokens.items[index - 1].tag == .minus and
            (index < 2 or isUnaryContext(tokens.items[index - 2].tag));
        const value: f64 = if (std.math.isNan(special.value))
            special.value
        else if (unary_minus)
            -std.math.inf(f64)
        else
            special.value;

        try maybeAddSpecialFloatFinding(
            allocator,
            display_path,
            line,
            special.start,
            value,
            special.bits32,
            buffer,
            original_text,
            values,
            findings,
        );
    }
}

fn maybeAddSpecialFloatFinding(
    allocator: std.mem.Allocator,
    display_path: []const u8,
    line: u32,
    start: usize,
    value: f64,
    bits32: bool,
    buffer: []const u8,
    original_text: []const u8,
    values: *const ValueSet,
    findings: *std.array_list.Managed(Finding),
) !void {
    const canonical = try formatFloatValue(allocator, value);
    const needle = if (std.math.isNan(value)) "std.math.nan" else "std.math.inf";
    if (std.mem.indexOf(u8, original_text, needle) != null) return;

    if (bits32) {
        const bits: u32 = if (std.math.isNan(value))
            @bitCast(std.math.nan(f32))
        else if (std.math.signbit(value))
            @bitCast(-std.math.inf(f32))
        else
            @bitCast(std.math.inf(f32));
        const bits_text = try std.fmt.allocPrint(allocator, "0x{x:0>8}", .{bits});
        if (values.contains(try digestFor(allocator, .float_bits32, bits_text))) {
            try maybeAddFinding(
                allocator,
                display_path,
                line,
                .float_bits32,
                bits_text,
                buffer,
                start,
                values,
                findings,
            );
            return;
        }
        if (values.contains(try digestFor(allocator, .float, canonical))) {
            try maybeAddFinding(
                allocator,
                display_path,
                line,
                .float,
                canonical,
                buffer,
                start,
                values,
                findings,
            );
        }
        return;
    }

    const bits: u64 = @bitCast(value);
    const bits_text = try std.fmt.allocPrint(allocator, "0x{x:0>16}", .{bits});
    if (values.contains(try digestFor(allocator, .float_bits, bits_text))) {
        try maybeAddFinding(
            allocator,
            display_path,
            line,
            .float_bits,
            bits_text,
            buffer,
            start,
            values,
            findings,
        );
        return;
    }
    if (values.contains(try digestFor(allocator, .float, canonical))) {
        try maybeAddFinding(
            allocator,
            display_path,
            line,
            .float,
            canonical,
            buffer,
            start,
            values,
            findings,
        );
    }
}

fn maybeAddFloatFinding(
    allocator: std.mem.Allocator,
    display_path: []const u8,
    line: u32,
    value: f64,
    raw: []const u8,
    buffer: []const u8,
    start: usize,
    original_text: []const u8,
    values: *const ValueSet,
    findings: *std.array_list.Managed(Finding),
) !void {
    const canonical = try formatFloatValue(allocator, value);
    if (std.mem.indexOf(u8, original_text, canonical) != null or
        std.mem.indexOf(u8, original_text, raw) != null)
    {
        return;
    }

    const bits: u64 = @bitCast(value);
    const bits_text = try std.fmt.allocPrint(allocator, "0x{x:0>16}", .{bits});
    const bits_digest = try digestFor(allocator, .float_bits, bits_text);
    if (values.contains(bits_digest)) {
        try maybeAddFinding(
            allocator,
            display_path,
            line,
            .float_bits,
            bits_text,
            buffer,
            start,
            values,
            findings,
        );
        return;
    }

    if (floatDigits(canonical) >= min_float_digits) {
        const digest = try digestFor(allocator, .float, canonical);
        if (values.contains(digest)) {
            try maybeAddFinding(
                allocator,
                display_path,
                line,
                .float,
                canonical,
                buffer,
                start,
                values,
                findings,
            );
        }
    }
}

fn maybeAddF32LiteralFinding(
    allocator: std.mem.Allocator,
    display_path: []const u8,
    line: u32,
    value: f64,
    raw: []const u8,
    buffer: []const u8,
    start: usize,
    original_text: []const u8,
    values: *const ValueSet,
    findings: *std.array_list.Managed(Finding),
) !void {
    const canonical = try formatFloatValue(allocator, value);
    if (std.mem.indexOf(u8, original_text, canonical) != null or
        std.mem.indexOf(u8, original_text, raw) != null)
    {
        return;
    }

    const f32_value: f32 = @floatCast(value);
    const bits: u32 = @bitCast(f32_value);
    const bits_text = try std.fmt.allocPrint(allocator, "0x{x:0>8}", .{bits});
    if (values.contains(try digestFor(allocator, .float_bits32, bits_text))) {
        try maybeAddFinding(
            allocator,
            display_path,
            line,
            .float_bits32,
            bits_text,
            buffer,
            start,
            values,
            findings,
        );
        return;
    }

    // Text fallback is only safe when binary32 represents the value exactly.
    if (@as(f64, f32_value) == value and
        floatDigits(canonical) >= min_float_digits)
    {
        if (values.contains(try digestFor(allocator, .float, canonical))) {
            try maybeAddFinding(
                allocator,
                display_path,
                line,
                .float,
                canonical,
                buffer,
                start,
                values,
                findings,
            );
        }
    }
}

fn maybeAddFinding(
    allocator: std.mem.Allocator,
    display_path: []const u8,
    line: u32,
    kind: Kind,
    value: []const u8,
    buffer: []const u8,
    start: usize,
    values: *const ValueSet,
    findings: *std.array_list.Managed(Finding),
) !void {
    const digest = try digestFor(allocator, kind, value);
    if (!values.contains(digest)) return;

    const reason = markerReason(buffer, start, start);
    try findings.append(.{
        .file = display_path,
        .line = line,
        .kind = kind,
        .value_sha256 = digest,
        .reason = reason,
    });
}

fn updatePrev(
    prev_prev: *std.zig.Token.Tag,
    prev: *std.zig.Token.Tag,
    prev_end: *usize,
    token: std.zig.Token,
) void {
    prev_prev.* = prev.*;
    prev.* = token.tag;
    prev_end.* = token.loc.end;
}

fn isUnaryContext(tag: std.zig.Token.Tag) bool {
    return switch (tag) {
        .eof,
        .l_paren,
        .l_brace,
        .l_bracket,
        .comma,
        .semicolon,
        .equal,
        .colon,
        .keyword_return,
        .equal_angle_bracket_right,
        .keyword_orelse,
        .keyword_catch,
        => true,
        else => false,
    };
}

fn markerReason(buffer: []const u8, start: usize, end: usize) ?[]const u8 {
    _ = end;
    const bounds = lineBounds(buffer, start);
    const line = buffer[bounds.start..bounds.end];
    if (commentReason(line)) |reason| return reason;

    if (bounds.start > 0) {
        const prev_end = bounds.start - 1;
        const prev_start_opt = lastNewline(buffer, prev_end);
        const prev_start = if (prev_start_opt) |index| index + 1 else 0;
        const prev_line = buffer[prev_start..prev_end];
        if (commentReason(prev_line)) |reason| return reason;
    }
    return null;
}

fn commentReason(line: []const u8) ?[]const u8 {
    const comment_start = lineCommentStart(line) orelse return null;
    const rest = std.mem.trimStart(u8, line[comment_start + 2 ..], " \t");
    if (!std.mem.startsWith(u8, rest, "recorded-literal:")) return null;
    return std.mem.trim(u8, rest["recorded-literal:".len..], " \t");
}

fn lineCommentStart(line: []const u8) ?usize {
    var index: usize = 0;
    var in_string = false;
    var in_char = false;
    var escaped = false;
    while (index + 1 < line.len) : (index += 1) {
        const byte = line[index];
        if (in_string or in_char) {
            if (escaped) {
                escaped = false;
                continue;
            }
            if (byte == '\\') {
                escaped = true;
                continue;
            }
            if (in_string and byte == '"') in_string = false;
            if (in_char and byte == '\'') in_char = false;
            continue;
        }
        if (byte == '"') {
            in_string = true;
            continue;
        }
        if (byte == '\'') {
            in_char = true;
            continue;
        }
        if (byte == '/' and line[index + 1] == '/') return index;
    }
    return null;
}

fn lineBounds(buffer: []const u8, offset: usize) struct { start: usize, end: usize } {
    const start = if (lastNewline(buffer, offset)) |index| index + 1 else 0;
    var end = offset;
    while (end < buffer.len and buffer[end] != '\n') : (end += 1) {}
    return .{ .start = start, .end = end };
}

fn lastNewline(buffer: []const u8, offset: usize) ?usize {
    var index = offset;
    while (index > 0) {
        index -= 1;
        if (buffer[index] == '\n') return index;
    }
    return null;
}

pub fn verifyFile(
    allocator: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
    unit: []const u8,
    cases_hash: []const u8,
    findings: []const Finding,
) !Outcome {
    const bytes = std.Io.Dir.cwd().readFileAlloc(
        io,
        path,
        allocator,
        .limited(max_baseline_bytes),
    ) catch |err| switch (err) {
        error.FileNotFound => return .missing,
        else => return err,
    };
    return verifyBytes(allocator, bytes, unit, cases_hash, findings);
}

pub fn verifyBytes(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    unit: []const u8,
    cases_hash: []const u8,
    findings: []const Finding,
) !Outcome {
    const lock = std.json.parseFromSliceLeaky(Lock, allocator, bytes, .{}) catch |err| {
        return .{ .malformed = try std.fmt.allocPrint(
            allocator,
            "invalid JSON: {s}",
            .{@errorName(err)},
        ) };
    };
    if (lock.v != lock_version) {
        return .{ .malformed = try std.fmt.allocPrint(
            allocator,
            "unsupported v={d}",
            .{lock.v},
        ) };
    }
    if (!sha256Text(lock.lock_hash)) {
        return .{ .malformed = "lock_hash is not a sha256 digest" };
    }
    const expected_lock_hash = try lockHashFor(
        allocator,
        lock.v,
        lock.unit,
        lock.cases_hash,
        lock.entries,
    );
    if (!std.mem.eql(u8, lock.lock_hash, expected_lock_hash)) {
        return .{ .malformed = "lock_hash does not match the baseline content" };
    }
    if (!sha256Text(lock.cases_hash)) {
        return .{ .malformed = "cases_hash is not a sha256 digest" };
    }
    if (!std.mem.eql(u8, lock.unit, unit)) {
        return .{ .mismatch = .{
            .code = "unit",
            .detail = try std.fmt.allocPrint(
                allocator,
                "unit mismatch: lock={s}, actual={s}",
                .{ lock.unit, unit },
            ),
        } };
    }
    if (!std.mem.eql(u8, lock.cases_hash, cases_hash)) {
        return .{ .mismatch = .{
            .code = "cases_hash",
            .detail = try std.fmt.allocPrint(
                allocator,
                "cases_hash mismatch: lock={s}, actual={s}",
                .{ lock.cases_hash, cases_hash },
            ),
        } };
    }

    var total_count: u32 = 0;
    var entries = std.StringHashMap(usize).init(allocator);
    for (lock.entries, 0..) |entry, index| {
        if (entry.count == 0) {
            return .{ .malformed = try std.fmt.allocPrint(
                allocator,
                "entries[{d}] has count=0",
                .{index},
            ) };
        }
        if (entry.reason.len == 0) {
            return .{ .malformed = try std.fmt.allocPrint(
                allocator,
                "entries[{d}] has an empty reason",
                .{index},
            ) };
        }
        if (!sha256Text(entry.value_sha256)) {
            return .{ .malformed = try std.fmt.allocPrint(
                allocator,
                "entries[{d}].value_sha256 is not a sha256 digest",
                .{index},
            ) };
        }
        if (entries.contains(entry.value_sha256)) {
            return .{ .malformed = try std.fmt.allocPrint(
                allocator,
                "entries[{d}] duplicates value_sha256",
                .{index},
            ) };
        }
        try entries.put(entry.value_sha256, index);
        total_count += entry.count;
    }
    if (total_count > max_allowed_occurrences) {
        return .{ .mismatch = .{
            .code = "entries",
            .detail = try std.fmt.allocPrint(
                allocator,
                "baseline allows {d} occurrences; max is {d}",
                .{ total_count, max_allowed_occurrences },
            ),
        } };
    }

    const actual_counts = try allocator.alloc(u32, lock.entries.len);
    @memset(actual_counts, 0);
    for (findings) |finding| {
        const index = entries.get(finding.value_sha256) orelse {
            return .{ .mismatch = .{
                .code = "unbaselined",
                .detail = try std.fmt.allocPrint(
                    allocator,
                    "literal {s} at {s}:{d} is not in the baseline",
                    .{ finding.value_sha256, finding.file, finding.line },
                ),
                .finding = finding,
            } };
        };
        if (finding.reason == null or finding.reason.?.len == 0) {
            return .{ .mismatch = .{
                .code = "missing_marker",
                .detail = try std.fmt.allocPrint(
                    allocator,
                    "literal {s} at {s}:{d} needs {s} <reason>",
                    .{ finding.value_sha256, finding.file, finding.line, marker_prefix },
                ),
                .finding = finding,
            } };
        }
        if (!std.mem.eql(u8, finding.reason.?, lock.entries[index].reason)) {
            return .{ .mismatch = .{
                .code = "reason",
                .detail = try std.fmt.allocPrint(
                    allocator,
                    "literal {s} at {s}:{d} reason '{s}' does not match baseline '{s}'",
                    .{
                        finding.value_sha256,
                        finding.file,
                        finding.line,
                        finding.reason.?,
                        lock.entries[index].reason,
                    },
                ),
                .finding = finding,
            } };
        }
        actual_counts[index] += 1;
        if (actual_counts[index] > lock.entries[index].count) {
            return .{ .mismatch = .{
                .code = "count",
                .detail = try std.fmt.allocPrint(
                    allocator,
                    "literal {s} at {s}:{d} exceeds baseline count {d}",
                    .{ finding.value_sha256, finding.file, finding.line, lock.entries[index].count },
                ),
                .finding = finding,
            } };
        }
    }

    return .{ .ok = .{
        .entries = lock.entries.len,
        .occurrences = findings.len,
    } };
}

pub fn generate(
    allocator: std.mem.Allocator,
    findings: []const Finding,
) !Generate {
    var entries: std.array_list.Managed(Entry) = .init(allocator);
    var index_by_hash = std.StringHashMap(usize).init(allocator);
    var total: u32 = 0;

    for (findings) |finding| {
        if (finding.reason == null) return .{ .missing_marker = finding };
        if (finding.reason.?.len == 0) return .{ .empty_reason = finding };
        if (index_by_hash.get(finding.value_sha256)) |index| {
            if (!std.mem.eql(u8, entries.items[index].reason, finding.reason.?)) {
                return .{ .reason_conflict = finding };
            }
            entries.items[index].count += 1;
            total += 1;
        } else {
            try index_by_hash.put(finding.value_sha256, entries.items.len);
            try entries.append(.{
                .kind = finding.kind,
                .value_sha256 = finding.value_sha256,
                .count = 1,
                .reason = finding.reason.?,
            });
            total += 1;
        }
    }
    if (total > max_allowed_occurrences) return .{ .too_many = total };

    std.mem.sort(Entry, entries.items, {}, lessThanEntry);
    return .{ .ok = try entries.toOwnedSlice() };
}

pub fn writeFile(
    allocator: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
    unit: []const u8,
    cases_hash: []const u8,
    entries: []const Entry,
) !void {
    const bytes = try encodeLock(allocator, unit, cases_hash, entries);

    if (std.fs.path.dirname(path)) |directory| {
        try std.Io.Dir.cwd().createDirPath(io, directory);
    }
    try atomic_write.writeFile(io, allocator, path, bytes);
}

fn encodeLock(
    allocator: std.mem.Allocator,
    unit: []const u8,
    cases_hash: []const u8,
    entries: []const Entry,
) ![]const u8 {
    const sorted = try allocator.dupe(Entry, entries);
    std.mem.sort(Entry, sorted, {}, lessThanEntry);
    const lock_hash = try lockHashFor(allocator, lock_version, unit, cases_hash, sorted);
    const lock: Lock = .{
        .v = lock_version,
        .unit = unit,
        .cases_hash = cases_hash,
        .entries = sorted,
        .lock_hash = lock_hash,
    };
    const json = try std.json.Stringify.valueAlloc(
        allocator,
        lock,
        .{ .whitespace = .indent_2 },
    );
    return std.fmt.allocPrint(allocator, "{s}\n", .{json});
}

fn lockHashFor(
    allocator: std.mem.Allocator,
    version: u32,
    unit: []const u8,
    cases_hash: []const u8,
    entries: []const Entry,
) ![]const u8 {
    const sorted = try allocator.dupe(Entry, entries);
    std.mem.sort(Entry, sorted, {}, lessThanEntry);
    const payload: LockPayload = .{
        .v = version,
        .unit = unit,
        .cases_hash = cases_hash,
        .entries = sorted,
    };
    const bytes = try std.json.Stringify.valueAlloc(allocator, payload, .{});
    return hash.bytesSha256(allocator, bytes);
}

fn lessThanFinding(_: void, lhs: Finding, rhs: Finding) bool {
    const file_order = std.mem.order(u8, lhs.file, rhs.file);
    if (file_order != .eq) return file_order == .lt;
    if (lhs.line != rhs.line) return lhs.line < rhs.line;
    return std.mem.lessThan(u8, lhs.value_sha256, rhs.value_sha256);
}

fn lessThanEntry(_: void, lhs: Entry, rhs: Entry) bool {
    const hash_order = std.mem.order(u8, lhs.value_sha256, rhs.value_sha256);
    if (hash_order != .eq) return hash_order == .lt;
    return std.mem.lessThan(u8, lhs.reason, rhs.reason);
}

fn sha256Text(text: []const u8) bool {
    const prefix = "sha256:";
    if (!std.mem.startsWith(u8, text, prefix)) return false;
    const digest = text[prefix.len..];
    if (digest.len != 64) return false;
    for (digest) |byte| {
        if (!std.ascii.isHex(byte)) return false;
    }
    return true;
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

const TestIds = [_][]const u8{
    "sha256:1111111111111111111111111111111111111111111111111111111111111111",
};

test "collectRecorded keeps significant strings, ints, and floats" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const lines = [_][]const u8{
        "{\"args\":[{\"t\":\"string\",\"v\":\"short\"},{\"t\":\"string\",\"v\":\"long-value\"}],\"expect\":{\"ok\":{\"t\":\"int\",\"v\":\"12345\"}}}",
        "{\"args\":[{\"t\":\"int\",\"v\":\"42\"}],\"expect\":{\"ok\":{\"t\":\"string\",\"v\":\"another-long\"}}}",
        "{\"args\":[{\"t\":\"float\",\"v\":\"3.14159\"},{\"t\":\"float\",\"v\":\"1.5\"},{\"t\":\"float\",\"v\":\"0.5\"}],\"expect\":{\"ok\":{\"t\":\"float_bits\",\"v\":\"0x4004000000000000\"}}}",
        "{\"args\":[{\"t\":\"float\",\"v\":\"nan\"}],\"expect\":{\"ok\":{\"t\":\"float\",\"v\":\"inf\"}}}",
        "{\"args\":[{\"t\":\"float_bits32\",\"v\":\"0x3FC00000\"}]}",
    };
    var requests: [lines.len]std.json.Value = undefined;
    for (lines, 0..) |line, index| {
        requests[index] = try std.json.parseFromSliceLeaky(
            std.json.Value,
            arena,
            line,
            .{ .allocate = .alloc_always },
        );
    }

    var values = try collectRecorded(arena, &requests);
    const expected = [_][]const u8{
        "s:long-value",
        "i:12345",
        "s:another-long",
        "f:3.14159",
        "b:0x3ff8000000000000",
        "b:0x3fe0000000000000",
        "b:0x4004000000000000",
        "f:nan",
        "f:inf",
        "b32:0x3fc00000",
        "b32:0x3f000000",
        "b32:0x7fc00000",
    };
    for (expected) |preimage| {
        const digest = try hash.bytesSha256(arena, preimage);
        try std.testing.expect(values.contains(digest));
    }
    const short = try hash.bytesSha256(arena, "s:short");
    try std.testing.expect(!values.contains(short));
    const small = try hash.bytesSha256(arena, "i:42");
    try std.testing.expect(!values.contains(small));
    const short_float = try hash.bytesSha256(arena, "f:1.5");
    try std.testing.expect(!values.contains(short_float));
    const non_exact_f32 = try hash.bytesSha256(arena, "b32:0x40490fdb");
    try std.testing.expect(!values.contains(non_exact_f32));
}

test "short float recorded values are protected by float bits" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const request = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"args\":[{\"t\":\"float\",\"v\":\"1.5\"}]}",
        .{ .allocate = .alloc_always },
    );
    var requests = [_]std.json.Value{request};
    var values = try collectRecorded(arena, &requests);
    const bits_digest = try hash.bytesSha256(arena, "b:0x3ff8000000000000");
    try std.testing.expect(values.contains(bits_digest));

    const root = try std.fs.path.join(
        arena,
        &.{ ".zig-cache/tmp", tmp.sub_path[0..], "short-float-lit" },
    );
    const src_dir = try std.fs.path.join(arena, &.{ root, "src" });
    try std.Io.Dir.cwd().createDirPath(io, src_dir);
    const source_path = try std.fs.path.join(arena, &.{ src_dir, "port.zig" });
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = "const hardcoded = 1.5;\n",
    });

    const report = try scanSource(arena, io, root, &values, "", null);
    try std.testing.expect(report.scanned);
    try std.testing.expectEqual(@as(usize, 1), report.findings.len);
    try std.testing.expectEqual(Kind.float_bits, report.findings[0].kind);
    try std.testing.expectEqualStrings(bits_digest, report.findings[0].value_sha256);
}

test "exact float bits take precedence over float text" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const root = try std.fs.path.join(
        arena,
        &.{ ".zig-cache/tmp", tmp.sub_path[0..], "float-bits-precedence" },
    );
    const src_dir = try std.fs.path.join(arena, &.{ root, "src" });
    try std.Io.Dir.cwd().createDirPath(io, src_dir);
    const source_path = try std.fs.path.join(arena, &.{ src_dir, "port.zig" });
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = "const value = 3.14159;\n",
    });

    var values = ValueSet.init(arena);
    for ([_][]const u8{
        "f:3.14159",
        "b:0x400921f9f01b866e",
    }) |preimage| {
        const digest = try hash.bytesSha256(arena, preimage);
        const kind: Kind = if (std.mem.startsWith(u8, preimage, "f:"))
            .float
        else
            .float_bits;
        try values.map.put(digest, kind);
    }

    const report = try scanSource(arena, io, root, &values, "", null);
    try std.testing.expectEqual(@as(usize, 1), report.findings.len);
    try std.testing.expectEqual(Kind.float_bits, report.findings[0].kind);
    const bits_digest = try hash.bytesSha256(arena, "b:0x400921f9f01b866e");
    try std.testing.expectEqualStrings(bits_digest, report.findings[0].value_sha256);
}

test "explicit f32 casts use float_bits32" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const root = try std.fs.path.join(
        arena,
        &.{ ".zig-cache/tmp", tmp.sub_path[0..], "f32-casts" },
    );
    const src_dir = try std.fs.path.join(arena, &.{ root, "src" });
    try std.Io.Dir.cwd().createDirPath(io, src_dir);
    const source_path = try std.fs.path.join(arena, &.{ src_dir, "port.zig" });
    const source =
        \\const a: f32 = 1.5;
        \\const b: f32 = - 0.5;
        \\const c = @as(f32, 2.5);
        \\const d = @as(f32, 1);
        \\const e = @as(f32, - 2.5);
        \\test "ignored" {
        \\    const x: f32 = 9.5;
        \\    _ = x;
        \\}
        \\
    ;
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = source_path, .data = source });

    var values = ValueSet.init(arena);
    for ([_][]const u8{
        "b32:0x3fc00000",
        "b32:0xbf000000",
        "b32:0x40200000",
        "b32:0x3f800000",
        "b32:0xc0200000",
        "b32:0x41180000",
    }) |preimage| {
        const digest = try hash.bytesSha256(arena, preimage);
        try values.map.put(digest, .float_bits32);
    }

    const report = try scanSource(arena, io, root, &values, "", null);
    try std.testing.expectEqual(@as(usize, 5), report.findings.len);
    for (report.findings, 0..) |finding, index| {
        try std.testing.expectEqual(Kind.float_bits32, finding.kind);
        try std.testing.expectEqual(@as(u32, @intCast(index + 1)), finding.line);
    }
}

test "explicit f32 casts do not match inexact binary64 text" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const root = try std.fs.path.join(
        arena,
        &.{ ".zig-cache/tmp", tmp.sub_path[0..], "f32-inexact" },
    );
    const src_dir = try std.fs.path.join(arena, &.{ root, "src" });
    try std.Io.Dir.cwd().createDirPath(io, src_dir);
    const source_path = try std.fs.path.join(arena, &.{ src_dir, "port.zig" });
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = "const x: f32 = 3.14159;\n",
    });

    var values = ValueSet.init(arena);
    for ([_][]const u8{
        "f:3.14159",
        "b:0x400921f9f01b866e",
    }) |preimage| {
        const digest = try hash.bytesSha256(arena, preimage);
        const kind: Kind = if (std.mem.startsWith(u8, preimage, "f:"))
            .float
        else
            .float_bits;
        try values.map.put(digest, kind);
    }

    const report = try scanSource(arena, io, root, &values, "", null);
    try std.testing.expectEqual(@as(usize, 0), report.findings.len);
}

test "f32 return, call, and floatCast contexts use float_bits32" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const root = try std.fs.path.join(
        arena,
        &.{ ".zig-cache/tmp", tmp.sub_path[0..], "f32-contexts" },
    );
    const src_dir = try std.fs.path.join(arena, &.{ root, "src" });
    try std.Io.Dir.cwd().createDirPath(io, src_dir);
    const source_path = try std.fs.path.join(arena, &.{ src_dir, "port.zig" });
    const source =
        \\const std = @import("std");
        \\const casted: f32 = @floatCast(1.25);
        \\fn expectF32(value: f32) void { _ = value; }
        \\fn returnsF32() f32 { return 1.5; }
        \\fn returnsFloatCast() f32 { return @floatCast(2.5); }
        \\fn negReturn() f32 { return - 0.5; }
        \\fn callSite() void {
        \\    expectF32(1.5);
        \\    expectF32(@floatCast(2.5));
        \\}
        \\test "ignored" {
        \\    const x: f32 = 9.5;
        \\    _ = x;
        \\}
        \\
    ;
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = source_path, .data = source });

    var values = ValueSet.init(arena);
    for ([_][]const u8{
        "b32:0x3fa00000",
        "b32:0x3fc00000",
        "b32:0x40200000",
        "b32:0x3f000000",
        "b32:0xbf000000",
        "b32:0x41180000",
    }) |preimage| {
        const digest = try hash.bytesSha256(arena, preimage);
        try values.map.put(digest, .float_bits32);
    }

    const report = try scanSource(arena, io, root, &values, "", null);
    try std.testing.expect(report.scanned);
    try std.testing.expectEqual(@as(usize, 6), report.findings.len);
    for (report.findings) |finding| {
        try std.testing.expectEqual(Kind.float_bits32, finding.kind);
    }
}

test "f32 return and call contexts do not match inexact binary64 text" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const root = try std.fs.path.join(
        arena,
        &.{ ".zig-cache/tmp", tmp.sub_path[0..], "f32-inexact-contexts" },
    );
    const src_dir = try std.fs.path.join(arena, &.{ root, "src" });
    try std.Io.Dir.cwd().createDirPath(io, src_dir);
    const source_path = try std.fs.path.join(arena, &.{ src_dir, "port.zig" });
    const source =
        \\fn returnsF32() f32 { return 3.14159; }
        \\fn takesF32(value: f32) void { _ = value; }
        \\fn caller() void { takesF32(3.14159); }
        \\
    ;
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = source_path, .data = source });

    var values = ValueSet.init(arena);
    for ([_][]const u8{
        "f:3.14159",
        "b:0x400921f9f01b866e",
    }) |preimage| {
        const digest = try hash.bytesSha256(arena, preimage);
        const kind: Kind = if (std.mem.startsWith(u8, preimage, "f:")) .float else .float_bits;
        try values.map.put(digest, kind);
    }

    const report = try scanSource(arena, io, root, &values, "", null);
    try std.testing.expect(report.scanned);
    try std.testing.expectEqual(@as(usize, 0), report.findings.len);
}

test "special f32 calls use float_bits32" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const root = try std.fs.path.join(
        arena,
        &.{ ".zig-cache/tmp", tmp.sub_path[0..], "special-f32-lit" },
    );
    const src_dir = try std.fs.path.join(arena, &.{ root, "src" });
    try std.Io.Dir.cwd().createDirPath(io, src_dir);
    const source_path = try std.fs.path.join(arena, &.{ src_dir, "port.zig" });
    const source =
        \\const nan32 = std.math.nan(f32);
        \\const inf32 = std.math.inf(f32);
        \\const neg_inf32 = -std.math.inf(f32);
        \\test "ignored" {
        \\    _ = std.math.nan(f32);
        \\}
        \\
    ;
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = source_path, .data = source });

    var values = ValueSet.init(arena);
    for ([_][]const u8{
        "f:nan",
        "f:inf",
        "f:-inf",
        "b32:0x7fc00000",
        "b32:0x7f800000",
        "b32:0xff800000",
    }) |preimage| {
        const digest = try hash.bytesSha256(arena, preimage);
        const kind: Kind = if (std.mem.startsWith(u8, preimage, "f:"))
            .float
        else
            .float_bits32;
        try values.map.put(digest, kind);
    }

    const report = try scanSource(arena, io, root, &values, "", null);
    try std.testing.expect(report.scanned);
    try std.testing.expectEqual(@as(usize, 3), report.findings.len);
    for (report.findings, 0..) |finding, index| {
        try std.testing.expectEqual(Kind.float_bits32, finding.kind);
        try std.testing.expectEqual(@as(u32, @intCast(index + 1)), finding.line);
    }
}

test "math aliases and imports are scanned" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const root = try std.fs.path.join(
        arena,
        &.{ ".zig-cache/tmp", tmp.sub_path[0..], "math-alias" },
    );
    const src_dir = try std.fs.path.join(arena, &.{ root, "src" });
    try std.Io.Dir.cwd().createDirPath(io, src_dir);
    const source_path = try std.fs.path.join(arena, &.{ src_dir, "port.zig" });
    const source =
        \\const std = @import("std");
        \\const math = std.math;
        \\const s = @import("std");
        \\const m = s.math;
        \\const n = math.nan;
        \\const i = m.inf;
        \\const d = @import("std").math.nan;
        \\const x = n(f64);
        \\const y = i(f32);
        \\const z = math.nan(f64);
        \\const w = m.inf(f32);
        \\const q = @import("std").math.inf(f64);
        \\test "ignored" {
        \\    _ = std.math.nan(f32);
        \\}
        \\
    ;
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = source_path, .data = source });

    var values = ValueSet.init(arena);
    for ([_][]const u8{
        "b:0x7ff8000000000000",
        "b:0x7ff0000000000000",
        "b32:0x7fc00000",
        "b32:0x7f800000",
    }) |preimage| {
        const digest = try hash.bytesSha256(arena, preimage);
        const kind: Kind = if (std.mem.startsWith(u8, preimage, "b32:"))
            .float_bits32
        else
            .float_bits;
        try values.map.put(digest, kind);
    }

    const report = try scanSource(arena, io, root, &values, "", null);
    try std.testing.expect(report.scanned);
    try std.testing.expectEqual(@as(usize, 5), report.findings.len);
    try std.testing.expectEqual(Kind.float_bits, report.findings[0].kind);
    try std.testing.expectEqual(Kind.float_bits32, report.findings[1].kind);
    try std.testing.expectEqual(Kind.float_bits, report.findings[2].kind);
    try std.testing.expectEqual(Kind.float_bits32, report.findings[3].kind);
    try std.testing.expectEqual(Kind.float_bits, report.findings[4].kind);
}

test "shadowed math aliases are not counted" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const root = try std.fs.path.join(
        arena,
        &.{ ".zig-cache/tmp", tmp.sub_path[0..], "math-shadow" },
    );
    const src_dir = try std.fs.path.join(arena, &.{ root, "src" });
    try std.Io.Dir.cwd().createDirPath(io, src_dir);
    const source_path = try std.fs.path.join(arena, &.{ src_dir, "port.zig" });
    const source =
        \\const math = 1;
        \\const a = math.nan(f64);
        \\var std = @import("std");
        \\const b = std.math.inf(f64);
        \\fn f(math: f64) void {
        \\    _ = math;
        \\}
        \\const c = math.inf(f64);
        \\
    ;
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = source_path, .data = source });

    var values = ValueSet.init(arena);
    for ([_][]const u8{
        "b:0x7ff8000000000000",
        "b:0x7ff0000000000000",
        "b32:0x7f800000",
    }) |preimage| {
        const digest = try hash.bytesSha256(arena, preimage);
        const kind: Kind = if (std.mem.startsWith(u8, preimage, "b32:"))
            .float_bits32
        else
            .float_bits;
        try values.map.put(digest, kind);
    }

    const report = try scanSource(arena, io, root, &values, "", null);
    try std.testing.expect(report.scanned);
    try std.testing.expectEqual(@as(usize, 0), report.findings.len);
}

test "field, conditional, and @field math aliases are scanned" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const root = try std.fs.path.join(
        arena,
        &.{ ".zig-cache/tmp", tmp.sub_path[0..], "math-field-cond" },
    );
    const src_dir = try std.fs.path.join(arena, &.{ root, "src" });
    try std.Io.Dir.cwd().createDirPath(io, src_dir);
    const source_path = try std.fs.path.join(arena, &.{ src_dir, "port.zig" });
    const source =
        \\const std = @import("std");
        \\const M = struct {
        \\    const mns = std.math;
        \\    const nanFn = std.math.nan;
        \\    const infFn = mns.inf;
        \\};
        \\const mf = M.mns;
        \\const nf = M.nanFn;
        \\const cond = if (true) std.math else M.mns;
        \\const cond_fn = if (true) std.math.nan else M.nanFn;
        \\const at_math = @field(std, "math");
        \\const at_nan = @field(std.math, "nan");
        \\const at_inf = @field(M.mns, "inf");
        \\const a = mf.nan(f64);
        \\const b = nf(f32);
        \\const c = cond.inf(f64);
        \\const d = cond_fn(f64);
        \\const e = at_math.inf(f32);
        \\const f = at_nan(f32);
        \\const g = at_inf(f64);
        \\
    ;
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = source_path, .data = source });

    var values = ValueSet.init(arena);
    for ([_][]const u8{
        "b:0x7ff8000000000000",
        "b:0x7ff0000000000000",
        "b32:0x7fc00000",
        "b32:0x7f800000",
    }) |preimage| {
        const digest = try hash.bytesSha256(arena, preimage);
        const kind: Kind = if (std.mem.startsWith(u8, preimage, "b32:"))
            .float_bits32
        else
            .float_bits;
        try values.map.put(digest, kind);
    }

    const report = try scanSource(arena, io, root, &values, "", null);
    try std.testing.expect(report.scanned);
    try std.testing.expectEqual(@as(usize, 7), report.findings.len);
    try std.testing.expectEqual(Kind.float_bits, report.findings[0].kind);
    try std.testing.expectEqual(Kind.float_bits32, report.findings[1].kind);
    try std.testing.expectEqual(Kind.float_bits, report.findings[2].kind);
    try std.testing.expectEqual(Kind.float_bits, report.findings[3].kind);
    try std.testing.expectEqual(Kind.float_bits32, report.findings[4].kind);
    try std.testing.expectEqual(Kind.float_bits32, report.findings[5].kind);
    try std.testing.expectEqual(Kind.float_bits, report.findings[6].kind);
}

test "ambiguous field and conditional math aliases are not counted" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const root = try std.fs.path.join(
        arena,
        &.{ ".zig-cache/tmp", tmp.sub_path[0..], "math-field-cond-bad" },
    );
    const src_dir = try std.fs.path.join(arena, &.{ root, "src" });
    try std.Io.Dir.cwd().createDirPath(io, src_dir);
    const source_path = try std.fs.path.join(arena, &.{ src_dir, "port.zig" });
    const source =
        \\const std = @import("std");
        \\const M = struct {
        \\    const mns = std.math;
        \\};
        \\const Bad = struct {
        \\    const mns = 1;
        \\};
        \\const bad_field = Bad.mns;
        \\const bad_cond = if (true) std.math else 1;
        \\const bad_if = if (true) std.math;
        \\const bad_at_field = @field(std.math, "max");
        \\const a = bad_field.nan(f64);
        \\const b = bad_cond.nan(f64);
        \\const c = bad_if.nan(f64);
        \\const d = bad_at_field(f64);
        \\
    ;
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = source_path, .data = source });

    var values = ValueSet.init(arena);
    for ([_][]const u8{
        "b:0x7ff8000000000000",
        "b:0x7ff0000000000000",
        "b32:0x7fc00000",
        "b32:0x7f800000",
    }) |preimage| {
        const digest = try hash.bytesSha256(arena, preimage);
        const kind: Kind = if (std.mem.startsWith(u8, preimage, "b32:"))
            .float_bits32
        else
            .float_bits;
        try values.map.put(digest, kind);
    }

    const report = try scanSource(arena, io, root, &values, "", null);
    try std.testing.expect(report.scanned);
    try std.testing.expectEqual(@as(usize, 0), report.findings.len);
}

test "scanSource finds marked literals and skips tests" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const root = try std.fs.path.join(arena, &.{ ".zig-cache/tmp", tmp.sub_path[0..], "lit-scan" });
    const src_dir = try std.fs.path.join(arena, &.{ root, "src" });
    try std.Io.Dir.cwd().createDirPath(io, src_dir);

    const source =
        \\const marked = "long-value"; // recorded-literal: protocol
        \\
        \\const unmarked = "other-long"; const fake = "// recorded-literal: protocol";
        \\const number = 12345;
        \\const pi = 3.14159;
        \\const half = 0.5;
        \\const special_nan = std.math.nan(f64);
        \\const special_inf = std.math.inf(f64); // recorded-literal: protocol
        \\const special_neg_inf = -std.math.inf(f64);
        \\test "ignored" {
        \\    const inside = "test-value";
        \\    const inside_float = 9.87654;
        \\    const inside_nan = std.math.nan(f64);
        \\    _ = inside;
        \\    _ = inside_float;
        \\    _ = inside_nan;
        \\}
        \\
    ;
    const source_path = try std.fs.path.join(arena, &.{ src_dir, "port.zig" });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = source_path, .data = source });

    var values = ValueSet.init(arena);
    for ([_][]const u8{
        "s:long-value",
        "s:other-long",
        "s:test-value",
        "i:12345",
        "f:3.14159",
        "b:0x3fe0000000000000",
        "f:9.87654",
        "f:nan",
        "b:0x7ff8000000000000",
        "f:inf",
        "b:0xfff0000000000000",
    }) |preimage| {
        const digest = try hash.bytesSha256(arena, preimage);
        const kind: Kind = if (std.mem.startsWith(u8, preimage, "i:"))
            .int
        else if (std.mem.startsWith(u8, preimage, "f:"))
            .float
        else if (std.mem.startsWith(u8, preimage, "b:"))
            .float_bits
        else
            .string;
        try values.map.put(digest, kind);
    }

    const report = try scanSource(arena, io, root, &values, "", null);
    try std.testing.expect(report.scanned);
    try std.testing.expectEqual(@as(usize, 8), report.findings.len);
    try std.testing.expectEqualStrings("src/port.zig", report.findings[0].file);
    try std.testing.expectEqual(@as(u32, 1), report.findings[0].line);
    try std.testing.expectEqualStrings("protocol", report.findings[0].reason.?);
    try std.testing.expectEqual(Kind.string, report.findings[1].kind);
    try std.testing.expectEqual(@as(u32, 3), report.findings[1].line);
    try std.testing.expect(report.findings[1].reason == null);
    try std.testing.expectEqual(Kind.int, report.findings[2].kind);
    try std.testing.expectEqual(@as(u32, 4), report.findings[2].line);
    try std.testing.expect(report.findings[2].reason == null);
    try std.testing.expectEqual(Kind.float, report.findings[3].kind);
    try std.testing.expectEqual(@as(u32, 5), report.findings[3].line);
    try std.testing.expectEqual(Kind.float_bits, report.findings[4].kind);
    try std.testing.expectEqual(@as(u32, 6), report.findings[4].line);
    try std.testing.expectEqual(Kind.float_bits, report.findings[5].kind);
    try std.testing.expectEqual(@as(u32, 7), report.findings[5].line);
    try std.testing.expectEqual(Kind.float, report.findings[6].kind);
    try std.testing.expectEqual(@as(u32, 8), report.findings[6].line);
    try std.testing.expectEqualStrings("protocol", report.findings[6].reason.?);
    try std.testing.expectEqual(Kind.float_bits, report.findings[7].kind);
    try std.testing.expectEqual(@as(u32, 9), report.findings[7].line);
}

test "baseline verify requires markers, reasons, and count limits" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const digest = try hash.bytesSha256(arena, "s:long-value");
    const entries = [_]Entry{
        .{ .kind = .string, .value_sha256 = digest, .count = 1, .reason = "protocol" },
    };
    const lock_bytes = try encodeLock(arena, "slugify", TestIds[0], &entries);

    const finding = Finding{
        .file = "src/port.zig",
        .line = 1,
        .kind = .string,
        .value_sha256 = digest,
        .reason = "protocol",
    };
    const ok = try verifyBytes(arena, lock_bytes, "slugify", TestIds[0], &.{finding});
    try std.testing.expectEqual(std.meta.Tag(Outcome).ok, std.meta.activeTag(ok));

    const missing_marker = try verifyBytes(arena, lock_bytes, "slugify", TestIds[0], &.{
        .{ .file = "src/port.zig", .line = 1, .kind = .string, .value_sha256 = digest },
    });
    try std.testing.expectEqualStrings("missing_marker", missing_marker.mismatch.code);

    const wrong_reason = try verifyBytes(arena, lock_bytes, "slugify", TestIds[0], &.{
        .{ .file = "src/port.zig", .line = 1, .kind = .string, .value_sha256 = digest, .reason = "other" },
    });
    try std.testing.expectEqualStrings("reason", wrong_reason.mismatch.code);

    const second = try verifyBytes(arena, lock_bytes, "slugify", TestIds[0], &.{ finding, finding });
    try std.testing.expectEqualStrings("count", second.mismatch.code);

    const wrong_hash = try verifyBytes(arena, lock_bytes, "slugify", TestIds[0], &.{
        .{ .file = "src/port.zig", .line = 1, .kind = .string, .value_sha256 = "sha256:2222222222222222222222222222222222222222222222222222222222222222", .reason = "protocol" },
    });
    try std.testing.expectEqualStrings("unbaselined", wrong_hash.mismatch.code);
}

test "generate rejects missing markers and more than two occurrences" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const digest = try hash.bytesSha256(arena, "s:long-value");
    const missing = try generate(arena, &.{
        .{ .file = "src/port.zig", .line = 1, .kind = .string, .value_sha256 = digest },
    });
    try std.testing.expectEqual(std.meta.Tag(Generate).missing_marker, std.meta.activeTag(missing));

    const too_many = try generate(arena, &.{
        .{ .file = "src/port.zig", .line = 1, .kind = .string, .value_sha256 = digest, .reason = "a" },
        .{ .file = "src/port.zig", .line = 2, .kind = .string, .value_sha256 = digest, .reason = "a" },
        .{ .file = "src/port.zig", .line = 3, .kind = .string, .value_sha256 = digest, .reason = "a" },
    });
    try std.testing.expectEqual(std.meta.Tag(Generate).too_many, std.meta.activeTag(too_many));

    const ok = try generate(arena, &.{
        .{ .file = "src/port.zig", .line = 1, .kind = .string, .value_sha256 = digest, .reason = "a" },
    });
    try std.testing.expectEqual(@as(usize, 1), ok.ok.len);
    try std.testing.expectEqual(@as(u32, 1), ok.ok[0].count);
}

test "lock hash detects content and hash tampering" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const digest = try hash.bytesSha256(arena, "s:long-value");
    const entries = [_]Entry{
        .{ .kind = .string, .value_sha256 = digest, .count = 1, .reason = "protocol" },
    };
    const lock_bytes = try encodeLock(arena, "slugify", TestIds[0], &entries);
    const parsed = try std.json.parseFromSliceLeaky(Lock, arena, lock_bytes, .{});
    try std.testing.expectEqual(lock_version, parsed.v);
    try std.testing.expect(sha256Text(parsed.lock_hash));

    const finding = Finding{
        .file = "src/port.zig",
        .line = 1,
        .kind = .string,
        .value_sha256 = digest,
        .reason = "protocol",
    };
    const ok = try verifyBytes(arena, lock_bytes, "slugify", TestIds[0], &.{finding});
    try std.testing.expectEqual(std.meta.Tag(Outcome).ok, std.meta.activeTag(ok));

    const tampered_entries = try arena.dupe(Entry, parsed.entries);
    tampered_entries[0].count = 2;
    const tampered_json = try std.json.Stringify.valueAlloc(
        arena,
        Lock{
            .v = parsed.v,
            .unit = parsed.unit,
            .cases_hash = parsed.cases_hash,
            .entries = tampered_entries,
            .lock_hash = parsed.lock_hash,
        },
        .{},
    );
    const tampered = try verifyBytes(arena, tampered_json, "slugify", TestIds[0], &.{finding});
    try std.testing.expectEqual(std.meta.Tag(Outcome).malformed, std.meta.activeTag(tampered));

    const bad_hash_json = try std.json.Stringify.valueAlloc(
        arena,
        Lock{
            .v = parsed.v,
            .unit = parsed.unit,
            .cases_hash = parsed.cases_hash,
            .entries = parsed.entries,
            .lock_hash = "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        },
        .{},
    );
    const bad_hash = try verifyBytes(arena, bad_hash_json, "slugify", TestIds[0], &.{finding});
    try std.testing.expectEqual(std.meta.Tag(Outcome).malformed, std.meta.activeTag(bad_hash));
}
