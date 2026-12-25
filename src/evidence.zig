//! Shared read-only evidence helpers for `report` and `map`.
//!
//! These helpers only read files written by earlier tools (`gate`, `record`);
//! they never execute repository code and never write anything.

const std = @import("std");
const tool = @import("tool.zig");
const path_jail = @import("path_jail.zig");
const runner_core = @import("runner_core");

const hash = runner_core.hash;

pub fn fileExists(io: std.Io, path: []const u8) bool {
    const file = std.Io.Dir.cwd().openFile(io, path, .{}) catch return false;
    file.close(io);
    return true;
}

pub fn readFileIfExists(
    io: std.Io,
    allocator: std.mem.Allocator,
    path: []const u8,
    max_bytes: usize,
) !?[]u8 {
    return std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(max_bytes)) catch |err| switch (err) {
        error.FileNotFound, error.NotDir => null,
        else => return err,
    };
}

pub fn parseJson(allocator: std.mem.Allocator, bytes: []const u8) ?std.json.Value {
    return std.json.parseFromSliceLeaky(
        std.json.Value,
        allocator,
        bytes,
        .{ .allocate = .alloc_always },
    ) catch null;
}

pub fn findCheck(evidence: ?std.json.Value, id: []const u8) ?std.json.Value {
    const doc = evidence orelse return null;
    if (doc != .object) return null;
    const checks = doc.object.get("checks") orelse return null;
    if (checks != .array) return null;
    for (checks.array.items) |check| {
        const check_id = tool.getString(check, "id") orelse continue;
        if (std.mem.eql(u8, check_id, id)) return check;
    }
    return null;
}

pub fn checkStatus(evidence: ?std.json.Value, id: []const u8) ?[]const u8 {
    const check = findCheck(evidence, id) orelse return null;
    return tool.getString(check, "status");
}

pub fn evidencePassed(evidence: ?std.json.Value) ?bool {
    const doc = evidence orelse return null;
    if (doc != .object) return null;
    return switch (doc.object.get("passed") orelse return null) {
        .bool => |value| value,
        else => null,
    };
}

pub fn evidenceStale(evidence: ?std.json.Value) bool {
    const doc = evidence orelse return false;
    if (doc != .object) return false;
    return switch (doc.object.get("stale") orelse return false) {
        .bool => |value| value,
        else => false,
    };
}

/// L0..L5 proof level derived from gate evidence. Stale or missing evidence
/// never carries a higher level.
pub fn proofLevel(evidence_val: ?std.json.Value) []const u8 {
    if (evidenceStale(evidence_val)) return "L0";
    const passed = evidencePassed(evidence_val) orelse return "L0";
    if (passed) return "L5";
    if (checkStatus(evidence_val, "replay")) |status| {
        if (std.mem.eql(u8, status, "pass")) return "L1";
    }
    return "L0";
}

fn isLowerHexChar(ch: u8) bool {
    return (ch >= '0' and ch <= '9') or (ch >= 'a' and ch <= 'f');
}

pub fn isSha256Prefixed(text: []const u8) bool {
    if (text.len != "sha256:".len + 64) return false;
    if (!std.mem.startsWith(u8, text, "sha256:")) return false;
    for (text["sha256:".len..]) |ch| {
        if (!isLowerHexChar(ch)) return false;
    }
    return true;
}

fn onlyGateKeys(obj: std.json.ObjectMap) bool {
    const allowed = [_][]const u8{
        "v",           "tool",        "unit",      "passed", "checks", "cases_hash", "fuzz_cases_hash",
        "fuzz_passed", "fuzz_failed", "port_hash", "stale",  "error",
    };
    for (obj.keys()) |key| {
        var found = false;
        for (allowed) |candidate| {
            if (std.mem.eql(u8, key, candidate)) {
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    return true;
}

fn validGateHash(value: std.json.Value) bool {
    return switch (value) {
        .null => true,
        .string => |text| isSha256Prefixed(text),
        else => false,
    };
}

fn validGateUnit(unit_value: std.json.Value, expected_unit: []const u8) bool {
    if (unit_value != .string) return false;
    if (unit_value.string.len == 0) return false;
    return std.mem.eql(u8, unit_value.string, expected_unit);
}

pub const max_gate_details_depth: usize = 64;
pub const max_gate_details_nodes: usize = 10_000;

const GateDetailsBudget = struct {
    nodes: usize = 0,
};

fn validGateDetailsValue(value: std.json.Value, depth: usize, budget: *GateDetailsBudget) bool {
    if (budget.nodes >= max_gate_details_nodes) return false;
    budget.nodes += 1;
    switch (value) {
        .object => |obj| {
            if (depth > max_gate_details_depth) return false;
            var it = obj.iterator();
            while (it.next()) |entry| {
                if (!validGateDetailsValue(entry.value_ptr.*, depth + 1, budget)) return false;
            }
        },
        .array => |arr| {
            if (depth > max_gate_details_depth) return false;
            for (arr.items) |item| {
                if (!validGateDetailsValue(item, depth + 1, budget)) return false;
            }
        },
        else => {},
    }
    return true;
}

fn validGateDetails(details: std.json.Value) bool {
    if (details != .object) return false;
    var budget = GateDetailsBudget{};
    return validGateDetailsValue(details, 1, &budget);
}

fn validGateCheck(check: std.json.Value) bool {
    if (check != .object) return false;
    const obj = check.object;
    const allowed = [_][]const u8{ "id", "status", "details" };
    for (obj.keys()) |key| {
        var found = false;
        for (allowed) |candidate| {
            if (std.mem.eql(u8, key, candidate)) {
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    const id = obj.get("id") orelse return false;
    if (id != .string or id.string.len == 0) return false;
    const status = obj.get("status") orelse return false;
    if (status != .string) return false;
    const s = status.string;
    if (!(std.mem.eql(u8, s, "pass") or std.mem.eql(u8, s, "warn") or
        std.mem.eql(u8, s, "skip") or std.mem.eql(u8, s, "fail"))) return false;
    const details = obj.get("details") orelse return false;
    return validGateDetails(details);
}

fn validGateError(value: std.json.Value) bool {
    if (value != .object) return false;
    const obj = value.object;
    const allowed = [_][]const u8{ "code", "message", "hint" };
    for (obj.keys()) |key| {
        var found = false;
        for (allowed) |candidate| {
            if (std.mem.eql(u8, key, candidate)) {
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    const code = obj.get("code") orelse return false;
    const message = obj.get("message") orelse return false;
    if (code != .string or code.string.len == 0) return false;
    if (message != .string or message.string.len == 0) return false;
    if (obj.get("hint")) |hint| {
        if (hint != .string) return false;
    }
    return true;
}

/// Strict structural validation of gate evidence before report/map trust it.
/// Mirrors the fields of schemas/gate.evidence.schema.json.
pub fn validGateEvidence(doc: ?std.json.Value, expected_unit: []const u8) bool {
    const value = doc orelse return false;
    if (value != .object) return false;
    const obj = value.object;
    if (!onlyGateKeys(obj)) return false;

    const version = obj.get("v") orelse return false;
    if (version != .integer or version.integer != 1) return false;
    const tool_value = obj.get("tool") orelse return false;
    if (tool_value != .string or !std.mem.eql(u8, tool_value.string, "gate")) return false;
    if (!validGateUnit(obj.get("unit") orelse return false, expected_unit)) return false;
    const passed = obj.get("passed") orelse return false;
    if (passed != .bool) return false;

    const checks = obj.get("checks") orelse return false;
    if (checks != .array) return false;
    for (checks.array.items) |check| {
        if (!validGateCheck(check)) return false;
    }
    if (!validGateHash(obj.get("cases_hash") orelse return false)) return false;
    if (!validGateHash(obj.get("fuzz_cases_hash") orelse return false)) return false;
    if (!validGateHash(obj.get("port_hash") orelse return false)) return false;

    const fuzz_passed = obj.get("fuzz_passed") orelse return false;
    if (fuzz_passed != .integer or fuzz_passed.integer < 0) return false;
    const fuzz_failed = obj.get("fuzz_failed") orelse return false;
    if (fuzz_failed != .integer or fuzz_failed.integer < 0) return false;
    const stale = obj.get("stale") orelse return false;
    if (stale != .bool) return false;

    if (passed.bool) {
        if (obj.get("error") != null) return false;
    } else {
        const err_obj = obj.get("error") orelse return false;
        if (!validGateError(err_obj)) return false;
    }
    return true;
}

/// Copies only the whitelisted, validated gate evidence fields into a fresh
/// object so report artifacts never embed arbitrary raw evidence content.
pub fn sanitizeGateEvidence(arena: std.mem.Allocator, doc: std.json.Value) !std.json.Value {
    const obj = doc.object;
    var out = tool.object();
    try tool.putInt(&out, arena, "v", 1);
    try tool.putString(&out, arena, "tool", "gate");
    try tool.putString(&out, arena, "unit", (obj.get("unit") orelse return error.InvalidGate).string);
    try tool.putBool(&out, arena, "passed", (obj.get("passed") orelse return error.InvalidGate).bool);
    var checks_out = tool.array(arena);
    for ((obj.get("checks") orelse return error.InvalidGate).array.items) |check| {
        var clean = tool.object();
        try tool.putString(&clean, arena, "id", (tool.get(check, "id") orelse return error.InvalidGate).string);
        try tool.putString(&clean, arena, "status", (tool.get(check, "status") orelse return error.InvalidGate).string);
        const details = tool.get(check, "details") orelse return error.InvalidGate;
        if (!validGateDetails(details)) return error.InvalidGate;
        try tool.put(&clean, arena, "details", details);
        try tool.append(&checks_out, clean);
    }
    try tool.put(&out, arena, "checks", checks_out);
    try putNullableString(&out, arena, "cases_hash", obj.get("cases_hash") orelse return error.InvalidGate);
    try putNullableString(&out, arena, "fuzz_cases_hash", obj.get("fuzz_cases_hash") orelse return error.InvalidGate);
    try putNullableString(&out, arena, "port_hash", obj.get("port_hash") orelse return error.InvalidGate);
    try tool.putInt(&out, arena, "fuzz_passed", (obj.get("fuzz_passed") orelse return error.InvalidGate).integer);
    try tool.putInt(&out, arena, "fuzz_failed", (obj.get("fuzz_failed") orelse return error.InvalidGate).integer);
    try tool.putBool(&out, arena, "stale", (obj.get("stale") orelse return error.InvalidGate).bool);
    if (obj.get("error")) |err_value| {
        var clean_err = tool.object();
        try tool.putString(&clean_err, arena, "code", (tool.get(err_value, "code") orelse return error.InvalidGate).string);
        try tool.putString(&clean_err, arena, "message", (tool.get(err_value, "message") orelse return error.InvalidGate).string);
        if (tool.get(err_value, "hint")) |hint| {
            try tool.putString(&clean_err, arena, "hint", hint.string);
        }
        try tool.put(&out, arena, "error", clean_err);
    }
    return out;
}

fn putNullableString(obj: *std.json.Value, arena: std.mem.Allocator, key: []const u8, value: std.json.Value) !void {
    if (value == .null) {
        try tool.put(obj, arena, key, .null);
    } else {
        try tool.putString(obj, arena, key, value.string);
    }
}

pub const ReplayCounts = struct { passed: i64, total: i64 };

pub fn recordedReplayCounts(evidence: ?std.json.Value) ?ReplayCounts {
    const check = findCheck(evidence, "replay") orelse return null;
    const details = tool.get(check, "details") orelse return null;
    const passed = tool.getInt(details, "passed") orelse return null;
    const total = tool.getInt(details, "total") orelse return null;
    if (passed < 0 or total < 0) return null;
    return .{ .passed = passed, .total = total };
}

pub fn recordedSourceHash(
    allocator: std.mem.Allocator,
    io: std.Io,
    recorded_path: []const u8,
) !?[]const u8 {
    const bytes = (try readFileIfExists(io, allocator, recorded_path, 64 * 1024 * 1024)) orelse return null;
    var lines = std.mem.splitScalar(u8, bytes, '\n');
    var saw_case = false;
    var hash_value: ?[]const u8 = null;
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, std.mem.trimEnd(u8, raw_line, "\r"), " \t");
        if (line.len == 0) continue;
        const parsed = parseJson(allocator, line) orelse return null;
        if (parsed != .object) return null;
        const meta = tool.get(parsed, "meta") orelse return null;
        if (meta != .object) return null;
        const source_hash = tool.getString(meta, "source_hash") orelse return null;
        if (!isSha256Prefixed(source_hash)) return null;
        if (!saw_case) {
            saw_case = true;
            hash_value = source_hash;
        } else if (!std.mem.eql(u8, hash_value.?, source_hash)) {
            return null;
        }
    }
    return hash_value;
}

pub fn currentSourceHash(
    arena: std.mem.Allocator,
    io: std.Io,
    source_paths: []const []const u8,
) ?[]const u8 {
    if (source_paths.len == 0) return null;
    return hash.filesSha256(arena, io, source_paths) catch null;
}

/// Hashes the source bundle only after resolving every path through the
/// realpath jail. Any missing, escaping, or non-regular source returns null.
pub fn currentSourceHashWithin(
    arena: std.mem.Allocator,
    io: std.Io,
    root: []const u8,
    source_paths: []const []const u8,
) ?[]const u8 {
    if (source_paths.len == 0) return null;
    const resolved = arena.alloc([]const u8, source_paths.len) catch return null;
    for (source_paths, 0..) |source_path, index| {
        resolved[index] = path_jail.resolveInputFile(arena, io, root, source_path) catch return null;
    }
    return hash.filesSha256(arena, io, resolved) catch null;
}

pub fn lineCount(bytes: []const u8) usize {
    var count: usize = 0;
    var lines = std.mem.splitScalar(u8, bytes, '\n');
    while (lines.next()) |line| {
        if (std.mem.trim(u8, line, " \t\r").len > 0) count += 1;
    }
    return count;
}

/// Path-prefix containment with a component boundary, case-insensitive on
/// Windows. Both paths may be relative or absolute as long as they use the
/// same base.
pub fn pathWithin(base: []const u8, candidate: []const u8) bool {
    return path_jail.pathWithin(base, candidate);
}

/// Resolves a workspace root to a canonical absolute path and checks that it
/// exists and is a directory. Returns null when missing/not a directory; errors
/// on I/O. Symlinks/junctions in the root are resolved.
pub fn resolveRoot(
    ctx: *tool.Context,
    requested: []const u8,
) !?[]const u8 {
    return path_jail.canonicalRoot(ctx.arena, ctx.io, requested);
}

pub fn joinRelative(arena: std.mem.Allocator, prefix: []const u8, name: []const u8) ![]const u8 {
    const clean = std.mem.trim(u8, prefix, "/\\");
    if (clean.len == 0 or std.mem.eql(u8, clean, ".")) return arena.dupe(u8, name);
    var out: std.array_list.Managed(u8) = .init(arena);
    for (clean) |ch| try out.append(if (ch == '\\') '/' else ch);
    try out.append('/');
    try out.appendSlice(name);
    return out.toOwnedSlice();
}

test "pathWithin enforces component boundaries and pathWithin third arg" {
    try std.testing.expect(pathWithin("E:/Work/zig-anything", "E:/Work/zig-anything/zig/RULES.md"));
    try std.testing.expect(!pathWithin("E:/Work/zig-anything", "E:/Work/zig-anything2/zig/RULES.md"));
    try std.testing.expect(pathWithin("E:\\Work\\zig-anything", "E:/Work/zig-anything/zig/RULES.md"));
}

test "proof level derives from gate checks" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const passed_doc = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"passed\":true,\"stale\":false}",
        .{ .allocate = .alloc_always },
    );
    try std.testing.expectEqualStrings("L5", proofLevel(passed_doc));
    const stale_doc = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"passed\":true,\"stale\":true}",
        .{ .allocate = .alloc_always },
    );
    try std.testing.expectEqualStrings("L0", proofLevel(stale_doc));
    try std.testing.expectEqualStrings("L0", proofLevel(null));
}

test "recordedSourceHash rejects mixed source hashes" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try std.fs.path.join(arena, &.{ ".zig-cache/tmp", tmp.sub_path[0..], "mixed.jsonl" });
    const hash_a = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
    const hash_b = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    const line_a = try std.fmt.allocPrint(
        arena,
        "{{\"v\":1,\"meta\":{{\"source_hash\":\"{s}\"}}}}\n",
        .{hash_a},
    );
    const line_b = try std.fmt.allocPrint(
        arena,
        "{{\"v\":1,\"meta\":{{\"source_hash\":\"{s}\"}}}}\n",
        .{hash_b},
    );
    const mixed = try std.fmt.allocPrint(arena, "{s}{s}", .{ line_a, line_b });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = mixed });
    try std.testing.expect((try recordedSourceHash(arena, io, path)) == null);

    const same = try std.fmt.allocPrint(arena, "{s}{s}", .{ line_a, line_a });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = same });
    const hash_value = (try recordedSourceHash(arena, io, path)).?;
    try std.testing.expectEqualStrings(hash_a, hash_value);
}

test "validGateEvidence rejects deeply nested details" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var gate = std.array_list.Managed(u8).init(arena);
    try gate.appendSlice("{\"v\":1,\"tool\":\"gate\",\"unit\":\"slugify\",\"passed\":true,\"checks\":[{\"id\":\"replay\",\"status\":\"pass\",\"details\":");
    for (0..300) |_| try gate.appendSlice("{\"a\":");
    try gate.appendSlice("1");
    for (0..300) |_| try gate.append('}');
    try gate.appendSlice("}],\"cases_hash\":null,\"fuzz_cases_hash\":null,\"fuzz_passed\":0,\"fuzz_failed\":0,\"port_hash\":null,\"stale\":false}");
    const deep_doc = parseJson(arena, gate.items).?;
    try std.testing.expect(!validGateEvidence(deep_doc, "slugify"));

    const shallow_doc = parseJson(
        arena,
        "{\"v\":1,\"tool\":\"gate\",\"unit\":\"slugify\",\"passed\":true,\"checks\":[{\"id\":\"replay\",\"status\":\"pass\",\"details\":{\"passed\":1,\"total\":1}}],\"cases_hash\":null,\"fuzz_cases_hash\":null,\"fuzz_passed\":0,\"fuzz_failed\":0,\"port_hash\":null,\"stale\":false}",
    ).?;
    try std.testing.expect(validGateEvidence(shallow_doc, "slugify"));
}
