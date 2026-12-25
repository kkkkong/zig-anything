//! Shared translation from `runner_core.diff.Result` to JSON arrays/objects.

const std = @import("std");
const tool = @import("tool.zig");
const runner_core = @import("runner_core");

const diff = runner_core.diff;

const MismatchOut = struct {
    signature: []const u8,
    kind: []const u8,
    path: []const u8,
    expected: std.json.Value,
    actual: std.json.Value,
    count: u64,
    first_case: []const u8,
    context: []const u8,
    repro: []const u8,
};

const DiffOut = struct {
    unit: []const u8,
    total: u64,
    passed: u64,
    failed: u64,
    skipped: u64,
    mismatches: []const MismatchOut,
    coverage: diff.Coverage,
    port_hash: []const u8,
    stale: bool,
};

pub fn resultData(arena: std.mem.Allocator, result: *const diff.Result) !std.json.Value {
    const output = try toOutput(arena, result);
    const bytes = try std.json.Stringify.valueAlloc(arena, output, .{});
    return std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        bytes,
        .{ .allocate = .alloc_always },
    );
}

/// Fuzz-shaped mismatch list with an optional provenance field. The result is
/// deep-copied into `arena` before the runner result arena is released.
pub fn mismatchArray(
    arena: std.mem.Allocator,
    result: *const diff.Result,
    provenance: ?[]const u8,
) !std.json.Value {
    var array = tool.array(arena);
    for (result.mismatches) |group| {
        const expected = if (group.kind == .extra)
            try diff.absentValue(arena)
        else
            try diff.taggedValue(arena, group.expected);

        const actual = if (group.kind == .missing)
            try diff.absentValue(arena)
        else
            try diff.taggedValue(arena, group.actual);

        var item = tool.object();
        try tool.putString(&item, arena, "signature", group.signature);
        try tool.putString(&item, arena, "kind", runner_core.canonical.outputName(group.kind));
        try tool.putString(&item, arena, "path", group.path);
        try tool.put(&item, arena, "expected", expected);
        try tool.put(&item, arena, "actual", actual);
        try tool.putInt(&item, arena, "count", @intCast(group.count));
        try tool.putString(&item, arena, "first_case", group.first_case);
        try tool.putString(&item, arena, "context", group.context);
        try tool.putString(&item, arena, "repro", group.repro);
        if (provenance) |value| try tool.putString(&item, arena, "provenance", value);
        try tool.append(&array, item);
    }

    const bytes = try std.json.Stringify.valueAlloc(arena, array, .{});
    return std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        bytes,
        .{ .allocate = .alloc_always },
    );
}

fn toOutput(arena: std.mem.Allocator, result: *const diff.Result) !DiffOut {
    const mismatches = try arena.alloc(MismatchOut, result.mismatches.len);
    for (result.mismatches, 0..) |group, index| {
        const expected = if (group.kind == .extra)
            try diff.absentValue(arena)
        else
            try diff.taggedValue(arena, group.expected);

        const actual = if (group.kind == .missing)
            try diff.absentValue(arena)
        else
            try diff.taggedValue(arena, group.actual);

        mismatches[index] = .{
            .signature = group.signature,
            .kind = runner_core.canonical.outputName(group.kind),
            .path = group.path,
            .expected = expected,
            .actual = actual,
            .count = group.count,
            .first_case = group.first_case,
            .context = group.context,
            .repro = group.repro,
        };
    }

    return .{
        .unit = result.unit,
        .total = result.total,
        .passed = result.passed,
        .failed = result.failed,
        .skipped = result.skipped,
        .mismatches = mismatches,
        .coverage = result.coverage,
        .port_hash = result.port_hash,
        .stale = result.stale,
    };
}
