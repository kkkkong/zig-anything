//! Cases lock verification and explicit generation (PR21).
//!
//! The lock is a drift detector, not a signature: it proves that the recorded
//! case ids and bytes still match the reviewed snapshot. Gate only reads it;
//! the `lock` tool is the explicit write path.

const std = @import("std");
const runner_core = @import("runner_core");
const atomic_write = @import("atomic_write.zig");

const hash = runner_core.hash;

pub const max_lock_bytes: usize = 4 * 1024 * 1024;

pub const Lock = struct {
    v: u32,
    unit: []const u8,
    ids: []const []const u8,
    cases_hash: []const u8,
};

pub const Mismatch = union(enum) {
    unit: struct { lock: []const u8 },
    cases_hash: struct { lock: []const u8, actual: []const u8 },
    id_count: struct { lock: usize, actual: usize },
    id: struct { index: usize, lock: []const u8, actual: []const u8 },
};

pub const Outcome = union(enum) {
    missing,
    ok: struct { ids: usize },
    malformed: []const u8,
    mismatch: Mismatch,
};

pub fn verifyFile(
    allocator: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
    unit: []const u8,
    ids: []const []const u8,
    cases_hash: []const u8,
) !Outcome {
    const bytes = std.Io.Dir.cwd().readFileAlloc(
        io,
        path,
        allocator,
        .limited(max_lock_bytes),
    ) catch |err| switch (err) {
        error.FileNotFound => return .missing,
        else => return err,
    };
    return verifyBytes(allocator, bytes, unit, ids, cases_hash);
}

pub fn verifyBytes(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    unit: []const u8,
    ids: []const []const u8,
    cases_hash: []const u8,
) !Outcome {
    const lock = std.json.parseFromSliceLeaky(Lock, allocator, bytes, .{}) catch |err| {
        return .{ .malformed = try std.fmt.allocPrint(
            allocator,
            "invalid JSON: {s}",
            .{@errorName(err)},
        ) };
    };

    if (lock.v != 1) {
        return .{ .malformed = try std.fmt.allocPrint(
            allocator,
            "unsupported v={d}",
            .{lock.v},
        ) };
    }
    if (lock.unit.len == 0) return .{ .malformed = "unit is empty" };
    if (!isSha256(lock.cases_hash)) {
        return .{ .malformed = "cases_hash is not a sha256 digest" };
    }
    for (lock.ids, 0..) |id, index| {
        if (!isSha256(id)) {
            return .{ .malformed = try std.fmt.allocPrint(
                allocator,
                "ids[{d}] is not a sha256 id",
                .{index},
            ) };
        }
    }

    if (!std.mem.eql(u8, lock.unit, unit)) {
        return .{ .mismatch = .{ .unit = .{ .lock = lock.unit } } };
    }
    if (!std.mem.eql(u8, lock.cases_hash, cases_hash)) {
        return .{ .mismatch = .{ .cases_hash = .{
            .lock = lock.cases_hash,
            .actual = cases_hash,
        } } };
    }
    if (lock.ids.len != ids.len) {
        return .{ .mismatch = .{ .id_count = .{
            .lock = lock.ids.len,
            .actual = ids.len,
        } } };
    }
    for (lock.ids, ids, 0..) |locked, actual, index| {
        if (!std.mem.eql(u8, locked, actual)) {
            return .{ .mismatch = .{ .id = .{
                .index = index,
                .lock = locked,
                .actual = actual,
            } } };
        }
    }
    return .{ .ok = .{ .ids = lock.ids.len } };
}

pub fn writeFile(
    allocator: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
    unit: []const u8,
    ids: []const []const u8,
    cases_hash: []const u8,
) !void {
    const lock: Lock = .{
        .v = 1,
        .unit = unit,
        .ids = ids,
        .cases_hash = cases_hash,
    };
    const json = try std.json.Stringify.valueAlloc(
        allocator,
        lock,
        .{ .whitespace = .indent_2 },
    );
    const bytes = try std.fmt.allocPrint(allocator, "{s}\n", .{json});

    if (std.fs.path.dirname(path)) |directory| {
        try std.Io.Dir.cwd().createDirPath(io, directory);
    }
    try atomic_write.writeFile(io, allocator, path, bytes);
}

fn isSha256(text: []const u8) bool {
    const prefix = "sha256:";
    if (!std.mem.startsWith(u8, text, prefix)) return false;
    const digest = text[prefix.len..];
    if (digest.len != 64) return false;
    for (digest) |byte| {
        if (!std.ascii.isHex(byte)) return false;
    }
    return true;
}

const TestIds = [_][]const u8{
    "sha256:1111111111111111111111111111111111111111111111111111111111111111",
    "sha256:2222222222222222222222222222222222222222222222222222222222222222",
};

const TestHash =
    "sha256:3333333333333333333333333333333333333333333333333333333333333333";

fn testPath(allocator: std.mem.Allocator, sub_path: []const u8) ![]const u8 {
    return std.fs.path.join(allocator, &.{ ".zig-cache/tmp", sub_path, "cases.lock.json" });
}

test "lock writer round-trips through verification" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const path = try testPath(arena, tmp.sub_path[0..]);
    try writeFile(arena, io, path, "slugify", &TestIds, TestHash);

    const outcome = try verifyFile(arena, io, path, "slugify", &TestIds, TestHash);
    try std.testing.expectEqual(std.meta.Tag(Outcome).ok, std.meta.activeTag(outcome));
    const ok = outcome.ok;
    try std.testing.expectEqual(@as(usize, 2), ok.ids);

    const bytes = try std.Io.Dir.cwd().readFileAlloc(
        io,
        path,
        arena,
        .limited(max_lock_bytes),
    );
    try std.testing.expect(std.mem.startsWith(u8, bytes, "{\n  \"v\": 1,"));
    try std.testing.expect(std.mem.endsWith(u8, bytes, "}\n"));
    try std.testing.expect(std.mem.indexOf(u8, bytes, "\r\n") == null);
}

test "missing lock is a skip outcome" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();

    const path = try testPath(arena, tmp.sub_path[0..]);
    const outcome = try verifyFile(arena, threaded.io(), path, "slugify", &TestIds, TestHash);
    try std.testing.expectEqual(std.meta.Tag(Outcome).missing, std.meta.activeTag(outcome));
}

test "malformed locks fail closed" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const cases = [_][]const u8{
        "{",
        "{\"v\":2,\"unit\":\"slugify\",\"ids\":[],\"cases_hash\":\"" ++ TestHash ++ "\"}",
        "{\"v\":1,\"unit\":\"slugify\",\"ids\":[],\"cases_hash\":\"sha256:xyz\"}",
        "{\"v\":1,\"unit\":\"slugify\",\"ids\":[\"bad\"],\"cases_hash\":\"" ++ TestHash ++ "\"}",
    };
    for (cases) |bytes| {
        const outcome = try verifyBytes(arena, bytes, "slugify", &.{}, TestHash);
        try std.testing.expectEqual(
            std.meta.Tag(Outcome).malformed,
            std.meta.activeTag(outcome),
        );
    }
}

test "committed slugify lock matches the recorded cases" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const cases_bytes = std.Io.Dir.cwd().readFileAlloc(
        io,
        "fixtures/slugify/cases/cases.recorded.jsonl",
        arena,
        .limited(256 * 1024 * 1024),
    ) catch return error.SkipZigTest;
    const lock_path = "fixtures/slugify/cases/cases.lock.json";

    var ids: std.array_list.Managed([]const u8) = .init(arena);
    var lines = std.mem.splitScalar(u8, cases_bytes, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, std.mem.trimEnd(u8, raw_line, "\r"), " \t");
        if (line.len == 0) continue;
        const value = try std.json.parseFromSliceLeaky(
            std.json.Value,
            arena,
            line,
            .{ .allocate = .alloc_always },
        );
        try ids.append(value.object.get("id").?.string);
    }

    const cases_hash = try hash.bytesSha256(arena, cases_bytes);
    const outcome = try verifyFile(arena, io, lock_path, "slugify", ids.items, cases_hash);
    try std.testing.expectEqual(std.meta.Tag(Outcome).ok, std.meta.activeTag(outcome));
    try std.testing.expectEqual(@as(usize, 21), outcome.ok.ids);
}

test "lock mismatches report unit, hash, count, and ids" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const valid = try std.json.Stringify.valueAlloc(
        arena,
        Lock{ .v = 1, .unit = "slugify", .ids = &TestIds, .cases_hash = TestHash },
        .{},
    );

    const unit_outcome = try verifyBytes(arena, valid, "echo", &TestIds, TestHash);
    try std.testing.expectEqual(
        std.meta.Tag(Outcome).mismatch,
        std.meta.activeTag(unit_outcome),
    );
    try std.testing.expectEqualStrings("slugify", unit_outcome.mismatch.unit.lock);

    const other_hash =
        "sha256:4444444444444444444444444444444444444444444444444444444444444444";
    const hash_outcome = try verifyBytes(arena, valid, "slugify", &TestIds, other_hash);
    try std.testing.expectEqualStrings(
        TestHash,
        hash_outcome.mismatch.cases_hash.lock,
    );

    const fewer = [_][]const u8{TestIds[0]};
    const count_outcome = try verifyBytes(arena, valid, "slugify", &fewer, TestHash);
    try std.testing.expectEqual(@as(usize, 2), count_outcome.mismatch.id_count.lock);
    try std.testing.expectEqual(@as(usize, 1), count_outcome.mismatch.id_count.actual);

    const swapped = [_][]const u8{ TestIds[1], TestIds[0] };
    const id_outcome = try verifyBytes(arena, valid, "slugify", &swapped, TestHash);
    try std.testing.expectEqual(@as(usize, 0), id_outcome.mismatch.id.index);
    try std.testing.expectEqualStrings(TestIds[0], id_outcome.mismatch.id.lock);
    try std.testing.expectEqualStrings(TestIds[1], id_outcome.mismatch.id.actual);
}
