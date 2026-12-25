//! Minimal unit registry for the MCP tool layer.
//!
//! A unit maps a logical name to a cases file and the two driver commands.
//! Paths are resolved against a caller-supplied workspace root; nothing here
//! calls `setCwd`, so concurrent MCP requests cannot change each other's
//! relative paths.
//!
//! The registry currently exposes `slugify` and the `echo`/`echo-bool` fuzz
//! fixtures. Unknown units return `error.UnknownUnit`, which tools map to
//! `ZA_E_NOT_FOUND`.

const std = @import("std");
const builtin = @import("builtin");
const path_jail = @import("path_jail.zig");

/// Build/test matrix entries used by the gate. `displayName` is the value
/// passed to `-Doptimize=`; `checkSuffix` is the stable evidence id suffix.
pub const BuildMode = enum {
    debug,
    release_safe,
    release_fast,

    pub fn displayName(self: BuildMode) []const u8 {
        return switch (self) {
            .debug => "Debug",
            .release_safe => "ReleaseSafe",
            .release_fast => "ReleaseFast",
        };
    }

    pub fn checkSuffix(self: BuildMode) []const u8 {
        return switch (self) {
            .debug => "debug",
            .release_safe => "safe",
            .release_fast => "fast",
        };
    }
};

pub const Unit = struct {
    name: []const u8,
    /// Relative to the workspace root.
    cases_rel: []const u8,
    recorded_cases_rel: []const u8,
    fuzz_cases_rel: []const u8,
    lock_rel: []const u8,
    cheat_literals_rel: []const u8,
    cheat_tests_rel: []const u8,
    evidence_rel: []const u8,
    original_rel: []const u8,
    /// Original source bundle used for `meta.source_hash`: driver + local
    /// modules, in a stable order.
    source_rels: []const []const u8,
    /// Binary path without the host executable suffix.
    port_rel: []const u8,
    /// Zig build directory used by gate build/test checks. Null skips those
    /// checks for units without a Zig build.
    build_rel: ?[]const u8 = null,
    /// Build/test matrix used by gate. The gate tool accepts an optional
    /// `build_matrix` argument to override this per call.
    gate_modes: []const BuildMode = &.{ .debug, .release_safe },
    /// Case meta values required by case.schema.json.
    lang: []const u8,
    runtime: []const u8,
    /// Function fuzzed by the generator.
    fuzz_fn: []const u8,
    /// Argument generator strategy for this unit.
    fuzz_kind: FuzzKind,
    /// Protocol cases may intentionally omit `fn`, while the case schema
    /// requires a string. The recorded envelope stores this placeholder and
    /// tags it `missing-fn`; replay omits `fn` from the wire request.
    missing_fn_placeholder: ?[]const u8 = null,
};

pub const registry = [_]Unit{
    .{
        .name = "slugify",
        .cases_rel = "fixtures/slugify/cases/cases.jsonl",
        .recorded_cases_rel = "fixtures/slugify/cases/cases.recorded.jsonl",
        .fuzz_cases_rel = "fixtures/slugify/cases/cases.fuzz.jsonl",
        .lock_rel = "fixtures/slugify/cases/cases.lock.json",
        .cheat_literals_rel = "fixtures/slugify/cheat/literals.lock.json",
        .cheat_tests_rel = "fixtures/slugify/cheat/tests.lock.json",
        .evidence_rel = "fixtures/slugify/evidence/gate.json",
        .original_rel = "fixtures/slugify/python/driver.py",
        .source_rels = &.{
            "fixtures/slugify/python/driver.py",
            "fixtures/slugify/python/slugify.py",
        },
        .port_rel = "fixtures/slugify/zig/zig-out/bin/slugify-port",
        .build_rel = "fixtures/slugify/zig",
        .lang = "python",
        .runtime = "CPython",
        .fuzz_fn = "slugify",
        .fuzz_kind = .string,
        .missing_fn_placeholder = "__missing__",
    },
    .{
        .name = "echo",
        .cases_rel = "fixtures/echo/cases/cases.jsonl",
        .recorded_cases_rel = "fixtures/echo/cases/cases.recorded.jsonl",
        .fuzz_cases_rel = "fixtures/echo/cases/cases.fuzz.jsonl",
        .lock_rel = "fixtures/echo/cases/cases.lock.json",
        .cheat_literals_rel = "fixtures/echo/cheat/literals.lock.json",
        .cheat_tests_rel = "fixtures/echo/cheat/tests.lock.json",
        .evidence_rel = "fixtures/echo/evidence/gate.json",
        .original_rel = "fixtures/echo/python/driver.py",
        .source_rels = &.{"fixtures/echo/python/driver.py"},
        .port_rel = "fixtures/echo/zig/zig-out/bin/echo-port",
        .build_rel = "fixtures/echo/zig",
        .lang = "python",
        .runtime = "CPython",
        .fuzz_fn = "echo",
        .fuzz_kind = .int,
        .missing_fn_placeholder = "__missing__",
    },
    .{
        .name = "echo-bool",
        .cases_rel = "fixtures/echo/cases/cases.jsonl",
        .recorded_cases_rel = "fixtures/echo/cases/cases.echo-bool.recorded.jsonl",
        .fuzz_cases_rel = "fixtures/echo/cases/cases.echo-bool.fuzz.jsonl",
        .lock_rel = "fixtures/echo/cases/cases.echo-bool.lock.json",
        .cheat_literals_rel = "fixtures/echo/cheat/literals.echo-bool.lock.json",
        .cheat_tests_rel = "fixtures/echo/cheat/tests.echo-bool.lock.json",
        .evidence_rel = "fixtures/echo/evidence/gate.echo-bool.json",
        .original_rel = "fixtures/echo/python/driver.py",
        .source_rels = &.{"fixtures/echo/python/driver.py"},
        .port_rel = "fixtures/echo/zig/zig-out/bin/echo-port",
        .build_rel = "fixtures/echo/zig",
        .lang = "python",
        .runtime = "CPython",
        .fuzz_fn = "echo",
        .fuzz_kind = .bool,
        .missing_fn_placeholder = "__missing__",
    },
    .{
        .name = "echo-float",
        .cases_rel = "fixtures/echo/cases/cases.echo-float.jsonl",
        .recorded_cases_rel = "fixtures/echo/cases/cases.echo-float.recorded.jsonl",
        .fuzz_cases_rel = "fixtures/echo/cases/cases.echo-float.fuzz.jsonl",
        .lock_rel = "fixtures/echo/cases/cases.echo-float.lock.json",
        .cheat_literals_rel = "fixtures/echo/cheat/literals.echo-float.lock.json",
        .cheat_tests_rel = "fixtures/echo/cheat/tests.echo-float.lock.json",
        .evidence_rel = "fixtures/echo/evidence/gate.echo-float.json",
        .original_rel = "fixtures/echo/python/driver.py",
        .source_rels = &.{"fixtures/echo/python/driver.py"},
        .port_rel = "fixtures/echo/zig/zig-out/bin/echo-port",
        .build_rel = "fixtures/echo/zig",
        .lang = "python",
        .runtime = "CPython",
        .fuzz_fn = "echo",
        .fuzz_kind = .float,
        .missing_fn_placeholder = "__missing__",
    },
};

pub const FuzzKind = enum { string, int, bool, float };

pub const Cases = enum { primary, recorded };

/// Which inputs a caller needs. Record does not need the port; recorded diff
/// does not need the original driver.
pub const Needs = struct {
    cases: Cases = .primary,
    original: bool = true,
    port: bool = true,
};

pub fn find(name: []const u8) ?*const Unit {
    for (&registry) |*unit| {
        if (std.mem.eql(u8, unit.name, name)) return unit;
    }
    return null;
}

pub const Resolved = struct {
    /// Registry name (static storage).
    unit: []const u8,
    /// Absolute workspace root.
    root: []const u8,
    /// Absolute path of the selected cases file.
    cases_path: []const u8,
    /// Absolute output path for recorded cases.
    recorded_cases_path: []const u8,
    fuzz_cases_path: []const u8,
    lock_path: []const u8,
    cheat_literals_path: []const u8,
    cheat_tests_path: []const u8,
    evidence_path: []const u8,
    original_argv: []const []const u8,
    source_paths: []const []const u8,
    port_argv: []const []const u8,
    build_path: ?[]const u8,
    gate_modes: []const BuildMode,
    lang: []const u8,
    runtime: []const u8,
    fuzz_fn: []const u8,
    fuzz_kind: FuzzKind,
    missing_fn_placeholder: ?[]const u8,
};

/// Resolves a unit against `requested_root`, which may be relative to the
/// server's current directory or absolute. The returned strings are allocated
/// from `allocator` (normally the request arena).
///
/// Filesystem checks are deliberately shallow and only establish that the
/// fixture inputs and built port exist. They never change the process
/// working directory.
pub fn resolve(
    allocator: std.mem.Allocator,
    io: std.Io,
    requested_root: []const u8,
    unit_name: []const u8,
    needs: Needs,
) !Resolved {
    return resolveWithPython(allocator, io, requested_root, unit_name, needs, null);
}

/// Resolves a unit with an optional original-driver interpreter override.
/// MCP tools pass the `PYTHON` environment value so record/diff use the same
/// interpreter as the fixture-test `-Dpython` option.
pub fn resolveWithPython(
    allocator: std.mem.Allocator,
    io: std.Io,
    requested_root: []const u8,
    unit_name: []const u8,
    needs: Needs,
    python_exe: ?[]const u8,
) !Resolved {
    const unit = find(unit_name) orelse return error.UnknownUnit;
    if (requested_root.len == 0) return error.EmptyRoot;

    const root = (try path_jail.canonicalRoot(allocator, io, requested_root)) orelse return error.RootNotFound;

    const selected_cases_rel = switch (needs.cases) {
        .primary => unit.cases_rel,
        .recorded => unit.recorded_cases_rel,
    };
    const cases_candidate = try std.fs.path.join(allocator, &.{ root, selected_cases_rel });
    const cases_path = path_jail.resolveInputFile(allocator, io, root, cases_candidate) catch |err| switch (err) {
        error.PathOutsideRoot => return error.PathOutsideRoot,
        error.PathNotFound, error.IsDirectory, error.NotRegularFile => return error.CaseFileNotFound,
        else => return err,
    };

    const recorded_cases_path = try std.fs.path.join(allocator, &.{ root, unit.recorded_cases_rel });
    const fuzz_cases_path = try std.fs.path.join(allocator, &.{ root, unit.fuzz_cases_rel });
    const lock_path = try std.fs.path.join(allocator, &.{ root, unit.lock_rel });
    const cheat_literals_path = try std.fs.path.join(allocator, &.{ root, unit.cheat_literals_rel });
    const cheat_tests_path = try std.fs.path.join(allocator, &.{ root, unit.cheat_tests_rel });
    const evidence_path = try std.fs.path.join(allocator, &.{ root, unit.evidence_rel });

    const source_paths = try allocator.alloc([]const u8, unit.source_rels.len);
    var original_path: []const u8 = "";
    for (unit.source_rels, 0..) |relative, index| {
        const candidate = try std.fs.path.join(allocator, &.{ root, relative });
        if (needs.original) {
            source_paths[index] = path_jail.resolveInputFile(allocator, io, root, candidate) catch |err| switch (err) {
                error.PathOutsideRoot => return error.PathOutsideRoot,
                error.PathNotFound, error.IsDirectory, error.NotRegularFile => return error.OriginalDriverNotFound,
                else => return err,
            };
        } else {
            source_paths[index] = candidate;
        }
        if (std.mem.eql(u8, relative, unit.original_rel)) original_path = source_paths[index];
    }
    if (original_path.len == 0) {
        const candidate = try std.fs.path.join(allocator, &.{ root, unit.original_rel });
        if (needs.original) {
            original_path = path_jail.resolveInputFile(allocator, io, root, candidate) catch |err| switch (err) {
                error.PathOutsideRoot => return error.PathOutsideRoot,
                error.PathNotFound, error.IsDirectory, error.NotRegularFile => return error.OriginalDriverNotFound,
                else => return err,
            };
        } else {
            original_path = candidate;
        }
    }

    const port_relative = if (builtin.os.tag == .windows)
        try std.fmt.allocPrint(allocator, "{s}.exe", .{unit.port_rel})
    else
        unit.port_rel;
    const port_candidate = try std.fs.path.join(allocator, &.{ root, port_relative });
    const port_path = if (needs.port) blk: {
        break :blk path_jail.resolveInputFile(allocator, io, root, port_candidate) catch |err| switch (err) {
            error.PathOutsideRoot => return error.PathOutsideRoot,
            error.PathNotFound, error.IsDirectory, error.NotRegularFile => return error.PortNotBuilt,
            else => return err,
        };
    } else port_candidate;

    const original_argv = try allocator.alloc([]const u8, 2);
    original_argv[0] = if (python_exe) |value|
        if (value.len > 0) value else defaultPython()
    else
        defaultPython();
    original_argv[1] = original_path;

    const port_argv = try allocator.dupe([]const u8, &.{port_path});

    return .{
        .unit = unit.name,
        .root = root,
        .cases_path = cases_path,
        .recorded_cases_path = recorded_cases_path,
        .fuzz_cases_path = fuzz_cases_path,
        .lock_path = lock_path,
        .cheat_literals_path = cheat_literals_path,
        .cheat_tests_path = cheat_tests_path,
        .evidence_path = evidence_path,
        .original_argv = original_argv,
        .source_paths = source_paths,
        .port_argv = port_argv,
        .build_path = if (unit.build_rel) |relative|
            try std.fs.path.join(allocator, &.{ root, relative })
        else
            null,
        .gate_modes = unit.gate_modes,
        .lang = unit.lang,
        .runtime = unit.runtime,
        .fuzz_fn = unit.fuzz_fn,
        .fuzz_kind = unit.fuzz_kind,
        .missing_fn_placeholder = unit.missing_fn_placeholder,
    };
}

fn defaultPython() []const u8 {
    return if (builtin.os.tag == .windows) "python" else "python3";
}

fn resolveRoot(
    allocator: std.mem.Allocator,
    io: std.Io,
    requested_root: []const u8,
) ![]u8 {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const canonical = (try path_jail.canonicalRoot(arena_state.allocator(), io, requested_root)) orelse return error.RootNotFound;
    return allocator.dupe(u8, canonical);
}

test "registry supports slugify/echo and rejects unknown units" {
    try std.testing.expect(find("slugify") != null);
    try std.testing.expect(find("echo") != null);
    try std.testing.expect(find("missing") == null);
    try std.testing.expectEqualStrings("slugify", find("slugify").?.name);
    try std.testing.expect(std.mem.endsWith(u8, find("slugify").?.recorded_cases_rel, ".recorded.jsonl"));
    try std.testing.expectEqualStrings("python", find("slugify").?.lang);
    try std.testing.expectEqualStrings("__missing__", find("slugify").?.missing_fn_placeholder.?);
    try std.testing.expectEqual(FuzzKind.string, find("slugify").?.fuzz_kind);
    try std.testing.expectEqualStrings("echo", find("echo").?.fuzz_fn);
    try std.testing.expectEqual(FuzzKind.int, find("echo").?.fuzz_kind);
    try std.testing.expectEqual(FuzzKind.bool, find("echo-bool").?.fuzz_kind);
    try std.testing.expectEqual(FuzzKind.float, find("echo-float").?.fuzz_kind);
    try std.testing.expectEqualSlices(
        BuildMode,
        &.{ .debug, .release_safe },
        find("slugify").?.gate_modes,
    );
}

test "build modes map to Zig optimize names and evidence suffixes" {
    try std.testing.expectEqualStrings("Debug", BuildMode.debug.displayName());
    try std.testing.expectEqualStrings("ReleaseSafe", BuildMode.release_safe.displayName());
    try std.testing.expectEqualStrings("ReleaseFast", BuildMode.release_fast.displayName());
    try std.testing.expectEqualStrings("debug", BuildMode.debug.checkSuffix());
    try std.testing.expectEqualStrings("safe", BuildMode.release_safe.checkSuffix());
    try std.testing.expectEqualStrings("fast", BuildMode.release_fast.checkSuffix());
}

test "resolve rejects an unknown unit before touching the filesystem" {
    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();

    try std.testing.expectError(
        error.UnknownUnit,
        resolve(std.testing.allocator, threaded.io(), ".", "missing", .{}),
    );
}

test "resolveRoot returns an absolute path" {
    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();

    const root = try resolveRoot(std.testing.allocator, threaded.io(), ".");
    defer std.testing.allocator.free(root);
    try std.testing.expect(std.fs.path.isAbsolute(root));
}
