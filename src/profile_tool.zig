//! MCP `profile` tool (Wave 16): run a Python workload under cProfile in a
//! supervised child process and rank hot functions by inclusive time.
//!
//! The scaffold is Python-only. Workloads execute repository code as the
//! server user (trusted-workspace model; no OS sandbox or network policy).
//! Arguments are argv-only (no shell); script paths are jailed inside the
//! canonical workspace root. cProfile stats are written to a unique directory
//! under the system temp directory and removed on every path.

const std = @import("std");
const builtin = @import("builtin");
const tool = @import("tool.zig");
const path_jail = @import("path_jail.zig");
const runner_core = @import("runner_core");
const secret_redact = @import("secret_redact.zig");

const allowed_args = [_][]const u8{
    "root",
    "command",
    "lang",
    "timeout_ms",
    "allow_network",
};

const default_timeout_ms: u64 = 300_000;
const max_timeout_ms: u64 = 3_600_000;
const max_stats_bytes: usize = 8 * 1024 * 1024;
const max_stats_rows: usize = 20_000;
const max_hot_entries: usize = 100;
const max_callers: usize = 32;
const max_command_items: usize = 256;
const failure_tail_bytes: usize = 4096;
const stats_file_name = "profile.json";
const helper_file_name = "profile_helper.py";
const unsupported_command_message =
    "profile expects command [python, script.py ...], [python, -m, module ...], or [python, -c, code ...]";

// The helper is written into the private temp directory and run as a script
// (not `-c`) so sys.path[0] starts as the temp directory, never the repository
// root. Before the workload runs, its imports are done and sys.path/sys.argv
// are reset to mirror a normal `python script.py`, `python -m module`, or
// `python -c code` invocation; the helper directory is removed from sys.path.
const profile_helper =
    \\import cProfile, json, os, pstats, runpy, sys
    \\stats_path = sys.argv[1]
    \\mode = sys.argv[2]
    \\target = sys.argv[3]
    \\rest = sys.argv[4:]
    \\helper_dir = os.path.dirname(os.path.abspath(__file__))
    \\def _is_helper_dir(entry):
    \\    try:
    \\        return os.path.abspath(entry or os.getcwd()) == helper_dir
    \\    except Exception:
    \\        return False
    \\sys.path = [entry for entry in sys.path if not _is_helper_dir(entry)]
    \\if mode == "script":
    \\    sys.path.insert(0, os.path.dirname(target))
    \\    sys.argv = [target] + rest
    \\elif mode == "module":
    \\    sys.path.insert(0, os.getcwd())
    \\    sys.argv = [target] + rest
    \\else:
    \\    sys.path.insert(0, "")
    \\    sys.argv = ["-c"] + rest
    \\def _run():
    \\    if mode == "script":
    \\        runpy.run_path(target, run_name="__main__")
    \\    elif mode == "module":
    \\        runpy.run_module(target, run_name="__main__", alter_sys=True)
    \\    else:
    \\        exec(compile(target, "<string>", "exec"), {"__name__": "__main__"})
    \\prof = cProfile.Profile()
    \\prof.enable()
    \\try:
    \\    _run()
    \\finally:
    \\    prof.disable()
    \\    st = pstats.Stats(prof)
    \\    rows = []
    \\    for (fn, ln, name), (cc, nc, tt, ct, callers) in st.stats.items():
    \\        caller_rows = []
    \\        for (cfn, cln, cname) in callers.keys():
    \\            caller_rows.append({"file": cfn, "line": cln, "function": cname})
    \\        rows.append({
    \\            "file": fn, "line": ln, "function": name,
    \\            "calls": nc, "self_ms": tt * 1000.0, "inclusive_ms": ct * 1000.0,
    \\            "callers": caller_rows,
    \\        })
    \\    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
    \\    fd = os.open(stats_path, flags, 0o600)
    \\    with os.fdopen(fd, "w", encoding="utf-8") as f:
    \\        json.dump({"stats": rows}, f, separators=(",", ":"))
;

const DiagnosticPaths = struct {
    root: ?[]const u8 = null,
    interpreter: ?[]const u8 = null,
    temp_dir: ?[]const u8 = null,
    stats_path: ?[]const u8 = null,
    helper_path: ?[]const u8 = null,
};

const ParseError = error{
    OutOfMemory,
    MissingRoot,
    ExpectedRootString,
    EmptyRoot,
    MissingCommand,
    ExpectedCommandArray,
    EmptyCommand,
    TooManyCommandItems,
    ExpectedCommandString,
    CommandContainsNul,
    ExpectedString,
    InvalidLang,
    ExpectedInteger,
    OutOfRange,
    ExpectedBoolean,
    UnsupportedNetwork,
    UnsupportedCommand,
};

const Args = struct {
    root: []const u8,
    command: []const []const u8,
    lang: []const u8 = "auto",
    timeout_ms: u64 = default_timeout_ms,
    allow_network: bool = false,
};

const Workload = union(enum) {
    script: []const u8,
    module: []const u8,
    code: []const u8,
};

const Form = struct {
    workload: Workload,
    mode: []const u8,
    target: []const u8,
    extra_args: []const []const u8,
};

pub fn run(ctx: *tool.Context, args: std.json.Value) !tool.Outcome {
    if (args != .object) return usageOutcome(ctx, "arguments must be an object", .{});
    if (tool.unknownKey(args, &allowed_args)) |key| {
        return usageOutcome(ctx, "unknown argument '{s}'", .{key});
    }

    const parsed = parseArgs(ctx.arena, args) catch |err| return switch (err) {
        error.MissingRoot => usageOutcome(ctx, "root is required", .{}),
        error.ExpectedRootString => usageOutcome(ctx, "root must be a string", .{}),
        error.EmptyRoot => usageOutcome(ctx, "root must not be empty", .{}),
        error.MissingCommand => usageOutcome(ctx, "command is required", .{}),
        error.ExpectedCommandArray => usageOutcome(ctx, "command must be an array of strings", .{}),
        error.EmptyCommand => usageOutcome(ctx, "command must not be empty", .{}),
        error.TooManyCommandItems => usageOutcome(ctx, "command accepts at most {d} argv entries", .{max_command_items}),
        error.ExpectedCommandString => usageOutcome(ctx, "command must be an array of strings", .{}),
        error.CommandContainsNul => usageOutcome(ctx, "command arguments must not contain NUL bytes", .{}),
        error.ExpectedString => usageOutcome(ctx, "lang must be a string", .{}),
        error.InvalidLang => usageOutcome(
            ctx,
            "profile supports lang 'python' only in this scaffold (use 'auto' or 'python')",
            .{},
        ),
        error.ExpectedInteger => usageOutcome(ctx, "timeout_ms must be an integer", .{}),
        error.OutOfRange => usageOutcome(ctx, "timeout_ms must be between 1 and {d}", .{max_timeout_ms}),
        error.ExpectedBoolean => usageOutcome(ctx, "allow_network must be a boolean", .{}),
        error.UnsupportedNetwork => usageOutcome(
            ctx,
            "allow_network is not supported in this scaffold; profile runs workspace code without a network sandbox",
            .{},
        ),
        error.UnsupportedCommand => usageOutcome(ctx, unsupported_command_message, .{}),
        error.OutOfMemory => return error.OutOfMemory,
    };

    const root = (try path_jail.canonicalRoot(ctx.arena, ctx.io, parsed.root)) orelse {
        return tool.fail(
            "ZA_E_NOT_FOUND",
            "workspace root not found: <root>",
            "pass root as an existing workspace directory",
        );
    };

    const form = resolveForm(ctx, root, parsed.command) catch |err| return switch (err) {
        error.UnsupportedForm => usageOutcome(ctx, unsupported_command_message, .{}),
        error.ScriptEscape => usageOutcome(ctx, "command script escapes the workspace root", .{}),
        error.ScriptNotFound => blk: {
            const safe = try safeScriptDisplay(ctx.arena, root, parsed.command[1]);
            const message = try std.fmt.allocPrint(
                ctx.arena,
                "command script not found inside workspace root: {s}",
                .{safe},
            );
            break :blk tool.fail(
                "ZA_E_NOT_FOUND",
                message,
                "pass a script path relative to root or an absolute path inside root",
            );
        },
        error.OutOfMemory => return error.OutOfMemory,
        else => tool.fail(
            "ZA_E_IO",
            try std.fmt.allocPrint(ctx.arena, "cannot resolve command script: {s}", .{@errorName(err)}),
            "check that the script is readable inside root",
        ),
    };

    const workload_rel: ?[]const u8 = switch (form.workload) {
        .script => |resolved_script| path_jail.relativeToRoot(ctx.arena, root, resolved_script) catch null,
        else => null,
    };

    const temp_base = systemTempBase(ctx) orelse {
        return tool.fail(
            "ZA_E_IO",
            "system temp directory is not available",
            "set TEMP/TMP (Windows) or TMPDIR (POSIX) to an absolute writable directory",
        );
    };
    var suffix: [8]u8 = undefined;
    ctx.io.random(&suffix);
    const suffix_hex = std.fmt.bytesToHex(suffix, .lower);
    const dir_name = try std.fmt.allocPrint(ctx.arena, "za-profile-{s}", .{suffix_hex});
    const tmp_dir = try std.fs.path.join(ctx.arena, &.{ temp_base, dir_name });
    // POSIX: owner-only directory (0700, further masked by umask) because the
    // stats JSON contains repository paths/functions; Windows system temp is
    // already per-user ACL and ignores the mode.
    std.Io.Dir.createDirAbsolute(ctx.io, tmp_dir, tempDirPermissions()) catch |err| {
        return tool.fail(
            "ZA_E_IO",
            try std.fmt.allocPrint(ctx.arena, "cannot create profile temp directory: {s}", .{@errorName(err)}),
            "check TEMP/TMPDIR points to a writable directory",
        );
    };
    defer cleanupTempDir(ctx, temp_base, dir_name);
    const stats_path = try std.fs.path.join(ctx.arena, &.{ tmp_dir, stats_file_name });
    const helper_path = try std.fs.path.join(ctx.arena, &.{ tmp_dir, helper_file_name });
    std.Io.Dir.cwd().writeFile(ctx.io, .{
        .sub_path = helper_path,
        .data = profile_helper,
        .flags = .{ .permissions = tempFilePermissions() },
    }) catch |err| {
        return tool.fail(
            "ZA_E_IO",
            try std.fmt.allocPrint(ctx.arena, "cannot write profile helper: {s}", .{@errorName(err)}),
            "check TEMP/TMPDIR points to a writable directory",
        );
    };
    const paths: DiagnosticPaths = .{
        .root = root,
        .interpreter = parsed.command[0],
        .temp_dir = tmp_dir,
        .stats_path = stats_path,
        .helper_path = helper_path,
    };

    var run_argv: std.array_list.Managed([]const u8) = .init(ctx.arena);
    try run_argv.append(parsed.command[0]);
    try run_argv.append(helper_path);
    try run_argv.append(stats_path);
    try run_argv.append(form.mode);
    try run_argv.append(form.target);
    try run_argv.appendSlice(form.extra_args);

    var cmd_result = runner_core.command.run(ctx.gpa, ctx.io, .{
        .argv = run_argv.items,
        .cwd = root,
        .timeout_ms = parsed.timeout_ms,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.StreamTooLong => return profileFailure(
            ctx,
            "ZA_E_ABORT",
            "profile workload output exceeded the 1 MiB output cap",
            "reduce workload stdout/stderr output and rerun profile",
            "",
            0,
            paths,
        ),
        error.JobObjectUnavailable => return profileFailure(
            ctx,
            "ZA_E_ABORT",
            "cannot create a process-tree job object for the profile workload",
            "profile requires OS process-tree supervision",
            "",
            0,
            paths,
        ),
        error.ResumeFailed => return profileFailure(
            ctx,
            "ZA_E_ABORT",
            "cannot resume the profile workload process",
            null,
            "",
            0,
            paths,
        ),
        else => return profileFailure(
            ctx,
            "ZA_E_ABORT",
            try std.fmt.allocPrint(ctx.arena, "cannot start profile workload: {s}", .{@errorName(err)}),
            "check that command[0] is an available Python executable",
            "",
            0,
            paths,
        ),
    };
    defer cmd_result.deinit(ctx.gpa);

    if (cmd_result.timed_out) {
        return profileFailure(
            ctx,
            "ZA_E_TIMEOUT",
            try std.fmt.allocPrint(ctx.arena, "profile workload timed out after {d} ms", .{parsed.timeout_ms}),
            "increase timeout_ms or shorten the workload",
            cmd_result.stderr,
            cmd_result.stderr.len,
            paths,
        );
    }
    if (!cmd_result.success()) {
        const detail = try termDetail(ctx.arena, cmd_result.term);
        return profileFailure(
            ctx,
            "ZA_E_ABORT",
            try std.fmt.allocPrint(ctx.arena, "profile workload failed: {s}", .{detail}),
            "fix the workload so it exits 0 and rerun profile",
            cmd_result.stderr,
            cmd_result.stderr.len,
            paths,
        );
    }

    const stats_bytes = std.Io.Dir.cwd().readFileAlloc(
        ctx.io,
        stats_path,
        ctx.arena,
        .limited(max_stats_bytes),
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.StreamTooLong => return profileFailure(
            ctx,
            "ZA_E_INTERNAL",
            "cProfile stats exceeded the 8 MiB stats limit",
            "profile a smaller workload",
            "",
            0,
            paths,
        ),
        else => return profileFailure(
            ctx,
            "ZA_E_INTERNAL",
            "profile workload completed without readable cProfile stats",
            "rerun profile; the Python helper may have been interrupted",
            "",
            0,
            paths,
        ),
    };

    const payload = std.json.parseFromSliceLeaky(
        RawPayload,
        ctx.arena,
        stats_bytes,
        .{ .allocate = .alloc_always, .max_value_len = max_stats_bytes },
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return profileFailure(
            ctx,
            "ZA_E_INTERNAL",
            "cannot parse cProfile stats JSON",
            "rerun profile; stats output was not valid JSON",
            "",
            0,
            paths,
        ),
    };
    if (payload.stats.len > max_stats_rows) {
        return profileFailure(
            ctx,
            "ZA_E_INTERNAL",
            "cProfile stats contain too many rows",
            "profile a smaller workload",
            "",
            0,
            paths,
        );
    }

    const data = try buildProfileData(
        ctx.arena,
        root,
        workload_rel,
        parsed.command,
        payload.stats,
    );
    const pick_label: []const u8 = if (tool.get(data, "pick").? == .null)
        "no portable pick"
    else
        tool.getString(tool.get(data, "pick").?, "function") orelse "portable pick";
    const summary = try std.fmt.allocPrint(
        ctx.arena,
        "profile: python, {d} hot function(s), pick {s}",
        .{ tool.get(data, "hot").?.array.items.len, pick_label },
    );
    return .{ .ok = .{ .summary = summary, .data = data } };
}

fn parseArgs(allocator: std.mem.Allocator, args: std.json.Value) ParseError!Args {
    const root_value = tool.get(args, "root") orelse return error.MissingRoot;
    if (root_value != .string) return error.ExpectedRootString;
    if (root_value.string.len == 0) return error.EmptyRoot;

    const command_value = tool.get(args, "command") orelse return error.MissingCommand;
    if (command_value != .array) return error.ExpectedCommandArray;
    if (command_value.array.items.len == 0) return error.EmptyCommand;
    if (command_value.array.items.len > max_command_items) return error.TooManyCommandItems;
    const command = try allocator.alloc([]const u8, command_value.array.items.len);
    for (command_value.array.items, 0..) |item, index| {
        if (item != .string) return error.ExpectedCommandString;
        if (std.mem.indexOfScalar(u8, item.string, 0) != null) return error.CommandContainsNul;
        command[index] = try allocator.dupe(u8, item.string);
    }
    if (command[0].len == 0 or !isPythonExecutable(command[0])) return error.UnsupportedCommand;

    const lang = (tool.strictString(args, "lang") catch |err| switch (err) {
        error.ExpectedString => return error.ExpectedString,
        else => return error.ExpectedString,
    }) orelse "auto";
    if (!std.mem.eql(u8, lang, "auto") and !std.mem.eql(u8, lang, "python")) return error.InvalidLang;

    const timeout_ms = (tool.strictUint(args, "timeout_ms", 1, max_timeout_ms) catch |err| switch (err) {
        error.ExpectedInteger => return error.ExpectedInteger,
        error.OutOfRange => return error.OutOfRange,
        error.ExpectedString => return error.ExpectedInteger,
    }) orelse default_timeout_ms;

    var allow_network = false;
    if (tool.get(args, "allow_network")) |value| {
        allow_network = switch (value) {
            .bool => |flag| flag,
            else => return error.ExpectedBoolean,
        };
    }
    if (allow_network) return error.UnsupportedNetwork;

    return .{
        .root = root_value.string,
        .command = command,
        .lang = lang,
        .timeout_ms = timeout_ms,
        .allow_network = allow_network,
    };
}

fn resolveForm(
    ctx: *tool.Context,
    root: []const u8,
    command: []const []const u8,
) !Form {
    if (command.len < 2) return error.UnsupportedForm;
    const first = command[1];
    if (std.mem.eql(u8, first, "-m")) {
        if (command.len < 3 or command[2].len == 0 or std.mem.startsWith(u8, command[2], "-")) {
            return error.UnsupportedForm;
        }
        return .{
            .workload = .{ .module = try ctx.arena.dupe(u8, command[2]) },
            .mode = "module",
            .target = try ctx.arena.dupe(u8, command[2]),
            .extra_args = command[3..],
        };
    }
    if (std.mem.eql(u8, first, "-c")) {
        if (command.len < 3) return error.UnsupportedForm;
        return .{
            .workload = .{ .code = try ctx.arena.dupe(u8, command[2]) },
            .mode = "code",
            .target = try ctx.arena.dupe(u8, command[2]),
            .extra_args = command[3..],
        };
    }
    if (first.len == 0 or first[0] == '-') return error.UnsupportedForm;
    const resolved = path_jail.resolveInputFile(ctx.arena, ctx.io, root, first) catch |err| switch (err) {
        error.PathOutsideRoot => return error.ScriptEscape,
        error.PathNotFound, error.IsDirectory, error.NotRegularFile => return error.ScriptNotFound,
        else => return err,
    };
    return .{
        .workload = .{ .script = resolved },
        .mode = "script",
        .target = resolved,
        .extra_args = command[2..],
    };
}

fn systemTempBase(ctx: *tool.Context) ?[]const u8 {
    const names = [_][]const u8{ "TEMP", "TMP", "TMPDIR" };
    for (names) |name| {
        if (ctx.environ_map.get(name)) |value| {
            if (value.len > 0 and std.fs.path.isAbsolute(value)) return value;
        }
    }
    if (builtin.os.tag != .windows) return "/tmp";
    return null;
}

fn cleanupTempDir(ctx: *tool.Context, temp_base: []const u8, dir_name: []const u8) void {
    if (std.Io.Dir.openDirAbsolute(ctx.io, temp_base, .{})) |base_dir_const| {
        var base_dir = base_dir_const;
        defer base_dir.close(ctx.io);
        base_dir.deleteTree(ctx.io, dir_name) catch {};
    } else |_| {
        const full = std.fs.path.join(ctx.arena, &.{ temp_base, dir_name }) catch return;
        const stats = std.fs.path.join(ctx.arena, &.{ full, stats_file_name }) catch return;
        const helper = std.fs.path.join(ctx.arena, &.{ full, helper_file_name }) catch return;
        std.Io.Dir.deleteFileAbsolute(ctx.io, stats) catch {};
        std.Io.Dir.deleteFileAbsolute(ctx.io, helper) catch {};
        std.Io.Dir.deleteDirAbsolute(ctx.io, full) catch {};
    }
}

fn tempDirPermissions() std.Io.Dir.Permissions {
    if (builtin.os.tag == .windows) return .default_dir;
    return std.Io.Dir.Permissions.fromMode(0o700);
}

fn tempFilePermissions() std.Io.Dir.Permissions {
    if (builtin.os.tag == .windows) return .default_file;
    return std.Io.Dir.Permissions.fromMode(0o600);
}

fn safeScriptDisplay(arena: std.mem.Allocator, root: []const u8, script: []const u8) ![]const u8 {
    if (script.len == 0) return "<root>/<script>";
    const abs = try path_jail.lexicalAbsolute(arena, root, script);
    if (!path_jail.pathWithin(root, abs)) return "<root>/<script>";
    const rel = path_jail.relativeToRoot(arena, root, abs) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return "<root>/<script>",
    };
    if (std.mem.eql(u8, rel, ".")) return "<root>";
    return try std.fmt.allocPrint(arena, "<root>/{s}", .{rel});
}

fn profileFailure(
    ctx: *tool.Context,
    code: []const u8,
    message: []const u8,
    hint: ?[]const u8,
    stderr_bytes: []const u8,
    stderr_total: u64,
    paths: DiagnosticPaths,
) !tool.Outcome {
    const base = try redactDiagnostic(ctx, message, paths);
    const tail = if (stderr_bytes.len > failure_tail_bytes)
        stderr_bytes[stderr_bytes.len - failure_tail_bytes ..]
    else
        stderr_bytes;
    const complete = if (tail.len > 0) blk: {
        const redacted_tail = try redactDiagnostic(ctx, tail, paths);
        break :blk try std.fmt.allocPrint(
            ctx.arena,
            "{s}\nstderr (last {d} of {d} bytes):\n{s}",
            .{ base, tail.len, stderr_total, redacted_tail },
        );
    } else base;
    const safe_hint: ?[]const u8 = if (hint) |value|
        try redactDiagnostic(ctx, value, paths)
    else
        null;
    return tool.fail(code, complete, safe_hint);
}

fn redactDiagnostic(ctx: *tool.Context, text: []const u8, paths: DiagnosticPaths) ![]const u8 {
    var current = text;
    // Replace the full temp-specific paths before root so a root that is an
    // ancestor of the temp directory cannot partially rewrite them.
    if (paths.stats_path) |value| {
        current = try replacePathForms(ctx.arena, current, value, "<profile-temp>/profile.json");
    }
    if (paths.helper_path) |value| {
        current = try replacePathForms(ctx.arena, current, value, "<profile-temp>/profile_helper.py");
    }
    if (paths.temp_dir) |value| {
        current = try replacePathForms(ctx.arena, current, value, "<profile-temp>");
    }
    current = try path_jail.redactPaths(ctx.arena, current, paths.root orelse "", paths.interpreter);
    return try secret_redact.redact(ctx.arena, current);
}

fn replacePathSeparators(arena: std.mem.Allocator, path: []const u8, from: u8, to: u8) ![]const u8 {
    const out = try arena.dupe(u8, path);
    for (out) |*ch| {
        if (ch.* == from) ch.* = to;
    }
    return out;
}

fn replaceAllLiteral(
    arena: std.mem.Allocator,
    input: []const u8,
    needle: []const u8,
    replacement: []const u8,
) ![]const u8 {
    if (needle.len == 0 or std.mem.indexOf(u8, input, needle) == null) return input;
    var out: std.array_list.Managed(u8) = .init(arena);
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

fn replacePathForms(
    arena: std.mem.Allocator,
    text: []const u8,
    path: []const u8,
    replacement: []const u8,
) ![]const u8 {
    if (path.len == 0) return text;
    var current = try replaceAllLiteral(arena, text, path, replacement);
    const forward = try replacePathSeparators(arena, path, '\\', '/');
    if (!std.mem.eql(u8, forward, path)) {
        current = try replaceAllLiteral(arena, current, forward, replacement);
    }
    const backward = try replacePathSeparators(arena, path, '/', '\\');
    if (!std.mem.eql(u8, backward, path)) {
        current = try replaceAllLiteral(arena, current, backward, replacement);
    }
    return current;
}

fn termDetail(allocator: std.mem.Allocator, term: std.process.Child.Term) ![]const u8 {
    return switch (term) {
        .exited => |code| try std.fmt.allocPrint(allocator, "exited with code {d}", .{code}),
        .signal => "terminated by signal",
        .stopped => "stopped by signal",
        .unknown => |code| try std.fmt.allocPrint(allocator, "terminated unexpectedly ({d})", .{code}),
    };
}

fn isPythonExecutable(arg: []const u8) bool {
    const base = std.fs.path.basename(arg);
    if (base.len < 6) return false;
    if (!eqlIgnoreCase(base[0..6], "python")) return false;
    var rest = base[6..];
    if (rest.len == 0) return true;
    if (eqlIgnoreCase(rest, ".exe")) return true;
    var index: usize = 0;
    while (index < rest.len and isAsciiDigit(rest[index])) : (index += 1) {}
    if (index == 0) return false;
    if (index == rest.len) return true;
    if (eqlIgnoreCase(rest[index..], ".exe")) return true;
    if (rest[index] == '.') {
        index += 1;
        const minor_start = index;
        while (index < rest.len and isAsciiDigit(rest[index])) : (index += 1) {}
        if (index == minor_start) return false;
    }
    if (index == rest.len) return true;
    rest = rest[index..];
    return eqlIgnoreCase(rest, ".exe");
}

fn isAsciiDigit(ch: u8) bool {
    return ch >= '0' and ch <= '9';
}

fn lowerAscii(ch: u8) u8 {
    return if (ch >= 'A' and ch <= 'Z') ch + 32 else ch;
}

fn eqlIgnoreCase(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |x, y| {
        if (lowerAscii(x) != lowerAscii(y)) return false;
    }
    return true;
}

fn usageOutcome(ctx: *tool.Context, comptime format: []const u8, args: anytype) !tool.Outcome {
    return tool.fail("ZA_E_USAGE", try std.fmt.allocPrint(ctx.arena, format, args), null);
}

const RawCaller = struct {
    file: []const u8,
    line: i64,
    function: []const u8,
};

const RawRow = struct {
    file: []const u8,
    line: i64,
    function: []const u8,
    calls: i64,
    self_ms: f64,
    inclusive_ms: f64,
    callers: []const RawCaller,
};

const RawPayload = struct {
    stats: []const RawRow,
};

const HotRow = struct {
    function: []const u8,
    file: []const u8,
    repo_rel: ?[]const u8,
    line: i64,
    inclusive_ms: f64,
    self_ms: f64,
    calls: i64,
    callers: []const []const u8,
    advice: []const u8,
    portable: bool,
    has_portable_caller: bool,
};

fn buildProfileData(
    arena: std.mem.Allocator,
    root: []const u8,
    workload_rel: ?[]const u8,
    workload: []const []const u8,
    raw_rows: []const RawRow,
) !std.json.Value {
    var rows: std.array_list.Managed(HotRow) = .init(arena);
    for (raw_rows) |raw| {
        var function = raw.function;
        if (function.len == 0) function = "<unknown>";

        const rel = try repoRelative(arena, root, raw.file);
        const file_display: []const u8 = if (rel) |r|
            r
        else if (raw.file.len > 0 and raw.file[0] == '<')
            raw.file
        else if (std.mem.eql(u8, raw.file, "~"))
            "<built-in>"
        else
            "<stdlib>";

        const is_driver = rel != null and workload_rel != null and std.mem.eql(u8, rel.?, workload_rel.?);
        const is_test = if (rel) |r| isTestOrVendorPath(r) else false;
        const synthetic = function[0] == '<';
        const portable = if (rel) |r|
            isPortableFunction(function) and isPortableRepoPath(r) and !is_driver
        else
            false;

        var caller_names: std.array_list.Managed([]const u8) = .init(arena);
        var has_portable_caller = false;
        for (raw.callers) |caller| {
            if (isPortableFunction(caller.function)) {
                if (try repoRelative(arena, root, caller.file)) |caller_rel| {
                    if (isPortableRepoPath(caller_rel) and
                        !(workload_rel != null and std.mem.eql(u8, caller_rel, workload_rel.?)))
                    {
                        has_portable_caller = true;
                    }
                }
            }
            if (caller.function.len > 0) try caller_names.append(caller.function);
        }
        std.mem.sort([]const u8, caller_names.items, {}, lessThanString);
        var unique_count: usize = 0;
        for (caller_names.items) |name| {
            if (unique_count == 0 or !std.mem.eql(u8, caller_names.items[unique_count - 1], name)) {
                caller_names.items[unique_count] = name;
                unique_count += 1;
            }
        }
        const caller_count = @min(unique_count, max_callers);

        const advice = adviceFor(portable, has_portable_caller, is_driver, is_test, synthetic);
        try rows.append(.{
            .function = function,
            .file = file_display,
            .repo_rel = rel,
            .line = if (raw.line > 0) raw.line else 0,
            .inclusive_ms = roundMs(raw.inclusive_ms),
            .self_ms = roundMs(raw.self_ms),
            .calls = if (raw.calls > 0) raw.calls else 0,
            .callers = caller_names.items[0..caller_count],
            .advice = advice,
            .portable = portable,
            .has_portable_caller = has_portable_caller,
        });
    }
    std.mem.sort(HotRow, rows.items, {}, lessThanHot);

    var hot_json = tool.array(arena);
    const hot_limit = @min(rows.items.len, max_hot_entries);
    for (rows.items[0..hot_limit]) |row| {
        var item = tool.object();
        try tool.putString(&item, arena, "function", row.function);
        try tool.putString(&item, arena, "file", row.file);
        try tool.putInt(&item, arena, "line", row.line);
        try tool.put(&item, arena, "inclusive_ms", .{ .float = row.inclusive_ms });
        try tool.put(&item, arena, "self_ms", .{ .float = row.self_ms });
        try tool.putInt(&item, arena, "calls", row.calls);
        var callers_json = tool.array(arena);
        for (row.callers) |name| try tool.append(&callers_json, tool.string(name));
        try tool.put(&item, arena, "callers", callers_json);
        try tool.putString(&item, arena, "advice", row.advice);
        try tool.putBool(&item, arena, "portable", row.portable);
        try tool.append(&hot_json, item);
    }

    var best: ?HotRow = null;
    for (rows.items) |row| {
        if (row.portable and !row.has_portable_caller) {
            best = row;
            break;
        }
    }
    var total_ms: f64 = 0;
    for (rows.items) |row| {
        if (std.mem.eql(u8, row.function, "<module>") and row.inclusive_ms > total_ms) {
            total_ms = row.inclusive_ms;
        }
    }
    if (total_ms <= 0 and rows.items.len > 0) total_ms = rows.items[0].inclusive_ms;

    var pick_json: std.json.Value = .null;
    if (best) |pick_row| {
        var pick = tool.object();
        try tool.putString(&pick, arena, "function", pick_row.function);
        const raw_share: f64 = if (total_ms > 0)
            (pick_row.inclusive_ms / total_ms) * 100.0
        else
            0.0;
        const share: f64 = if (std.math.isNan(raw_share) or std.math.isInf(raw_share))
            0.0
        else
            @round(@min(raw_share, 100.0) * 10.0) / 10.0;
        const why = try std.fmt.allocPrint(
            arena,
            "outermost portable function with {d} calls and {d:.1}% inclusive time",
            .{ pick_row.calls, share },
        );
        try tool.putString(&pick, arena, "why", why);
        try tool.put(&pick, arena, "batch", .null);
        pick_json = pick;
    }

    var data = tool.object();
    try tool.putString(&data, arena, "lang", "python");
    var workload_json = tool.array(arena);
    for (workload) |arg| try tool.append(&workload_json, tool.string(arg));
    try tool.put(&data, arena, "workload", workload_json);
    try tool.put(&data, arena, "hot", hot_json);
    try tool.put(&data, arena, "signals", tool.array(arena));
    try tool.put(&data, arena, "pick", pick_json);
    return data;
}

fn roundMs(value: f64) f64 {
    if (std.math.isNan(value) or std.math.isInf(value) or value <= 0) return 0.0;
    const scaled = value * 1000.0;
    if (std.math.isNan(scaled) or std.math.isInf(scaled)) return 0.0;
    const rounded = @round(scaled) / 1000.0;
    if (std.math.isNan(rounded) or std.math.isInf(rounded) or rounded < 0) return 0.0;
    return rounded;
}

fn repoRelative(arena: std.mem.Allocator, root: []const u8, raw: []const u8) !?[]const u8 {
    if (raw.len == 0 or raw[0] == '<' or std.mem.eql(u8, raw, "~")) return null;
    const abs = if (std.fs.path.isAbsolute(raw))
        try std.fs.path.resolveAlloc(arena, &.{raw})
    else
        try std.fs.path.resolveAlloc(arena, &.{ root, raw });
    if (!path_jail.pathWithin(root, abs)) return null;
    return path_jail.relativeToRoot(arena, root, abs) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
}

fn isPortableFunction(function: []const u8) bool {
    return function.len > 0 and function[0] != '<';
}

fn isPortableRepoPath(rel: []const u8) bool {
    return !isTestOrVendorPath(rel);
}

fn isTestOrVendorPath(rel: []const u8) bool {
    var parts = std.mem.splitScalar(u8, rel, '/');
    var last: []const u8 = "";
    while (parts.next()) |segment| {
        if (segment.len == 0) continue;
        last = segment;
        if (eqlIgnoreCase(segment, "tests") or
            eqlIgnoreCase(segment, "test") or
            eqlIgnoreCase(segment, "vendor") or
            eqlIgnoreCase(segment, "site-packages") or
            eqlIgnoreCase(segment, "dist-packages") or
            eqlIgnoreCase(segment, ".venv") or
            eqlIgnoreCase(segment, "venv") or
            eqlIgnoreCase(segment, "__pycache__") or
            eqlIgnoreCase(segment, ".zig-cache") or
            eqlIgnoreCase(segment, "zig-out"))
        {
            return true;
        }
    }
    if (endsWithIgnoreCase(last, ".py")) {
        if (startsWithIgnoreCase(last, "test_") or endsWithIgnoreCase(last, "_test.py")) return true;
    }
    return false;
}

fn adviceFor(
    portable: bool,
    has_portable_caller: bool,
    is_driver: bool,
    is_test: bool,
    synthetic: bool,
) []const u8 {
    if (portable) {
        return if (has_portable_caller)
            "called by a portable repo function; consider porting or batching the outermost caller first"
        else
            "outermost portable repo function; candidate for a Zig unit";
    }
    if (synthetic) return "synthetic/runtime frame; not a port candidate";
    if (is_test) return "test code; not a port candidate";
    if (is_driver) return "workload driver script; not a port candidate";
    return "already native/runtime; porting the caller may still help";
}

fn lessThanHot(_: void, a: HotRow, b: HotRow) bool {
    if (a.inclusive_ms != b.inclusive_ms) return a.inclusive_ms > b.inclusive_ms;
    if (a.self_ms != b.self_ms) return a.self_ms > b.self_ms;
    const function_order = std.mem.order(u8, a.function, b.function);
    if (function_order != .eq) return function_order == .lt;
    const file_order = std.mem.order(u8, a.file, b.file);
    if (file_order != .eq) return file_order == .lt;
    return a.line < b.line;
}

fn lessThanString(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.lessThan(u8, a, b);
}

fn startsWithIgnoreCase(haystack: []const u8, prefix: []const u8) bool {
    return haystack.len >= prefix.len and eqlIgnoreCase(haystack[0..prefix.len], prefix);
}

fn endsWithIgnoreCase(haystack: []const u8, suffix: []const u8) bool {
    return haystack.len >= suffix.len and eqlIgnoreCase(haystack[haystack.len - suffix.len ..], suffix);
}

const TestHarness = struct {
    threaded: std.Io.Threaded,
    environ_map: std.process.Environ.Map,
    arena: std.heap.ArenaAllocator,

    fn init(self: *TestHarness) !void {
        self.threaded = .init(std.testing.allocator, .{});
        errdefer self.threaded.deinit();
        self.environ_map = std.process.Environ.Map.init(std.testing.allocator);
        errdefer self.environ_map.deinit();
        self.arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    }

    fn deinit(self: *TestHarness) void {
        self.arena.deinit();
        self.environ_map.deinit();
        self.threaded.deinit();
    }

    fn context(self: *TestHarness) tool.Context {
        return .{
            .arena = self.arena.allocator(),
            .gpa = std.testing.allocator,
            .io = self.threaded.io(),
            .environ_map = &self.environ_map,
            .tool_count = 13,
        };
    }
};

fn expectFailureCode(outcome: tool.Outcome, code: []const u8) !void {
    const failure = switch (outcome) {
        .fail => |failure| failure,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings(code, failure.code);
}

fn expectFailure(outcome: tool.Outcome, code: []const u8) !tool.Failure {
    const failure = switch (outcome) {
        .fail => |failure| failure,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings(code, failure.code);
    return failure;
}

fn expectContains(haystack: []const u8, needle: []const u8) !void {
    try std.testing.expect(std.mem.indexOf(u8, haystack, needle) != null);
}

fn expectNotContains(haystack: []const u8, needle: []const u8) !void {
    try std.testing.expect(std.mem.indexOf(u8, haystack, needle) == null);
}

test "profile validates arguments, root, script jail, and command forms" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root_rel = try std.fs.path.join(ctx.arena, &.{ ".zig-cache/tmp", tmp.sub_path[0..], "profile-root" });
    try std.Io.Dir.cwd().createDirPath(ctx.io, root_rel);
    try std.Io.Dir.cwd().writeFile(ctx.io, .{
        .sub_path = try std.fs.path.join(ctx.arena, &.{ root_rel, "work.py" }),
        .data = "print('ok')\n",
    });
    try std.Io.Dir.cwd().createDirPath(ctx.io, try std.fs.path.join(ctx.arena, &.{ root_rel, "adir.py" }));

    // Missing / wrong root and command.
    var args = tool.object();
    try expectFailureCode(try run(&ctx, args), "ZA_E_USAGE");

    try tool.putString(&args, ctx.arena, "root", root_rel);
    try expectFailureCode(try run(&ctx, args), "ZA_E_USAGE");

    var empty_cmd = tool.object();
    try tool.putString(&empty_cmd, ctx.arena, "root", root_rel);
    try tool.put(&empty_cmd, ctx.arena, "command", tool.array(ctx.arena));
    try expectFailureCode(try run(&ctx, empty_cmd), "ZA_E_USAGE");

    const missing_root_abs = try std.fs.path.resolveAlloc(ctx.arena, &.{
        ".zig-cache/tmp", tmp.sub_path[0..], "hidden-username-root",
    });
    var bad_root = tool.object();
    try tool.putString(&bad_root, ctx.arena, "root", missing_root_abs);
    var cmd = tool.array(ctx.arena);
    try tool.append(&cmd, tool.string("python"));
    try tool.append(&cmd, tool.string("work.py"));
    try tool.put(&bad_root, ctx.arena, "command", cmd);
    const bad_root_failure = try expectFailure(try run(&ctx, bad_root), "ZA_E_NOT_FOUND");
    try expectContains(bad_root_failure.message, "<root>");
    try expectNotContains(bad_root_failure.message, "hidden-username-root");
    try expectNotContains(bad_root_failure.message, missing_root_abs);

    var unknown = tool.object();
    try tool.putString(&unknown, ctx.arena, "root", root_rel);
    try tool.put(&unknown, ctx.arena, "command", cmd);
    try tool.putBool(&unknown, ctx.arena, "nope", true);
    try expectFailureCode(try run(&ctx, unknown), "ZA_E_USAGE");

    var not_python = tool.object();
    try tool.putString(&not_python, ctx.arena, "root", root_rel);
    var node_cmd = tool.array(ctx.arena);
    try tool.append(&node_cmd, tool.string("node"));
    try tool.append(&node_cmd, tool.string("work.js"));
    try tool.put(&not_python, ctx.arena, "command", node_cmd);
    const not_python_failure = try expectFailure(try run(&ctx, not_python), "ZA_E_USAGE");
    try expectContains(not_python_failure.message, "[python, -c, code ...]");

    var evil_python = tool.object();
    try tool.putString(&evil_python, ctx.arena, "root", root_rel);
    var evil_cmd = tool.array(ctx.arena);
    try tool.append(&evil_cmd, tool.string("python3evil"));
    try tool.append(&evil_cmd, tool.string("work.py"));
    try tool.put(&evil_python, ctx.arena, "command", evil_cmd);
    const evil_python_failure = try expectFailure(try run(&ctx, evil_python), "ZA_E_USAGE");
    try expectContains(evil_python_failure.message, "[python, -c, code ...]");

    var bad_lang = tool.object();
    try tool.putString(&bad_lang, ctx.arena, "root", root_rel);
    try tool.put(&bad_lang, ctx.arena, "command", cmd);
    try tool.putString(&bad_lang, ctx.arena, "lang", "node");
    try expectFailureCode(try run(&ctx, bad_lang), "ZA_E_USAGE");

    var network = tool.object();
    try tool.putString(&network, ctx.arena, "root", root_rel);
    try tool.put(&network, ctx.arena, "command", cmd);
    try tool.putBool(&network, ctx.arena, "allow_network", true);
    try expectFailureCode(try run(&ctx, network), "ZA_E_USAGE");

    var bad_timeout = tool.object();
    try tool.putString(&bad_timeout, ctx.arena, "root", root_rel);
    try tool.put(&bad_timeout, ctx.arena, "command", cmd);
    try tool.putInt(&bad_timeout, ctx.arena, "timeout_ms", 0);
    try expectFailureCode(try run(&ctx, bad_timeout), "ZA_E_USAGE");

    var script_escape = tool.object();
    try tool.putString(&script_escape, ctx.arena, "root", root_rel);
    var escape_cmd = tool.array(ctx.arena);
    try tool.append(&escape_cmd, tool.string("python"));
    try tool.append(&escape_cmd, tool.string("../outside.py"));
    try tool.put(&script_escape, ctx.arena, "command", escape_cmd);
    try expectFailureCode(try run(&ctx, script_escape), "ZA_E_USAGE");

    var script_missing = tool.object();
    try tool.putString(&script_missing, ctx.arena, "root", root_rel);
    var missing_cmd = tool.array(ctx.arena);
    try tool.append(&missing_cmd, tool.string("python"));
    try tool.append(&missing_cmd, tool.string("missing.py"));
    try tool.put(&script_missing, ctx.arena, "command", missing_cmd);
    const missing_failure = try expectFailure(try run(&ctx, script_missing), "ZA_E_NOT_FOUND");
    try expectContains(missing_failure.message, "<root>/missing.py");

    const canonical_root = (try path_jail.canonicalRoot(ctx.arena, ctx.io, root_rel)).?;
    const abs_missing_script = try std.fs.path.join(ctx.arena, &.{ canonical_root, "sub", "missing_abs.py" });
    var abs_script_missing = tool.object();
    try tool.putString(&abs_script_missing, ctx.arena, "root", root_rel);
    var abs_missing_cmd = tool.array(ctx.arena);
    try tool.append(&abs_missing_cmd, tool.string("python"));
    try tool.append(&abs_missing_cmd, tool.string(abs_missing_script));
    try tool.put(&abs_script_missing, ctx.arena, "command", abs_missing_cmd);
    const abs_missing_failure = try expectFailure(try run(&ctx, abs_script_missing), "ZA_E_NOT_FOUND");
    try expectContains(abs_missing_failure.message, "<root>/sub/missing_abs.py");
    try expectNotContains(abs_missing_failure.message, canonical_root);
    try expectNotContains(abs_missing_failure.message, "hidden-username-root");

    var script_dir = tool.object();
    try tool.putString(&script_dir, ctx.arena, "root", root_rel);
    var dir_cmd = tool.array(ctx.arena);
    try tool.append(&dir_cmd, tool.string("python"));
    try tool.append(&dir_cmd, tool.string("adir.py"));
    try tool.put(&script_dir, ctx.arena, "command", dir_cmd);
    try expectFailureCode(try run(&ctx, script_dir), "ZA_E_NOT_FOUND");

    var no_target = tool.object();
    try tool.putString(&no_target, ctx.arena, "root", root_rel);
    var only_python = tool.array(ctx.arena);
    try tool.append(&only_python, tool.string("python"));
    try tool.put(&no_target, ctx.arena, "command", only_python);
    try expectFailureCode(try run(&ctx, no_target), "ZA_E_USAGE");

    var module_missing = tool.object();
    try tool.putString(&module_missing, ctx.arena, "root", root_rel);
    var module_cmd = tool.array(ctx.arena);
    try tool.append(&module_cmd, tool.string("python"));
    try tool.append(&module_cmd, tool.string("-m"));
    try tool.put(&module_missing, ctx.arena, "command", module_cmd);
    try expectFailureCode(try run(&ctx, module_missing), "ZA_E_USAGE");

    var option_like = tool.object();
    try tool.putString(&option_like, ctx.arena, "root", root_rel);
    var option_cmd = tool.array(ctx.arena);
    try tool.append(&option_cmd, tool.string("python"));
    try tool.append(&option_cmd, tool.string("--version"));
    try tool.put(&option_like, ctx.arena, "command", option_cmd);
    const option_failure = try expectFailure(try run(&ctx, option_like), "ZA_E_USAGE");
    try expectContains(option_failure.message, "[python, -c, code ...]");
}

test "profile accepts only strict python executable basenames" {
    const accepted = [_][]const u8{
        "python",
        "python.exe",
        "python3",
        "python3.exe",
        "python3.11",
        "python3.11.exe",
        "Python3.11.EXE",
        "/usr/bin/python3",
        "bin/python3.12",
        "C:/Python311/python.exe",
    };
    for (accepted) |name| {
        try std.testing.expect(isPythonExecutable(name));
    }
    if (builtin.os.tag == .windows) {
        try std.testing.expect(isPythonExecutable("C:\\Python311\\python.exe"));
        try std.testing.expect(isPythonExecutable("C:\\Python311\\python3.12.exe"));
    }
    const rejected = [_][]const u8{
        "",
        "node",
        "python3evil",
        "python-config",
        "pythonx",
        "python3.",
        "python3.11.2",
        "python3_1",
        "python3..exe",
        "my-python",
        "python ",
    };
    for (rejected) |name| {
        try std.testing.expect(!isPythonExecutable(name));
    }
}

test "profile stats parsing sorts hot entries, picks outermost portable, and sanitizes numbers" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    const ctx = harness.context();
    const arena = ctx.arena;

    const cwd = try std.process.currentPathAlloc(ctx.io, arena);
    const root = try std.fs.path.resolveAlloc(arena, &.{cwd});
    const sample_file = try std.fs.path.join(arena, &.{ root, "src", "sample.py" });
    const test_file = try std.fs.path.join(arena, &.{ root, "tests", "test_sample.py" });
    const vendor_file = try std.fs.path.join(arena, &.{ root, "vendor", "lib.py" });
    const bench_file = try std.fs.path.join(arena, &.{ root, "bench.py" });
    const outside_file = try std.fs.path.resolveAlloc(arena, &.{ root, "..", "outside.py" });

    const caller_module = RawCaller{ .file = bench_file, .line = 1, .function = "<module>" };
    const caller_compute = RawCaller{ .file = sample_file, .line = 11, .function = "compute" };
    const raw_rows = [_]RawRow{
        .{
            .file = sample_file,
            .line = 10,
            .function = "compute",
            .calls = 5,
            .self_ms = 30.55555,
            .inclusive_ms = 50.12345,
            .callers = &.{caller_module},
        },
        .{
            .file = sample_file,
            .line = 2,
            .function = "helper",
            .calls = 100,
            .self_ms = 20.0,
            .inclusive_ms = 20.0,
            .callers = &.{caller_compute},
        },
        .{
            .file = bench_file,
            .line = 3,
            .function = "main",
            .calls = 1,
            .self_ms = 1.0,
            .inclusive_ms = 60.0,
            .callers = &.{caller_module},
        },
        .{
            .file = bench_file,
            .line = 1,
            .function = "<module>",
            .calls = 1,
            .self_ms = 0.0,
            .inclusive_ms = 100.0,
            .callers = &.{},
        },
        .{
            .file = "~",
            .line = 0,
            .function = "dumps",
            .calls = 2,
            .self_ms = 0.0,
            .inclusive_ms = 99.0,
            .callers = &.{caller_compute},
        },
        .{
            .file = test_file,
            .line = 4,
            .function = "test_helper",
            .calls = 1,
            .self_ms = 5.0,
            .inclusive_ms = 70.0,
            .callers = &.{caller_module},
        },
        .{
            .file = vendor_file,
            .line = 4,
            .function = "vend",
            .calls = 2,
            .self_ms = 5.0,
            .inclusive_ms = 80.0,
            .callers = &.{caller_module},
        },
        .{
            .file = outside_file,
            .line = 5,
            .function = "external",
            .calls = 1,
            .self_ms = 1.0,
            .inclusive_ms = 10.0,
            .callers = &.{},
        },
        .{
            .file = "~",
            .line = 0,
            .function = "nanfn",
            .calls = 1,
            .self_ms = std.math.nan(f64),
            .inclusive_ms = std.math.inf(f64),
            .callers = &.{},
        },
    };

    const data = try buildProfileData(
        arena,
        root,
        "bench.py",
        &.{ "python", "bench.py" },
        &raw_rows,
    );
    try std.testing.expectEqualStrings("python", tool.getString(data, "lang").?);
    try std.testing.expectEqual(@as(usize, 2), tool.get(data, "workload").?.array.items.len);
    try std.testing.expectEqual(@as(usize, 0), tool.get(data, "signals").?.array.items.len);

    const hot = tool.get(data, "hot").?.array.items;
    try std.testing.expectEqual(raw_rows.len, hot.len);
    var previous = std.math.inf(f64);
    for (hot) |item| {
        const inclusive = item.object.get("inclusive_ms").?.float;
        const self_ms = item.object.get("self_ms").?.float;
        try std.testing.expect(!std.math.isNan(inclusive) and !std.math.isInf(inclusive));
        try std.testing.expect(!std.math.isNan(self_ms) and !std.math.isInf(self_ms));
        try std.testing.expect(inclusive >= 0 and inclusive <= previous);
        try std.testing.expect(self_ms >= 0);
        previous = inclusive;
    }

    var compute_item: ?std.json.Value = null;
    var helper_item: ?std.json.Value = null;
    var main_item: ?std.json.Value = null;
    var module_item: ?std.json.Value = null;
    var dumps_item: ?std.json.Value = null;
    var test_item: ?std.json.Value = null;
    var vendor_item: ?std.json.Value = null;
    var external_item: ?std.json.Value = null;
    var nan_item: ?std.json.Value = null;
    for (hot) |item| {
        const name = tool.getString(item, "function").?;
        if (std.mem.eql(u8, name, "compute")) compute_item = item;
        if (std.mem.eql(u8, name, "helper")) helper_item = item;
        if (std.mem.eql(u8, name, "main")) main_item = item;
        if (std.mem.eql(u8, name, "<module>")) module_item = item;
        if (std.mem.eql(u8, name, "dumps")) dumps_item = item;
        if (std.mem.eql(u8, name, "test_helper")) test_item = item;
        if (std.mem.eql(u8, name, "vend")) vendor_item = item;
        if (std.mem.eql(u8, name, "external")) external_item = item;
        if (std.mem.eql(u8, name, "nanfn")) nan_item = item;
    }

    try std.testing.expectEqualStrings("src/sample.py", tool.getString(compute_item.?, "file").?);
    try std.testing.expectEqual(@as(i64, 10), tool.getInt(compute_item.?, "line").?);
    try std.testing.expectEqual(@as(i64, 5), tool.getInt(compute_item.?, "calls").?);
    try std.testing.expectEqual(@as(f64, 50.123), compute_item.?.object.get("inclusive_ms").?.float);
    try std.testing.expectEqual(@as(f64, 30.556), compute_item.?.object.get("self_ms").?.float);
    try std.testing.expectEqual(true, tool.getBool(compute_item.?, "portable").?);
    try std.testing.expectEqualStrings("<module>", tool.get(compute_item.?, "callers").?.array.items[0].string);

    try std.testing.expectEqualStrings("src/sample.py", tool.getString(helper_item.?, "file").?);
    try std.testing.expectEqual(true, tool.getBool(helper_item.?, "portable").?);
    try std.testing.expectEqualStrings("compute", tool.get(helper_item.?, "callers").?.array.items[0].string);

    try std.testing.expectEqual(false, tool.getBool(main_item.?, "portable").?);
    try std.testing.expectEqual(false, tool.getBool(module_item.?, "portable").?);
    try std.testing.expectEqualStrings("<built-in>", tool.getString(dumps_item.?, "file").?);
    try std.testing.expectEqual(false, tool.getBool(dumps_item.?, "portable").?);
    try std.testing.expectEqualStrings("tests/test_sample.py", tool.getString(test_item.?, "file").?);
    try std.testing.expectEqual(false, tool.getBool(test_item.?, "portable").?);
    try std.testing.expectEqualStrings("vendor/lib.py", tool.getString(vendor_item.?, "file").?);
    try std.testing.expectEqual(false, tool.getBool(vendor_item.?, "portable").?);
    try std.testing.expectEqualStrings("<stdlib>", tool.getString(external_item.?, "file").?);
    try std.testing.expectEqual(false, tool.getBool(external_item.?, "portable").?);
    try std.testing.expectEqual(@as(f64, 0.0), nan_item.?.object.get("inclusive_ms").?.float);
    try std.testing.expectEqual(@as(f64, 0.0), nan_item.?.object.get("self_ms").?.float);

    const pick = tool.get(data, "pick").?;
    try std.testing.expect(pick == .object);
    try std.testing.expectEqualStrings("compute", tool.getString(pick, "function").?);
    try std.testing.expect(std.mem.indexOf(u8, tool.getString(pick, "why").?, "5 calls") != null);
    try std.testing.expect(std.mem.indexOf(u8, tool.getString(pick, "why").?, "inclusive time") != null);
    try std.testing.expect(tool.get(pick, "batch").? == .null);

    // The helper JSON payload format parses into the same raw structures.
    const parsed_payload = try std.json.parseFromSliceLeaky(
        RawPayload,
        arena,
        "{\"stats\":[{\"file\":\"sample.py\",\"line\":2,\"function\":\"compute\",\"calls\":3,\"self_ms\":2.5,\"inclusive_ms\":4.0,\"callers\":[{\"file\":\"bench.py\",\"line\":1,\"function\":\"<module>\"}]}]}",
        .{ .allocate = .alloc_always },
    );
    try std.testing.expectEqual(@as(usize, 1), parsed_payload.stats.len);
    try std.testing.expectEqualStrings("compute", parsed_payload.stats[0].function);
    try std.testing.expectEqual(@as(usize, 1), parsed_payload.stats[0].callers.len);
}

test "profile failure mapping redacts secrets, root, interpreter, and temp paths" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();

    const temp_dir = "C:\\Users\\alice\\AppData\\Local\\Temp\\za-profile-abc123";
    const stats_path = try std.fmt.allocPrint(ctx.arena, "{s}/profile.json", .{temp_dir});
    const helper_path = try std.fmt.allocPrint(ctx.arena, "{s}/profile_helper.py", .{temp_dir});
    const forward_stats = "C:/Users/alice/AppData/Local/Temp/za-profile-abc123/profile.json";
    const stderr_text = try std.fmt.allocPrint(
        ctx.arena,
        "trace password=hunter2leak\nstats {s} helper {s} temp {s}/other root C:\\repo\\a.py interpreter C:\\Python\\python.exe forward {s}\n",
        .{ stats_path, helper_path, temp_dir, forward_stats },
    );
    const outcome = try profileFailure(
        &ctx,
        "ZA_E_TIMEOUT",
        "profile workload timed out with password=hunter2 at C:\\repo with C:\\Python\\python.exe",
        "check token ghp_ABCDEFGHIJKLMNOPQRST",
        stderr_text,
        stderr_text.len,
        .{
            .root = "C:\\repo",
            .interpreter = "C:\\Python\\python.exe",
            .temp_dir = temp_dir,
            .stats_path = stats_path,
            .helper_path = helper_path,
        },
    );
    const failure = try expectFailure(outcome, "ZA_E_TIMEOUT");
    try expectContains(failure.message, "[REDACTED:credential]");
    try expectNotContains(failure.message, "hunter2");
    try expectNotContains(failure.message, "hunter2leak");
    try expectNotContains(failure.message, "alice");
    try expectNotContains(failure.message, "za-profile-abc123");
    try expectNotContains(failure.message, "C:\\Python");
    try expectNotContains(failure.message, "C:/Users");
    try expectContains(failure.message, "<root>");
    try expectContains(failure.message, "<interpreter>");
    try expectContains(failure.message, "<profile-temp>/profile.json");
    try expectContains(failure.message, "<profile-temp>/profile_helper.py");
    try expectContains(failure.message, "<profile-temp>/other");
    try expectNotContains(failure.hint.?, "ghp_ABCDEFGHIJKLMNOPQRST");
    try expectContains(failure.hint.?, "[REDACTED:github_token]");

    // A workspace root that is an ancestor of the temp directory must not
    // partially rewrite the temp-specific placeholders.
    const ancestor_outcome = try profileFailure(
        &ctx,
        "ZA_E_ABORT",
        "workload failed",
        null,
        "stats C:\\Users\\alice\\AppData\\Local\\Temp\\za-profile-abc123/profile.json\n",
        120,
        .{
            .root = "C:\\Users\\alice\\AppData\\Local\\Temp",
            .interpreter = "python",
            .temp_dir = temp_dir,
            .stats_path = stats_path,
            .helper_path = helper_path,
        },
    );
    const ancestor_failure = try expectFailure(ancestor_outcome, "ZA_E_ABORT");
    try expectContains(ancestor_failure.message, "<profile-temp>/profile.json");
    try expectNotContains(ancestor_failure.message, "<root>/za-profile-abc123");
    try expectNotContains(ancestor_failure.message, "alice");

    const exited: std.process.Child.Term = .{ .exited = 2 };
    try std.testing.expectEqualStrings(
        "exited with code 2",
        try termDetail(ctx.arena, exited),
    );
    try std.testing.expectEqual(@as(f64, 1.235), roundMs(1.23456));
    try std.testing.expectEqual(@as(f64, 0.0), roundMs(-5.0));
    try std.testing.expectEqual(@as(f64, 0.0), roundMs(std.math.nan(f64)));
    try std.testing.expectEqual(@as(f64, 0.0), roundMs(std.math.inf(f64)));
}
