//! MCP `gate` tool (PR7).
//!
//! Gate is recorded-only: it validates every recorded case against
//! `case.schema.json`, runs a recorded diff with the original disabled, and
//! fails on stale evidence. Bench is informational and never decides a gate.

const std = @import("std");
const tool = @import("tool.zig");
const units = @import("units.zig");
const unit_tool = @import("unit_tool.zig");
const static_checks = @import("static_checks.zig");
const case_validate = @import("case_validate.zig");
const case_lock = @import("case_lock.zig");
const cheat_literals = @import("cheat_literals.zig");
const cheat_tests = @import("cheat_tests.zig");
const atomic_write = @import("atomic_write.zig");
const zig_env = @import("zig_env.zig");
const runner_core = @import("runner_core");
const runner_failure = @import("runner_failure.zig");
const secret_redact = @import("secret_redact.zig");

const diff = runner_core.diff;
const hash = runner_core.hash;
const case_identity = runner_core.case_identity;

const default_timeout_ms: u64 = 30_000;
const default_build_timeout_ms: u64 = 120_000;
const default_gate_timeout_ms: u64 = 600_000;
const max_replay_timeout_ms: u64 = 600_000;
const max_build_timeout_ms: u64 = 3_600_000;
const max_gate_timeout_ms: u64 = 3_600_000;

const allowed_args = [_][]const u8{
    "root",
    "unit",
    "timeout_ms",
    "build_timeout_ms",
    "gate_timeout_ms",
    "build_matrix",
    "max_mismatch",
};

const Args = struct {
    root: []const u8 = ".",
    unit: []const u8 = "slugify",
    timeout_ms: u64 = default_timeout_ms,
    build_timeout_ms: u64 = default_build_timeout_ms,
    gate_timeout_ms: u64 = default_gate_timeout_ms,
    max_mismatch: u64 = 0,
};

const MatrixError = error{
    ExpectedArray,
    ExpectedString,
    UnknownMode,
    DuplicateMode,
    EmptyMatrix,
    TooManyModes,
} || std.mem.Allocator.Error;

const CheckOut = struct {
    id: []const u8,
    status: []const u8,
    details: std.json.Value,
};

const GateOut = struct {
    unit: []const u8,
    passed: bool,
    checks: []const CheckOut,
    cases_hash: []const u8,
    fuzz_cases_hash: ?[]const u8,
    fuzz_passed: u64,
    fuzz_failed: u64,
    port_hash: []const u8,
    stale: bool,
    evidence: []const u8,
};

const FuzzInfo = struct {
    present: bool = false,
    cases: u64 = 0,
    cases_hash: ?[]const u8 = null,
    passed: u64 = 0,
    failed: u64 = 0,
};

const TamperInfo = struct {
    present: bool = false,
    ids: u64 = 0,
};

const LiteralsInfo = struct {
    present: bool = false,
    entries: u64 = 0,
    occurrences: u64 = 0,
};

const TestsInfo = struct {
    present: bool = false,
    test_blocks: u64 = 0,
    assertions: u64 = 0,
    tests: u64 = 0,
    helpers: u64 = 0,
    helper_calls: u64 = 0,
};

const GateState = struct {
    unit: []const u8 = "",
    root: ?[]const u8 = null,
    evidence_path: ?[]const u8 = null,
    cases_hash: ?[]const u8 = null,
    port_hash: ?[]const u8 = null,
    fuzz: FuzzInfo = .{},
    build_present: bool = false,
    build_path: ?[]const u8 = null,
    zig_exe_dir: ?[]const u8 = null,
    global_cache_dir: ?[]const u8 = null,
    lib_dir: ?[]const u8 = null,
    std_dir: ?[]const u8 = null,
    failed_check: ?[]const u8 = null,
    failed_phase: ?[]const u8 = null,
    failed_file: ?[]const u8 = null,
    failed_line: u32 = 0,
    failed_token: ?[]const u8 = null,
    failed_test: ?[]const u8 = null,
    failed_value_sha256: ?[]const u8 = null,
    failed_kind: ?[]const u8 = null,
    failed_reason: ?[]const u8 = null,
};

fn markFailure(state: *GateState, check_id: []const u8, phase: []const u8) void {
    state.failed_check = check_id;
    state.failed_phase = phase;
}

pub fn run(ctx: *tool.Context, args: std.json.Value) !tool.Outcome {
    var state = GateState{};
    const outcome = try runInner(ctx, args, &state);
    switch (outcome) {
        .ok => return outcome,
        .fail => |failure| {
            if (state.evidence_path) |path| {
                writeFailureEvidence(ctx, &state, failure, path) catch {};
            }
            return outcome;
        },
    }
}

fn runInner(
    ctx: *tool.Context,
    args: std.json.Value,
    state: *GateState,
) !tool.Outcome {
    if (args != .object) return usageOutcome(ctx, "arguments must be an object", .{});
    if (tool.unknownKey(args, &allowed_args)) |key| {
        return usageOutcome(ctx, "unknown argument '{s}'", .{key});
    }

    const parsed = parseArgs(args) catch |err| {
        return switch (err) {
            error.ExpectedString => usageOutcome(ctx, "root and unit must be strings", .{}),
            error.ExpectedInteger => usageOutcome(ctx, "timeout_ms and max_mismatch must be integers", .{}),
            error.OutOfRange => usageOutcome(ctx, "timeout_ms/max_mismatch are out of range", .{}),
        };
    };
    const matrix_override = parseBuildMatrix(ctx.arena, args) catch |err| {
        return switch (err) {
            error.ExpectedArray => usageOutcome(ctx, "build_matrix must be an array", .{}),
            error.ExpectedString => usageOutcome(ctx, "build_matrix entries must be strings", .{}),
            error.UnknownMode => usageOutcome(
                ctx,
                "build_matrix entries must be debug, release-safe, or release-fast",
                .{},
            ),
            error.DuplicateMode => usageOutcome(ctx, "build_matrix must not contain duplicates", .{}),
            error.EmptyMatrix => usageOutcome(ctx, "build_matrix must not be empty", .{}),
            error.TooManyModes => usageOutcome(ctx, "build_matrix has too many entries", .{}),
            error.OutOfMemory => tool.fail("ZA_E_INTERNAL", "out of memory parsing build_matrix", null),
        };
    };
    if (parsed.root.len == 0) return usageOutcome(ctx, "root must not be empty", .{});
    if (parsed.unit.len == 0) return usageOutcome(ctx, "unit must not be empty", .{});

    const resolution = try unit_tool.resolve(ctx, parsed.root, parsed.unit, .{
        .cases = .recorded,
        .original = false,
        .port = true,
    });
    const resolved = switch (resolution) {
        .ok => |resolved| resolved,
        .fail => |mapped| return .{ .fail = mapped },
    };
    state.unit = resolved.unit;
    state.root = resolved.root;
    state.evidence_path = resolved.evidence_path;

    const build_modes = matrix_override orelse resolved.gate_modes;
    if (build_modes.len == 0) return usageOutcome(ctx, "build matrix must not be empty", .{});

    const gate_started = std.Io.Timestamp.now(ctx.io, .awake);
    if (remainingGateMs(ctx.io, gate_started, parsed.gate_timeout_ms) == null) {
        return gateTimeout(ctx, state, "case-schema", parsed.gate_timeout_ms);
    }

    const bytes = std.Io.Dir.cwd().readFileAlloc(
        ctx.io,
        resolved.cases_path,
        ctx.arena,
        .limited(256 * 1024 * 1024),
    ) catch |err| {
        markFailure(state, "case-schema", "recorded");
        return gateFail(
            ctx,
            "cannot read recorded cases '{s}': {s}",
            .{ resolved.cases_path, @errorName(err) },
        );
    };

    var cases = diff.loadCases(ctx.arena, bytes) catch |err| {
        markFailure(state, "case-schema", "recorded");
        return gateFail(
            ctx,
            "recorded cases '{s}' are not valid JSONL: {s}",
            .{ resolved.cases_path, @errorName(err) },
        );
    };
    defer diff.freeCases(ctx.arena, &cases);

    if (cases.items.len == 0) {
        markFailure(state, "case-schema", "recorded");
        return gateFail(ctx, "recorded cases file contains no cases", .{});
    }

    var ids = std.StringHashMap(void).init(ctx.arena);
    for (cases.items) |case| {
        if (remainingGateMs(ctx.io, gate_started, parsed.gate_timeout_ms) == null) {
            return gateTimeout(ctx, state, "case-schema", parsed.gate_timeout_ms);
        }
        case_validate.validate(case.request, resolved.unit) catch |err| {
            markFailure(state, "case-schema", "recorded");
            return gateFail(
                ctx,
                "case {s} failed case.schema.json: {s}",
                .{ case.label, @errorName(err) },
            );
        };
        const declared_id = case.request.object.get("id").?.string;
        const computed_id = try case_identity.idForCase(ctx.arena, resolved.unit, case.request);
        if (!std.mem.eql(u8, declared_id, computed_id)) {
            markFailure(state, "case-schema", "recorded");
            return gateFail(
                ctx,
                "case {s} id does not match its canonical input identity",
                .{case.label},
            );
        }
        if (ids.contains(case.label)) {
            markFailure(state, "case-schema", "recorded");
            return gateFail(ctx, "duplicate case id {s}", .{case.label});
        }
        try ids.put(case.label, {});
    }

    const cases_hash = try hash.bytesSha256(ctx.arena, bytes);
    state.cases_hash = cases_hash;

    const case_ids = try ctx.arena.alloc([]const u8, cases.items.len);
    for (cases.items, 0..) |case, index| case_ids[index] = case.label;

    var tamper_info = TamperInfo{};
    const tamper = case_lock.verifyFile(
        ctx.arena,
        ctx.io,
        resolved.lock_path,
        resolved.unit,
        case_ids,
        cases_hash,
    ) catch |err| {
        markFailure(state, "tamper", "recorded");
        return gateFail(
            ctx,
            "cannot read cases lock '{s}': {s}",
            .{ resolved.lock_path, @errorName(err) },
        );
    };
    switch (tamper) {
        .missing => {},
        .ok => |ok| tamper_info = .{ .present = true, .ids = @intCast(ok.ids) },
        .malformed => |detail| {
            markFailure(state, "tamper", "recorded");
            state.failed_reason = try std.fmt.allocPrint(
                ctx.arena,
                "malformed cases.lock.json: {s}",
                .{detail},
            );
            return cheatFail(
                ctx,
                "tamper check failed: malformed cases.lock.json ({s})",
                .{detail},
            );
        },
        .mismatch => |mismatch| {
            markFailure(state, "tamper", "recorded");
            const reason = try describeLockMismatch(ctx.arena, resolved.unit, mismatch);
            state.failed_reason = reason;
            return cheatFail(ctx, "tamper check failed: {s}", .{reason});
        },
    }

    var source_present: usize = 0;
    for (resolved.source_paths) |path| {
        if (fileExists(ctx.io, path)) source_present += 1;
    }

    state.build_present = false;
    if (resolved.build_path) |build_path| {
        const build_file = try std.fs.path.join(ctx.arena, &.{ build_path, "build.zig" });
        // Recorded-only workspaces may intentionally omit Zig source.
        state.build_present = dirExists(ctx.io, build_path) and fileExists(ctx.io, build_file);
    }

    var static_scan: ?static_checks.Scan = null;
    var literals_info = LiteralsInfo{};
    var tests_info = TestsInfo{};
    if (state.build_present) {
        const build_path = resolved.build_path.?;
        state.build_path = build_path;

        const zig_info = zig_env.detect(ctx) catch null;
        const zig = if (zig_info) |info|
            if (zig_env.isPinned(&info)) info.zig_exe else null
        else
            null;
        const zig_exe = zig orelse {
            markFailure(state, "build", "gate");
            return gateFail(ctx, "Zig 0.17.1 is required for gate build checks", .{});
        };
        if (zig_info) |info| {
            state.zig_exe_dir = std.fs.path.dirname(zig_exe);
            state.global_cache_dir = info.global_cache_dir;
            state.lib_dir = info.lib_dir;
            state.std_dir = info.std_dir;
        }

        const scan = static_checks.scan(
            ctx.arena,
            ctx.io,
            build_path,
            .{
                .io = ctx.io,
                .started = gate_started,
                .budget_ms = parsed.gate_timeout_ms,
            },
        ) catch |err| switch (err) {
            error.GateBudgetExceeded => return gateTimeout(
                ctx,
                state,
                "format",
                parsed.gate_timeout_ms,
            ),
            else => {
                markFailure(state, "static", "static");
                return gateFail(ctx, "static scan failed: {s}", .{@errorName(err)});
            },
        };
        static_scan = scan;

        if (scan.memory.len > 0) {
            const finding = scan.memory[0];
            markFailure(state, "memory", "static");
            return gateFail(
                ctx,
                "memory check failed: {s}:{d} uses {s}",
                .{ finding.file, finding.line, finding.token },
            );
        }
        if (scan.oop.len > 0) {
            const finding = scan.oop[0];
            markFailure(state, "oop", "static");
            return gateFail(
                ctx,
                "oop check failed: {s}:{d} uses {s} without an INFALLIBLE justification",
                .{ finding.file, finding.line, finding.token },
            );
        }
        if (scan.safety.len > 0) {
            const finding = scan.safety[0];
            markFailure(state, "safety", "static");
            return gateFail(
                ctx,
                "safety check failed: {s}:{d} uses {s}",
                .{ finding.file, finding.line, finding.token },
            );
        }

        if (scan.cheat.len > 0) {
            const finding = scan.cheat[0];
            markFailure(state, "cheat-runtime", "static");
            state.failed_file = finding.file;
            state.failed_line = finding.line;
            state.failed_token = finding.token;
            return cheatFail(
                ctx,
                "cheat-runtime check failed: {s}:{d} references {s}",
                .{ finding.file, finding.line, finding.token },
            );
        }

        const requests = try ctx.arena.alloc(std.json.Value, cases.items.len);
        for (cases.items, 0..) |case, index| requests[index] = case.request;
        const scan_budget = static_checks.Budget{
            .io = ctx.io,
            .started = gate_started,
            .budget_ms = parsed.gate_timeout_ms,
        };

        if (remainingGateMs(ctx.io, gate_started, parsed.gate_timeout_ms) == null) {
            return gateTimeout(ctx, state, "cheat-literals", parsed.gate_timeout_ms);
        }
        const values = try cheat_literals.collectRecorded(ctx.arena, requests);
        const original_text = try cheat_literals.loadOriginalText(
            ctx.arena,
            ctx.io,
            resolved.source_paths,
        );
        const literal_scan = cheat_literals.scanSource(
            ctx.arena,
            ctx.io,
            build_path,
            &values,
            original_text,
            scan_budget,
        ) catch |err| switch (err) {
            error.GateBudgetExceeded => return gateTimeout(
                ctx,
                state,
                "cheat-literals",
                parsed.gate_timeout_ms,
            ),
            else => {
                markFailure(state, "cheat-literals", "static");
                return gateFail(
                    ctx,
                    "cheat-literals scan failed: {s}",
                    .{@errorName(err)},
                );
            },
        };
        const literal_outcome = cheat_literals.verifyFile(
            ctx.arena,
            ctx.io,
            resolved.cheat_literals_path,
            resolved.unit,
            cases_hash,
            literal_scan.findings,
        ) catch |err| {
            markFailure(state, "cheat-literals", "static");
            return gateFail(
                ctx,
                "cannot read cheat-literals baseline '{s}': {s}",
                .{ resolved.cheat_literals_path, @errorName(err) },
            );
        };
        switch (literal_outcome) {
            .missing => {},
            .ok => |ok| literals_info = .{
                .present = true,
                .entries = @intCast(ok.entries),
                .occurrences = @intCast(ok.occurrences),
            },
            .malformed => |detail| {
                markFailure(state, "cheat-literals", "static");
                state.failed_reason = try std.fmt.allocPrint(
                    ctx.arena,
                    "malformed literals.lock.json: {s}",
                    .{detail},
                );
                return cheatFail(
                    ctx,
                    "cheat-literals check failed: malformed literals.lock.json ({s})",
                    .{detail},
                );
            },
            .mismatch => |mismatch| {
                markFailure(state, "cheat-literals", "static");
                if (mismatch.finding) |finding| {
                    state.failed_file = finding.file;
                    state.failed_line = finding.line;
                    state.failed_value_sha256 = finding.value_sha256;
                    state.failed_kind = @tagName(finding.kind);
                }
                state.failed_reason = mismatch.detail;
                return cheatFail(
                    ctx,
                    "cheat-literals check failed: {s}",
                    .{mismatch.detail},
                );
            },
        }

        if (remainingGateMs(ctx.io, gate_started, parsed.gate_timeout_ms) == null) {
            return gateTimeout(ctx, state, "cheat-tests", parsed.gate_timeout_ms);
        }
        const test_scan = cheat_tests.scanSource(
            ctx.arena,
            ctx.io,
            build_path,
            scan_budget,
        ) catch |err| switch (err) {
            error.GateBudgetExceeded => return gateTimeout(
                ctx,
                state,
                "cheat-tests",
                parsed.gate_timeout_ms,
            ),
            else => {
                markFailure(state, "cheat-tests", "static");
                return gateFail(ctx, "cheat-tests scan failed: {s}", .{@errorName(err)});
            },
        };
        const test_outcome = cheat_tests.verifyFile(
            ctx.arena,
            ctx.io,
            resolved.cheat_tests_path,
            resolved.unit,
            test_scan,
        ) catch |err| {
            markFailure(state, "cheat-tests", "static");
            return gateFail(
                ctx,
                "cannot read cheat-tests baseline '{s}': {s}",
                .{ resolved.cheat_tests_path, @errorName(err) },
            );
        };
        switch (test_outcome) {
            .missing => {},
            .ok => |ok| tests_info = .{
                .present = true,
                .test_blocks = @intCast(ok.test_blocks),
                .assertions = @intCast(ok.assertions),
                .tests = @intCast(ok.tests),
                .helpers = @intCast(ok.helpers),
                .helper_calls = @intCast(ok.helper_calls),
            },
            .malformed => |detail| {
                markFailure(state, "cheat-tests", "static");
                state.failed_reason = try std.fmt.allocPrint(
                    ctx.arena,
                    "malformed tests.lock.json: {s}",
                    .{detail},
                );
                return cheatFail(
                    ctx,
                    "cheat-tests check failed: malformed tests.lock.json ({s})",
                    .{detail},
                );
            },
            .mismatch => |mismatch| {
                markFailure(state, "cheat-tests", "static");
                state.failed_file = mismatch.file;
                state.failed_test = mismatch.test_name;
                state.failed_reason = mismatch.detail;
                return cheatFail(
                    ctx,
                    "cheat-tests check failed: {s}",
                    .{mismatch.detail},
                );
            },
        }

        if (scan.files.len > 0) {
            const remaining = remainingGateMs(
                ctx.io,
                gate_started,
                parsed.gate_timeout_ms,
            ) orelse return gateTimeout(ctx, state, "format", parsed.gate_timeout_ms);
            const format_timeout = @min(parsed.build_timeout_ms, remaining);
            if (try runFormatCheck(
                ctx,
                state,
                build_path,
                zig_exe,
                scan.files,
                format_timeout,
                remaining < parsed.build_timeout_ms,
                parsed.gate_timeout_ms,
            )) |outcome| return outcome;
        }

        for (build_modes) |mode| {
            const optimize_arg = try std.fmt.allocPrint(
                ctx.arena,
                "-Doptimize={s}",
                .{mode.displayName()},
            );
            const build_check = try std.fmt.allocPrint(
                ctx.arena,
                "build-{s}",
                .{mode.checkSuffix()},
            );
            const build_remaining = remainingGateMs(
                ctx.io,
                gate_started,
                parsed.gate_timeout_ms,
            ) orelse return gateTimeout(ctx, state, build_check, parsed.gate_timeout_ms);
            const build_argv = [_][]const u8{ zig_exe, "build", optimize_arg };
            if (try runBuildCommand(
                ctx,
                state,
                build_path,
                build_check,
                &build_argv,
                @min(parsed.build_timeout_ms, build_remaining),
                mode,
                build_remaining < parsed.build_timeout_ms,
                parsed.gate_timeout_ms,
            )) |outcome| return outcome;

            const test_check = try std.fmt.allocPrint(
                ctx.arena,
                "tests-{s}",
                .{mode.checkSuffix()},
            );
            const test_remaining = remainingGateMs(
                ctx.io,
                gate_started,
                parsed.gate_timeout_ms,
            ) orelse return gateTimeout(ctx, state, test_check, parsed.gate_timeout_ms);
            const test_argv = [_][]const u8{ zig_exe, "build", "test", optimize_arg };
            if (try runBuildCommand(
                ctx,
                state,
                build_path,
                test_check,
                &test_argv,
                @min(parsed.build_timeout_ms, test_remaining),
                mode,
                test_remaining < parsed.build_timeout_ms,
                parsed.gate_timeout_ms,
            )) |outcome| return outcome;
        }
    }

    const replay_remaining = remainingGateMs(
        ctx.io,
        gate_started,
        parsed.gate_timeout_ms,
    ) orelse return gateTimeout(ctx, state, "replay", parsed.gate_timeout_ms);

    var failure: diff.Failure = .{};
    var result = diff.run(ctx.gpa, ctx.io, .{
        .unit = resolved.unit,
        .cases_path = resolved.cases_path,
        .mode = .recorded,
        .original_argv = null,
        .port_argv = resolved.port_argv,
        .timeout_ms = @min(parsed.timeout_ms, replay_remaining),
        .budget_ms = replay_remaining,
        .source_paths = resolved.source_paths,
        .allow_stale = false,
        .repro_command = "zig-anything diff",
    }, &failure) catch |err| {
        defer failure.deinit(ctx.gpa);
        if (failure.kind == .stale) {
            markFailure(state, "source-hash", "recorded");
        } else {
            markFailure(state, "replay", "recorded");
        }
        return runner_failure.toOutcome(
            ctx,
            failure.kind,
            failure.message,
            failure.case_label,
            failure.stderr_tail,
            failure.stderr_total,
            err,
        );
    };
    defer result.deinit(ctx.gpa);
    state.port_hash = try ctx.arena.dupe(u8, result.port_hash);

    if (result.failed > parsed.max_mismatch) {
        markFailure(state, "replay", "recorded");
        return gateFail(
            ctx,
            "replay failed: {d}/{d} cases mismatched (max allowed {d})",
            .{ result.failed, result.total, parsed.max_mismatch },
        );
    }

    var fuzz_info = FuzzInfo{};
    if (fileExists(ctx.io, resolved.fuzz_cases_path)) {
        if (remainingGateMs(ctx.io, gate_started, parsed.gate_timeout_ms) == null) {
            return gateTimeout(ctx, state, "fuzz", parsed.gate_timeout_ms);
        }
        const fuzz_bytes = std.Io.Dir.cwd().readFileAlloc(
            ctx.io,
            resolved.fuzz_cases_path,
            ctx.arena,
            .limited(256 * 1024 * 1024),
        ) catch |err| {
            markFailure(state, "fuzz", "fuzz");
            return gateFail(
                ctx,
                "cannot read fuzz cases '{s}': {s}",
                .{ resolved.fuzz_cases_path, @errorName(err) },
            );
        };

        var fuzz_cases = diff.loadCases(ctx.arena, fuzz_bytes) catch |err| {
            markFailure(state, "fuzz", "fuzz");
            return gateFail(
                ctx,
                "fuzz cases '{s}' are not valid JSONL: {s}",
                .{ resolved.fuzz_cases_path, @errorName(err) },
            );
        };
        defer diff.freeCases(ctx.arena, &fuzz_cases);
        if (fuzz_cases.items.len == 0) {
            markFailure(state, "fuzz", "fuzz");
            return gateFail(ctx, "fuzz cases file contains no cases", .{});
        }

        var fuzz_ids = std.StringHashMap(void).init(ctx.arena);
        for (fuzz_cases.items) |case| {
            if (remainingGateMs(ctx.io, gate_started, parsed.gate_timeout_ms) == null) {
                return gateTimeout(ctx, state, "fuzz", parsed.gate_timeout_ms);
            }
            if (!hasCaseSourceHash(case.request)) {
                markFailure(state, "fuzz", "fuzz");
                return staleFail(
                    ctx,
                    "fuzz case {s} has no meta.source_hash; re-record fuzz cases",
                    .{case.label},
                );
            }
            case_validate.validate(case.request, resolved.unit) catch |err| {
                markFailure(state, "fuzz", "fuzz");
                return gateFail(
                    ctx,
                    "fuzz case {s} failed case.schema.json: {s}",
                    .{ case.label, @errorName(err) },
                );
            };
            const declared_id = case.request.object.get("id").?.string;
            const computed_id = try case_identity.idForCase(ctx.arena, resolved.unit, case.request);
            if (!std.mem.eql(u8, declared_id, computed_id)) {
                markFailure(state, "fuzz", "fuzz");
                return gateFail(
                    ctx,
                    "fuzz case {s} id does not match its canonical input identity",
                    .{case.label},
                );
            }
            if (fuzz_ids.contains(case.label)) {
                markFailure(state, "fuzz", "fuzz");
                return gateFail(ctx, "duplicate fuzz case id {s}", .{case.label});
            }
            try fuzz_ids.put(case.label, {});
        }

        fuzz_info.present = true;
        fuzz_info.cases = @intCast(fuzz_cases.items.len);
        fuzz_info.cases_hash = try hash.bytesSha256(ctx.arena, fuzz_bytes);
        state.fuzz = fuzz_info;

        const fuzz_remaining = remainingGateMs(
            ctx.io,
            gate_started,
            parsed.gate_timeout_ms,
        ) orelse return gateTimeout(ctx, state, "fuzz", parsed.gate_timeout_ms);

        var fuzz_failure: diff.Failure = .{};
        var fuzz_result = diff.run(ctx.gpa, ctx.io, .{
            .unit = resolved.unit,
            .cases_path = resolved.fuzz_cases_path,
            .mode = .recorded,
            .original_argv = null,
            .port_argv = resolved.port_argv,
            .timeout_ms = @min(parsed.timeout_ms, fuzz_remaining),
            .budget_ms = fuzz_remaining,
            .source_paths = resolved.source_paths,
            .allow_stale = false,
            .repro_command = "zig-anything diff",
        }, &fuzz_failure) catch |err| {
            defer fuzz_failure.deinit(ctx.gpa);
            markFailure(state, "fuzz", "fuzz");
            return runner_failure.toOutcome(
                ctx,
                fuzz_failure.kind,
                fuzz_failure.message,
                fuzz_failure.case_label,
                fuzz_failure.stderr_tail,
                fuzz_failure.stderr_total,
                err,
            );
        };
        defer fuzz_result.deinit(ctx.gpa);
        fuzz_info.passed = fuzz_result.passed;
        fuzz_info.failed = fuzz_result.failed;
        state.fuzz = fuzz_info;

        if (fuzz_result.failed > parsed.max_mismatch) {
            markFailure(state, "fuzz", "fuzz");
            return gateFail(
                ctx,
                "fuzz replay failed: {d}/{d} cases mismatched (max allowed {d})",
                .{ fuzz_result.failed, fuzz_result.total, parsed.max_mismatch },
            );
        }
    }

    const scan_ptr: ?*const static_checks.Scan = if (static_scan) |*scan| scan else null;
    const data = try resultData(
        ctx.arena,
        &result,
        cases.items.len,
        cases_hash,
        source_present,
        resolved.source_paths.len,
        resolved.evidence_path,
        fuzz_info,
        tamper_info,
        state.build_present,
        build_modes,
        scan_ptr,
        literals_info,
        tests_info,
    );
    writeEvidence(ctx, data, resolved.evidence_path) catch |err| {
        markFailure(state, "evidence", "gate");
        return tool.fail(
            "ZA_E_IO",
            try std.fmt.allocPrint(
                ctx.arena,
                "cannot write gate evidence '{s}': {s}",
                .{ resolved.evidence_path, @errorName(err) },
            ),
            null,
        );
    };
    const summary = try std.fmt.allocPrint(
        ctx.arena,
        "gate: {s} PASS ({d}/{d} cases, recorded, port {s})",
        .{ result.unit, result.passed, result.total, result.port_hash },
    );
    return .{ .ok = .{ .summary = summary, .data = data } };
}

fn parseArgs(args: std.json.Value) tool.ArgumentError!Args {
    return .{
        .root = (try tool.strictString(args, "root")) orelse ".",
        .unit = (try tool.strictString(args, "unit")) orelse "slugify",
        .timeout_ms = (try tool.strictUint(args, "timeout_ms", 1, max_replay_timeout_ms)) orelse default_timeout_ms,
        .build_timeout_ms = (try tool.strictUint(args, "build_timeout_ms", 1, max_build_timeout_ms)) orelse default_build_timeout_ms,
        .gate_timeout_ms = (try tool.strictUint(args, "gate_timeout_ms", 1, max_gate_timeout_ms)) orelse default_gate_timeout_ms,
        .max_mismatch = (try tool.strictUint(args, "max_mismatch", 0, 1_000_000)) orelse 0,
    };
}

fn remainingGateMs(
    io: std.Io,
    started: std.Io.Timestamp,
    budget_ms: u64,
) ?u64 {
    const elapsed_ns = started.durationTo(std.Io.Timestamp.now(io, .awake)).toNanoseconds();
    const elapsed_ms: u64 = if (elapsed_ns > 0)
        @intCast(@divTrunc(elapsed_ns, std.time.ns_per_ms))
    else
        0;
    if (elapsed_ms >= budget_ms) return null;
    return budget_ms - elapsed_ms;
}

fn gateTimeout(
    ctx: *tool.Context,
    state: *GateState,
    check_id: []const u8,
    budget_ms: u64,
) !tool.Outcome {
    markFailure(state, check_id, "gate");
    return tool.fail(
        "ZA_E_TIMEOUT",
        try std.fmt.allocPrint(
            ctx.arena,
            "gate_timeout_ms of {d} ms exhausted before {s}",
            .{ budget_ms, check_id },
        ),
        "raise gate_timeout_ms or reduce the matrix/replay size",
    );
}

fn parseBuildMatrix(
    allocator: std.mem.Allocator,
    args: std.json.Value,
) MatrixError!?[]const units.BuildMode {
    const found = tool.get(args, "build_matrix") orelse return null;
    if (found != .array) return error.ExpectedArray;

    const items = found.array.items;
    if (items.len == 0) return error.EmptyMatrix;
    if (items.len > 3) return error.TooManyModes;

    const modes = try allocator.alloc(units.BuildMode, items.len);
    for (items, 0..) |item, index| {
        if (item != .string) return error.ExpectedString;
        const mode = parseBuildMode(item.string) orelse return error.UnknownMode;
        for (modes[0..index]) |seen| {
            if (seen == mode) return error.DuplicateMode;
        }
        modes[index] = mode;
    }
    return modes;
}

fn parseBuildMode(text: []const u8) ?units.BuildMode {
    if (std.mem.eql(u8, text, "debug")) return .debug;
    if (std.mem.eql(u8, text, "release-safe")) return .release_safe;
    if (std.mem.eql(u8, text, "release_safe")) return .release_safe;
    if (std.mem.eql(u8, text, "release-fast")) return .release_fast;
    if (std.mem.eql(u8, text, "release_fast")) return .release_fast;
    return null;
}

fn resultData(
    arena: std.mem.Allocator,
    result: *const diff.Result,
    case_count: usize,
    cases_hash: []const u8,
    source_present: usize,
    source_total: usize,
    evidence_path: []const u8,
    fuzz_info: FuzzInfo,
    tamper_info: TamperInfo,
    build_present: bool,
    build_modes: []const units.BuildMode,
    scan: ?*const static_checks.Scan,
    literals_info: LiteralsInfo,
    tests_info: TestsInfo,
) !std.json.Value {
    const checks = try arena.alloc(CheckOut, 15 + build_modes.len * 2);
    var index: usize = 0;

    var schema_details = tool.object();
    try tool.putInt(&schema_details, arena, "cases", @intCast(case_count));
    checks[index] = .{ .id = "case-schema", .status = "pass", .details = schema_details };
    index += 1;

    var source_details = tool.object();
    try tool.putInt(&source_details, arena, "present", @intCast(source_present));
    try tool.putInt(&source_details, arena, "total", @intCast(source_total));
    checks[index] = .{
        .id = "source-hash",
        .status = if (source_present == 0) "skip" else "pass",
        .details = source_details,
    };
    index += 1;

    var tamper_details = tool.object();
    if (tamper_info.present) {
        try tool.putInt(&tamper_details, arena, "ids", @intCast(tamper_info.ids));
        checks[index] = .{ .id = "tamper", .status = "pass", .details = tamper_details };
    } else {
        try tool.putString(&tamper_details, arena, "reason", "no cases lock");
        checks[index] = .{ .id = "tamper", .status = "skip", .details = tamper_details };
    }
    index += 1;

    if (scan) |static_scan| {
        var format_details = tool.object();
        if (static_scan.files.len > 0) {
            try tool.putInt(&format_details, arena, "files", @intCast(static_scan.files.len));
            checks[index] = .{ .id = "format", .status = "pass", .details = format_details };
        } else {
            try tool.putString(&format_details, arena, "reason", "no Zig sources");
            checks[index] = .{ .id = "format", .status = "skip", .details = format_details };
        }
        index += 1;

        var memory_details = tool.object();
        try tool.putInt(&memory_details, arena, "violations", @intCast(static_scan.memory.len));
        try tool.putInt(
            &memory_details,
            arena,
            "test_allocator_refs",
            @intCast(static_scan.test_allocator_refs),
        );
        checks[index] = .{ .id = "memory", .status = "pass", .details = memory_details };
        index += 1;

        var oop_details = tool.object();
        try tool.putInt(&oop_details, arena, "violations", @intCast(static_scan.oop.len));
        checks[index] = .{ .id = "oop", .status = "pass", .details = oop_details };
        index += 1;

        var safety_details = tool.object();
        try tool.putInt(&safety_details, arena, "violations", @intCast(static_scan.safety.len));
        checks[index] = .{ .id = "safety", .status = "pass", .details = safety_details };
        index += 1;

        var api_details = tool.object();
        if (static_scan.api_symbols > 0) {
            try tool.putInt(&api_details, arena, "symbols", @intCast(static_scan.api_symbols));
            try tool.putString(&api_details, arena, "hash", static_scan.api_hash);
            checks[index] = .{ .id = "api-surface", .status = "pass", .details = api_details };
        } else {
            try tool.putString(&api_details, arena, "reason", "no exported symbols found");
            checks[index] = .{ .id = "api-surface", .status = "skip", .details = api_details };
        }
        index += 1;

        var cheat_details = tool.object();
        if (static_scan.cheat_scanned) {
            try tool.putInt(&cheat_details, arena, "files", @intCast(static_scan.cheat_files));
            try tool.putInt(&cheat_details, arena, "violations", @intCast(static_scan.cheat.len));
            checks[index] = .{ .id = "cheat-runtime", .status = "pass", .details = cheat_details };
        } else {
            try tool.putString(&cheat_details, arena, "reason", "no src directory");
            checks[index] = .{ .id = "cheat-runtime", .status = "skip", .details = cheat_details };
        }
        index += 1;

        var literals_details = tool.object();
        if (literals_info.present) {
            try tool.putInt(&literals_details, arena, "entries", @intCast(literals_info.entries));
            try tool.putInt(&literals_details, arena, "occurrences", @intCast(literals_info.occurrences));
            checks[index] = .{ .id = "cheat-literals", .status = "pass", .details = literals_details };
        } else {
            try tool.putString(&literals_details, arena, "reason", "no cheat-literals baseline");
            checks[index] = .{ .id = "cheat-literals", .status = "skip", .details = literals_details };
        }
        index += 1;

        var tests_details = tool.object();
        if (tests_info.present) {
            try tool.putInt(&tests_details, arena, "test_blocks", @intCast(tests_info.test_blocks));
            try tool.putInt(&tests_details, arena, "assertions", @intCast(tests_info.assertions));
            try tool.putInt(&tests_details, arena, "tests", @intCast(tests_info.tests));
            try tool.putInt(&tests_details, arena, "helpers", @intCast(tests_info.helpers));
            try tool.putInt(&tests_details, arena, "helper_calls", @intCast(tests_info.helper_calls));
            checks[index] = .{ .id = "cheat-tests", .status = "pass", .details = tests_details };
        } else {
            try tool.putString(&tests_details, arena, "reason", "no cheat-tests baseline");
            checks[index] = .{ .id = "cheat-tests", .status = "skip", .details = tests_details };
        }
        index += 1;
    } else {
        const static_checks_ids = [_][]const u8{
            "format",
            "memory",
            "oop",
            "safety",
            "api-surface",
            "cheat-runtime",
            "cheat-literals",
            "cheat-tests",
        };
        for (static_checks_ids) |check_id| {
            var details = tool.object();
            try tool.putString(&details, arena, "reason", "unit has no build path");
            checks[index] = .{ .id = check_id, .status = "skip", .details = details };
            index += 1;
        }
    }

    for (build_modes) |mode| {
        const build_id = try std.fmt.allocPrint(arena, "build-{s}", .{mode.checkSuffix()});
        const tests_id = try std.fmt.allocPrint(arena, "tests-{s}", .{mode.checkSuffix()});

        var build_details = tool.object();
        var test_details = tool.object();
        if (build_present) {
            try tool.putString(&build_details, arena, "mode", mode.displayName());
            try tool.putString(&test_details, arena, "mode", mode.displayName());
            checks[index] = .{ .id = build_id, .status = "pass", .details = build_details };
            index += 1;
            checks[index] = .{ .id = tests_id, .status = "pass", .details = test_details };
            index += 1;
        } else {
            try tool.putString(&build_details, arena, "reason", "unit has no build path");
            try tool.putString(&test_details, arena, "reason", "unit has no build path");
            checks[index] = .{ .id = build_id, .status = "skip", .details = build_details };
            index += 1;
            checks[index] = .{ .id = tests_id, .status = "skip", .details = test_details };
            index += 1;
        }
    }

    var replay_details = tool.object();
    try tool.putInt(&replay_details, arena, "passed", @intCast(result.passed));
    try tool.putInt(&replay_details, arena, "total", @intCast(result.total));
    try tool.putInt(&replay_details, arena, "failed", @intCast(result.failed));
    checks[index] = .{
        .id = "replay",
        .status = if (result.failed == 0) "pass" else "warn",
        .details = replay_details,
    };
    index += 1;

    var fuzz_details = tool.object();
    if (fuzz_info.present) {
        try tool.putInt(&fuzz_details, arena, "cases", @intCast(fuzz_info.cases));
        try tool.putInt(&fuzz_details, arena, "passed", @intCast(fuzz_info.passed));
        try tool.putInt(&fuzz_details, arena, "failed", @intCast(fuzz_info.failed));
        if (fuzz_info.cases_hash) |value| try tool.putString(&fuzz_details, arena, "hash", value);
    } else {
        try tool.putString(&fuzz_details, arena, "reason", "no cases.fuzz.jsonl");
    }
    checks[index] = .{
        .id = "fuzz",
        .status = if (!fuzz_info.present) "skip" else if (fuzz_info.failed == 0) "pass" else "warn",
        .details = fuzz_details,
    };
    index += 1;

    var port_details = tool.object();
    try tool.putString(&port_details, arena, "hash", result.port_hash);
    try tool.putString(
        &port_details,
        arena,
        "mode",
        if (build_present and build_modes.len > 0)
            build_modes[build_modes.len - 1].displayName()
        else
            "prebuilt",
    );
    checks[index] = .{ .id = "port", .status = "pass", .details = port_details };
    index += 1;

    var bench_details = tool.object();
    try tool.putString(&bench_details, arena, "reason", "informational; bench is verified=false");
    checks[index] = .{ .id = "bench", .status = "skip", .details = bench_details };
    index += 1;

    std.debug.assert(index == checks.len);

    const output: GateOut = .{
        .unit = result.unit,
        .passed = true,
        .checks = checks,
        .cases_hash = cases_hash,
        .fuzz_cases_hash = fuzz_info.cases_hash,
        .fuzz_passed = fuzz_info.passed,
        .fuzz_failed = fuzz_info.failed,
        .port_hash = result.port_hash,
        .stale = false,
        .evidence = evidence_path,
    };
    const serialized = try std.json.Stringify.valueAlloc(arena, output, .{});
    return std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        serialized,
        .{ .allocate = .alloc_always },
    );
}

fn fileExists(io: std.Io, path: []const u8) bool {
    const file = std.Io.Dir.cwd().openFile(io, path, .{}) catch return false;
    file.close(io);
    return true;
}

fn dirExists(io: std.Io, path: []const u8) bool {
    const dir = std.Io.Dir.cwd().openDir(io, path, .{}) catch return false;
    dir.close(io);
    return true;
}

fn runFormatCheck(
    ctx: *tool.Context,
    state: *GateState,
    build_path: []const u8,
    zig_exe: []const u8,
    files: []const []const u8,
    timeout_ms: u64,
    gate_limited: bool,
    gate_budget_ms: u64,
) !?tool.Outcome {
    var argv: std.array_list.Managed([]const u8) = .init(ctx.arena);
    try argv.append(zig_exe);
    try argv.append("fmt");
    try argv.append("--check");
    try argv.appendSlice(files);

    var result = runner_core.command.run(ctx.gpa, ctx.io, .{
        .argv = argv.items,
        .cwd = build_path,
        .timeout_ms = timeout_ms,
    }) catch |err| {
        markFailure(state, "format", "static");
        return try gateFail(
            ctx,
            "format check could not start Zig: {s}",
            .{@errorName(err)},
        );
    };
    defer result.deinit(ctx.gpa);

    const tail = outputTail(result.output(), 4096);
    if (result.timed_out) {
        markFailure(state, "format", "static");
        const message = if (gate_limited)
            try std.fmt.allocPrint(
                ctx.arena,
                "format timed out under gate_timeout_ms={d} ms: {s}",
                .{ gate_budget_ms, if (tail.len > 0) tail else "no output" },
            )
        else
            try std.fmt.allocPrint(
                ctx.arena,
                "format timed out after {d} ms: {s}",
                .{ timeout_ms, if (tail.len > 0) tail else "no output" },
            );
        return tool.fail(
            "ZA_E_TIMEOUT",
            message,
            if (gate_limited)
                "raise gate_timeout_ms or build_timeout_ms, or reduce the matrix"
            else
                "raise build_timeout_ms or fix the hanging formatter",
        );
    }
    if (result.success()) return null;

    markFailure(state, "format", "static");
    return try gateFail(
        ctx,
        "format check failed: {s}",
        .{if (tail.len > 0) tail else "no output"},
    );
}

fn runBuildCommand(
    ctx: *tool.Context,
    state: *GateState,
    build_path: []const u8,
    check_id: []const u8,
    argv: []const []const u8,
    build_timeout_ms: u64,
    mode: units.BuildMode,
    gate_limited: bool,
    gate_budget_ms: u64,
) !?tool.Outcome {
    var result = runner_core.command.run(ctx.gpa, ctx.io, .{
        .argv = argv,
        .cwd = build_path,
        .timeout_ms = build_timeout_ms,
    }) catch |err| {
        markFailure(state, check_id, "build");
        return try gateFail(
            ctx,
            "{s} check could not start Zig: {s}",
            .{ check_id, @errorName(err) },
        );
    };
    defer result.deinit(ctx.gpa);

    const tail = outputTail(result.output(), 4096);

    if (result.timed_out) {
        markFailure(state, check_id, "build");
        const message = if (gate_limited)
            try std.fmt.allocPrint(
                ctx.arena,
                "{s} timed out under gate_timeout_ms={d} ms ({s}): {s}",
                .{ check_id, gate_budget_ms, mode.displayName(), if (tail.len > 0) tail else "no output" },
            )
        else
            try std.fmt.allocPrint(
                ctx.arena,
                "{s} timed out after {d} ms ({s}): {s}",
                .{ check_id, build_timeout_ms, mode.displayName(), if (tail.len > 0) tail else "no output" },
            );
        return tool.fail(
            "ZA_E_TIMEOUT",
            message,
            if (gate_limited)
                "raise gate_timeout_ms or build_timeout_ms, or reduce the matrix"
            else
                "raise build_timeout_ms or fix the hanging build step",
        );
    }

    if (result.success()) return null;

    markFailure(state, check_id, "build");
    return try gateFail(
        ctx,
        "{s} failed ({s}): {s}",
        .{ check_id, mode.displayName(), if (tail.len > 0) tail else "no output" },
    );
}

/// Returns a UTF-8-safe tail: never starts in the middle of a codepoint.
fn outputTail(output: []const u8, limit: usize) []const u8 {
    const trimmed = std.mem.trim(u8, output, " \t\r\n");
    if (trimmed.len <= limit) return trimmed;

    var start = trimmed.len - limit;
    while (start > 0 and (trimmed[start] & 0xC0) == 0x80) start -= 1;
    return trimmed[start..];
}

fn writeEvidence(
    ctx: *tool.Context,
    data: std.json.Value,
    evidence_path: []const u8,
) !void {
    var evidence = tool.object();
    try tool.putInt(&evidence, ctx.arena, "v", 1);
    try tool.putString(&evidence, ctx.arena, "tool", "gate");

    var iterator = data.object.iterator();
    while (iterator.next()) |entry| {
        // The tool reply carries the absolute evidence path for the client; the
        // evidence file itself stays deterministic and checkout-independent.
        if (std.mem.eql(u8, entry.key_ptr.*, "evidence")) continue;
        try tool.put(&evidence, ctx.arena, entry.key_ptr.*, entry.value_ptr.*);
    }

    try writeEvidenceFile(ctx, evidence, evidence_path);
}

fn writeFailureEvidence(
    ctx: *tool.Context,
    state: *const GateState,
    failure: tool.Failure,
    evidence_path: []const u8,
) !void {
    var evidence = tool.object();
    try tool.putInt(&evidence, ctx.arena, "v", 1);
    try tool.putString(&evidence, ctx.arena, "tool", "gate");
    try tool.putString(&evidence, ctx.arena, "unit", state.unit);
    try tool.putBool(&evidence, ctx.arena, "passed", false);

    var checks = tool.array(ctx.arena);
    if (state.failed_check) |check_id| {
        var check = tool.object();
        try tool.putString(&check, ctx.arena, "id", check_id);
        try tool.putString(&check, ctx.arena, "status", "fail");
        var details = tool.object();
        try tool.putString(
            &details,
            ctx.arena,
            "phase",
            state.failed_phase orelse "gate",
        );
        if (state.failed_file) |file| {
            const safe_file = try secret_redact.redact(ctx.arena, file);
            try tool.putString(&details, ctx.arena, "file", safe_file);
        }
        if (state.failed_line > 0) {
            try tool.putInt(&details, ctx.arena, "line", @intCast(state.failed_line));
        }
        if (state.failed_token) |token| {
            const safe_token = try secret_redact.redact(ctx.arena, token);
            try tool.putString(&details, ctx.arena, "token", safe_token);
        }
        if (state.failed_test) |test_name| {
            const safe_test = try secret_redact.redact(ctx.arena, test_name);
            try tool.putString(&details, ctx.arena, "test", safe_test);
        }
        if (state.failed_value_sha256) |value| {
            try tool.putString(&details, ctx.arena, "value_sha256", value);
        }
        if (state.failed_kind) |kind| {
            const safe_kind = try secret_redact.redact(ctx.arena, kind);
            try tool.putString(&details, ctx.arena, "kind", safe_kind);
        }
        if (state.failed_reason) |reason| {
            const safe_reason = try secret_redact.redact(ctx.arena, reason);
            try tool.putString(&details, ctx.arena, "reason", safe_reason);
        }
        try tool.put(&check, ctx.arena, "details", details);
        try tool.append(&checks, check);
    }
    try tool.put(&evidence, ctx.arena, "checks", checks);
    try putNullableString(&evidence, ctx.arena, "cases_hash", state.cases_hash);
    try putNullableString(&evidence, ctx.arena, "fuzz_cases_hash", state.fuzz.cases_hash);
    try tool.putInt(&evidence, ctx.arena, "fuzz_passed", @intCast(state.fuzz.passed));
    try tool.putInt(&evidence, ctx.arena, "fuzz_failed", @intCast(state.fuzz.failed));
    try putNullableString(&evidence, ctx.arena, "port_hash", state.port_hash);
    try tool.putBool(
        &evidence,
        ctx.arena,
        "stale",
        std.mem.eql(u8, failure.code, "ZA_E_STALE"),
    );

    // Failure evidence is persisted and can be embedded in report bundles, so
    // it must be redacted at rest too (not only in the MCP error envelope).
    // Never fall back to raw text on sanitization failure.
    const safe_message = try sanitizeEvidenceRedacted(ctx.arena, failure.message, state);
    var error_object = tool.object();
    try tool.putString(&error_object, ctx.arena, "code", failure.code);
    try tool.putString(&error_object, ctx.arena, "message", safe_message);
    if (failure.hint) |hint| {
        const safe_hint = try sanitizeRootRedacted(ctx.arena, hint, state.root);
        try tool.putString(&error_object, ctx.arena, "hint", safe_hint);
    }
    try tool.put(&evidence, ctx.arena, "error", error_object);

    try writeEvidenceFile(ctx, evidence, evidence_path);
}

fn sanitizeEvidenceRedacted(
    allocator: std.mem.Allocator,
    text: []const u8,
    state: *const GateState,
) ![]const u8 {
    const sanitized = try sanitizeEvidence(allocator, text, state);
    return try secret_redact.redact(allocator, sanitized);
}

fn sanitizeRootRedacted(
    allocator: std.mem.Allocator,
    text: []const u8,
    root: ?[]const u8,
) ![]const u8 {
    const sanitized = try sanitizeRoot(allocator, text, root);
    return try secret_redact.redact(allocator, sanitized);
}

const Replacement = struct {
    needle: []const u8,
    replacement: []const u8,
};

/// Sanitizes text for evidence: drops volatile build-wrapper command lines,
/// strips ANSI escapes, and replaces checkout/toolchain paths with stable
/// placeholders. The client-facing failure object keeps the original text.
fn sanitizeEvidence(
    allocator: std.mem.Allocator,
    text: []const u8,
    state: *const GateState,
) ![]const u8 {
    var filtered: std.array_list.Managed(u8) = .init(allocator);
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trimEnd(u8, raw_line, "\r");
        if (isVolatileBuildLine(line)) continue;

        const clean = try stripAnsi(allocator, line);
        if (filtered.items.len > 0) try filtered.append('\n');
        try filtered.appendSlice(clean);
    }

    const ordered = [_]Replacement{
        .{ .needle = state.build_path orelse "", .replacement = "<build>" },
        .{ .needle = state.std_dir orelse "", .replacement = "<zig-std>" },
        .{ .needle = state.lib_dir orelse "", .replacement = "<zig-lib>" },
        .{ .needle = state.zig_exe_dir orelse "", .replacement = "<zig>" },
        .{ .needle = state.global_cache_dir orelse "", .replacement = "<zig-cache>" },
        .{ .needle = state.root orelse "", .replacement = "<root>" },
    };

    var output: []const u8 = filtered.items;
    for (ordered) |entry| {
        if (entry.needle.len == 0) continue;
        output = try replaceAll(allocator, output, entry.needle, entry.replacement);
    }
    return output;
}

fn isVolatileBuildLine(line: []const u8) bool {
    const trimmed = std.mem.trim(u8, line, " \t");
    if (std.mem.startsWith(u8, trimmed, "error: the following build command exited")) return true;
    if (std.mem.startsWith(u8, trimmed, "error: the following command failed:")) return true;
    if (std.mem.indexOf(u8, trimmed, "--seed=") != null and
        std.mem.indexOf(u8, trimmed, "--global-cache=") != null) return true;
    return false;
}

fn stripAnsi(allocator: std.mem.Allocator, text: []const u8) ![]const u8 {
    if (std.mem.indexOfScalar(u8, text, 0x1b) == null) return text;

    var output: std.array_list.Managed(u8) = .init(allocator);
    var index: usize = 0;
    while (index < text.len) {
        if (text[index] == 0x1b and index + 1 < text.len and text[index + 1] == '[') {
            index += 2;
            while (index < text.len and !(text[index] >= 0x40 and text[index] <= 0x7e)) : (index += 1) {}
            if (index < text.len) index += 1;
            continue;
        }
        try output.append(text[index]);
        index += 1;
    }
    return output.toOwnedSlice();
}

fn replaceAll(
    allocator: std.mem.Allocator,
    text: []const u8,
    needle: []const u8,
    replacement: []const u8,
) ![]const u8 {
    if (needle.len == 0) return text;

    var output: std.array_list.Managed(u8) = .init(allocator);
    var remaining = text;
    var found = false;
    while (std.mem.indexOf(u8, remaining, needle)) |index| {
        found = true;
        try output.appendSlice(remaining[0..index]);
        try output.appendSlice(replacement);
        remaining = remaining[index + needle.len ..];
    }
    if (!found) return text;
    try output.appendSlice(remaining);
    return output.toOwnedSlice();
}

fn sanitizeRoot(
    allocator: std.mem.Allocator,
    text: []const u8,
    root: ?[]const u8,
) ![]const u8 {
    const root_path = root orelse return text;
    if (root_path.len == 0) return text;
    return replaceAll(allocator, text, root_path, "<root>");
}

fn putNullableString(
    object: *std.json.Value,
    allocator: std.mem.Allocator,
    key: []const u8,
    value: ?[]const u8,
) !void {
    if (value) |text| {
        try tool.putString(object, allocator, key, text);
    } else {
        try tool.put(object, allocator, key, .null);
    }
}

fn writeEvidenceFile(
    ctx: *tool.Context,
    evidence: std.json.Value,
    evidence_path: []const u8,
) !void {
    const json = try std.json.Stringify.valueAlloc(ctx.arena, evidence, .{ .whitespace = .indent_2 });
    const bytes = try std.fmt.allocPrint(ctx.arena, "{s}\n", .{json});

    if (std.fs.path.dirname(evidence_path)) |directory| {
        try std.Io.Dir.cwd().createDirPath(ctx.io, directory);
    }
    try atomic_write.writeFile(ctx.io, ctx.arena, evidence_path, bytes);
}

fn hasCaseSourceHash(case: std.json.Value) bool {
    if (case != .object) return false;
    const meta = case.object.get("meta") orelse return false;
    if (meta != .object) return false;
    const source_hash = meta.object.get("source_hash") orelse return false;
    return source_hash == .string and std.mem.startsWith(u8, source_hash.string, "sha256:");
}

fn staleFail(
    ctx: *tool.Context,
    comptime format: []const u8,
    args: anytype,
) !tool.Outcome {
    const message = try std.fmt.allocPrint(ctx.arena, format, args);
    return tool.fail("ZA_E_STALE", message, "re-record the affected cases");
}

fn gateFail(
    ctx: *tool.Context,
    comptime format: []const u8,
    args: anytype,
) !tool.Outcome {
    const message = try std.fmt.allocPrint(ctx.arena, format, args);
    return tool.fail("ZA_E_GATE", message, null);
}

fn cheatFail(
    ctx: *tool.Context,
    comptime format: []const u8,
    args: anytype,
) !tool.Outcome {
    const message = try std.fmt.allocPrint(ctx.arena, format, args);
    return tool.fail(
        "ZA_E_CHEAT",
        message,
        "review the case lock or port source; regenerate the lock explicitly after review",
    );
}

fn describeLockMismatch(
    allocator: std.mem.Allocator,
    unit: []const u8,
    mismatch: case_lock.Mismatch,
) ![]const u8 {
    return switch (mismatch) {
        .unit => |entry| std.fmt.allocPrint(
            allocator,
            "unit mismatch: lock={s}, actual={s}",
            .{ entry.lock, unit },
        ),
        .cases_hash => |entry| std.fmt.allocPrint(
            allocator,
            "cases_hash mismatch: lock={s}, actual={s}",
            .{ entry.lock, entry.actual },
        ),
        .id_count => |entry| std.fmt.allocPrint(
            allocator,
            "id count mismatch: lock={d}, actual={d}",
            .{ entry.lock, entry.actual },
        ),
        .id => |entry| std.fmt.allocPrint(
            allocator,
            "ids[{d}] mismatch: lock={s}, actual={s}",
            .{ entry.index, entry.lock, entry.actual },
        ),
    };
}

fn usageOutcome(
    ctx: *tool.Context,
    comptime format: []const u8,
    args: anytype,
) !tool.Outcome {
    const message = try std.fmt.allocPrint(ctx.arena, format, args);
    return tool.fail("ZA_E_USAGE", message, null);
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
            .tool_count = 6,
        };
    }
};

test "gate budget exhaustion maps to ZA_E_TIMEOUT with the next check id" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();

    var state: GateState = .{ .unit = "slugify", .root = "." };
    const outcome = try gateTimeout(&ctx, &state, "case-schema", 123);
    const failure = switch (outcome) {
        .fail => |failure| failure,
        .ok => return error.TestUnexpectedResult,
    };

    try std.testing.expectEqualStrings("ZA_E_TIMEOUT", failure.code);
    try std.testing.expectEqualStrings("case-schema", state.failed_check.?);
    try std.testing.expectEqualStrings("gate", state.failed_phase.?);
    try std.testing.expect(std.mem.indexOf(u8, failure.message, "123") != null);
    try std.testing.expect(std.mem.indexOf(u8, failure.message, "case-schema") != null);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const evidence_path = try std.fs.path.join(std.testing.allocator, &.{
        ".zig-cache/tmp",
        tmp.sub_path[0..],
        "gate-budget.json",
    });
    defer std.testing.allocator.free(evidence_path);
    try writeFailureEvidence(&ctx, &state, failure, evidence_path);

    const bytes = try std.Io.Dir.cwd().readFileAlloc(
        ctx.io,
        evidence_path,
        ctx.arena,
        .limited(64 * 1024),
    );
    const evidence = try std.json.parseFromSliceLeaky(
        std.json.Value,
        ctx.arena,
        bytes,
        .{ .allocate = .alloc_always },
    );
    try std.testing.expectEqual(false, evidence.object.get("passed").?.bool);
    const checks = evidence.object.get("checks").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), checks.len);
    try std.testing.expectEqualStrings("case-schema", checks[0].object.get("id").?.string);
    try std.testing.expectEqualStrings("fail", checks[0].object.get("status").?.string);
    try std.testing.expectEqualStrings(
        "ZA_E_TIMEOUT",
        evidence.object.get("error").?.object.get("code").?.string,
    );
}

test "failure paths are sanitized to a root placeholder" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const safe = try sanitizeRoot(
        arena,
        "cannot read C:\\repo\\fixtures/x and C:\\repo\\fixtures/y",
        "C:\\repo",
    );
    try std.testing.expectEqualStrings(
        "cannot read <root>\\fixtures/x and <root>\\fixtures/y",
        safe,
    );
}

test "cheat failure evidence carries file, line, token, and reason" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();

    var state: GateState = .{ .unit = "slugify", .root = "." };
    markFailure(&state, "cheat-runtime", "static");
    state.failed_file = "src/port.zig";
    state.failed_line = 4;
    state.failed_token = "cases.jsonl";
    state.failed_test = "test name";
    state.failed_value_sha256 = "sha256:3333333333333333333333333333333333333333333333333333333333333333";
    state.failed_kind = "string";
    state.failed_reason = "reads the oracle";

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const evidence_path = try std.fs.path.join(std.testing.allocator, &.{
        ".zig-cache/tmp",
        tmp.sub_path[0..],
        "gate-cheat.json",
    });
    defer std.testing.allocator.free(evidence_path);

    const failure: tool.Failure = .{
        .code = "ZA_E_CHEAT",
        .message = "cheat-runtime check failed: src/port.zig:4 references cases.jsonl",
        .hint = null,
        .retryable = false,
    };
    try writeFailureEvidence(&ctx, &state, failure, evidence_path);

    const bytes = try std.Io.Dir.cwd().readFileAlloc(
        ctx.io,
        evidence_path,
        ctx.arena,
        .limited(64 * 1024),
    );
    const evidence = try std.json.parseFromSliceLeaky(
        std.json.Value,
        ctx.arena,
        bytes,
        .{ .allocate = .alloc_always },
    );
    const checks = evidence.object.get("checks").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), checks.len);
    const check = checks[0].object;
    try std.testing.expectEqualStrings("cheat-runtime", check.get("id").?.string);
    try std.testing.expectEqualStrings("fail", check.get("status").?.string);
    const details = check.get("details").?.object;
    try std.testing.expectEqualStrings("static", details.get("phase").?.string);
    try std.testing.expectEqualStrings("src/port.zig", details.get("file").?.string);
    try std.testing.expectEqual(@as(i64, 4), details.get("line").?.integer);
    try std.testing.expectEqualStrings("cases.jsonl", details.get("token").?.string);
    try std.testing.expectEqualStrings("test name", details.get("test").?.string);
    try std.testing.expectEqualStrings(
        "sha256:3333333333333333333333333333333333333333333333333333333333333333",
        details.get("value_sha256").?.string,
    );
    try std.testing.expectEqualStrings("string", details.get("kind").?.string);
    try std.testing.expectEqualStrings("reads the oracle", details.get("reason").?.string);
}

test "failure evidence redacts secrets in message, hint, and check details" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();

    var state: GateState = .{
        .unit = "slugify",
        .root = "C:\\repo",
        .build_path = "C:\\repo\\fixtures\\slugify\\zig",
    };
    markFailure(&state, "build-debug", "build");
    state.failed_file = "src/port.zig";
    state.failed_token = "password=hunter2leak";
    state.failed_test = "test password=hunter2leak";
    state.failed_kind = "string";
    state.failed_reason = "build said token ghp_ABCDEFGHIJKLMNOPQRST";

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const evidence_path = try std.fs.path.join(std.testing.allocator, &.{
        ".zig-cache/tmp",
        tmp.sub_path[0..],
        "gate-secret.json",
    });
    defer std.testing.allocator.free(evidence_path);

    const failure: tool.Failure = .{
        .code = "ZA_E_GATE",
        .message = "build-debug failed (Debug): error: C:\\repo\\fixtures\\slugify\\zig\\src\\port.zig:3 password=hunter2leak\n" ++
            "password=-----BEGIN RSA PRIVATE KEY-----\nFAKEPEMBODY\n-----END RSA PRIVATE KEY-----\n" ++
            "secret=mysecret.json",
        .hint = "case password=hunter2leak",
        .retryable = false,
    };
    try writeFailureEvidence(&ctx, &state, failure, evidence_path);

    const bytes = try std.Io.Dir.cwd().readFileAlloc(
        ctx.io,
        evidence_path,
        ctx.arena,
        .limited(64 * 1024),
    );
    try std.testing.expect(std.mem.indexOf(u8, bytes, "hunter2leak") == null);
    try std.testing.expect(std.mem.indexOf(u8, bytes, "FAKEPEMBODY") == null);
    try std.testing.expect(std.mem.indexOf(u8, bytes, "BEGIN RSA PRIVATE KEY") == null);
    try std.testing.expect(std.mem.indexOf(u8, bytes, "END RSA PRIVATE KEY") == null);
    try std.testing.expect(std.mem.indexOf(u8, bytes, "ghp_ABCDEFGHIJKLMNOPQRST") == null);
    try std.testing.expect(std.mem.indexOf(u8, bytes, "mysecret.json") == null);
    try std.testing.expect(std.mem.indexOf(u8, bytes, "[REDACTED:credential]") != null);
    try std.testing.expect(std.mem.indexOf(u8, bytes, "[REDACTED:private_key]") != null);
    try std.testing.expect(std.mem.indexOf(u8, bytes, "[REDACTED:github_token]") != null);
    try std.testing.expect(std.mem.indexOf(u8, bytes, "<build>") != null);

    const evidence = try std.json.parseFromSliceLeaky(
        std.json.Value,
        ctx.arena,
        bytes,
        .{ .allocate = .alloc_always },
    );
    const error_obj = evidence.object.get("error").?.object;
    try std.testing.expect(std.mem.indexOf(u8, error_obj.get("message").?.string, "hunter2leak") == null);
    try std.testing.expect(std.mem.indexOf(u8, error_obj.get("hint").?.string, "hunter2leak") == null);
    const details = evidence.object.get("checks").?.array.items[0].object.get("details").?.object;
    try std.testing.expectEqualStrings("src/port.zig", details.get("file").?.string);
    try std.testing.expectEqualStrings("string", details.get("kind").?.string);
    try std.testing.expect(std.mem.indexOf(u8, details.get("token").?.string, "hunter2leak") == null);
    try std.testing.expect(std.mem.indexOf(u8, details.get("test").?.string, "hunter2leak") == null);
    try std.testing.expect(std.mem.indexOf(u8, details.get("reason").?.string, "ghp_ABCDEFGHIJKLMNOPQRST") == null);
}

test "build evidence drops volatile wrapper lines and toolchain paths" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const state: GateState = .{
        .root = "E:\\repo",
        .build_path = "E:\\repo\\fixtures\\echo\\zig",
        .zig_exe_dir = "C:\\zig",
        .lib_dir = "C:\\zig\\lib",
        .std_dir = "C:\\zig\\lib\\std",
        .global_cache_dir = "C:\\Users\\dev\\AppData\\Local\\zig",
    };
    const input =
        "error: the following build command exited with code 1:\n" ++
        "C:\\zig\\zig.exe build --global-cache=C:\\Users\\dev\\AppData\\Local\\zig --seed=0x123 -Doptimize=ReleaseSafe\n" ++
        "error: E:\\repo\\fixtures\\echo\\zig\\src\\port.zig:3: bad token\n" ++
        "note: cache C:\\Users\\dev\\AppData\\Local\\zig\\o\\abc\n";

    const safe = try sanitizeEvidence(arena, input, &state);
    try std.testing.expectEqualStrings(
        "error: <build>\\src\\port.zig:3: bad token\nnote: cache <zig-cache>\\o\\abc\n",
        safe,
    );
}

test "output tail never starts inside a UTF-8 codepoint" {
    try std.testing.expectEqualStrings("€", outputTail("a€", 2));
    try std.testing.expectEqualStrings("tail", outputTail("  tail \n", 64));
}

test "gate budget remaining shrinks and expires" {
    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const started = std.Io.Timestamp.now(io, .awake)
        .subDuration(std.Io.Duration.fromMilliseconds(50));
    const remaining = remainingGateMs(io, started, 1_000).?;
    try std.testing.expect(remaining > 0 and remaining <= 1_000);
    try std.testing.expect(remainingGateMs(io, started, 10) == null);
}

test "gate timeout maxima accept one hour and reject above" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var args = tool.object();
    try tool.putInt(&args, arena, "build_timeout_ms", 3_600_000);
    try tool.putInt(&args, arena, "gate_timeout_ms", 3_600_000);
    const parsed = try parseArgs(args);
    try std.testing.expectEqual(@as(u64, 3_600_000), parsed.build_timeout_ms);
    try std.testing.expectEqual(@as(u64, 3_600_000), parsed.gate_timeout_ms);
    try std.testing.expectEqual(default_timeout_ms, parsed.timeout_ms);

    var high_build = tool.object();
    try tool.putInt(&high_build, arena, "build_timeout_ms", 3_600_001);
    try std.testing.expectError(error.OutOfRange, parseArgs(high_build));

    var high_gate = tool.object();
    try tool.putInt(&high_gate, arena, "gate_timeout_ms", 3_600_001);
    try std.testing.expectError(error.OutOfRange, parseArgs(high_gate));

    var high_replay = tool.object();
    try tool.putInt(&high_replay, arena, "timeout_ms", 600_001);
    try std.testing.expectError(error.OutOfRange, parseArgs(high_replay));
}

test "build matrix parser accepts stable names and rejects duplicates" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var args = tool.object();
    var matrix = tool.array(arena);
    try tool.append(&matrix, .{ .string = "debug" });
    try tool.append(&matrix, .{ .string = "release-safe" });
    try tool.put(&args, arena, "build_matrix", matrix);

    const modes = (try parseBuildMatrix(arena, args)).?;
    try std.testing.expectEqualSlices(units.BuildMode, &.{ .debug, .release_safe }, modes);

    var duplicate = tool.object();
    var duplicate_matrix = tool.array(arena);
    try tool.append(&duplicate_matrix, .{ .string = "debug" });
    try tool.append(&duplicate_matrix, .{ .string = "debug" });
    try tool.put(&duplicate, arena, "build_matrix", duplicate_matrix);
    try std.testing.expectError(error.DuplicateMode, parseBuildMatrix(arena, duplicate));

    var unknown = tool.object();
    var unknown_matrix = tool.array(arena);
    try tool.append(&unknown_matrix, .{ .string = "fast" });
    try tool.put(&unknown, arena, "build_matrix", unknown_matrix);
    try std.testing.expectError(error.UnknownMode, parseBuildMatrix(arena, unknown));
}

test "gate result data emits one build/tests check per mode" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var result = diff.Result{
        .unit = "slugify",
        .total = 1,
        .passed = 1,
        .failed = 0,
        .skipped = 0,
        .mismatches = &.{},
        .coverage = .{},
        .port_hash = "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        .stale = false,
        .arena = undefined,
    };
    const scan = static_checks.Scan{
        .files = &.{"build.zig"},
        .test_allocator_refs = 3,
        .api_symbols = 1,
        .api_hash = "sha256:2222222222222222222222222222222222222222222222222222222222222222",
    };
    const data = try resultData(
        arena,
        &result,
        1,
        "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        1,
        1,
        "evidence/gate.json",
        .{},
        .{},
        true,
        &.{ .debug, .release_safe },
        &scan,
        .{},
        .{},
    );

    const checks = data.object.get("checks").?.array.items;
    try std.testing.expectEqual(@as(usize, 19), checks.len);
    const expected = [_][]const u8{
        "case-schema",
        "source-hash",
        "tamper",
        "format",
        "memory",
        "oop",
        "safety",
        "api-surface",
        "cheat-runtime",
        "cheat-literals",
        "cheat-tests",
        "build-debug",
        "tests-debug",
        "build-safe",
        "tests-safe",
        "replay",
        "fuzz",
        "port",
        "bench",
    };
    for (checks, expected) |check, id| {
        try std.testing.expectEqualStrings(id, check.object.get("id").?.string);
    }
    try std.testing.expectEqualStrings(
        "skip",
        checks[2].object.get("status").?.string,
    );
    try std.testing.expectEqualStrings(
        "skip",
        checks[9].object.get("status").?.string,
    );
    try std.testing.expectEqualStrings(
        "skip",
        checks[10].object.get("status").?.string,
    );
    try std.testing.expectEqualStrings(
        "Debug",
        checks[11].object.get("details").?.object.get("mode").?.string,
    );
    try std.testing.expectEqualStrings(
        "ReleaseSafe",
        checks[13].object.get("details").?.object.get("mode").?.string,
    );
    try std.testing.expectEqualStrings(
        "ReleaseSafe",
        checks[17].object.get("details").?.object.get("mode").?.string,
    );
    try std.testing.expectEqual(
        @as(i64, 3),
        checks[4].object.get("details").?.object.get("test_allocator_refs").?.integer,
    );
    try std.testing.expectEqualStrings(
        "sha256:2222222222222222222222222222222222222222222222222222222222222222",
        checks[7].object.get("details").?.object.get("hash").?.string,
    );
}

test "gate rejects non-object arguments" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();

    const outcome = try run(&ctx, .null);
    const failure = switch (outcome) {
        .fail => |failure| failure,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_USAGE", failure.code);
}

test "gate returns ZA_E_NOT_FOUND for an unknown unit" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    var ctx = harness.context();

    var arguments: std.json.ObjectMap = .empty;
    try arguments.put(ctx.arena, "unit", .{ .string = "missing" });
    const outcome = try run(&ctx, .{ .object = arguments });
    const failure = switch (outcome) {
        .fail => |failure| failure,
        .ok => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("ZA_E_NOT_FOUND", failure.code);
}
