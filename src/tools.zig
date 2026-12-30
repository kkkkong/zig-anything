const std = @import("std");
const tool = @import("tool.zig");
const doctor = @import("doctor.zig");
const zig_api = @import("zig_api.zig");
const analyze_tool = @import("analyze_tool.zig");
const profile_tool = @import("profile_tool.zig");
const record_tool = @import("record_tool.zig");
const lock_tool = @import("lock_tool.zig");
const diff_tool = @import("diff_tool.zig");
const bench_tool = @import("bench_tool.zig");
const fuzz_tool = @import("fuzz_tool.zig");
const gate_tool = @import("gate_tool.zig");
const report_tool = @import("report_tool.zig");
const map_tool = @import("map_tool.zig");
const rules_tool = @import("rules_tool.zig");

pub const all = [_]tool.Tool{
    .{
        .name = "doctor",
        .title = "Environment and workspace health",
        .description = "Check the pinned Zig toolchain, stdlib location, platform, workspace, sandbox, and MCP surface. Read-only.",
        .read_only = true,
        .idempotent = true,
        .input_schema =
        \\{
        \\  "type": "object",
        \\  "properties": {
        \\    "root": { "type": "string", "default": "." },
        \\    "deep": { "type": "boolean", "default": false }
        \\  },
        \\  "additionalProperties": false
        \\}
        ,
        .run = doctor.run,
    },
    .{
        .name = "zig_api",
        .title = "Query the pinned Zig API",
        .description = "Query the installed Zig 0.17.1 stdlib for exact declarations, signatures, and source locations. Read-only and offline.",
        .read_only = true,
        .idempotent = true,
        .input_schema =
        \\{
        \\  "type": "object",
        \\  "anyOf": [
        \\    { "required": ["query"] },
        \\    { "required": ["symbol"] }
        \\  ],
        \\  "properties": {
        \\    "query": { "type": "string" },
        \\    "symbol": { "type": "string" },
        \\    "kind": {
        \\      "type": "string",
        \\      "enum": ["any", "type", "function", "method", "constant", "build"],
        \\      "default": "any"
        \\    },
        \\    "version": { "type": "string", "const": "0.17.1", "default": "0.17.1" },
        \\    "limit": { "type": "integer", "minimum": 1, "maximum": 25, "default": 8 }
        \\  },
        \\  "additionalProperties": false
        \\}
        ,
        .run = zig_api.run,
    },
    .{
        .name = "analyze",
        .title = "Map repository units statically",
        .description = "Statically map a repository into units, exports, tests, risks, readiness/priority, and start_here without executing or writing anything. Read-only. This scaffold ships a static Python adapter only; other lang values return an empty unit map plus a warning. Unit bridge is jsonl-subprocess (no ctypes bridge yet).",
        .read_only = true,
        .destructive = false,
        .idempotent = true,
        .open_world = false,
        .input_schema =
        \\{
        \\  "type": "object",
        \\  "required": ["root"],
        \\  "properties": {
        \\    "root": { "type": "string" },
        \\    "lang": {
        \\      "type": "string",
        \\      "enum": ["auto", "python", "c", "cpp", "typescript", "javascript", "go", "ruby", "java", "kotlin", "csharp", "php", "powershell", "rust", "swift"],
        \\      "default": "auto"
        \\    },
        \\    "whole_app": { "type": "boolean", "default": false },
        \\    "unit_globs": { "type": "array", "items": { "type": "string" }, "description": "Limit analysis to matching paths." },
        \\    "include_tests": { "type": "boolean", "default": true },
        \\    "max_units": { "type": "integer", "minimum": 1, "maximum": 5000, "default": 500 }
        \\  },
        \\  "additionalProperties": false
        \\}
        ,
        .run = analyze_tool.run,
    },
    .{
        .name = "profile",
        .title = "Profile hot functions",
        .description = "Run a Python workload under cProfile in a supervised child process (argv, no shell) and rank hot functions by inclusive time. Executes repository code, so use only a trusted workspace; no OS sandbox, network policy, or environment scrubbing is provided by the scaffold. Python only in v0.1; cProfile stats use a temporary file outside the workspace that is removed on success, failure, and timeout. No repository files are written.",
        .read_only = false,
        .destructive = false,
        .idempotent = false,
        .open_world = true,
        .input_schema =
        \\{
        \\  "type": "object",
        \\  "required": ["root", "command"],
        \\  "properties": {
        \\    "root": { "type": "string" },
        \\    "command": { "type": "array", "items": { "type": "string" }, "minItems": 1, "description": "argv, no shell" },
        \\    "lang": { "type": "string", "default": "auto" },
        \\    "timeout_ms": { "type": "integer", "minimum": 1, "maximum": 3600000, "default": 300000 },
        \\    "allow_network": { "type": "boolean", "default": false }
        \\  },
        \\  "additionalProperties": false
        \\}
        ,
        .run = profile_tool.run,
    },
    .{
        .name = "record",
        .title = "Record original behavior",
        .description = "Record behavior from the original driver. Legacy calls record the unit's primary cases with unchanged bytes; expanded calls (count/inputs/dry_run) combine primary, typed JSONL input, and seeded generated cases, run twice, quarantine unstable cases, measure Python coverage via trace, and write recorded-from.json/noise.json/index.json/quarantine.jsonl beside the recorded cases. Existing outputs are backed up to <file>.bak before overwrite. test_command, pin_clock, and allow_network are not supported and are rejected as ZA_E_USAGE.",
        .read_only = false,
        .destructive = true,
        .idempotent = false,
        .open_world = true,
        .input_schema =
        \\{
        \\  "type": "object",
        \\  "properties": {
        \\    "root": { "type": "string", "default": "." },
        \\    "unit": { "type": "string", "minLength": 1, "default": "slugify" },
        \\    "count": { "type": "integer", "minimum": 1, "maximum": 10000, "description": "Generated cases appended to the primary set (deduplicated)." },
        \\    "seed": { "type": "integer", "minimum": 0, "maximum": 9223372036854775807, "description": "Deterministic generator seed; random when omitted in expanded mode." },
        \\    "inputs": { "type": "string", "minLength": 1, "description": "Workspace-relative JSONL path of extra typed cases: {fn,args,this,setup}." },
        \\    "dry_run": { "type": "boolean", "default": false, "description": "Run and return full data without writing cases or sidecars." },
        \\    "timeout_ms": { "type": "integer", "minimum": 1, "maximum": 600000, "default": 30000 }
        \\  },
        \\  "additionalProperties": false
        \\}
        ,
        .run = record_tool.run,
    },
    .{
        .name = "lock",
        .title = "Generate reviewed case and cheat baselines",
        .description = "Validate the requested targets before writing anything, then atomically write the unit's cases.lock.json and/or cheat/literals.lock.json / cheat/tests.lock.json. Targets run in canonical order (cases, cheat-literals, cheat-tests). Explicit only: gate verifies these baselines but never rewrites them. Destructive annotation: regenerating a baseline refreshes the tamper baseline, so clients should require write approval.",
        .read_only = false,
        .destructive = true,
        .idempotent = true,
        .input_schema =
        \\{
        \\  "type": "object",
        \\  "properties": {
        \\    "root": { "type": "string", "default": "." },
        \\    "unit": { "type": "string", "minLength": 1, "default": "slugify" },
        \\    "targets": {
        \\      "type": "array",
        \\      "items": { "type": "string", "enum": ["cases", "cheat-literals", "cheat-tests"] },
        \\      "minItems": 1,
        \\      "maxItems": 3,
        \\      "uniqueItems": true,
        \\      "default": ["cases"]
        \\    }
        \\  },
        \\  "additionalProperties": false
        \\}
        ,
        .run = lock_tool.run,
    },
    .{
        .name = "diff",
        .title = "Replay original and port",
        .description = "Run the original and port live, or replay recorded cases without the original, then compare canonical responses and group mismatches by signature. Executes repository code; diff does not modify files.",
        .read_only = false,
        .destructive = false,
        .idempotent = true,
        .open_world = true,
        .input_schema =
        \\{
        \\  "type": "object",
        \\  "properties": {
        \\    "root": { "type": "string", "default": "." },
        \\    "unit": { "type": "string", "minLength": 1, "default": "slugify" },
        \\    "only": { "type": "string", "minLength": 1 },
        \\    "mode": { "type": "string", "enum": ["auto", "live", "recorded"], "default": "auto" },
        \\    "timeout_ms": { "type": "integer", "minimum": 1, "maximum": 600000, "default": 30000 }
        \\  },
        \\  "additionalProperties": false
        \\}
        ,
        .run = diff_tool.run,
    },
    .{
        .name = "bench",
        .title = "Measure spawn and replay cost",
        .description = "Measure cold start, IPC roundtrip, and per-case replay latency for the original and the Zig port. Without verify it reports verified=false and does not compare outputs. With verify:true it runs a separate live pass comparing original and port outputs with diff's canonical comparison semantics and sets verified=true only when every case matches.",
        .read_only = false,
        .destructive = false,
        .idempotent = true,
        .open_world = true,
        .input_schema =
        \\{
        \\  "type": "object",
        \\  "properties": {
        \\    "root": { "type": "string", "default": "." },
        \\    "unit": { "type": "string", "minLength": 1, "default": "slugify" },
        \\    "rounds": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 3 },
        \\    "warmup": { "type": "integer", "minimum": 0, "maximum": 1000, "default": 1 },
        \\    "ping_samples": { "type": "integer", "minimum": 1, "maximum": 100000, "default": 200 },
        \\    "cold_runs": { "type": "integer", "minimum": 1, "maximum": 100, "default": 3 },
        \\    "timeout_ms": { "type": "integer", "minimum": 1, "maximum": 600000, "default": 30000 },
        \\    "verify": { "type": "boolean", "default": false, "description": "Run a separate live output comparison and set verified=true only when every case matches." }
        \\  },
        \\  "additionalProperties": false
        \\}
        ,
        .run = bench_tool.run,
    },
    .{
        .name = "fuzz",
        .title = "Generate and replay fresh cases",
        .description = "Generate deterministic slugify string mutations across rounds, replay them live, shrink mismatch inputs with a bounded delta-debug, and report canonical mismatches with provenance=fuzz. Optional keep modes write deduplicated schema-valid fuzz cases.",
        .read_only = false,
        .destructive = false,
        .idempotent = true,
        .open_world = true,
        .input_schema =
        \\{
        \\  "type": "object",
        \\  "properties": {
        \\    "root": { "type": "string", "default": "." },
        \\    "unit": { "type": "string", "minLength": 1, "default": "slugify" },
        \\    "count": { "type": "integer", "minimum": 1, "maximum": 10000, "default": 100 },
        \\    "seed": { "type": "integer", "minimum": 0, "maximum": 9223372036854775807, "default": 0 },
        \\    "rounds": { "type": "integer", "minimum": 1, "maximum": 100, "default": 1 },
        \\    "keep": { "type": "string", "enum": ["none", "mismatch", "all"], "default": "none" },
        \\    "keep_temp": { "type": "boolean", "default": true },
        \\    "temp_limit": { "type": "integer", "minimum": 0, "maximum": 1000, "default": 32 },
        \\    "timeout_ms": { "type": "integer", "minimum": 1, "maximum": 600000, "default": 30000 }
        \\  },
        \\  "additionalProperties": false
        \\}
        ,
        .run = fuzz_tool.run,
    },
    .{
        .name = "gate",
        .title = "Gate recorded evidence",
        .description = "Validate every recorded case against case.schema.json, require meta.source_hash, verify cases.lock.json when present (never rewriting it), run static format/memory/oop/safety/api-surface/cheat-runtime checks plus optional cheat-literals/cheat-tests baselines, run the supervised Debug/ReleaseSafe/ReleaseFast build-test matrix when the unit has a Zig build, replay in recorded mode with the original disabled under a global gate_timeout_ms budget, and fail on stale evidence, tampering, oracle access, hard-coded recorded literals, removed tests, static violations, build/test timeouts, or too many mismatches. Bench is informational only.",
        .read_only = false,
        .destructive = false,
        .idempotent = true,
        .open_world = true,
        .input_schema =
        \\{
        \\  "type": "object",
        \\  "properties": {
        \\    "root": { "type": "string", "default": "." },
        \\    "unit": { "type": "string", "minLength": 1, "default": "slugify" },
        \\    "max_mismatch": { "type": "integer", "minimum": 0, "maximum": 1000000, "default": 0 },
        \\    "timeout_ms": { "type": "integer", "minimum": 1, "maximum": 600000, "default": 30000 },
        \\    "build_timeout_ms": { "type": "integer", "minimum": 1, "maximum": 3600000, "default": 120000 },
        \\    "gate_timeout_ms": { "type": "integer", "minimum": 1, "maximum": 3600000, "default": 600000 },
        \\    "build_matrix": {
        \\      "type": "array",
        \\      "items": { "type": "string", "enum": ["debug", "release-safe", "release-fast"] },
        \\      "minItems": 1,
        \\      "maxItems": 3,
        \\      "uniqueItems": true
        \\    }
        \\  },
        \\  "additionalProperties": false
        \\}
        ,
        .run = gate_tool.run,
    },
    .{
        .name = "report",
        .title = "Render report card from evidence",
        .description = "Render deterministic REPORT.md, card.svg, and optional EVIDENCE.json from the unit's existing recorded cases and gate evidence. This scaffold does not re-run build, replay, fuzz, or bench; missing or stale evidence is reported honestly and stale sources downgrade the proof level to L0. Writes only inside the requested output directory under root.",
        .read_only = false,
        .destructive = false,
        .idempotent = true,
        .open_world = true,
        .input_schema =
        \\{
        \\  "type": "object",
        \\  "required": ["root", "unit"],
        \\  "properties": {
        \\    "root": { "type": "string" },
        \\    "unit": { "type": "string", "minLength": 1 },
        \\    "out": { "type": "string", "description": "Defaults to zig/units/<unit>/report." },
        \\    "min_ms": { "type": "integer", "minimum": 0, "maximum": 600000, "default": 200 },
        \\    "include_evidence": { "type": "boolean", "default": true }
        \\  },
        \\  "additionalProperties": false
        \\}
        ,
        .run = report_tool.run,
    },
    .{
        .name = "map",
        .title = "Show whole-port status",
        .description = "Whole-port status from existing gate evidence and recorded cases: per-unit status, proof level, cases, gate, stale detection, and fallback flags. Without write it is read-only and writes nothing; opt-in write renders zig/PORT_MAP.md (backing up an existing file to PORT_MAP.md.bak); check returns ZA_E_STALE when any recording is stale.",
        .read_only = false,
        .destructive = false,
        .idempotent = true,
        .open_world = false,
        .input_schema =
        \\{
        \\  "type": "object",
        \\  "properties": {
        \\    "root": { "type": "string", "default": "." },
        \\    "write": { "type": "boolean", "default": false, "description": "Write zig/PORT_MAP.md." },
        \\    "check": { "type": "boolean", "default": false, "description": "Return ZA_E_STALE if any recording is stale." }
        \\  },
        \\  "additionalProperties": false
        \\}
        ,
        .run = map_tool.run,
    },
    .{
        .name = "rules",
        .title = "Read or append project rules",
        .description = "Read project rules from zig/RULES.md, or append new rules with add (exact duplicates are skipped, whitespace trimmed, CR/LF rejected, at most 256 entries and 4 MiB total). Reading is side-effect free; add rewrites the generated bullets atomically, backs up an existing file to RULES.md.bak, and requires write approval.",
        .read_only = false,
        .destructive = true,
        .idempotent = true,
        .open_world = false,
        .input_schema =
        \\{
        \\  "type": "object",
        \\  "required": ["root"],
        \\  "properties": {
        \\    "root": { "type": "string" },
        \\    "add": { "type": "array", "items": { "type": "string" }, "description": "Rules to append; exact duplicates are skipped." }
        \\  },
        \\  "additionalProperties": false
        \\}
        ,
        .run = rules_tool.run,
    },
};

pub fn find(name: []const u8) ?*const tool.Tool {
    for (&all) |*entry| {
        if (std.mem.eql(u8, entry.name, name)) return entry;
    }
    return null;
}

test "tool registry is well formed" {
    try std.testing.expect(all.len >= 2);
    try std.testing.expect(find("doctor") != null);
    try std.testing.expect(find("zig_api") != null);
    try std.testing.expect(find("analyze") != null);
    try std.testing.expect(find("analyze").?.read_only);
    try std.testing.expect(!find("analyze").?.destructive);
    try std.testing.expect(find("analyze").?.idempotent);
    try std.testing.expect(!find("analyze").?.open_world);
    try std.testing.expect(find("profile") != null);
    try std.testing.expect(!find("profile").?.read_only);
    try std.testing.expect(!find("profile").?.destructive);
    try std.testing.expect(!find("profile").?.idempotent);
    try std.testing.expect(find("profile").?.open_world);
    try std.testing.expect(find("record") != null);
    try std.testing.expect(!find("record").?.read_only);
    try std.testing.expect(find("record").?.destructive);
    try std.testing.expect(!find("record").?.idempotent);
    try std.testing.expect(find("record").?.open_world);
    try std.testing.expect(find("lock") != null);
    try std.testing.expect(!find("lock").?.read_only);
    try std.testing.expect(find("lock").?.destructive);
    try std.testing.expect(find("diff") != null);
    try std.testing.expect(find("bench") != null);
    try std.testing.expect(find("fuzz") != null);
    try std.testing.expect(find("gate") != null);
    try std.testing.expect(find("report") != null);
    try std.testing.expect(find("map") != null);
    try std.testing.expect(find("rules") != null);
    try std.testing.expect(!find("report").?.read_only);
    try std.testing.expect(!find("report").?.destructive);
    try std.testing.expect(find("report").?.idempotent);
    try std.testing.expect(find("report").?.open_world);
    try std.testing.expect(!find("map").?.read_only);
    try std.testing.expect(!find("map").?.destructive);
    try std.testing.expect(find("map").?.idempotent);
    try std.testing.expect(!find("map").?.open_world);
    try std.testing.expect(!find("rules").?.read_only);
    try std.testing.expect(find("rules").?.destructive);
    try std.testing.expect(find("rules").?.idempotent);
    try std.testing.expect(!find("rules").?.open_world);
    try std.testing.expect(find("missing") == null);

    try std.testing.expect(find("diff").?.open_world);
    try std.testing.expect(find("bench").?.open_world);
    try std.testing.expect(!find("diff").?.read_only);
    try std.testing.expect(!find("bench").?.read_only);

    for (all) |entry| {
        try std.testing.expect(entry.name.len > 0);
        try std.testing.expect(entry.description.len > 0);
        try std.testing.expect(entry.input_schema.len > 0);
    }
}
