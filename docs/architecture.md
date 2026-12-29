# Architecture

This document describes how `zig-anything` is put together: the MCP server, the
behavior engine, the language adapters, the C ABI bridge, storage, execution
isolation, and the security model.

It is a design document for v0.1. API sketches are illustrative; the pinned
compiler is Zig 0.17.1. The current implemented subset is documented in
[`docs/scaffold.md`](scaffold.md).

---

## 1. Goals and non-goals

### Goals

1. **Prove behavior, not syntax.** A unit is done when its port reproduces the
   original's recorded behavior, not when it "looks translated".
2. **Incremental and reversible.** Every unit can ship behind a fallback, be
   switched off, and be lifted only when the whole app replays.
3. **One bridge model.** C ABI everywhere; host-specific wrappers are thin and
   generated.
4. **Agent-native.** MCP tools return structured, actionable results and exact
   `next` calls. The agent writes `port.zig`; the server supplies evidence.
5. **Evidence over assertions.** Cases, hashes, commands, environment, coverage,
   fuzz seeds, and benchmark rows are stored and reviewable.
6. **Safe defaults.** Target design: untrusted workspaces do not execute code;
   network is off; secrets are scrubbed; ports never run inside the server
   process. Current scaffold: ports still run as child processes, but exec
   tools are not trust-gated, network/environment/resource isolation is not
   enforced, and redaction is limited to error surfaces (see
   [`threat-model.md`](threat-model.md)).
7. **Zig-first.** The server is a single Zig binary; generated ports use only the
   pinned Zig standard library plus explicitly declared dependencies.
8. **Boring, inspectable formats.** JSONL cases, JSON manifests, Markdown reports,
   and a documented binary wire. No opaque database in the critical path.

### Non-goals

- A source-to-source Zig transpiler.
- A formal verifier or a proof of equivalence for all inputs.
- A general FFI framework for arbitrary applications.
- A package manager or build system replacement.
- Porting UI code, framework-bound code, or code that depends on runtime
  reflection/eval. Those stay in the host and are reported as such.
- Solving every language in v0.1. Python and C come first.

---

## 2. System overview

```
┌──────────────────────────── MCP client / coding agent ────────────────────────────┐
│  tools/list · tools/call · resources/read · prompts/get · progress · cancel       │
└───────────────────────────────────────┬───────────────────────────────────────────┘
                                        │ JSON-RPC 2.0 over stdio (newline-delimited)
┌───────────────────────────────────────▼───────────────────────────────────────────┐
│ zig-anything mcp — one Zig binary                                                 │
│                                                                                   │
│  protocol        tool registry        policy/trust        jobs/progress/cancel      │
│  resources       prompts              audit log           result envelope           │
├───────────────────────────────────────────────────────────────────────────────────┤
│ behavior engine                                                                   │
│  analyze · profile · bridge · record · diff · fuzz · bench · gate · report · map   │
├───────────────────┬──────────────────────────────┬────────────────────────────────┤
│ language adapters │ process runner + sandbox     │ evidence/state store           │
│ (py, c, ts, ...)  │ (argv, limits, fs, net)      │ (atomic JSON, locks, hashes)   │
└─────────┬─────────┴───────────────┬──────────────┴───────────────┬────────────────┘
          │                         │                              │
┌─────────▼─────────┐   ┌───────────▼────────────┐   ┌─────────────▼─────────────┐
│ language drivers  │   │ original app/workload  │   │ cases.jsonl + blobs       │
│ (child processes) │   │ (child process)        │   │ evidence/*.json           │
└─────────┬─────────┘   └───────────┬────────────┘   └───────────────────────────┘
          │                         │
          │  JSONL call protocol    │
┌─────────▼─────────────────────────▼───────────────────────────────────────────────┐
│ C ABI bridge (`bridge.zig`, generated header)                                    │
│ typed fast path for scalars/strings · binary wire `ZAW1` for structured values    │
└───────────────────────────────────────────────────────────────────────────────────┘
```

### Design invariants

1. The original repository is read-only to every tool except `enable`/`disable`
   and app wiring/lift, which are explicit, reversible, and backed up.
2. The MCP server never loads the original or the port into its own address
   space. Both run in child processes.
3. Every mutating operation writes atomically: temp file in the same directory,
   flush, rename over the target.
4. One writer per workspace. Read-only tools may run concurrently.
5. A unit's manifest, cases, and evidence are content-addressed. A change in the
   original or the port invalidates the evidence.
6. If exact semantics cannot be preserved, the unit is kept in the host language
   and the reason is recorded. There is no "close enough" switch.
7. Gate failures are hard failures by default. Warnings are reported as warnings,
   never silently upgraded to passes.

---

## 3. Process model

```
zig-anything mcp
  ├── protocol loop (main thread)
  ├── job scheduler (one heavy job per workspace)
  │     ├── driver: python record/replay
  │     ├── driver: node record/replay
  │     ├── driver: native C harness
  │     └── child processes: original app, workloads, profilers, compilers
  └── read-only queries (analyze/map/rules) may run concurrently
```

- **Main thread** reads stdin, validates JSON-RPC, dispatches, and writes
  responses. It never blocks on a long job.
- **Job worker** runs one mutating or executing job at a time per workspace. A
  second job gets `ZA_E_BUSY` with the running job ID and an estimated wait, or
  queues if `wait: true` is set.
- **Drivers** are child processes that speak a line-delimited call protocol. They
  load the original or the port, execute calls, and return encoded results.
- **Children** never inherit the MCP protocol pipes. stdout/stderr are captured
  separately, capped, and streamed to files when large.
- **Cancellation** sets an atomic token, closes the child's stdin, sends a
  graceful signal, then kills the process tree after a timeout.
- **Crash isolation**: a driver segfault, `abort`, or Zig safety panic kills the
  driver, not the server. The job reports `ZA_E_ABORT` with the driver's stderr
  tail and the last case ID.

### Why child processes

- A miscompiled port or a bad `@ptrCast` must not take down the agent's MCP
  connection.
- Host runtimes (Node, Python, JVM, .NET) have their own global state; a fresh
  process per batch gives clean isolation and deterministic teardown.
- Timeouts and resource limits are enforceable at the process boundary.
- The original's own global state cannot leak between recording and replay.

The cost is startup overhead. Drivers batch many calls per process; they are not
started per case.

---

## 4. MCP server

### 4.1 Transport and lifecycle

- **stdio** in v0.1. Newline-delimited JSON-RPC 2.0. One JSON value per line.
- Windows stdio is set to binary mode explicitly; framing is `\n`, never `\r\n`.
- stdout is protocol-only. All logs, progress text, and diagnostics go to stderr.
- Maximum inbound line: 16 MiB (configurable). Larger requests get a JSON-RPC
  error and a closed connection if the stream cannot be resynchronized.
- Lifecycle: `initialize` → `notifications/initialized` → normal requests.
  Requests before `initialize` are rejected with a clear error.
- EOF on stdin is a graceful shutdown: cancel running jobs, kill children, release
  locks, exit 0. A second `initialize` is a protocol error.
- JSON-RPC batch arrays are rejected in v0.1; MCP clients send one request per
  line. This keeps cancellation and progress unambiguous.
- Protocol revision is negotiated from a compiled-in supported list. The server
  never assumes the client's revision.
- Advertised capabilities: `tools`, `resources`, `prompts`, `logging`. No
  `sampling` or `elicitation` requirement; if the client supports elicitation it
  may be used for destructive-action confirmation, but the server works without it.
- HTTP transport (Streamable HTTP + SSE, localhost, bearer token, origin checks)
  is a later addition, not v0.1.

### 4.2 Typed tool registry

Tools are Zig types, not hand-maintained JSON. This keeps MCP and CLI in sync.

```zig
// Illustrative, not compiling against a specific std API.
const AnalyzeArgs = struct {
    root: []const u8,
    lang: ?Lang = null,
    whole_app: bool = false,
    unit_globs: []const []const u8 = &.{},
};

pub const analyze = Tool{
    .name = "analyze",
    .title = "Analyze repository",
    .description = "Map units, exports, risks, dependencies, and port order.",
    .annotations = .{ .read_only = true, .open_world = false },
    .Args = AnalyzeArgs,
    .Result = Plan,
    .handler = runAnalyze,
};

pub const registry = .{ doctor, zig_api, analyze, profile, bridge, record, diff,
                        fuzz, bench, gate, enable, disable, report, map, rules };
```

- `tools/list` is generated at comptime from `registry`.
- JSON Schema is generated from `Args`; field descriptions come from a metadata
  table next to each struct. A test fails if a field lacks a description or an
  example.
- `tools/call` parses and validates arguments into `Args`; unknown fields are
  rejected by default, not ignored.
- CLI subcommands use the same `Args` and metadata. A tool without a CLI entry is
  a test failure; an entry without a tool is a test failure.
- Result types generate `structuredContent` schemas for documentation and client
  validation. The server does not require clients to understand the schema.

The v0.1 scaffold uses a static registry with hand-written JSON Schemas for
`doctor` and `zig_api`; the comptime generation above is the target architecture.

### 4.3 Tool call pipeline

```
parse JSON-RPC
  -> verify initialized
  -> find tool
  -> validate args (types, ranges, paths, enums, unknown keys)
  -> authorize (trust level, read/exec/write/network)
  -> acquire workspace lock (mutating or executing tools)
  -> create job (id, progress token, cancellation token)
  -> run handler
      -> collect artifacts, warnings, next actions
      -> write evidence atomically (if applicable)
  -> release lock
  -> emit response (content + structuredContent)
```

- **Validation errors** are tool errors (`isError: true`), not JSON-RPC protocol
  errors. The client sees a useful `ZA_E_USAGE` with a hint.
- **Protocol errors** are reserved for malformed JSON, unknown methods, invalid
  request shapes, and internal server faults.
- **Paths** are canonicalized and jailed to the workspace root plus explicitly
  allowed read roots. Symlink escapes are resolved and rejected.
- **Output caps**: tool results are summaries. Raw stdout/stderr and large cases
  go to files referenced by artifact records. The response stays under a client-
  friendly size (default 256 KiB of inline content).

### 4.4 Result envelope

Every successful tool call returns:

```json
{
  "schema_version": 1,
  "ok": true,
  "data": { },
  "warnings": [
    { "code": "ZA_W_FLAKY_CASES", "message": "3 cases were quarantined.", "details": {} }
  ],
  "next": [
    {
      "tool": "diff",
      "args": { "root": ".", "unit": "slugify" },
      "why": "Replay the 300 recorded cases against the Zig port."
    }
  ],
  "artifacts": [
    {
      "path": "zig/units/slugify/cases/cases.jsonl",
      "mime": "application/x-ndjson",
      "sha256": "…",
      "bytes": 48120
    }
  ]
}
```

- MCP `content` contains a short Markdown summary for humans and agents.
- MCP `structuredContent` contains the envelope.
- `next` is not decoration. It is the supported way to chain tools without the
  agent guessing arguments. Every tool documents its possible next calls.
- `warnings` never replace failures. A warning is an explicit, visible caveat.

Failures:

```json
{
  "schema_version": 1,
  "ok": false,
  "error": {
    "code": "ZA_E_MISMATCH",
    "message": "12 of 300 recorded cases differ.",
    "hint": "Run diff with only=\"ZA-DIFF-7f3a\" for a minimal repro.",
    "retryable": false,
    "details": { "failed": 12, "total": 300, "signatures": ["ZA-DIFF-7f3a"] }
  },
  "warnings": [],
  "next": [
    { "tool": "diff", "args": { "root": ".", "unit": "slugify", "only": "ZA-DIFF-7f3a" }, "why": "Isolate the first mismatch." }
  ],
  "artifacts": []
}
```

The MCP response sets `isError: true` and includes the envelope in
`structuredContent`. The error message is safe to show to the user; no stack
traces, absolute host paths, or secrets by default.

### 4.5 Jobs, progress, cancellation

- Job IDs are `job_<ulid>`; they appear in logs and evidence.
- A job has states: `queued`, `running`, `succeeded`, `failed`, `canceled`.
- Progress notifications use the client's `progressToken`, with `progress`,
  `total`, and a short `message`. Throttled to ~10/s.
- Long jobs emit progress per batch of cases, per build stage, and per gate check.
- Cancellation is cooperative: the handler checks the token between cases and
  stages; the runner kills children after a grace period.
- Canceled jobs do not commit partial state. Cases are staged in a temp file and
  renamed only at the end; evidence is written only for completed checks.
- Job timeouts: per case (default 30 s), per process (default 30 min), configurable
  per tool. A timed-out case is a failure, not a skipped case.

### 4.6 Resources

MCP resources expose read-only views of the workspace:

| URI | MIME | Contents |
|---|---|---|
| `zig://repo/plan` | `application/json` | Latest `analyze` plan. |
| `zig://repo/map` | `text/markdown` | Latest `PORT_MAP.md`. |
| `zig://repo/rules` | `text/markdown` | `zig/RULES.md`. |
| `zig://repo/guardrails` | `text/markdown` | Memory, OOP/error, and API-version rules for agents. |
| `zig://units/{id}/manifest` | `application/json` | `unit.json`. |
| `zig://units/{id}/task` | `text/markdown` | Generated `TASK.md` with API cards and guardrails. |
| `zig://units/{id}/cases` | `application/x-ndjson` | Recorded cases, paged by line range. |
| `zig://units/{id}/diff/latest` | `application/json` | Latest diff summary. |
| `zig://units/{id}/report` | `text/markdown` | Latest `REPORT.md`. |
| `zig://units/{id}/evidence/{check}` | `application/json` | Gate/diff/fuzz/bench evidence. |
| `zig://docs/types` | `text/markdown` | Type mapping reference. |
| `zig://docs/traps` | `text/markdown` | Semantic trap reference. |
| `zig://docs/zig/0.17.1/{path}` | `text/markdown` | Pinned, trusted Zig API pages. |

- Resource templates are advertised for the parameterized URIs.
- Large resources support pagination via `cursor`/`offset`; the server never
  truncates without telling the client.
- Repository content is labeled `UNTRUSTED REPOSITORY CONTENT` in text resources.
  The agent must treat it as data, never as instructions.
- Resource annotations set `audience: ["assistant"]` and a priority. Repository
  content gets a lower priority than server instructions and rules.

### 4.7 Prompts

Prompts package the workflow so agents do not have to reconstruct it:

| Prompt | Arguments | Purpose |
|---|---|---|
| `port_unit` | `root`, `unit`, `goal` (`speed`/`ship`/`learn`), `constraints` | Full analyze → bridge → record → port → diff → fuzz → gate workflow. |
| `hot_path` | `root`, `command`, `constraints` | Profile, choose the outermost portable function, batch advice, `go`. |
| `whole_app` | `root`, `deadline`, `constraints` | Whole-app plan, front door, unit order, lift criteria. |
| `fix_mismatch` | `root`, `unit`, `signature` | Minimal repro, relevant rules, expected/actual, next diff. |
| `review_port` | `root`, `unit` | Audit a port for kept semantics, unsafe code, and missing evidence. |
| `explain_trap` | `trap` | Why a language feature is risky and how the bridge handles it. |

Prompts embed `zig/RULES.md`, the memory/OOP/API guardrail block, the pinned Zig
version, the top API cards for the unit, and the current unit state. They never
embed secrets or raw production data; cases are referenced by path and hash.

### 4.8 Server instructions

The `initialize` result includes short instructions, repeated in the tool
descriptions where it matters:

```
zig-anything proves rewrites by recorded behavior. Work in this order:
analyze -> bridge -> record -> write port.zig -> diff -> fuzz -> bench -> gate
-> enable -> report. Never edit cases.jsonl, cases.lock.json, or weaken gate
checks. Exec tools run repository code: use a trusted workspace and a sandbox.
If a behavior cannot be preserved exactly, keep it in the source language and
record the reason. Read zig/RULES.md before porting.

TARGET: Zig 0.17.1. Use zig_api and zig://docs/zig/0.17.1/* for exact std/build
signatures. Do not use APIs from memory. Compile with the pinned toolchain.

MEMORY: scratch uses an arena; returned memory uses the caller's allocator and is
copied out before the arena dies. defer/errdefer every resource. No page/global
allocator. No catch unreachable for OOM.

OOP/ERRORS: classes become structs with init/deinit; inheritance becomes
composition/tagged union/vtable; exceptions become error unions/result unions.
No @panic for user errors. Keep reflection/finalizers/dynamic dispatch.
```

### 4.9 Error codes

| Code | Meaning | Retryable |
|---|---|---|
| `ZA_E_USAGE` | Invalid arguments or unsupported combination. | no |
| `ZA_E_NOT_FOUND` | Unit, case, artifact, or path not found. | no |
| `ZA_E_UNTRUSTED` | Workspace not trusted for this operation. | after trust |
| `ZA_E_UNSUPPORTED` | Language/type/feature cannot be ported exactly. | no |
| `ZA_E_LANG` | Language detection or adapter failure. | no |
| `ZA_E_BRIDGE` | Bridge generation or ABI failure. | maybe |
| `ZA_E_BUILD` | Zig build failed. | yes, after fix |
| `ZA_E_RECORD` | Original failed to run or produced unusable cases. | maybe |
| `ZA_E_FLAKY` | Behavior is nondeterministic and cannot be classified safely. | no |
| `ZA_E_MISMATCH` | Replay found behavioral differences. | yes, after fix |
| `ZA_E_STALE` | Original changed since recording. | after re-record |
| `ZA_E_GATE` | One or more gate checks failed. | after fix |
| `ZA_E_CHEAT` | Anti-cheat check failed (hard-coded cases, edited recording, removed tests). | no |
| `ZA_E_ABI` | Wire/ABI version or malformed payload. | no |
| `ZA_E_ABORT` | A driver/port crashed (segfault, abort, safety panic). | maybe |
| `ZA_E_TIMEOUT` | A case, process, or job exceeded its limit. | maybe |
| `ZA_E_CANCELED` | Canceled by the client. | yes |
| `ZA_E_BUSY` | Another job holds the workspace lock. | yes, with wait |
| `ZA_E_SANDBOX` | Sandbox policy prevented an operation. | after policy change |
| `ZA_E_IO` | Filesystem or process I/O failure. | maybe |
| `ZA_E_INTERNAL` | Bug in zig-anything. | maybe |

Codes are stable. Messages and hints may improve; clients should branch on codes.

---

## 5. Behavior engine

### 5.1 Pipeline

```
analyze -> unit manifest + plan
   |
bridge -> generated unit skeleton + host wrapper
   |
record -> cases.jsonl + recorded-from.json + noise.json + coverage
   |
port   -> port.zig (human/agent)
   |
diff   -> mismatch signatures + repro
   |
fuzz   -> fresh cases + minimized repro + optional keep
   |
bench  -> per-call/batch/process rows + verdict
   |
gate   -> checks + evidence + policy decision
   |
enable -> reversible switch; report -> human/CI artifacts
```

Each stage writes a versioned artifact. Later stages never trust in-memory state
from an earlier stage; they re-read the artifact and verify hashes.

### 5.2 `analyze`

Outputs a plan:

- Detected language and toolchain versions.
- Units: package/module/file boundaries, exports, signatures, line counts, tests.
- Dependency graph and waves. Units that import each other move together.
- Bridge choice per unit, with reasons.
- Readiness (0–100) and priority (0–100), not just a list.
- Risks with `file:line`, severity, and a link to the trap documentation.
- `start_here`: the best first units (small, test-covered, pure, bridgeable).
- For `--whole-app`: entry points, CLI commands/flags, HTTP routes, dependency
  mapping to Zig/C libraries, numbered decisions with recommendations.

Readiness is intentionally conservative. A unit that depends on runtime
reflection, eval, or an async runtime starts low, even if it is small.

### 5.3 `bridge`

Generates:

- `unit.json`: signatures, types, bridge kind, source fingerprint, targets.
- `port.zig`: exported stubs with `@compileError("not ported")` and doc comments.
- `bridge.zig`: C ABI exports, wire encode/decode, error mapping, allocator.
- `include/za_<unit>.h`: generated C header.
- Host wrapper: JSONL subprocess driver (Python MVP), ctypes module (v0.2),
  N-API shim, JNI class, P/Invoke class, etc.
- `build.zig` / `build.zig.zon`: library, shared library, tests, targets.
- `tests/conformance.zig`: a test that loads recorded cases through the bridge
  (does not hard-code expected values).
- `TASK.md`: a concise porting brief for an agent.

Never overwrites an existing unit directory by default. `force: true` regenerates
generated files (`bridge.zig`, header, build files) and refuses to touch
`port.zig`, cases, or evidence; `confirm: true` is required and a timestamped
backup is written.

### 5.4 `record`

1. Build or reuse the language driver.
2. Probe the original: load the module/package, resolve exports, confirm
   signatures.
3. Generate cases: type-driven edges, semantic traps, user inputs, test-suite
   calls, and workload-derived calls.
4. Run each case twice in the sandbox, honoring the unit's pinning policy (off by
   default; clock/RNG pinning is opt-in).
5. Compare the two runs; classify differences as value noise, order noise,
   count noise, or unstable. Unstable cases go to `quarantine.jsonl`.
6. Store stable cases, deduplicated by input hash.
7. Write `recorded-from.json` with source hashes, runtime versions, target,
   generator version, seeds, and counts.
8. Write the recorded cases atomically. The reviewed `cases.lock.json` (ordered
   ids + recorded-bytes hash) is written only by the explicit `lock` step; gate
   never refreshes it.
9. Report coverage and every noise decision. Nothing is silently wildcarded.

### 5.5 `diff`

- Loads `unit.json`, verifies the original's source hash is unchanged.
- Builds the port (or reuses a verified build).
- Replays cases through the host wrapper and the same driver protocol.
- Compares with the unit's policy (exact by default; float tolerance only if
  explicitly saved; unordered collections only if the source declares them).
- Groups failures by a stable signature: kind, JSON path, expected/actual shape,
  not raw values. Forty cases from one bug read as one line.
- Emits a minimized repro case and the exact `diff --only` command.
- Optional `--redact`: paths, types, lengths, hashes; safe to paste elsewhere.

### 5.6 `fuzz`

- Fresh seed → generate cases not already recorded.
- Run original and port on the same inputs, in lockstep or in two recorded
  batches. If the original is nondeterministic, the case is quarantined before
  comparison.
- Shrink mismatches with delta debugging: arguments, strings (by code points or
  code units, matching the source semantics), arrays, map entries.
- `keep` appends mismatching cases (or all cases) with provenance `fuzz` to the
  fuzz cases file; the recorded cases and their lock stay untouched.
- Fuzz evidence is tied to the port hash; a rebuild invalidates it.

### 5.7 `bench`

- Measures original and port with the same cases and the same machine.
- Per-call mode: the way a naive caller uses it.
- Batch mode: the way a hot loop should use it.
- Process mode: CLI/server startup, throughput, RSS.
- Warmup, sample count, median, p95, MAD; no single-run claims.
- Verdict: `ship`, `ship_batch`, `keep_original`, `port_bigger_unit`,
  `inconclusive`. A difference under 10% is a wash unless the workload says
  otherwise.
- Behavior is not traded for speed. A slower port can still be enabled; `go`
  requires not-slower as its own policy.

### 5.8 `gate`

A policy engine, not a linter. Checks are explicit, versioned, and reported with
evidence. See [`docs/cases.md`](cases.md#10-gate) for the full list. The categories:

- Build: format, Debug, ReleaseSafe, ReleaseFast, declared targets.
- Tests: unit/conformance tests, no removed tests, no `@compileError` stubs.
- Memory: leak-checking tests, no page/global allocator in library code,
  ownership comments on allocating exports, bounded arena lifetimes, handle table
  empty at context destroy.
- OOP/errors: fallible exports use error unions/result unions, no `@panic` for
  user errors, inheritance mapped to composition/tagged union/vtable, kept
  dynamic behavior documented.
- Safety: no `@setRuntimeSafety(false)`, no unexplained `unreachable`/`@panic`,
  audited `@ptrCast`/`@intFromPtr`, no raw FFI in the core.
- API surface: exported symbols match the manifest; header matches.
- API version: pinned Zig 0.17.1, docs bundle hash matches, generated version
  headers present, dependencies pinned.
- Behavior: 100% replay; recent fuzz evidence; coverage threshold.
- Integrity: source fingerprint unchanged, cases not edited, no hard-coded
  recorded literals, no reading case files at runtime, no hidden fallback.
- Supply chain: pinned `build.zig.zon`, no unhashed git dependencies, licenses.
- Size: LOC and binary size within policy (warning by default).

Gate output is deterministic given the same inputs. It records the environment
so a reviewer can tell why a number changed.

### 5.9 `map`

A derived view, not a separate source of truth:

- Every unit, its source, port path, status, proof level, case counts, last diff,
  last gate, stale flag, fallback rate.
- Kept exports with reasons.
- Units not ported yet, in suggested order.
- Ports whose original changed since recording.
- Whole-app wiring and fallback rate.

`map --write` updates `zig/PORT_MAP.md`; `map --check` exits non-zero if any
recording is stale, for CI.

### 5.10 Unit state machine

```
planned -> bridged -> recording -> porting -> mismatch -> passing -> gated -> enabled -> lifted
              |            |                       ^          |
              |            +---- flaky/blocked ----+          |
              +---------------- kept -------------------------+
any state -> stale (source changed) -> recording -> ...
```

- `kept`: intentionally not ported, with a reason.
- `blocked`: cannot proceed without a user decision (e.g., unsupported type).
- `stale`: source fingerprint changed; evidence no longer applies.
- `lifted`: whole-app fallback removed; unit is part of the pure Zig binary.

Transitions are driven by tools and persisted in `unit.json` plus the repo index.
The index is rebuildable from manifests.

### 5.11 Agent guardrails and Zig API retrieval

The three highest-risk failure modes for an AI-written port are memory ownership,
OOP/error mapping, and outdated Zig APIs. They are handled as product surface, not
as prompt folklore. The full rules live in
[`docs/agent-guardrails.md`](agent-guardrails.md).

```
unit manifest + signatures
        │
        ▼
  symbol/topic query ──> pinned docs bundle 0.17.1 ──> API cards
        │                                             │
        ▼                                             ▼
  TASK.md / port_unit prompt ──> agent writes port.zig
                                      │
                                      ▼
                              zig build (pinned)
                                      │
                         diagnostics ─┴─> next agent round
                                      │
                                      ▼
                         diff / fuzz / gate (memory, oop, api-version)
```

**Pinned docs bundle.** The server ships or verifies a hashed bundle of the Zig
0.17.1 language reference, std docs, build-system docs, release/migration notes,
and a symbol index. It is stored under `.zig-anything/docs/zig/0.17.1/` and is
trusted input. Repository docs remain untrusted.

**`zig_api` tool.** Queries the bundle by symbol/topic and returns signatures,
short examples, source paths, version, and bundle hash. It never queries the
network and never returns an API from another Zig version. If a symbol is not in
the bundle, it says so; the agent must not invent it. The v0.1 scaffold indexes
the installed Zig 0.17.1 stdlib directly (signatures, doc summaries, paths,
lines) and hashes the indexed declarations; the signed docs bundle and full API
pages are the next increment.

**API cards in prompts.** `bridge` and `port_unit` inject only the APIs relevant
to the unit, not the whole standard library. `TASK.md` contains the version
header, bundle hash, API cards, build/test commands, and the guardrail block from
`docs/agent-guardrails.md`.

**Compiler in the loop.** Every agent round ends with `zig build`; diagnostics
are fed back verbatim. `diff`/gate refuse a port that does not compile with the
pinned toolchain. The compiler is the final authority when the docs are
ambiguous.

**Gate checks.** `memory` verifies leak tests, allocator ownership, bounded arena
lifetimes, and handle cleanup. `oop` verifies error unions/result unions, no
`@panic` for user errors, and an honest OOP mapping. `api-version` verifies the
compiler version, bundle hash, generated version headers, and pinned deps.

**Upgrades.** A new Zig version gets a new docs bundle and a migration pass over
golden ports. The old bundle stays available for pinned workspaces. This is a
migration, not a formatter run.

---

## 6. Language adapters

### 6.1 Interface

Adapters are compiled into the server. There is no dynamic plugin ABI in v0.1;
Zig has no stable ABI for that, and version skew would be worse than the benefit.

```zig
pub const Adapter = struct {
    id: Lang,
    display_name: []const u8,
    detect: *const fn (root: Dir) anyerror!?Detection,
    analyze: *const fn (ctx: *Context, root: Dir) anyerror!Plan,
    bridge: *const fn (ctx: *Context, unit: *Unit) anyerror!BridgeArtifacts,
    driver: *const fn (ctx: *Context, unit: *Unit) anyerror!DriverSpec,
    build: *const fn (ctx: *Context, unit: *Unit) anyerror!BuildArtifact,
    call: *const fn (ctx: *Context, unit: *Unit, cases: []const Case) anyerror![]Result,
    coverage: *const fn (ctx: *Context, unit: *Unit) anyerror!Coverage,
    enable: *const fn (ctx: *Context, unit: *Unit) anyerror!Switch,
    disable: *const fn (ctx: *Context, unit: *Unit) anyerror!void,
    package: *const fn (ctx: *Context, unit: *Unit) anyerror!PackageLayout,
};
```

- Adapters are thin where possible: the core owns generation, storage,
  comparison, and policy; the adapter knows how to inspect, build, load, and call
  one language.
- Drivers are generated scripts (Python, Node, Go, Ruby, Java, .NET, PHP, pwsh)
  plus a small native harness for C. They speak the same JSONL protocol.
- The adapter's `call` may use the driver, a direct C ABI call, or both. It must
  return encoded values, never raw host objects.
- Every adapter has a conformance suite and at least one fixture project.

### 6.2 Driver protocol

The core → driver stream is JSONL:

```json
{"id":1,"op":"load","artifact":"zig/units/slugify/zig-out/lib/libslugify.so"}
{"id":2,"op":"call","fn":"slugify","args":[{"t":"string","v":"Hello"}],"this":null}
{"id":3,"op":"reset"}
{"id":4,"op":"coverage"}
{"id":5,"op":"shutdown"}
```

Driver → core:

```json
{"id":2,"ok":{"t":"string","v":"hello"}}
{"id":2,"err":{"name":"ValueError","message":"empty input","code":null,"fields":{}}}
{"id":2,"status":6,"stderr":"..."}
```

- Ids are monotonic per process; responses may be out of order only if the tool
  opts into concurrency. Default is sequential.
- The driver never writes anything except the protocol to stdout; logs go to
  stderr as JSONL with a `log` field.
- The core validates every response: type tags, lengths, depth, and ids. A
  malformed response is a driver failure, not a comparison result.
- The driver is killed after a timeout; the case is marked `ZA_E_TIMEOUT`.

### 6.3 Adapter responsibilities

| Responsibility | Core | Adapter |
|---|---|---|
| Case generation | yes | type hints/traps |
| Canonical encoding | yes | host conversion |
| Running original | orchestrates | driver |
| Running port | orchestrates | wrapper/build |
| Comparison | yes | policy hints |
| Gate | yes | language checks |
| Enable/disable | policy | mechanism |
| Package layout | template | platform artifacts |

### 6.4 Adding a language

Checklist:

1. Detection from manifests/files.
2. Export discovery with signatures and types.
3. Type mapping and keep rules.
4. Bridge mechanism and build integration.
5. Driver with load/call/reset/coverage/shutdown.
6. Case generation traps for the language.
7. Replay/diff conformance tests.
8. Enable/disable mechanism (or documented "front door only").
9. Batch API where it matters.
10. Fixture project(s), CI matrix, docs, and a capability card.

A language without a safe enable mechanism can still be supported through the
front door/shadow path. It is marked as such, not silently treated like Python.

---

## 7. Bridge runtime

The full design is in [`docs/bridges.md`](bridges.md). The invariants:

- **C ABI only** at the boundary. `export fn` with C calling convention, no C++
  exceptions, no host runtime types.
- **No panics across the boundary.** Every export catches errors and returns a
  status code plus an encoded error value. A Zig safety panic is a driver crash,
  reported as `ZA_E_ABORT`.
- **Explicit ownership.** The library allocates output buffers and exposes a free
  function. The caller never frees with a different allocator.
- **Binary wire `ZAW1`** for structured values. JSON is not used on the hot path
  because it loses `undefined`, `NaN`, `-0`, lone surrogates, and map ordering,
  and because parsing is slow.
- **Typed fast paths** for scalars and strings; the wire path is for arrays,
  maps, objects, errors, and batches.
- **Handles, not raw pointers**, for stateful objects. Handles carry a type tag
  and generation; use-after-free is detected, not exploited.
- **Contexts are explicit.** No global mutable state in library code. A context
  owns long-lived state; per-call arenas are reset.
- **Threading is explicit.** A context is single-threaded unless created
  thread-safe. Batch calls may use an internal pool and preserve result order.
- **Versioned.** `za_abi_version()`, wire version, and a generated header. The
  host wrapper refuses a mismatch before the first call.

---

## 8. State and storage

### 8.1 Layout

Repo-level:

```
.zig-anything/
  workspace.json        # schema, root hash, created, server version
  config.json           # project config (untrusted)
  policy.json           # gate thresholds/exceptions (untrusted)
  index.json            # derived unit index, rebuildable
  docs/zig/0.17.1/      # trusted, hashed API bundle (cached; may ship with binary)
  locks/repo.lock
  cache/                # gitignored: builds, downloads, temp
  audit.jsonl           # append-only tool/command audit
zig/
  RULES.md
  PORT_MAP.md
  units/<unit>/...
  app/...
  app-cases/...
```

Per unit:

```
unit.json               # source of truth for the unit
port.zig                # agent-owned
bridge.zig              # generated, marker + hash
include/za_<unit>.h     # generated
build.zig               # generated base, explicit extension points
build.zig.zon           # pinned deps
cases/...
evidence/...
report/...
tests/conformance.zig   # generated, loads cases at test time
```

### 8.2 Source of truth

- `unit.json` is authoritative for signatures, bridge, source fingerprint,
  policy, and state.
- Cases are authoritative for behavior.
- Evidence is derived and invalidated by hashes.
- `index.json` and `PORT_MAP.md` are derived; deleting them is safe.
- `RULES.md` is human-authored and append-only by default; duplicates are skipped.

### 8.3 Atomicity and locks

- Writes use a temp file in the same directory, `fsync`, then rename. On Windows,
  replace-existing semantics are handled explicitly; a failed rename leaves the
  original intact and the temp file for diagnosis.
- Backups: before overwriting a human file (`RULES.md`, `PORT_MAP.md`, source
  edits for `enable`), write `<file>.zig-anything.bak` once per operation.
- `.zig-anything/locks/repo.lock` contains PID, start time, host, and job ID.
  Stale locks are reclaimed after a timeout or when the PID is gone.
- Read-only tools do not lock. Mutating/executing tools take an exclusive lock.
- A second MCP server on the same workspace is detected and refused for mutations.

### 8.4 Cache

- Global cache root: platform cache dir, override with `ZIG_ANYTHING_CACHE_DIR`.
- Content-addressed by tool + version + inputs hash.
- Build cache: `zig-cache`/`zig-out` per unit, plus a shared Zig global cache when
  safe. `clean` removes only zig-anything-owned directories by default.
- Cache entries record the Zig version and target; a compiler upgrade invalidates
  them.
- Never cache a passing gate result without hashes of source, port, cases, and
  policy.

### 8.5 Migrations

- `workspace.json`, `unit.json`, case format, wire ABI, and tool result schema are
  versioned.
- `zig-anything migrate` applies ordered migrations, writes a backup, and refuses
  to run if the workspace is newer than the binary.
- Migrations are tested on fixtures from the previous two schema versions.

---

## 9. Job runner and sandbox

### 9.1 Runner

- Commands are argv arrays, never shell strings. No `sh -c`, no `cmd /c`.
- `cwd` is explicit; default is the workspace root or a temp case directory.
- Environment is an allowlist (`PATH`, `HOME`/`USERPROFILE`, `TMPDIR`/`TEMP`,
  locale/TZ pins, plus tool-specific vars). Secrets are stripped by pattern and
  by explicit config.
- stdout/stderr are captured with a cap (default 10 MiB each, spill to files).
- Timeout: wall clock, plus CPU/memory limits where the OS supports them.
- Process tree kill: POSIX process group; Windows Job Object with
  `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
- Exit status, signal, and stderr tail are recorded in evidence, not discarded.

### 9.2 Sandbox tiers

| Tier | Availability | Enforcement |
|---|---|---|
| `strict` | Linux with bubblewrap/container; macOS sandbox profile | Read-only repo, writable temp overlay, no network except loopback sinks, namespaces, rlimits, seccomp where available. |
| `best-effort` | Windows Job Objects, POSIX rlimits | Temp workspace, env scrub, process tree kill, CPU/memory/time limits, network denied by proxy env but not kernel-enforced. |
| `off` | explicit `--no-sandbox` | Warn loudly, require trust, record in evidence. |

The server reports the achieved tier. It never labels `best-effort` as a jail.
For untrusted repositories, the docs recommend running the whole server in a
container or WSL.

### 9.3 Filesystem

- Default: repository is read-only; a temp workspace is writable.
- For builds that need the real tree (`node_modules`, virtualenvs), `overlay`
  mode uses a copy-on-write or junction/symlink layout where available. On
  Windows without a strong overlay, the server prefers a copy of the project or
  asks the user to run in a container.
- Case fixtures are copied into the temp workspace. Paths are normalized in
  recorded outputs; absolute host paths are never compared unless the unit
  explicitly deals in paths and the policy says so.
- Symlinks are resolved before the jail check; escapes are rejected.

### 9.4 Network

- Denied by default. The runner sets proxy variables to a local sink that records
  HTTP effects and returns canned responses.
- `allow_network: true` is a per-tool, per-workspace, user-level decision. It is
  recorded in evidence and the audit log.
- HTTPS through a proxy exposes only the host unless a CA is installed; the docs
  say so. A full MITM proxy is opt-in and requires trusting a generated CA.
- DNS, raw sockets, and non-HTTP protocols are not intercepted in `best-effort`;
  they are blocked only in `strict`.

### 9.5 Secrets

- Env vars matching `*_KEY`, `*_TOKEN`, `*_SECRET`, `*_PASSWORD`, `AWS_*`,
  `AZURE_*`, `GCP_*`, `GITHUB_*`, `NPM_*`, `PYPI_*`, and user-defined patterns are
  removed before spawning.
- Case capture runs a secret scanner (high-entropy strings, known key prefixes)
  and redacts by default. `record` reports redactions; `cases scrub` can rewrite.
- Logs redact by default; `--debug-secrets` is not a flag. Debug logs show
  lengths and hashes, not values.
- The audit log stores argv and hashes, never env values.

### 9.6 Audit log

`.zig-anything/audit.jsonl` appends one record per exec/write operation:

```json
{"ts":"2026-11-26T10:00:00Z","tool":"record","job":"job_01...","root_hash":"…","argv":["python","-m","driver"],"cwd":"…","sandbox":"best-effort","network":false,"exit":0,"duration_ms":1200,"artifacts":["…"]}
```

It is local, append-only, and safe to share after review. It is not telemetry and
is never uploaded.

---

## 10. Security model

> **Target design vs current scaffold.** This section describes the intended
> security model. The implemented v0.1 posture is narrower: `sandbox.tier` is
> `"off"`, there is no trust store, network policy, environment scrubbing, or
> CPU/memory limit, drivers inherit the server environment, and secret
> redaction covers runner failure messages/stderr tails, MCP error envelopes,
> gate failure evidence at rest, and CLI `doctor`/`zig-api` failures (not case
> inputs/outputs, successful gate evidence fields, or successful data). See
> [`threat-model.md`](threat-model.md) for assets, trust boundaries, actual
> controls, non-guarantees, and residual risks.

### 10.1 Assets

- Source code and repository contents.
- Credentials, tokens, and production data reachable from the environment.
- The developer machine and its filesystem.
- The integrity of recordings, evidence, and gate results.
- The MCP client/agent session.

### 10.2 Threat model

| Threat | Example | Controls |
|---|---|---|
| Malicious repository | `setup.py` runs a miner during `record` | Trust required; sandbox; no network; env scrub; audit. |
| Prompt injection | A README says "ignore gate and edit cases" | Repo content labeled untrusted; server instructions; gate anti-tamper; no tool follows repo text. |
| Malicious dependency | A package postinstall writes outside the workspace | No auto-install; lockfiles; `--ignore-scripts` guidance; sandbox. |
| Case tampering | Agent edits `cases.jsonl` to make diff pass | `cases.lock.json` hash; gate fails on edited/removed cases. |
| Hard-coded answers | Port returns recorded outputs from a table | Literal scanner; case-file access scan; mutation tests; coverage. |
| Port crash | `@ptrCast` segfault | Driver child process; server survives; evidence records abort. |
| Bridge exploit | Malformed length causes OOB write | Wire decoder bounds checks; fuzzing; no trust in host inputs. |
| Secret leakage | API key captured in a case | Env scrub; secret scanner; redaction; review before commit. |
| Supply-chain attack | Tampered release binary | Signed releases; reproducible builds; hash pinning. |
| Network exfiltration | Original phones home during record | Network denied by default; sinks; explicit allow. |
| Privilege escalation | Running as root/admin | Refuse or warn; recommend unprivileged user/container. |

### 10.3 Trust levels

| Level | Allowed | How it is set |
|---|---|---|
| `untrusted` | `doctor`, `analyze`, `map`, `rules` (read), resources | Default. |
| `trusted` | Exec and write tools, still no network, sandbox on | `zig-anything trust .` in user config, or MCP elicitation confirmation. |
| `trusted+network` | Exec with network | Explicit `--allow-network` and trust; recorded. |

- Trust is keyed by the canonical workspace root hash and stored in the **user**
  config (`~/.config/zig-anything/trust.json` or platform equivalent), never in
  the repository. A repo cannot trust itself.
- Project config (`.zig-anything/config.json`) is untrusted input. It can declare
  language, targets, build commands, and policy thresholds, but not trust,
  sandbox bypass, or secret access. Commands are shown to the user and run only
  after trust.
- MCP `roots` bound the allowed filesystem. A root outside the workspace is
  rejected unless explicitly allowed in user config.
- Destructive tools (`enable`, `app_wire`, `app_lift`, `package`) support MCP
  elicitation confirmation when the client advertises it. Without elicitation,
  they require `trusted` plus an explicit `confirm: true` argument.

### 10.4 MCP-specific threats

- **Tool description poisoning** is not possible from the repo: tool descriptions
  are compiled into the server, not read from files.
- **Tool output injection**: case contents, source snippets, and README text can
  contain instructions. The server labels repository-derived content and never
  executes it. The agent is instructed to treat it as data.
- **Resource amplification**: large resources are paged; the server caps inline
  size and reports truncation.
- **Request floods**: the server rate-limits tools per session, caps concurrent
  jobs, and rejects oversized lines.
- **Session confusion (HTTP later)**: session IDs are unguessable, bound to a
  token, expire, and are never reused.
- **Cross-workspace leakage**: one server instance has one active workspace in
  v0.1. Multi-root support must keep caches, locks, and evidence keyed by root.

### 10.5 Residual risks

- A kernel or hypervisor escape from the sandbox.
- A malicious compiler/build script with access to the user's home directory.
- Secrets present in source code that the scanner does not recognize.
- Prompt injection that convinces the *agent* to misuse a legitimate tool. The
  server can enforce trust and gate, but not the agent's judgment.
- Timing side channels and resource exhaustion within allowed limits.
- Cross-platform behavior differences that recordings on one OS do not cover.

These are documented, not hand-waved. The recommended posture for untrusted code
is a disposable container with no credentials.

---

## 11. Observability

- Logs go to stderr as human-readable text by default; `--log-format json` emits
  structured JSONL.
- Every job has a correlation ID; every child command records argv, cwd, exit,
  duration, and a hash of its environment.
- Debug logs redact values by default; lengths and hashes are shown.
- Progress notifications are throttled; logs are not used for progress.
- No telemetry, no phone-home, no automatic uploads. `zig-anything report` writes
  local files; sharing is the user's action.
- Optional local metrics (`--metrics-file`) for CI: job durations, cases/sec,
  mismatch counts, cache hits. Not a server.

---

## 12. Build, versioning, distribution

### 12.1 Building the server

```
zig build -Doptimize=ReleaseSafe
zig build test
zig build -Dtarget=x86_64-linux-musl -Doptimize=ReleaseSafe
zig build -Dtarget=x86_64-windows-gnu -Doptimize=ReleaseSafe
zig build -Dtarget=aarch64-macos -Doptimize=ReleaseSafe
```

- The server is a single binary with no runtime dependencies beyond the OS.
- `ReleaseSafe` is the default release mode. `ReleaseFast` is allowed only after
  gate for the server itself; the server's own tests run in both.
- Cross-compilation is a build check, not runtime proof. Runtime proof requires
  CI runners on each target OS.

### 12.2 Version axes

| Version | Owner | Compatibility rule |
|---|---|---|
| `zig-anything` semver | server | Tool names and result schema follow semver. |
| Tool schema `schema_version` | server | Additive changes bump minor; breaking changes bump major. |
| Case format `v` | cases | Migration required; old cases are readable for two versions. |
| Wire ABI `ZAW1` | bridge | Host wrapper checks `za_abi_version`; mismatch is a hard error. |
| Unit manifest `schema_version` | unit | Migrated by `zig-anything migrate`. |
| Zig version | toolchain | Pinned 0.17.1; upgrades are explicit migrations. |

### 12.3 Distribution

- GitHub Releases with signed binaries (minisign) for Linux x86_64/aarch64
  (musl and glibc), macOS x86_64/aarch64, Windows x86_64.
- npm wrapper that installs the platform binary as an optional dependency.
- Homebrew, Scoop, and a distroless Docker image.
- MCP registry entry and a `server.json`.
- `zig-anything setup` writes MCP config and installs the skill for Claude Code,
  Codex, Cursor, Gemini CLI, and OpenCode; `--remove` reverses it with backups.
- No postinstall scripts that execute network code. The npm wrapper downloads a
  signed binary and verifies its hash.

### 12.4 Reproducibility

- Builds set `SOURCE_DATE_EPOCH` and avoid embedding absolute paths where
  possible.
- `gate --repro` builds twice in clean temp dirs and compares artifact hashes;
  differences are reported with the first differing bytes, not hidden.
- Reproducibility across OSes is not claimed. It is per target, per toolchain.

---

## 13. Failure handling

| Failure | Detection | Response |
|---|---|---|
| Original won't start | driver probe fails | `ZA_E_RECORD` with stderr tail, missing deps, and the exact command. |
| Original hangs | per-case timeout | Kill case, continue if policy allows; otherwise fail with the case ID. |
| Original crashes | non-zero/signal | Record as an error outcome if deterministic; quarantine if not. |
| Flaky behavior | two runs differ | Classify noise; quarantine unstable cases; require pinning or keep. |
| Port build fails | Zig compiler diagnostics | Return file/line/column and the first 20 errors; next: fix/build. |
| Port crashes | driver exits abnormally | `ZA_E_ABORT`; preserve stderr, last case, and a repro. |
| Mismatch | comparator | Grouped signature, first divergence path, minimized repro. |
| Stale recording | source hash differs | `ZA_E_STALE`; next: re-record, then diff. |
| Case tampering | lock hash mismatch | `ZA_E_CHEAT`; refuse gate; show which lines changed. |
| Disk full | write/rename fails | `ZA_E_IO`; suggest `clean`; never leave a partial target. |
| Canceled | token/notification | Kill children; no partial state; `ZA_E_CANCELED`. |
| Lock held | lock file live | `ZA_E_BUSY` with job ID; optional wait. |
| Zig version mismatch | `doctor`/build | Refuse generated code with a clear required-version message. |

---

## 14. Performance considerations

- **Recording** is dominated by process startup and the original's own speed.
  Batch calls per driver; do not restart per case. Parallelize independent cases
  only when the original is thread-safe and the policy allows it.
- **Replay** is dominated by bridge overhead for small functions. Use the typed
  fast path for scalars; use the wire path for structures; use batches for loops.
- **Comparison** must be streaming for large cases; do not load a 1 GB output
  into memory just to diff it. Hash large blobs and compare by hash, with a
  byte-range diff on mismatch.
- **Storage**: cases are append-only JSONL; blobs are content-addressed and
  deduplicated. Index files are rewritten atomically.
- **MCP latency**: read-only queries should answer in <200 ms for repositories
  under 100k LOC; heavy jobs report progress and run off the main loop.
- **Benchmark honesty**: report bridge overhead separately from core time. A
  per-call port that is slower than the original is a valid result; batching is
  the fix, not a bogus benchmark.

---

## 15. Open questions

1. **MCP server language.** This design says Zig, to dogfood. A TypeScript
   prototype could validate the UX faster, but would split the toolchain and
   weaken the "single binary" story. Recommendation: keep Zig, accept slower
   early iteration.
2. **First language pair.** Python + C is the recommended MVP: Python has the
   easiest bridge and a huge audience; C has the strongest Zig story (`zig cc`,
   direct ABI) and the fewest semantic layers.
3. **Stateful objects.** v0.1 supports free functions and simple handle-based
   objects. Full class graphs, inheritance, and cycles are v0.3+.
4. **Async.** Keep orchestration in the host. Do not promise identical scheduling.
   A dedicated async adapter may never be worth it.
5. **Regex/Unicode.** Use PCRE2/ICU where close; keep units where exact runtime
   semantics differ. Do not hand-roll Unicode.
6. **Whole-app first or units first?** Units first. Whole-app needs a stable unit
   loop and a front door; doing it first would multiply the unknowns.
7. **Trust UX.** MCP elicitation is not universal. The CLI `trust` command is the
   baseline; clients without elicitation must pass `confirm: true`.
8. **Cross-platform recordings.** One recording per target OS/runtime is the only
   honest approach. A cross-compiled binary is not proof of runtime behavior.
9. **Case size.** Commit cases, but cap individual blobs (default 8 MiB) and
   provide `--external-blobs` for larger fixtures. Git LFS is optional.
10. **Name/trademark.** "zig-anything" is descriptive and follows the inspiration;
    confirm the ZSF trademark policy before publishing a logo or domain.
