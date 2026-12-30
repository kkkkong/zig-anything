# Roadmap

This is a realistic plan for building `zig-anything`, not a wish list. It starts
with the smallest loop that can prove a real unit, then widens language and
whole-app coverage.

Assumptions:

- Zig 0.17.1 is pinned.
- One to two experienced engineers, part-time design review.
- Python and C are the first source languages.
- The MCP server is written in Zig from the start (dogfooding), not prototyped in
  TypeScript.
- "Done" always means evidence, not a demo.

**Current status:** Phase 0 is implemented — the MCP stdio server, typed tool
envelope, `doctor`, installed-stdlib `zig_api`, index cache, unit tests, and the
Node protocol smoke test work with Zig 0.17.1. Phase 1 has started: the
`analyze`/`record`/`diff` result schemas and the first `slugify` fixture
(Python original, Zig subprocess port, leak tests, reference diff, and a
supervised runner with 57 tests: 28 fixture + 29 shared-core) are in place. MCP `record`, `lock`, `diff`,
`bench`, `fuzz`, and `gate` now call the shared core for `slugify`; recorded diff
never spawns the original, fuzz is seeded multi-round generation/replay with
bounded shrinking and keep/dedupe, and gate is recorded-only with
schema/canonical-id/stale checks, explicit cases/cheat baselines, a
Debug/ReleaseSafe build-test matrix, static format/memory/oop/safety/
api-surface/cheat-runtime/cheat-literals/cheat-tests scans, optional kept-fuzz
replay, and evidence output (19 checks by default). Wave 15 ships CLI parity for
`analyze`, `report`, `map`, and `rules`: they call the same tool functions as MCP
and print MCP `structuredContent`-shaped JSON envelopes with exit codes 0/1/2,
subcommand `--help`, redacted failure/usage-error output, and `zig build
cli-test` E2E coverage. Wave 16 adds the Python `cProfile` `profile` tool over
MCP and as a CLI subcommand (hot-function ranking, portable outermost pick,
temp-stats cleanup, `schemas/profile.result.schema.json`) and escapes control
bytes in usage-error stderr. Remaining CLI work (not shipped yet): tool-backed
`record`, `lock`, `diff`, `bench`, `fuzz`, `gate`, `bridge`, `enable`/`disable`,
`go`, `shadow`, `app_*`, and `package`, plus CLI-only `setup`, `trust`,
`untrust`, `migrate`, and `self-check`. The rest of the loop is not wired yet.
See
[`docs/scaffold.md`](scaffold.md),
[`fixtures/slugify/README.md`](../fixtures/slugify/README.md), and
[`fixtures/slugify/runner/README.md`](../fixtures/slugify/runner/README.md).

---

## 1. MVP definition

The MVP is useful when a developer can point it at a small Python project, have an
agent port one pure unit, and get a gated, reversible result with a report.

### MVP scope

| Area | Included |
|---|---|
| MCP | stdio JSON-RPC 2.0; `initialize`, `tools/list`, `tools/call`, `resources`, `prompts`, progress, cancel, logging. |
| Tools | `doctor`, `analyze`, `profile`, `bridge`, `record`, `lock`, `diff`, `fuzz`, `bench`, `gate`, `enable`, `disable`, `report`, `map`, `rules`. |
| Languages | Python (JSONL subprocess first, ctypes later) and C (direct C ABI). |
| Bridges | Subprocess JSONL for the first Python loop; C ABI + `ZAW1` wire for production hot paths. |
| Cases | Generated edges, traps, user inputs, test-suite calls; JSONL; noise classification; quarantine. |
| Gate | Format, Debug/ReleaseSafe/ReleaseFast builds, tests, memory, OOP, safety scan, API surface/version, replay, fuzz, coverage, stale/tamper/cheat checks. |
| Enable | Python marked block; C link-time replacement. |
| Reports | `REPORT.md`, `card.svg`, `EVIDENCE.json`. |
| Platform | Windows, macOS, Linux CI. Sandbox best-effort; container guidance. |
| Docs | This design set, tool reference, type/trap reference, a working fixture. |

### Explicitly not MVP

- TypeScript/JavaScript, Go, Ruby, Java/Kotlin, C#, PHP, PowerShell.
- Whole-app recording, front door, lift, shadow.
- Packaging for npm/PyPI/gem/Maven/NuGet.
- Coverage-guided fuzzing.
- Full class graphs, inheritance, async, callbacks, threads.
- HTTP MCP transport.
- Perfect sandbox on Windows.

---

## 2. Phases

### Phase 0 — Foundations (2 weeks)

**Goal:** a protocol-correct, testable Zig binary with no product logic.

Deliverables:

- Repo layout, `build.zig`, `build.zig.zon`, CI on Windows/macOS/Linux with Zig
  0.17.1.
- MCP stdio loop: framing, JSON-RPC parse/serialize, `initialize`,
  `notifications/initialized`, `ping`, `tools/list`, `tools/call` (`doctor` and
  `zig_api`), error mapping, stdout/stderr discipline, Windows binary stdio.
- Typed tool registry + JSON Schema generation + CLI parity skeleton.
- Pinned Zig 0.17.1 docs bundle, hash, `zig_api` tool, docs resources, and the
  guardrail block for `TASK.md`/prompts.
- Result envelope, stable error codes, `next` validation.
- Workspace/config/trust/lock primitives; atomic write/rename on all three OSes.
- Process runner: argv-only, timeout, output caps, process-tree kill, env scrub.
- Canonical tagged value codec (JSON side) + round-trip tests.
- Logging and audit log.
- MCP Inspector / a test client connects; protocol conformance tests pass.

Exit criteria:

- `zig build test` green on three OSes.
- `tools/list` schema snapshot stable.
- A malformed/oversized request does not crash or desync the server.
- `doctor` reports Zig/runtime/sandbox state accurately.
- `zig_api` answers known 0.17.1 symbols with signatures/examples, returns
  `not_found` for unknown symbols, and refuses another version.
- The docs bundle hash is stable and recorded in evidence.

### Phase 1 — Python loop (5–6 weeks)

**Goal:** port and gate a real Python unit end to end.

Deliverables:

- Python adapter: detection, AST/introspection export discovery, signatures,
  docstrings, tests, risk scan.
- `analyze` plan with units, readiness, priority, `start_here`, risks.
- `bridge` for Python: JSONL subprocess port first, then ctypes/C ABI; `build.zig`,
  header/TASK.md with API cards, memory/OOP/API guardrails, and build/test commands.
- Case generator: strings, numbers, arrays, maps, optional, simple objects;
  Python trap packs (Unicode case, dict order, exceptions, float formatting,
  division/modulo, JSON).
- Recording driver: load original, call, reset, coverage (coverage.py), errors,
  effects (stdout/stderr/files).
- Memory guardrails: scratch-arena vs caller-owned-result patterns, `errdefer`
  examples, leak tests, and the `memory` gate check.
- OOP/error guardrails: struct + init/deinit, composition/tagged union/vtable
  examples, exception → error union/result union mapping, and the `oop` gate
  check.
- `profile` for Python: run a workload under `cProfile`, rank inclusive time, and
  pick the first portable hot function. **Done (Wave 16, Python/cProfile only;
  MCP + CLI; signals empty and batch `null` in scaffold).**
- `record`, `diff`, `fuzz` (seed + shrink), `bench` (per-call), `gate`
  (build/test/memory/OOP/safety/API surface+version/replay/fuzz/coverage/stale/
  tamper/cheat).
- `enable`/`disable` marked block with byte-exact restore.
- `report` + evidence bundle.
- `map` + `rules`.
- Fixtures: 6 small Python projects (slugify **done**, semver, CSV table,
  Markdown heading parser, diff/patch, tokenizer) with tests and known traps.
- `slugify` fixture: Python original, Zig subprocess port, shared tagged cases,
  `std.testing.allocator` leak tests, wrong-type `TypeError`, a Python reference
  harness, and a standalone Zig `diff`/`bench`/`check` runner with live/recorded
  modes, response-id validation, stderr drain, watchdog timeouts, and
  process-tree kill.
- Mutation suite: inject 30 bugs; diff/gate must catch ≥ 95%.
- One real-world Python CLI port as a case study (if a suitable OSS project is
  available; otherwise a realistic internal sample).

Exit criteria:

- 6/6 fixtures reach L5 gate; `slugify` passes Python unittest, Zig
  `std.testing.allocator` tests, and byte-for-byte diff.
- Re-running `record` is deterministic for stable units; flaky rate < 1%.
- `enable` → `disable` restores source bytes exactly.
- A hard-coded-answer port fails `cheat-literals`.
- A port that reads `cases.jsonl` fails `cheat-runtime`.
- A deliberate leak (no `defer`, wrong allocator) fails `memory`.
- A deliberate panic-instead-of-error or fake-inheritance port fails `oop`.
- A port using an API from the wrong Zig version fails `api-version`/compile.
- A stale recording fails gate with a clear re-record path.
- `report` reproduces every number from a clean run.

### Phase 2 — C, TypeScript, batches (7–8 weeks)

**Goal:** cover the strongest Zig story (C) and the largest audience (TS/JS);
make hot loops actually faster.

Deliverables:

- C adapter: `zig cc`/clang AST analysis, header parsing, direct ABI, structs,
  pointers, `errno`, UBSan recording, link-time enable, native harness.
- C trap packs: signed overflow, integer promotion, `%`, shifts, unaligned/
  packed structs, bitfields (keep), endianness, `long` width.
- TypeScript/JS adapter: TypeScript compiler API driver for analysis; Node
  recording driver; koffi bridge (MVP) and generated N-API addon (v1); UTF-16
  helpers; `undefined`/sparse arrays/Map/Set/Date/BigInt.
- JS trap packs: UTF-16, number formatting, `parseInt`, JSON, object key order,
  sort, promises (keep), regex (keep/high risk).
- Batch API generation: `bridge --batch fn:param`; per-item errors; thread pool;
  order preservation; generated host batch classes.
- Handle API for simple stateful objects (Python/TS), explicit close.
- Node `profile` parser (`--cpu-prof`) and Python `py-spy` support, with
  batching advice and "don't port this" signals.
- `go` orchestration: profile → pick → bridge → record → TASK.md → agent rounds
  → diff/fuzz/bench/gate → enable; resumable stages.
- `shadow` for Python/JS modules.
- Cross-compile gate targets; Windows/macOS/Linux runtime CI.

Exit criteria:

- 4 C fixtures and 4 TS fixtures reach L5.
- Batch benchmarks show a real speedup on a loop; per-call overhead documented.
- UTF-16 trap fixtures match JS/Java-style code-unit behavior.
- A C unit that depends on signed-overflow UB is either kept or fails with a
  clear reason.
- `go` completes a hot-path port without human intervention beyond agent turns,
  or returns a precise stage/failure.

### Phase 3 — Whole-app CLI (5–6 weeks)

**Goal:** lift a real CLI to a pure Zig binary with recorded behavior.

Deliverables:

- `app_record`: argv/stdin/env/files, stdout/stderr/exit, docs examples, traps,
  run-twice noise classification, effects (files, HTTP, SMTP, DB).
- `app_replay`: original/front door/pure binary; per-case diff; fallback rate.
- `app_front_door`: generated Zig CLI parser for recorded commands/flags;
  unmatched commands proxy to the original; fallback counter; kill switches.
- `app_wire`: add gated units; glue stubs; replay; fallback reduction.
- `app_lift`: require 100% replay + 0 fallback + all gates; remove fallback;
  pure Zig binary; conformance tests; cross-compile.
- `app_drift`: upstream changes, uncovered docs examples, port regressions.
- Static binary packaging (tar/zip), startup/RSS benchmarks.
- Server mode: HTTP routes, proxy fallback, effect sinks; no WebSockets in v1.
- Case study: one real CLI and one small HTTP server lifted.

Exit criteria:

- A real CLI replays 100% original vs pure Zig (stdout/stderr/exit/files).
- Fallback is 0 and proven; `ZIG_ANYTHING_MODE=old` still runs the original.
- The pure binary is a single file, starts faster, uses less idle memory, and
  passes the same cases.
- `app_drift` catches an upstream change and a deliberate port regression.

### Phase 4 — More languages (8–12 weeks)

**Goal:** cover the rest of the common host languages with honest capability
cards.

Order: Go → Ruby → Java/Kotlin → C# → PHP → PowerShell. Each:

- Adapter with analysis and type mapping.
- Bridge (cgo, Fiddle/C ext, JNI, P/Invoke, FFI, Add-Type).
- Recording driver.
- Trap packs.
- Enable mechanism (or front-door-only).
- Fixtures and CI.
- Docs and performance notes.

Exit criteria:

- At least one real unit per language reaches L5 (or is explicitly kept with a
  documented reason).
- Bridge decoder fuzz + leak tests pass on all platforms.
- No language claims support for a feature it keeps.

### Phase 5 — Production hardening (ongoing)

- Sandbox: Linux namespaces/seccomp/bubblewrap, macOS sandbox profile, Windows
  Job Object + restricted token/AppContainer best-effort.
- Secret scanning + redaction review workflow; PII handling.
- Reproducible builds and signed evidence; SBOM; dependency license checks.
- Coverage-guided fuzzing; mutation testing at scale.
- HTTP MCP transport with auth, sessions, SSE.
- Setup/skill for Claude Code, Codex, Cursor, Gemini CLI, OpenCode.
- Package layouts and CI templates for npm/PyPI/gem/Maven/NuGet/PHP.
- MCP registry, Homebrew, Scoop, Docker distroless.
- Performance: replay throughput, streaming comparison, memory ceilings.
- Security review and external pilots.

---

## 3. Effort estimate

| Phase | Duration | Confidence |
|---|---:|---|
| 0. Foundations | 2 weeks | high |
| 1. Python loop | 5–6 weeks | medium |
| 2. C + TypeScript + batches | 7–8 weeks | medium |
| 3. Whole-app CLI | 5–6 weeks | low–medium |
| 4. More languages | 8–12 weeks | low |
| 5. Hardening | ongoing | — |

With two engineers, a credible v0.1 (Phase 0–1) is ~8 weeks; a useful v1.0
(Phase 0–3 plus part of 4) is ~6–8 months. With one engineer, double the calendar
time. Phases 2–4 have the most unknowns because host runtimes and FFI details
vary.

The plan deliberately ships a narrow loop early. A demo that ports one Python
function and proves it is worth more than a broad, unverified language matrix.

---

## 4. Test strategy

### 4.1 Unit and property tests

- Canonical JSON/tagged value round-trip; fuzz the decoder.
- Case id/hash determinism across runs and platforms.
- Comparator: floats, maps, errors, Unicode, effects, redaction.
- Generator: seed reproducibility, dedupe, type preservation, trap inclusion.
- JSON-RPC framing, schema generation, CLI parity, path jail, env scrub.
- Process runner: timeout, kill tree, output caps, cancellation.
- Atomic writes, lock recovery, migration.

### 4.2 Golden tests

- `tools/list` schema snapshots.
- Tool result envelopes for representative success/failure.
- `REPORT.md`/`card.svg` structure (not timestamps).
- Sample cases and evidence bundles.
- Error messages for stable codes.

### 4.3 Integration fixtures

Per language, at least:

- Pure function (strings/numbers).
- Structured data (arrays/maps/optional).
- Error path.
- Unicode trap.
- Stateful object (handle).
- Hot loop (batch).
- Effects (stdout/files/HTTP) where applicable.
- A unit that must be kept.

Each fixture has a known-good port and a set of deliberately broken ports.

### 4.4 Mutation testing

Inject bugs into ports:

- Off-by-one, wrong comparison, wrong overflow mode, wrong modulo sign.
- Unicode case/normalization.
- Map order, sort stability.
- Float formatting.
- Error message/type.
- Dropped effect, duplicate effect.
- Hard-coded answer.
- Reading the case file.
- Hidden fallback.

Target: diff/gate catches ≥ 95% of behavioral mutations; 100% of cheat
mutations. A miss becomes a new trap pack or gate check.

Guardrail-specific tests:

- Leak: remove a `defer`, free with the wrong allocator, return an arena slice
  after `deinit`, unbounded request arena.
- OOP/errors: panic instead of returning an error, fake inheritance via a base
  pointer, drop exception payload fields, skip `errdefer`.
- API: use a renamed `std` API, an old `build.zig` API, a symbol not in the
  0.17.1 bundle; assert `zig_api` returns `not_found` and compile/gate fails.
- Retrieval: known-symbol queries hit the right signature; ambiguous queries
  return a bounded, ranked list; no network access.

### 4.5 Differential fuzzing

Run the fuzzer on the bridge itself:

- Wire decoder: malformed lengths/tags/depth.
- Host wrappers: nulls, huge strings, close/reuse, concurrent calls.
- Case parser: duplicate keys, huge numbers, invalid UTF-8.
- MCP parser: oversized lines, deep JSON, unknown methods. Wired as the
  `zig build protocol-fuzz` step over `tests/protocol_fuzz.py` for the stdio
  transport, including discard-and-continue for lines over 4 MiB and a
  128-container-level depth limit.

### 4.6 Cross-platform CI

- Windows x86_64, macOS arm64/x86_64, Linux x86_64/aarch64.
- Zig 0.17.1 pinned; nightly canary (non-blocking).
- Runtime versions: Python 3.11/3.12/3.13, Node LTS + current, Go stable,
  JDK 21/25, .NET LTS, Ruby stable, PHP 8.x, PowerShell 7.4+.
- Cross-compile targets are build checks; runtime behavior is tested on native
  runners only.

### 4.7 Protocol conformance

- MCP Inspector and at least two client SDKs.
- Initialization order, capability negotiation, unknown methods, notifications
  without ids, cancellation, progress, pagination, resource templates.
- A client that disconnects mid-job; the server cleans up children and locks.

### 4.8 Security tests

**Wave 14 scaffold status (implemented, verified by its own build/test steps):**

- Shared byte-oriented secret redactor (`src/secret_redact.zig`) covers eight
  known formats: AWS access key IDs, GitHub tokens, `sk-` API keys, Slack
  tokens, JWTs (trailing sentence periods excluded as punctuation), PEM private
  keys (including immediately after a credential assignment or `Bearer `),
  `Bearer` tokens, and credential assignments (exact and env/header-prefixed
  keys such as `DB_PASSWORD`, `MY_API_KEY`, `AWS_SECRET_ACCESS_KEY`, with
  backslash-escaped quotes honored inside quoted values); placeholders are
  `[REDACTED:<kind>]`. Credential values conservatively redact arbitrary hex
  and filename-like values; only short/boolean/null, `ZA_E_*`, and explicit
  `sha256:`/`sha256-` values are exempt. Unit tests cover boundaries,
  negatives, idempotence, NUL/invalid UTF-8, and OOM propagation.
- Redaction is wired into runner failure `message` + `stderr_tail`
  (`record`/`diff`/`bench`/`fuzz`/`gate`), MCP tool failure
  `message`/`hint`/text content, gate failure evidence at rest
  (`evidence/gate.json` error message/hint/check details, inherited by report
  bundles), and CLI `doctor`/`zig-api` failures. `record` path redaction still
  runs first; successful tool data and error codes/envelope shapes are
  unchanged.
- `zig build security-test` runs `tests/security_tests.py --binary <artifact>`
  end-to-end probes; `zig build protocol-fuzz` covers MCP parser abuse (4 MiB
  lines, 128 nesting levels, malformed input/pre-init state).
- `doctor` reports `sandbox.tier: "off"`, `workspace.trusted: false`, and
  scaffold-only notes; path-jail/symlink/traversal and seen/not-seen probes are
  covered by existing fixture/protocol tests.
- Not implemented yet: case input/output secret scanning and redaction reports,
  env scrubbing, network policy, real sandbox/resource limits, trust store,
  audit log, and general evidence/report secret scanning beyond gate failure
  evidence. The standalone fixture runner under `fixtures/slugify/runner` has
  separate unredacted diagnostics (see [`threat-model.md`](threat-model.md)).

**Target security test program (still open):**

- Malicious repo fixtures: symlink escape and TOCTOU, postinstall script, huge
  case, path traversal, prompt injection in README, secret in env, network
  exfiltration, fork bomb.
- Sandbox tier reporting for real isolation tiers and trust enforcement.
- Secret scanner on case/log/report/evidence surfaces; audit log with no
  secrets.
- Secrets never committed to evidence/reports; signed reproducible evidence.

---

## 5. Metrics

Product metrics (tracked locally, no telemetry):

- Time to first gated unit for a 100-line function: target < 10 minutes with an
  agent, excluding the agent's writing time.
- Replay throughput: target > 1,000 small cases/sec per driver.
- Record overhead: target < 2× the original's own runtime (excluding startup).
- Flaky/quarantine rate: target < 1% of stable units.
- Mutation recall: ≥ 95%.
- Cheat detection: 100% on the cheat corpus.
- Gate false-failure rate on known-good ports: < 2%.
- Bridge overhead within the documented order of magnitude.
- Batch speedup on a real hot loop: ≥ 2× (target 5×+).
- Whole-app lift: 100% replay, 0 fallback, static binary, startup/RSS improvement
  reported, not assumed.
- MCP read-tool p95 latency: < 200 ms (excluding heavy work).
- Crash-free MCP sessions: > 99.9%.

Adoption metrics (after release):

- Users who complete a first gated unit.
- Units ported vs kept, with reasons.
- Fallback rate over time.
- Reports attached to PRs.
- Issues per language adapter.

---

## 6. Risks and mitigations

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Zig language/toolchain churn | high | high | Pin 0.17.1; isolate version-sensitive code; golden tests; upgrade as a migration; nightly canary not blocking. |
| FFI bridge bugs | medium | high | Fuzz decoder; generated wrappers; child-process isolation; leak/sanitizer tests; small ABI. |
| AI forgets `defer`/returns arena memory | high | high | Scratch-vs-result allocator rules; canonical patterns; leak tests; `memory` gate; ownership scan. |
| AI invents OOP/inheritance or panics instead of errors | high | medium | Composition/tagged-union/vtable patterns; `oop` gate; keep dynamic behavior; error-path tests. |
| AI writes APIs from an older Zig | high | high | Pinned docs bundle; `zig_api` RAG; API cards in `TASK.md`; compile with pinned toolchain; `api-version` gate. |
| Semantic traps (Unicode, floats, regex, dates) | high | high | Trap packs; keep unsupported units; ICU/PCRE2; exact formatting per language; real inputs. |
| Nondeterminism/flaky recordings | high | medium | Run twice; classify; quarantine; pin clock/RNG; visible noise; strict gate. |
| Ecosystem gaps | medium | medium | Link C libraries; keep in host; document "not worth porting". |
| Performance regression per call | high | medium | Batch APIs; profile first; per-call vs batch benchmarks; `go` won't enable a slower hot path. |
| Sandbox weakness on Windows | high | medium | Best-effort Job Objects; recommend container/WSL; report tier; no false claims. |
| Secret leakage in cases | medium | high | Env scrub; secret scanner; redaction; review; no telemetry. |
| "Proof" overclaim | medium | high | Proof levels; limits in every report; evidence bundle; docs. |
| Scope creep across languages | high | high | MVP Python+C; language capability cards; ship the loop before breadth. |
| MCP client differences | medium | medium | Conformance tests; conservative capabilities; structured content + text fallback. |
| Zig std API changes | high | medium | Pin; avoid unstable corners; compatibility module; generated code versioned. |
| Whole-app complexity | high | high | Phase 3 after unit loop is solid; front door with fallback; lift only with 0 fallback. |
| Legal/trademark | low | medium | Dual license; ZSF disclaimer; dependency license scan; no rust-anything code. |

---

## 7. First issues

1. **MCP skeleton**: stdio framing, JSON-RPC, initialize, `tools/list`, `doctor`,
   error envelope, Windows binary stdio.
2. **Typed tool registry**: comptime schema generation, CLI parity, snapshot
   tests.
3. **Pinned API bundle + `zig_api`**: 0.17.1 docs hash, symbol index, retrieval,
   resources, prompt/TASK injection.
4. **Guardrail templates**: memory ownership, OOP/error mapping, API version
   block; generate into `TASK.md` and `port_unit`.
5. **Canonical tagged values**: JSON encode/decode, hashes, round-trip property
   tests.
6. **Process runner + lock/atomic write**: timeout, kill tree, env scrub,
   workspace lock, crash recovery.
7. **Python analyze**: exports/signatures/tests/risks; `start_here`.
8. **Python bridge**: C ABI scaffold + ctypes wrapper + `ZAW1` for args/results.
9. **Python record**: generator + traps + driver + noise/quarantine + lock.
10. **Python diff**: replay, grouping, first divergence, redaction.
11. **Gate v0**: build modes, tests, memory, OOP, safety, API surface/version,
    replay, tamper, cheat literals.
12. **Enable/disable Python**: marked block, byte-exact restore, kill switch.
13. **Report/evidence**: REPORT.md, card.svg, EVIDENCE.json.
14. **Fixtures + mutation suite**: 6 Python projects including class/exception,
    arena, and leak fixtures; 30 mutations.
15. **C adapter**: `zig cc`, clang AST, direct ABI, UBSan recording.
16. **Batch API**: Python first, then C; benchmark harness.
17. **`profile` + `go`**: Python `cProfile` `profile` tool/CLI done in Wave 16;
    remaining: Node/C profilers, richer signals/batching advice, and `go`
    orchestration/agent handoff.

---

## 8. Open questions

- **Server language**: Zig for dogfooding vs a faster-to-iterate TypeScript
  control plane. Current plan: Zig. If Phase 0 slips badly, revisit a thin
  TypeScript prototype that is not shipped.
- **First real-world case study**: choose an OSS Python CLI with a permissive
  license and a small, pure core. Avoid a project whose maintainers have not
  agreed to a port.
- **Case size policy**: commit cases by default; blobs > 8 MiB external. Is Git
  LFS acceptable for large fixtures, or should the default be "generate/skip"?
- **Cross-platform recordings**: one recording per OS/runtime or a normalized
  superset? Current plan: per target; share cases only when behavior is proven
  identical.
- **Async**: is there a compelling case for a dedicated adapter, or is "keep"
  always the right answer? Current plan: keep.
- **Regex**: PCRE2 vs ICU vs host fallback per language. Need a trap corpus and a
  decision matrix.
- **Memory gate strictness**: static ownership scans are heuristic; how many
  false positives are acceptable before the leak tests + review carry the check?
- **Docs bundle size/coverage**: ship full std docs or only signatures + examples?
  Current plan: full pages as resources, small API cards in prompts.
- **Sandbox**: how much to build in Zig vs delegate to bubblewrap/container
  runtimes. Current plan: delegate for strict; best-effort in-process.
- **MCP HTTP**: needed for team/CI use, but stdio is the priority. Design sessions
  and auth before implementing.
- **Name/trademark**: "zig-anything" follows the inspiration; confirm the ZSF
  trademark policy and domain/logo usage before public launch.
