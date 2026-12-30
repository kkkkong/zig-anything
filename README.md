# zig-anything

> **Rewrite your app in Zig, and prove it still behaves the same.**

`zig-anything` is an MCP server and CLI for moving an existing application to Zig
one unit at a time. It records what the original does, gives your coding agent a
precise target, and will not let a unit pass gate until the Zig port reproduces the
recording (explicit `force` overrides are visible in the result and evidence).

It does **not** translate source code. It builds a behavioral contract and checks
the rewrite against it.

Inspired by [rust-anything](https://github.com/erkamyaman/rust-anything).
Independent project, not affiliated with or endorsed by the Zig Software Foundation.

**Status:** scaffold v0.1 + the first Python behavior fixture + a shared Zig
runner core. The MCP stdio server, `doctor`, `zig_api`, `record`, `diff`,
`bench`, `fuzz`, `gate`, protocol tests, `analyze`/`record`/`diff` result
schemas, a subprocess `slugify` fixture with a Zig port and leak tests, and a
supervised runner core in `src/runner/` are in place. `record` writes
schema-valid, content-addressed `cases.recorded.jsonl`; recorded diff never
spawns the original and detects a stale source bundle; `fuzz` generates seeded
multi-round string/int/bool mutations configured per unit (validated by the
`slugify` and `echo` fixtures), shrinks string mismatches with UTF-8/code-point
and kind/path guards, prunes temp artifacts,
and can keep/refresh deduplicated provenance-tagged cases;
`gate` validates recorded and kept-fuzz cases, checks canonical ids, verifies the
reviewed `cases.lock.json` plus optional `cheat-literals`/`cheat-tests`
baselines, runs static format/memory/oop/safety/api-surface/cheat-runtime scans,
runs a supervised Debug/ReleaseSafe
build-test matrix (optional ReleaseFast, with per-command timeout,
`gate_timeout_ms` checkpoint budget, and process-tree kill), replays
recorded-only, and writes deterministic pass/failure `evidence/gate.json`
(19 checks by default, validated against a schema); `bench` is explicitly
unverified unless opt-in `verify:true` runs a separate live output comparison
with `diff` canonical semantics. MCP transport validates input before parsing:
lines above 4 MiB are discarded through the newline with one `-32600` `Request
too large` error, JSON nesting beyond 128 container levels is rejected with
`-32700`, and malformed input never terminates or desynchronizes the server.
`zig build protocol-fuzz` runs deterministic malformed-input probes, and the
committed Wave 12 mutation suite (`tests/mutation_suite.py`) covers 30 injected
port bugs with a recorded 30/30 clean-run kill in `tests/mutations/last_run.json`.
Root `zig build fixture-test` verifies Python, the fixture, the shared core, live
diff, seeded fuzz, record -> recorded diff, gate, and the MCP tools. Wave 15
adds CLI parity for `analyze`, `report`, `map`, and `rules` (same tool functions
and MCP-shaped JSON envelopes, exit codes 0/1/2, `--help` on those subcommands);
Wave 16 adds the Python `cProfile` `profile` tool over MCP and as a fifth CLI
subcommand (same envelope/exit contract, control-character-escaped usage
errors, temp-stats path/permission hardening, `--command=ARG` for workload argv
values starting with `--`), with `zig build cli-test` running
`tests/cli_smoke.mjs` for those commands and legacy CLI output. Other
implemented tools (`record`, `lock`, `diff`, `bench`, `fuzz`, `gate`) remain
MCP-only, and the rest of the behavior loop is still being wired. See
[`docs/scaffold.md`](docs/scaffold.md),
[`fixtures/slugify/README.md`](fixtures/slugify/README.md), and
[`fixtures/slugify/runner/README.md`](fixtures/slugify/runner/README.md).

---

## The idea in one picture

```
                 ┌──────────────────────────────┐
                 │        original app          │
                 │  Python / TS / C / Go / ...  │
                 └──────────────┬───────────────┘
                                │
                         record │ generated edge cases,
                                │ real inputs, tests, traps
                                ▼
                 ┌──────────────────────────────┐
                 │        cases.jsonl           │
                 │  behavior, errors, effects   │
                 └──────────────┬───────────────┘
                                │
            your agent writes   │   replay every case
                    ┌───────────▼───────────┐
                    │      port.zig         │
                    │  one unit at a time   │
                    └───────────┬───────────┘
                                │
                    diff + fuzz │ + bench + gate
                                ▼
                 ┌──────────────────────────────┐
                 │  enable / shadow / lift      │
                 │  original stays untouched    │
                 └──────────────────────────────┘
```

The original is never modified by `record`, `diff`, `fuzz`, `bench`, or `gate`.
`enable` adds a small, reversible switch; `disable` removes exactly what it added.

---

## The loop

| Step | MCP tool | What it does |
|---|---|---|
| 0. Profile | `profile` | Runs a real workload and ranks hot functions by inclusive time. Decides whether porting is worth it. |
| 1. Plan | `analyze` | Maps units, exports, dependencies, risks, bridge choice, and the order to port them. |
| 2. Scaffold | `bridge` | Generates a Zig unit (`port.zig` stubs, C ABI bridge, host wrapper, `build.zig`) without overwriting work. |
| 3. Record | `record` | Runs the original on generated edge cases, semantic traps, real inputs, and optionally its own test suite; saves `cases.jsonl`. |
| 3b. Lock | `lock` | Writes the reviewed cases lock and optional cheat-literals/cheat-tests baselines; gate verifies them and never refreshes them. |
| 4. Port | *(agent / you)* | Writes `port.zig`. The tool never generates the port for you. |
| 5. Compare | `diff` | Replays every recorded case against the Zig build and groups mismatches by root cause. |
| 6. Fuzz | `fuzz` | Generates fresh inputs and runs the original and the port in lockstep; shrinks failures to a minimal repro. |
| 7. Measure | `bench` | Times the original and the port the way callers call them, including bridge overhead. |
| 8. Gate | `gate` | Definition of done: build modes, tests, memory, OOP, safety, API surface/version, replay, fuzz, coverage, stale/tamper/cheat checks. |
| 9. Switch | `enable` / `disable` | Routes callers to the port with a kill switch; removes the switch byte-for-byte. |
| 10. Report | `report` | Produces `REPORT.md`, `card.svg`, and a machine-readable evidence bundle. |
| All-in-one | `go` | Profiles, picks the hot path, records, hands `TASK.md` to an agent, then diffs, fuzzes, benches, gates, and enables only when everything passes. |

Generate the cases lock explicitly after recording and review every lock diff.
Gate verifies the lock but never rewrites it; a missing lock is a `skip`, and a
mismatch fails with `ZA_E_CHEAT`. The `lock` tool also writes optional
`cheat-literals` and `cheat-tests` baselines, validates every requested target
before writing, and is annotated destructive; clients should require write
approval because regenerating a baseline refreshes the tamper baseline.

A whole app uses the same loop inside a larger frame:

```
analyze --whole-app -> app_record -> app_front_door
    -> per unit: analyze -> bridge -> record -> port -> diff -> fuzz -> gate -> app_wire
    -> app_replay (100% passed, 0% fallback) -> app_lift -> one Zig binary
```

### Only the slow part

You do not have to port the whole app. Point `go` at a workload that is too slow:

```bash
zig-anything go --agent claude -- python3 app.py
```

It profiles the run, picks the outermost portable function (the loop, not the
small call inside it), bridges and records it, writes `TASK.md`, and hands the
port to the agent. It enables the unit only when diff, fuzz, bench, and gate pass,
and the port is not slower the way its callers call it. Without `--agent` it stops
at `waiting_for_port` so you can port it yourself.

The win is usually the batch, not the function: keep the items on the Zig side and
run the loop there.

---

## Why Zig

The design leans on what Zig is unusually good at, instead of treating it as
"Rust with different syntax".

| Zig property | What it buys this project |
|---|---|
| **C ABI is the universal seam** | Every language can call a C shared library. One bridge design works for Python, Node, Go, Ruby, Java, C#, PHP, and C. Host wrappers differ; the core ABI does not. |
| **`zig cc` is also a C compiler** | The original C code can be compiled for recording, and the port can be compiled for comparison, with one toolchain. `@cImport` makes C headers first-class. |
| **Cross-compilation** | One machine can produce Linux (musl), Windows, macOS, and wasm artifacts; system-SDK-dependent code may still need that SDK. Gate can verify that every declared target compiles. |
| **Single, mostly static binaries** | Whole-app lifts produce a small executable with no runtime, fast startup, and low idle memory. Linux/musl builds are fully static. |
| **`comptime`** | Bridge glue, wire codecs, tool JSON Schemas, and CLI parsers are generated from the same type definitions. Fewer places to drift. |
| **Explicit allocators** | Ownership is visible in every signature. Tests can use a leak-checking allocator; a ported library cannot hide a global heap. |
| **Safety modes** | `Debug` and `ReleaseSafe` catch overflow, bounds, and invalid casts. Gate compiles and tests every mode, so a `ReleaseFast` behavior change cannot slip through. |
| **Small ecosystem, C ecosystem** | Missing libraries are usually a `linkSystemLibrary` away (PCRE2, ICU, SQLite, zlib, zstd). The port does not have to reinvent the world. |

### The honest caveats

- Zig is pre-1.0. The project pins **Zig 0.17.1** (released 2026-11-02) and treats
  compiler upgrades as migrations with golden tests.
- The Zig ecosystem is smaller than Rust's or Node's. Some units will be better
  kept in the host language, or ported onto a C library.
- Zig's async model is still evolving. The design keeps async orchestration in the
  host language and makes the Zig core synchronous. No feature depends on
  language-level async.
- Zig has no borrow checker. The gate compensates with explicit allocator
  discipline, leak tests, safety modes, and behavioral replay, not with claims of
  formal memory safety.
- Regex, Unicode, locale, date/time, float formatting, and decimal arithmetic are
  *semantic traps*, not just type-mapping problems. The design either matches them
  with a dedicated library or keeps the unit in the host language.

### Three failure modes treated as first-class

| Problem | Design response |
|---|---|
| **GC → manual memory.** Agents forget `defer`, return arena memory after `deinit`, or free with the wrong allocator. | Scratch memory uses an arena; returned memory uses the caller's allocator and is copied before the arena dies. Gate adds a `memory` check, leak tests, and ownership scans. |
| **OOP + exceptions.** Java/C++/C# classes, inheritance, virtual dispatch, and `try/finally` have no one-to-one Zig equivalent. | Class → struct + `init`/`deinit`; inheritance → composition, tagged union, or vtable; exceptions → error union or result union with `ErrorInfo`; dynamic/reflective behavior stays in the host. |
| **Zig API drift.** The model remembers older `std`/`build.zig` APIs; Zig is pre-1.0. | Pin 0.17.1, ship a hashed local docs bundle, retrieve exact signatures through `zig_api`, put API cards in `TASK.md`, compile with the pinned toolchain, and gate an `api-version` check. |

The full rules, patterns, anti-patterns, and prompt block are in
[`docs/agent-guardrails.md`](docs/agent-guardrails.md). They are not suggestions:
`TASK.md`, the `port_unit` prompt, and `gate` enforce them.

---

## What the MCP server looks like

`zig-anything mcp` is a single Zig binary speaking MCP over stdio:
newline-delimited JSON-RPC 2.0, stdout reserved for protocol messages, logs on stderr.

### Core tools (MVP)

| Tool | Runs code? | Writes files? | Purpose |
|---|---:|---:|---|
| `doctor` | no | no | Check Zig, stdlib, platform, workspace, sandbox tier, and protocol. **Implemented.** |
| `zig_api` | no | no | Query the installed Zig 0.17.1 stdlib for exact signatures/docs. **Implemented.** |
| `analyze` | no | no | Units, exports, risks, dependencies, port order, `start_here`. **Implemented (static Python scanner; MCP + CLI).** |
| `profile` | yes | no | Python cProfile hot functions, callers, and portable pick. **Implemented (Python cProfile only; MCP + CLI).** |
| `bridge` | no | yes | Scaffold a Zig unit and its host wrapper. Never overwrites. |
| `record` | yes | yes | Record the original's behavior into `cases.jsonl`. **Implemented (existing cases only).** |
| `lock` | no | yes | Write reviewed `cases.lock.json` and optional cheat baselines. **Implemented (`targets`: cases, cheat-literals, cheat-tests).** |
| `diff` | yes | no | Replay recorded cases against the port; grouped mismatches. **Implemented (live + recorded slugify).** |
| `fuzz` | yes | optional | Fresh differential inputs; shrink failures; optionally keep cases. **Implemented (unit generators, rounds, bounded shrink, keep/dedupe, temp retention).** |
| `bench` | yes | no | Original vs port, per call and batched, with a verdict. **Implemented (unverified timing; opt-in `verify:true` checks live outputs with diff semantics).** |
| `gate` | yes | yes | Definition of done and evidence bundle. **Implemented (recorded + kept-fuzz + tamper lock + static format/memory/oop/safety/api-surface/cheat-runtime/cheat-literals/cheat-tests + Debug/ReleaseSafe build-test matrix; deterministic pass/fail `evidence/gate.json`, 19 checks).** |
| `enable` / `disable` | no | yes | Reversible switch between original and port. |
| `report` | no | yes | `REPORT.md`, `card.svg`, `EVIDENCE.json` from existing evidence. **Implemented (MCP + CLI).** |
| `map` | no | optional | The whole port at a glance; detects stale recordings. **Implemented (MCP + CLI).** |
| `rules` | no | optional | Project-specific rules learned from corrections. **Implemented (MCP + CLI).** |

`doctor`, `zig_api`, `analyze`, `profile`, `record`, `lock`, `diff`, `bench`,
`fuzz`, `gate`, `report`, `map`, and `rules` are implemented over MCP;
`analyze`, `profile`, `report`, `map`, and `rules` also have CLI subcommands
(Waves 15/16). They resolve the registry units `slugify`, `echo`, `echo-bool`,
and `echo-float`. Fuzz generates
seeded strings/int/bool/float as configured by the unit, across rounds, performs
a bounded string shrink, prunes temp files, and supports
`keep=none|mismatch|all`. Gate checks recorded cases plus the optional kept-fuzz
artifact, canonical ids, and writes deterministic pass/failure
`evidence/gate.json`; supervised Debug/ReleaseSafe build-tests are gate checks
(ReleaseFast is opt-in per unit or via `build_matrix`), `gate_timeout_ms` is the
overall checkpoint budget, and timeouts return `ZA_E_TIMEOUT` with sanitized
evidence.
Static `format`, `memory`, `oop`,
`safety`, `api-surface`, `cheat-runtime`, `cheat-literals`, and `cheat-tests`
checks plus the `tamper` lock check are implemented; coverage remains
specified-only. The other rows are specified in
[`docs/tools.md`](docs/tools.md) and are not callable yet.

### Later

`go` (hot-path orchestration), `shadow` (run both sides in production),
`app_record` / `app_replay` / `app_front_door` / `app_wire` / `app_lift` /
`app_drift` (whole apps), and `package` (npm, PyPI, gem, Maven, NuGet, C ABI,
Zig package).

### Quick start

```bash
# build and verify
zig build -Doptimize=ReleaseSafe
zig build test
zig build protocol-test
zig build protocol-fuzz  # Python deterministic malformed-MCP probes
zig build security-test  # Wave 14 security hardening probes
zig build cli-test       # CLI parity + profile smoke (Node stdlib only)
zig build fixture-test   # Python + fixture + core + fuzz/record/diff/gate checks

# check the toolchain and workspace
./zig-out/bin/zig-anything doctor .

# query the pinned stdlib
./zig-out/bin/zig-anything zig-api --symbol std.heap.ArenaAllocator

# CLI parity subcommands print the same JSON envelope as MCP structuredContent
./zig-out/bin/zig-anything analyze --root fixtures/slugify --lang python
./zig-out/bin/zig-anything profile --root . --command python --command bench.py
./zig-out/bin/zig-anything profile --root . --command python --command tool.py --command=--vendor
./zig-out/bin/zig-anything report --root . --unit slugify --out out/report
./zig-out/bin/zig-anything map --root . --check
./zig-out/bin/zig-anything rules --root . --add "Keep error codes stable"

# run the MCP server over stdio
./zig-out/bin/zig-anything mcp
```

On Windows the binary is `zig-out\bin\zig-anything.exe`. If Zig 0.17.1 is not on
`PATH`, set `ZIG_EXE` to its executable before running `doctor` or `zig_api`.
`protocol-test` and `cli-test` require Node.js (the smoke tests are
`tests/protocol_smoke.mjs` and `tests/cli_smoke.mjs`).
`protocol-fuzz` requires Python 3 (stdlib only). `fixture-test` also requires
Node.js and Python's `jsonschema` package. On Ubuntu/Debian:

```bash
python3 -m pip install --break-system-packages -r tests/requirements.txt
```

On Windows use `python -m pip install -r tests/requirements.txt`. MCP
`record`/`diff` use the `PYTHON` environment variable for the original driver
when set, falling back to `python`/`python3`; `zig build fixture-test
-Dpython=...` forwards that interpreter to the smoke test.

### Windows Defender / CI

Windows Defender's ML scanner has produced a false positive on Zig's build
runner (`maker.exe` / `configurer.exe` under `%LOCALAPPDATA%\zig\o`), reported
as `Trojan:Win32/Bearfoos.A!ml`. If every `zig build` fails with
`failed to spawn ... maker.exe`, add the narrowest exclusion from an elevated
PowerShell:

```powershell
Add-MpPreference -ExclusionPath "$env:LOCALAPPDATA\zig\o"
Get-MpPreference | Select-Object -ExpandProperty ExclusionPath
```

`o` is the compiled build-runner/object cache. This is Zig's global cache, not
the system `%TEMP%` directory; `zig env` prints `global_cache_dir`. Keep the
package cache (`p`) scanned; broaden to `%LOCALAPPDATA%\zig` only if Zig reports
another blocked cache path, and remove the exclusion once Microsoft fixes the
signature.

If `maker.exe` was already quarantined, the exclusion alone does not restore
it. Remove the compiled cache and rebuild, or restore/allow it in Windows
Security → Protection history:

```powershell
Remove-Item "$env:LOCALAPPDATA\zig\o" -Recurse -Force -ErrorAction SilentlyContinue
zig build
```

If Zig still reports the same missing `maker.exe` path even though `o` is gone,
the stale hash manifest in `%LOCALAPPDATA%\zig\h` is still pointing at it. Clear
both caches, then rebuild:

```powershell
Remove-Item "$env:LOCALAPPDATA\zig\o" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item "$env:LOCALAPPDATA\zig\h" -Recurse -Force -ErrorAction SilentlyContinue
zig build
Get-ChildItem "$env:LOCALAPPDATA\zig\o" -Recurse -Filter maker.exe
```

With the exclusion active, `maker.exe` survives repeated builds and the full
`zig build fixture-test -Dallow-hang-test=true` matrix passes on Windows.

A reproducible Linux/POSIX verification recipe (Docker or native Ubuntu CI) is
in [`tests/docker/README.md`](tests/docker/README.md). Run the Windows and Docker
hang matrices sequentially; the hang E2E is timing-sensitive under parallel
load.

The hanging-build E2E is opt-in because it deliberately spawns a child from a
build script and can trip behavioral scanners:

```powershell
zig build fixture-test -Dallow-hang-test=true
```

```bash
zig build fixture-test -Dallow-hang-test=true
```

The build option is the reliable path because it changes the `fixture-test`
cache key. When running the Node smoke directly, `ZA_ALLOW_HANG_TEST=1` is also
accepted. Without the option/env, `fixture-test` skips that case and prints a
skip notice; the remaining build/test matrix and gate checks still run. Linux
CI can enable the hang test; Windows CI should exclude the Zig cache from
Defender first.

### First behavior fixture

From the repository root:

```bash
zig build fixture-test
```

Or step by step:

```bash
python3 -m unittest discover -s fixtures/slugify/python -v
# On Windows use: python -m unittest discover -s fixtures/slugify/python -v

cd fixtures/slugify/zig
zig build test
zig build -Doptimize=ReleaseSafe

cd ../runner
zig build test
zig build -Doptimize=ReleaseSafe
./zig-out/bin/slugify-runner.exe diff
./zig-out/bin/slugify-runner.exe bench --rounds 5
```

The reusable supervision/comparison code lives in `src/runner/`; the fixture
`runner/` directory is a thin CLI and integration-test consumer. `diff.Result`
and `bench.Result` own their allocations in an internal arena and are released
with `result.deinit(gpa)`.

The fixture compares the original Python `slugify` and the Zig subprocess port
byte-for-byte, including empty input, punctuation-only input, Unicode/emoji,
collapsing, long input, and a wrong-type `TypeError`. The Zig tests use
`std.testing.allocator`, so a missing or wrong-length free fails the test. The
runner supervises both processes, drains stderr, enforces per-request watchdogs,
and verifies response ids before comparison. See
[`fixtures/slugify/README.md`](fixtures/slugify/README.md) and
[`fixtures/slugify/runner/README.md`](fixtures/slugify/runner/README.md).

Register it with an agent:

```bash
# Claude Code
claude mcp add zig-anything -- zig-anything mcp
```

```json
// OpenCode: ~/.config/opencode/opencode.json
{
  "mcp": {
    "servers": {
      "zig-anything": { "type": "local", "command": ["zig-anything", "mcp"] }
    }
  }
}
```

`zig-anything setup` (planned) will write the right config for Claude Code,
Codex, Cursor, Gemini CLI, and OpenCode, install the workflow skill, and keep
backups. `--remove` will reverse it.

### Design details that matter

Most bullets below describe the target architecture; the scaffold currently
implements the MCP envelope, `doctor`, `zig_api`, the index cache, and tests.

- **Typed tool registry (target).** Tool arguments and results are Zig structs;
  JSON Schema, CLI flags, help text, and validation are generated from the same
  definitions. The scaffold uses a lightweight registry with static schemas;
  comptime generation is the next step.
- **Structured results, not just text.** Every call returns a short Markdown
  summary plus `structuredContent` with stable fields, warnings, artifact paths,
  and a `next` list of exact tool calls to try.
- **Child-process isolation.** The MCP server never `dlopen`s a port and never
  loads the original. Recording and replay happen in language-driver child
  processes under a timeout. A segfault in a port kills a driver, not the server.
- **Trust is explicit.** Read-only tools work on an untrusted workspace. Exec and
  write tools require a user-level trust decision; a repository cannot mark itself
  trusted. Network is denied by default.
- **Evidence over claims.** Gate writes hashes, commands, environment, coverage,
  fuzz seeds, benchmark rows, and build-mode results. `report` turns them into a
  reviewable bundle.
- **"Proof" means empirical differential proof.** It covers recorded inputs plus
  fresh fuzz inputs. It is not a formal equivalence proof, and the docs say so.
- **Versioned API retrieval (local RAG).** `zig_api` indexes the installed Zig
  0.17.1 stdlib, returns exact signatures, doc summaries, paths, lines, and a
  hash over the indexed declarations. The MCP server caches the index after the
  first query. The signed docs bundle and `zig://docs/zig/0.17.1/*` resources are
  the next step. The agent is told not to use APIs from memory; the compiler is
  the final authority.
- **Guardrails are gate checks.** `format`, `memory`, `oop`, `safety`,
  `api-surface`, `cheat-runtime`, and `tamper` are explicit gate rows with
  evidence, not prose advice.
  `api-version` remains enforced by the pinned Zig 0.17.1 build.

---

## Proof levels

A port carries the highest level it has actually reached. Reports and `map` show
it next to every unit.

| Level | Name | Evidence |
|---|---|---|
| L0 | Compiles | `zig build` succeeds in the declared modes. |
| L1 | Replays | 100% of recorded cases match, byte-for-byte where specified. |
| L2 | Fuzzed | Fresh seeds and a minimized corpus find no new mismatch. |
| L3 | App-replays | Whole-app cases pass with meaningful effects, fallback rate measured. |
| L4 | Shadows | Live or mirrored traffic matches; side effects go to sinks. |
| L5 | Gated (and lifted for apps) | Gate passes under the active policy (strict mode allows no warnings); for an app, fallback 0, the pure Zig binary replays, and cross-targets compile. |

L1 is the minimum to `enable` a unit. L5 is required to `app_lift` (all units
gated, app replay 100%, fallback 0). L3/L4 are intermediate whole-app evidence
for teams that want production confidence before removing the fallback.

---

## Supported source languages

| Language | Bridge | Recording driver | Status |
|---|---|---|---|
| Python | JSONL subprocess (MVP) → `ctypes` (v0.2) → CPython extension (v1) | Python | **MVP started** |
| C | direct C ABI; `zig cc` builds the original | native harness | **MVP** |
| TypeScript / JavaScript | koffi (MVP), generated N-API addon (v1), wasm | Node | v0.2 |
| Go | cgo | Go | v0.3 |
| Ruby | Fiddle (MVP), C extension (v1) | Ruby | v0.3 |
| Java / Kotlin | JNI (FFM optional on Java 22+) | JVM reflection driver | v0.4 |
| C# | P/Invoke (`LibraryImport`) | .NET reflection driver | v0.4 |
| PHP | `ext-ffi` | PHP | v0.4 |
| PowerShell | P/Invoke via `Add-Type` | `pwsh` | v0.5 |
| Rust | C ABI | Rust | later |
| Swift | C ABI | Swift | later |
| WebAssembly | raw exports + JS glue | wasm runtime | later |

Each language has a capability card in [`docs/bridges.md`](docs/bridges.md):
what crosses the bridge, what stays in the host, and why.

---

## Example session (illustrative)

```
You: Rewrite this Python slugify CLI in Zig with zig-anything, and prove it.

Agent: analyze(root=".")
  -> 1 unit, start_here=["slugify"], readiness 91, bridge "ctypes"

Agent: bridge(root=".", unit="slugify")
  -> zig/units/slugify/{port.zig, bridge.zig, build.zig, ...}

Agent: record(root=".", unit="slugify", count=300)
  -> 300 cases, 0 flaky, 94% line coverage

Agent: [writes zig/units/slugify/port.zig]

Agent: diff(root=".", unit="slugify")
  -> 298/300 passed
     ZA-DIFF-7f3a: 2 cases, path $.output[4]
     expected "i" vs actual "I" (Turkish dotted I / case folding)
     repro: zig-anything diff . --unit slugify --only ZA-DIFF-7f3a

Agent: [fixes case folding with ICU, re-runs]

Agent: fuzz(root=".", unit="slugify", time=60, keep="mismatch")
  -> 4,800 fresh cases, 0 mismatches

Agent: bench(root=".", unit="slugify")
  -> batch 6.4x faster, per-call 1.3x faster, verdict "ship_batch"

Agent: gate(root=".", unit="slugify")
  -> pass: format, Debug, ReleaseSafe, ReleaseFast, tests, memory,
     OOP, safety audit, API surface/version, replay 300/300,
     fuzz clean (fresh seed), coverage 94%,
     no stale source, no tampering, no oracle access, no cheat literals
  -> evidence: zig/units/slugify/evidence/gate.json

Agent: enable(root=".", unit="slugify")
  -> 3 marked lines in src/slugify.py; kill switch
     ZIG_ANYTHING_UNIT_SLUGIFY=original

Agent: report(root=".", unit="slugify")
  -> zig/units/slugify/report/REPORT.md
     zig/units/slugify/report/card.svg
     L5  cases 300/300  fuzz 4,800/4,800  6.4x batch
```

The point is not that the agent is clever. The point is that every claim above is
backed by a replayable artifact, and `gate` fails if any of them is unsupported.

---

## Safety first

`record`, `diff`, `fuzz`, `bench`, `gate`, `profile`, and every app-level tool
execute code from the repository. That is the job. Treat it like running an
unknown test suite.

**What the v0.1 scaffold actually does:**

- Drivers run as child processes with an argv vector (no shell), wall-clock
  timeouts, output caps, and process-tree kill (Windows Job Object / POSIX
  process group). Ports are not loaded into the server process.
- **There is no sandbox, network policy, environment scrubbing, temporary
  workspace isolation, or CPU/memory limit.** Drivers inherit the server's
  environment and run with your user privileges. `profile` writes its helper
  script and cProfile stats only to a unique system-temp directory outside the
  repository, removes it on every path, and uses owner-only `0700`/`0600`
  permissions on POSIX (Windows uses the per-user temp ACL). `doctor` reports
  `sandbox.tier: "off"` to say so.
- **There is no trust store and exec tools are not trust-gated.**
  `workspace.trusted` is always `false`. The only protection is your choice of
  which tools to call and where; use a disposable container/VM without
  credentials for untrusted repositories.
- Tool file paths go through the shared realpath path jail (with known
  residuals), and destructive overwrites back up to `<target>.bak`.
- Runner failure messages/stderr tails, MCP error envelopes, gate failure
  evidence, CLI `doctor`/`zig-api` failures, and CLI
  `analyze`/`profile`/`report`/`map`/`rules` failure envelopes are
  pattern-redacted to `[REDACTED:<kind>]` placeholders for common tokens and
  credentials; usage-error stderr lines are redacted and control-byte escaped
  (one line, no raw CR/LF/ESC). `profile` failures also replace the root,
  interpreter, and temp/stats/helper paths with `<root>`, `<interpreter>`, and
  `<profile-temp>` placeholders; missing-root/missing-script errors never echo
  raw absolute paths. Case inputs/outputs, successful gate evidence fields,
  and successful tool data are **not** scanned or rewritten; the standalone
  fixture runner is a separate harness outside server redaction scope.
- Safe defaults, trust, sandbox tiers, and case scrubbing in
  [`docs/architecture.md`](docs/architecture.md#10-security-model) describe the
  target design, not this scaffold.

See [`docs/threat-model.md`](docs/threat-model.md) for the implemented posture,
attacker capabilities, non-guarantees, and residual risks.

---

## Generated layout

```
<repo>/
  .zig-anything/
    workspace.json            # workspace identity, schema version
    config.json               # project config (untrusted input)
    policy.json               # gate thresholds/exceptions (untrusted input)
    docs/zig/0.17.1/          # hashed API bundle for zig_api (cached)
    locks/repo.lock
    cache/                    # gitignored
    audit.jsonl
  zig/
    RULES.md                  # corrections the user wants every agent to keep
    PORT_MAP.md
    units/<unit>/
      unit.json               # signatures, bridge, source fingerprint
      port.zig                # the only file the agent writes
      bridge.zig              # generated C ABI boundary
      build.zig
      build.zig.zon
      include/za_<unit>.h
      cases/
        cases.jsonl
        quarantine.jsonl
        blobs/<sha256>
        noise.json
        index.json
        recorded-from.json
        cases.lock.json
      tests/conformance.zig
      evidence/
        diff.json
        fuzz.json
        bench.json
        gate.json
      report/
        REPORT.md
        card.svg
        EVIDENCE.json
    app/
      build.zig
      src/main.zig
      units/<unit>.zig
    app-cases/
```

`zig/` is committed. `.zig-anything/cache/` is not.

---

## Design documents

| Document | Contents |
|---|---|
| [`docs/scaffold.md`](docs/scaffold.md) | What actually works in v0.1, build/test commands, implementation notes, limitations. |
| [`docs/threat-model.md`](docs/threat-model.md) | Implemented v0.1 threat model: trust boundaries, actual controls, non-guarantees, residuals. |
| [`docs/architecture.md`](docs/architecture.md) | System design, MCP server internals, state, jobs, sandbox, security, failure handling. |
| [`docs/agent-guardrails.md`](docs/agent-guardrails.md) | Mandatory memory, OOP/error, and Zig API versioning rules for agents, with patterns and anti-patterns. |
| [`docs/tools.md`](docs/tools.md) | Complete MCP tool catalog, schemas, result envelope, resources, prompts, sample session. |
| [`docs/bridges.md`](docs/bridges.md) | C ABI and wire format, per-language bridges, type mapping, string/number/error semantics, batch and handle APIs. |
| [`docs/cases.md`](docs/cases.md) | Case format, generators, determinism, noise, comparison, gate checks, evidence, limits. |
| [`docs/roadmap.md`](docs/roadmap.md) | MVP, phases, effort, test strategy, metrics, risks, first issues. |
| [`docs/decisions.md`](docs/decisions.md) | Architecture decision records and the reasons behind them. |
| [`schemas/case.schema.json`](schemas/case.schema.json) | Machine-readable case schema. |
| [`schemas/tool-result.schema.json`](schemas/tool-result.schema.json) | Machine-readable tool result envelope. |
| [`schemas/analyze.result.schema.json`](schemas/analyze.result.schema.json) | `analyze` structured data. |
| [`schemas/record.result.schema.json`](schemas/record.result.schema.json) | `record` structured data. |
| [`schemas/diff.result.schema.json`](schemas/diff.result.schema.json) | `diff` structured data. |
| [`schemas/gate.evidence.schema.json`](schemas/gate.evidence.schema.json) | Deterministic gate pass/failure evidence. |
| [`fixtures/echo/README.md`](fixtures/echo/README.md) | Second fixture for int/bool fuzz generators. |
| [`fixtures/slugify/README.md`](fixtures/slugify/README.md) | First Python → Zig behavioral fixture. |
| [`fixtures/slugify/RUNNER_CONTRACT.md`](fixtures/slugify/RUNNER_CONTRACT.md) | Zig 0.17.1 process runner/diff/bench contract. |
| [`fixtures/slugify/runner/README.md`](fixtures/slugify/runner/README.md) | Fixture CLI over the shared runner core (`record`/`diff`/`bench`/`check`). |

---

## FAQ

**Is this a Zig transpiler?**
No. It records behavior and checks a rewrite. The agent (or you) writes the Zig.
There is no source-to-source translation step, and no claim that generated Zig
would be readable or idiomatic.

**Does it prove formal equivalence?**
No. It proves that the port matches every recorded and fuzzed case, on the
recorded platform, under the recorded comparison policy. That is a strong,
reviewable engineering claim, not a mathematical proof.

**Why not rewrite everything at once?**
Because a rewrite that fails one edge case is worse than a partial rewrite that
ships safely. Every unit has a fallback, a kill switch, and its own evidence.
The fallback rate is visible at all times.

**What happens when a feature cannot be ported exactly?**
It stays in the host language, with a reason in `unit.json`. Keeping a unit is a
success, not a failure. The report shows what moved and what did not.

**Does it modify my original source?**
Only `enable`, and only by adding a marked, reversible block (or changing a build
configuration for link-time languages). `disable` restores the exact bytes.
`record`, `diff`, `fuzz`, `bench`, and `gate` never edit the original.

**Which Zig version?**
0.17.1 is pinned for the server and generated ports. `doctor` warns on a different
version. Upgrades go through the golden-test migration path in
[`docs/roadmap.md`](docs/roadmap.md).

**Does it work on Windows?**
Yes, as a target and as a host. Process-tree kill uses Job Objects; the sandbox is
weaker than Linux containers. The docs recommend a container or WSL for untrusted
repositories and say exactly what is and is not enforced.

**How is this different from rust-anything?**
Same philosophy, different target and constraints: C ABI everywhere instead of
napi/PyO3/wasm-bindgen, `zig cc` for C, cross-compilation and static binaries as
first-class outcomes, explicit allocators, and a toolchain that must be pinned.
The behavioral recording/gate loop is deliberately familiar.

---

## License and attribution

Planned license: MIT OR Apache-2.0, matching the spirit of the project that
inspired it.

`rust-anything` is by Erkam Yaman and contributors. This project is independent
and shares no code with it. "Zig" is a trademark of the Zig Software Foundation;
this project is not affiliated with or endorsed by the ZSF.
