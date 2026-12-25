# slugify runner

Standalone Zig 0.17.1 process runner for `fixtures/slugify`. It replaces the
Python `diff.py` harness with a supervised JSONL runner whose core is shared
with the MCP `record`/`diff`/`bench` tools. The runner itself does not depend on
Python or Node at runtime; the fixture's original driver does.

## Build

```powershell
cd fixtures/slugify/runner
zig build -Doptimize=ReleaseSafe
zig build test
```

The reusable supervision/comparison core is `../../../src/runner/` (aggregated by
`mod.zig`). This fixture keeps only the CLI (`src/main.zig`), integration tests,
and the test driver. `zig build test` runs the fixture tests plus the shared-core
tests: 57 total (28 fixture + 29 shared-core) in Debug and ReleaseSafe.

The test suite builds two real subprocesses for integration tests:

- the fixture's Zig port (`../zig/src/port.zig`);
- `test/driver.zig`, which can misbehave on purpose (`exit`, `badjson`,
  `stderr-flood`, `sleep`, `tree`, `wrong`, `wrong-error`, `wrong-id`).

`record.Result`/`diff.Result`/`bench.Result` own their allocations in an
internal arena and must be released with `result.deinit(gpa)`.
`record.Failure`/`diff.Failure`/`bench.Failure` do the same with
`failure.deinit(gpa)` after printing diagnostics. Recorded diffs compare the
current source-bundle hash with each case's `meta.source_hash`; `record` writes
through a temp file and renames only after a complete write.

The runner binary is `zig-out/bin/slugify-runner` (`slugify-runner.exe` on
Windows).

## Run

From the repository root:

```powershell
# Live diff: original Python driver + Zig port.
fixtures/slugify/runner/zig-out/bin/slugify-runner.exe diff

# JSON result; validates against schemas/diff.result.schema.json.
fixtures/slugify/runner/zig-out/bin/slugify-runner.exe diff --json

# One case only.
fixtures/slugify/runner/zig-out/bin/slugify-runner.exe diff --only 16

# Per-request deadline plus an overall replay budget.
fixtures/slugify/runner/zig-out/bin/slugify-runner.exe diff --timeout-ms 30000 --budget-ms 120000

# Benchmark.
fixtures/slugify/runner/zig-out/bin/slugify-runner.exe bench --rounds 5
fixtures/slugify/runner/zig-out/bin/slugify-runner.exe bench --json

# Diff + bench.
fixtures/slugify/runner/zig-out/bin/slugify-runner.exe check
```

From `fixtures/slugify/runner`, the defaults fall back to `../python/driver.py`,
`../zig/zig-out/bin/slugify-port.exe`, and `../cases/cases.jsonl`.

### Diff modes

| Mode | Behavior |
|---|---|
| `live` | Sends each request to the original and the port, compares `ok`/`err`. |
| `recorded` | Requires `expect` on every case; never spawns the original. |
| `auto` (default) | `recorded` when every case has `expect`; otherwise live for cases that still need an expectation. |

A recorded case looks like:

```json
{"id":1,"fn":"slugify","args":[{"t":"string","v":"Hello"}],"expect":{"ok":{"t":"string","v":"hello"}}}
```

### Config file

`--config` accepts the same shape as `RUNNER_CONTRACT.md`:

```json
{
  "unit": "slugify",
  "protocol": "slugify-jsonl-v1",
  "original": { "argv": ["python", "fixtures/slugify/python/driver.py"] },
  "port": { "argv": ["fixtures/slugify/zig/zig-out/bin/slugify-port.exe"] },
  "cases": "fixtures/slugify/cases/cases.jsonl",
  "timeout_ms": 30000,
  "budget_ms": 120000,
  "rounds": 5,
  "warmup": 1
}
```

Command-line flags override config values.

## Output

`diff --json` emits the `schemas/diff.result.schema.json` object; the current
fixture passes 21/21 cases and produces a `port_hash` of the binary that was
actually spawned.

`bench --json` emits three separate measurements per side:

1. `cold_start_ms`: spawn -> first `ping` response;
2. `ipc_us`: warm `ping` roundtrip percentiles;
3. `per_case_us`, `throughput`, `elapsed_ms`, `samples`: warmup pass excluded,
   then `rounds` measured passes.

`pure_execution_us` is the estimate `per_case_p50 - ipc_p50`; raw numbers are
always reported.

## Supervision

- stderr is drained by a dedicated thread into a bounded 64 KiB tail;
- every request has a watchdog deadline on the monotonic `.awake` clock, and
  `--budget-ms` shrinks those deadlines to the remaining overall budget;
- timeouts kill the whole tree (POSIX process group, Windows Job Object with
  `KILL_ON_JOB_CLOSE`), then wait and include the stderr tail in diagnostics;
- the watchdog holds an immutable kill snapshot (pid / Job handle), never the
  mutable `Child`; snapshot handles are closed only after the watchdog joins;
- Windows requires a Job Object: if the host denies it, creation fails with
  `JobObjectUnavailable` instead of silently degrading to single-process kill;
- a child that exits before a response is reported as a process failure, never
  as a pass;
- a response whose `id` does not match the request is a harness failure, never a
  pass;
- malformed JSON from a driver is a harness failure;
- test drivers write 256 KiB to stderr, sleep forever, spawn a grandchild, and
  return non-JSON; the suite covers each path.

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | pass |
| 1 | behavioral mismatch / gate failure |
| 2 | usage or config error |
| 3 | process, EOF, or timeout |
| 4 | harness or internal error |

## Current limits

- `coverage` is zero; the MCP `record` tool is responsible for coverage.
- `stale` is always false; the runner has no source-hash input yet.
- `diff` compares one pass, not a fuzz campaign.
- Float comparison uses IEEE-754 bits by default; a tolerance policy is not
  wired in yet.
