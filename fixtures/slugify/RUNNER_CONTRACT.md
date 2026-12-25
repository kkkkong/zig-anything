# Runner contract: `runner.zig` / `diff.zig` / `bench.zig` / `record.zig`

This is the exact contract for the Zig 0.17.1 process runner for the
`fixtures/slugify` loop. It is based on the code that currently passes:

- `fixtures/slugify/python/driver.py`
- `fixtures/slugify/zig/src/port.zig`
- `fixtures/slugify/diff.py`
- `schemas/diff.result.schema.json`
- `schemas/record.result.schema.json`

The runner has two consumers: a standalone Zig CLI under
`fixtures/slugify/runner/` and the MCP `diff`/`bench` tools, both built on the
shared `src/runner/` core. The core must not depend on Python or Node.

---

## 1. Protocol

### 1.1 Framing

- UTF-8, one JSON object per line, `\n` delimiter.
- No BOM. Strip a trailing `\r` before parsing.
- Empty/whitespace-only lines are ignored by the driver.
- stdout is protocol-only; diagnostics go to stderr.
- The driver flushes after every response.
- Requests and responses are sequential: one request → one response with the
  same `id`. A pipelined runner must still associate responses by `id`.
- Recommended maximum line: 1 MiB; the fixture port uses a 1 MiB stdin buffer.

### 1.2 Request

```json
{"id":1,"fn":"slugify","args":[{"t":"string","v":"Hello, World!"}]}
```

| Field | Type | Required | Meaning |
|---|---|---:|---|
| `id` | JSON number | yes for fixture | Echoed in the response. |
| `fn` | string | yes | `"slugify"` or `"ping"`. |
| `args` | array of tagged values | yes | `slugify` takes exactly one string. |

### 1.3 Success response

```json
{"id":1,"ok":{"t":"string","v":"hello-world"}}
```

### 1.4 Error response

```json
{
  "id":16,
  "err":{
    "t":"error",
    "name":"TypeError",
    "message":"slugify expects str",
    "code":null,
    "fields":{}
  }
}
```

Error fields:

| Field | Type | Meaning |
|---|---|---|
| `t` | string | Always `"error"`. |
| `name` | string | Host exception/error type (`TypeError`, `ValueError`, ...). |
| `message` | string | Exact message; compared byte-for-byte. |
| `code` | null or tagged value | Semantic code if the host has one. |
| `fields` | object of tagged values | Extra metadata (`errno`, path, ...). |

### 1.5 `ping`

For benchmark isolation, both drivers support:

```json
{"id":-1,"fn":"ping"}
{"id":-1,"ok":{"t":"string","v":"pong"}}
```

`ping` does no slugify work and is the baseline for pipe/IPC overhead.

### 1.6 Tagged values

The runner must at least understand the fixture subset:

| Tag | JSON |
|---|---|
| string | `{"t":"string","v":"..."}` |
| int | `{"t":"int","v":"42"}` (decimal string) |
| bool | `{"t":"bool","v":true}` |
| null | `{"t":"null"}` |
| error | `{"t":"error","name":"...","message":"...","code":null,"fields":{}}` |
| opaque | `{"t":"opaque","type":"...","b64":"..."}` |

The fixture currently produces only `string` success values and `error` failures.
The full tagged-value design is in `schemas/case.schema.json`.

### 1.7 Fixture error contract

These are observable and must match exactly:

| Input | Error |
|---|---|
| `42` (non-string) | `TypeError: slugify expects str` |
| `fn:"nope"` | `ValueError: unsupported function: nope` |
| missing `fn` | `ValueError: unsupported function: None` |
| missing/empty `args` | `TypeError: slugify() missing 1 required positional argument: 'value'` |

The last two are Python's own wording; the Zig port mirrors them deliberately.
If Python's wording changes, re-record the cases; do not "fix" the Zig side to a
different message.

### 1.8 Fixture behavior

`slugify` is ASCII-only by design:

1. Drop non-ASCII characters.
2. Lowercase ASCII.
3. Keep `a-z0-9`.
4. Collapse other ASCII runs to one `-`.
5. Strip leading/trailing `-`.

The important trap is `"aé😀b" → "ab"`, not `"a-b"`: non-ASCII is dropped, not
treated as a separator. Cases are in `fixtures/slugify/cases/cases.jsonl` (21
cases, including three error cases and a `ping`).

---

## 2. Zig 0.17.1 API surface used by the project

Do not use pre-0.17 `std.io`, `std.fs.File`, `std.ChildProcess`, or
`std.time.Timer` patterns. The current code uses:

### 2.1 `main` and `std.Io`

```zig
pub fn main(init: std.process.Init) !void {
    const io = init.io;          // std.Io
    const gpa = init.gpa;        // general-purpose allocator
    const arena = init.arena;    // process-lifetime arena
}
```

For tests:

```zig
var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
defer threaded.deinit();
const io = threaded.io();
```

### 2.2 Allocators

- `std.mem.Allocator` is passed explicitly.
- `std.array_list.Managed(T)` is the owning list type used in 0.17.1
  (`std.json.Value.array` is this type).
- `std.heap.ArenaAllocator` is used per request/line.
- Tests use `std.testing.allocator`; leak tests fail on a missing or wrong-length
  free.

Fixture port function:

```zig
pub const SlugifyError = error{OutOfMemory};

/// Caller owns the returned slice and must free it with the same allocator.
pub fn slugify(allocator: std.mem.Allocator, input: []const u8) SlugifyError![]u8;
```

Port line loop:

```zig
var arena_state = std.heap.ArenaAllocator.init(init.gpa);
defer arena_state.deinit();
const arena = arena_state.allocator();
```

### 2.3 stdio

```zig
var stdin_reader = std.Io.File.stdin().reader(io, stdin_buffer);
const maybe_line = try stdin_reader.interface.takeDelimiter('\n');

var stdout_writer = std.Io.File.stdout().writer(io, stdout_buffer);
try stdout_writer.interface.writeAll(line);
try stdout_writer.flush();
```

- `takeDelimiter` returns `?[]u8`; `null` is EOF. It excludes `\n`.
- `File.Reader.interface` is `*std.Io.Reader`; `File.Writer.interface` is
  `*std.Io.Writer`.
- `std.mem.trimEnd(u8, line, "\r")` — use `trimEnd`, not `trimRight`.
- `std.mem.trimStart` — not `trimLeft`.

### 2.4 Spawning a child

```zig
var child = try std.process.spawn(io, .{
    .argv = &.{ "python", "fixtures/slugify/python/driver.py" },
    .stdin = .pipe,
    .stdout = .pipe,
    .stderr = .pipe,
    .create_no_window = true,
});
defer child.kill(io); // idempotent after wait

const term = try child.wait(io);
```

- `child.stdin`, `child.stdout`, `child.stderr` are `?std.Io.File` after spawn.
- `child.kill(io)` is idempotent after `wait`.
- `std.process.SpawnOptions` supports `cwd`, `environ_map`, `pgid` (POSIX),
  `create_no_window` (Windows), and stdio modes.
- There is no built-in per-request timeout on `spawn`; use a watchdog (below).
- `std.process.run` is for non-interactive capture only; it is not suitable for
  the JSONL loop.

### 2.5 JSON

```zig
const value = try std.json.parseFromSliceLeaky(
    std.json.Value,
    arena,
    line,
    .{ .allocate = .alloc_always },
);

try std.json.Stringify.value(value, .{}, &writer.interface);
```

`std.json.Value` variants:

```zig
.null, .bool, .integer, .float, .number_string, .string, .array, .object
```

`Value.object` is `std.json.ObjectMap` (`std.array_hash_map.String(Value)`) and
preserves insertion order. `Value.array` is `std.array_list.Managed(Value)`.

### 2.6 Time

`std.time.Timer` is not the 0.17.1 API. Use the `std.Io` clock:

```zig
const start = std.Io.Timestamp.now(io, .awake);
// ...
const end = std.Io.Timestamp.now(io, .awake);
const elapsed_ns: i96 = start.durationTo(end).toNanoseconds();
```

`std.Io.Clock.awake` is monotonic. Use it for cold start, IPC, and per-case
timings. Convert `i96` to `f64`/`u64` only at the reporting boundary.

### 2.7 Hashing the port

For `diff.result.schema.json`'s `port_hash`:

```zig
var hasher = std.crypto.hash.sha2.Sha256.init(.{});
hasher.update(bytes);
var digest: [32]u8 = undefined;
hasher.final(&digest);
// hex encode and prefix with "sha256:".
```

Hash the built port binary, not the source tree, so the evidence matches the
artifact that was actually run.

---

## 3. Supervising the two processes

### 3.1 Deadlock rule

Never do all three sequentially without draining:

- write child stdin,
- read child stdout,
- read child stderr.

If the child writes enough stderr to fill the OS pipe buffer while the parent is
blocked writing stdin or reading stdout, both sides can deadlock.

Minimum safe design:

1. Spawn both children with `.stdin=.pipe`, `.stdout=.pipe`, `.stderr=.pipe`.
2. Start one stderr-drain thread per child. It reads until EOF and stores a
   bounded tail (e.g. last 64 KiB) in a mutex-protected buffer.
3. The main thread writes one request and reads one stdout line per case.
4. Do not pipeline multiple requests until stdout and stderr are both being
   drained continuously.
5. Set a global deadline. A watchdog thread (or a poller) calls `child.kill(io)`
   when it expires.
6. After `wait`, join the drain threads and include the stderr tail in errors.

A simple bounded tail is enough for diagnostics; never let stderr grow without
limit.

### 3.2 Timeout and process tree

- Per request: deadline starts before writing the request, ends after reading
  the matching response.
- Global: `--timeout-ms` per case and a separate overall budget.
- On timeout: kill the child, then kill its descendants.
  - POSIX: put the child in its own process group (`pgid`/`setpgid`) and
    `kill(-pgid, SIGKILL)`.
  - Windows: create a Job Object with
    `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, assign the child, close the job after
    wait. `Child.id` is a process HANDLE on Windows.
- Always prefer process-tree kill over a single `TerminateProcess`; the Python
  driver may spawn children in future fixtures.

### 3.3 Crash and EOF

- If stdout reaches EOF before a response, mark the case `driver_exit` with the
  child's `Term` and stderr tail.
- If stderr contains a panic/traceback, include a bounded tail in the mismatch
  context, not the full stream.
- Treat a malformed JSON line from the driver as a harness failure, not a
  behavioral mismatch.

---

## 4. Canonical comparison and mismatch grouping

### 4.1 What is compared

- `ok` or `err` payload, including nested values and error fields.
- **Not** the `id` (transport only).
- Prefer structural comparison over raw bytes:
  - Object key order is irrelevant.
  - Whitespace is irrelevant.
  - Array order is relevant.
  - Strings are compared exactly (UTF-8 bytes/code points; no normalization).
  - Integers compare numerically; fixture uses decimal strings.
  - Floats: compare bits by default for the fixture, or document a tolerance.
  - `null` is distinct from missing; the fixture protocol always emits `null`
    explicitly for `code`.

### 4.2 Canonicalization approach

Option A (simple, recommended for the runner):

- Parse both lines into `std.json.Value`.
- Recursively compare with a path stack.
- For objects, compare key sets and then each value by key; do not sort storage.
- For arrays, compare length and each index.
- Emit the first mismatch path, e.g. `$.ok.v`, `$.err.name`, `$.err.fields.errno`.

Option B (hash/grouping):

- Emit a canonical byte representation with object keys sorted by UTF-8 bytes.
- Hash it for a stable signature.
- Keep the first mismatching path for diagnostics.

Either way, `mismatch.signature` must be stable across runs:

```
kind=value|path=$.ok.v|expected=string|actual=string
kind=error_name|path=$.err.name|expected=TypeError|actual=ValueError
```

Group by signature and report `count`, `first_case`, `context`, and `repro`.

### 4.3 Two diff modes

The runner must support both modes; they answer different questions:

| Mode | Inputs | Runs | Used by |
|---|---|---|---|
| `live` | request cases | original + port | fixture development, `fuzz`, re-record checks |
| `recorded` | cases with `expect` | port only | MCP `diff` / `gate` after `record` |

The current `fixtures/slugify/cases/cases.jsonl` is **live mode**: it contains
requests (`id`/`fn`/`args`) but no expected results. `record` will materialize the
original's output into the `expect` field from `schemas/case.schema.json`. A
recorded diff must not call the original at all; that is what makes the gate
meaningful and prevents hidden fallback.

### 4.4 Output

The runner's diff data should validate against
`schemas/diff.result.schema.json`:

```json
{
  "unit": "slugify",
  "total": 21,
  "passed": 21,
  "failed": 0,
  "skipped": 0,
  "mismatches": [],
  "coverage": { "lines": 0, "branches": 0 },
  "port_hash": "sha256:...",
  "stale": false
}
```

`coverage` is zero for the runner; the MCP `record` tool fills it. `stale` is
false unless the original source hash changed (runner-level input).

---

## 5. Benchmark design

Report three separate numbers. Do not collapse them into one "speedup".

### 5.1 Cold start

```
spawn → send ping → receive pong
```

- Includes OS process creation, interpreter startup (Python), and the first
  line roundtrip.
- Report for original and port separately.
- Python's interpreter startup dominates; this is not a Zig-vs-Python language
  benchmark.

### 5.2 IPC roundtrip

After a warmup:

- send `{"fn":"ping"}` N times,
- record roundtrip ns,
- report median (p50), p95, and optionally p99.
- This is the baseline to subtract from per-case time.

### 5.3 Per-case execution

- Warmup one full pass.
- Run `rounds` measured passes over all cases.
- Record each case's roundtrip ns.
- Report p50/p95 for original and port.
- Estimated pure execution:

```
pure ≈ per_case_median - ipc_median
```

Only subtract if both use the same protocol and the same host. Report the raw
numbers too; subtraction is an estimate.

### 5.4 Throughput

- Cases per second for each side.
- Report total elapsed and sample count.
- If both sides run sequentially in one process, the comparison is fair for the
  fixture but not a multi-core benchmark.

### 5.5 Output

```json
{
  "unit": "slugify",
  "original": {
    "cold_start_ms": 48.2,
    "ipc_us": { "p50": 42, "p95": 71 },
    "per_case_us": { "p50": 55, "p95": 90 },
    "throughput": 18000
  },
  "port": {
    "cold_start_ms": 3.1,
    "ipc_us": { "p50": 18, "p95": 30 },
    "per_case_us": { "p50": 25, "p95": 41 },
    "throughput": 40000
  },
  "verdict": "ship"
}
```

Numbers above are illustrative, not claims.

---

## 6. Proposed runner CLI

Avoid shell strings; use argv arrays. Two acceptable shapes:

### 6.1 Flags

```bash
slugify-runner diff \
  --original-exec python \
  --original-arg fixtures/slugify/python/driver.py \
  --port-exec fixtures/slugify/zig/zig-out/bin/slugify-port \
  --cases fixtures/slugify/cases/cases.jsonl \
  --timeout-ms 30000 \
  --json
```

`--original-arg` and `--port-arg` can repeat. `--json` prints the diff data;
without it, print a human summary.

### 6.2 Config file

```json
{
  "unit": "slugify",
  "protocol": "slugify-jsonl-v1",
  "original": { "argv": ["python", "fixtures/slugify/python/driver.py"] },
  "port": { "argv": ["fixtures/slugify/zig/zig-out/bin/slugify-port.exe"] },
  "cases": "fixtures/slugify/cases/cases.jsonl",
  "timeout_ms": 30000,
  "rounds": 5,
  "warmup": 1
}
```

### 6.3 Subcommands

| Command | Purpose |
|---|---|
| `diff` | replay cases, compare, output diff data |
| `bench` | cold start, ping, per-case, throughput |
| `check` | diff + bench + optional threshold (`--max-mismatch 0`) |

Exit codes: `0` pass, `1` mismatch/gate failure, `2` usage/config, `3`
process/timeout, `4` internal error.

---

## 7. Required tests

1. **Happy path:** 21 fixture cases match.
2. **Whitespace/key order:** same object with different key order/whitespace
   compares equal.
3. **Value mismatch:** change one character, assert path `$.ok.v` and signature.
4. **Error name/message:** TypeError vs ValueError produces a grouped mismatch.
5. **Missing response:** driver exits before response → `driver_exit`, not pass.
6. **Malformed response:** non-JSON line → harness error.
7. **Stderr flood:** driver writes > pipe buffer to stderr; runner still completes.
8. **Timeout:** sleeping driver is killed; runner exits 3.
9. **Process tree:** child spawns a grandchild; timeout kills both.
10. **No leak:** `std.testing.allocator` reports zero leaks in unit tests.
11. **Bench math:** warmup excluded; p50/p95 monotonic; zero-case/zero-round
    input is a usage error.
12. **Cross-platform:** Windows and Linux (at least build Linux; run in CI).

---

## 8. Reference implementation

The Python reference is `fixtures/slugify/diff.py`. Its current behavior:

- spawn both drivers,
- one warmup round,
- `--rounds` measured rounds,
- exact canonical comparison after `json.dumps(..., sort_keys=True)`,
- exits 1 on mismatch,
- prints cases/sec and per-case time (smoke only).

The Zig runner replaces the Python script for production; `diff.py` remains an
independent oracle.

## 8.1 Record output and stale detection

`record` replays the primary request cases against the original and writes
`schemas/case.schema.json` envelopes: `v: 1`, a canonical-input `sha256:` id,
`unit`, `fn`, `args`, `expect`, and `meta` (`lang`, `runtime`, `source_hash`,
`provenance`). The id hashes canonical JSON of `{unit, fn, args, this, setup}`;
the expected outcome is excluded.

The write is atomic: bytes go to `<output>.tmp` in the same directory, then
rename over the target. A failed write leaves the previous file untouched and
does not leave a partial target.

Protocol cases that omit `fn` store a placeholder plus
`meta.tags: ["missing-fn"]`; replay omits `fn` from the wire request. The same
applies to omitted `args`: `args: []` plus `meta.tags: ["missing-args"]`, with
replay omitting `args`.

`meta.source_hash` hashes the original source bundle (driver plus local modules,
in a stable path order). Recorded diff hashes the current bundle and returns
`ZA_E_STALE` on mismatch. A recorded case without `meta.source_hash` is
rejected. If all source files are absent (recorded-only workspace), the check is
skipped so the port can still be replayed; a partially present bundle is
`ZA_E_STALE`. Auto mode performs the same check when the cases carry recorded
metadata. MCP `gate` runs this recorded path with the original disabled and
returns `ZA_E_GATE` on mismatches above `max_mismatch`. It also validates and
replays the optional `cases.fuzz.jsonl` artifact; gate never generates fuzz.

---

## 9. Shared core and fixture layout

The reusable core lives at the repository root so the MCP server and the fixture
use one implementation:

```
src/runner/
  mod.zig           # public aggregate
  runner.zig        # spawn, pipes, stderr drain, watchdog, line protocol
  canonical.zig     # Value comparison/canonicalization
  diff.zig          # mismatch grouping/output + Result ownership
  bench.zig         # cold start, ping, p50/p95, throughput
  record.zig        # replay original -> recorded cases with expect
  hash.zig          # port binary hash

fixtures/slugify/runner/
  build.zig         # imports `runner_core` (src/runner/mod.zig)
  build.zig.zon
  src/main.zig      # thin fixture CLI only
  src/integration_test.zig
  test/driver.zig
```

Build with `zig build test` and `zig build -Doptimize=ReleaseSafe`; root
`zig build fixture-test` runs Python, fixture, shared-core, live diff, fuzz,
record -> recorded diff, gate (static checks + build/test matrix + timeout), and
MCP `tools/call record`/`diff`/`bench` checks. The explicit hanging-build/
tree-kill E2E is opt-in with `zig build fixture-test -Dallow-hang-test=true`
(or `ZA_ALLOW_HANG_TEST=1` for a direct Node smoke). MCP tools import
`src/runner/mod.zig`, not the fixture CLI.
