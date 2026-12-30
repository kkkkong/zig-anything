# Scaffold status (v0.1)

This is the first working slice of `zig-anything`, built with **Zig 0.17.1**.
It proves the MCP transport, `doctor`, version-pinned `zig_api`, and the first
Python → Zig behavioral fixture with a supervised standalone runner. See
[`threat-model.md`](threat-model.md) for the implemented security posture,
non-guarantees, and residual risks.

## What works

- `zig build` produces one native binary (`zig-out/bin/zig-anything.exe` on
  Windows).
- `zig build test` runs unit tests for JSON helpers, doctor, the tool registry,
  API declaration parsing, JSON-RPC framing, lifecycle, errors, and envelopes.
- `zig build protocol-test` spawns the real binary over stdio and checks:
  - `initialize` negotiation and `serverInfo`;
  - `notifications/initialized`;
  - `tools/list` with `doctor` and `zig_api` schemas;
  - a `doctor` tool call with a structured envelope;
  - a `zig_api` call for `std.heap.ArenaAllocator` (or a clean
    `ZA_E_NOT_FOUND` when Zig is absent);
  - an unknown method returning JSON-RPC `-32601`;
  - malformed input, invalid UTF-8, deep nesting, and oversized lines returning
    the bounded transport error without terminating or desynchronizing the
    stream;
  - graceful exit.
- `zig build security-test` runs end-to-end security hardening probes from
  `tests/security_tests.py` (Python 3 stdlib only; opt-in like the other extra
  steps). `tests/security_tests.py` is Fixture-owned; the step invokes it with
  `--binary <artifact>` and forwards `PYTHON`/`ZIG_EXE` when set.
- `zig build cli-test` runs `tests/cli_smoke.mjs <artifact>` (Node stdlib only;
  opt-in like the other extra steps). It checks the `analyze`/`profile`/
  `report`/`map`/`rules` CLI subcommands, JSON envelopes and MCP data parity,
  exit codes 0/1/2, help and argv errors, usage-error control-character
  escaping, and legacy `version`/`doctor`/`zig-api` output.
- `zig build protocol-fuzz` runs deterministic MCP transport fuzz probes from
  `tests/protocol_fuzz.py` (Python 3 stdlib only): malformed/truncated JSON,
  invalid UTF-8, NUL bytes, embedded newlines/CRLF, huge values, duplicate
  keys, trailing garbage, wrong top-level types, request validation, id edge
  cases, notifications, deep nesting, and oversized lines with follow-up ping
  checks. It requires Python.
- The committed Wave 12 mutation suite (`tests/mutation_suite.py` and
  `tests/mutations/manifest.json`) injects 30 port bugs: 22 behavioral and 8
  cheat mutants. Its committed `tests/mutations/last_run.json` records a clean
  run with 30/30 killed (behavioral 22/22, cheat 8/8) and 3/3 baseline gate
  PASS; see `tests/mutations/README.md`.
- CLI:
  - `zig-anything mcp`
  - `zig-anything doctor [--root PATH] [--deep]`
  - `zig-anything zig-api --symbol NAME | --query TEXT [--kind KIND] [--limit N]`
  - `zig-anything analyze --root PATH [options]`
  - `zig-anything profile --root PATH --command ARG [--command ARG]... [--command=ARG]... [options]`
  - `zig-anything report --root PATH --unit UNIT [options]`
  - `zig-anything map [--root PATH] [--write] [--check]`
  - `zig-anything rules --root PATH [--add TEXT]...`
  - `zig-anything version`; `zig-anything help`/`--help`;
    `analyze`/`profile`/`report`/`map`/`rules --help` (legacy
    `doctor`/`zig-api`/`mcp`/`version`/`help` keep their existing behavior)
- Wave 15 CLI parity plus Wave 16 `profile`: `analyze`, `profile`, `report`,
  `map`, and `rules` CLI subcommands call the same tool functions and `Context`
  as MCP and print one pretty JSON envelope matching MCP `structuredContent`
  (success exit 0; tool failure exit 1 with a redacted error envelope;
  argv/usage error exit 2 with a secret-redacted, control-escaped stderr line
  and empty stdout). Value-taking flags reject a following token starting with
  `--` as a missing value (exit 2, no side effects); prefix literal values that
  begin with `--` with `./` for other flags; `--flag=value` is rejected as an
  unknown flag except `profile --command=ARG`, which appends `ARG` verbatim
  (including values starting with `--` or empty strings; repeatable). Control
  bytes (`<0x20`, `0x7f`) are escaped as `\n`/`\r`/`\t`/`\xNN`.
  `doctor`/`zig-api` keep data-only JSON output; `mcp` remains unchanged.
  Flags and examples are in [`tools.md`](tools.md#19-cli-parity).
- `doctor` reports the pinned Zig version, executable, `std_dir`, platform,
  workspace existence/trust, sandbox tier, protocol, and tool count.
- `zig_api` searches the installed Zig 0.17.1 stdlib for exact declarations,
  returns the signature, doc summary, path, and line, and computes a
  `bundle_hash` over the indexed declarations. It never uses the network and
  refuses a non-0.17.1 toolchain.
- `schemas/analyze.result.schema.json`, `record.result.schema.json`,
  `diff.result.schema.json`, `profile.result.schema.json`,
  `report.result.schema.json`, `map.result.schema.json`, and
  `rules.result.schema.json` define the structured data contracts.
- `report`, `map`, and `rules` are callable over MCP and as CLI subcommands. `report` renders
  deterministic `REPORT.md`/`card.svg`/optional `EVIDENCE.json` from existing
  recorded cases and validated gate evidence (no build/replay/bench rerun;
  missing/malformed hashes or invalid evidence downgrade to `L0` and mark the
  report stale; only whitelisted gate fields are embedded and Markdown cells are
  escaped). `map` reports whole-port status over the registry with opt-in
  `zig/PORT_MAP.md` write (backup `PORT_MAP.md.bak`) and `ZA_E_STALE` drift
  check. `rules` reads/appends `zig/RULES.md` bullets atomically with
  hash-set duplicate skipping, CR/LF rejection, 256-entry/4 MiB caps, and a
  `RULES.md.bak` backup. All three use the shared realpath path jail for inputs
  and outputs; escaping symlinks/junctions return `ZA_E_USAGE`.
- Expanded `record` supports `count`, seeded generated inputs, typed JSONL
  `inputs`, `dry_run`, two-pass instability quarantine, honest Python-trace
  line/function coverage (branch lines are a hit proxy), and atomic sidecars
  `recorded-from.json`, `noise.json`, `index.json`, `quarantine.jsonl`. Legacy
  calls (no new options) keep identical output bytes and create no sidecars.
  Inputs are strictly validated against `case.schema.json` with depth/node
  limits; identity normalization matches the runner; generator exhaustion
  returns `ZA_E_USAGE`; existing cases/sidecars are backed up to `.bak`; results
  and errors use relative paths with absolute root/interpreter redaction.
- `analyze` is callable over MCP and as the `analyze` CLI subcommand as a read-only static scanner. It maps Python
  units/exports/tests/risks, computes `readiness`/`priority`/`wave`, picks
  `start_here`, and validates against `schemas/analyze.result.schema.json`.
  It never executes repository code or writes files. Non-Python languages and
  empty roots return `units: []` with a warning; `whole_app` is accepted with a
  warning; unit `bridge` is `jsonl-subprocess` until a ctypes bridge exists.
- `profile` is implemented over MCP and as the `profile` CLI subcommand for
  Python `cProfile` only. It runs a workload (argv, no shell; script inside the
  canonical root, `-m module`, or `-c code`) in a supervised child process with
  `cwd = root`, timeout/process-tree kill and 1 MiB output caps, reads cProfile
  stats from a unique temp directory outside the repository, and removes that
  temp directory on success/failure/timeout. The stdlib-only helper is written
  into that temp directory and run as a script (not `python -c`), so repo-root
  files cannot shadow its imports; before the workload it removes the helper
  directory from `sys.path` and resets `sys.path`/`sys.argv` for normal script
  (script directory first), `-m` (root/cwd first), or `-c` (`""` first,
  `sys.argv[0] = "-c"`) semantics. Data follows
  `schemas/profile.result.schema.json`: sorted `hot` rows (top 100, ms rounded
  to 3 decimals), repo-relative/placeholder files, portable flags (excluding
  tests, vendor/venv/cache paths, synthetic `<...>` frames, and the workload
  script; non-portable for stdlib/builtin frames), `signals: []`, and `pick`
  (`null` or the highest-ranked outermost portable repo function with
  calls/inclusive-share `why` and `batch:null`). `command[0]` must be a strict
  Python basename (`python`, `python3`, `python3.11`, optional `.exe`;
  `python3evil`/`python-config` are rejected with `ZA_E_USAGE`). On POSIX the
  temp directory is created `0700` and the helper writes stats JSON `0600`
  (Windows uses the per-user temp ACL); the temp directory and helper are
  removed on every path. `allow_network: true` and unsupported
  languages/command forms return `ZA_E_USAGE`; the tool executes repository
  code with the server user's inherited environment/network (no sandbox).
  Failure messages, hints, and the last 4096 stderr bytes are path- and
  secret-redacted (root -> `<root>`, absolute `command[0]` interpreter ->
  `<interpreter>`, temp dir/
  stats/helper -> `<profile-temp>` placeholders); missing-root/missing-script
  validation errors do not echo raw absolute paths. CLI workload argv items
  starting with `--` are passed with `--command=ARG` (for example
  `--command=--vendor`).
- `fixtures/slugify/` contains the first behavioral fixture: Python original,
  Zig subprocess port, shared tagged cases, leak-checking Zig tests, wrong-type
  error mapping, and a Python reference diff harness.
- `fixtures/slugify/runner/` is a standalone supervised Zig runner:
  `diff`/`bench`/`check`, live/recorded modes, stderr drain, watchdog deadlines,
  process-tree kill (POSIX group / Windows Job Object), response-id validation,
  canonical mismatch grouping, and schema-valid `diff --json`. Its 57 tests
  (28 fixture + 29 shared-core) pass in Debug and ReleaseSafe; the full fixture
  diff is 21/21. MCP `gate` validates recorded cases, requires source hashes,
  runs the supervised Debug/ReleaseSafe build-test matrix, and re-runs
  recorded-only replay. Root `zig build fixture-test` runs Python, fixture,
  core, live diff, seeded string/int/bool fuzz, record -> recorded diff,
  case-schema validation, stale detection, gate pass/stale/mismatch, gate build
  matrix/timeout, gate fuzz consume, gate evidence schema validation, MCP
  `diff`, and MCP `bench` (unverified and `verify:true`) checks without slowing
  `zig build test`. The explicit
  hanging-build/process-tree E2E is opt-in with
  `zig build fixture-test -Dallow-hang-test=true` (or
  `ZA_ALLOW_HANG_TEST=1` when running the Node smoke directly); on Windows,
  exclude `%LOCALAPPDATA%\zig\o` from Defender if the Zig build runner is
  falsely quarantined (see the README).

## Build and run

```powershell
# With Zig 0.17.1 on PATH:
zig build -Doptimize=ReleaseSafe
zig build test
zig build protocol-test
zig build protocol-fuzz
zig build security-test
zig build cli-test
zig build fixture-test

.\zig-out\bin\zig-anything.exe version
.\zig-out\bin\zig-anything.exe doctor
.\zig-out\bin\zig-anything.exe zig-api --symbol std.heap.ArenaAllocator
.\zig-out\bin\zig-anything.exe analyze --root fixtures/slugify --lang python
.\zig-out\bin\zig-anything.exe profile --root . --command python --command bench.py
.\zig-out\bin\zig-anything.exe profile --root . --command python --command tool.py --command=--vendor
.\zig-out\bin\zig-anything.exe report --root . --unit slugify --out out/report
.\zig-out\bin\zig-anything.exe map --root . --check
.\zig-out\bin\zig-anything.exe rules --root . --add "Keep error codes stable"
.\zig-out\bin\zig-anything.exe mcp
```

If Zig is not on `PATH`, point the server at it:

```powershell
$env:ZIG_EXE = "C:\path\to\zig-0.17.1\zig.exe"
```

Register the stdio server with an agent:

```json
{
  "mcp": {
    "servers": {
      "zig-anything": {
        "type": "local",
        "command": ["zig-anything", "mcp"]
      }
    }
  }
}
```

## Implementation notes

- **Zig 0.17 APIs only.** The server uses `std.process.Init`, `std.Io`,
  `std.json`, `std.Io.File.Reader/Writer`, and `std.process.run`. No pre-0.17
  `std.io`/`std.fs.File` code is used.
- **Memory.** Each JSON-RPC request gets an arena; parsed values and response
  values are allocated there and freed when the response is written. The
  `zig_api` bundle hash is copied into that arena before it is referenced,
  because the index itself is returned by value. This is the scratch-vs-result
  rule from `docs/agent-guardrails.md` applied to the server itself.
- **JSON-RPC.** Newline-delimited, stdout-only protocol, errors on stderr.
  Input lines are capped at 4 MiB excluding the terminator. An oversized line is
  discarded through the newline, answered once with JSON-RPC `-32600`
  `"Request too large"` (`id:null`, no `data`), and never terminates or
  desynchronizes the server. JSON container nesting is capped at 128 levels and
  checked with an iterative `std.json.Scanner` before value parsing; deeper
  JSON returns `-32700` `"Parse error"`. Malformed/truncated JSON, invalid
  UTF-8, NUL bytes, and trailing garbage return `-32700` with `id:null` and the
  server continues. Requests before `initialize` are rejected except `ping`.
  Notifications get no response. Tool failures are MCP `isError: true` results
  with a `structuredContent` error envelope, not JSON-RPC protocol errors.
- **`zig env` is ZON in 0.17.1.** The server parses only `.zig_exe`, `.std_dir`,
  `.lib_dir`, unescapes ZON string escapes, and does not depend on a ZON parser.
- **`zig_api` index.** It walks `std_dir`, reads `.zig` files, indexes top-level
  `pub const`/`pub fn`/`pub var` and file-root `const X = @This();` declarations,
  collects `///`/`//!` doc lines, and hashes the declarations. It is a real
  installed-stdlib index, not a model-generated API list. The MCP server caches
  the index in a dedicated arena; the first query scans 563 files (~3–4 s on this
  Windows machine), later queries are ~1 ms. The CLI scans once per invocation.
- **Scaffold sandbox.** `doctor` reports `sandbox.tier = "off"` and trust is
  false. MCP `record`/`diff`/`bench`/`fuzz`/`gate`/`profile` execute the
  fixture's Python original, Zig port, or workload without a sandbox, network
  policy, environment scrubbing, or CPU/memory limits, so only point them at a
  trusted workspace
  (ideally a disposable container/VM without credentials). Drivers run as
  argv-only child processes with timeouts, output caps, and process-tree kill;
  they are not isolated. `record` writes the generated recorded-cases file and
  `gate` writes `evidence/gate.json`; no source-writing tool is exposed. This
  is honest rather than pretending a sandbox exists.
- **Error secret redaction (Wave 14).** `src/secret_redact.zig` is a shared,
  byte-oriented, O(input), idempotent redactor for common token formats:
  `AKIA...` (`[REDACTED:aws_access_key_id]`), GitHub
  `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`/`github_pat_` (`[REDACTED:github_token]`),
  `sk-...` (`[REDACTED:api_key]`), Slack `xox[baprs]-...`
  (`[REDACTED:slack_token]`), `eyJ...` JWTs (trailing sentence periods are
  punctuation; `[REDACTED:jwt]`), PEM private keys through matching `END` or
  EOF, including PEM blocks immediately after a credential assignment or
  `Bearer ` (`[REDACTED:private_key]`), `Bearer ` tokens keeping the prefix
  (`[REDACTED:bearer_token]`), and credential assignments such as
  `password=...`, env-style keys (`DB_PASSWORD`, `MY_API_KEY`,
  `AWS_SECRET_ACCESS_KEY`, and `_`/`-` suffix variants), keeping
  key/separator/quotes; quoted values honor backslash-escaped quotes before
  redaction (`[REDACTED:credential]`). Hex strings and filename-like
  values under sensitive keys are redacted conservatively; only short
  unquoted values, boolean/null, `ZA_E_*`, bare/prefixed `sha256` values, and
  existing placeholders are exempt. Runner failure `message` and `stderr_tail`
  are redacted in `runner_failure.buildOutcome`; MCP tool failure `message`,
  `hint`, and text content are redacted before serialization; gate failure
  evidence (`evidence/gate.json`: message gets path/ANSI/volatile sanitization
  then secret redaction, hint gets root-path sanitization then secret
  redaction, check detail text gets secret redaction only; report bundles
  inherit it) is sanitized/redacted before writing; CLI `doctor`/`zig-api`
  failures are redacted before printing. `record` still applies
  workspace/interpreter path redaction first. Error codes, envelope shape, and
  successful tool data are unchanged. Case inputs/outputs, successful gate
  evidence fields, and general generated/log files are not scanned; the
  standalone fixture runner under `fixtures/slugify/runner` has its own
  diagnostics outside this scope. Exact patterns and limits are documented in
  [`tools.md`](tools.md#18-secret-redaction-in-runner-and-tool-errors) and
  [`threat-model.md`](threat-model.md#5-secret-redaction-implemented-in-wave-14).
- **CLI parity (Wave 15 + Wave 16 `profile`).** `src/cli.zig` parses separate
  `--flag value` tokens into the same JSON argument keys as MCP for `analyze`,
  `profile`, `report`, `map`, and `rules`, and builds success/failure envelopes
  matching MCP `structuredContent`. `src/main.zig` runs the registered tool
  definition with the shared request `Context`, streams pretty JSON with a
  64 KiB writer buffer (no truncation), writes argv/usage errors to stderr only
  with exit 2, and exits 1 after emitting a redacted tool failure envelope.
  `--unit-glob`, `--add`, and `profile --command` are the repeatables;
  `profile --command=ARG` additionally accepts an exact attached argv item
  (including values starting with `--` and empty strings). Duplicate
  single-value/bool flags, unknown flags, missing values (including a value
  token starting with `--` for separate-token flags), positional arguments,
  and malformed integers exit 2; range checks remain tool errors (exit 1
  `ZA_E_USAGE`). Usage-error messages are passed through `secret_redact` and
  control bytes (`<0x20`, `0x7f`) are escaped as `\n`/`\r`/`\t`/`\xNN` before
  writing stderr; literal values beginning with `--` for other flags are passed
  with a `./` prefix, and `--flag=value` is rejected except for
  `profile --command=ARG`. `--help` applies to
  `analyze`/`profile`/`report`/`map`/`rules`; legacy
  `doctor`/`zig-api`/`mcp`/`version`/`help` keep their existing behavior.
  `zig build cli-test` runs the fixture-owned `tests/cli_smoke.mjs` end-to-end
  checks.
- **Profile (Wave 16).** `src/profile_tool.zig` validates args strictly
  (unknown keys, `lang` auto/python, `timeout_ms` 1..3600000, `allow_network`
  rejected, command array bounds/NUL checks, strict Python executable basename
  `python`/`python<digits>[.<digits>][.exe]`), resolves the workload form
  (`script` via `path_jail.resolveInputFile`, `-m`, `-c`), creates a unique
  `za-profile-*` directory under the system temp directory (POSIX mode `0700`,
  umask-masked), writes the stdlib-only cProfile helper into it (`0600` POSIX)
  and runs that helper as a script, so repo-root files cannot shadow helper
  imports. Before the workload runs, the helper removes its temp directory from
  `sys.path` and resets `sys.path`/`sys.argv` to normal script (script
  directory first), `-m` (root/cwd first), or `-c` (`""` first,
  `sys.argv[0] = "-c"`) semantics, then profiles it with cProfile and writes
  stats JSON using mode `0600` on POSIX. The selected Python runs with `argv`
  only, `cwd = root`, supervised by `runner/command.zig` with timeout/output
  caps/process-tree kill. Zig parses the helper JSON into
  `schemas/profile.result.schema.json` and removes the temp directory in a
  `defer`. Helper/rows are size-capped (8 MiB stats, 20,000 rows), `hot` is
  capped at 100, and non-finite/negative times are sanitized to `0`. Missing
  root/script errors show `<root>` placeholders; every failure path redacts
  root/interpreter/temp/stats/helper paths and secrets in messages and hints,
  and includes at most the last 4096 bytes of redacted stderr.
- **Windows verified, Linux cross-compiles.** The scaffold was built and tested
  on Windows x86_64; `zig build -Dtarget=x86_64-linux-musl -Doptimize=ReleaseSafe`
  also succeeds. Runtime CI on Linux/macOS is the next step.

## Current limitations

- `doctor`, `zig_api`, `analyze`, `profile`, `record`, `lock`, `diff`, `bench`,
  `fuzz`, `gate`, `report`, `map`, and `rules` are implemented. The rest of the
  MCP catalog is specified in `docs/tools.md`, not built.
- `record` replays existing, supplied, and generated cases against the original
  and writes schema-compliant `cases.recorded.jsonl` entries (`v`, `id`, `unit`,
  `fn`, `args`, `expect`, `meta`). The id is the canonical input hash; `meta`
  carries the original source-bundle hash, provenance, and (for generated cases)
  the seed. Writes are temp-file + rename.
- Expanded `record` runs the original twice and quarantines unstable outcomes
  into `quarantine.jsonl` (visible as `unstable` noise, never recorded cases).
  Coverage comes from `python -m trace --count --coverdir=...`: lines and
  function definitions are real traced ratios, branches are a branch-line hit
  proxy, and unavailable trace data falls back to `0/0/0` with a warning. Sidecars
  (`recorded-from.json`, `noise.json`, `index.json`, `quarantine.jsonl`) are
  written only for expanded calls or non-zero quarantine. `test_command`,
  `pin_clock`, and `allow_network` remain unsupported and return `ZA_E_USAGE`.
  Case input/output secret scanning and redaction (`record` reports every
  redaction) and real branch coverage are still not implemented; Wave 14 adds
  pattern redaction to runner failure messages/stderr tails, MCP error
  envelopes, gate failure evidence, and CLI `doctor`/`zig-api` failures (see
  implementation notes below and [`threat-model.md`](threat-model.md)).
  The interpreter/runtime is recorded as a meta string, not hashed.
- Path jail: `src/path_jail.zig` canonicalizes roots with realpath, resolves
  inputs to regular files inside the root, resolves output ancestors, rejects
  escaping symlink/junction components and symlinked final files, and writes
  through opened directory handles. `record`, `map`, `rules`, `report`, and the
  unit resolver use it. Existing outputs are backed up atomically to
  `<target>.bak` before overwrite (`record` cases/sidecars, `map --write`,
  `rules --add`); `report` artifacts are regenerated without backup. `record`
  returns workspace-relative `data.cases` and redacts absolute workspace and
  interpreter paths from runner errors. `rules` caps `add` at 256 entries and
  output at 4 MiB, rejects CR/LF, and dedupes with a hash set. `report` validates
  gate evidence fields (including a `checks[].details` budget of 64 container
  levels and 10,000 JSON values), embeds only whitelisted fields, escapes
  Markdown table cells, and treats missing/malformed or mixed recorded source
  hashes as stale `L0`. Lexical input escapes are rejected before filesystem
  lookup, so outside paths return `ZA_E_USAGE` whether or not they exist.
  MCP annotations match docs §1.5: `record` destructive/non-idempotent, `map`
  non-read-only (opt-in write), `rules` non-read-only/destructive (opt-in add).
- MCP `diff`/`bench`/`gate` resolve the registry units (`slugify`, `echo`,
  `echo-bool`, `echo-float`). `diff mode=recorded` reads
  the recorded cases, never spawns the original, and returns `ZA_E_STALE` when
  the source bundle changed, is partially missing, or a recorded case lacks
  `meta.source_hash`. Missing-fn/missing-args recorded cases re-omit those
  fields on the wire.
- `gate` validates recorded cases and the optional kept-fuzz artifact in Zig,
  checks canonical ids, requires source hashes, runs supervised Debug and
  ReleaseSafe `zig build`/`zig build test` by default (optional ReleaseFast via
  the unit's `gate_modes` or the `build_matrix` argument), rejects stale
  evidence, replays both artifacts recorded-only, fails mismatches with
  `ZA_E_GATE`, and writes deterministic pass/failure `evidence/gate.json`
  atomically. Each mode has its own `build-<mode>` and `tests-<mode>` check
  (`build-debug`, `tests-safe`, etc.). Before the matrix, gate verifies the
  optional `cases.lock.json` (`unit`/ordered `ids`/`cases_hash`; missing is skip,
  malformed or mismatched is `ZA_E_CHEAT`, and gate never rewrites it), scans Zig
  sources for `zig fmt --check`, forbidden global allocators, unexplained
  `@panic`/`unreachable`, unsafe casts/raw FFI, records a sorted `api-surface`
  symbol hash, and scans production `src/` for case-oracle access, original
  spawning, dynamic loading, or `std.net`/`std.http`. Commands use a per-command `build_timeout_ms`
  deadline under an overall `gate_timeout_ms` checkpoint budget, an independent
  watchdog, and Windows Job Object / POSIX process-group tree kill. A step that exceeds
  its deadline or the overall budget returns `ZA_E_TIMEOUT` and records the
  affected check row. Units without a Zig build
  path/directory skip build/test checks. The evidence file is validated against
  `schemas/gate.evidence.schema.json`; wall-clock timestamps, checkout paths,
  toolchain/cache paths, and volatile build-wrapper command lines (including
  per-run `--seed=` values) are excluded. Failure evidence includes one failed
  check row. Fuzz-looking cases are accepted only from the unit's
  `fuzz_cases_rel`; gate does not generate fuzz itself. Static `format`,
  `memory`, `oop`, `safety`, `api-surface`, `cheat-runtime`, `cheat-literals`,
  and `cheat-tests` checks plus the `tamper` lock check are implemented;
  coverage remains specified-only, and the gate bench row remains an
  informational skip.
- `fuzz` uses a unit-configured generator (`fuzz_fn`, `fuzz_kind` =
  `string|int|bool`), derives per-round seeds, replays live, and returns
  canonical mismatch groups with `provenance=fuzz`. String mismatches get a
  bounded code-point-safe UTF-8 shrink that preserves `kind` + `path`; int/bool
  generators do not shrink. Generated cases use deterministic paths under
  `.zig-anything/tmp/<unit>/`, `keep_temp=false` deletes current run artifacts
  on success and error paths, and `temp_limit` prunes older per-unit run files. `keep=none|mismatch|all` records
  schema-valid fuzz cases with provenance `fuzz`, deduplicated by canonical id;
  a source change refreshes matching ids' `meta.source_hash`. Shrinking is
  bounded, not a full ddmin. The `echo` fixture validates int/bool generators
  through MCP end to end.
- `analyze` ships as a read-only static text scan with a Python adapter only
  (public top-level `def`/`async def`/`class` including multi-line and
  backslash-continued signatures tracking `()[]{}` through a top-level colon,
  annotations approximated, test matching by filename or actual `import`/`from`
  statements, static risk heuristics with real `file`/`line`, deterministic
  `readiness`/`priority`/`wave`, and `unit_globs` with `*`/`?`/`**` where `*`
  does not cross `/` and `\` is normalized to `/`). `root` is canonicalized with
  realpath, symlinks/junctions are resolved before the workspace-jail check,
  outside-jail roots return `ZA_E_USAGE`, and in-jail symlinks are followed with
  a cycle guard (outside or unresolvable links are skipped with a warning).
  Comments, normal strings, triple-quoted strings, and f-string expression
  segments are lexed so docstrings/comments neither hide exports nor create fake
  risks while real calls inside f-strings are still scanned; `ascii-encoding`
  requires `"ascii"` as the direct `.encode(...)`/`.decode(...)` argument. It
  skips `.zig-cache`, `zig-out`, `__pycache__`, `.zig-anything`, `.git`, `.venv`,
  `venv`, `.tox`, `.nox`, and `site-packages`, including symlink/junction
  targets that resolve into a skipped directory, filters production globs
  before reading, reads production sources before test files so test reads
  cannot consume the production byte budget, builds a test reference index
  once, and caps scan work (2000 files, 16 MiB total, 4 MiB per file, depth 64)
  with a `budget` warning. Other documented languages return `units: []` plus a
  warning; `whole_app` adds a warning because app-shape fields are not
  implemented yet. Unit `bridge` is `jsonl-subprocess` (no ctypes bridge yet).
  The envelope `next` array is always empty for every tool, so `analyze` does
  not yet chain to `bridge`/`profile`. `analyze` and `profile` are wired as CLI
  subcommands (Waves 15/16); `record`, `lock`, `diff`, `bench`, `fuzz`, `gate`,
  `bridge`, `enable`/`disable`, and later tools remain MCP-only or unbuilt.
- `profile` is Python `cProfile` only in this scaffold (no Node/C adapters, no
  OS-level "don't port this" signal detection: `signals` is `[]`, `pick.batch`
  is `null`, and raw cProfile rows include non-portable runtime/runpy/profiler
  wrapper frames). The helper imports `cProfile`, `json`, `os`, `pstats`, and
  `runpy` before running the workload, so a repo-root file shadowing one of
  those names cannot break the helper but will not replace the already-loaded
  stdlib module inside the workload either. It executes repository code
  without a sandbox or network enforcement and inherits the server
  environment. On POSIX the temp directory/stats file are `0700`/`0600`
  (umask-masked); Windows relies on the per-user system temp ACL.
- `bench` times replay and is unverified by default (`verified:false`). With
  `verify:true` it runs a separate live pass comparing original and port outputs
  using `diff` live semantics and canonical comparison, reporting
  `total_cases`, `verified_cases`, `mismatched_cases`, `verified`, and a timing
  verdict or `"mismatch"`; all-match sets `verified:true`. Run `diff` for
  mismatch details.
- No C adapters yet. The record/diff/gate path is recorded-only and covers
  replay + stale + structural case checks + optional kept-fuzz replay; deeper
  gate checks remain.
- The first `zig_api` call in an MCP session scans the installed stdlib (563
  files here, ~3–4 s on Windows); subsequent queries hit the in-memory cache
  (~1 ms). The CLI rescans per invocation. A signed prebuilt index is still the
  production plan.
- The docs bundle in the design is not shipped yet; the installed stdlib is the
  source of truth. A signed/pinned bundle is the next RAG step.
- No HTTP transport, jobs, progress, cancellation, trust store, environment
  scrubbing, network policy, resource limits, or sandbox. Error redaction
  (runner/MCP errors, gate failure evidence, CLI `doctor`/`zig-api`) does not
  scan case inputs/outputs or general generated files; standalone fixture
  runner diagnostics are outside scope (see [`threat-model.md`](threat-model.md)).
- `doctor --deep` is accepted and reported, but the deep compile probe is not
  implemented yet.
- `zig_api` returns declarations and doc summaries, not generated examples or
  full API pages yet.

## Next milestone

1. Add real branch coverage and case input/output secret scanning/redaction for `record`.
2. Add `api-version`/coverage, extend float literal support, and refine the
   cheat/scanner heuristics around the fixture.
3. Add a signed/shipped `zig_api` index and API-card prompt injection.
4. Add deeper gate checks and a smarter fuzz shrinker.
5. Wire `next` chaining and `bridge`/`go`/`enable` once those tools exist.
