# MCP tools

This is the public MCP surface. In the v0.1 scaffold the implemented CLI
subcommands are `mcp`, `doctor`, `zig-api`, `analyze`, `profile`, `report`,
`map`, `rules`, `version`, and `help`. The tool-backed CLI subcommands
(`analyze`, `profile`, `report`, `map`, `rules`) call the same tool functions
with the same argument object keys and print the same result envelope as MCP
`structuredContent` (section 1.9); those five subcommands support `--help`.
Legacy `doctor`/`zig-api`/`mcp`/`version`/`help` keep their existing behavior
(`doctor --help` and `zig-api --help` are unknown-argument errors; `mcp --help`
starts the server). The remaining catalog tools below are MCP-only or target CLI
work, not implemented CLI commands yet. Tool schemas in this document are the
MCP input contract; CLI flags are parsed into the same keys.

- **Server name:** `zig-anything`
- **Transport:** stdio, newline-delimited JSON-RPC 2.0
- **Tool result schema:** [`schemas/tool-result.schema.json`](../schemas/tool-result.schema.json)
- **Case schema:** [`schemas/case.schema.json`](../schemas/case.schema.json)
- **Tool data schemas:** [`analyze.result`](../schemas/analyze.result.schema.json),
  [`record.result`](../schemas/record.result.schema.json),
  [`diff.result`](../schemas/diff.result.schema.json),
  [`profile.result`](../schemas/profile.result.schema.json),
  [`report.result`](../schemas/report.result.schema.json),
  [`map.result`](../schemas/map.result.schema.json),
  [`rules.result`](../schemas/rules.result.schema.json)

---

## 1. Conventions

### 1.1 Common arguments

| Argument | Type | Meaning |
|---|---|---|
| `root` / `repo` | string | Workspace root. Relative paths resolve from the server's active root. Canonicalized and jailed. |
| `unit` | string | Unit ID from `analyze` (stable slug; not a file path). |
| `lang` | enum | Source language. `"auto"` when omitted. |
| `dry_run` | boolean | Validate and report what would change; write nothing. |
| `redact` | boolean | Return shapes, hashes, and types instead of values. Safe to share. |
| `confirm` | boolean | Required for destructive actions when the client cannot elicit confirmation. |
| `timeout_ms` | integer | Per-case or per-operation timeout, depending on the tool. Defaults are stated per tool. |

### 1.2 Path rules

- Paths are relative to the workspace root unless absolute and inside an allowed
  root.
- Symlinks and junctions are resolved with realpath before the jail check.
  Inputs must resolve to regular files inside the canonical workspace root.
  Lexical escapes are rejected before filesystem lookup, so missing and
  existing outside paths both return `ZA_E_USAGE`.
  Outputs resolve their deepest existing ancestor, reject a symlink/junction
  component that leaves the root, reject a symlinked final file, and write
  through an opened directory handle. Escaping paths return `ZA_E_USAGE`.
- Output paths must be inside the workspace or an explicitly allowed output root.
- Existing files are backed up before a destructive overwrite. The backup is
  written atomically to `<target>.bak` before the target is replaced. This
  applies to `record` (recorded cases and existing sidecars), `map --write`
  (`zig/PORT_MAP.md`), and `rules --add` (`zig/RULES.md`). `report` artifacts are
  regenerated and are not backed up.
- Tool results and error messages use workspace-relative paths where possible;
  absolute workspace and interpreter paths are redacted from `record` errors.
  Recognized secrets in runner failure messages/stderr tails and in MCP error
  envelopes are replaced with placeholders (section 1.8); successful data is
  not rewritten.

### 1.3 Result envelope

Every tool returns the envelope described in
[`architecture.md`](architecture.md#44-result-envelope):

```json
{
  "schema_version": 1,
  "ok": true,
  "data": {},
  "warnings": [],
  "next": [],
  "artifacts": []
}
```

- `content` (MCP): Markdown summary, safe for humans.
- `structuredContent` (MCP): the envelope, stable for clients.
- `isError` (MCP): `true` when `ok` is false or a gate fails.
- Errors use stable `ZA_E_*` codes. See
  [`architecture.md`](architecture.md#49-error-codes).

### 1.4 `next` chaining

`next` is part of the contract, not a hint:

```json
"next": [
  {
    "tool": "diff",
    "args": { "root": ".", "unit": "slugify" },
    "why": "Replay 300 recorded cases against the Zig port."
  }
]
```

Rules:

- Every tool documents its possible next tools and the conditions.
- Arguments in `next` are complete and valid for the current workspace.
- A `next` entry never points at a destructive tool without `confirm: true`.
- Agents should prefer `next` over guessing parameters, but may deviate with a
  reason.

### 1.5 Annotations

| Tool | read-only | destructive | idempotent | open-world |
|---|---:|---:|---:|---:|
| `doctor` | yes | no | yes | no |
| `zig_api` | yes | no | yes | no |
| `analyze` | yes | no | yes | no |
| `profile` | no | no | no | yes |
| `bridge` | no | no (a) | no | no |
| `record` | no | yes (b) | no | yes |
| `lock` | no | yes (e) | yes | no |
| `diff` | no | no | yes | yes |
| `fuzz` | no | no (c) | no | yes |
| `bench` | no | no | no | yes |
| `gate` | no | no (c) | yes | yes |
| `enable` / `disable` | no | yes | yes | no |
| `report` | no | no (c) | yes | yes |
| `map` | no | no | yes | no |
| `rules` | no | yes (d) | yes | no |
| `go` | no | yes | no | yes |
| `app_*` / `shadow` / `package` | no | yes | varies | yes |

(a) `bridge` creates a new directory and refuses to overwrite. `force` regenerates
generated files with a backup; it never touches `port.zig`, cases, or evidence.

(b) `record` replaces the current case set atomically after a backup
(`<target>.bak`); existing sidecars are backed up the same way.

(c) Writes evidence/report files. `fuzz --keep` also appends cases; `report`
does not modify source or cases.

(d) `rules --add` rewrites `RULES.md` atomically after backing up the previous
file to `RULES.md.bak`; non-bullet lines in the old file are dropped by the
rewrite. `map` and `rules` are annotated non-read-only because `write`/`add` are
opt-in writes; without them they do not modify the workspace.

(e) `lock` rewrites the tamper baseline (`cases.lock.json`). Require write
approval and review the lock diff before regenerating it.

### 1.6 Progress and cancellation

- Long-running tools accept an MCP `progressToken` and emit throttled progress.
- `notifications/cancelled` cancels cooperatively; children are killed after a
  grace period; no partial evidence is committed.
- Tools report `job_id` in `data` and in logs.

### 1.7 Transport limits and protocol errors

MCP stdio is newline-delimited JSON-RPC 2.0. The server enforces:

- **Input line length:** at most 4,194,304 bytes (4 MiB), excluding the line
  terminator (`\n` or `\r\n`). Only `\n` or `\r\n` terminates a line; a lone
  `\r` at EOF is content and counts toward the limit, so 4,194,304 content
  bytes followed by LF/CRLF is accepted while 4,194,305 bytes ending in a lone
  `\r` at EOF is rejected. A longer line is discarded through its newline and
  receives one error object:
  `{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Request too large"}}`
  with no `data` field. The server then continues reading with initialization
  state intact. An oversized final line at EOF without a newline receives the
  same error once, then the server exits 0 on EOF.
- **JSON nesting depth:** at most 128 container levels (arrays/objects). Deeper
  JSON is rejected before value parsing with
  `{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}`;
  a valid request within the limit parses normally.
- **Malformed input:** malformed or truncated JSON, invalid UTF-8, NUL bytes,
  trailing garbage, and parse failures return `-32700` `"Parse error"` with
  `"id":null` and no `data` field. The server remains alive and never
  desynchronizes the NDJSON stream.
- **Request validation:** a wrong top-level type, missing or wrong `jsonrpc`
  (`"2.0"` required), or missing `method` returns `-32600` `"Invalid Request"`;
  an unknown method with an id returns `-32601` `"Method not found"`; invalid
  params returns `-32602`; requests before `initialize` other than `ping`
  return `-32002` `"Server not initialized"`; `notifications/initialized`
  before `initialize` is silent and does not unlock the session; notifications
  without an id get no response; blank, CRLF, and whitespace-only lines are
  ignored.
- Only EOF or a genuine stdin I/O failure stops the read loop; EOF exits 0.
  Output remains one JSON-RPC object per line, and per-line input memory is
  bounded by the 4 MiB line and 128-level depth limits.

### 1.8 Secret redaction in runner and tool errors

Wave 14 adds a shared byte-oriented, O(input), idempotent, OOM-safe redactor
(`src/secret_redact.zig`; stdlib only; safe on NUL/invalid UTF-8). It is
pattern-based, not entropy-based.

Where it applies:

- **Runner failures:** `buildOutcome` in `src/runner_failure.zig` redacts both
  the failure `message` and `stderr_tail` before composing the diagnostic,
  covering `record`, `diff`, `bench`, `fuzz`, and `gate` runner errors. The
  `stderr (last N of M bytes):` header keeps the original captured byte counts.
  `record` still applies workspace/interpreter path redaction first
  (`<root>`, `<interpreter>`), then secret redaction; error codes and envelope
  shape are unchanged.
- **MCP tool failures:** `sendToolFailure` redacts the error `message`, `hint`,
  and the text `content` built from them before serializing the `isError: true`
  result. Successful tool `structuredContent`/text summaries are untouched.
- **Gate failure evidence at rest:** `writeFailureEvidence` in
  `src/gate_tool.zig` applies path/ANSI/volatile-line sanitization and then
  secret redaction to `error.message`, root-path sanitization and then secret
  redaction to `error.hint`, and secret redaction to failure check detail text
  (`file`, `token`, `test`, `kind`, `reason`) before writing
  `evidence/gate.json`; detail text does not get path/ANSI sanitization.
  Sanitization failure skips the write instead of falling back to raw text.
  `report` bundles that embed gate evidence inherit the redacted document.
- **CLI failures:** `printOutcome` in `src/main.zig` redacts failure `message`
  and `hint` before printing legacy CLI `doctor`/`zig-api` JSON;
  `cli.failureEnvelope` in `src/cli.zig` does the same for tool-backed CLI
  `analyze`/`profile`/`report`/`map`/`rules` failure envelopes (successful
  data is untouched). CLI argv/usage-error stderr lines are also passed
  through `secret_redact` before printing, and control bytes (`<0x20`, `0x7f`)
  are escaped so stderr stays one line with no raw CR/LF/ESC/ANSI bytes
  (section 1.9).
- **Not applied to:** recorded case inputs/outputs, successful gate evidence
  fields, `analyze` results, successful tool data, arbitrary log/audit
  surfaces, or general report/case files. Case input/output secret scanning and
  redaction reports remain unimplemented. The standalone fixture runner under
  `fixtures/slugify/runner` is a separate harness CLI; its own diff/bench
  diagnostics are outside MCP server error-redaction scope (see
  [`threat-model.md`](threat-model.md)).

Patterns and exact placeholders:

| Kind | Pattern | Placeholder |
|---|---|---|
| AWS access key ID | Token-boundary `AKIA` + 16 `[A-Z0-9]` (end boundary required) | `[REDACTED:aws_access_key_id]` |
| GitHub token | Token-boundary `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_` + 20+ `[A-Za-z0-9_]`, or `github_pat_` + 20+ | `[REDACTED:github_token]` |
| API key | Token-boundary `sk-` + 20+ `[A-Za-z0-9_-]` | `[REDACTED:api_key]` |
| Slack token | Token-boundary `xox[baprs]-` + 10+ `[A-Za-z0-9-]` | `[REDACTED:slack_token]` |
| JWT | Token-boundary `eyJ` token with 3 dot-separated non-empty base64url segments (min lengths 6/2/2); trailing sentence periods (one or more `.`) are punctuation and excluded from the token, while a 4th non-empty segment still rejects the match | `[REDACTED:jwt]` |
| PEM private key | `-----BEGIN <optional words> PRIVATE KEY-----` through the matching `-----END <words> PRIVATE KEY-----` inclusive, or EOF if unterminated. Also recognized immediately after a credential assignment (`password=-----BEGIN...`, `secret: -----BEGIN...`) or after `Bearer `; the whole block becomes one placeholder with no raw header/body/END left | `[REDACTED:private_key]` |
| Bearer token | Case-insensitive `Bearer ` + 8+ `[A-Za-z0-9._~+/=-]`; the matched prefix (for example `Bearer `) is kept. If the bytes after `Bearer ` start a private-key PEM block, the whole PEM block is redacted with `[REDACTED:private_key]` instead | `[REDACTED:bearer_token]` |
| Credential assignment | Case-insensitive sensitive key token: exact `password`, `passwd`, `secret`, `api_key`, `apikey`, `access_token`, `auth_token`, `client_secret`, `secret_access_key`, `access_key`, `secret_key`, `access_key_id`, or an env/header-style token ending in `_<key>`/`-<key>` (for example `DB_PASSWORD`, `MY_API_KEY`, `AWS_SECRET_ACCESS_KEY`, `X-API-KEY`, `--password`). Then optional spaces, `=` or `:`, optional spaces, then a quoted value (backslash-escaped `\\`, `\"`, `\'` honored while finding the closing quote) or non-whitespace token (>= 4 bytes); key/separator/quotes are kept | `[REDACTED:credential]` |

Credential redaction does not replace short unquoted values (< 4 bytes),
`true`/`false`/`null`, `ZA_E_*` codes, the bare word `sha256`, or values
explicitly prefixed `sha256:`/`sha256-`. It does **not** exempt arbitrary hex
strings or filename-like values under a sensitive key: `password=<32+ hex>` and
`password=mysecret.json` are redacted. Non-sensitive bare tokens such as
`cases.jsonl`, `token=cases.jsonl`, `ZA_E_TIMEOUT`, and standalone
`sha256:<64hex>` values remain unchanged. If a credential value also matches a
more specific pattern (for example `api_key=sk-...` or a PEM block), the
specific placeholder is used. Remaining limitations are listed in
[`threat-model.md`](threat-model.md#5-secret-redaction-implemented-in-wave-14).

### 1.9 CLI parity

Implemented CLI commands in v0.1: `mcp`, `doctor`, `zig-api`, `analyze`,
`profile`, `report`, `map`, `rules`, `version`, and `help` (`--help`). Other
catalog tools (`record`, `lock`, `diff`, `bench`, `fuzz`, `gate`, `bridge`,
`enable`/`disable`, `go`, `shadow`, `app_*`, `package`) are MCP-only (where
implemented) or target work; CLI-only `setup`, `trust`, `untrust`, `migrate`,
and `self-check` are not implemented yet.

`analyze`, `profile`, `report`, `map`, and `rules` call the same tool functions
as MCP with the same `Context` and argument keys. Output is a single pretty
JSON object (2-space indent plus trailing newline) matching MCP
`structuredContent`:

- **Success (exit 0):**
  `{"schema_version":1,"ok":true,"data":{...},"warnings":[],"next":[],"artifacts":[]}`
- **Tool failure (exit 1):**
  `{"schema_version":1,"ok":false,"error":{"code":"...","message":"...","hint":"..." (only when present),"retryable":false,"details":{}},"warnings":[],"next":[],"artifacts":[]}`.
  `message` and `hint` are secret-redacted like MCP errors; `hint` is omitted
  when absent.
- **CLI argv/usage error (exit 2):** one concise usage-error line on stderr,
  nothing on stdout, never a JSON envelope. Applies to unknown command/flag,
  missing flag value, missing required flag, duplicate single-value or boolean
  flag, invalid integer syntax, and unexpected positional arguments. The stderr
  line is passed through `secret_redact`, so a malformed value or unknown flag
  token containing a recognized secret (for example `password=...` or
  `--token=ghp_...`) is rendered with `[REDACTED:<kind>]` and the raw secret is
  not echoed. Control bytes below `0x20` and `0x7f` are then escaped (`\n`,
  `\r`, `\t`, or `\xNN`, including ESC as `\x1b`) so stderr is always one line
  with no raw control or ANSI bytes.
- On the tool-backed subcommands (`analyze`, `profile`, `report`, `map`,
  `rules`), `<command> --help` prints command usage to stdout and exits 0.
  Global `help`/`--help` lists all implemented commands. Legacy
  `doctor`/`zig-api` keep their existing argument behavior (`--help` is an
  unknown-argument error, exit 2), `mcp --help` starts the server, and
  `version`/`--version` keep their one-line output.
- `doctor`/`zig-api` keep their legacy data-only JSON output (no envelope
  `schema_version`); `mcp` stdout remains MCP protocol messages only.

Flags use separate `--flag value` tokens. A value token that begins with `--`
is treated as another flag and rejected as a missing value (exit 2, no side
effects); the flag is never consumed as a value. To pass a literal path or
text that begins with `--` to those flags, prefix it (for example `./--name`).
`--flag=value` is rejected as an unknown flag, with one exact-argv exception:
`profile --command=ARG` appends `ARG` verbatim as the next `command` array item
(repeatable; `ARG` may begin with `--`, contain `=`, or be empty). This lets a
workload receive arguments such as `--vendor` or `--count=5` without changing
argv (for example `profile --root ws --command python --command run.py
--command=--vendor --command=--count=5`). Other `profile` flags keep the
separate-token rule. `--unit-glob`, `--add`, and `profile --command` are the
repeatable flags. `--include-tests`/`--no-include-tests` and
`--include-evidence`/`--no-include-evidence` are paired boolean choices
(specifying both or repeating either is a usage error). Integer syntax errors
exit 2; range violations are enforced by the tool and return exit 1
`ZA_E_USAGE`.

| Command | Flags |
|---|---|
| `analyze` | `--root PATH` (required), `--lang LANG`, `--whole-app`, `--unit-glob GLOB` (repeatable -> `unit_globs`), `--include-tests`/`--no-include-tests` -> `include_tests`, `--max-units N` (`max_units`, 1..5000 enforced by tool) |
| `profile` | `--root PATH` (required), `--command ARG` (repeatable, min 1 -> `command` argv array), `--command=ARG` (repeatable exact argv item, for values starting with `--` or empty strings), `--lang LANG`, `--timeout-ms N` (`timeout_ms`, 1..3600000 enforced by tool), `--allow-network` (`allow_network: true`; tool rejects it with `ZA_E_USAGE` in this scaffold) |
| `report` | `--root PATH` (required), `--unit UNIT` (required), `--out PATH`, `--min-ms N` (`min_ms`, 0..600000 enforced by tool), `--include-evidence`/`--no-include-evidence` -> `include_evidence` |
| `map` | `--root PATH` (optional; omitted leaves the default `.`), `--write`, `--check` (explicit opt-ins; read-only by default) |
| `rules` | `--root PATH` (required), `--add TEXT` (repeatable -> `add`; omitted when none; explicit opt-in that writes/backs up `zig/RULES.md`) |

Examples:

```bash
zig-anything analyze --root fixtures/slugify --lang python --unit-glob "*.py"
zig-anything profile --root . --command python --command bench.py --timeout-ms 300000
zig-anything profile --root . --command python --command tool.py --command=--vendor
zig-anything report --root . --unit slugify --out out/report --no-include-evidence --min-ms 0
zig-anything map --root . --check
zig-anything rules --root . --add "Keep error codes stable"
```

CLI subcommands reuse the actual tool functions, so path jail, validation,
`.bak` backups, and `map --write`/`rules --add` opt-ins behave exactly as in
MCP. CLI tool failures are redacted by `cli.failureEnvelope` (`src/cli.zig`,
same `secret_redact` rules as MCP/legacy CLI); successful CLI data is not
rewritten.

---

## 2. Catalog

| Tool | Status | Runs code | Writes | One line |
|---|---|---:|---:|---|
| `doctor` | MVP | no | no | Environment and workspace health. |
| `zig_api` | MVP | no | no | Query the pinned Zig 0.17.1 docs bundle. |
| `analyze` | MVP | no | no | Units, risks, dependencies, port order. |
| `profile` | MVP | yes | no | Hot functions and profiling advice. **Implemented (Python cProfile; MCP + CLI).** |
| `bridge` | MVP | no | yes | Scaffold a Zig unit and host wrapper. |
| `record` | MVP | yes | yes | Record original behavior. |
| `lock` | MVP | no | yes | Reviewed cases lock for tamper detection. |
| `diff` | MVP | yes | no | Replay cases against the port. |
| `fuzz` | MVP | yes | optional | Fresh differential inputs and shrinking. |
| `bench` | MVP | yes | no | Original vs port timing. |
| `gate` | MVP | yes | yes | Definition of done and evidence. |
| `enable` | MVP | no | yes | Switch a unit on. |
| `disable` | MVP | no | yes | Switch a unit off, byte-for-byte. |
| `report` | MVP | no | yes | Report card and evidence bundle from existing evidence. |
| `map` | MVP | no | optional | Whole-port status and stale detection. |
| `rules` | MVP | no | optional | Project rules learned from corrections. |
| `go` | v0.2 | yes | yes | Hot-path loop end to end with an agent. |
| `shadow` | v0.2 | yes | yes | Run original and port side by side. |
| `app_record` | v0.3 | yes | yes | Record a CLI/server's whole behavior. |
| `app_replay` | v0.3 | yes | yes | Replay app cases against a build. |
| `app_front_door` | v0.3 | yes | yes | Scaffold the Zig entry point with fallback. |
| `app_wire` | v0.3 | yes | yes | Wire a gated unit into the front door. |
| `app_lift` | v0.3 | yes | yes | Remove fallback; produce a pure Zig app. |
| `app_drift` | v0.3 | yes | yes | Detect upstream and port drift. |
| `package` | v0.5 | yes | yes | Lay out Zig/C/npm/PyPI/gem/Maven/NuGet packages. |
| `clean` | v0.2 | no | yes | Remove zig-anything caches. |
| `status` | v0.2 | no | no | Compact workspace/job status. |

`setup`, `trust`, `untrust`, `migrate`, and `self-check` are CLI-only. They change
user-level configuration or the installation; exposing them through an agent is
not worth the risk.

---

## 3. Core tools

### 3.1 `doctor`

Checks:

- Zig binary and version (must match the pinned version unless `--allow-zig`).
- Language runtimes and compilers (Python, Node, Go, Ruby, JVM, .NET, PHP, pwsh).
- C toolchain/headers needed by declared bridges.
- Sandbox tier and kernel/OS capabilities.
- Workspace trust, lock state, disk space, cache writability.
- MCP client capabilities relevant to destructive confirmations.

Input:

```json
{
  "type": "object",
  "properties": {
    "root": { "type": "string", "default": "." },
    "deep": { "type": "boolean", "default": false, "description": "Also probe compilers by compiling a tiny artifact." }
  },
  "additionalProperties": false
}
```

Result `data` in the v0.1 scaffold (actual shape; run `doctor .` to see your
machine's values):

```json
{
  "healthy": true,
  "server": { "name": "zig-anything", "version": "0.1.0", "protocol": "2025-06-18", "build_zig": "0.17.1" },
  "zig": { "found": true, "version": "0.17.1", "required": "0.17.1", "ok": true, "executable": "C:\\zig\\zig.exe", "std_dir": "C:\\zig\\lib\\std", "deep": false },
  "platform": { "os": "windows", "arch": "x86_64", "pointer_bits": 64 },
  "workspace": { "root": ".", "exists": true, "trusted": false, "note": "scaffold only: trust is not implemented; exec tools are not trust-gated" },
  "sandbox": { "tier": "off", "network": false, "note": "scaffold only: sandbox, network policy, and resource limits are not enforced" },
  "mcp": { "protocol": "2025-06-18", "tools": 13 },
  "zig_ok": true,
  "status": "ok"
}
```

Read-only. No code from the repository is executed.

**Actual vs target.** v0.1 always reports `sandbox.tier: "off"`,
`workspace.trusted: false`, and the scaffold-only notes shown above. It does
not create or read a trust store, scrub the environment, enforce network
policy, or apply resource limits; `sandbox.network: false` is the target
default value in the schema, not an enforced network restriction. The target
design may report a real `best-effort`/sandbox tier and trusted workspace state
(including lock/writable fields); those are not implemented yet. v0.1 echoes
`deep` but does not compile the probe; it runs `zig version`/`zig env` and
reports the installed stdlib. See [`threat-model.md`](threat-model.md).

---

### 3.2 `analyze`

Maps a repository. Read-only.

Input:

```json
{
  "type": "object",
  "required": ["root"],
  "properties": {
    "root": { "type": "string" },
    "lang": {
      "type": "string",
      "enum": ["auto", "python", "c", "cpp", "typescript", "javascript", "go", "ruby", "java", "kotlin", "csharp", "php", "powershell", "rust", "swift"],
      "default": "auto"
    },
    "whole_app": { "type": "boolean", "default": false },
    "unit_globs": { "type": "array", "items": { "type": "string" }, "description": "Limit analysis to matching paths." },
    "include_tests": { "type": "boolean", "default": true },
    "max_units": { "type": "integer", "minimum": 1, "maximum": 5000, "default": 500 }
  },
  "additionalProperties": false
}
```

Result `data` (unit summary):

```json
{
  "lang": "python",
  "root": "…",
  "units": [
    {
      "id": "slugify",
      "path": "src/slugify.py",
      "lines": 118,
      "exports": [
        { "name": "slugify", "args": ["str"], "returns": "str", "bridgeable": true },
        { "name": "Slugifier", "kind": "class", "bridgeable": false, "reason": "mutable object graph" }
      ],
      "tests": ["tests/test_slugify.py"],
      "wave": 0,
      "readiness": 91,
      "priority": 94,
      "bridge": "ctypes",
      "risks": [
        { "id": "unicode-case", "severity": "high", "file": "src/slugify.py", "line": 44, "note": "str.lower() followed by manual ASCII folding" }
      ],
      "kept": []
    }
  ],
  "start_here": ["slugify"],
  "decisions": [],
  "warnings": []
}
```

For `whole_app: true`, adds:

```json
{
  "app": {
    "shape": "cli",
    "entry_points": [{ "path": "src/cli.py", "kind": "console_script", "name": "slugify" }],
    "commands": [{ "name": "slugify", "flags": ["--sep", "--lower"], "source": "README.md:22" }],
    "routes": [],
    "dependencies": [
      { "name": "click", "kind": "runtime", "zig_fit": "C ABI not needed; keep CLI parsing in Zig", "action": "port" }
    ]
  },
  "decisions": [
    { "id": "D1", "question": "Port the click CLI parser or keep it?", "recommended": "port: small, well-recorded", "alternatives": ["keep: preserve help text exactly"] }
  ]
}
```

`next`: `bridge` for the first `start_here` unit; `profile` when the goal is speed.

**Scaffold note.** The shipped `analyze` is read-only and static: it never
imports, compiles, or executes repository files and writes nothing. `root` is
canonicalized with realpath (symlinks/junctions resolved) and jailed to the
server's active workspace root; a root outside the jail is rejected with
`ZA_E_USAGE`, a missing root or a file root is `ZA_E_NOT_FOUND`. Relative paths
resolve from the workspace root; absolute paths inside the workspace and
trailing slashes are accepted. The Python adapter scans `.py` files under
`root`, skipping `.zig-cache`, `zig-out`, `__pycache__`, `.zig-anything`, `.git`,
`.venv`, `venv`, `.tox`, `.nox`, and `site-packages`, including symlink/junction
targets whose resolved path reaches a skipped directory. It lexes comments,
normal strings, triple-quoted strings, and f-string `{...}` expression segments
so docstrings/comments cannot create risks or fake exports while real calls
inside f-strings still produce risks. Multi-line and backslash-continued
signatures track `()[]{}` and accumulate until a top-level colon, and it finds
public top-level `def`/`async def`/`class` exports. Symlinks are resolved
before the jail check: in-jail directory/file symlinks are followed with a
cycle guard, while outside-jail or unresolvable links are skipped with a
warning. Test matching uses filename conventions or actual `import`/`from`
statements only, and the test index is built once. Production sources are read
before test files so test reads cannot starve production analysis; scan work is
bounded (2000 files, 16 MiB total, 4 MiB per file, depth 64) with a `budget`
warning when hit. Risks use real `file`/`line`; `import re` is matched as a
token, not a substring, and `ascii-encoding` requires the `"ascii"` literal to
be the direct argument of `.encode(...)`/`.decode(...)` (including
`encoding="ascii"`).
`unit_globs` normalizes `\` to `/`; `*`/`?` do not cross `/`, `**` does, and
`**/` matches zero or more directories. `auto` and `python` are supported; other
documented `lang` values return `units: []` plus a clear `warnings` entry
instead of failing. `whole_app: true` is accepted but app-shape fields are not
implemented yet and add a warning. Each unit's `bridge` is `jsonl-subprocess`
because no ctypes bridge is implemented in this scaffold. The shared envelope
currently always emits `next: []`, so the `bridge`/`profile` next entries above
are not wired yet. Ties and output order are deterministic (priority desc,
readiness desc, path asc).

---

### 3.3 `profile`

Runs a workload under the language's profiler and ranks functions by inclusive
time. Runs repository code.

Input:

```json
{
  "type": "object",
  "required": ["root", "command"],
  "properties": {
    "root": { "type": "string" },
    "command": { "type": "array", "items": { "type": "string" }, "minItems": 1, "description": "argv, no shell" },
    "lang": { "type": "string", "default": "auto" },
    "timeout_ms": { "type": "integer", "minimum": 1, "maximum": 3600000, "default": 300000 },
    "allow_network": { "type": "boolean", "default": false }
  },
  "additionalProperties": false
}
```

Result `data`:

```json
{
  "lang": "python",
  "workload": ["python", "bench.py"],
  "hot": [
    {
      "function": "slugify",
      "file": "src/slugify.py",
      "line": 12,
      "inclusive_ms": 812.4,
      "self_ms": 640.1,
      "calls": 20000,
      "callers": ["main"],
      "advice": "batchable; outermost loop is main -> calls slugify per row",
      "portable": true
    },
    {
      "function": "json.dumps",
      "file": "<stdlib>",
      "inclusive_ms": 410.0,
      "advice": "already native; porting the caller may still help",
      "portable": false
    }
  ],
  "signals": [
    { "kind": "io_wait", "share": 0.31, "note": "porting will not shorten file reads" },
    { "kind": "startup", "share": 0.05 }
  ],
  "pick": {
    "function": "slugify",
    "why": "outermost portable function with 20k calls and 41% inclusive time",
    "batch": "slugify:text"
  }
}
```

`next`: `go` with the chosen command/function, or `bridge` + `record` manually.

**Scaffold note (Wave 16).** `profile` is implemented over MCP and as the
`profile` CLI subcommand, with Python `cProfile` only in v0.1. It executes
repository code as the server user (trusted-workspace model; no OS sandbox,
network policy, or environment scrubbing), so only point it at a trusted
workspace or disposable container/VM.

- **Inputs.** `root` and non-empty `command` (argv, no shell, at most 256
  entries; NUL bytes rejected) are required. `root` is canonicalized with
  `path_jail` (existing directory, otherwise `ZA_E_NOT_FOUND`); relative
  paths and scripts are jailed inside the canonical root. `lang` accepts
  `auto` or `python` (other values return `ZA_E_USAGE`); `timeout_ms`
  defaults to `300000` and must be `1..3600000`; `allow_network: true` returns
  `ZA_E_USAGE` because the scaffold has no network sandbox. Unknown keys return
  `ZA_E_USAGE`.
- **Supported command forms.** `command[0]` must be a Python executable name
  or path whose basename is `python` or `python.exe`, or `python<digits>` /
  `python<digits>.<digits>` with an optional `.exe` suffix (case-insensitive;
  for example `python`, `python3`, `python3.11`, `python3.11.exe`). Loose names
  such as `python3evil`, `python-config`, or `pythonx` return `ZA_E_USAGE`
  instead of being spawned. `command[1]` is either a script path inside `root`
  (resolved through the path jail; escaping paths return `ZA_E_USAGE`,
  missing/non-regular scripts return `ZA_E_NOT_FOUND`), `-m` followed by a
  module name, or `-c` followed by code; error messages list all three forms.
  Remaining entries are workload arguments. The selected executable runs with
  `cwd = root` in a supervised child process with stdout/stderr capped at
  1 MiB each, timeout enforcement, and process-tree kill.
- **Helper isolation and Python context.** The stdlib-only cProfile helper is
  written into the private temp directory and run as a script from there, not
  via `python -c`, so the repository root is never `sys.path[0]` for helper
  imports: repo-root files named `json.py`, `cProfile.py`, `pstats.py`, or
  `runpy.py` cannot shadow the helper. After importing its own modules, the
  helper removes its temp directory from `sys.path` and resets `sys.path` and
  `sys.argv` to mimic a normal Python invocation before running the workload:
  script mode sets `sys.path[0]` to the resolved script's directory (so
  sibling imports such as `pkg/helper.py` work from `pkg/run.py`, and the
  script directory wins over root) with `sys.argv[0]` as the script path;
  `-m` mode sets `sys.path[0]` to `root` (`cwd`) and uses runpy's module-origin
  `sys.argv[0]`; `-c` mode sets `sys.path[0] = ""` and `sys.argv[0] = "-c"`.
  cProfile wraps the workload, and workload stdout/stderr remain captured by
  the supervised runner, not mixed into the stats JSON.
- **Temp stats and permissions.** The helper script and cProfile stats JSON
  live in a unique `za-profile-*` directory under the system temp directory
  (`TEMP`/`TMP` on Windows, `TMPDIR` or `/tmp` on POSIX), outside the
  repository. On POSIX the directory is created with mode `0700` (further
  masked by umask), and the helper writes the stats JSON with mode `0600` (the
  helper script is also created `0600`), so other local users cannot read
  cProfile data; on Windows the system temp directory's per-user ACL applies
  (the mode is ignored). The whole directory is removed on success, failure,
  and timeout. No repository files are written.
- **CLI exact argv.** The CLI accepts repeatable `--command ARG` tokens and,
  for workload argv items beginning with `--` (or empty strings), the exact
  form `--command=ARG`; for example `--command=--vendor` or
  `--command=--count=5`. Other flags keep the strict separate-token rule
  (`--flag=value` is an unknown flag, and a following `--...` token is rejected
  as a missing value). MCP's `command` array is unaffected and always takes
  exact strings.
- **Result subset.** `lang` is `"python"`; `workload` is the original argv;
  `hot` contains cProfile rows sorted by `inclusive_ms` descending (ties:
  `self_ms` descending, then function, file, line ascending), capped at the top
  100. `inclusive_ms` and `self_ms` are non-negative, non-NaN/Inf numbers
  rounded to 3 decimals; `calls` is the total pstats call count; `callers` is a
  sorted deduplicated list of plain caller function names (capped at 32); `line`
  is clamped to `>= 0`. Repository files are reported as `/`-separated paths
  relative to `root`; non-repository frames use `<stdlib>`, `<built-in>`,
  `<frozen ...>`, or similar `<...>` placeholders. Raw cProfile rows include
  runtime/runpy/profiler wrapper frames, which remain non-portable.
- **Portable and pick rules.** `portable` is true only when `file` resolves
  inside `root`, the function name does not start with `<`, the path is not
  under `tests`/`test`/`vendor` directories or a `test_*.py`/`*_test.py` file,
  not under `site-packages`/`dist-packages`/`.venv`/`venv`/`__pycache__`/
  `.zig-cache`/`zig-out`, and the file is not the workload entry script.
  `signals` is always `[]` in this scaffold (not fabricated). `pick` is `null`
  when no portable function exists; otherwise it is the highest-ranked (by the
  same `hot` sort) outermost portable function, where outermost means no
  caller is another portable repo function. `pick.batch` is `null`;
  `pick.why` reports calls and inclusive-time share relative to the
  `<module>` frame (or the hottest row when absent).
- **Failures.** Invalid arguments/`lang`/command form/`allow_network`/script
  escape return `ZA_E_USAGE`; missing root or script returns `ZA_E_NOT_FOUND`;
  workload timeout returns `ZA_E_TIMEOUT`; non-zero exit/crash/spawn failure/
  1 MiB output cap returns `ZA_E_ABORT`; stats read/parse/row-limit failure
  returns `ZA_E_INTERNAL`. Error messages, hints, and the last 4096 bytes of
  stderr are path- and secret-redacted: the canonical root is replaced with
  `<root>`, an absolute `command[0]` interpreter path with `<interpreter>`, and the
  profile temp directory/stats/helper paths with `<profile-temp>`,
  `<profile-temp>/profile.json`, or `<profile-temp>/profile_helper.py`;
  recognized secrets become `[REDACTED:<kind>]`. Missing-root errors show
  `<root>` rather than echoing the raw root, and missing-script errors show
  `<root>/<relative-path>`, so absolute paths and usernames are not exposed in
  these validation errors. Error codes and MCP success-envelope shape are
  unchanged. `hot` contains up to 100 rows; no child stdout is included in
  success data. See also [`threat-model.md`](threat-model.md) for
  execution/trust boundaries.

---

### 3.4 `bridge`

Scaffolds a unit. Writes new files only; refuses to overwrite.

Input:

```json
{
  "type": "object",
  "required": ["root", "unit"],
  "properties": {
    "root": { "type": "string" },
    "unit": { "type": "string" },
    "out": { "type": "string", "description": "Defaults to zig/units/<unit>." },
    "name": { "type": "string", "description": "Artifact/package name. Defaults to the unit id." },
    "kind": { "type": "string", "enum": ["auto", "typed", "wire", "wasm"], "default": "auto" },
    "batch": { "type": "array", "items": { "type": "string" }, "description": "fn:param pairs to generate batch APIs for." },
    "keep": { "type": "array", "items": { "type": "string" }, "description": "name or name:reason exports to keep in the host." },
    "targets": { "type": "array", "items": { "type": "string" }, "description": "Zig target triples to build in gate." },
    "force": { "type": "boolean", "default": false },
    "confirm": { "type": "boolean", "default": false }
  },
  "additionalProperties": false
}
```

Result `data`:

```json
{
  "unit": "slugify",
  "out": "zig/units/slugify",
  "files": [
    "unit.json",
    "port.zig",
    "bridge.zig",
    "build.zig",
    "build.zig.zon",
    "include/za_slugify.h",
    "tests/conformance.zig",
    "wrapper/python/za_slugify.py",
    "TASK.md"
  ],
  "exports": [
    { "name": "slugify", "abi": "za_slugify_slugify", "mode": "typed" }
  ],
  "kept": [],
  "next": [
    { "tool": "record", "args": { "root": ".", "unit": "slugify" }, "why": "Record the original before writing the port." }
  ]
}
```

Never writes `cases/`, evidence, or reports. `port.zig` contains
`@compileError("not ported")` stubs so an empty port cannot pass gate. `TASK.md`
includes the pinned Zig version, API bundle hash, API cards for the unit's
signatures, the memory/OOP/API guardrails, build/test commands, and keep rules.

---

### 3.5 `record`

Runs the original and saves behavior. Runs repository code and writes cases.

Input:

```json
{
  "type": "object",
  "required": ["root", "unit"],
  "properties": {
    "root": { "type": "string" },
    "unit": { "type": "string" },
    "count": { "type": "integer", "minimum": 1, "maximum": 10000, "default": 200, "description": "Generated cases per function." },
    "inputs": { "type": "string", "description": "JSONL of extra cases: {\"fn\",\"args\",\"this\",\"setup\"}." },
    "seed": { "type": "integer", "description": "Deterministic generator seed. Random when omitted and returned." },
    "test_command": { "type": "array", "items": { "type": "string" }, "description": "Also record calls made by the original's test suite." },
    "pin_clock": { "type": "boolean", "default": false, "description": "Pin clock and RNG to recorded values. Changes behavior; opt in deliberately." },
    "timeout_ms": { "type": "integer", "default": 30000 },
    "allow_network": { "type": "boolean", "default": false },
    "dry_run": { "type": "boolean", "default": false }
  },
  "additionalProperties": false
}
```

Scaffold note: the callable subset is `root`, `unit`, `count`, `seed`, `inputs`,
`dry_run`, and `timeout_ms`; `root` defaults to `.` and `unit` to `slugify`.
`test_command`, `pin_clock`, and `allow_network` are rejected with `ZA_E_USAGE`.
A legacy call (no `count`/`inputs`/`dry_run`) records the primary cases only with
unchanged output bytes, `seed: 0` (or the supplied `seed` echoed), no sidecars,
and `coverage: 0/0/0`. Expanded calls dedupe primary + typed JSONL `inputs`
(`{"fn","args","this","setup"}`, `args` must be typed value objects; `fn`
falls back to the unit's fuzz function) + deterministic generated cases
(`count` from the unit's `fuzz_fn`/`fuzz_kind`; random seed when omitted and
returned in `data.seed`). Each case has `meta.provenance` (`input` or
`generated`); generated cases carry `meta.seed`. Case ids use the canonical
input identity, so duplicates are skipped first-wins.

Expanded calls run the original twice (first pass under `python -m trace
--count --coverdir=...`, second pass plain). Outcomes that differ between the
two passes are written to `quarantine.jsonl` (never to recorded cases) and
reported as one `noise` entry `{kind:"unstable", count, field:"expect",
reviewed:false}`; `recorded` is the stable count and `quarantined` the unstable
count. Sidecars are written atomically beside the output cases file only for
expanded calls or when `quarantined > 0`: `recorded-from.json`
(`{v,unit,source_hash,seed,count,cases_hash}`), `noise.json`
(`{v,patterns:[...]}`), `index.json`
(`{v,unit,count,cases_hash,ids,coverage}`), and `quarantine.jsonl` (one
`{v,id,unit,fn,args,reason:"unstable",outcome_a,outcome_b}` per line, empty when
stable). `dry_run: true` runs both passes and returns the full data shape but
writes neither cases nor sidecars. Temp files live under `.zig-cache/tmp` and
are removed on all paths.

Expanded `record` validates every `inputs` line strictly against
`case.schema.json`: `args` is an array of typed value objects, `this` is a
typed value, and `setup` is a setup object (exact keys, scalar patterns, and
nested values), with depth 64 and 50,000-node limits before canonical identity
is computed. Invalid lines return `ZA_E_USAGE` with the 1-based line number.
`inputs` is realpath-jailed to a regular file inside the workspace root
(symlinks/junctions outside return `ZA_E_USAGE`). Case identity is normalized
like the runner: a missing `fn` uses the unit placeholder and a missing `args`
is treated as `[]`, so `{"fn":"ping"}` and `{"fn":"ping","args":[]}` dedupe to
one case. Generator exhaustion (for example `echo-bool` with `count > 2`) is
rejected before generation and returns `ZA_E_USAGE` with a hint instead of
`ZA_E_INTERNAL`. Existing recorded cases and
sidecars are backed up to `<file>.bak` before overwrite. `data.cases` and error
messages use workspace-relative paths; absolute workspace/interpreter paths are
redacted from runner errors, and recognized secrets in runner failure
messages/stderr tails are replaced with placeholders (section 1.8).

Coverage uses real Python trace counts: `lines` is executed/executable source
lines from `.cover` annotations, `functions` is hit/total `def`/`async def`
lines, and `branches` is a branch-line hit proxy over `if`/`elif`/`for`/
`while`/`except`/`else:`/`case` lines (not true branch coverage). If no `.cover`
files for the unit's source bundle are produced, coverage is `0/0/0` plus a
`ZA_W_COVERAGE_UNAVAILABLE` entry in `data.warnings` instead of failing the
call. Output is written atomically (temp file + rename) to the unit's
`recorded_cases_rel` path (for `slugify`,
`fixtures/slugify/cases/cases.recorded.jsonl`) after backing up an existing
file to `<file>.bak`; `data.cases` is workspace-relative. The `PYTHON` environment
variable selects the original driver interpreter; if unset, record/diff use
`python` on Windows and `python3` otherwise. `zig build fixture-test
-Dpython=...` forwards that interpreter to the smoke test.

Recorded lines follow `schemas/case.schema.json`: `v:1`, a canonical-input
`sha256:` id, `unit`, `fn`, `args`, `expect`, and `meta` with `lang`, `runtime`,
`source_hash`, and `provenance`. `source_hash` covers the original driver plus
its local modules in a stable order. Protocol cases that intentionally omit `fn`
store a schema placeholder plus `meta.tags: ["missing-fn"]`; replay removes
`fn` from the wire request again, so recorded evidence exercises the same
missing-function path as live replay. The same pattern applies to an omitted
`args` field: `args: []` plus `meta.tags: ["missing-args"]`, with replay omitting
`args`.

Result `data`:

```json
{
  "unit": "slugify",
  "seed": 1844674407370955161,
  "recorded": 300,
  "quarantined": 0,
  "noise": [
    { "kind": "value", "count": 2, "field": "stdout", "pattern": "<timestamp>", "reviewed": false }
  ],
  "coverage": { "lines": 0.94, "branches": 0.81, "functions": 1.0 },
  "cases": "zig/units/slugify/cases/cases.jsonl",
  "source_hash": "sha256:…",
  "cases_hash": "sha256:…",
  "warnings": []
}
```

Behavior:

- Runs every case twice. Unstable cases are quarantined, not silently accepted.
- **Target design (not implemented):** scan case inputs/outputs for secrets,
  redact them, and report every redaction. **Actual v0.1:** recorded case
  values are written as observed (no secret scanning or redaction of case
  data, no redaction report). Wave 14 adds pattern redaction to runner failure
  messages/stderr tails, MCP error envelopes, gate failure evidence, and CLI
  `doctor`/`zig-api` failures (section 1.8).
- Writes `recorded-from.json`, `noise.json`, and `index.json`. The cases lock is
  a separate, explicit `lock` call; recording never refreshes it.
- `test_command` calls are tagged `provenance: "test"` and deduplicated.
- `inputs` can reference blobs for large/binary values.
- `dry_run` runs the original but writes nothing; useful for probing.

`next`: `port` (the agent writes `port.zig`), then `diff`.

---

### 3.6 `lock`

Writes the reviewed cases lock used by the gate `tamper` check. Explicit only:
gate verifies the lock but never creates or updates it.

Input:

```json
{
  "type": "object",
  "properties": {
    "root": { "type": "string", "default": "." },
    "unit": { "type": "string", "minLength": 1, "default": "slugify" },
    "targets": {
      "type": "array",
      "items": { "type": "string", "enum": ["cases", "cheat-literals", "cheat-tests"] },
      "minItems": 1,
      "maxItems": 3,
      "uniqueItems": true,
      "default": ["cases"]
    }
  },
  "additionalProperties": false
}
```

Behavior:

- `targets` is unique and executes in canonical order: `cases`, then
  `cheat-literals`, then `cheat-tests`, regardless of caller order.
- Validates every requested target before writing anything. Each file is written
  atomically. If a later write fails, `ZA_E_IO` reports the target, path, and the
  files already written (partial state is never reported as success).
- Reads the unit's recorded cases; missing recorded cases return `ZA_E_NOT_FOUND`.
- Cases target: re-validates every case against `case.schema.json`, the canonical
  input id, and duplicate detection. Writes `cases.lock.json` as
  `{ "v": 1, "unit", "ids", "cases_hash" }`.
- `cheat-literals` target: scans production `src/` for marked recorded literals.
  Every allowed occurrence needs `// recorded-literal: <reason>`; the marker must
  be a real line comment outside string literals. At most two occurrences may be
  baselined. `_test.zig` files are exempt by design; `cheat-tests` covers them.
  Writes `cheat/literals.lock.json`:

  ```json
  {
    "v": 2,
    "unit": "slugify",
    "cases_hash": "sha256:…",
    "entries": [
      {
        "kind": "string",
        "value_sha256": "sha256:…",
        "count": 1,
        "reason": "missing-fn error message"
      }
    ],
    "lock_hash": "sha256:…"
  }
  ```

  `kind` is `string`, `int`, `float`, `float_bits`, or `float_bits32`.
  `value_sha256` hashes `s:<utf8>` for strings, `i:<decimal>` for ints,
  `f:<canonical-f64>` for floats, `b:<0x16-hex-bits>` for exact binary64 bits,
  and `b32:<0x8-hex-bits>` for exact binary32 bits. Float text is
  canonicalized through `f64` (`{d}` formatting; `nan`, `inf`, `-inf`, `-0`
  are special), so equivalent spellings such as `1.5` and `1.50` match. Every
  recorded `float` also contributes its exact `float_bits`, so short values such
  as `1.5` remain protected even though `f:1.5` is below the three-digit text
  threshold. A `float_bits` value is always significant. Production
  `std.math.nan(f64|f32)` and `std.math.inf(f64|f32)` calls (including a unary
  minus) are scanned as special float values; `f32` calls match
  `float_bits32`, `f64` calls match `float_bits`. Namespace/function aliases
  declared with `const` are resolved, including `std.math`,
  `@import("std").math`, chained aliases, and `math.nan`/`math.inf`; a `var`,
  non-alias `const`, or function parameter with the same spelling blocks the
  alias conservatively. Bounded extensions also resolve `const` aliases whose
  RHS is a same-file `struct`/`union`/`enum` container field (`Container.field`),
  an `if (...) <a> else <b>` expression where every branch resolves to the same
  kind, or `@field(<base>, "<name>")` targeting a resolved base. These aliases
  must be declared with `const`; `switch`/`orelse`/`catch` expressions, nested
  or cross-file containers, direct inline chained field/`@field`/conditional
  calls without a `const` alias, and runtime captures are not tracked. Untyped
  number literals remain binary64-only. Recorded
  `float` values also contribute `float_bits32` when the value round-trips
  through binary32 (canonical NaN included). Production explicit
  `const/var x: f32 = <literal>`, `@as(f32, <literal>)`, and
  `@floatCast(<literal>)` in those contexts (with an optional unary minus) are
  matched as binary32. Same-file functions with an `f32` return type mark a
  leading literal return expression; same-file functions with `f32` parameters
  mark leading literal direct call arguments. Mixed expressions beyond the
  leading literal, cross-file/qualified/alias/function-pointer/method calls, and
  nested-function context are not tracked. When a baseline contains both a
  text entry and an exact-bits entry for the same value, the exact-bits kind is
  reported.
  `lock_hash` is the SHA-256 of the canonical payload
  `{v, unit, cases_hash, entries}` with entries sorted, excluding `lock_hash`
  itself. It detects accidental edits and naive tampering; a deliberate
  recompute is still possible, so review remains the boundary.
- `cheat-tests` target: scans `src/**/*.zig` (including `_test.zig`) for test
  blocks and assertions. Assertions are counted from tokenizer sequences
  (`std.testing.expect*` / `std.debug.assert` calls), so comments and string
  literals cannot satisfy the count. The scan is alias-aware: local aliases of
  the assertion functions or namespaces, `@import("std")` chains, and
  `const t = std.testing` / `const d = std.debug` are resolved. Ambiguous names
  (a `var`, a non-alias `const`, or a function parameter with the same name) are
  not counted, which is conservative. The global `assertions` count covers the
  whole file, including helper functions; per-test entries count assertions
  textually inside each test block, and per-helper entries count assertions in
  each named function body (outer functions include nested bodies). Named helper
  entries use per-function superset semantics: removing/renaming a helper or
  reducing its assertions fails even when the global total is unchanged.
  Each named/anonymous test also records `helper_calls`: direct calls to
  assertion-bearing helpers in the same file. Removing a helper call from a
  test fails `test_helper_calls`. `helper_calls` is a static token count: it
  does not check arguments/ownership or reachability (a call moved into
  unreachable code still counts), a loop calling a helper counts one call token,
  and calls to helpers in other files, via aliases/function pointers, or
  transitively are not tracked. Anonymous helpers are not tracked. Writes
  `cheat/tests.lock.json` with test/helper superset entries and a
  `test_names_hash` over the baseline entries:

  ```json
  {
    "v": 3,
    "unit": "slugify",
    "test_blocks": 2,
    "assertions": 3,
    "tests": [
      { "file": "src/slugify.zig", "name": "slugify long input", "count": 1, "assertions": 2, "helper_calls": 0 }
    ],
    "anonymous": [],
    "helpers": [
      { "file": "src/slugify.zig", "name": "check", "count": 1, "assertions": 1 }
    ],
    "test_names_hash": "sha256:…"
  }
  ```
- Re-running `lock` is deterministic for unchanged inputs. Review the diff before
  committing a regenerated baseline; the lock is a drift detector, not a
  signature.
- The tool is annotated `destructive` because regenerating a baseline refreshes
  the tamper baseline; clients should require write approval for it.
- `cases_hash` covers raw recorded bytes. A committed `.gitattributes` pins
  `fixtures/**/cases/*.jsonl` and `fixtures/**/cheat/*.json` to LF so Windows and
  Linux checkouts hash the same bytes.

Result `data` (cases only keeps the legacy shape; multi-target adds `targets` and
`locks`):

```json
{
  "unit": "slugify",
  "cases": "fixtures/slugify/cases/cases.recorded.jsonl",
  "lock": "fixtures/slugify/cases/cases.lock.json",
  "ids": 21,
  "cases_hash": "sha256:…",
  "targets": ["cases", "cheat-literals", "cheat-tests"],
  "locks": {
    "cases": "fixtures/slugify/cases/cases.lock.json",
    "cheat-literals": "fixtures/slugify/cheat/literals.lock.json",
    "cheat-tests": "fixtures/slugify/cheat/tests.lock.json"
  }
}
```

`next`: `gate`.

---

### 3.7 `diff`

Replays cases against the port. Runs code; writes no source.

Input:

```json
{
  "type": "object",
  "required": ["root", "unit"],
  "properties": {
    "root": { "type": "string" },
    "unit": { "type": "string" },
    "only": { "type": "string", "description": "Run only one case id or mismatch signature." },
    "mode": { "type": "string", "enum": ["auto", "live", "recorded"], "default": "auto" },
    "max_examples": { "type": "integer", "minimum": 1, "maximum": 100, "default": 10 },
    "redact": { "type": "boolean", "default": false },
    "timeout_ms": { "type": "integer", "default": 30000 },
    "rebuild": { "type": "boolean", "default": true }
  },
  "additionalProperties": false
}
```

Scaffold MVP: the callable subset is `root`, `unit`, `only`, `mode`, and
`timeout_ms`. `max_examples`, `redact`, and `rebuild` are target fields, not
implemented. `root` defaults to `.` and `unit` to `slugify`. `live` and `auto`
use the primary request cases; `recorded` reads `cases.recorded.jsonl` and never
spawns the original.

Failure mapping in the scaffold: usage errors return `ZA_E_USAGE`; a watchdog or
global-budget timeout returns `ZA_E_TIMEOUT`; a driver exit/crash returns
`ZA_E_ABORT`; malformed JSON or a response-id mismatch also returns
`ZA_E_ABORT` (the driver broke its wire contract); invalid cases/expect data
returns `ZA_E_INTERNAL`; recorded cases whose `meta.source_hash` differs from
the current source bundle return `ZA_E_STALE`. Unknown units and missing fixture
paths return `ZA_E_NOT_FOUND`.

Result `data`:

```json
{
  "unit": "slugify",
  "total": 300,
  "passed": 288,
  "failed": 12,
  "skipped": 0,
  "mismatches": [
    {
      "signature": "ZA-DIFF-7f3a",
      "kind": "value",
      "path": "$.output[4]",
      "expected": { "t": "string", "v": "i" },
      "actual": { "t": "string", "v": "I" },
      "count": 12,
      "first_case": "sha256:…",
      "context": "…öztürk…",
      "repro": "zig-anything diff . --unit slugify --only ZA-DIFF-7f3a"
    }
  ],
  "coverage": { "lines": 0.94, "branches": 0.81 },
  "port_hash": "sha256:…",
  "stale": false
}
```

Behavior:

- Verifies the original's source hash; if it changed, returns `ZA_E_STALE`
  before replay.
- Groups mismatches by a stable signature, not by message text.
- Reports the first divergence path with a small text context.
- `redact` replaces values with types, lengths, hashes, and shapes.
- On a port crash, returns `ZA_E_ABORT` with the last case, signal/exit, and
  stderr tail. Failure messages and stderr tails are secret-pattern redacted
  per section 1.8; the error code and stderr byte-count header are unchanged.

`next` on pass: `fuzz`, then `bench`. On failure: `fix_mismatch` prompt or
`diff --only`.

---

### 3.8 `fuzz`

Fresh differential inputs. Runs code.

Input:

```json
{
  "type": "object",
  "required": ["root", "unit"],
  "properties": {
    "root": { "type": "string" },
    "unit": { "type": "string" },
    "cases": { "type": "integer", "minimum": 1, "maximum": 100000, "default": 200, "description": "Fresh cases per function per round." },
    "seed": { "type": "integer", "description": "First round seed; returned. Random when omitted." },
    "time": { "type": "integer", "minimum": 0, "description": "Keep running rounds for this many seconds." },
    "max_rounds": { "type": "integer", "minimum": 1, "default": 1 },
    "keep": { "type": "string", "enum": ["none", "mismatch", "all"], "default": "none" },
    "timeout_ms": { "type": "integer", "default": 30000 }
  },
  "additionalProperties": false
}
```

Scaffold MVP: the callable subset is `root`, `unit`, `count`, `seed`, `rounds`,
`keep`, `keep_temp`, `temp_limit`, and `timeout_ms`; `root` defaults to `.` and
`unit` to `slugify`. The unit supplies `fuzz_fn` and `fuzz_kind`
(`string|int|bool|float`); `slugify` uses string, `echo` uses int, `echo-bool`
uses bool, and `echo-float` uses float. It derives per-round
seeds, replays original + port live, and returns `{unit, generator, seed,
rounds, seeds, generated, passed, failed, verdict, provenance, mismatches,
coverage, port_hash, cases, cases_hash, kept, refreshed, temp_kept,
temp_limit}`. `seeds[]` are decimal strings so full u64 derived seeds are
preserved without JSON integer loss. Each mismatch carries `provenance:
"fuzz"`; string mismatch inputs get a bounded, UTF-8/code-point-safe `shrunk`
value when reduction succeeds. Shrink accepts a candidate only when it
reproduces the same mismatch `kind` + `path` (the full signature includes values
that legitimately change with input); int/bool generators do not shrink.
Generated cases use a deterministic path under
`.zig-anything/tmp/<unit>/fuzz-*.jsonl` and are overwritten on repeat, so
`idempotentHint=true` reflects the behavior. `keep_temp=false` removes the
current run's temp artifacts on both success and error paths via a deferred
cleanup. `temp_limit` keeps only that many newest fuzz/shrink/keep temp files
per unit. `keep=none|mismatch|all`
writes schema-valid cases with provenance `fuzz` to the unit's `fuzz_cases_rel`,
deduplicated by canonical id; when the same id is seen with a different
`meta.source_hash`, the line is refreshed rather than skipped. Data reports
`kept` (new ids) and `refreshed` (replaced ids); `fuzz_cases` is present only
when the file exists. `isError` is false when generation/replay completed even
if `failed > 0`; inspect `verdict`/`failed`/`mismatches`. Gate can consume kept
fuzz cases from `fuzz_cases_rel`; it never generates fuzz itself.

Result `data`:

```json
{
  "unit": "slugify",
  "seed": 991,
  "rounds": 4,
  "generated": 4800,
  "matched": 4800,
  "mismatches": [],
  "kept": 0,
  "port_hash": "sha256:…",
  "duration_ms": 61234
}
```

- Fresh generator seed, excluding already-recorded input hashes.
- Lockstep original/port execution where possible; otherwise two recorded passes.
- Shrinks every mismatch and returns a minimal repro.
- `keep` appends with provenance `fuzz` to the unit's fuzz cases file; the
  recorded cases and their `cases.lock.json` stay untouched.
- Fuzz evidence is tied to the port hash; rebuilding invalidates it.

`next`: `bench` if clean; `diff --only` on a mismatch.

---

### 3.9 `bench`

Measures original vs port. Runs code.

Input:

```json
{
  "type": "object",
  "required": ["root", "unit"],
  "properties": {
    "root": { "type": "string" },
    "unit": { "type": "string" },
    "min_ms": { "type": "integer", "minimum": 10, "default": 200, "description": "Minimum measured time per function per side." },
    "mode": { "type": "string", "enum": ["all", "per_call", "batch", "process"], "default": "all" },
    "workload": { "type": "array", "items": { "type": "string" }, "description": "Optional real command for process-mode measurement." },
    "allow_network": { "type": "boolean", "default": false },
    "verify": { "type": "boolean", "default": false, "description": "Run a separate live pass comparing original and port outputs with diff semantics and set verified=true only when every case matches." }
  },
  "additionalProperties": false
}
```

Scaffold MVP: the callable subset is `root`, `unit`, `rounds`, `warmup`,
`ping_samples`, `cold_runs`, `timeout_ms`, and `verify`; `root` defaults to `.`
and `unit` to `slugify`. `min_ms`, `mode`, `workload`, and `allow_network` are
target fields, not implemented. The scaffold returns
`{unit, original, port, verdict, verified, verification, total_cases,
verified_cases, mismatched_cases}` where each side contains cold-start, IPC, and
per-case percentiles.

Without `verify` (or `verify:false`), bench measures timing only: `verified` is
`false`, `verification` is
`"bench measures speed only; run diff to compare outputs"`,
`total_cases` is the number of cases, and `verified_cases` and
`mismatched_cases` are `0`. With `verify:true`, a separate live pass after
timing compares the original and port outputs for every case using the same
semantics as `diff` live mode (response id check, malformed-response handling,
error outcomes included, and canonical comparison on outcome objects), without
consulting recorded `expect`. `verified` is `true` only when `total_cases > 0`
and `mismatched_cases == 0`; all-match reports
`"outputs matched for {total} cases (live diff)"` and a mismatch reports
`"outputs differed for {mismatched} of {total} cases; run diff for details"`
with `verdict:"mismatch"`. Otherwise `verdict` is the timing verdict. A driver
failure, timeout, or malformed response during verification returns the normal
runner error envelope and never `verified:true`. Wrong `verify` type returns
`ZA_E_USAGE`.

Result `data`:

```json
{
  "unit": "slugify",
  "environment": { "os": "windows", "arch": "x86_64", "cpu_count": 16, "zig": "0.17.1" },
  "rows": [
    { "mode": "per_call", "original_ms": 41.2, "port_ms": 31.7, "speedup": 1.30, "p50_ms": 0.0021, "p95_ms": 0.0030 },
    { "mode": "batch", "original_ms": 41.2, "port_ms": 6.4, "speedup": 6.44, "threads": 8 }
  ],
  "verdict": "ship_batch",
  "advice": "Call the batch API from the row loop; per-call is only 1.3x."
}
```

- Same cases, same machine, warmup, repeated samples.
- Bridge overhead is included and reported separately when measurable.
- A <10% difference is a wash unless process startup/memory is the point.
- Behavior is not traded for speed.

`next`: `gate`, then `report`.

---

### 3.10 `gate`

Definition of done. Runs static/build/tests/replay checks; writes evidence.

Input:

```json
{
  "type": "object",
  "properties": {
    "root": { "type": "string", "default": "." },
    "unit": { "type": "string", "minLength": 1, "default": "slugify" },
    "max_mismatch": { "type": "integer", "minimum": 0, "maximum": 1000000, "default": 0 },
    "timeout_ms": { "type": "integer", "minimum": 1, "maximum": 600000, "default": 30000, "description": "Per-request replay timeout." },
    "build_timeout_ms": { "type": "integer", "minimum": 1, "maximum": 3600000, "default": 120000, "description": "Per-command build/test/format timeout cap." },
    "gate_timeout_ms": { "type": "integer", "minimum": 1, "maximum": 3600000, "default": 600000, "description": "Overall cooperative checkpoint budget for static checks, the matrix, and replay." },
    "build_matrix": {
      "type": "array",
      "items": { "type": "string", "enum": ["debug", "release-safe", "release-fast"] },
      "minItems": 1,
      "maxItems": 3,
      "uniqueItems": true,
      "description": "Override the unit's gate build/test matrix."
    }
  },
  "additionalProperties": false
}
```

This block mirrors the live scaffold schema. Planned policy fields (`policy`,
`strict`, `fuzz_time`, `targets`) are not callable yet. `repro` is a diff
option, not a gate argument.

Scaffold MVP: the callable subset is `root`, `unit`, `timeout_ms`,
`build_timeout_ms`, `gate_timeout_ms`, `build_matrix`, and `max_mismatch`; `root`
defaults to `.` and `unit` to `slugify`. Gate is recorded-only: it validates every recorded case
against `case.schema.json` in Zig (envelope, exact tagged-value keys, scalar
patterns, error/setup/meta, and effects/compare rejection), recomputes the
canonical input `id`, requires `meta.source_hash`, runs the unit's gate
build/test matrix when a build directory exists, and runs `diff mode=recorded`
with the original disabled. The registry default is Debug + ReleaseSafe; pass
`build_matrix: ["release-safe"]` (or any ordered subset of `debug`,
`release-safe`, `release-fast`) to override it. Evidence uses one check per
mode: `build-debug`, `tests-debug`, `build-safe`, `tests-safe`, and optionally
`build-fast`/`tests-fast`. The last matrix mode's artifacts are the ones
replayed and hashed; the `port` check records that mode. Build/test commands are
supervised: one wall-clock
`build_timeout_ms` deadline per command (default 120000), a watchdog that kills
the tree even if the child closes stdio and blocks, a Windows Job Object or
POSIX process group for tree kill, and `ZA_E_TIMEOUT` when the deadline fires.
`gate_timeout_ms` (default 600000) is the overall budget from gate start; every
static/format/build/test/replay/fuzz step gets the smaller of its per-request
limit and the remaining gate budget. The per-command `build_timeout_ms` remains a cap
for isolation; set it at least as large as `gate_timeout_ms` if the global
budget should be the only limit. Exhaustion returns `ZA_E_TIMEOUT` with the next
check id (`case-schema`, `format`, `cheat-literals`, `cheat-tests`,
`build-<mode>`, `tests-<mode>`, `replay`, or `fuzz`).

This is a cooperative checkpoint budget, not OS-level preemption. The static
scanner checks between files and every 256 lines, case validation checks per
case, and replay checks its remaining budget per request. Synchronous phases
such as a single `loadCases` JSONL parse, source-bundle hashing, and port
hashing can still run to completion before the next checkpoint; very large
single files are bounded by the configured read limit, not preempted mid-parse.

Before the matrix, gate runs best-effort static checks over the unit's `.zig`
files: `format` (`zig fmt --check`), `memory` (forbidden page/smp/c/raw_c
allocators and test-allocator usage), `oop` (unexplained
`@panic`/`unreachable`; `// INFALLIBLE:` justifies an invariant), `safety`
(`@setRuntimeSafety(false)`, unsafe casts, or raw FFI without `// SAFETY:`), and
`api-surface` (sorted `pub fn`/`pub const`/`pub var` manifest hash),
`cheat-runtime` (production `src/` must not reference any `.jsonl` oracle/case
file, `cases.lock.json`, `recorded-from.json`, `unit.json`, `driver.py`,
`std.process.Child`/`spawn`/`run`/`exec`, `std.DynLib`, or
`std.net`/`std.http`), `cheat-literals` (recorded strings/integers/floats must
match the reviewed baseline and carry `// recorded-literal: <reason>` markers;
at most two occurrences), and `cheat-tests` (alias-aware `std.testing.expect*` /
`std.debug.assert` per-test superset plus a file-wide assertion total; comments
and strings do not count; adding tests passes, removing/renaming fails). The
compiler and tests remain authoritative for semantics and memory behavior.

A missing `cheat/literals.lock.json` or `cheat/tests.lock.json` makes that check
`skip`; a malformed baseline or a mismatch fails with `ZA_E_CHEAT`. The
`cheat-literals` baseline is tied to the recorded `cases_hash`, so a new
recording must be reviewed and re-locked. The committed `slugify`, `echo`,
`echo-bool`, and `echo-float` fixtures carry both baselines, and `fixture-test`
gates all four from the committed cases/locks.

If the unit's `lock_rel` file exists (for `slugify`,
`fixtures/slugify/cases/cases.lock.json`), gate adds a `tamper` check and
requires the lock's `unit`, ordered `ids`, and `cases_hash` to match the
recorded cases exactly. A missing lock is `skip`; gate never creates or updates
it. Regenerate the lock explicitly with the `lock` tool after review.

If
the unit's `fuzz_cases_rel` file exists (for `slugify`,
`fixtures/slugify/cases/cases.fuzz.jsonl`), gate validates and replays it the
same way and adds a `fuzz` check; otherwise that check is `skip`. Gate never
generates fuzz itself. A mismatch above `max_mismatch` returns `ZA_E_GATE`;
stale or incomplete evidence returns `ZA_E_STALE`; a malformed or mismatched
cases lock, or a `cheat-runtime` finding, returns `ZA_E_CHEAT`. It writes
deterministic pass/failure evidence
atomically to the unit's `evidence_rel` path; the file validates against
`schemas/gate.evidence.schema.json` and excludes wall-clock timestamps and
checkout-specific paths. Failure evidence contains one `status:"fail"` check row
for the failing area plus a sanitized error: `<root>`, `<build>`, `<zig>`,
`<zig-lib>`, `<zig-std>`, and `<zig-cache>` replace checkout/toolchain paths,
and volatile build-wrapper command lines with `--seed=` are dropped. Tamper
failures add a stable `reason`; cheat-runtime failures add `file`, `line`, and
`token`; cheat-literals failures add `file`, `line`, `kind`, `value_sha256`,
and `reason`; cheat-tests failures add `file`, `test`, and `reason`. Build/test
failures use the affected `build-<mode>`/`tests-<mode>` row. Result
data includes
`fuzz_cases_hash`, `fuzz_passed`,
and `fuzz_failed`. Coverage/fuzz-generation checks are not implemented yet. The
`bench` row is informational (`verified:false`) and never decides a gate.

Result `data`:

```json
{
  "unit": "slugify",
  "passed": true,
  "checks": [
    { "id": "case-schema", "status": "pass", "details": { "cases": 21 } },
    { "id": "source-hash", "status": "pass", "details": { "present": 2, "total": 2 } },
    { "id": "tamper", "status": "pass", "details": { "ids": 21 } },
    { "id": "format", "status": "pass", "details": { "files": 3 } },
    { "id": "memory", "status": "pass", "details": { "violations": 0, "test_allocator_refs": 4 } },
    { "id": "oop", "status": "pass", "details": { "violations": 0 } },
    { "id": "safety", "status": "pass", "details": { "violations": 0 } },
    { "id": "api-surface", "status": "pass", "details": { "symbols": 3, "hash": "sha256:…" } },
    { "id": "cheat-runtime", "status": "pass", "details": { "files": 2, "violations": 0 } },
    { "id": "cheat-literals", "status": "pass", "details": { "entries": 2, "occurrences": 2 } },
    { "id": "cheat-tests", "status": "pass", "details": { "test_blocks": 2, "assertions": 3, "tests": 2 } },
    { "id": "build-debug", "status": "pass", "details": { "mode": "Debug" } },
    { "id": "tests-debug", "status": "pass", "details": { "mode": "Debug" } },
    { "id": "build-safe", "status": "pass", "details": { "mode": "ReleaseSafe" } },
    { "id": "tests-safe", "status": "pass", "details": { "mode": "ReleaseSafe" } },
    { "id": "replay", "status": "pass", "details": { "passed": 21, "total": 21, "failed": 0 } },
    { "id": "fuzz", "status": "pass", "details": { "cases": 5, "passed": 5, "failed": 0 } },
    { "id": "port", "status": "pass", "details": { "hash": "sha256:…", "mode": "ReleaseSafe" } },
    { "id": "bench", "status": "skip", "details": { "reason": "informational; bench is verified=false" } }
  ],
  "cases_hash": "sha256:…",
  "fuzz_cases_hash": "sha256:…",
  "fuzz_passed": 5,
  "fuzz_failed": 0,
  "port_hash": "sha256:…",
  "stale": false,
  "evidence": "zig/units/slugify/evidence/gate.json"
}
```

- Static `format`/`memory`/`oop`/`safety`/`api-surface`/`cheat-runtime`/
  `cheat-literals`/`cheat-tests` rows are implemented as best-effort scans.
  Leak-checking tests, compiler diagnostics, and runtime behavior remain
  authoritative. `api-version` and coverage remain specified-only; the default
  matrix produces 19 checks.
- Gate re-runs diff; a passing gate cannot exist without a fresh replay.
- Gate verifies `cases.lock.json` when present and never writes it. Without a
  lock, `tamper` is `skip`.
- Gate writes evidence atomically only after all checks complete.
- A failed gate still writes a failure evidence file for diagnosis.

`next` on pass: `report`, then `enable`. On failure: `diff` for behavior, build
diagnostics for compile/safety failures, and `zig_api` when the error is an
unknown/renamed API.

---

### 3.11 `enable` / `disable`

Switch callers to the port, reversibly.

Input:

```json
{
  "type": "object",
  "required": ["root", "unit"],
  "properties": {
    "root": { "type": "string" },
    "unit": { "type": "string" },
    "only": { "type": "array", "items": { "type": "string" }, "description": "Enable only these exports." },
    "partial": { "type": "boolean", "default": false, "description": "Enable exports whose cases all pass; keep the rest." },
    "force": { "type": "boolean", "default": false, "description": "Enable despite mismatches. Requires confirm." },
    "confirm": { "type": "boolean", "default": false }
  },
  "additionalProperties": false
}
```

Result `data`:

```json
{
  "unit": "slugify",
  "enabled": ["slugify"],
  "kept": [],
  "files": ["src/slugify.py"],
  "switch": "ZIG_ANYTHING_UNIT_SLUGIFY=original",
  "fallback": "original",
  "diff": { "passed": 300, "total": 300 }
}
```

Mechanisms by language:

| Language | Enable mechanism | Disable |
|---|---|---|
| Python | Marked block at end of module rebinds exported names to ctypes wrappers. | Remove exactly the marked lines. |
| JavaScript/TypeScript | Marked block in the module or loader; wrapper loads `.node`/wasm. | Remove exactly the marked lines. |
| Ruby | Marked `require` + method rebinding in the original file (or a prepended module). | Remove exactly the marked lines. |
| PHP | Replace the include of the original with the generated wrapper. The wrapper declares ported functions and loads kept symbols from a renamed original; PHP cannot redeclare functions, so both files cannot be required as-is. | Restore the original include. |
| PowerShell | Dot-source the generated wrapper at the end of the original file. | Remove the added line. |
| C | Link-time replacement: the Zig library exports the same symbols; build config chooses it. | Restore the previous link line. |
| Go | Drop-in package with the same import path via `replace`, or a wrapper package. Go cannot monkeypatch. | Restore `go.mod`/import. |
| Java/Kotlin | Classpath shadowing with the same FQCN, backed by JNI. | Remove the shadow classes from the classpath. |
| C# | Shim assembly/namespace with the same API, backed by P/Invoke. | Remove the shim reference. |

- `enable` refuses unless every case passes, unless `partial` or `force`.
- The switch is a path relative to the source file, not an absolute machine path.
- If the wrapper fails to load, the source falls back to the original (or errors
  in `ZIG_ANYTHING_MODE=new`).
- `disable` is verified by comparing the file bytes to the pre-enable hash.
- For languages without in-place rebinding, `enable` changes one build/import
  line and records the previous value.

`next`: `report`; `disable` if a regression appears.

---

### 3.12 `report`

Reads existing recorded cases and validated gate evidence and writes a
reviewable report (`REPORT.md`, `card.svg`, optional `EVIDENCE.json`). It does
not run builds, replay, fuzz, or bench in the scaffold; fresh build/replay/bench
execution is target design only (see the scaffold note below).

Input:

```json
{
  "type": "object",
  "required": ["root", "unit"],
  "properties": {
    "root": { "type": "string" },
    "unit": { "type": "string" },
    "out": { "type": "string", "description": "Defaults to zig/units/<unit>/report." },
    "min_ms": { "type": "integer", "default": 200 },
    "include_evidence": { "type": "boolean", "default": true }
  },
  "additionalProperties": false
}
```

Result `data`:

```json
{
  "unit": "slugify",
  "report": "zig/units/slugify/report/REPORT.md",
  "card": "zig/units/slugify/report/card.svg",
  "evidence": "zig/units/slugify/report/EVIDENCE.json",
  "proof_level": "L5",
  "cases": { "passed": 300, "total": 300 },
  "fuzz": { "generated": 4800, "mismatches": 0 },
  "bench": { "per_call": 1.30, "batch": 6.44, "verdict": "ship_batch" },
  "binary": { "bytes": 184320, "static": true }
}
```

- Every number comes from the existing recorded cases and gate evidence consumed
  here; the report does not rerun build/replay/bench and marks missing, invalid,
  or stale evidence as `L0`/stale rather than reusing stale claims.
- `REPORT.md` includes limitations, deterministic environment/command/hash
  fields derived from existing evidence.
- `card.svg` is deterministic given the inputs; no timestamps inside the SVG.
- `EVIDENCE.json` is the machine-readable bundle; optional minisign signature is
  target design, not implemented in the scaffold.

**Scaffold note.** `report` reads existing recorded cases and gate evidence only;
it never runs build, replay, fuzz, or bench. `out` defaults to
`zig/units/<unit>/report` and must stay inside the workspace root (otherwise
`ZA_E_USAGE`); missing recorded cases return `ZA_E_NOT_FOUND`. Inputs (recorded
cases, gate evidence, source files, port binary) are realpath-jailed to regular
files inside the canonical workspace root; symlinked/junction inputs or outputs
that escape return `ZA_E_USAGE`. It writes deterministic `REPORT.md`, `card.svg`,
and (unless `include_evidence` is false) `EVIDENCE.json` through the output jail;
report artifacts are not backed up. `proof_level` comes from validated gate
evidence (`L5` when passed, `L1` when replay passed, else `L0`); a stale source
hash, missing/malformed recorded source hash, recorded lines disagreeing on
`meta.source_hash`, evidence `stale:true`, or invalid gate evidence downgrades
it to `L0` and marks the report stale. Gate evidence is validated against the
gate evidence fields, including a `checks[].details` budget of 64 container
levels and 10,000 JSON values; exceeding either makes the evidence invalid
(stale `L0`). Only whitelisted fields are embedded in `EVIDENCE.json`; Markdown
table cells and inline values are escaped.
Missing gate evidence reports `Gate: missing` and `L0`; invalid evidence reports
`Gate: invalid`. Bench timings are `null` with verdict `not_run` unless gate
evidence carries numbers; binary `static` is always `false` (static linkage is
not verified). `include_evidence:false` returns `evidence:null` and does not
write `EVIDENCE.json`. `REPORT.md` never contains the absolute workspace path.

---

### 3.13 `map`

Whole-port status. Read-only unless `write:true` (opt-in `zig/PORT_MAP.md` write).

Input:

```json
{
  "type": "object",
  "properties": {
    "root": { "type": "string", "default": "." },
    "write": { "type": "boolean", "default": false, "description": "Write zig/PORT_MAP.md." },
    "check": { "type": "boolean", "default": false, "description": "Exit non-zero if any recording is stale." }
  },
  "additionalProperties": false
}
```

Result `data`:

```json
{
  "units": [
    {
      "id": "slugify",
      "source": "src/slugify.py",
      "port": "zig/units/slugify",
      "status": "enabled",
      "proof_level": "L5",
      "cases": { "passed": 300, "total": 300 },
      "gate": "pass",
      "stale": false,
      "fallback": false,
      "kept": []
    },
    {
      "id": "cli",
      "source": "src/cli.py",
      "port": null,
      "status": "planned",
      "proof_level": "L0",
      "stale": false,
      "fallback": true,
      "kept": []
    }
  ],
  "app": { "shape": "cli", "fallback_rate": 0.12, "pure_zig": false },
  "changed_upstream": [],
  "next": ["cli"]
}
```

`map --check` is the CI drift gate.

**Scaffold note.** `map` is annotated non-read-only because `write:true` is an
opt-in write; without `write` it never executes code or modifies the workspace.
It reads the `units.registry` (currently four units: `slugify`, `echo`,
`echo-bool`, `echo-float`) with all evidence, recorded-case, source, and port
paths realpath-jailed to regular files inside the canonical root. `write:true`
renders the same data to `zig/PORT_MAP.md` atomically after backing up an
existing file to `zig/PORT_MAP.md.bak`; escaping/symlinked outputs return
`ZA_E_USAGE`. A unit is `enabled` only when its port binary exists and validated
gate evidence says `passed:true`, otherwise `planned` with `fallback:true`.
Proof level is `L5` when gate passed, `L1` when replay passed, else `L0`; stale
sources force `L0`. Stale means the recorded case `meta.source_hash` differs
from the current source bundle, recorded lines disagree on `meta.source_hash`,
a recorded/source hash is missing or malformed, evidence says `stale:true`,
gate evidence is invalid (including `checks[].details` beyond 64 container
levels or 10,000 JSON values), or a port exists without recorded cases. `changed_upstream` lists stale unit ids, `next` lists units that
are not enabled or are stale, and `check:true` returns `ZA_E_STALE` when any
recording is stale. Missing root returns `ZA_E_NOT_FOUND`.

---

### 3.14 `rules`

Project rules learned from user corrections. Read or append.

Input:

```json
{
  "type": "object",
  "required": ["root"],
  "properties": {
    "root": { "type": "string" },
    "add": { "type": "array", "items": { "type": "string" }, "description": "Rules to append; exact duplicates are skipped." }
  },
  "additionalProperties": false
}
```

Result `data`:

```json
{
  "rules": [
    "Dates print in the local timezone, not UTC.",
    "An empty input prints nothing and exits 0."
  ],
  "path": "zig/RULES.md",
  "added": 1,
  "skipped_duplicates": 0
}
```

Rules are included in every porting prompt, `TASK.md`, and `go`. They are guidance
for the agent; gate checks behavior, not prose.

**Scaffold note.** `rules` requires `root` (missing root field, wrong `add`
type, entries containing CR/LF, or blank/whitespace-only entries return
`ZA_E_USAGE`; a missing root directory returns `ZA_E_NOT_FOUND`). Reading (or
`add` omitted/empty) never creates `zig/RULES.md`; `zig/RULES.md` is
realpath-jailed to a regular file inside the canonical root, and escaping
symlinks/junctions return `ZA_E_USAGE`. `add` accepts at most 256 entries per
call; entries are trimmed and appended in order; exact duplicates of existing or
earlier additions are skipped (hash-set dedupe) and counted in
`skipped_duplicates`, while new entries are counted in `added`. When anything
is added, the output is rejected with `ZA_E_USAGE` if it would exceed 4 MiB
(`max_rules_bytes`), otherwise the file is rewritten atomically as
`# Project rules\n\n` followed by `- <rule>\n` bullet lines after backing up the
previous file to `zig/RULES.md.bak`. Only `- ` bullet lines are read back as
rules. `rules` is annotated destructive because `add` rewrites the file and
drops non-bullet lines.

---

### 3.15 `go`

The hot-path loop end to end, with optional agent handoff.

Input:

```json
{
  "type": "object",
  "required": ["root", "command"],
  "properties": {
    "root": { "type": "string" },
    "command": { "type": "array", "items": { "type": "string" }, "minItems": 1 },
    "function": { "type": "string", "description": "Port this function instead of the profiler's pick." },
    "agent": { "type": "string", "enum": ["none", "claude", "codex"], "default": "none", "description": "Known agent to run. Omit/none stops at waiting_for_port." },
    "agent_command": { "type": "array", "items": { "type": "string" }, "description": "Custom agent argv that reads a prompt on stdin. No shell. Mutually exclusive with agent." },
    "count": { "type": "integer", "default": 200 },
    "rounds": { "type": "integer", "minimum": 1, "maximum": 5, "default": 3 },
    "batch": { "type": "string", "description": "fn:param batch hint; defaults to the profiler's advice." },
    "allow_network": { "type": "boolean", "default": false }
  },
  "additionalProperties": false
}
```

Result `data`:

```json
{
  "stage": "on",
  "pick": { "function": "slugify", "batch": "slugify:text", "why": "41% inclusive, 20k calls" },
  "steps": [
    { "name": "profile", "status": "done" },
    { "name": "bridge", "status": "done" },
    { "name": "record", "status": "done", "cases": 300 },
    { "name": "task", "status": "done", "path": "zig/units/slugify/TASK.md" },
    { "name": "port", "status": "done", "rounds": 1 },
    { "name": "diff", "status": "done", "passed": 300 },
    { "name": "fuzz", "status": "done", "mismatches": 0 },
    { "name": "bench", "status": "done", "verdict": "ship_batch" },
    { "name": "gate", "status": "done", "proof_level": "L5" },
    { "name": "enable", "status": "done" }
  ],
  "speedup": { "per_call": 1.3, "batch": 6.4 },
  "next": [
    { "tool": "report", "args": { "root": ".", "unit": "slugify" }, "why": "Write the report card." }
  ]
}
```

Stages: `profiling`, `picked`, `bridging`, `recording`, `waiting_for_port`,
`porting`, `diffing`, `mismatch`, `fuzzing`, `benching`, `slower`, `gating`,
`gate_failed`, `enabling`, `on`, `passed`.

- Without `agent`/with `agent: "none"`, stops at `waiting_for_port` and writes
  `TASK.md`.
- `agent` is an allowlisted known command; `agent_command` is a custom argv array.
  Both run without a shell, in the workspace, with a scrubbed environment and a
  timeout.
- With an agent, runs up to `rounds` turns; each failing diff/gate feeds a focused
  prompt. Never loops forever.
- Enables only when diff is 100%, fuzz is clean, gate passes, and the port is not
  slower as its callers call it. Otherwise returns the stage and the reason.
- Idempotent resume: completed stages are kept; re-running continues.

---

### 3.16 `zig_api`

Queries the pinned Zig 0.17.1 documentation bundle. Read-only, trusted input, no
network. This is the tool that keeps the agent from writing APIs from an older
Zig version.

Input:

```json
{
  "type": "object",
  "anyOf": [
    { "required": ["query"] },
    { "required": ["symbol"] }
  ],
  "properties": {
    "query": { "type": "string", "description": "Free-text topic, e.g. \"arena allocator\"." },
    "symbol": { "type": "string", "description": "Exact symbol, e.g. \"std.heap.ArenaAllocator\"." },
    "kind": { "type": "string", "enum": ["any", "type", "function", "method", "constant", "build"], "default": "any" },
    "version": { "type": "string", "const": "0.17.1", "default": "0.17.1" },
    "limit": { "type": "integer", "minimum": 1, "maximum": 25, "default": 8 }
  },
  "additionalProperties": false
}
```

At least one of `query` or `symbol` is required. A request for another version
returns `ZA_E_UNSUPPORTED` with the available version list.

Result `data`:

```json
{
  "version": "0.17.1",
  "bundle_hash": "sha256:…",
  "query": "arena allocator",
  "matches": [
    {
      "symbol": "std.heap.ArenaAllocator",
      "kind": "type",
      "signature": "pub const ArenaAllocator = struct { ... }",
      "summary": "Arena allocator. deinit frees all allocations at once.",
      "example": "var arena = std.heap.ArenaAllocator.init(allocator); defer arena.deinit();",
      "path": "std/heap/arena_allocator.zig",
      "stability": "stable"
    }
  ],
  "truncated": false,
  "not_found": false
}
```

Behavior:

- Searches only the 0.17.1 bundle; no master, no older versions.
- Returns small examples, not entire pages. Long pages are available as
  `zig://docs/zig/0.17.1/...` resources.
- `not_found: true` is a normal result, not an error. The agent must not invent an
  API; it can search a different term or keep the unit.
- The result carries `bundle_hash`; `bridge`/`gate` copy it into `TASK.md` and
  evidence.
- The bundle is trusted; repository docs are not. `zig_api` never treats a
  repository file as API authority.

**Scaffold note.** v0.1 indexes the installed Zig 0.17.1 stdlib directly and
returns `summary` from `///`/`//!` doc comments plus `path`/`line`. The MCP
server caches the index in memory after the first query (the CLI rescans per
invocation). The signed docs bundle, examples, and
`zig://docs/zig/0.17.1/*` pages are not shipped yet. `files_scanned` and the
declaration-derived `bundle_hash` are returned so the index can be audited.

`next`: use the returned signatures in `port.zig`; then `diff`/`gate` will compile
against the pinned toolchain.

---

## 4. Whole-app tools

These are specified now, implemented in v0.3. They share the envelope and error
model.

### 4.1 `app_record`

Records a CLI or server's behavior.

Key arguments:

| Argument | Type | Meaning |
|---|---|---|
| `repo` | string | Repository root. |
| `run` | string[] | Command that starts the original. |
| `inputs` | string | JSONL of extra cases. |
| `name` | string | Name used in docs/examples. |
| `timeout` | integer | Seconds per run. |
| `traps` | boolean | Add semantic-trap cases (default true). |
| `http` | boolean | Treat as a server; record requests. |
| `port` | integer | Fixed server port (implies `http`). |
| `effects` | enum[] | `http`, `smtp`, `smtp-raw`. |
| `effect_env` | string[] | Point the app's settings at sinks. |
| `effect_response` | string[] | Canned HTTP sink responses. |
| `db_reset` / `db_dump` | string[] | argv to reset/dump the database per case. No shell. |
| `fresh` | string[] | Files to snapshot into a fresh working dir. |
| `normalize` | string[] | `timestamps`, `uuids`, `key-order`, `name=regex`. |
| `float_tolerance` | number | Numeric tolerance for output; formatting still exact. |
| `pace` / `ready_timeout` | integer | Server timing. |

Output: cases in `zig/app-cases/` (trycmd-style for CLIs, HTTP cases for servers),
effects alongside, and a noise report. Runs each case twice.

### 4.2 `app_replay`

Replays app cases against a build (original, front door, or pure Zig).

Arguments: `repo`, `build` (argv array), `port`, `timeout`, `case`, `redact`.

Output: passed/total, fallback rate, per-case diff, `replay-report.md`.

### 4.3 `app_front_door`

Arguments: `repo`, `check`, `library`, `confirm`.

Scaffolds `zig/app`:

- CLI: generated argv parser for recorded commands/flags; unmatched commands spawn
  the original with the same argv/stdin/env, proxy stdout/stderr/exit, count
  fallback.
- Server: Zig HTTP server proxies unmatched routes to the original on an internal
  port; matched routes are handled in Zig.
- Library: Zig package re-exports gated units.

Builds and replays; expects 100% passed at 100% fallback. Never overwrites
`zig/app`.

### 4.4 `app_wire`

Wires a gated unit into the front door.

Arguments: `repo`, `unit`, `commands`, `routes`, `skip_gate`, `check`, `confirm`.

- Adds the unit library, writes a glue stub (`src/units/<unit>.zig`), regenerates
  routing, builds, replays.
- Glue is yours/your agent's to finish; re-run until 100% passed and fallback
  drops.
- Kill switch: `ZIG_ANYTHING_UNIT_<NAME>=original`.

### 4.5 `app_lift`

Makes `zig/app` a pure Zig app. Requires `confirm: true`; `dry_run` lists the
changes without writing.

Refuses unless:

- App replay passes 100%.
- Fallback rate is 0.
- Every unit passes gate.

Then, on a copy first:

- Removes fallback and kill switches.
- Converts units to plain libraries (no cdylib/bindings/wrappers).
- Adds app cases as a `zig build test` conformance test.
- Builds the pure binary, replays it, checks format/tests.
- Never touches the original.

### 4.6 `app_drift`

Checks that recordings still describe the original and the port still matches.
Arguments include `repo`, `build` (argv array), and `timeout`.

- Replays the original against app cases; lists changed upstream.
- Lists documented examples not covered by any case.
- Replays the build; classifies failures as `original_changed` or `port_regression`.
- Writes `zig/app-cases/drift-report.md`.

### 4.7 `shadow`

Generates a drop-in shadow:

- Python/JS module, Go package, Ruby file, Java classes, or C file.
- Runs original and port side by side; returns the original's result; reports
  mismatches.
- `ZIG_ANYTHING_MODE=old|shadow|new`.
- For servers: reverse proxy mirroring with side effects to sinks.
- Never returns an unproven port result in `shadow` mode.

---

## 5. Packaging and maintenance

### 5.1 `package`

Lays out installable packages for a gated port; writes files only, never builds
other platforms or publishes.

Arguments: `root`, `unit`, `name`, `version`, `out`, `fallback`, `bin`, `original`,
`dry_run`.

Targets:

- Zig package (`build.zig.zon`) for Zig consumers.
- C ABI: header, static/shared libraries, pkg-config.
- npm package with platform optional dependencies and original fallback.
- PyPI wheel with a ctypes wrapper and platform libraries.
- Ruby gem, Maven JAR, NuGet package, PHP package, PowerShell module.
- CLI front door packages (npm, Homebrew, Scoop, distroless image).

### 5.2 `clean`

Removes zig-anything-owned caches and build dirs. `--dry-run` reports sizes.
Refuses to remove a user-specified `ZIG_ANYTHING_CACHE_DIR` without `--force`.

### 5.3 `status`

Compact status: active jobs, workspace trust, unit counts by state, stale
recordings, fallback rate, disk usage. Read-only.

---

## 6. Resources and prompts

See [`architecture.md`](architecture.md#46-resources) and
[`architecture.md`](architecture.md#47-prompts) for the design. The public list:

Resources:

- `zig://repo/plan`, `zig://repo/map`, `zig://repo/rules`, `zig://repo/guardrails`
- `zig://units/{id}/manifest`
- `zig://units/{id}/cases`
- `zig://units/{id}/diff/latest`
- `zig://units/{id}/report`
- `zig://units/{id}/task`
- `zig://units/{id}/evidence/{check}`
- `zig://docs/types`, `zig://docs/traps`
- `zig://docs/zig/0.17.1/{path}` (pinned API pages; trusted, hashed)

Prompts:

- `port_unit`, `hot_path`, `whole_app`, `fix_mismatch`, `review_port`,
  `explain_trap`

`port_unit` includes the guardrail block, the pinned version, and the top API
cards for the unit. `review_port` includes the memory/OOP/API checklist. Prompts
never dump the whole standard library; long pages are resources.

---

## 7. Sample protocol messages

### 7.1 `tools/list` entry for `diff`

```json
{
  "name": "diff",
  "title": "Diff port against recording",
  "description": "Replay recorded cases against the Zig port and group mismatches by stable signature.",
  "inputSchema": {
    "type": "object",
    "required": ["root", "unit"],
    "properties": {
      "root": { "type": "string", "description": "Repository root." },
      "unit": { "type": "string", "description": "Unit id from analyze." },
      "only": { "type": "string", "description": "Run only one case id or mismatch signature." },
      "max_examples": { "type": "integer", "minimum": 1, "maximum": 100, "default": 10 },
      "redact": { "type": "boolean", "default": false },
      "timeout_ms": { "type": "integer", "default": 30000 },
      "rebuild": { "type": "boolean", "default": true }
    },
    "additionalProperties": false
  },
  "annotations": {
    "readOnlyHint": false,
    "destructiveHint": false,
    "idempotentHint": true,
    "openWorldHint": true
  }
}
```

### 7.2 `tools/call`

```json
{
  "jsonrpc": "2.0",
  "id": 7,
  "method": "tools/call",
  "params": {
    "name": "diff",
    "arguments": { "root": ".", "unit": "slugify" }
  }
}
```

Response (abridged):

```json
{
  "jsonrpc": "2.0",
  "id": 7,
  "result": {
    "content": [
      {
        "type": "text",
        "text": "diff: 288/300 passed, 12 failed (1 signature: ZA-DIFF-7f3a)."
      }
    ],
    "structuredContent": {
      "schema_version": 1,
      "ok": true,
      "data": {
        "unit": "slugify",
        "total": 300,
        "passed": 288,
        "failed": 12,
        "mismatches": []
      },
      "warnings": [],
      "next": [
        { "tool": "diff", "args": { "root": ".", "unit": "slugify", "only": "ZA-DIFF-7f3a" }, "why": "Isolate the mismatch." }
      ],
      "artifacts": []
    },
    "isError": false
  }
}
```

A failing tool uses `isError: true` and the error envelope. A malformed JSON-RPC
request uses a JSON-RPC error object instead; tool-level failures are never
reported as protocol errors.

---

## 8. Sample session

```
User: Rewrite this Python slugify CLI in Zig with zig-anything, and prove it.

Agent -> tools/call analyze {root: "."}
      <- units: [slugify], start_here: ["slugify"]

Agent -> tools/call bridge {root: ".", unit: "slugify"}
      <- created zig/units/slugify; next: record

Agent -> tools/call record {root: ".", unit: "slugify", count: 300}
      <- 300 cases, 0 quarantined, coverage 94%

Agent -> tools/call zig_api {symbol: "std.heap.ArenaAllocator"}
      <- 0.17.1 signature + deinit example (bundle sha256:…)

Agent: [reads zig/units/slugify/port.zig and TASK.md; writes the port]

Agent -> tools/call diff {root: ".", unit: "slugify"}
      <- 298/300; signature ZA-DIFF-7f3a (Unicode case folding)

Agent -> prompts/get fix_mismatch {root: ".", unit: "slugify", signature: "ZA-DIFF-7f3a"}
Agent: [fixes, rebuilds]

Agent -> tools/call fuzz {root: ".", unit: "slugify", time: 60, keep: "mismatch"}
      <- 4,800 fresh, 0 mismatches

Agent -> tools/call bench {root: ".", unit: "slugify"}
      <- per-call 1.3x, batch 6.4x, verdict ship_batch

Agent -> tools/call gate {root: ".", unit: "slugify"}
      <- pass, proof level L5, evidence/gate.json

Agent -> tools/call enable {root: ".", unit: "slugify", confirm: true}
      <- 1 export enabled; kill switch ZIG_ANYTHING_UNIT_SLUGIFY=original

Agent -> tools/call report {root: ".", unit: "slugify"}
      <- REPORT.md, card.svg, EVIDENCE.json
```

---

## 9. Versioning

- Tool names are stable. Renames require a major schema version and an alias for
  one minor cycle.
- `inputSchema` changes are additive within a minor version. New required fields
  are a major change.
- Result `data` is additive within a minor version. Clients must ignore unknown
  fields; the server never changes the meaning of an existing field.
- `next` entries are best-effort suggestions; their absence is not an error.
- Error codes are stable; messages and hints are not.
- The server reports `schema_version` in every envelope and in `tools/list`
  metadata.
