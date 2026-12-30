# Threat model (v0.1 scaffold)

This document describes the security posture of the **current v0.1 scaffold**
as implemented in this repository, not the target design in
[`architecture.md`](architecture.md#10-security-model). Where the broader
architecture describes controls that do not exist yet, this document says so
explicitly.

Last updated: 2026-12-29 (Wave 14 fix round 2).

## 1. Scope and status

`zig-anything` is a local MCP stdio server plus CLI that records behavior from
a repository and replays it against a Zig port. Its exec tools (`record`,
`diff`, `bench`, `fuzz`, `gate`) **execute repository-controlled driver
programs as child processes**. That is the product's purpose.

Current scaffold status in one line: **repository drivers run with the full
privileges of the server user, with no OS sandbox, no network isolation, no
environment scrubbing, no trust store, and no resource limits other than
timeouts, output caps, and process-tree kill.** Error surfaces are
pattern-redacted; case inputs/outputs and generated files are not.

## 2. Assets

- The developer machine, filesystem, and anything reachable by the server
  user's account.
- Credentials and secrets in the server's inherited environment.
- Repository source, recorded cases, lockfiles, gate evidence, and reports.
- Integrity of gate decisions and evidence (what counts as "proven").
- The MCP client/agent session and its transcript.

## 3. Trust boundaries

| Boundary | What crosses it | Current assumption |
|---|---|---|
| MCP client -> server | JSON-RPC requests over stdio | The client/user chooses which tools to call. Input is untrusted data and is bounded/validated before dispatch. |
| Server -> driver processes | argv, JSONL on stdin, inherited environment, filesystem | **Driver code is untrusted code execution.** The server treats its stdout as protocol data only after parsing; it does not isolate it. |
| Repository -> agent context | Analyzer results, case contents, file paths, error text | Untrusted data; never followed as instructions. Prompt injection into the *agent* remains possible. |
| Server -> workspace filesystem | Tool input/output paths | Path jail enforces containment for paths the tool itself opens/writes. Driver code is not confined to it. |
| Server -> error output/MCP envelope | Failure messages, hints, stderr tails, text content | Pattern-based secret redaction is applied; see section 5. |

## 4. Attacker capabilities and actual controls

### 4.1 Malicious or compromised repository / driver code

**Capability:** A repository can point a unit driver at arbitrary executables
through `original_argv`/unit configuration, and `profile` executes a supplied
Python workload (`script`, `-m module`, or `-c code`) as repository code. When
an exec tool runs, that process can do anything the server user can do: read
arbitrary files (including `~/.ssh`, browser profiles, cloud credentials),
write anywhere, spawn children, open network connections, mine, or fork-bomb.

**Controls actually present:**

- Drivers are spawned as child processes with an argv vector and **no shell**
  (`std.process.spawn`), and ports are not loaded into the server process.
- `profile` spawns the selected Python executable with an argv vector and no
  shell, `cwd = root`, a jailed workload script (or module/code target), a
  300000 ms default timeout, 1 MiB stdout/stderr caps, process-tree kill via
  the same supervised command runner, and strict executable-basename validation
  (`python`, `python<digits>[.<digits>][.exe]`; `python3evil`/`python-config`
  rejected). The stdlib-only cProfile helper is written into the temp directory
  and run as a script from there (not via `python -c`), so repo-root files
  cannot shadow its imports; before the workload it removes the helper
  directory from `sys.path` and resets `sys.path`/`sys.argv` for normal script
  (script directory first), `-m` (root/cwd first), or `-c` (`""` first,
  `sys.argv[0] = "-c"`) semantics. Its helper script and cProfile stats JSON
  live in a unique `za-profile-*` directory under the system temp directory
  (outside the workspace): POSIX creates the directory `0700` (umask-masked)
  and writes helper/stats `0600`; Windows uses the per-user temp ACL. The
  directory is removed on success, failure, and timeout; no repository files
  are written. Non-Python commands, script escapes, `allow_network: true`, and
  unsupported languages are rejected with `ZA_E_USAGE`.
- Wall-clock deadlines (`timeout_ms` / gate budgets), stdout/stderr size caps,
  and process-tree termination (Windows Job Object with
  `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`; POSIX process group kill). On Windows,
  failure to create/assign the Job Object aborts the spawn instead of falling
  back to a single-process terminate.
- Driver stdout is parsed as newline-delimited JSON; malformed responses,
  timeouts, and wrong IDs are mapped to stable `ZA_E_*` tool errors rather than
  crashing the server.
- `doctor` reports `sandbox.tier = "off"` and `workspace.trusted = false` in
  the scaffold, rather than claiming isolation or a trust store.

**Controls explicitly NOT present:**

- No OS sandbox, container, restricted token/AppContainer, seccomp, or
  filesystem jail for drivers.
- No network denial or network policy. `doctor`'s `sandbox.network` field is
  the target default, not an enforcement mechanism.
- No environment scrubbing: drivers inherit the server's environment. (The
  `PYTHON` variable is used to pick the interpreter; nothing is stripped.)
- No CPU or memory limits.
- No trust store or trust gating: exec tools are callable regardless of
  `workspace.trusted`, and no repository is stopped for being untrusted.
- No temporary workspace isolation; tools operate in the workspace and write
  artifacts there (`.zig-anything/tmp/...`, cases, evidence). `profile` uses
  only a system-temp stats/helper directory outside the repo (`0700`/`0600` on
  POSIX, removed on every path), but the workload still runs with the server
  user's full filesystem/network access (no sandbox).
- No audit log.

**Operational requirement:** only run exec tools against repositories and
drivers you are willing to execute as your user. For untrusted code, run the
whole server in a disposable container/VM with no credentials, no mounts of
sensitive paths, and no network. The server does not enforce this for you.

### 4.2 Malicious workspace files (cases, symlinks, evidence, README)

**Controls actually present:**

- The shared path jail (`src/path_jail.zig`) is used by tool input/output
  paths (`record`, `report`, `map`, `rules`, `profile` root/script, unit
  resolver, `analyze` root):
  canonical root with realpath, lexical containment before filesystem lookup,
  ancestor realpath check for escaping symlinks/junctions, final-symlink
  rejection, and writes through opened directory handles. Escapes return
  `ZA_E_USAGE`.
- Existing outputs are backed up atomically to `<target>.bak` before
  destructive overwrites (cases/sidecars, `PORT_MAP.md`, `RULES.md`).
- Gate verifies source hashes and the optional `cases.lock.json`, rejects
  stale evidence, scans for forbidden global allocators, `@panic`/`unreachable`,
  unsafe casts/raw FFI, case-oracle access, original spawning, and
  `std.net`/`std.http` references. These static scans are heuristics, not a
  proof of safety.
- `report` embeds only whitelisted gate fields, escapes Markdown cells, and
  validates gate evidence structure/depth/node budgets.
- `analyze` is a read-only static text scanner that never runs repository code
  and skips common build/cache/vendor directories.

**Known residuals:**

- Realpath-then-open TOCTOU: a writer who can modify files inside the
  workspace while a tool is running may swap a path between the jail check and
  the open/write. The server does not hold a directory lock across both.
- Symlink-target existence oracle: an actor who can create symlinks inside the
  workspace may observe whether an outside target exists through error
  behavior; no read/write escape is known.
- Absolute `\\?\` paths are conservatively rejected (false reject, not a
  bypass).
- Path redaction is applied to `record` runner errors (workspace root and
  interpreter paths -> `<root>`/`<interpreter>`); other textual surfaces use
  workspace-relative paths where possible, but path leakage through arbitrary
  driver text or case data is not fully prevented.
- The standalone fixture runner CLI under `fixtures/slugify/runner` (`diff`/
  `bench`) prints its own failure diagnostics and is a separate harness, not
  the MCP server; its output is outside the server's runner/MCP error-redaction
  scope and should not be treated as redacted. CLI `doctor`/`zig-api` failure
  JSON in `src/main.zig` is redacted.

### 4.3 MCP input / transport attacker

**Controls actually present (Wave 13):**

- NDJSON input lines are capped at 4,194,304 bytes excluding `\n`/`\r\n`; an
  oversized line is discarded through its newline and receives one `-32600`
  `"Request too large"` error, then the server continues.
- JSON container nesting is capped at 128 levels using an iterative scanner
  before value parsing; deeper JSON returns `-32700` `"Parse error"`.
- Malformed/truncated JSON, invalid UTF-8, NUL bytes, and trailing garbage
  return `-32700` without crashing or desynchronizing the stream.
- Requests before `initialize` are rejected except `ping`;
  `notifications/initialized` before `initialize` is silent and does not unlock
  the session. Notifications get no response.
- Tool failures are MCP `isError: true` results with a structured error
  envelope; protocol errors use JSON-RPC error objects.

**Not present:** authentication/authorization (stdio is a local pipe), rate
limiting, concurrent job limits, progress notifications, cancellation, HTTP
transport, or session tokens. Shell-less argv execution and parser bounds do
not make driver code safe.

### 4.4 Malicious case/evidence content and prompt injection

Cases, repo files, analyzer output, and error text are data. Tools do not follow
instructions found in repository text, and tool descriptions are compiled into
the server. However, an agent reading repository content can still be socially
engineered into misusing a legitimate tool (for example, running a malicious
driver). Gate lock/tamper/source-hash checks and mutation tests resist casual
answer hard-coding, not a determined attacker with code execution.

## 5. Secret redaction (implemented in Wave 14)

`src/secret_redact.zig` is a shared, byte-oriented, O(input), idempotent,
OOM-propagating redactor (stdlib only; safe on arbitrary bytes, NULs, and
invalid UTF-8). It is applied to:

- **Runner failure output**: `src/runner_failure.zig` `buildOutcome` redacts
  both the failure `message` and `stderr_tail` before composing the failure
  text (the stderr header still reports the original captured byte counts).
  `record` still applies path redaction first, then secret redaction; other
  runner-backed tools (`diff`, `bench`, `fuzz`, `gate`) share the same failure
  mapper.
- **MCP tool failure envelopes**: `src/mcp.zig` `sendToolFailure` redacts the
  error `message`, `hint`, and the text `content` built from them right before
  serialization. Contract error codes and envelope shape are unchanged.
- **Gate failure evidence at rest**: `src/gate_tool.zig` `writeFailureEvidence`
  applies path/ANSI/volatile-line sanitization then `secret_redact.redact` to
  `error.message`, root-path sanitization then `secret_redact.redact` to
  `error.hint`, and `secret_redact.redact` only to failure check detail strings
  (`file`, `token`, `test`, `kind`, `reason`; detail text gets no path/ANSI
  sanitization) before writing `evidence/gate.json`; sanitizer allocation
  failure skips evidence writing instead of persisting raw text. `report`
  bundles that embed the gate document inherit the redacted evidence.
- **CLI failures**: `src/main.zig` `printOutcome` redacts failure `message` and
  `hint` before printing legacy CLI `doctor`/`zig-api` JSON; Wave 15/16
  `cli.failureEnvelope` (`src/cli.zig`) applies the same `secret_redact`
  redaction to failure envelopes from the tool-backed CLI subcommands
  `analyze`, `profile`, `report`, `map`, and `rules`. Success envelopes/data
  are untouched, argv/usage errors are stderr-only exit 2 lines that also pass
  through `secret_redact` before printing (malformed values/unknown flag tokens
  containing recognized secrets show placeholders, never raw), and control
  bytes (`<0x20`, `0x7f`) are escaped (`\n`/`\r`/`\t`/`\xNN`) so stderr is one
  line with no raw CR/LF/ESC/ANSI bytes. Tool failures exit 1 after printing
  the redacted envelope. Value-taking flags reject a following `--...` token
  as a missing value (exit 2, no side effects) rather than consuming another
  flag; the one exception is `profile --command=ARG`, which appends `ARG`
  verbatim as an exact workload argv item (for values starting with `--` or
  empty strings). Other `--flag=value` forms remain unknown flags.
- **Profile workload failures**: `src/profile_tool.zig` redacts failure
  `message`, `hint`, and the last 4096 bytes of workload stderr. The profile
  temp directory, stats JSON path, and helper path are replaced with
  `<profile-temp>`, `<profile-temp>/profile.json`, and
  `<profile-temp>/profile_helper.py` first, then `path_jail.redactPaths`
  replaces root and an absolute `command[0]` interpreter path with
  `<root>`/`<interpreter>` and `secret_redact`
  redacts recognized secrets. Missing-root validation errors show `<root>`
  instead of echoing the raw root, and missing-script errors show
  `<root>/<relative-path>`; child stdout is never returned in success data,
  and the temp directory/helper/stats are removed on all paths (POSIX
  `0700`/`0600`, Windows per-user temp ACL).
- **Not redacted:** successful tool `structuredContent`/summary data (including
  successful `analyze`/`profile`/`report`/`map`/`rules` CLI envelopes),
  recorded case inputs/outputs, successful gate evidence fields, `analyze` or
  `profile` result data, general case/report files, or arbitrary log/audit
  surfaces. The
  standalone fixture runner under `fixtures/slugify/runner` is a separate
  harness whose own diagnostics are not redacted by the server. Successful data
  is deliberately untouched by the error redactor; scanning case data is a
  separate, unimplemented feature.

Patterns and exact placeholders:

| Kind | Pattern | Placeholder |
|---|---|---|
| AWS access key ID | Token-boundary `AKIA` + 16 `[A-Z0-9]` | `[REDACTED:aws_access_key_id]` |
| GitHub token | Token-boundary `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_` + 20+ `[A-Za-z0-9_]`, or `github_pat_` + 20+ | `[REDACTED:github_token]` |
| API key | Token-boundary `sk-` + 20+ `[A-Za-z0-9_-]` | `[REDACTED:api_key]` |
| Slack token | Token-boundary `xox[baprs]-` + 10+ `[A-Za-z0-9-]` | `[REDACTED:slack_token]` |
| JWT | Token-boundary `eyJ` + 3 dot-separated non-empty base64url segments (minimum segment lengths enforced); trailing sentence periods are excluded as punctuation, while a 4th non-empty segment still rejects the match | `[REDACTED:jwt]` |
| PEM private key | `-----BEGIN <words> PRIVATE KEY-----` through the matching `-----END <words> PRIVATE KEY-----` inclusive, or through EOF if unterminated; also recognized immediately after a credential assignment (`password=-----BEGIN...`, `secret: -----BEGIN...`) or after `Bearer `, consuming the entire block | `[REDACTED:private_key]` |
| Bearer token | Case-insensitive `Bearer ` + 8+ `[A-Za-z0-9._~+/=-]`; prefix preserved. If the bytes after `Bearer ` start a private-key PEM block, the whole PEM block uses `[REDACTED:private_key]` instead | `[REDACTED:bearer_token]` |
| Credential assignment | Case-insensitive key token: exact `password`, `passwd`, `secret`, `api_key`, `apikey`, `access_token`, `auth_token`, `client_secret`, `secret_access_key`, `access_key`, `secret_key`, `access_key_id`, or env/header-style token ending in `_<key>`/`-<key>` (for example `DB_PASSWORD`, `MY_API_KEY`, `AWS_SECRET_ACCESS_KEY`, `X-API-KEY`, `--password`) + optional spaces + `=`/`:` + optional spaces + quoted value (backslash-escaped `\\`, `\"`, `\'` honored while finding the closing quote) or non-whitespace token (>= 4 bytes); key/separator/quotes preserved | `[REDACTED:credential]` |

Credential redaction ignores short unquoted values (< 4 bytes),
`true`/`false`/`null`, `ZA_E_*` codes, the bare word `sha256`, and values
explicitly prefixed `sha256:`/`sha256-`. Arbitrary hex strings and filename-like
values under a sensitive key are **not** exempt: `password=<32+ hex>` and
`password=mysecret.json` are redacted conservatively. Non-sensitive bare tokens
such as `cases.jsonl`, `token=cases.jsonl`, `ZA_E_TIMEOUT`, and standalone
`sha256:<64hex>` remain unchanged. When a credential value itself matches a
more specific token pattern (for example `api_key=sk-...` or a PEM block), the
specific placeholder is used.

Limits: this is pattern matching, not DLP. Secrets with unknown formats, split
across lines, encoded, or printed only in success output/case files are not
detected. Because drivers inherit the environment and are not network-isolated,
a malicious driver can read credentials and exfiltrate them through channels
this redactor does not cover. Redaction limits accidental leakage in common
error text; it does not contain a hostile process.

## 6. Gate and evidence integrity (summary)

- `gate` is recorded-only by default and verifies case schema, source hashes,
  optional lock, static checks, Debug/ReleaseSafe build+test, and recorded
  replay; optional kept-fuzz replay. `bench` is informational in gate unless
  `bench --verify` is run separately. Static scanners and literal/cheat checks
  are heuristics and can have false positives/negatives.
- Failure evidence written by `writeFailureEvidence` applies path/ANSI/
  volatile-line sanitization then secret redaction to `error.message`,
  root-path sanitization then secret redaction to `error.hint`, and secret
  redaction only (no path/ANSI sanitization) to failure check detail text before
  `evidence/gate.json` is written; `report` bundles inheriting that gate
  document remain redacted. Success evidence fields, case files, and reports
  can still contain whatever the repository recorded, including secrets if the
  original returned them. `record` does not scan case inputs/outputs.

## 7. Non-guarantees and out of scope

- No isolation from, or containment of, untrusted code. Do not treat the
  spawn/timeout/process-tree controls as a security sandbox.
- No confidentiality guarantee for secrets in process memory, inherited
  environment, filesystem, case files, or success outputs.
- No formal equivalence proof; gate/evidence proves only replay of recorded
  and optional fuzzed cases.
- No defense against a local user who can already modify the workspace or
  server files, beyond the path-jail checks and noted residuals.
- No multi-user server, HTTP transport, trust store, audit log, signed
  releases/index, or network policy in this scaffold.

## 8. Verification status

### Final verification round 2 (before round-3 redactor fixes)

Fixture final verification on the round-2 fixed tree passed (2026-12-29):

- Windows fresh-cache verification: `zig build test` Debug and ReleaseSafe
  188/188, ReleaseSafe build, `protocol-test` PASS (`zig found: true, pinned:
  true`), `protocol-fuzz` PASS (`cases=400`, `seed=1337`, `categories=35`),
  `security-test` 8/8 PASS, `fixture-test -Dallow-hang-test=true` PASS
  (diff 21/21, fuzz 200/200, gate PASS 19 checks, evidence/case schemas OK).
- Official Docker Ubuntu 24.04 (`tests/docker/verify-linux.sh`): exit 0;
  in-container Debug/ReleaseSafe tests, `protocol-fuzz` 400/1337/35,
  `security-test` 8/8, and fixture smoke passed. Artifacts `artifacts/gate.json`
  (2,950 B, sha256 `8b57f8d0b72cdfa107610ccbb4dcdd321d90f7846b5d1f485b7e231061c2a15f`)
  reported `passed=true`, `stale=false`, 19 checks (17 pass, 2 skip, 0 fail);
  `artifacts/cases.recorded.jsonl` sha256
  `670d2a20674d99cbc986d0a0154066f4b7f460652f934f4ae6498f39aa48fa5b`
  matched `gate.cases_hash`; container removed.

### Mutation evidence (frozen harness)

`tests/mutations/last_run.json` is from the frozen mutation harness
`tests/mutation_suite.py` sha256
`aede30b23fcb773e2504eca69d66e396e0f81946a90ee66df06135b72af40e57` and
`tests/mutations/README.md` sha256
`5cb60710760319d2d32bf7144e98d0112d92658f042b00f8db3826d0b6b5f387`:
run 2026-12-28T16:26:51.515228Z to 2026-12-28T16:52:08.765223Z through
`python tests/mutation_suite.py --cache-dir "%TEMP%\za-wave14-mutation-cache"`;
`last_run.json` is 59,007 B, sha256
`7ecb31f4b556480f13c4f61fc2030a7434116f537c02c4f40a7441974e04f0b3`;
totals 30/30 killed (behavioral 22/22, cheat 8/8), baseline gate 3/3 PASS, no
`run_notes`. It was **not** rerun after the final product redaction,
gate-evidence, CLI, redactor, and tests/docs fixes. Security Review and Change
Review accepted this frozen evidence as sufficient for Wave 14 unless strict
artifact-provenance against the final binary is requested.

### Final verification round 3 (round-3 fixed tree, 2026-12-29)

Round-3 fixed-tree inputs:

- `src/secret_redact.zig`: 32,042 B, sha256
  `bdb751d6058c5b1957260793af620c5c8e8a908e7d29b8bddc793a607b172025`
- `tests/security_tests.py`: 79,096 B, sha256
  `cb8663ee57acf974eb78adf549154b7dcac70422ffd97075efd1e8b7fa50e14b`

Windows x86_64 final matrix (Zig 0.17.1, fresh cache, `ZIG_EXE` set), all exit 0:

- `zig build test --summary all --cache-dir ...`: 3/3 steps, 191/191 Debug.
- `zig build test -Doptimize=ReleaseSafe --summary all --cache-dir ...`: 3/3
  steps, 191/191 ReleaseSafe.
- `zig build -Doptimize=ReleaseSafe`: 3/3 steps, success.
- `zig build protocol-test`: PASS (`zig found: true, pinned: true`); direct
  `node tests/protocol_smoke.mjs zig-out/bin/zig-anything.exe --no-hang-test`:
  PASS true/true.
- `zig build protocol-fuzz`: PASS (`cases=400`, `seed=1337`, `categories=35`);
  direct `python tests/protocol_fuzz.py --binary ... --cases 1500 --seed 1337`:
  PASS; `--seed 42`: PASS.
- `zig build security-test`: PASS 10/10 (`record_redaction`,
  `diff_redaction`, `gate_redaction`, `credential_edge_cases`,
  `pem_placeholder_kind_regression`, `round3_redactor_edges`,
  `gate_build_failure_evidence_redaction`,
  `mcp_error_envelope_redaction`, `doctor_sandbox_trust_honesty`,
  `malicious_readme_prompt_injection`).
- `zig build fixture-test -Dallow-hang-test=true`: exit 0; diff 21/21, fuzz
  200/200, gate PASS 19 checks, evidence 4/4 schema OK, case schema 21/21,
  bench regressions, protocol smoke PASS true/true.

Official Docker Ubuntu 24.04 (`tests/docker/verify-linux.sh`, `--rm`): exit 0
(window 2026-12-29T06:28:02Z to 06:37:48Z, ~9m46s). In-container Debug and
ReleaseSafe tests passed, `protocol-fuzz` PASS 400/1337/35, `security-test`
10/10, fixture-test PASS (diff 21/21, fuzz 200/200, gate 19 checks, evidence
4/4, case schema 21/21, bench regressions), protocol smoke PASS true/true.

Round-3 artifacts updated 2026-12-29T06:37:47Z:

- `artifacts/gate.json`: 2,950 B, sha256
  `8b57f8d0b72cdfa107610ccbb4dcdd321d90f7846b5d1f485b7e231061c2a15f`;
  `passed=true`, `stale=false`, 19 checks (17 pass, 2 skip, 0 fail).
- `artifacts/cases.recorded.jsonl`: 7,850 B, 21 cases, sha256
  `670d2a20674d99cbc986d0a0154066f4b7f460652f934f4ae6498f39aa48fa5b`;
  matches gate `cases_hash` (`sha256:670d2a20...`).
- Container `za-wave14-final3-linux` removed (`za-wave` count 0).

Round-3 review outcomes: Change Reviewer MERGE (round-3 findings closed; this
§8 update resolves its conditional Low docs follow-up); Security Reviewer MERGE
(no new Critical/High/Medium/Low findings and no security regression).

Core live MCP probe (recorded in the round-3 Core report): failing driver
stderr with `Bearer -----BEGIN RSA PRIVATE KEY-----...`,
`password=Bearer -----BEGIN EC PRIVATE KEY-----...`, `JWT ...abcdef. retry`,
`password="abc\"hunter2"`, JSON `{"password":"abc\"hunter2"}`, and a
single-quoted escaped variant returned `ZA_E_RECORD`; zero raw PEM
header/body/END, raw JWT, or `hunter2` appeared in `error.message`, text
content, or raw JSON; placeholders were 2 `[REDACTED:private_key]`, 1
`[REDACTED:jwt]`, and 3 `[REDACTED:credential]`; trailing-after-PEM,
period+`retry`, and benign `token=cases.jsonl marker=ZA_E_TIMEOUT` were
preserved; normal `diff` unknown-unit `ZA_E_NOT_FOUND` was unchanged.

### Residual verification notes

- A full 30-mutant rerun after the final fixes has not been done; both
  reviewers accepted the frozen evidence unless strict artifact provenance
  against the final binary is requested.
- Linux was verified via the official Docker Ubuntu 24.04 recipe; macOS runtime
  behavior is not verified.
- Pattern-redaction limits remain as described in section 5 (unknown/encoded/
  split-across-lines secrets; malformed or unterminated quoted values; case
  inputs/outputs and success data are not scanned).

See [`scaffold.md`](scaffold.md#what-works) for the broader build/test matrix.
