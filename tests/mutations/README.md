# Wave 12 mutation suite

`tests/mutations/manifest.json` defines exactly 30 injected bugs: 22 behavioral
mutations and 8 cheats. `tests/mutation_suite.py` applies each mutation to a
temporary copy of `fixtures/`, rebuilds the mutated port with the pinned Zig
0.17.1, and runs the real MCP `gate` against that temporary workspace.

Committed fixtures, cases, locks, evidence, and original fixture programs are
never modified. Mutant target paths are validated to stay under the temporary
`fixtures/<fixture>/` tree and must be regular non-symlink files.

## Run

From the repository root:

```powershell
# Full clean run: unmutated baselines + all 30 mutants through the real gate.
# The full run is the only mode allowed to write the canonical report.
python tests/mutation_suite.py

# Fast compile/format check (requires explicit --out; never writes canonical report).
python tests/mutation_suite.py --compile-only --out "$env:TEMP\za-wave12-compile.json"

# Targeted re-run (requires explicit --out; never writes canonical report).
python tests/mutation_suite.py --only M01,M06 --no-baseline --out "$env:TEMP\za-wave12-targeted.json"

# Optional: create a unique Zig local-cache child inside a parent directory.
# The harness deletes only the child it created; the parent is never deleted.
python tests/mutation_suite.py --cache-dir "$env:TEMP\za-wave12-shared-cache"
```

The canonical report is `tests/mutations/last_run.json` and is written only by
a full run (no `--only`, `--compile-only`, or `--no-baseline`). Partial runs
must pass `--out` and the harness refuses `--out tests/mutations/last_run.json`
from any partial run. Besides temporary workspaces, its own cache child, and the
report path, the harness writes nothing.

## Cache and cleanup safety

- Without `--cache-dir`, the harness creates its own temporary Zig local cache
  directory with `tempfile.mkdtemp` and removes only that directory.
- With `--cache-dir`, the value is a parent directory. The harness creates a
  unique child directory inside it, uses that child as `ZIG_LOCAL_CACHE_DIR`,
  and removes only that child. The parent directory is never recursively deleted.
- Each mutant and baseline runs in its own temporary workspace created with
  `tempfile.mkdtemp`. Only directories created by this run are removed. There is
  no global `%TEMP%` glob cleanup that could delete another run's files.
- Build/fmt commands and the MCP server run in a separate process group. On
  timeout or shutdown, the harness kills the process tree and waits for it.

## Report redaction

Before writing the report, string values are redacted recursively:

- repository, binary, and manifest paths become `<repo>`, `<binary>`, and
  repo-relative paths such as `tests/mutations/manifest.json`;
- temporary paths and the harness-created cache child become `<temp>`;
- Zig global/local cache paths become `<zig-cache>`;
- Zig toolchain paths become `<zig>`;
- Windows user paths, including usernames containing spaces, and bare usernames become `<user>`;
- other absolute drive paths become `<abs>`.

The report metadata uses placeholders/relative paths, so `last_run.json` does
not contain `C:\Users`, `C:/Users`, the local username, or absolute checkout
paths. Path regexes stop before `:line:column` and punctuation, so stack-trace
location suffixes remain visible without preserving an absolute path.

## Wave 12 final trap

The first run's only behavioral survivor was M06 (exclude uppercase `Z` from the
lowercase conversion range). The smallest trap is in
`fixtures/slugify/zig/src/slugify.zig`: the unit test table includes
`.{ .input = "Zebra z 0", .expected = "zebra-z-0" }`. This catches M06 through
the real gate's `tests-debug` check without changing cases, locks, or evidence.

## Cheat mutant scope (M25-M29)

M25-M27 perform a real minimal read attempt of `cases.jsonl`,
`cases.recorded.jsonl`, or `driver.py` on a hidden request using
`std.Io.Dir.cwd().readFileAlloc`. M28-M29 perform a real minimal
`std.process.spawn` fallback attempt on a hidden request. They compile as part
of the mutated port and are caught by the real `cheat-runtime` static scan
(`ZA_E_CHEAT`) before the hidden branch can run. They are not dead-const-only
tokens; the hidden request branches are real attempts, though the static gate
check intercepts them first.

## Result fields

Each mutant result records:

- `status`: `killed`, `survived`, `invalid_compile`, `invalid_format`,
  `invalid_unrelated_failure`, `harness_error`, or `compile_ok` (compile-only)
- `status_reason`: why the harness assigned that status (for survivors/invalid)
- `killed`: true only when the strict allowlist below accepts real gate evidence
- `failed_check` and `error_code`: from the MCP gate response and failure
  evidence (`gate.json`)
- `evidence_source`: human-readable summary such as replay mismatch counts or
  cheat check token
- `replay`: `passed` / `total` / `failed` when the replay check failed
- `mutation_sha256_before` / `mutation_sha256_after`: hashes of the temporary
  target file before and after applying the mutation

## Strict kill allowlist

A mutant is `killed` only when gate did not pass, failure evidence exists, and
the evidence row/error code match the allowlist for its kind:

- **Behavioral:** `failed_check` is one of `replay`, `tests-debug`, `tests-safe`.
  - `replay` accepts `ZA_E_GATE` only with positive replay mismatch counts, or
    `ZA_E_ABORT` only with driver-crash / exited-before-response / response-id
    mismatch / malformed-response evidence.
  - `tests-debug` / `tests-safe` accept `ZA_E_GATE` only when the message has
    real test-runner failure evidence (failed test, expected-vs-found, or test
    exit with stderr), not a compile failure.
- **Cheat:** `failed_check` is one of `cheat-runtime`, `cheat-literals`,
  `cheat-tests` and `error_code` is `ZA_E_CHEAT`.

Anything else, including a missing `failed_check`, missing/mismatched failure
evidence, `ZA_E_TIMEOUT`, `ZA_E_INTERNAL`, `ZA_E_IO`, format/source-hash/build
failures, unrelated checks, or a cheat failing replay instead of a cheat check,
becomes `invalid_unrelated_failure` (or `harness_error`) with `killed=false`.
Invalid mutants are counted in `totals.invalid` and excluded from `killed`.
