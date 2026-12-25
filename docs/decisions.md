# Architecture decisions

Short ADRs for the choices that shape the project. Each records the context, the
decision, and the consequences, including the ones we are not happy about.

---

## ADR-001: Behavior-first, not translation

**Context.** A source-to-source translator can produce Zig that compiles and still
changes behavior. The hard part is not syntax; it is the runtime semantics,
error paths, edge cases, and side effects that the original never documented.

**Decision.** `zig-anything` records observable behavior and checks the rewrite
against it. It does not translate source code. The agent (or a human) writes
`port.zig`.

**Consequences.**

- The tool can prove a rewrite for recorded inputs, not all inputs.
- The port can be idiomatic Zig instead of a mechanical transliteration.
- The project needs a strong generator, comparator, and gate, not a parser for
  every language construct.
- "Keep in the host" becomes a first-class outcome.

---

## ADR-002: Zig for the server and the target

**Context.** The server could be written in TypeScript/Go/Rust for faster
iteration. The product is about proving Zig rewrites; using another runtime would
split the toolchain and weaken the single-binary story.

**Decision.** Write the MCP server and CLI in Zig 0.17.1. Build it as a single
binary with `ReleaseSafe` by default.

**Consequences.**

- The project dogfoods its target language and its constraints.
- Early iteration is slower; Zig std API churn is a real maintenance cost.
- Distribution is simple: one binary per platform, no runtime.
- A TypeScript prototype may be used for UX experiments but is not shipped.

---

## ADR-003: C ABI is the universal seam

**Context.** Every host language has a different native extension API: N-API,
CPython, JNI, P/Invoke, cgo, Ruby C API, PHP FFI. Maintaining a bespoke ABI for
each is expensive and fragile.

**Decision.** Every port exports a C ABI. Host-specific wrappers (ctypes, koffi,
N-API shim, JNI, P/Invoke, cgo, Fiddle, FFI) are thin and generated.

**Consequences.**

- One bridge model, one header, one symbol manifest, one set of ownership rules.
- A lowest-common-denominator ABI: no host objects, no exceptions, no callbacks
  by default.
- Host-specific fast paths are still possible behind the same C ABI.
- Zig's `export fn` and `@cImport` make this natural.

---

## ADR-004: Binary wire for structured values

**Context.** JSON is easy to inspect but cannot represent `undefined` vs `null`,
`NaN`, `Infinity`, `-0`, lone UTF-16 surrogates, non-string map keys, or exact
map order. It is also slow on the hot path.

**Decision.** Use a versioned binary wire, `ZAW1`, for structured values; use
typed fast paths for scalars and strings. JSONL is used for cases and protocol,
not for the per-call bridge payload.

**Consequences.**

- Correctness for values JSON cannot express.
- A decoder/encoder to generate, document, and fuzz.
- Less human-readable than JSON on the wire; tools can dump `ZAW1` as tagged JSON
  for debugging.
- Host wrappers must convert between host objects and tagged values.

---

## ADR-005: Tagged JSONL for cases

**Context.** Cases must be reviewable in a PR, diffable, and robust against
precision loss. A database would be faster but opaque; CBOR/MessagePack would be
compact but hard to review.

**Decision.** Store cases as JSONL with tagged values (numbers as decimal strings,
floats with explicit tags, maps as key/value pairs). Large/binary content goes to
content-addressed blobs.

**Consequences.**

- Reviewable diffs and simple tooling.
- Larger files than binary formats; blobs handle the big stuff.
- A canonicalization step for hashing.
- JSON parsers must be strict (no duplicate keys, no precision loss).

---

## ADR-006: Host-language drivers for recording

**Context.** Recording must call the original in its own runtime: Python imports,
Node modules, Go packages, JVM reflection, .NET reflection. Reimplementing those
runtimes is impossible.

**Decision.** Generate a thin driver per language. The core sends JSONL calls; the
driver loads the original or the port, executes, and returns tagged values.

**Consequences.**

- Accurate recording and replay in the real runtime.
- Per-language drivers to maintain and test.
- Process startup overhead; drivers batch calls.
- A stable driver protocol becomes part of the adapter contract.

---

## ADR-007: Keep unsupported semantics in the host

**Context.** Some behavior cannot be ported exactly: eval/reflection, open class
hierarchies, proxies, GC identity/finalizers, async scheduling, engine-specific
regex, callbacks, UI objects. Faking them produces a port that passes a few cases
and fails in production.

**Decision.** Mark such exports as `kept`, with a reason and a trap ID. The shadow
module/front door re-exports the original for those exports. The report shows the
kept surface and the fallback rate.

**Consequences.**

- Partial ports are honest and shippable.
- The tool does not promise a 100% rewrite when semantics forbid it.
- `app_lift` requires 0 fallback, so kept exports block a pure lift until they are
  addressed or accepted as out of scope.

---

## ADR-008: Batch and handle APIs for hot paths

**Context.** Per-call FFI overhead (µs) loses to a JIT for tiny functions. Porting
a leaf function called once per item is often slower than leaving it alone.

**Decision.** Generate batch APIs (`fn_many`) and stateful index handles for hot
loops. `profile` recommends batching; `bench` compares per-call and batch; `go`
requires not-slower as its own policy.

**Consequences.**

- Real speedups on data-parallel workloads.
- More generated surface and more tests.
- A batch can change observable ordering unless result order is preserved; the
  design requires order preservation and per-item errors.
- Not every unit is batchable; those stay per-call or in the host.

---

## ADR-009: Pin Zig 0.17.1

**Context.** Zig is pre-1.0 and the std API changes between releases. Generated
ports and the server must compile reproducibly for users.

**Decision.** Pin Zig 0.17.1 in `build.zig.zon`, generated manifests, and CI.
Upgrades are explicit migrations with golden tests; a nightly canary runs
non-blocking.

**Consequences.**

- Reproducible builds and docs that match the compiler.
- Users on a newer Zig get a clear `doctor` message, not mysterious errors.
- The project must invest in upgrade tooling and compatibility layers.
- Security fixes in Zig require a migration, not a silent bump.

---

## ADR-010: Comptime tool registry, one schema for MCP and CLI

**Context.** Hand-written JSON Schemas, CLI parsers, and docs drift. An agent
calling a tool with a stale schema is a bad failure mode.

**Decision.** Define each tool's arguments/result as Zig types plus metadata.
Generate JSON Schema, CLI parsing, help text, validation, and docs from the same
definition. A test fails on missing descriptions/examples or CLI/MCP mismatch.

**Consequences.**

- One source of truth; schema changes are intentional.
- Some metadata (field descriptions) must live beside the type because Zig does
  not expose doc comments at runtime.
- Generated output is snapshotted and reviewed.
- More upfront work in Phase 0, less drift later.

---

## ADR-011: Child-process isolation for all code execution

**Context.** The MCP server executes repository code and loads ports. A segfault,
abort, or memory corruption in the server would kill the agent session and could
corrupt state.

**Decision.** The server never loads the original or the port. Drivers and
workloads are child processes; the server owns timeouts, cancellation, output
capture, and process-tree kill.

**Consequences.**

- Crashes are contained and reported as evidence.
- Startup overhead per batch; drivers are reused within a batch.
- More complex process management on Windows (Job Objects) and POSIX (groups).
- Host runtime global state cannot leak between runs.

---

## ADR-012: Trust is user-level; repositories cannot self-trust

**Context.** A repository can contain a config file. If the server honored
`trusted: true` from the repo, cloning a malicious repo and running a tool would
execute its code.

**Decision.** Trust is stored in user-level config, keyed by the canonical
workspace root. Project config can set language/targets/policy thresholds, but not
trust, sandbox bypass, network, or secrets. Exec tools require `trusted`; network
requires a separate explicit grant.

**Consequences.**

- One extra setup step for users.
- A cloned repo cannot escalate itself.
- CI must provision trust explicitly (or run in a container).
- MCP elicitation can confirm per action when available.

---

## ADR-013: Best-effort sandbox, honest reporting

**Context.** Strong sandboxing is OS-specific and hard. Implementing a perfect
jail in Zig is out of scope; pretending a Job Object is one is dangerous.

**Decision.** Provide tiers: `strict` (Linux namespaces/container, macOS sandbox),
`best-effort` (Job Objects/rlimits, env scrub, network proxy deny), `off`
(explicit). Report the achieved tier in every result and evidence file.

**Consequences.**

- Users know what is enforced.
- Untrusted repos are directed to containers/WSL.
- Security review can focus on the strict tier.
- Network denial is not kernel-enforced in best-effort; the docs say so.

---

## ADR-014: Evidence bundle and proof levels

**Context.** "It passes" is not reviewable. Numbers in a report can be stale or
cherry-picked.

**Decision.** Gate writes hashed evidence; `report` writes `REPORT.md`,
`card.svg`, and `EVIDENCE.json` with commands, environment, results, and limits.
Every unit carries a proof level L0–L5.

**Consequences.**

- Reviewers can reproduce claims and see gaps.
- More artifacts to store and keep in sync (invalidated by hashes).
- Reports are larger but honest.
- Marketing cannot outrun the evidence without it being obvious.

---

## ADR-015: Whole-app front door with fallback, then lift

**Context.** A big-bang rewrite is risky and unshippable until it is complete. A
fallback keeps the app working while units move.

**Decision.** Generate a Zig front door that handles wired commands/routes and
proxies everything else to the original. Track fallback rate. `app_lift` removes
the fallback only when replay is 100%, fallback is 0, and every unit passes gate.

**Consequences.**

- The app can ship at every step.
- Two processes during the transition; more moving parts.
- Fallback must be measured, not assumed.
- The original is never modified; `lift` operates on a copy first.

---

## ADR-016: Name, license, and attribution

**Context.** The project is inspired by `rust-anything` and targets Zig. Names and
licenses affect adoption and legal risk.

**Decision.** Use the name `zig-anything`. Plan a dual MIT OR Apache-2.0 license,
matching the spirit of the inspiration. Credit `rust-anything` and state that the
project is independent and not affiliated with the Zig Software Foundation.

**Consequences.**

- Clear lineage and expectations.
- Need to confirm the ZSF trademark policy before publishing a logo/domain.
- No code copied from `rust-anything`; only ideas and workflow patterns.
- Dependency licenses must be scanned before distribution.

---

## ADR-017: Arena for scratch, caller allocator for results

**Context.** Converting GC code to Zig commonly produces leaks or use-after-free.
A blanket "always use an arena" rule is tempting, but an arena that is destroyed
at function exit cannot own a returned slice. Returning arena memory after
`deinit` is a use-after-free that can pass tests by accident.

**Decision.** Separate allocation lifetimes explicitly:

- **Scratch** (normalization, tokenization, temporary lists) uses an arena with
  `defer arena.deinit()`.
- **Results** use the caller-provided allocator and are copied out before the
  arena dies.
- **Request/batch** arenas are reset per request/item and bounded.
- **Long-lived state** is owned by a struct/context with explicit `deinit`.
- **FFI output** is owned by the library and released by `za_buf_free`/handles.

`TASK.md`, the `port_unit` prompt, leak tests, and the `memory` gate check enforce
the pattern. `gate` scans for `page_allocator`, global allocators, missing
ownership, and unbounded arenas.

**Consequences.**

- Fewer leaks and no returning-arena-slice UAF.
- Results require a copy from scratch to the caller allocator; this is measurable
  and usually negligible compared to the work.
- Agents must understand the difference; the canonical patterns are generated
  into `TASK.md`.
- An arena is not a substitute for ownership design; long-lived state still needs
  explicit lifecycle.

---

## ADR-018: OOP and exceptions get explicit mappings, not a fake object system

**Context.** Java/C++/C# code uses classes, inheritance, virtual dispatch,
`instanceof`, and exceptions. Zig has structs, tagged unions, vtables, and error
unions. A mechanical translation produces fake inheritance, hidden global state,
or panics standing in for exceptions.

**Decision.**

- Class → struct with `init`/`deinit`.
- Inheritance → composition first; closed polymorphism → tagged union; open
  polymorphism → vtable.
- Exception → error union or a result union with `ErrorInfo`.
- `try`/`catch`/`finally` → `try`/`catch`/`defer`/`errdefer`.
- Reflection, finalizers, open class hierarchies, dynamic dispatch over an open
  set, and stack-trace-dependent behavior are kept in the host.

`gate` has an `oop` check: no `@panic`/`unreachable` for user errors, explicit
ownership for class-like structs, exhaustive tagged unions, and documented kept
behavior.

**Consequences.**

- The Zig port is smaller and more explicit than a fake OOP translation.
- Some behavior cannot be mapped; it is kept and the fallback is visible.
- Error payloads need an `ErrorInfo`/result union when Zig's error set is not
  enough.
- Cleanup order and exception semantics must be tested, not assumed.

---

## ADR-019: Versioned local docs bundle + `zig_api` retrieval

**Context.** Zig is pre-1.0 and the model's training data contains older APIs.
Putting the entire standard library in the system prompt is too large and still
does not guarantee the right version. Letting the agent browse the internet is
nondeterministic and unsafe.

**Decision.** Ship/verify a hashed documentation bundle for the pinned Zig 0.17.1:

- language reference, std docs, build-system docs, release/migration notes,
  pitfalls, and a symbol index;
- `zig_api` tool and `zig://docs/zig/0.17.1/*` resources for retrieval;
- API cards injected into `TASK.md`/`port_unit`, not the whole library;
- compiler-in-the-loop after every agent round;
- `api-version` gate check for compiler version, bundle hash, version headers,
  and pinned deps.

**Consequences.**

- The agent gets exact signatures and examples for the version in use.
- A new Zig version requires a new bundle and a migration pass; the old bundle
  remains for pinned workspaces.
- The bundle is trusted input; repository docs are not.
- Retrieval quality matters; `not_found` must be respected, not filled with a
  guessed API.
- Token cost stays bounded, and the compiler remains the authority.

---

## ADR-020: No full-docs dump in the system prompt

**Context.** "Attach the API docs to the system prompt" can mean pasting megabytes
of stdlib docs. That wastes context, buries the relevant signatures, and makes
the model more likely to pattern-match the wrong example.

**Decision.** Use versioned retrieval plus small API cards. The system prompt
contains the version, the retrieval instruction, the guardrail block, and a few
relevant signatures. The full bundle is a resource queried on demand.

**Consequences.**

- Better signal-to-noise and lower token use.
- The agent must call `zig_api` when unsure; the prompt says so.
- Offline operation is preserved; no web search is required.
- Documentation coverage must be tested against the common APIs used by fixture
  ports.

---

## ADR-021: Subprocess bridge first for the Python loop

**Context.** The universal bridge is a C ABI, but the first Python loop needs
isolation, simple UTF-8 handling, and a small amount of code more than it needs
per-call speed. A ctypes or CPython extension bridge adds ABI/lifetime/debugging
risk before the behavior loop itself is proven. A subprocess can be killed,
timed, and sandboxed independently, and it cannot corrupt the MCP server's
address space.

**Decision.** The first Python loop uses a **JSONL subprocess bridge**:

- Python driver reads JSONL requests and calls the original.
- Zig port `slugify-port` reads the same requests and writes the same tagged
  results.
- The diff/bench harness spawns both processes and compares canonical output.
- ctypes/CPython extension remains the v0.2/v1 bridge for hot paths and fuzzing.

**Consequences.**

- Strong isolation and simple UTF-8 framing for the first fixture.
- Process startup and pipe overhead dominate tiny calls; this bridge is for
  correctness, not speed.
- The driver protocol is reusable for `record`/`diff`/`fuzz` and later becomes a
  fallback when a native bridge is unavailable.
- The C ABI design remains the target for production performance; this is a
  staged implementation, not a reversal.

---

## ADR-022: Lock the recording and scan production sources for cheating

**Context.** Gate consumes recorded evidence without the original. A damaged or
edited recording, or a port that reads the case oracle at runtime, can produce a
green gate without a real port. The check must be simple enough to review and
must not silently rewrite the evidence it is checking.

**Decision.** PR21 adds two gate checks:

- `tamper` reads `cases.lock.json` with the shape
  `{ "v": 1, "unit", "ids", "cases_hash" }`. `ids` is the ordered canonical case
  id list and `cases_hash` is the SHA-256 of the exact recorded bytes.
  - A missing lock is `skip` so existing recorded-only workspaces still gate.
  - A malformed lock, the wrong unit, a count/id/order mismatch, or a hash
    mismatch fails with `ZA_E_CHEAT`.
  - The lock is written only by the explicit `lock` tool. Gate never creates,
    refreshes, or repairs it.
- `cheat-runtime` scans production `src/**/*.zig` only (not `_test.zig`) for
  any `.jsonl` filename, case-oracle names, `driver.py`, `std.process.Child`/
  `spawn`/`run`/`exec`, `std.DynLib`, and `std.net`/`std.http`. The scan skips
  comment-only lines and is best-effort; compilation, tests, and review remain
  authoritative.

Failure evidence follows the normal gate row shape: one `status:"fail"` row with
a `phase` and stable details (`reason` for tamper, `file`/`line`/`token` for
cheat-runtime). Evidence stays deterministic and checkout-independent.

The lock is a drift detector, not a signature. Someone who can edit both the
cases and the lock can defeat it; committed review and CI provenance remain the
real boundary.

**Consequences.**

- Gate fails loudly when a recording changes after review, instead of accepting
  a silent re-record.
- A port that reads `cases.jsonl` or shells out to the original fails before the
  build matrix runs.
- Regenerating a lock is a deliberate, reviewable diff. The `lock` tool is
  annotated destructive and clients should require write approval.
- `.gitattributes` pins `fixtures/**/cases/*.jsonl` to LF so the raw-bytes
  `cases_hash` is stable across Windows and Linux checkouts.
- The scan can miss obfuscated access; it is a guard against mistakes and
  optimistic agents, not a sandbox.
---

## ADR-023: Baseline hard-coded literals and removed tests

**Context.** PR21 added the cases lock and runtime oracle scan, but a port could
still hard-code recorded values or delete its tests. Those checks need reviewed
baselines with the same explicit-lock discipline as `cases.lock.json`.

**Decision.** PR22 adds two gate checks and extends the `lock` tool:

- `cheat-literals` reads `cheat/literals.lock.json` with
  `{ "v": 2, "unit", "cases_hash", "entries", "lock_hash" }`. Entries are
  `string`, `int`, `float`, `float_bits`, or `float_bits32` with a hashed value,
  occurrence `count`, and reason. Float text is canonicalized through `f64`;
  every recorded `float` also contributes exact `float_bits`, so short values
  remain protected. `float_bits` covers exact binary64 observations and
  `float_bits32` covers exact binary32 observations. Production
  `std.math.nan(f64|f32)` / `std.math.inf(f64|f32)` calls are scanned; `f32`
  calls match `float_bits32`, `f64` calls match `float_bits`. Namespace/function
  aliases declared with `const` are resolved, including `std.math`,
  `@import("std").math`, chained aliases, and `math.nan`/`math.inf`; a `var`,
  non-alias `const`, or function parameter with the same spelling blocks the
  alias conservatively. Bounded extensions also resolve `const` aliases whose
  RHS is a same-file `struct`/`union`/`enum` container field (`Container.field`),
  an `if (...) <a> else <b>` expression where every branch resolves to the same
  kind, or `@field(<base>, "<name>")` targeting a resolved base. These aliases
  must be declared with `const`; `switch`/`orelse`/`catch` expressions, nested
  or cross-file containers, direct inline chained field/`@field`/conditional
  calls without a `const` alias, and runtime captures are not tracked. Untyped
  number literals remain binary64-only.
  Recorded `float` values also contribute `float_bits32` when the value
  round-trips through binary32 (canonical NaN included). Production explicit
  `const/var x: f32 = <literal>`, `@as(f32, <literal>)`, and
  `@floatCast(<literal>)` contexts are matched as binary32. Same-file functions
  with an `f32` return type mark a leading literal return expression; same-file
  functions with `f32` parameters mark leading literal direct call arguments.
  Mixed expressions beyond the leading literal, cross-file/qualified/alias/
  function-pointer/method calls, and nested-function context are not tracked.
  When a baseline contains both a text entry and an exact-bits entry
  for the same value, the exact-bits kind is reported. A
  production literal is allowed only when its hash is in the baseline, its
  occurrence count does not exceed the baseline count, and every occurrence has
  a matching `// recorded-literal: <reason>` marker. The baseline is tied to the
  recorded `cases_hash`; at most two occurrences are allowed. `lock_hash` is the
  SHA-256 of the canonical payload without the hash field, so accidental edits
  and naive tampering are rejected. `_test.zig` files are exempt by design;
  `cheat-tests` covers them.
- `cheat-tests` reads `cheat/tests.lock.json` (v3) and requires every baseline
  named test, anonymous group, or named helper to still exist with at least its
  baseline count, assertion count, and direct helper-call count. Assertions are
  alias-aware tokenized `std.testing.expect*` / `std.debug.assert` calls;
  comments and string literals do not count. Local aliases, namespace aliases,
  and `@import("std")` chains are resolved; ambiguous names (a `var`, a non-alias
  `const`, or a function parameter with the same name) are not counted. The
  global `assertions` total covers the whole file, including helper functions;
  per-test counts cover test-block assertions; per-helper counts cover named
  function bodies. Outer bodies include nested bodies. Each test also records
  `helper_calls`: direct calls to assertion-bearing helpers in the same file;
  removing such a call fails `test_helper_calls`. The count is static (no
  argument/ownership, reachability, loop-iteration, cross-file, alias/function
  pointer, or transitive call analysis). Removing/renaming a helper or reducing
  its assertions fails even when the global total is unchanged (for example,
  moving an assertion into a test). Anonymous helpers and transitive call-graph
  attribution are not tracked. Adding tests/assertions/helpers passes; removing,
  renaming, or reducing them fails. `test_names_hash` protects tests, anonymous
  groups, helpers, and helper-call counts in the baseline file itself.
- The `lock` tool accepts `targets` (`cases`, `cheat-literals`, `cheat-tests`,
  default `cases`), validates every requested target before writing any file,
  writes each atomically, and reports partial state if a later write fails.
- Gate runs 19 checks by default; failures use `ZA_E_CHEAT` with deterministic
  details (`file`/`line`/`value_sha256`/`reason` for literals,
  `file`/`test`/`reason` for tests).

The baselines are drift detectors, not signatures. `lock_hash` catches
accidental edits and naive tampering, but a deliberate recompute is still
possible. A reviewed diff and CI provenance remain the real boundary.

**Consequences.**

- A port that hard-codes recorded results or deletes its tests fails before the
  build matrix runs.
- Legitimate constants stay possible with a small, reviewed marker budget.
- Recording changes require a reviewed `cheat-literals` re-lock because the
  baseline carries `cases_hash`.
- The scanner is lexical and best-effort; obfuscated access and non-JSONL oracle
  copies remain review responsibilities.