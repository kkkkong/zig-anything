# Cases, determinism, and gate

A rewrite is only as good as the behavior it was checked against. This document
defines the case format, how cases are generated and recorded, how noise is
handled, how comparison works, and what `gate` refuses to accept.

The one-sentence version:

> A case is one input plus the exact observable behavior the original produced,
> stored in a reviewable, content-addressed record; gate fails if the recording
> was edited, the original changed, or the port hard-codes answers.

---

## 1. What a case is

A case contains:

- **Input**: function arguments, `this`/receiver, and setup (files, env, stdin,
  argv, fixtures).
- **Expected outcome**: a returned value or a thrown/raised error.
- **Effects**: stdout/stderr, exit code, files, HTTP, SMTP, DB dump, when
  applicable.
- **Metadata**: language, source hash, runtime version, seed, provenance, tags.
- **Comparison policy**: exact/tolerant, ordered/unordered, float mode, error
  fields.

A case is not a unit test written by hand. It is a recorded observation of the
original, generated or supplied, that the port must reproduce.

---

## 2. Case format

JSONL: one JSON object per line in `cases/cases.jsonl`.

```json
{
  "v": 1,
  "id": "sha256:9f2c…",
  "unit": "slugify",
  "fn": "slugify",
  "args": [
    { "t": "string", "v": "Hello, World!" }
  ],
  "expect": {
    "ok": { "t": "string", "v": "hello-world" }
  },
  "meta": {
    "lang": "python",
    "runtime": "CPython 3.11.9",
    "source_hash": "sha256:…",
    "provenance": "generated",
    "tags": ["ascii", "punctuation"],
    "seed": 1844674407370955161,
    "duration_ns": 14200
  },
  "compare": {
    "floats": "value",
    "maps": "ordered",
    "text": "exact"
  }
}
```

### 2.1 Envelope fields

| Field | Type | Required | Meaning |
|---|---|---:|---|
| `v` | integer | yes | Case format version. Currently `1`. |
| `id` | string | yes | `sha256:` of the canonical input identity (see §2.5). |
| `unit` | string | yes | Unit ID. |
| `fn` | string | yes | Export/function name, or `ctor`/`method` with `this`. |
| `args` | Value[] | yes | Positional arguments, encoded as tagged values. |
| `this` | Value | no | Receiver for methods; omitted for free functions. |
| `setup` | Setup | no | Files, env, stdin, argv, fixtures. |
| `expect` | Outcome | yes | `{ "ok": Value }` or `{ "err": ErrorValue }`. |
| `effects` | Effects | no | Observable side effects. |
| `meta` | Meta | yes | Provenance and environment. |
| `compare` | Compare | no | Per-case overrides; unit policy is the default. |

### 2.2 `Setup`

```json
{
  "argv": ["slugify", "--sep", "-"],
  "stdin": { "t": "bytes", "b64": "..." },
  "env": { "TZ": "UTC", "LANG": "C.UTF-8" },
  "cwd": ".",
  "files": {
    "input.txt": { "t": "string", "v": "Hello" },
    "large.bin": { "t": "blob", "sha256": "…", "len": 12345 }
  },
  "reset": "truncate-table"
}
```

- `env` records only deterministic, non-secret values. Secrets are scrubbed and
  listed as names with `<redacted>`; if behavior depends on a secret, the case is
  not recordable and the unit is kept or a test fixture is used.
- `files` are materialized in a fresh temp working directory. Paths are relative
  and normalized. Large/binary content uses a blob reference.
- `cwd` is relative to the temp workspace root, not the host.
- `reset` is an adapter-defined fixture reset (DB truncate, temp dir cleanup).

### 2.3 `Outcome` and `ErrorValue`

```json
{ "ok": { "t": "map", "order": "insertion", "v": [ { "k": { "t": "string", "v": "a" }, "v": { "t": "int", "v": "1" } } ] } }
```

```json
{
  "err": {
    "t": "error",
    "name": "ValueError",
    "message": "input must not be empty",
    "code": null,
    "fields": {
      "errno": { "t": "int", "v": "22" }
    }
  }
}
```

- Error comparison defaults to `name` + `message` + `code` + `fields`.
- `stack` may be recorded as a hash for diagnosis, but is not compared by default.
- `cause`/`inner` can be nested; the comparator walks it.
- Error messages are version-specific. The runtime fingerprint is part of the
  recording; a different runtime is a different target, not noise.

### 2.4 Tagged values

The full tag table is in [`bridges.md`](bridges.md#32-value-tags). In JSON:

| Tag | JSON shape | Notes |
|---|---|---|
| `null` | `{"t":"null"}` | — |
| `undefined` | `{"t":"undefined"}` | JS only; distinct from null. |
| `bool` | `{"t":"bool","v":true}` | — |
| `int` | `{"t":"int","v":"-42"}` | Decimal string, arbitrary precision. |
| `uint` | `{"t":"uint","v":"42"}` | Decimal string. |
| `float` | `{"t":"float","v":"1.5"}` | Special: `"nan"`, `"inf"`, `"-inf"`, `"-0"`. |
| `float_bits` | `{"t":"float_bits","v":"0x3ff0000000000000"}` | Exact IEEE-754 binary64 bits. |
| `float_bits32` | `{"t":"float_bits32","v":"0x3fc00000"}` | Exact IEEE-754 binary32 bits. |
| `string` | `{"t":"string","v":"…"}` | UTF-8; invalid UTF-8 must use bytes/utf16. |
| `utf16` | `{"t":"utf16","v":["0x0041","0xd83d","0xde00"]}` | Code units, including lone surrogates. |
| `bytes` | `{"t":"bytes","b64":"…"}` | Base64. |
| `blob` | `{"t":"blob","sha256":"…","len":123}` | Out-of-band content. |
| `array` | `{"t":"array","v":[…]}` | Ordered. |
| `map` | `{"t":"map","order":"insertion","v":[{"k":…,"v":…}]}` | Ordered default; `unordered` opt-in. |
| `set` | `{"t":"set","order":"insertion","v":[…]}` | Order is observable only if declared. |
| `error` | `{"t":"error","name":"…","message":"…","code":…,"fields":{…}}` | — |
| `handle` | `{"t":"handle","id":"…","type":"…","generation":0}` | Case files use a stable label, not a live id. |
| `decimal` | `{"t":"decimal","v":"1.2300"}` | Scale-preserving. |
| `bigint` | `{"t":"bigint","sign":-1,"hex":"…"}` | — |
| `date` | `{"t":"date","ms":"…","tz":"UTC"}` | Epoch ms + offset + zone. |
| `opaque` | `{"t":"opaque","type":"…","b64":"…"}` | Adapter-defined; comparison policy required. |

Rules:

- Do not encode integers as JSON numbers; JavaScript/Python/Java parsers lose
  precision differently. Use decimal strings.
- `NaN`, `Infinity`, and `-0` are never JSON numbers. Use tags.
- Map keys are tagged values, not JSON object keys. This preserves order,
  non-string keys, and duplicate detection.
- A `blob` reference must resolve to an existing file with a matching SHA-256 and
  length; a missing/mismatched blob is a recording error, not a mismatch.
- `handle` in a case is a symbolic label. Live handle IDs are process-local and
  never recorded.

### 2.5 Case identity and hashing

```
input_identity = canonical_json({
  unit, fn, args, this, setup
})
id = "sha256:" + hex(sha256(input_identity))
```

- The expected outcome is **not** part of the id. Re-recording after an upstream
  change updates the expectation for the same input; the id stays stable.
- Duplicate inputs are deduplicated by id. The first provenance wins; later
  provenances are merged into `meta.provenance` tags.
- `cases.lock.json` stores the ordered ids and the exact recorded-bytes hash;
  expectation values are covered by that hash, not a separate `expect_hash`.
- Canonical JSON: UTF-8, no whitespace, object keys sorted lexicographically by
  UTF-8 bytes, no duplicate keys, numbers as decimal strings, LF endings.
- The case file itself need not be canonical; hashes are computed on the
  canonicalized form.

### 2.6 Example lines

```jsonl
{"v":1,"id":"sha256:1111…","unit":"slugify","fn":"slugify","args":[{"t":"string","v":"Hello, World!"}],"expect":{"ok":{"t":"string","v":"hello-world"}},"meta":{"lang":"python","runtime":"CPython 3.11.9","source_hash":"sha256:aaaa…","provenance":"generated","tags":["ascii"]},"compare":{"floats":"value","maps":"ordered","text":"exact"}}
{"v":1,"id":"sha256:2222…","unit":"slugify","fn":"slugify","args":[{"t":"string","v":"İstanbul"}],"expect":{"ok":{"t":"string","v":"istanbul"}},"meta":{"lang":"python","runtime":"CPython 3.11.9","source_hash":"sha256:aaaa…","provenance":"generated","tags":["unicode","turkish"]},"compare":{"floats":"value","maps":"ordered","text":"exact"}}
{"v":1,"id":"sha256:3333…","unit":"parse_int","fn":"parse_int","args":[{"t":"string","v":"999999999999999999999"}],"expect":{"err":{"t":"error","name":"OverflowError","message":"int too large to convert","code":null,"fields":{}}},"meta":{"lang":"python","runtime":"CPython 3.11.9","source_hash":"sha256:bbbb…","provenance":"trap","tags":["overflow"]}}
```

A machine-readable schema is in
[`schemas/case.schema.json`](../schemas/case.schema.json).

---

## 3. Effects

Effects are recorded only when the unit/app can produce them. For pure library
functions, `effects` is omitted.

```json
{
  "stdout": { "t": "bytes", "b64": "…" },
  "stderr": { "t": "bytes", "b64": "…" },
  "exit": 0,
  "http": [
    {
      "method": "POST",
      "url": "http://sink.local/v1/charges",
      "headers": [["content-type", "application/json"]],
      "body": { "t": "bytes", "b64": "…" }
    }
  ],
  "smtp": [
    {
      "envelope": { "from": "app@example.test", "to": ["user@example.test"] },
      "headers": [["subject", "Welcome"]],
      "parts": [{ "mime": "text/plain", "body": { "t": "string", "v": "Hi" } }]
    }
  ],
  "files": {
    "created": [{ "path": "out.txt", "sha256": "…", "len": 12 }],
    "modified": [{ "path": "db.json", "before": "…", "after": "…" }],
    "deleted": ["tmp/cache"]
  },
  "db": { "dump": { "t": "string", "v": "…" } }
}
```

- Effects are compared in order unless the unit policy says a collection is a
  multiset.
- HTTP headers are recorded as ordered pairs; sensitive headers (`authorization`,
  `cookie`, `set-cookie`) are redacted by default and the case is marked
  `redacted`.
- Bodies over the blob threshold are stored as blobs; comparison hashes first and
  diffs bytes only on mismatch.
- SMTP records decoded headers and MIME parts, not just the raw DATA, unless
  `smtp-raw` is requested.
- DB state is captured by the user-provided dump command; the dump text is
  compared exactly (or with declared normalizers).
- Filesystem effects cover created/modified/deleted files under the case
  workspace. Absolute paths and mtimes are normalized.

---

## 4. Noise and nondeterminism

`record` runs each case twice. Differences are classified, never silently
accepted.

| Kind | Example | Handling |
|---|---|---|
| `value` | timestamp, UUID, PID, temp path, port | Wildcard pattern; stored in `noise.json`; must be reviewed. |
| `order` | map/hash iteration, concurrent lines | Compare as multiset; stored; must be reviewed. |
| `count` | variable number of log lines/items | `...` wildcard; warn strongly; may indicate concurrency. |
| `unstable` | different results, not explainable | Quarantine; do not use for gate. |
| `crypto-random` | random tokens/keys | Cannot pin; keep or inject a deterministic fixture. |
| `clock` | `now()`, `Date.now()`, `time.time()` | Pin where supported; otherwise wildcard + review. |

`noise.json`:

```json
{
  "v": 1,
  "patterns": [
    {
      "field": "effects.stdout",
      "kind": "value",
      "regex": "[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z",
      "placeholder": "<timestamp>",
      "count": 12,
      "reviewed": false,
      "reviewer": null
    },
    {
      "field": "expect.ok.v",
      "kind": "order",
      "count": 3,
      "reviewed": true,
      "reviewer": "user",
      "note": "Python set iteration; port must return the same set, order ignored"
    }
  ]
}
```

Rules:

- Unreviewed noise blocks gate under `strict` (and is a warning under standard).
- `count` noise is a red flag. It often means concurrency, retries, or a
  nondeterministic code path. The report says so.
- Do not wildcard a value just because the port cannot match it. That is how a
  rewrite "passes" while changing behavior.
- A wildcard pattern is scoped to a field and a case generation; re-recording
  invalidates unreviewed patterns.
- Flaky cases go to `quarantine.jsonl` with the two outcomes and a reason. They
  are visible in `map` and reports; they never count as passes.

### 4.1 Pinning

With `pin_clock: true` (opt-in), the driver pins:

- Clock (`Date.now`, `new Date()`, `time.time`, `datetime.now`, `System.currentTimeMillis`,
  `Instant.now`, `DateTime.Now`, `Time.now`, `Get-Date`).
- RNG (`Math.random`, `random`, `Random`, `rand`, `mt_rand`, `Get-Random`).
- Timezone (`TZ=UTC` by default, recorded), locale (`LANG=C.UTF-8`), `SOURCE_DATE_EPOCH`.
- UUID generation where hookable.
- Network: local sinks or deny.

The port receives the pinned values through a generated `pinned.zig` or an
injected clock/RNG interface. If a unit reads the OS directly from Zig, the port
must take a clock/RNG parameter; otherwise the pin is not effective.

- Pinning changes the original's behavior, so it is off by default. Use it when
  the clock/RNG is an implementation detail and the pinned values are part of the
  contract. The case records the pinned values and the fact that pinning was
  used. The port must use the same values, not "any time".
- Cryptographic randomness cannot be pinned safely. Keep the unit or inject a
  deterministic source behind an interface.

---

## 5. Generation

Cases come from five sources, in priority order:

1. **User inputs**: real traffic, bug reports, production samples (redacted),
   fixtures. Highest value.
2. **Test suite calls**: `record --test-command`, capturing every call the
   original's tests make to the unit.
3. **Workload calls**: calls observed during `profile`/`go`.
4. **Generated edge cases**: type-driven, deterministic.
5. **Semantic traps**: API-driven packs.

### 5.1 Type-driven defaults

| Type | Values |
|---|---|
| `bool` | false, true |
| integer | 0, ±1, min, max, ±2^31, ±2^32, ±2^53, ±2^63, ±2^64, overflow edges |
| float | 0, -0, ±1, min/max normal, min subnormal, NaN, ±Inf, 2^53±1, 1e21, 1e-7 |
| string | empty, ASCII, non-ASCII, emoji, combining, RTL, CJK, NUL, whitespace, long, case-fold traps, invalid UTF-8 (bytes) |
| bytes | empty, NUL, 0xFF, random, long |
| array | empty, singleton, duplicates, nested, large, sparse (if applicable) |
| map | empty, integer-like keys, insertion order, duplicate keys, non-string keys, nested, large |
| optional | absent, null/undefined, present |
| object | empty, defaults, all fields, nested, cycles (handle/keep) |
| date/time | epoch, leap day, DST transitions, far past/future |
| enum | every member, unknown value (if allowed) |

### 5.2 Combination strategy

- One-parameter edges first.
- Pairwise combinations for multi-parameter functions (bounded).
- Random sampling from the type distribution for breadth.
- Trap cases are always included when the relevant API is detected.
- Deduplicate by input id; keep the highest-priority provenance.

### 5.3 Trap detection

`analyze`/`record` scan for:

- String offset/length APIs (`slice`, `substring`, `charAt`, `len`, `strlen`,
  `mb_substr`, `String#[]`).
- Case/normalization APIs (`lower`, `upper`, `casefold`, `normalize`, `toLowerCase`).
- Regex construction and matching.
- Number formatting/parsing (`toString`, `String.format`, `repr`, `printf`,
  `parseInt`, `Double.parseDouble`).
- JSON serialization/parsing.
- Date/time and locale APIs.
- Map/set iteration and sorting.
- Decimal/bigint.
- Exceptions/stack traces.
- Callbacks/async/threads.
- Reflection/dynamic dispatch.

The pack is added to every function in the affected unit. The report lists which
packs ran and which could not be recorded.

### 5.4 Stateful sequences

For objects/handles:

- Constructor cases.
- Method sequences (create → mutate → read → close).
- Invalid state transitions.
- Double-close/use-after-close.
- Reentrancy (if supported).
- Reset between sequences.

Record the sequence as a list of calls, not just one call. The driver executes the
same sequence against the port.

### 5.5 Fuzz mutation

Fuzz starts from the recorded corpus and mutates:

- String code points/code units (insert, delete, replace, splice, case).
- Numeric boundaries (increment/decrement, sign, width).
- Array/map structure (add/remove/duplicate/nest).
- Optionality (present/absent, null/undefined).
- Type-preserving mutations only; do not turn a string into an arbitrary object
  unless the function is dynamic.

Coverage-guided generation is a later enhancement; the initial fuzzer is
seed-based and type-aware.

---

## 6. Recording lifecycle

```
1. verify workspace trust and sandbox policy
2. load unit.json; build/reuse the driver
3. probe exports and signatures
4. generate cases (seed) + user inputs + test calls + traps
5. materialize setup in a temp case workspace
6. run the original twice per case, capture outcome/effects
7. classify noise; quarantine unstable cases
8. deduplicate; assign ids; compute expect hashes
9. scan/redact secrets
10. write cases.jsonl, blobs, noise.json, index.json, and recorded-from.json
    atomically
11. report coverage and warnings; the reviewed cases lock is a separate explicit
    `lock` step and is never refreshed by record
```

- A failed probe writes nothing.
- A partially successful run writes a staging directory; the final rename happens
  only after all cases are processed.
- If the original crashes on a case, that is a recorded error outcome if it is
  deterministic; otherwise the case is quarantined.
- `record` atomically replaces the current case set and keeps a backup plus the
  prior `recorded-from` fingerprint. Fuzz appends only after a successful gate.

---

## 7. Comparison

### 7.1 Defaults

| Aspect | Default | Opt-in |
|---|---|---|
| Values | exact, type + content | — |
| Floats | value equality; NaN == NaN; `-0` distinct | `bits` for exact payload; `tolerance` for numeric code |
| Formatted text | exact bytes | declared normalizer only |
| Maps | ordered | `unordered` when the source semantics are unordered |
| Sets | ordered | `unordered` when iteration order is not meaningful |
| Arrays | ordered | `multiset` only for APIs that return unordered collections |
| Errors | name + message + code + fields | include/exclude fields; stack hash |
| Effects | ordered | multiset for explicitly unordered effects |
| Timing | not compared | benchmark only |
| Memory | not compared | RSS in bench/process mode |

- Tolerance is per unit, saved with the recording, and never applies to formatted
  output. `--float-tolerance 1e-9` is for numeric code, not `toString`.
- `-0` vs `0` is observable in JS (`Object.is`), C (`signbit`), and formatting.
  Default is distinct; a unit can declare otherwise.
- NaN payloads are usually not observable; default ignores payload, `bits` mode
  compares it.
- Unicode normalization is not applied silently. If the source normalizes, the
  output already reflects it; the comparator compares the bytes.
- Line endings are not normalized. A port that emits `\r\n` on Windows when the
  original emits `\n` is a mismatch.

### 7.2 Mismatch signatures

A signature is a stable hash of:

```
kind (value/type/length/error/effect/exit)
+ path (e.g. $.items[2].name, $.error.message, effects.http[0].body)
+ expected shape (tag + length/type, not full value)
+ actual shape
```

- Grouping is by signature, not by message text.
- The report shows the first case and a count for each signature.
- `diff --only <signature>` replays only cases in that group.
- `diff --only <case-id>` replays one case.
- A signature that disappears and reappears is a regression; evidence keeps
  history.

### 7.3 Text diff

- Report the first differing byte and code point/code unit, with a small context
  window.
- For UTF-16 sources, report code-unit offsets; for UTF-8 sources, byte and code
  point offsets.
- Redact mode shows lengths and hashes, not content.

### 7.4 Redaction

`--redact` returns:

- Types, lengths, path, signature, hash prefixes.
- No raw values, no arguments, no request paths, no environment values.
- Safe to paste into an issue or send to another agent.

The server still has the real case locally; redaction only affects the response
and the report copy.

---

## 8. Fuzzing and shrinking

- Fresh seed; generate inputs whose ids are not in the recording.
- Run original and port; compare with the same policy.
- Mismatch → shrink:
  - Delta-debug arguments (remove/replace).
  - Minimize strings by code points/code units; preserve validity.
  - Minimize arrays/maps; preserve types.
  - Preserve the failure signature.
- Output `repro.json` with the minimal case and the exact command.
- `keep` appends the mismatching cases (or all) with provenance `fuzz` to the
  unit's fuzz cases file; the recorded cases and their lock stay untouched.
- If the original is nondeterministic on a fresh input, quarantine it before
  comparing; do not blame the port.

Fuzz evidence is tied to the port hash and the case-set hash. Any rebuild or case
append invalidates a previous "0 mismatches" claim for gate unless the new run
covers it.

---

## 9. Storage, hashing, and integrity

```
cases/
  cases.jsonl          # stable, ordered by id
  quarantine.jsonl     # unstable cases, never used for gate
  blobs/<sha256>       # large/binary content
  noise.json           # classified differences + review state
  index.json           # counts, hashes, per-fn coverage
  recorded-from.json   # source/runtime/target fingerprint
  cases.lock.json      # ordered ids + cases hash (tamper guard)
```

- `cases.jsonl` is append-friendly. `record` replaces it atomically; `fuzz --keep`
  appends.
- Blobs are immutable and deduplicated. A blob is written before the case that
  references it; orphan cleanup runs on `clean`.
- `recorded-from.json`:

```json
{
  "v": 1,
  "unit": "slugify",
  "source": [{ "path": "src/slugify.py", "sha256": "…" }],
  "source_hash": "sha256:…",
  "lang": "python",
  "runtime": "CPython 3.11.9",
  "platform": { "os": "windows", "arch": "x86_64" },
  "generator": "zig-anything 0.1.0",
  "seed": 1844674407370955161,
  "count": 300,
  "cases_hash": "sha256:…",
  "created_at": "2026-11-26T10:00:00Z"
}
```

- `cases.lock.json`:

```json
{
  "v": 1,
  "unit": "slugify",
  "ids": ["sha256:…"],
  "cases_hash": "sha256:…"
}
```

- `ids` is the ordered canonical id of every recorded case; `cases_hash` is the
  SHA-256 of the exact recorded bytes.
- The lock is generated only by the explicit `lock` tool. Gate verifies it but
  never creates or refreshes it. A missing lock makes `tamper` a `skip`; a
  malformed lock or a unit/id/hash mismatch fails with `ZA_E_CHEAT`.
- `lock` is annotated destructive because it refreshes the tamper baseline;
  clients should require write approval. `cases_hash` covers raw bytes, so the
  repo pins `fixtures/**/cases/*.jsonl` to LF in `.gitattributes`.
- Fuzz cases live in `cases.fuzz.jsonl` and are not part of this lock.
- The lock is a guard against accidents and agent cheating, not a cryptographic
  defense against someone with commit access. If an attacker can edit both the
  cases and the lock, only review and CI provenance can help. The docs say so.

### 9.1 Cheat baselines

`cheat/literals.lock.json` and `cheat/tests.lock.json` are separate reviewed
baselines. They are generated only by the explicit `lock` tool
(`targets: ["cheat-literals"]`, `["cheat-tests"]`, or all three targets). Gate
reads them but never refreshes them; a missing file is a `skip`.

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

- `kind` is `string`, `int`, `float`, `float_bits`, or `float_bits32`.
- `value_sha256` hashes `s:<utf8>` for strings, `i:<decimal>` for integers,
  `f:<canonical-f64>` for floats, `b:<0x16-hex-bits>` for exact binary64 bits,
  and `b32:<0x8-hex-bits>` for exact binary32 bits.
  Float text is canonicalized through `f64`; `nan`, `inf`, `-inf`, and `-0` are
  special. Every recorded `float` also contributes its exact `float_bits`, so
  short values such as `1.5` are protected even though `f:1.5` is below the
  three-digit text threshold. A `float_bits` value is always significant.
  Production `std.math.nan(f64|f32)` and `std.math.inf(f64|f32)` calls (including
  a unary minus) are scanned as special float values; `f32` calls match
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
  calls without a `const` alias, and runtime captures are not tracked, and
  untyped number literals remain binary64-only. Recorded
  `float` values also contribute `float_bits32` when the value round-trips
  through binary32 (canonical NaN included). Production explicit
  `const/var x: f32 = <literal>`, `@as(f32, <literal>)`, and
  `@floatCast(<literal>)` contexts (with an optional unary minus) are matched as
  binary32. Same-file functions with an `f32` return type mark a leading literal
  return expression; same-file functions with `f32` parameters mark leading
  literal direct call arguments. Mixed expressions beyond the leading literal,
  cross-file/qualified/alias/function-pointer/method calls, and nested-function
  context are not tracked. When a baseline contains both a
  text entry and an exact-bits entry for the same value, the exact-bits kind is
  reported.
- Every allowed occurrence needs `// recorded-literal: <reason>` on the same or
  previous line, and the reason must match the entry. The marker must be a real
  line comment outside string literals. At most two occurrences may be baselined.
- `_test.zig` files are exempt from `cheat-literals` by design; `cheat-tests`
  covers their test blocks and assertions.
- `lock_hash` is the SHA-256 of the canonical payload
  `{v, unit, cases_hash, entries}` with entries sorted, excluding `lock_hash`
  itself. It detects accidental edits and naive tampering; a deliberate
  recompute is still possible, so reviewed diffs and write approval remain the
  real boundary.
- `cases_hash` must match the current recorded cases; recording changes require
  a reviewed re-lock.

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

- Named tests are keyed by `(file, name)` with `count` for duplicate names.
- Gate requires every baseline test/anonymous group to still exist with at least
  the baseline count, assertion count, and direct helper-call count. Assertions
  are alias-aware tokenized `std.testing.expect*` / `std.debug.assert` calls, so
  comments and strings do not count. Local aliases, namespace aliases, and
  `@import("std")` chains are resolved; ambiguous names (a `var`, a non-alias
  `const`, or a function parameter with the same name) are not counted. The
  global `assertions` total covers the whole file, including helper functions;
  per-test counts cover assertions textually inside each test block.
- Named helpers are keyed by `(file, name)` and use the same superset rule:
  removing/renaming a helper or reducing its assertions fails even when the
  global assertion total is unchanged (for example, moving an assertion from a
  helper into a test). Outer function bodies include nested bodies; anonymous
  helpers and transitive call-graph attribution are not tracked.
- Each test records `helper_calls`: direct calls to assertion-bearing helpers in
  the same file. Removing a helper call from a test fails `test_helper_calls`.
  The count is static: arguments/ownership and reachability are not checked
  (calls in unreachable code still count), loops count one token per call site,
  and cross-file, alias/function-pointer, and transitive helper calls are not
  tracked.
- Adding tests/assertions/helpers passes; removing, renaming, or reducing them
  fails.
- `test_names_hash` checks the integrity of the baseline file itself, including
  tests, anonymous groups, helpers, and helper-call counts. It is not used to
  compare the current source.
- `.gitattributes` pins `fixtures/**/cheat/*.json` to LF.

---

## 10. Gate

Gate is the definition of done. It re-runs the important checks rather than
trusting old evidence.

### 10.1 Checks

| ID | Pass condition | Evidence |
|---|---|---|
| `format` | `zig fmt --check` on the unit. | command, diff |
| `build-debug` | `zig build -Doptimize=Debug`. | stderr tail, artifact hash |
| `build-safe` | `zig build -Doptimize=ReleaseSafe`. | artifact hash |
| `build-fast` | Optional `zig build -Doptimize=ReleaseFast`. | artifact hash |
| `tests-debug` | `zig build test -Doptimize=Debug`. | test count, failures |
| `tests-safe` | `zig build test -Doptimize=ReleaseSafe`. | test count, failures |
| `tests-fast` | Optional `zig build test -Doptimize=ReleaseFast`. | test count, failures |
| `memory` | Leak-checking allocator reports zero leaks at exit; handles released; no page/global allocator in library code; allocating exports have ownership docs; arenas are bounded and deinit on all paths. | allocation counts, scan, test log |
| `oop` | Fallible exports return error unions/result unions; no `@panic`/`unreachable` for user errors; class-like structs have explicit init/deinit; inheritance is composition/tagged union/vtable; kept dynamic behavior is documented. | scan + line list + tests |
| `safety` | No `@setRuntimeSafety(false)`; `unreachable`/`@panic`/`catch unreachable` only with `// INFALLIBLE:` justification; `@ptrCast`/`@intFromPtr` have `// SAFETY:`; no raw FFI in core. | scan + line list |
| `api-surface` | Sorted exported `pub fn`/`pub const`/`pub var` manifest hash is recorded. | symbol list, hash |
| `api-version` | Pinned Zig 0.17.1; docs bundle hash matches evidence; generated files carry the version header; `build.zig.zon` deps pinned. | version, bundle hash, lockfile |
| `replay` | 100% of stable cases match. | diff summary |
| `fuzz` | At least `fuzz_time` seconds or N cases with 0 mismatches for the current port hash. | seed, counts |
| `coverage` | Original source coverage ≥ policy (default 80% lines, 70% branches). | per-function report |
| `stale` | Source hash matches `recorded-from.json`. | hash comparison |
| `tamper` | `unit`, ordered `ids`, and `cases_hash` match `cases.lock.json`; a missing lock is `skip`. | lock comparison |
| `cheat-literals` | Recorded string/int occurrences match the reviewed baseline, markers, count, and `cases_hash`. | literal list, value hashes |
| `cheat-tests` | Per-test/anonymous counts and assertions are a superset of the reviewed baseline. | baseline diff |
| `cheat-runtime` | Production `src/` does not reference case oracles, spawn/load the original, or use `std.net`/`std.http`. | file/line/token scan |
| `deps` | `build.zig.zon` pinned; no unhashed git deps; licenses allowed. | lockfile |
| `cross` | Every declared target compiles. | build logs |
| `size` | LOC ≤ 4× original + 100; binary size within policy (warning by default). | counts |
| `docs` | Public exports have doc comments; kept exports have reasons. | scan |
| `repro` | Optional two clean builds produce identical artifact hashes. | hashes |
| `app` | Whole-app only: replay 100%, fallback 0, effects match. | app replay |

### 10.2 Policy

`.zig-anything/policy.json`:

```json
{
  "v": 1,
  "strict": false,
  "coverage": { "lines": 0.80, "branches": 0.70, "functions": 1.0 },
  "size": { "loc_ratio": 4.0, "loc_slack": 100, "binary_bytes_warn": 15728640 },
  "fuzz": { "seconds": 10, "cases": 1000 },
  "memory": { "forbid_page_allocator": true, "require_ownership_docs": true, "bounded_arenas": true },
  "oop": { "forbid_panic_for_user_errors": true, "require_error_path_tests": true },
  "targets": ["x86_64-windows-gnu", "x86_64-linux-musl", "aarch64-linux-musl"],
  "allow": [
    {
      "check": "safety",
      "path": "port.zig",
      "line": 88,
      "reason": "proven non-null after validation at line 80",
      "expires": "2027-01-01"
    }
  ]
}
```

- Project policy can set thresholds and allow specific justified exceptions.
- Project policy cannot set trust, disable sandbox, or allow network. Those are
  user-level decisions.
- Exceptions expire and are listed in the report. An expired exception fails.
- `strict` turns warnings (coverage, size, docs) into failures. CI uses strict by
  default.

### 10.3 Anti-cheat

A port can pass `diff` without porting anything. Gate refuses:

1. **Hard-coded recorded literals.** `cheat-literals` scans production `src/`
   for string/integer/float literals that equal recorded arguments/results and
   do not appear in the original source. Every allowed occurrence needs a
   `// recorded-literal: <reason>` marker and a matching baseline entry; at most
   two occurrences are allowed. Floats are canonicalized through `f64`;
   `float_bits` covers exact binary64 observations and `float_bits32` covers
   exact binary32 observations.
2. **Case file access.** The `cheat-runtime` scan covers `cases.jsonl`,
   `cases.recorded.jsonl`, `cases.fuzz.jsonl`, `cases.lock.json`,
   `recorded-from.json`, `unit.json`, and `driver.py` in production `src/`. It
   also flags any `.jsonl` filename, so renaming a copied oracle does not evade
   the scan. A port must not read its own test oracle at runtime.
3. **Hidden fallback.** `cheat-runtime` also flags `std.process.Child`,
   `std.process.spawn`, `std.process.run`, `std.process.exec`, `std.DynLib`,
   `std.net`, and `std.http` in production `src/`. The compiler and review
   remain authoritative for less obvious fallback paths.
4. **Removed tests.** `cheat-tests` stores per-test counts and assertion counts
   in `cheat/tests.lock.json`; removing or renaming a test, or reducing its
   assertions, fails. Assertions are alias-aware tokenized `std.testing.expect*`
   / `std.debug.assert` calls, so comments and string literals do not count.
   The global total covers helper functions; ambiguous/shadowed names are not
   counted. Adding tests/assertions passes.
5. **Edited recording.** `cases.lock.json` stores the unit, ordered case ids, and
   the recorded-bytes hash. Removed, reordered, or rewritten cases fail; gate
   never refreshes the lock. Fuzz cases are a separate file and are replayed by
   the `fuzz` check.
6. **Coverage theater.** Per-function coverage, not just overall; a single
   heavily tested function cannot mask unrecorded branches.
7. **Gate edits.** Gate evidence is written after checks; modifying the policy to
   skip a check is visible in the diff and the report. CI should run gate from a
   clean checkout.

These are guards against mistakes and optimistic agents, not a security boundary
against a malicious committer. Review the evidence, not just the green check.

### 10.4 Gate output

```json
{
  "unit": "slugify",
  "passed": true,
  "proof_level": "L5",
  "checks": [
    { "id": "memory", "status": "pass", "details": { "leaks": 0 } },
    { "id": "oop", "status": "pass", "details": { "panics": 0 } },
    { "id": "api-surface", "status": "pass", "details": { "symbols": 3, "hash": "sha256:…" } },
    { "id": "api-version", "status": "pass", "details": { "zig": "0.17.1", "bundle": "sha256:…" } },
    { "id": "replay", "status": "pass", "details": { "passed": 300, "total": 300 } },
    { "id": "coverage", "status": "warn", "details": { "lines": 0.78, "threshold": 0.80 } }
  ],
  "evidence": "zig/units/slugify/evidence/gate.json",
  "port_hash": "sha256:…",
  "source_hash": "sha256:…",
  "cases_hash": "sha256:…",
  "environment": {
    "zig": "0.17.1",
    "os": "windows",
    "arch": "x86_64",
    "cpus": 16
  }
}
```

- Evidence is written atomically; a failed run writes `gate.json` with
  `passed: false` and the failing checks.
- The live default scaffold writes **19 checks**: `case-schema`, `source-hash`,
  `tamper`, `format`, `memory`, `oop`, `safety`, `api-surface`, `cheat-runtime`,
  `cheat-literals`, `cheat-tests`, `build-*`/`tests-*` per matrix mode, `replay`,
  `fuzz`, `port`, and `bench`. The sample above is the target policy shape; see
  [`tools.md`](tools.md#310-gate) for the current evidence.
- `proof_level` is the highest level fully supported by the evidence. A warning
  does not lower the level unless `strict` is on.
- `report` reads evidence and re-runs bench/diff; it never invents numbers.

---

## 11. Evidence bundle

`report/EVIDENCE.json` is the reviewable, machine-readable record:

```json
{
  "v": 1,
  "unit": "slugify",
  "generated_at": "2026-11-26T10:00:00Z",
  "server": { "version": "0.1.0", "zig": "0.17.1", "api_bundle_hash": "sha256:…" },
  "source": { "files": ["src/slugify.py"], "hash": "sha256:…" },
  "port": { "files": ["port.zig", "bridge.zig"], "hash": "sha256:…" },
  "cases": { "count": 300, "hash": "sha256:…" },
  "results": {
    "diff": { "passed": 300, "total": 300 },
    "fuzz": { "generated": 4800, "mismatches": 0, "seed": 991 },
    "bench": { "per_call": 1.3, "batch": 6.4, "verdict": "ship_batch" },
    "gate": { "passed": true, "checks": ["…"] }
  },
  "recipe": [
    "zig-anything record . --unit slugify --count 300 --seed 1844674407370955161",
    "zig-anything diff . --unit slugify",
    "zig-anything fuzz . --unit slugify --time 60 --seed 991",
    "zig-anything gate . --unit slugify"
  ],
  "limits": [
    "Behavior is proven for recorded and fuzzed inputs on this platform only.",
    "Concurrency and timing are not compared."
  ]
}
```

- Every artifact in the envelope has a SHA-256.
- `recipe` is runnable from the workspace root.
- `limits` is not boilerplate: it lists the unit's actual gaps (kept exports,
  unreviewed noise, unsupported traps).
- Optional minisign signature; verification instructions in `REPORT.md`.
- The bundle is committed with the port. It is small; large cases stay in
  `cases/blobs` and are referenced by hash.

---

## 12. Drift

The original keeps changing. Drift detection has three layers:

1. **Source fingerprint**: `recorded-from.json` stores hashes of the unit's source
   files. `diff`/`gate` fail with `ZA_E_STALE` if they changed.
2. **`map`**: lists every port whose original changed since recording;
   `map --check` exits non-zero for CI.
3. **`app_drift`**: replays the original against app cases, lists changed cases,
   finds documented examples not covered by any case, and classifies build
   failures as `original_changed` or `port_regression`.

After an upstream change:

```
map -> for each changed unit: record (new generation) -> diff -> fix -> gate
```

The new mismatches are exactly what changed upstream. Do not "fix" them by editing
the old cases.

---

## 13. Limits

What a passing gate does **not** prove:

- Inputs nobody recorded or fuzzed. The corpus is the ceiling.
- Timing, memory, concurrency, scheduling, or resource usage.
- Behavior on another OS, runtime, ICU/TZ data version, or architecture.
- Code paths that depend on secrets, production data, or external services that
  were not recorded.
- Exact semantics of kept exports; they still run in the host.
- Absence of memory unsafety in the port. Zig safety modes plus tests help; they
  are not a proof.
- Formal equivalence. This is empirical differential testing.

What it does prove, when everything passes:

- On the recorded platform, with the recorded runtime and policy, every stable
  recorded case and every fresh fuzz case matches the original's observable
  behavior, and the port was not allowed to cheat by reading or hard-coding the
  oracle.

That is a strong claim. Do not inflate it.

---

## 14. Case review checklist

Before committing a recording:

- [ ] Every `noise.json` entry is reviewed; `count` noise has an explanation.
- [ ] No secrets or production PII in cases/blobs; redactions are intentional.
- [ ] Trap packs relevant to the unit ran (strings, numbers, regex, dates, JSON).
- [ ] Real inputs are included, not just generated edges.
- [ ] Quarantine is empty or every entry has a reason and an owner.
- [ ] `recorded-from.json` matches the intended source/runtime/target.
- [ ] Memory ownership is reviewed: scratch arenas, caller-owned results, no
      escaping arena slices, leak tests on error paths.
- [ ] OOP/error mapping is reviewed: no panic-as-error, init/deinit, tagged
      unions/vtables, exception payload fields.
- [ ] `api-version` matches the pinned Zig 0.17.1 and docs bundle hash.
- [ ] Case count and coverage are plausible for the unit's size.
- [ ] `cases.lock.json` is committed with the cases.
- [ ] The report states the proof level and the known gaps.
