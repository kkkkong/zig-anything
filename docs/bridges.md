# Bridges and type semantics

A bridge is where a rewrite usually dies. This document defines the one bridge
model used by every language, the binary wire, ownership rules, type mappings,
and the semantic traps that decide whether a unit can be ported or must stay in
the host language.

The short version:

- Every port exports a **C ABI**.
- Scalars and strings use **typed fast paths**.
- Structured values use a versioned binary wire, **`ZAW1`**.
- Stateful objects cross as **handles**, never raw pointers.
- Errors cross as **status codes plus encoded errors**; no host exceptions or
  Zig panics cross the boundary.
- If exact semantics cannot be preserved, the unit is **kept in the host** and
  the reason is recorded.

---

## 1. Principles

1. **The ABI is boring.** C calling convention, explicit lengths, explicit
   ownership, no callbacks unless designed, no host runtime types.
2. **No hidden allocations.** Every call takes a context/allocator; every output
   buffer has a documented owner and free function.
3. **No panics across the boundary.** A Zig safety panic is a crash in the driver
   process, reported as an abort. It is never caught and converted silently.
4. **Values are tagged.** The wire preserves `undefined` vs `null`, `NaN`,
   `Infinity`, `-0`, lone UTF-16 surrogates, map order, and integers wider than
   JSON can represent.
5. **Host wrappers are generated.** Hand-written glue is where drift and leaks
   live. The generator owns symbol names, headers, and wrappers.
6. **Keep is a valid outcome.** A bridge that fakes semantics is worse than a
   fallback that ships.
7. **Version everything.** ABI, wire, header, host wrapper, and unit manifest.
8. **Measure the bridge.** Per-call overhead decides whether a unit should be
   ported per call or batched.

---

## 2. The C ABI

### 2.1 Shape

```c
/* Generated: include/za_slugify.h */
#define ZA_ABI_VERSION 1

typedef struct za_ctx za_ctx;

typedef struct {
    uint8_t *ptr;
    size_t   len;   /* bytes written */
    size_t   cap;   /* bytes allocated; used by za_buf_free */
} za_buf;

uint32_t za_abi_version(void);
const char *za_last_error(void);          /* thread-local, valid until next call */

za_ctx *za_ctx_create(const uint8_t *config, size_t config_len);
void    za_ctx_destroy(za_ctx *ctx);

int32_t za_slugify(za_ctx *ctx,
                   const uint8_t *input, size_t input_len,
                   za_buf *out);

void za_buf_free(za_buf *buf);
```

- `int32_t` status: `0` ok, non-zero error code (see §5).
- `za_buf` is allocated by the library with its own allocator. The caller frees
  it with `za_buf_free`; never with `free`, `delete`, or a host GC. `cap` is the
  allocation size, not the number of bytes written.
- Strings are length-prefixed bytes, not NUL-terminated. A separate `..._z`
  variant exists only when the source API requires NUL semantics; it rejects
  embedded NULs at the boundary.
- `za_ctx` owns long-lived state and the handle table. `NULL` is valid for
  stateless functions; stateful functions return `ZA_E_INVALID_ARG`.
- `za_last_error` is a debugging aid, not the primary error channel. It is
  thread-local and must be copied before the next call.

### 2.2 Symbol naming

- `za_<unit>_<function>` for free functions.
- `za_<unit>_<class>_<method>` for methods, with the receiver handle as the first
  argument.
- `za_<unit>_<function>_batch` for batch calls.
- A generated symbol manifest lists every export, its signature, and a hash. Gate
  compares the built library's symbols to the manifest.

Name collisions across units are resolved by including the unit id in the prefix.

### 2.3 Versioning

- `za_abi_version()` is checked by the host wrapper before the first call.
- The header and wrapper carry the same version.
- Adding a function is minor; changing a signature or ownership rule is major.
- Unknown wire tags are rejected; forward compatibility is not assumed.

### 2.4 Why C ABI everywhere

| Host | C ABI access |
|---|---|
| Python | `ctypes` / CPython C API |
| Node.js | N-API shim, koffi, or wasm |
| Go | cgo |
| Ruby | Fiddle or a C extension |
| Java/Kotlin | JNI, or FFM on Java 22+ |
| C#/.NET | P/Invoke (`LibraryImport`) |
| PHP | `ext-ffi` |
| PowerShell | P/Invoke via `Add-Type` |
| C/C++ | direct |
| Rust | `extern "C"` |
| Swift | C interop |

No other ABI has this reach. Zig's `export fn` and `@cImport` make it the path of
least resistance.

---

## 3. Wire format `ZAW1`

The wire is used for arrays, maps, objects, errors, batches, and any value whose
type is not a scalar/string. It is not JSON: JSON cannot distinguish `undefined`
from `null`, cannot represent `NaN`/`Infinity`/`-0` portably, cannot preserve map
order or non-string keys, and is slow on the hot path.

### 3.1 Envelope

```
offset  size  field
0       4     magic "ZAW1"
4       2     version (u16, little-endian) = 1
6       2     op (u16)
8       4     flags (u32)
12      4     payload_len (u32)
16      ...   payload
```

- Little-endian everywhere, including on big-endian targets (encode/decode
  explicitly; no `@bitCast` of structs).
- `payload_len` is bytes, not elements.
- Flags: bit 0 = batch, bit 1 = has_error, bit 2 = has_effects, bits 3–31 reserved
  and must be zero.
- Maximum envelope: 256 MiB by default, configurable per context. Larger payloads
  must be streamed through a blob handle, not allocated.

### 3.2 Value tags

| Tag | Name | Payload |
|---:|---|---|
| 0 | null | — |
| 1 | undefined | — |
| 2 | false | — |
| 3 | true | — |
| 4 | int | zigzag varint (i64; larger values use `bigint`) |
| 5 | uint | uvarint |
| 6 | f64 | 8 bytes IEEE-754, little-endian, exact bits |
| 7 | string | uvarint length + UTF-8 bytes |
| 8 | utf16 | uvarint code-unit count + u16 units, little-endian |
| 9 | bytes | uvarint length + raw bytes |
| 10 | array | uvarint count + values |
| 11 | map | uvarint count + (key, value) pairs |
| 12 | set | uvarint count + values |
| 13 | error | name string + message string + code value + fields map |
| 14 | handle | u64 id + type string + u32 generation |
| 15 | decimal | string (scale-preserving decimal, e.g. "1.2300") |
| 16 | bigint | sign i8 + uvarint length + magnitude bytes |
| 17 | date | i64 epoch milliseconds + i32 offset minutes + tz string |
| 18 | blob | 32-byte SHA-256 + uvarint length (payload stored out of band) |
| 19 | opaque | type string + bytes |

- Tags 4/5 are **64-bit** in the default wire. Values outside `i64`/`u64` use
  `bigint` (tag 16); a host that does not support bigint must keep the unit.
- `decimal` is a string, not a binary float. Preserve trailing zeros and scale;
  they are observable in formatting. A decimal library is linked where the source
  uses decimal arithmetic.
- `utf16` exists for JS/Java/C#/PowerShell strings that may contain lone
  surrogates. Converting to UTF-8 would be lossy; do not do it silently.
- `map` preserves insertion order and allows non-string keys. Duplicate keys are
  rejected at decode time.
- `set` preserves the observation order; the comparator decides whether order is
  meaningful based on the unit policy.
- `error` fields is a map of structured metadata (`errno`, `code`, `path`, etc.).
- `handle` is opaque to the host; the host wrapper only stores the numeric id and
  passes it back. The type string is checked by the library.
- `blob` is for large values; the actual bytes live in the case blob store, keyed
  by SHA-256. A `blob` in a wire payload must be resolved by the host before the
  call or passed as a pointer/length fast path.

### 3.3 Encoding rules

- `uvarint`: unsigned LEB128, max 10 bytes for u64; reject overlong encodings.
- `zigzag`: `(n << 1) ^ (n >> 63)` for i64; decode with an overflow check.
- Strings are UTF-8 by default. Invalid UTF-8 is allowed in `bytes`, never in
  `string`; a source that allows invalid text uses `bytes` or `utf16`.
- Arrays/maps have a maximum depth (default 128) and a maximum element count
  (default 16 MiB). Decoders must check before allocating.
- Every length is validated against remaining bytes before use. No `ptr + len`
  arithmetic without a bounds check.
- No NUL termination. No alignment requirements beyond the envelope.
- Decoders are fuzzed; encoders are tested for canonical output.

### 3.4 Batch payload

A batch call uses flags bit 0 and a payload:

```
uvarint count
for each item:
  uvarint arg_count
  arg_count values
```

The response:

```
uvarint count
for each item:
  u8 status
  value (if status == 0)
  error (if status != 0)
```

- Result order is preserved, even when the library uses a thread pool.
- One item's error does not abort the batch.
- The host wrapper exposes a typed batch API, not raw wire.

### 3.5 Handle table

- Each context has a `HandleTable` mapping `u64 id` → `{type, generation, object}`.
- Ids are monotonically increasing, never reused; generation catches stale
  handles even if an id is somehow recycled.
- `za_handle_release(ctx, id)` destroys the object. Double-release is an error,
  not a crash.
- The table is bounded (default 1M handles); exceeding it returns
  `ZA_E_OUT_OF_MEMORY` or `ZA_E_LIMIT`.
- Thread affinity: a handle is owned by the context/thread that created it unless
  the object is explicitly marked thread-safe.
- No raw Zig pointers cross the ABI. A host cannot forge a handle without the
  type tag and generation.

---

## 4. Memory and ownership

| Object | Owner | Free |
|---|---|---|
| `za_ctx` | host | `za_ctx_destroy` |
| `za_buf` returned by a call | host | `za_buf_free` |
| input buffers | host | host's allocator; library must not retain |
| handle | host, until release | `za_handle_release` |
| long-lived library state | context | `za_ctx_destroy` |
| per-call temporaries | library arena | reset at end of call |

- The library must not retain pointers into host input buffers after a call
  returns, unless the API explicitly documents a copy.
- The library uses the allocator configured at context creation. The default is
  `std.heap.c_allocator` for C ABI; tests use a leak-checking allocator.
- Out-of-memory returns `ZA_E_OUT_OF_MEMORY`; it never aborts.
- `za_buf` may be allocated with capacity > len. `za_buf_free` uses `cap`, not
  the returned `len`.
- Host wrappers copy into host objects before freeing the buffer. They never
  expose a `za_buf` to user code.
- Per-call arenas are reset only after all outputs are encoded. A failed encode
  frees the arena and returns an error.

### 4.1 Zero-copy paths

- `bytes` and `string` inputs can be passed as pointer + length without copying
  when the host can guarantee lifetime for the duration of the call.
- Outputs that are large (`bytes`, `string`, blobs) may be written into a
  caller-provided buffer first; if it is too small, return `ZA_E_BUFFER_SMALL`
  with the required size, and the host retries.
- Batch APIs accept arrays of pointers/lengths to avoid one allocation per item.
- Do not zero-copy across an async boundary; the host may move or free the
  buffer.

### 4.2 Arena policy: scratch vs result

An arena is the right default for **temporary** memory, not for everything.
Returning an arena slice after `deinit` is a use-after-free.

```
Does the allocation escape the call/function?
├── no  -> scratch arena, defer deinit
└── yes
    ├── returned to the caller -> caller's allocator, caller frees
    ├── owned by a struct/context -> free in deinit
    └── FFI output -> library allocator, za_buf_free/handle release
```

Canonical pattern:

```zig
pub fn slugify(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const scratch = try normalize(arena, input); // does not escape
    const trimmed = std.mem.trim(u8, scratch, " \t\r\n");
    return try allocator.dupe(u8, trimmed);      // caller owns the result
}
```

Rules:

- Result-returning exports document `OWNER: caller` and the allocator.
- Per-call/per-request arenas are reset at a bounded boundary; never a process-
  lifetime arena unless explicitly bounded.
- `errdefer` cleans up partial construction; `defer` covers normal and error
  exits.
- No `page_allocator` or global allocator in ported library code; no host
  `free()` on library buffers.
- FFI handle tables are empty after context destroy; outputs are freed by the
  generated free function.
- Leak tests use a leak-checking allocator and exercise error paths.
- Gate's `memory` check enforces these rules; see
  [`agent-guardrails.md`](agent-guardrails.md#1-memory-ownership).

---

## 5. Errors and status codes

| Status | Name | Meaning |
|---:|---|---|
| 0 | `ZA_OK` | Success. |
| 1 | `ZA_E_INVALID_ARG` | Null/len/type/range invalid. |
| 2 | `ZA_E_NOT_FOUND` | Missing export, handle, file, or key. |
| 3 | `ZA_E_TYPE` | Wire tag/type mismatch. |
| 4 | `ZA_E_OUT_OF_MEMORY` | Allocation failed. |
| 5 | `ZA_E_USER` | The source function returned/raised a user error. Payload is an `error` value. |
| 6 | `ZA_E_ABORT` | The port trapped/panicked/segfaulted; driver died. |
| 7 | `ZA_E_CANCELED` | Cancellation requested. |
| 8 | `ZA_E_LIMIT` | Depth/count/size/handle limit exceeded. |
| 9 | `ZA_E_VERSION` | ABI/wire mismatch. |
| 10 | `ZA_E_INTERNAL` | Bug in the port or bridge. |
| 11 | `ZA_E_BUFFER_SMALL` | Caller buffer too small; required size returned. |
| 12 | `ZA_E_UNSUPPORTED` | The port intentionally does not implement this path. |

- Status 5 carries a full `error` value: name, message, code, fields. The host
  wrapper rethrows/raises the closest native error type.
- Status 6 is emitted by the **driver**, not the library (the library is gone).
  It includes the signal/exit code and stderr tail.
- Zig error sets are mapped explicitly in `bridge.zig`; there is no generic
  `anyerror` leak. Unknown errors map to `ZA_E_INTERNAL` with the error name.
- `errno` is captured immediately after a failed C call and encoded in fields.
- Host exceptions: see §6.

### 5.1 Exception mapping

| Host mechanism | Port representation | Back to host |
|---|---|---|
| Python `raise` | `error` value + `ZA_E_USER` | raise a generated exception class with the original name/message |
| JS `throw` | `error` value + `ZA_E_USER` | `throw` an `Error` with name/message; custom fields attached |
| Java/Kotlin exception | `error` value + `ZA_E_USER` | `env->ThrowNew` a generated exception class |
| C# exception | `error` value + `ZA_E_USER` | throw a generated exception type |
| Ruby `raise` | `error` value + `ZA_E_USER` | `rb_raise` the original class where possible |
| PHP `Throwable` | `error` value + `ZA_E_USER` | throw a generated exception class |
| PowerShell error | `error` value + `ZA_E_USER` | `Write-Error` / throw a generated exception |
| Go `error` | `error` value + `ZA_E_USER` | return an `error` with the message/code |
| Go `panic` | `error` value + `ZA_E_USER` (if recovered) | keep panic semantics in the host wrapper if the original does |
| C return code/`errno` | status + fields | return the same code/`errno` |
| C `longjmp`/signals | not supported | keep the unit in C |

- Stack traces are not reproduced. If the app observes stack traces (logs,
  serialized errors, tests), the unit is kept or the trace is explicitly
  normalized and documented.
- Exception messages can change between runtime versions. Record the exact
  runtime version and message; a mismatch is a real mismatch, not noise.
- Cleanup/finalizers are not guaranteed to run at the same point. Units that
  observe destructor timing are kept.

---

## 6. Strings and Unicode

The single most common source of "it passed 300 cases but broke production".

| Language | String model | Indexing/length | Invalid/lone surrogates | Zig view |
|---|---|---|---|---|
| JavaScript/TypeScript | UTF-16 code units | `length`, `slice`, `charAt` are code units | Lone surrogates allowed; UTF-8 encoding replaces/throws depending on API | `Utf16View` |
| Java | UTF-16 code units | `length`, `substring`, `charAt` are code units | Unpaired surrogates allowed | `Utf16View` |
| Kotlin/JVM | UTF-16 | same as Java | same | `Utf16View` |
| C#/.NET | UTF-16 | `Length`, `Substring` are code units | Unpaired surrogates allowed | `Utf16View` |
| Python | Unicode code points | `len`, slicing are code points | `str` can hold lone surrogates (e.g. `surrogatepass`) | `CodePointView` or WTF-8 |
| Ruby | Bytes + encoding | `length` characters for UTF-8, bytes for ASCII-8BIT | Invalid sequences possible; encoding is per string | `ByteView` + encoding tag |
| C | Bytes, NUL-terminated by convention | `strlen` bytes | Any byte; embedded NUL truncates | `[*:0]const u8` or `[]const u8` |
| Go | UTF-8 bytes | `len` bytes; `range` yields runes, invalid → U+FFFD | Invalid UTF-8 allowed in strings | `ByteView` / `Utf8View` |
| PHP | Bytes | `strlen` bytes; `mb_*` for characters | Any byte | `ByteView` |
| PowerShell | .NET UTF-16 | code units | unpaired surrogates allowed | `Utf16View` |
| Rust | UTF-8 `str` | bytes; `chars()` code points | `str` is always valid; `[u8]` for bytes | `Utf8View` |
| Swift | Extended grapheme clusters | `count` grapheme clusters | valid Unicode | `GraphemeView` (keep if sensitive) |

Rules:

- A function that uses `.length`, `.slice`, `charAt`, indexing, or offset-based
  APIs must use the matching view. Do not convert to UTF-8 and pretend.
- `Utf16View` stores `[]const u16` and exposes code-unit length/slice. Conversion
  to UTF-8 is explicit and can fail on lone surrogates.
- `CodePointView` decodes UTF-8/WTF-8 into code points with a stable index only
  when the source requires code-point offsets. Python slicing is O(n) unless an
  index is built; build one when the function is hot.
- Ruby strings carry an encoding; the bridge preserves it. A UTF-8 method on an
  ASCII-8BIT string is a different operation.
- C strings with embedded NUL are a trap: the source API truncates; the port must
  truncate at the same byte, not reject silently.
- NUL is a valid byte in Python/JS/Go/Ruby strings; length-prefixed wire preserves
  it. NUL-terminated C APIs cannot; the adapter documents the truncation.
- Unicode case mapping, normalization, collation, and grapheme segmentation are
  **not** hand-rolled. Use ICU4C, the host's runtime, or keep the unit. Record the
  Unicode/ICU version.
- Turkish `İ/ı`, German `ß/ẞ`, Greek final sigma, Kelvin sign, long s, Arabic-
  Indic digits, zero-width joiners, and emoji sequences belong in every string
  trap pack.
- UTF-8 validation is explicit. Never pass unvalidated bytes to `std.unicode`
  APIs that assume validity.

### 6.1 Case folding example

A Python `slugify` using `str.lower()` is not the same as ASCII `toLower`:

- `"İ".lower()` → `"i̇"` (two code points: i + combining dot).
- `"I".lower()` → `"i"` in the default locale; Turkish locale differs.
- `"ß".lower()` → `"ß"`; `.casefold()` → `"ss"`.
- `"Σ".lower()` → `"σ"`; final position → `"ς"`.

The bridge does not choose. The port calls the same ICU operation (or keeps the
unit), and the trap pack records the exact outputs.

---

## 7. Numbers

### 7.1 Integer widths and overflow

| Source | Type | Behavior | Zig mapping |
|---|---|---|---|
| JS/TS | `number` | f64; bitwise ops ToInt32/ToUint32; integers exact to 2^53 | `f64` + explicit `@intFromFloat`/ToInt32 helpers |
| Python | `int` | arbitrary precision | `i64`/`u64` with checks, or `std.math.big.int` |
| C | `int`, `long`, `size_t` | signed overflow UB; unsigned wraps; widths platform-dependent | `c_int`, `c_long`, `usize`; explicit wrapping/checked ops |
| Go | `int`, `int64`, `uint64` | signed overflow wraps two's complement; `int` is 32/64 by arch | `i64`/`u64` or `isize`/`usize` for `int` |
| Ruby | `Integer` | arbitrary precision | `i64`/`u64` with checks, or bigint |
| Java | `int`, `long` | signed overflow wraps; shifts mask count | `i32`, `i64`; `@shlWithOverflow`? use explicit mask |
| Kotlin | `Int`, `Long`, `UInt`, `ULong` | JVM semantics | `i32`, `i64`, `u32`, `u64` |
| C# | `int`, `long`, `uint`, `ulong` | unchecked by default; `checked` throws | `i32`, `i64`, `u32`, `u64`; `std.math` checked |
| PHP | `int` (64-bit typical) | overflow becomes float | `i64` + explicit `f64` fallback matching PHP |
| PowerShell | .NET integers | same as .NET | `i32`/`i64` |
| Rust | `i32`, `u64`, ... | overflow panics in debug, wraps in release unless `wrapping_*` | exact width; explicit ops |

Rules:

- Use `+%`, `-%`, `*%` only when the source **wraps**; otherwise use checked
  arithmetic and return the source's error/overflow behavior.
- C signed overflow is UB. Compile the original with UBSan during recording; if
  the result depends on UB, mark the unit high-risk/keep.
- Do not rely on Zig's build mode to match source overflow. Make it explicit.
- `@intCast` after a range check; never on untrusted input without a check.
- Shifts: JS masks the count mod 32; Java mod 32/64; C shifts out of range are UB;
  Python shifts are arbitrary precision. Encode the rule per language.
- `usize`/`isize` are target-width. If the source uses fixed-width `size_t`,
  record the target; cross-compiling does not prove behavior.

### 7.2 Division and modulo

| Source | `/` | `%` | Notes |
|---|---|---|---|
| JS | float division | sign of dividend, truncated | `-7 % 3 == -1` |
| Python | `/` float; `//` floor | sign of divisor | `-7 // 3 == -3`, `-7 % 3 == 2` |
| C | trunc toward zero | sign of dividend | `-7 / 3 == -2`, `-7 % 3 == -1`; INT_MIN / -1 UB |
| Go | trunc toward zero | sign of dividend | same as C for values; division by zero panics |
| Ruby | integer `/` floors | sign of divisor | `-7 / 3 == -3`, `-7 % 3 == 2` |
| Java | trunc toward zero | sign of dividend | `Integer.MIN_VALUE / -1 == Integer.MIN_VALUE` |
| C# | trunc toward zero | sign of dividend | `int.MinValue / -1` throws `OverflowException` in checked, wraps unchecked |
| PHP | `/` float; `intdiv` trunc | sign of dividend | `%` trunc; division by zero throws |
| PowerShell | `/` double for ints | .NET remainder | casts matter |

The port uses explicit helpers (`divFloor`, `modFloor`, `divTrunc`, `modTrunc`),
not raw operators, when the source language differs from Zig's defaults.

### 7.3 Floats and formatting

- Use `f64`/`f32` with exact bit preservation. Do not enable fast-math or
  `@setFloatMode(.optimized)` in ported code.
- The wire carries `f64`. `f32` values are widened on transport; if the source
  observes `f32` bit patterns, NaN payloads, or `float` formatting that depends on
  32-bit precision, keep the unit or carry the 4 bytes as `opaque` with an explicit
  policy.
- `NaN` payloads, signaling vs quiet, and `-0` can be observable via bit casts,
  serialization, or `Object.is`. Preserve bits when the source exposes them;
  otherwise document the comparison policy.
- Float-to-text is a language feature, not a generic formatter:
  - JS `Number::toString` (shortest round-trip, exponent thresholds, `-0` → `"0"`).
  - Python `repr(float)` (shortest, `-0.0`, `nan`, `inf`, exponent style).
  - Java `Double.toString` (`1.0E21`, always a decimal point, `NaN`).
  - C `printf("%g")` (libc-specific, locale-sensitive).
  - Go `strconv.FormatFloat` (shortest, `+Inf`, `NaN`).
  - Ruby `Float#to_s` (exponent style, `-0.0`).
  - C# `double.ToString("R")` / default (culture-sensitive).
  - PHP `(string)$float` (`serialize_precision`, locale-independent since PHP 8).
  - PowerShell/.NET formatting (culture-sensitive).
- Implement a formatter per source language in `fmt/` and test it against golden
  outputs. Never use Zig's default formatting for host-visible text just because
  it looks similar.
- Parsing is equally language-specific: `parseInt`, `Number`, `int`, `strtol`,
  `strconv.ParseFloat`, `Float.parse`, `Double.parseDouble`, `floatval`, and
  PowerShell casts differ on whitespace, radix, signs, `NaN`, and overflow.

### 7.4 Big integers and decimals

- Python/Ruby big integers: use `std.math.big.int` with an explicit allocator, or
  keep the unit if performance/formatting is not worth it.
- Java `BigInteger`, C# `BigInteger`: same.
- Java `BigDecimal`, C# `decimal`: use a decimal library that preserves scale and
  rounding mode. Do not map to `f64`.
- PHP integers overflow to float; the port must reproduce that transition.
- Formatting big numbers (grouping, scientific notation, locale) is a trap pack.

---

## 8. Collections, order, and equality

| Source | Ordered? | Notes |
|---|---|---|
| JS `Map` | insertion | Keys keep insertion order; `NaN` is a key; `-0` and `0` unify. |
| JS object | mostly insertion | Integer-like keys sorted ascending, then string keys, then symbols. |
| JS `Set` | insertion | `NaN` equals itself; `-0`/`0` unify. |
| Python `dict` | insertion | Since 3.7; `None`, tuples, custom hashable keys. |
| Python `set` | unordered | Iteration order is hash/table dependent; do not reproduce. |
| Ruby `Hash` | insertion | Any object key; `eql?`/`hash` semantics. |
| PHP array | insertion | Ordered map; integer/string key coercion. |
| Java `HashMap` | unordered | `hashCode`/`equals`; iteration order can change with capacity. |
| Java `LinkedHashMap` | insertion | Use when order is observable. |
| Java `TreeMap` | sorted | Comparator semantics matter. |
| C# `Dictionary` | unordered | Do not rely on order. |
| C# `SortedDictionary` | sorted | Comparer semantics. |
| Go `map` | randomized | Iteration order is deliberately random; never reproduce. |
| Go slice | ordered | Use for ordered data. |
| C array | ordered | Length is separate. |
| PowerShell hashtable | unordered | `[ordered]` preserves insertion. |

Rules:

- Use `std.ArrayHashMap` for insertion-ordered maps; use `std.HashMap` only when
  order is not observable.
- If the original's iteration order is observable and not insertion/sorted (e.g.,
  Java `HashMap`, Python `set`, Go `map`), the port cannot match it reliably.
  Keep the ordering-sensitive part in the host, or change the API only after the
  port matches (never during the port).
- Hash/equality semantics are part of the behavior: Python `1 == 1.0 == True`,
  JS `Map` key unification, Java `equals`/`hashCode`, Ruby `eql?`, PHP key
  coercion. A generic Zig map will not match all of them.
- Sorting stability:
  - JS `Array.prototype.sort` is stable (ES2019) and compares strings by default.
  - Python `sorted`/`list.sort` is stable.
  - Java `List.sort` is stable; `Arrays.sort` for objects is stable, primitives
    are not.
  - C# `List.Sort` is unstable; `OrderBy` is stable.
  - Go `sort.Slice` is unstable; `sort.SliceStable` is stable.
  - C `qsort` is unstable.
- Comparator semantics (locale collation, numeric strings, case-insensitive,
  null placement) must be recorded, not guessed. ICU collation is not the same as
  byte order.

### 8.1 JSON

- JSON has no `undefined`, `NaN`, `Infinity`, `-0` (as distinct), or non-string
  map keys. Hosts differ in how they serialize them.
- Do not use JSON as the bridge wire for structured values. Use `ZAW1`.
- For APIs that genuinely produce JSON text, record the exact text, key order,
  whitespace, number formatting, and Unicode escaping. A port that produces
  "equivalent" JSON with different key order is a mismatch.
- JSON parsing edge cases: duplicate keys, lone surrogates, big integers, `1e999`,
  trailing data, BOM, comments (some hosts allow), and error messages with
  positions. Trap pack them.

---

## 9. Objects, handles, and classes

### 9.1 When a struct is enough

Use a plain Zig struct when:

- The value is pure data.
- It has no identity observable by the host.
- It has no cycles or shared mutable aliases.
- Its lifetime is the call.

The bridge encodes/decodes it as a map or a fixed record. Prefer fixed records for
hot paths; maps are for dynamic shapes.

### 9.2 When a handle is required

Use a handle when:

- The object has identity (`===`, `is`, `id()`, reference equality).
- It has mutable state across calls.
- It participates in a cycle or a graph.
- It owns resources (file, socket, DB connection, native handle).
- Its destructor timing is observable.

Handle API:

```c
uint64_t za_slugifier_create(za_ctx *ctx, const uint8_t *args, size_t len, int32_t *status);
int32_t  za_slugifier_slugify(za_ctx *ctx, uint64_t self, const uint8_t *in, size_t len, za_buf *out);
int32_t  za_slugifier_destroy(za_ctx *ctx, uint64_t self);
```

- The host wrapper stores the handle in a host object and calls destroy exactly
  once.
- Explicit close is preferred over finalizers. Finalizers are a safety net, not a
  lifecycle.
- A handle is not a pointer. A forged/stale handle returns `ZA_E_NOT_FOUND` or
  `ZA_E_INVALID_ARG`.
- The handle table is per context; passing a handle from another context is an
  error.
- Inheritance and dynamic dispatch: closed set → tagged union; open set with an
  explicit vtable → vtable; reflection/proxies/open class loading → keep.
- Prototypes/metatables/`Proxy`/`method_missing`/`__getattr__` are dynamic
  behavior; keep them.

### 9.3 Host wrapper lifetimes

| Host | Wrapper | Close |
|---|---|---|
| Python | class with `close()` and `__enter__`/`__exit__` | explicit; `__del__` best-effort |
| JS/TS | class with `close()`, `Symbol.dispose` | explicit; `FinalizationRegistry` best-effort |
| Go | struct with `Close()` | explicit; `runtime.SetFinalizer` avoided |
| Ruby | class with `close` | explicit; `ObjectSpace` finalizer avoided |
| Java | `AutoCloseable` + `Cleaner` | explicit; cleaner best-effort |
| Kotlin | `Closeable`/`use` | explicit |
| C# | `IDisposable`/`SafeHandle` | explicit `using` |
| PHP | class with `__destruct` | explicit `close()` preferred |
| PowerShell | `IDisposable` | explicit `Dispose()` |

Do not claim deterministic destruction where the host does not provide it.

### 9.4 Classes, inheritance, and exceptions

| Source | Zig | Rule |
|---|---|---|
| class | `struct` | Fields + methods as functions |
| constructor | `init(...) !Self` | `errdefer` partial cleanup |
| destructor | `deinit(self: *Self)` | Explicit `defer` at the use site |
| inheritance (state) | composition | Forward methods explicitly |
| closed polymorphism | tagged union + exhaustive `switch` | Best for sealed/known variants |
| open polymorphism | vtable + opaque context | Lifetimes and thread affinity explicit |
| interface | vtable or tagged union | Choose by openness |
| `instanceof`/downcast | tagged union + `switch` | No RTTI by default |
| exception | error union `!T` | Error sets carry no payload |
| exception with fields | result union with `ErrorInfo` | Type/message/code/fields preserved |
| `try`/`catch`/`finally` | `try`/`catch`/`defer`/`errdefer` | Cleanup order matters |
| copy constructor | explicit `clone(allocator)` | No hidden deep copy |
| move | ownership transfer + invalidate source | Document it |
| reflection/finalizers/dynamic dispatch | keep in host | Do not fake it |

Class pattern:

```zig
pub const Slugifier = struct {
    allocator: std.mem.Allocator,
    separator: []u8,

    pub fn init(allocator: std.mem.Allocator, separator: []const u8) !Slugifier {
        const sep = try allocator.dupe(u8, separator);
        errdefer allocator.free(sep);
        return .{ .allocator = allocator, .separator = sep };
    }

    pub fn deinit(self: *Slugifier) void {
        self.allocator.free(self.separator);
    }

    pub fn slugify(self: *Slugifier, input: []const u8) ![]u8 {
        // ...
    }
};
```

Exceptions with payload:

```zig
pub const ParseError = error{ Invalid, Overflow, OutOfMemory };

pub const ErrorInfo = struct {
    kind: ParseError,
    message: []const u8,
    code: ?i64 = null,
};

pub const Result = union(enum) {
    ok: i64,
    err: ErrorInfo,
};
```

Rules:

- Do not encode user errors as `@panic`/`unreachable`.
- Do not put allocated messages in a Zig error value; use `ErrorInfo` with a
  documented owner/allocator, or a static message.
- At the C ABI, map both to a status plus an encoded `error` value; the host
  rethrows its native exception.
- Keep units that depend on stack traces, finalizers, reflection, or open
  runtime dispatch.
- `gate`'s `oop` check enforces these rules; see
  [`agent-guardrails.md`](agent-guardrails.md#2-oop-and-exceptions).

---

## 10. Async, callbacks, and concurrency

### 10.1 Async stays in the host

The Zig core is synchronous. The host owns the event loop, promises, tasks,
goroutines, coroutines, and cancellation.

| Host | Pattern | Port |
|---|---|---|
| JS/TS | `async`/`Promise` | N-API async work or a JS wrapper returning a Promise; Zig call runs on a worker |
| Python | `asyncio` | Keep, or run the sync core in an executor; do not fake an event loop |
| Go | goroutines/channels | Keep orchestration; port pure functions called from Go |
| Java/Kotlin | `CompletableFuture`, coroutines | Keep; run the sync core on an executor |
| C# | `Task`, `async`/`await` | Keep; run the sync core on a task |
| Ruby | fibers/threads | Keep |
| PHP | request lifecycle | Sync only |
| PowerShell | pipeline/jobs | Keep |

- Do not port a function whose observable behavior depends on scheduling,
  interleaving, or cancellation timing. Record it as `keep` with the reason.
- N-API async work is allowed; the callback must be thread-safe and must not call
  back into JS except through N-API.
- Python's GIL: `ctypes.CDLL` releases the GIL during the call; the Zig code must
  not touch Python objects. `PyDLL` keeps the GIL; use only when required.
- JNI: attach/detach threads correctly; no JNI calls from a thread that is not
  attached.
- .NET: P/Invoke blocks the calling thread; use `Task.Run` in the wrapper if the
  original API is async, but do not change the observable ordering without
  recording it.

### 10.2 Callbacks

Default: **keep** function-typed parameters in the host. A callback across FFI is
a lifetime, threading, and re-entrancy hazard, and it is rarely the hot path.

If a callback must cross:

- Generate a trampoline with an explicit `user_data` pointer.
- Pin the host callable for the lifetime of the registration.
- Define the thread it is called on and whether it may re-enter the library.
- Never call a callback while holding an internal lock.
- Propagate callback errors as a status; do not unwind.
- Document that callback ordering/timing may differ if the host is concurrent.

Generators/iterators: either materialize fully (only if finite and the source
does not observe laziness) or keep. Never fake lazy semantics.

### 10.3 Threads

- Port only units whose observable behavior is deterministic under the recorded
  concurrency model. Otherwise keep the orchestration in the host.
- A context is single-threaded by default. `za_ctx_create_threadsafe` opts into
  internal locking; the default is no hidden locks.
- Batch calls may use `std.Thread.Pool`; result order is preserved by index.
- Shared mutable state needs explicit synchronization; Zig safety modes do not
  detect data races. Stress tests and code review are not a proof.
- Record under a fixed number of threads and a fixed schedule where possible;
  treat scheduling-dependent output as noise and review it.

---

## 11. Batch APIs

Per-call FFI overhead loses to a JIT for tiny functions. The fix is to move the
loop, not to micro-optimize the call.

### 11.1 Shape

```c
int32_t za_slugify_batch(za_ctx *ctx,
                         const uint8_t *wire_in, size_t in_len,
                         za_buf *wire_out,
                         uint32_t threads);
```

- `wire_in` is a `ZAW1` batch payload (array of argument tuples).
- `wire_out` is a batch response, order-preserving, per-item status.
- `threads = 0` means "choose" (CPU count, capped); `1` means sequential.
- The host wrapper exposes `slugify_many(items) -> results` and preserves errors
  per item.
- For stateful preparation (e.g., a search index), generate an index handle:
  `create(items) -> handle`, `query(handle, query) -> results`, `destroy(handle)`.

### 11.2 When to generate a batch

`profile` detects:

- A function called once per item in a loop.
- High call count, low self time.
- Data-parallel work (strings, arrays, numeric vectors).
- A pure function with no shared state.

`bridge --batch fn:param` generates:

- A batch export.
- A host wrapper class/function.
- An optional index struct in `port.zig` where the agent can cache preparation.
- A benchmark row comparing per-call vs batch.

Do not batch:

- Functions with order-dependent side effects.
- Functions that mutate shared state without synchronization.
- Tiny calls where the data copy costs more than the work (measure).

### 11.3 Example

```python
# Generated wrapper (illustrative)
from za_slugify import SlugifyBatch

batch = SlugifyBatch(keys)          # once; keys stay on the Zig side
order = batch.rank("se", limit=20)  # per keystroke; indexes, best first
```

The batch object owns a handle; `close()` releases it. The host does not loop over
items in Python.

---

## 12. Language matrix

### 12.1 Python

| Aspect | v0.1 (MVP) | v1 |
|---|---|---|
| Mechanism | JSONL subprocess (MVP); ctypes is v0.2 | CPython extension (`Py_LIMITED_API` where possible) |
| Build | `zig build` port executable | `zig build-lib -dynamic` plus `Python.h` via `@cImport` |
| Recording driver | Python, imports the original | same |
| Strings | UTF-8 by default; `str` may contain lone surrogates → `utf16`/WTF-8 | same |
| Ints | `i64`/`u64` checked, bigint for unbounded | same |
| Dicts | insertion order → `ArrayHashMap` | same |
| Exceptions | `error` value → generated exception class | same |
| Async | keep / executor | keep |
| Enable | marked block rebinds module globals | same |
| Call overhead | ~1–3 µs (order of magnitude) | lower |

v0.1 is **subprocess-first**: the Python driver and the Zig port exchange UTF-8
JSONL, so process/pipe overhead dominates tiny calls. The ctypes/CPython rows are
the v0.2/v1 target once the behavior loop and gate are proven. The subprocess
port is still useful as a sandboxed fallback and as the recording transport.

Notes:

- The subprocess port reads UTF-8 JSONL and uses a per-request arena; the Python
  driver pins stdin/stdout to UTF-8 on Windows (`reconfigure(encoding="utf-8")`).
- `ctypes` releases the GIL for `CDLL` calls; the Zig code must not touch Python
  objects.
- Returned buffers are copied into Python objects before `za_buf_free`.
- Python's default mutable arguments, `__eq__`, `__hash__`, and descriptor
  behavior are traps; record them.
- `sys.intern`, `id()`, and object identity are not preserved across the bridge;
  keep units that observe them.

### 12.2 C

| Aspect | Design |
|---|---|
| Mechanism | direct C ABI; `zig cc` can compile the original for recording |
| Build | `zig build-lib`/`zig build-exe`; `@cImport` for headers |
| Recording driver | generated native harness linked with the original |
| Strings | bytes + length; NUL semantics preserved where the API requires |
| Structs | `extern struct` with the same layout; `@cImport` types when possible |
| Pointers | `?*T` / `[*]T`; ownership documented; no hidden copies |
| Errors | return codes/`errno`; `longjmp`/signals keep |
| Enable | link-time symbol replacement (same ABI) |
| Call overhead | native; near zero |

Notes:

- Compile the original with UBSan during recording. If output depends on signed
  overflow, strict aliasing, or uninitialized memory, keep the unit or fix the
  original first.
- Bitfields, packing, `volatile`, inline asm, and platform-specific ABI details
  are high-risk; keep unless trivial.
- Struct layout is target-specific. Record on each target; cross-compiling is not
  enough.
- Function-like macros are not functions; the adapter must expand or keep them.
- Link-time enable replaces exported symbols. `static` or always-inlined functions
  cannot be replaced without source changes; keep them or port the whole unit.
- `setjmp`/`longjmp`, signals, `atexit`, and `fork` are control-flow/process
  semantics; keep.

### 12.3 TypeScript / JavaScript

| Aspect | v0.2 |
|---|---|
| Mechanism | koffi (MVP) → generated N-API addon (v1) → wasm (optional) |
| Build | `zig build-lib -dynamic`; N-API shim compiled by `zig cc` |
| Recording driver | Node, imports the original |
| Strings | UTF-16 code units; `Utf16View`; lone surrogates preserved |
| Numbers | `f64`; ToInt32/ToUint32 helpers; BigInt separate |
| Objects | plain data → map/struct; class identity → handle or keep |
| Promises | N-API async work / JS wrapper; keep scheduling-sensitive code |
| Enable | marked block in the module or loader |
| Call overhead | koffi ~0.1–1 µs; N-API similar; wasm copy cost |

Notes:

- `undefined` vs `null`: wire tags 1 and 0. Do not collapse.
- Sparse arrays and holes are not the same as `undefined`; keep or model
  explicitly.
- `Map`/`Set` insertion order and key unification (`NaN`, `-0`) are observable.
- `Date` is milliseconds since epoch + timezone behavior; formatting is a trap.
- `RegExp` is a runtime object with engine-specific semantics. Keep regex-heavy
  units, or link PCRE2/ICU only after recording proves equivalence.
- `JSON.stringify` key order and special values are observable; record exact text.
- `Intl`/ICU data depends on the Node build; record the version.
- The N-API addon must not throw across the C boundary; convert to status/error.
- Worker threads: one context per worker; do not share handles.

### 12.4 Go

| Aspect | v0.3 |
|---|---|
| Mechanism | cgo calling the C ABI |
| Build | `zig build-lib -dynamic`; `go build` with `#cgo LDFLAGS` |
| Recording driver | Go, imports the original package |
| Strings | UTF-8 bytes; invalid UTF-8 preserved; `range` U+FFFD behavior if observed |
| Slices | ptr/len/cap; copy or pin for the call; never retain Go pointers in C |
| Maps | randomized iteration; never reproduce; use ordered data or keep |
| Errors | `error` values → `error` value; `panic`/`recover` semantics |
| Concurrency | keep goroutines/channels; port pure functions |
| Enable | drop-in package via `replace` or wrapper import; Go cannot monkeypatch |
| Call overhead | cgo ~0.1–1 µs plus scheduling |

Notes:

- cgo pointer rules: C may not retain Go pointers after the call. Copy input to C
  memory when the port needs it beyond the call.
- `int` is 32/64 depending on arch; record the target.
- `unsafe.Pointer`, `reflect`, and `interface{}` dynamic behavior are high-risk;
  keep unless the concrete set is closed.
- `defer`/`panic` ordering and `recover` can be observable; keep if so.
- Build tags and `//go:linkname` are not portable; do not rely on them.

### 12.5 Ruby

| Aspect | v0.3 |
|---|---|
| Mechanism | Fiddle (MVP) → C extension (v1) |
| Build | `zig build-lib -dynamic`; extension links `ruby.h` |
| Recording driver | Ruby, requires the original |
| Strings | bytes + encoding tag; preserve encoding |
| Integers | arbitrary precision → i64/bigint |
| Hashes | insertion order → `ArrayHashMap` |
| Symbols | interned string/enum; do not leak symbols |
| Exceptions | `raise` → `error` value → `rb_raise` |
| Enable | marked `require`/method rebinding |
| Call overhead | Fiddle ~1–5 µs; C extension lower |

Notes:

- Ruby GC can move objects (compaction); pin any object passed to C beyond the
  call. Prefer copying.
- `method_missing`, `send`, `define_method`, singleton classes, and open classes
  are dynamic; keep.
- `Time` has nanoseconds and timezone/offset behavior; record.
- Encoding compatibility errors are observable; preserve.
- Threads/fibers: keep orchestration; GVL semantics are not reproducible.

### 12.6 Java / Kotlin

| Aspect | v0.4 |
|---|---|
| Mechanism | JNI; FFM (Java 22+) optional |
| Build | `zig build-lib -dynamic`; JNI headers from the JDK |
| Recording driver | JVM reflection driver |
| Strings | UTF-16 code units; `Utf16View`; unpaired surrogates |
| Primitives | exact widths; `char` is u16 |
| Objects | handle or keep; identity/`equals`/`hashCode` |
| Exceptions | JNI `ThrowNew` with generated classes |
| Concurrency | keep threads/coroutines; port pure functions |
| Enable | classpath shadowing with same FQCN |
| Call overhead | JNI ~0.1–1 µs; FFM similar |

Notes:

- JNI local/global references: delete locals in loops; global refs for pinned
  objects; attach native threads.
- `HashMap` iteration order is not stable; `LinkedHashMap` is.
- `BigDecimal` scale/rounding; `java.time` zone rules; `Locale`/`Collator`.
- Kotlin top-level functions compile to `FileKt` classes; the adapter maps names.
- `synchronized`, `volatile`, virtual threads, and coroutines are scheduling
  semantics; keep if observable.
- Android: ART/JNI differences; treat as a separate target profile, not a desktop
  JVM recording.

### 12.7 C# / .NET

| Aspect | v0.4 |
|---|---|
| Mechanism | P/Invoke (`LibraryImport`) |
| Build | `zig build-lib -dynamic`; .NET project references the native lib |
| Recording driver | .NET reflection driver |
| Strings | UTF-16; `Utf16View` |
| Decimal | 128-bit decimal library; preserve scale |
| Arrays/structs | blittable layouts; explicit marshalling otherwise |
| Exceptions | status/error value → generated exception |
| Async | keep `Task`; sync core on a task |
| Enable | shim assembly/namespace with same API |
| Call overhead | P/Invoke ~0.1–1 µs |

Notes:

- `decimal` is not `double`; do not map it.
- `DateTime`/`DateTimeOffset` ticks, kind, and culture formatting are traps.
- `Dictionary` order is unspecified; `SortedDictionary` comparer semantics.
- `dynamic`, reflection, LINQ deferred execution, and expression trees are keep.
- `LibraryImport` requires blittable types or explicit marshalling; generated
  wrappers handle strings/arrays.
- NativeAOT/trimming can affect reflection-based wrappers; test the published
  shape.

### 12.8 PHP

| Aspect | v0.4 |
|---|---|
| Mechanism | `ext-ffi` |
| Build | `zig build-lib -dynamic` |
| Recording driver | PHP, includes the original |
| Arrays | ordered maps; integer/string key coercion |
| Ints | 64-bit typical; overflow to float |
| Strings | bytes; multibyte functions separate |
| Errors | exceptions → generated exception, or status/`errno` |
| Enable | generated wrapper include; avoid function redeclaration |
| Call overhead | FFI ~0.5–2 µs |

Notes:

- Loose comparison (`==`), numeric strings, and key coercion are traps.
- References (`&`) and copy-on-write are observable; keep if used.
- `__get`/`__call`/dynamic properties are keep.
- Request lifecycle: no persistent state across requests unless the original has
  it; do not introduce it.
- PHP 8 changes to string-to-number comparison and float formatting are recorded.

### 12.9 PowerShell

| Aspect | v0.5 |
|---|---|
| Mechanism | P/Invoke via `Add-Type` |
| Build | `zig build-lib -dynamic`; C# shim declares `DllImport` |
| Recording driver | `pwsh` |
| Values | simple types only; pipeline objects stay |
| Strings | .NET UTF-16 |
| Errors | `Write-Error`/exceptions mapped |
| Enable | dot-source wrapper at end of the original |
| Call overhead | ~0.1 ms per call (PowerShell overhead dominates) |

Notes:

- PowerShell is case-insensitive for `-eq`, `-like`, `-match`, `-contains`, and
  hashtable keys; this is a semantic trap, not a string detail.
- Implicit output, array unrolling, `$null`, and casts (`[int]"abc"`) are
  observable.
- Pipelines, script blocks, `begin/process/end`, and jobs are keep.
- Most slow PowerShell is process startup; porting a function does not fix that.

### 12.10 Later

- **Rust**: `extern "C"`, exact types, error/panic mapping. Rust `String` is UTF-8;
  `std::panic` must not cross the boundary.
- **Swift**: C interop; `String` indexing is grapheme clusters, so keep
  index-sensitive code unless a `GraphemeView` is implemented.
- **WebAssembly**: raw exports + JS glue; no wasm-bindgen. Memory is linear;
  strings/arrays are copied via the wire or shared buffers. Good for sandboxing
  and edge deployment; slower for small calls.

---

## 13. Type mapping

A compact reference. "Keep when" is not exhaustive; the adapter records the actual
reason per export.

| Source concept | Zig representation | Wire tag | Keep when |
|---|---|---|---|
| `bool` | `bool` | 2/3 | — |
| signed int (≤64) | `i8`/`i16`/`i32`/`i64` | 4 | overflow semantics differ and matter |
| unsigned int (≤64) | `u8`/`u16`/`u32`/`u64` | 5 | same |
| arbitrary int | `std.math.big.int` | 16 | library/formatting not worth it |
| `f32`/`f64` | `f32`/`f64` | 6 | NaN payload/formatting semantics matter |
| decimal | decimal library | 15 | scale/rounding not reproducible |
| `char` (UTF-16) | `u16` | 5 | used as a string/code unit |
| string (UTF-8) | `[]const u8` + `Utf8View` | 7 | — |
| string (UTF-16) | `[]const u16` + `Utf16View` | 8 | — |
| bytes | `[]u8` | 9 | — |
| array/list/slice | `[]T` | 10 | sparse/holey semantics |
| tuple/record | `struct` | 11 | dynamic shape |
| map/dict/object | `std.ArrayHashMap` or `std.HashMap` | 11 | order/hash/equality semantics |
| set | `ArrayHashMap(void)` | 12 | unordered iteration is observable |
| `null` | `?T` / tag 0 | 0 | — |
| `undefined` (JS) | tag 1 / explicit union | 1 | — |
| optional | `?T` | 0/absent | absence vs null distinction |
| union/`any`/`interface{}` | tagged union / `std.json.Value` | any | open set of shapes |
| date/time | `i64` ms + tz / `std.time` | 17 | calendar/locale/TZ rules |
| duration | `i64` ns/ms | 4 | unit/timebase ambiguity |
| regex | PCRE2/ICU handle | 14 | engine features/locale |
| class/object | handle / struct | 14/11 | identity/cycles/dynamic dispatch |
| function/callback/closure | keep | — | lifetime/reentrancy |
| promise/task/coroutine | host async | — | scheduling observable |
| error/exception | status + error value | 13 | stack trace/cleanup semantics |
| pointer | `?*T` / `[*]T` | 9/14 | ownership/aliasing unknown |
| buffer | `[]u8` | 9 | — |
| enum | `enum` | 4/7 | ordinal/string representation |
| UUID | `[16]u8` | 9 | formatting/version |
| JSON value | `std.json.Value` | 11 | exact text/order/duplicates |
| DB row/result set | handle or struct | 11/14 | driver semantics |

The adapter's manifest records each export's mapping, bridge mode (`typed` or
`wire`), and any keep decision.

---

## 14. Semantic trap packs

`record` adds cases automatically when it detects the relevant API. The packs are
per language and versioned.

| Trap | Languages | Cases |
|---|---|---|
| String offsets/length | JS, Java, C#, Python, Ruby, C, Go, PHP, PowerShell | emoji, combining marks, surrogate pairs, lone surrogates, NUL, invalid UTF-8, CRLF |
| Unicode case/normalization | all | İ/ı, ß/ẞ, Σ/ς, Kelvin, long s, Arabic-Indic digits, ZWJ, NFC/NFD/NFKC/NFKD |
| Regex | JS, Python, Ruby, Java, C#, Go, PHP, PowerShell | lookaround, backrefs, `\w`/`\b`, case-insensitive non-ASCII, runtime patterns, flags |
| Number formatting | all | 1e21, 1e-7, -0, NaN, ±Inf, subnormals, 2^53±1, 2^63, long decimals |
| Integer overflow | C, Go, Java, C#, PHP, Python bigint | min/max, MIN/-1, shifts, conversions |
| Division/modulo | all | negative operands, zero, MIN/-1 |
| Bitwise/shift | JS, Java, C, C#, Go | ToInt32, mask count, sign extension |
| Map/object order | JS, Python, Ruby, PHP, Java, C#, Go, PowerShell | integer-like keys, insertion order, rehash, randomized iteration |
| Sort stability/comparator | all | equal keys, locale collation, numeric strings, null placement |
| Null/undefined/absence | JS, Python, Ruby, Java, C#, PHP, PowerShell | missing key vs present null, default args, optional fields |
| JSON | all | key order, duplicate keys, big ints, lone surrogates, 1e999, error positions |
| Dates/timezones | all | DST boundaries, leap day, epoch, far future/past, locale formatting |
| Locale/collation | JS, Java, C#, Python, Ruby, PHP, PowerShell | Turkish, German, Greek, CJK, emoji |
| Decimal | Java, C#, PHP, Python | scale, rounding, 0.1+0.2, formatting |
| Exceptions | all | type, message, code, nested cause, cleanup order |
| Callbacks/async | JS, Python, Go, Java, C#, Ruby | ordering, cancellation, reentrancy |
| Reflection/dynamic | JS, Python, Ruby, PHP, Java, C#, Go, PowerShell | eval, proxies, method_missing, dynamic |
| C UB/platform | C | signed overflow, uninitialized memory, aliasing, bitfields, packing, endianness |
| GC/finalizers | JS, Python, Ruby, Java, C#, PHP | identity, weak refs, destructor timing |
| PowerShell quirks | PowerShell | case-insensitive comparisons, pipeline, implicit output, casts |
| Ruby encoding | Ruby | UTF-8 vs ASCII-8BIT, invalid sequences |
| Go maps/goroutines | Go | randomized iteration, scheduling, panics |
| JVM hash/order | Java/Kotlin | HashMap order, hashCode, string interning |
| .NET culture | C# | current culture, decimal, DateTime formatting |

If a trap cannot be resolved exactly, the export is kept. The report lists the
trap and the reason.

---

## 15. What must stay in the host

Keep (do not fake):

- `eval`, `new Function`, `exec`, `compile`, `send`, `__getattr__`, proxies,
  metatables, `method_missing`, dynamic imports.
- Reflection-driven behavior: `java.lang.reflect`, `System.Reflection`,
  `Go reflect`, Python `getattr`/`vars`, Ruby `send`, PHP variable variables.
- Open class hierarchies, mixins, traits with runtime dispatch, monkeypatching.
- Closures/function-typed parameters, unless a dedicated trampoline is designed
  and tested.
- Generators/iterators whose laziness or side-effect interleaving is observable.
- Async runtimes, promises/tasks, goroutines/channels, coroutines, fibers, and
  scheduling-dependent code.
- Threads/locks with observable ordering; data-race-dependent behavior.
- GC identity, weak references, finalizers, destructor timing, `id()`/`===`.
- Regex objects with engine-specific semantics, unless a matching engine is
  proven on the trap corpus.
- Locale/ICU/date-time behavior that the port cannot reproduce exactly.
- Decimal/bigint behavior without a proven library and formatter.
- FFI callbacks, signals, `setjmp`/`longjmp`, `fork`, `exec`, process control.
- C with inline asm, `volatile`, bitfields, packing, or target-specific ABI.
- UI/DOM/framework objects, streams, sockets, DB connections, native handles
  with unknown ownership.
- Code that observes stack traces, memory addresses, or timing.

Keeping a function is recorded in `unit.json`:

```json
{
  "kept": [
    {
      "name": "Slugifier",
      "reason": "mutable identity + finalizer timing",
      "trap": "gc-identity",
      "since": "2026-11-26"
    }
  ]
}
```

The shadow/front door re-exports the original for kept exports. The report shows
the kept surface; it is not hidden.

---

## 16. Bridge testing

Every bridge must pass:

1. **ABI conformance**: all symbols exist; `za_abi_version` matches; header
   signatures match the symbol manifest.
2. **Wire round-trip**: encode/decode all tags, including `undefined`, `NaN`,
   `-0`, lone surrogates, empty maps, duplicate keys (rejected), max depth.
3. **Malformed input fuzz**: truncated lengths, overlong varints, huge counts,
   depth bombs, invalid UTF-8, bad tags, double-free, stale handles.
4. **Boundary values**: null/0-length, max length, 0 items, 1 item, max items.
5. **Error mapping**: user errors, OOM, timeout, abort, version mismatch.
6. **Leak tests**: every allocation freed; `za_buf_free` correct; handle table
   empty after destroy; no growth over 1M calls.
7. **Thread tests**: batch order, context thread affinity, callback thread rules.
8. **Crash tests**: a deliberate segfault/panic in a driver is reported, not
   swallowed.
9. **Host wrapper tests**: strings, numbers, dict order, exceptions, lifetimes,
   close/destroy.
10. **Cross-platform tests**: Windows/macOS/Linux; 32/64-bit where supported;
    endianness for the wire (decode test, even if no big-endian target).
11. **Differential tests**: the same cases through the original and the port.
12. **Performance smoke**: per-call and batch overhead within the documented
    order of magnitude; no accidental quadratic copies.

The wire decoder is fuzzed in CI with `std.testing.fuzz` or a custom harness. A
malformed payload must never panic, allocate unbounded memory, or read out of
bounds.

---

## 17. Performance notes

Approximate per-call overhead, to be measured on the target machine:

| Mechanism | Order of magnitude |
|---|---|
| C direct | nanoseconds |
| JNI / P/Invoke / N-API / cgo | ~0.1–1 µs |
| Python ctypes | ~1–3 µs |
| Ruby Fiddle | ~1–5 µs |
| PHP FFI | ~0.5–2 µs |
| PowerShell P/Invoke | ~0.1 ms (PowerShell overhead dominates) |
| wasm JS glue | copy cost + ~µs |

Rules:

- Do not port a leaf function called once per item without a batch API; it will
  lose to a JIT.
- Keep the wire out of the hot path for scalars; use typed fast paths.
- Avoid JSON on the bridge. It is a correctness and performance regression.
- Copy only when ownership requires it; use pointer+length for read-only inputs.
- Reuse contexts and buffers; do not allocate a context per call.
- Measure with `bench --mode per_call` and `--mode batch`; report both.
- For CLI/server lifts, measure startup and RSS, not just function time.

---

## 18. Bridge security

- Treat every host input as hostile: lengths, counts, tags, UTF-16 units, handles.
- Validate before allocating; check `len <= remaining`; cap depth/count/total.
- No `@ptrFromInt` on host values; no arbitrary free; no format strings.
- Handle table lookups validate type + generation; double-free is an error.
- No panics on malformed input; return `ZA_E_*`.
- Do not leak host paths, secrets, or environment values in errors.
- Fuzz the decoder and the host wrappers. A bridge bug is a remote code execution
  bug in the host process.
- Keep the C ABI surface minimal: only the generated functions, no generic
  "call any symbol" dispatcher.
- Sign/verify release artifacts; pin the wire/ABI version.

---

## 19. Adding a language

A capability card is required for each adapter. Template:

```md
## <Language>

- Mechanism:
- Build:
- Recording driver:
- Strings:
- Numbers:
- Collections:
- Objects/handles:
- Errors:
- Async/callbacks:
- Enable/disable:
- Call overhead:
- Keep list:
- Traps:
- Fixtures:
- CI:
- Status:
```

Checklist:

1. Detection from manifests/files.
2. Export discovery with signatures (use the language's own parser/reflection
   where possible; tree-sitter where not).
3. Type mapping and keep rules.
4. Bridge and build integration.
5. Driver: `load`, `call`, `reset`, `coverage`, `shutdown`.
6. Trap packs and generator hints.
7. Record/replay/diff conformance.
8. Batch API for hot loops.
9. Enable/disable or a documented front-door-only path.
10. Cross-platform CI, fixtures, docs, and a performance smoke test.

A language without an exact enable mechanism is still useful: it can ship through
the front door/shadow and keep its fallback visible. The adapter says so; it does
not pretend.

---

## 20. Zig API versioning

Every generated port is tied to **Zig 0.17.1** and to a hashed docs bundle:

- `unit.json` records `zig_version` and `api_bundle_hash`.
- Generated `bridge.zig`/`build.zig`/wrappers carry a version header.
- `build.zig.zon` sets `minimum_zig_version`.
- `zig_api` retrieves signatures/examples from the pinned bundle; it never returns
  a different version.
- `TASK.md` and `port_unit` include the version, bundle hash, API cards, and the
  rule "do not use APIs from memory".
- Every agent round compiles with the pinned toolchain; compiler diagnostics are
  the final authority.
- `gate` checks `api-version` separately from `api-surface` (exported symbols).

When upgrading Zig:

1. Add a new docs bundle; keep the old one for pinned workspaces.
2. Run the golden port suite against the new compiler.
3. Apply migration notes and regenerate generated files.
4. Re-run `record` only if behavior changed; otherwise `diff`/gate.
5. Update `unit.json`, `TASK.md`, and evidence.

A compiler upgrade is a migration. It is not a formatter run, and it is not
allowed to silently change port behavior. See
[`agent-guardrails.md`](agent-guardrails.md#3-zig-api-versioning-and-rag) for the
full protocol.
