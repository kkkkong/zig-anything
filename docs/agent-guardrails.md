# Agent guardrails: memory, OOP/errors, and Zig API versioning

These are the three failure modes that make an AI-written Zig port look correct
in a demo and fail in production:

1. **Memory ownership.** The source language had a GC; Zig does not. An agent
   forgets a `defer`, returns memory owned by the wrong allocator, or frees a
   buffer twice.
2. **OOP and exceptions.** Java/C++/C# code is built from classes, inheritance,
   virtual dispatch, and exceptions. Zig has structs, tagged unions, vtables, and
   error unions — but the mapping is not mechanical, and the wrong mapping changes
   behavior.
3. **Zig API drift.** Zig is pre-1.0. The model's training data contains APIs from
   older versions. Code that looks right does not compile, or compiles with
   different semantics.

Every rule here is enforced in three places:

- the generated `TASK.md` and the `port_unit` prompt,
- the `zig_api` retrieval tool and the pinned documentation bundle,
- `gate` checks and generated conformance tests.

The rules are written for the agent, but a human porting by hand should follow
them too.

---

## 0. Non-negotiable rules

1. **The allocator is part of the API.** Every function that allocates says who
   owns the result and which allocator frees it.
2. **No allocation without an owner.** Every `alloc`, `create`, `dupe`, `clone`,
   `ArrayList`, `HashMap`, or arena has a matching `defer`, `errdefer`, `deinit`,
   `free`, `destroy`, or an explicit transfer of ownership.
3. **Scratch memory is not result memory.** An arena may own temporaries; it must
   not own a value that outlives the arena. Copy the result to the caller's
   allocator before the arena is destroyed.
4. **No hidden global allocators.** Library code does not use
   `std.heap.page_allocator`, a global GPA, or `malloc` directly. The allocator is
   passed in or owned by an explicit context.
5. **No panics for user errors.** Use error unions. `@panic`, `unreachable`,
   `catch unreachable`, and `orelse unreachable` require a written invariant and
   a gate exception; they are not an error strategy.
6. **No fake OOP.** Classes become structs; inheritance becomes composition, a
   tagged union, or a vtable; open/dynamic behavior stays in the host.
7. **No API from memory.** Use the pinned Zig 0.17.1 documentation through
   `zig_api` or the bundled docs. If the API is not in the bundle, say so; do not
   invent it.
8. **Compile with the pinned toolchain.** A port is not "done" until
   `zig build` and `zig build test` pass with Zig 0.17.1.
9. **Keep what cannot be preserved.** If the exact semantics require reflection,
   finalizers, dynamic dispatch, or an async runtime, keep the unit in the host
   and record why.
10. **Prove behavior.** Memory correctness and API correctness do not replace
    `diff`, `fuzz`, and `gate`.

---

## 1. Memory ownership

### 1.1 The four lifetimes

Most leaks come from confusing these lifetimes. Decide which one applies before
writing a line of Zig.

> Code samples below are illustrative against Zig 0.17.1. Exact std signatures
> must come from `zig_api` or the pinned docs bundle; do not copy an API from a
> blog post or from memory.

| Lifetime | Owner | Allocator | Freed by | Typical use |
|---|---|---|---|---|
| **Caller-owned result** | Caller | Caller-provided `std.mem.Allocator` | Caller, with `allocator.free`/`deinit` | `slugify(allocator, input) -> ![]u8` |
| **Scratch** | Function/request | Arena or stack | `defer arena.deinit()` | Normalization, tokenization, temporary lists |
| **Operation/request** | Request handler | Arena per request/iteration | `defer arena.deinit()` at the boundary | HTTP request, batch item, CLI command |
| **Long-lived state** | Context/object | Context allocator | Explicit `deinit`/`destroy` | Caches, indexes, open files, handles |
| **FFI output** | Library | Library allocator | `za_buf_free` / handle release | C ABI return values |

Rules:

- **Result memory uses the caller's allocator.** If the caller passes an
  allocator, the result is freed with that same allocator. Document it.
- **Scratch uses an arena.** The arena is destroyed before returning; nothing
  allocated from it escapes.
- **Request arenas are reset per request/iteration.** They are bounded by the
  request, not by the process lifetime.
- **Long-lived state is not an arena** unless the arena is explicitly reset at a
  known boundary and its growth is bounded.
- **FFI memory is never freed by the host allocator.** The library allocates and
  exposes a free function; the host copies the data and calls the free function.

### 1.2 Decision tree

```
Does the value escape the function?
├── no  -> use a scratch arena (or stack), defer deinit
└── yes
    ├── is it a returned buffer/slice?
    │   ├── yes -> allocate from the caller's allocator, document OWNER
    │   └── no  -> is it owned by an object/context?
    │       ├── yes -> store it in the struct, free in deinit
    │       └── no  -> return a handle, or keep the unit in the host
    └── is its lifetime a request/batch item?
        └── yes -> request arena, reset at the boundary
```

If the answer is "the returned slice points into an arena that is about to be
destroyed", the answer is wrong. Copy it or transfer the arena.

### 1.3 Canonical pattern: scratch arena, caller-owned result

```zig
const std = @import("std");

pub const SlugError = error{ Empty, OutOfMemory };

/// Returns a newly allocated slug. The caller owns the result and must free it
/// with the same allocator.
pub fn slugify(allocator: std.mem.Allocator, input: []const u8) SlugError![]u8 {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // Scratch: safe to use arena memory here.
    const normalized = try normalize(arena, input);
    const trimmed = std.mem.trim(u8, normalized, " \t\r\n");
    if (trimmed.len == 0) return error.Empty;

    // Result: must outlive the arena, so copy to the caller's allocator.
    return try allocator.dupe(u8, trimmed);
}
```

Key points:

- `defer arena_state.deinit()` runs on success, error, and early return.
- `normalized` is scratch; it never escapes.
- `allocator.dupe` uses the caller's allocator; the caller frees it.
- If `allocator.dupe` fails, the arena still deinits and the error propagates.

### 1.4 Canonical pattern: request/batch arena

```zig
fn handleBatch(allocator: std.mem.Allocator, items: []const Item) ![]Result {
    const results = try allocator.alloc(Result, items.len);
    var initialized: usize = 0;
    errdefer {
        for (results[0..initialized]) |*r| r.deinit(allocator);
        allocator.free(results);
    }

    for (items, 0..) |item, i| {
        // One arena per item keeps peak memory bounded and resets deterministically.
        var arena_state = std.heap.ArenaAllocator.init(allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        const parsed = try parse(arena, item);
        results[i] = try toResult(allocator, parsed); // result copied out
        initialized += 1;
    }

    return results;
}
```

- The arena is inside the loop, so memory does not accumulate across items.
- `results` uses the caller allocator and is returned; `errdefer` frees it on
  failure, including any already-owned fields via `Result.deinit`.
- `toResult` must copy anything that must outlive the arena.
- `initialized` is incremented only after the slot is fully constructed. This is
  the kind of partially-initialized cleanup `errdefer` must cover.

### 1.5 Canonical pattern: object with explicit init/deinit

```zig
pub const Slugifier = struct {
    allocator: std.mem.Allocator,
    separator: []const u8,

    pub fn init(allocator: std.mem.Allocator, separator: []const u8) !Slugifier {
        const sep = try allocator.dupe(u8, separator);
        errdefer allocator.free(sep);
        return .{ .allocator = allocator, .separator = sep };
    }

    pub fn deinit(self: *Slugifier) void {
        self.allocator.free(self.separator);
        self.* = undefined;
    }

    pub fn slugify(self: *Slugifier, input: []const u8) ![]u8 {
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        const lower = try lowerAscii(arena, input);
        const joined = try replaceAll(arena, lower, " ", self.separator);
        return try self.allocator.dupe(u8, joined);
    }
};
```

- `errdefer` cleans up a partially constructed object.
- `deinit` is idempotent only if documented; setting `self.* = undefined` helps
  catch double-use in Debug, not double-free.
- Never store a slice into an arena inside the object unless the arena is owned by
  the object and destroyed in `deinit`.

### 1.6 Anti-patterns (all fail gate)

| Anti-pattern | Why it fails | Correct pattern |
|---|---|---|
| `return arena.allocator().dupe(u8, x);` after `defer arena.deinit()` | Use-after-free | `allocator.dupe` with caller allocator |
| `const x = try allocator.alloc(...)` with no `defer`/`errdefer` | Leak on error path | `defer allocator.free(x)` or arena |
| `defer allocator.free(x)` inside a loop that appends to a list | Frees too early or grows unboundedly | Per-item arena; free after copy |
| `std.heap.page_allocator` in library code | Untestable, leaks, no ownership | Passed-in allocator |
| Global GPA in a library | Hidden lifetime, thread issues | Context owns allocator |
| `catch unreachable` on allocation | Abort on OOM | Propagate error or return fallback |
| Freeing with `std.heap.c_allocator` when allocated with another | Heap corruption | Same allocator that allocated |
| Host `free()` on `za_buf.ptr` | Cross-allocator corruption | `za_buf_free` |
| `defer` in the wrong scope (inside `if`) | Runs too early | Scope the defer correctly |
| Arena returned by value to caller | Arena state copied/aliased; double deinit | Return a handle that owns the arena |
| Arena deinit before async task completes | Use-after-free | Copy/serialize before deinit, or transfer an owned arena |

### 1.7 `errdefer` and partial construction

Every constructor that acquires more than one resource uses `errdefer` after each
acquisition:

```zig
pub fn open(allocator: std.mem.Allocator, path: []const u8) !File {
    const file = try std.fs.cwd().openFile(path, .{});
    errdefer file.close();

    const buffer = try allocator.alloc(u8, 4096);
    errdefer allocator.free(buffer);

    return .{ .file = file, .buffer = buffer };
}
```

If a later step fails, resources are released in reverse order. The caller only
receives a fully constructed value or an error.

### 1.8 Containers

- `std.ArrayList` and hash maps have `deinit`; call it on every path.
- `toOwnedSlice` transfers ownership; the caller frees the slice, not the list.
- `initCapacity` can fail; use `try` and `errdefer`.
- `append` can fail; a failed append must not leave a half-owned element.
- Reusing a list across iterations is fine, but `clearRetainingCapacity` does not
  free element-owned memory; free each element if it owns memory.
- Arena-allocated containers do not need `deinit` for their backing memory, but
  they still need element cleanup (files, handles) before the arena dies.

### 1.9 Threads and arenas

- An arena is not thread-safe. One arena per thread/request.
- Do not allocate in a worker and free in another thread with a different
  allocator.
- Batch workers return owned results to the coordinator; the coordinator owns the
  final buffer.
- A thread pool with a shared arena needs a lock and a clear reset boundary; avoid
  it unless measured.

### 1.10 Testing and gate

Required tests:

- Every allocation test uses a leak-checking allocator
  (`std.testing.allocator` or an equivalent debug allocator).
- Every error path is exercised; `errdefer` cleanup is verified.
- A long-running loop (e.g., 1M iterations) shows stable RSS; no growth per
  iteration.
- FFI tests leave the handle table empty after destroy.
- Double-close/use-after-close returns an error, not a crash.

Gate `memory` check:

- No `std.heap.page_allocator` or global allocator in library/port code.
- Every exported function that returns owned memory has an `OWNER:` doc comment.
- No `alloc`/`create`/`dupe`/`clone` without a visible owner in the same function
  (heuristic; the leak test is authoritative).
- No `@setRuntimeSafety(false)`.
- Leak-checking tests pass in Debug and ReleaseSafe.
- FFI handle table empty at context destroy.
- Arena resets are inside a bounded loop/request, not at process scope, unless
  documented.

Static analysis cannot prove ownership. The gate combines heuristics, tests, and
review; the report says which.

### 1.11 Arena caveats

Arena is a tool, not a religion:

- It **hides leaks until deinit**. A long-lived request arena can grow to GBs.
  Bound it and reset it.
- It **does not run destructors**. Close files/sockets and release handles before
  `deinit`, or use `errdefer`/`defer` at the right scope.
- It **does not make OOM impossible**. Every allocation can still fail; propagate
  `error.OutOfMemory`.
- It **is not thread-safe**. One arena per thread/request.
- It **is not zeroed**. Do not assume zero initialization.
- It **can mask a wrong result lifetime**. Returning an arena slice after deinit
  is a use-after-free that may pass tests by accident. The canonical pattern
  copies to the caller allocator.
- **Reset does not run destructors.** If the allocator supports retaining capacity
  across requests, reset it only after closing/freeing non-memory resources; check
  the exact 0.17.1 signature with `zig_api`.

---

## 2. OOP and exceptions

### 2.1 Mapping table

| Source construct | Zig mapping | Notes |
|---|---|---|
| `class` / `struct` | `struct` | Fields + methods as functions |
| Constructor | `init(...) !Self` | `errdefer` partial cleanup |
| Destructor / `close` | `deinit(self: *Self) void` | Explicit `defer obj.deinit()` |
| Method | `fn method(self: *Self, ...)` | No implicit `this` |
| Inheritance (state) | Composition (`base: Base`) | Forward methods explicitly |
| Inheritance (behavior, closed set) | Tagged union + `switch` | Best for a known set of variants |
| Inheritance (behavior, open set) | Vtable of function pointers | Dynamic dispatch, manual lifetime |
| Interface | Vtable or tagged union | Choose by openness |
| Abstract class | Vtable/tagged union | No constructors in the vtable unless needed |
| `instanceof` / downcast | Tagged union + `switch` | No runtime type metadata by default |
| Exception | Error union `!T` + error set | Payload via `ErrorInfo`/result union |
| Checked exception | Error set in the function signature | Document which errors are user-visible |
| Custom exception fields | `ErrorInfo` struct or result union | Zig errors carry no payload |
| `try` / `catch` | `try` / `catch |err|` | Explicit error handling |
| `finally` | `defer` | Runs on scope exit, including errors |
| RAII | `defer` / `errdefer` | No hidden destructors |
| Copy constructor | `clone(allocator) !Self` | Explicit deep copy |
| Move | Ownership transfer + invalidate source | Document it; no implicit move |
| Null | `?T` | One null state, not `undefined` vs `null` |
| Object identity | Handle table | Never expose raw pointers |
| Reflection / dynamic dispatch over open types | Keep in host | Do not fake it |
| Multiple inheritance with state | Composition + explicit forwarding, or keep | Ambiguous diamond semantics |
| Finalizer / weak ref | Keep | Zig has no GC/finalizer timing |

### 2.2 Class → struct

Java:

```java
public final class Slugifier {
    private final String separator;
    public Slugifier(String separator) { this.separator = separator; }
    public String slugify(String input) { ... }
}
```

Zig:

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
        _ = self;
        // ...
    }
};
```

- `final` has no direct equivalent; do not add a vtable unless needed.
- `private` is module-level in Zig; keep fields in the struct but document the
  public API.
- The allocator is explicit, not a hidden field allocated by the runtime.

### 2.3 Inheritance → composition (preferred)

Java:

```java
class Animal { String name; void speak() { ... } }
class Dog extends Animal { void speak() { ... } }
```

Zig:

```zig
pub const Animal = struct {
    name: []const u8,
    pub fn speak(self: *const Animal) void { _ = self; }
};

pub const Dog = struct {
    animal: Animal,
    pub fn speak(self: *const Dog) void {
        // Dog-specific behavior; call self.animal.speak() if needed.
    }
};
```

- Composition keeps field ownership clear.
- Forwarding methods are explicit; no implicit base-class calls.
- Object slicing/copy semantics are explicit; no hidden copy constructor.
- If code relies on virtual dispatch through a base pointer, use a vtable or a
  tagged union, not a struct with a base field.

### 2.4 Closed polymorphism → tagged union

```zig
pub const Shape = union(enum) {
    circle: Circle,
    square: Square,

    pub fn area(self: Shape) f64 {
        return switch (self) {
            .circle => |c| c.area(),
            .square => |s| s.area(),
        };
    }
};
```

- The set of variants is closed and known at compile time.
- `switch` is exhaustive; adding a variant is a compile error at every use.
- This is the safest mapping for Java sealed classes, C# discriminated unions,
  and simple visitor patterns.
- If the source opens the set at runtime (plugins, reflection, class loading),
  keep it.

### 2.5 Open polymorphism → vtable

```zig
pub const ShapeVTable = struct {
    area: *const fn (ctx: *anyopaque) f64,
    destroy: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator) void,
};

pub const Shape = struct {
    ctx: *anyopaque,
    vtable: *const ShapeVTable,
    pub fn area(self: Shape) f64 { return self.vtable.area(self.ctx); }
    pub fn deinit(self: *Shape, allocator: std.mem.Allocator) void {
        self.vtable.destroy(self.ctx, allocator);
        self.* = undefined;
    }
};
```

- The vtable owns the dispatch; the context owns the state.
- Lifetime and thread affinity are explicit.
- No RTTI/`instanceof`; if the source relies on it, keep.
- Do not use a vtable for a closed set; tagged unions are simpler and safer.

### 2.6 Exceptions → error unions

Zig error values carry no payload. Use an error set plus an `ErrorInfo` when the
source exception has fields (type name, message, code, path).

Simple:

```zig
pub const ParseError = error{ Invalid, Overflow, OutOfMemory };

pub fn parse(input: []const u8) ParseError!i64 {
    if (input.len == 0) return error.Invalid;
    // ...
}
```

With payload:

```zig
pub const ErrorKind = error{ Invalid, Overflow, OutOfMemory };

pub const ErrorInfo = struct {
    kind: ErrorKind,
    message: []const u8,
    code: ?i64 = null,
};

pub const Result = union(enum) {
    ok: i64,
    err: ErrorInfo,
};

pub fn parse(input: []const u8) Result {
    if (input.len == 0) {
        return .{ .err = .{ .kind = error.Invalid, .message = "empty input" } };
    }
    // ...
}
```

Rules:

- Use `!T` when the caller only needs the error kind.
- Use a result union when the source exception carries data that the caller
  observes (message, code, path, retryable).
- At the C ABI, map both to a status plus an encoded `error` value; the host
  rethrows a native exception.
- Do not put a `[]const u8` message in a Zig error value; error values are
  opaque tags with no payload, not structs.
- Error messages may be static strings or allocated; if allocated, define who
  frees them. Prefer a caller-provided buffer or an owned `ErrorInfo` with an
  explicit `deinit`.

### 2.7 `try`/`catch`/`finally` → `try`/`catch`/`defer`

Java:

```java
try {
    Resource r = open();
    return r.use();
} catch (IOException e) {
    log(e);
    throw e;
} finally {
    close();
}
```

Zig:

```zig
const r = try open();
defer r.close(); // like finally, but scoped
const value = r.use() catch |err| {
    log(err);
    return err;
};
return value;
```

- `defer` runs on normal return and on error return.
- `errdefer` runs only on error; use it for cleanup that should not happen on
  success.
- Cleanup order is reverse of declaration; make it match the source if the order
  is observable.
- `finally` that suppresses/replaces an exception is not a mechanical `defer`;
  model it explicitly and record it.
- `catch` that logs and rethrows maps cleanly; `catch` that changes the exception
  type needs an explicit mapping.

### 2.8 C++ RAII and destructors

- Constructor/destructor pairs become `init`/`deinit`; `defer` at the use site.
- C++ destructor order at scope exit is reverse construction; Zig `defer` is also
  reverse order, but declarations must be in the same order.
- Copy constructors become explicit `clone`; move constructors become ownership
  transfer, with the source invalidated.
- `std::unique_ptr` becomes an owned pointer freed in `deinit`; `std::shared_ptr`
  becomes a ref-counted handle only if the sharing semantics are observable.
- Virtual destructors become a `destroy` function in the vtable.
- Exceptions become error unions; no exception can cross the C ABI.

### 2.9 What must stay in the host

Keep the unit when it relies on:

- Reflection, `getClass()`, `Class.forName`, `System.Reflection`, `instanceof`
  over an open set, dynamic proxies.
- Open class hierarchies, monkeypatching, metaclasses, `method_missing`,
  `__getattr__`.
- Multiple inheritance with state and ambiguous diamond semantics.
- Finalizers, weak references, GC identity, `id()`/`===`.
- Stack traces as observable data.
- Async/await scheduling, threads with observable ordering, locks whose
  contention behavior is part of the result.
- Serialization frameworks that depend on runtime type metadata.

Keeping is a success. The report lists the kept surface and the reason.

### 2.10 Gate `oop` check

- Exported fallible functions return an error union or a result union; no
  `@panic`/`unreachable` for user errors.
- Every `@panic`/`unreachable` has `// INFALLIBLE:` with a proof.
- Class-like structs have `init`/`deinit` (or documented ownership).
- Inheritance is composition/tagged union/vtable, not a fake base pointer.
- Tagged unions are exhaustive; a `switch` has no silent `else` for a closed set.
- Kept dynamic behavior is recorded in `unit.json` with a reason.
- Error-path tests cover cleanup order and payload fields.

---

## 3. Zig API versioning and RAG

### 3.1 The problem

A language model's training data contains many Zig versions. It may write:

- an old `std` function name,
- an old `build.zig` API,
- an old container pattern (`ArrayList` managed vs unmanaged),
- an API that existed on master but not in the pinned release,
- code that compiles but has different semantics.

The compiler catches some of this, but not all. A wrong API can also lead the
agent to "fix" the port by changing behavior.

### 3.2 Pin one version everywhere

- Server and generated ports target **Zig 0.17.1**.
- `build.zig.zon` sets `minimum_zig_version`.
- `unit.json` records `zig_version`.
- Generated files start with `// zig-anything: zig 0.17.1` and a bundle hash.
- `doctor` reports the actual compiler version and refuses a mismatch for
  generated code unless `--allow-zig` is explicit.
- CI runs the pinned version; a nightly canary is non-blocking.

### 3.3 Bundle the docs locally

Ship a versioned documentation bundle with the binary (or download it once,
verify its hash, and cache it):

```
.zig-anything/docs/zig/0.17.1/
  manifest.json          # version, hash, source URLs, build date
  language-reference.md
  std/*.md               # per-module API pages
  build-system.md
  release-notes.md
  migration-notes.md
  pitfalls.md
  index/                 # symbol -> page/section, signatures, examples
```

- The bundle is **trusted** (shipped/verified), unlike repository docs.
- It is **versioned**: a query for `std.ArrayList` returns 0.17.1 only.
- It is **hashed**: evidence records `api_bundle_hash`; gate fails if the bundle
  changes without re-checking.
- No network access is required. An optional `zig-anything docs update` fetches a
  signed bundle; it is not part of `record`/`gate`.

### 3.4 Retrieve, don't dump

Do not paste the whole standard library into the system prompt. It is too large,
too noisy, and increases hallucination.

Use retrieval:

- `zig_api` tool: query by symbol/topic, return signatures, description, a small
  example, source path, version, and hash.
- `zig://docs/zig/0.17.1/...` resources for longer pages.
- `TASK.md` includes:
  - the pinned version and bundle hash,
  - the top API cards relevant to the unit (detected from signatures/imports),
  - a "do not use APIs from memory" instruction,
  - the exact build/test commands.
- `port_unit` prompt includes the same, plus the retrieved snippets for the
  current unit.
- If retrieval finds no match, the tool says "not found in 0.17.1 bundle"; the
  agent must not invent an API. It can search the language reference or keep the
  unit.

Suggested `zig_api` result:

```json
{
  "version": "0.17.1",
  "bundle_hash": "sha256:…",
  "query": "ArenaAllocator",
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
  "truncated": false
}
```

### 3.5 Compiler in the loop

RAG reduces wrong APIs; the compiler is the authority.

- Every agent round ends with `zig build` (and `zig build test` when available).
- Compiler diagnostics are fed back verbatim, with file/line/column.
- No `diff`/`gate` run on code that does not compile with the pinned toolchain.
- If the compiler and the docs disagree, the compiler wins; record the discrepancy
  and update the bundle.
- Warnings are not ignored: `zig build` warnings are surfaced; gate can treat
  selected warnings as failures.

### 3.6 System prompt block

Use this block in `TASK.md`, `port_unit`, and any external agent prompt:

```
ZIG VERSION: 0.17.1 (pinned). API source: the zig_api tool and
zig://docs/zig/0.17.1/* resources. Do not use std/build APIs from memory.
If an API is not in the bundle, say so and query; do not invent it.
Compile with the pinned toolchain before claiming progress.

MEMORY: Every allocation needs an owner. Use an arena for scratch only;
copy results to the caller's allocator before the arena is destroyed.
Use defer/errdefer for cleanup. Never use page_allocator or a global
allocator in library code. No catch unreachable for OOM.

OOP/ERRORS: Classes become structs with init/deinit. Inheritance becomes
composition, a tagged union, or a vtable. Exceptions become error unions
or a result union with ErrorInfo. Never use @panic/unreachable for user
errors. If reflection/finalizers/dynamic dispatch are observable, keep
the unit in the host.

PROOF: Record behavior, replay every case, fuzz fresh inputs, pass gate.
Do not hard-code recorded values. If exact semantics cannot be preserved,
keep the unit and record why.
```

### 3.7 Upgrade procedure

When a new Zig version is adopted:

1. Add a new docs bundle; keep the old one for pinned workspaces.
2. Run the golden port suite against the new compiler.
3. Apply migration notes; regenerate `bridge.zig`, `build.zig`, and wrappers.
4. Re-run `record` only if the compiler change alters behavior; otherwise re-run
   `diff` and gate.
5. Update `unit.json`, `TASK.md`, and the version card.
6. Keep the old toolchain available until every workspace migrates.

A compiler upgrade is a migration, not a formatting change.

### 3.8 Gate `api-version` check

- `zig version` matches the manifest.
- The docs bundle hash matches the one recorded in evidence.
- No deprecated/removed API usage is detected in a scan (best-effort; the
  compiler is authoritative).
- `build.zig.zon` pins dependencies and `minimum_zig_version`.
- Generated files carry the version header.
- The report records the compiler path/version and bundle hash.

`api-surface` (exported symbols/header) is a separate check; do not conflate
them.

---

## 4. Agent checklist

Before handing a port back:

- [ ] Every allocation has an owner: caller result, scratch arena, request arena,
      long-lived state, or FFI buffer.
- [ ] No arena slice escapes after `deinit`; results are copied to the caller's
      allocator.
- [ ] Every resource has `defer`/`errdefer`/`deinit`; partial init is cleaned up.
- [ ] No `page_allocator`, global GPA, or raw `malloc` in library code.
- [ ] No `catch unreachable`/`@panic`/`unreachable` for user errors.
- [ ] Classes are structs with explicit `init`/`deinit`.
- [ ] Inheritance is composition/tagged union/vtable; dynamic behavior is kept.
- [ ] Exceptions map to error unions/result unions; payload fields are preserved.
- [ ] `finally`/RAII order is tested where observable.
- [ ] Every std/build API used is present in the 0.17.1 bundle or confirmed by
      `zig_api`.
- [ ] `zig build` and `zig build test` pass with the pinned compiler.
- [ ] Leak tests pass; error paths are covered.
- [ ] `diff`, `fuzz`, and `gate` pass; kept exports have reasons.

---

## 5. Prompt template (copy-paste)

```text
You are porting code to Zig 0.17.1. The pinned API bundle is the only source
of std/build signatures. Query zig_api before using an API you are not certain
about. Never invent an API. If it is not in the bundle, say so.

Memory rules:
- Pass the allocator explicitly.
- Use an arena for scratch only; free/deinit it with defer.
- Copy returned data to the caller's allocator; never return an arena slice.
- defer/errdefer every resource; no page_allocator or global allocator.
- No catch unreachable for OOM.

OOP/error rules:
- class -> struct + init/deinit; composition before inheritance.
- closed polymorphism -> tagged union; open -> vtable; dynamic -> keep in host.
- exception -> error union or result union with ErrorInfo.
- try/catch/finally -> try/catch/defer; no @panic for user errors.

Definition of done:
- Zig 0.17.1 build + tests pass.
- Recorded cases replay, fuzz is clean, gate passes.
- If exact semantics cannot be preserved, keep the unit and record the reason.
```

---

## 6. Why this is enforced, not just requested

A prompt alone is a suggestion. The design backs each rule with a mechanism:

| Rule | Mechanism |
|---|---|
| Arena for scratch, caller allocator for results | Generated patterns, `TASK.md`, gate `memory`, leak tests |
| No hidden allocator | Static scan + allocator tests + review |
| No panics | Gate `oop` scan + error-path tests |
| Correct OOP mapping | Analyze risks + `bridge` keep rules + `oop` check |
| Correct Zig API | `zig_api` RAG + pinned compiler + build feedback + `api-version` check |
| No stale recording | Source hash + `stale` check |
| No cheating | `cases.lock.json` + literal/test/runtime scans |

The agent can still make mistakes. The design makes the common ones visible,
reproducible, and failing — before the unit is enabled.
