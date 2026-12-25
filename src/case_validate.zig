//! Structural validation for `schemas/case.schema.json`.
//!
//! Gate must not trust recorded cases just because `record` wrote them. This is
//! a focused Zig validator for the schema fields gate relies on: envelope,
//! tagged arguments/outcome, setup, and meta/source hash. Effects and compare
//! policies are accepted as objects; future checks can tighten them.

const std = @import("std");

pub const Error = error{
    CaseNotObject,
    MissingField,
    WrongType,
    InvalidValue,
    UnknownField,
    WrongUnit,
    InvalidId,
    InvalidSourceHash,
    InvalidMeta,
    InvalidArgs,
    InvalidExpect,
    UnsupportedField,
};

const top_keys = [_][]const u8{
    "v", "id", "unit", "fn", "args", "this", "setup", "expect", "effects", "meta", "compare",
};

const meta_keys = [_][]const u8{
    "lang", "runtime", "source_hash", "provenance", "tags", "seed", "duration_ns", "notes",
};

const langs = [_][]const u8{
    "python", "c",   "cpp",        "typescript", "javascript", "go",   "ruby", "java", "kotlin",
    "csharp", "php", "powershell", "rust",       "swift",      "wasm",
};

const provenances = [_][]const u8{
    "generated", "input", "test", "workload", "trap", "fuzz", "manual",
};

pub fn validate(case: std.json.Value, expected_unit: []const u8) Error!void {
    if (case != .object) return error.CaseNotObject;
    try checkKeys(case.object, &top_keys);

    const v = case.object.get("v") orelse return error.MissingField;
    if (v != .integer or v.integer != 1) return error.InvalidValue;

    const id = try requiredString(case.object, "id");
    if (!isSha256(id)) return error.InvalidId;

    const unit = try requiredString(case.object, "unit");
    if (!std.mem.eql(u8, unit, expected_unit)) return error.WrongUnit;

    const fn_name = try requiredString(case.object, "fn");
    if (fn_name.len == 0) return error.InvalidValue;

    const args = case.object.get("args") orelse return error.MissingField;
    if (args != .array) return error.InvalidArgs;
    for (args.array.items) |arg| try validateValue(arg);

    if (case.object.get("this")) |this_value| try validateValue(this_value);
    if (case.object.get("setup")) |setup| try validateSetup(setup);
    if (case.object.get("expect")) |expect| try validateExpect(expect) else return error.MissingField;
    // Recorded gate cases do not implement effects/compare semantics yet.
    // Rejecting them is safer than silently accepting a policy gate cannot honor.
    if (case.object.get("effects") != null or case.object.get("compare") != null) {
        return error.UnsupportedField;
    }

    const meta = case.object.get("meta") orelse return error.MissingField;
    try validateMeta(meta);
}

fn validateMeta(meta: std.json.Value) Error!void {
    if (meta != .object) return error.InvalidMeta;
    try checkKeys(meta.object, &meta_keys);

    const lang = try requiredString(meta.object, "lang");
    if (!inList(lang, &langs)) return error.InvalidMeta;

    _ = try requiredString(meta.object, "runtime");

    const source_hash = try requiredString(meta.object, "source_hash");
    if (!isSha256(source_hash)) return error.InvalidSourceHash;

    const provenance = try requiredString(meta.object, "provenance");
    if (!inList(provenance, &provenances)) return error.InvalidMeta;

    if (meta.object.get("tags")) |tags| {
        if (tags != .array) return error.InvalidMeta;
        for (tags.array.items) |tag| {
            if (tag != .string) return error.InvalidMeta;
        }
    }
    if (meta.object.get("seed")) |seed| {
        if (seed != .integer or seed.integer < 0) return error.InvalidMeta;
    }
    if (meta.object.get("duration_ns")) |duration| {
        if (duration != .integer or duration.integer < 0) return error.InvalidMeta;
    }
    if (meta.object.get("notes")) |notes| {
        if (notes != .string) return error.InvalidMeta;
    }
}

fn validateSetup(setup: std.json.Value) Error!void {
    if (setup != .object) return error.WrongType;
    const keys = [_][]const u8{ "argv", "stdin", "env", "cwd", "files", "reset" };
    try checkKeys(setup.object, &keys);

    if (setup.object.get("argv")) |argv| {
        if (argv != .array) return error.WrongType;
        for (argv.array.items) |arg| {
            if (arg != .string) return error.WrongType;
        }
    }
    if (setup.object.get("stdin")) |stdin| try validateValue(stdin);
    if (setup.object.get("env")) |env| {
        if (env != .object) return error.WrongType;
        var iterator = env.object.iterator();
        while (iterator.next()) |entry| {
            if (entry.value_ptr.* != .string) return error.WrongType;
        }
    }
    if (setup.object.get("cwd")) |cwd| {
        if (cwd != .string) return error.WrongType;
    }
    if (setup.object.get("files")) |files| {
        if (files != .object) return error.WrongType;
        var iterator = files.object.iterator();
        while (iterator.next()) |entry| try validateValue(entry.value_ptr.*);
    }
    if (setup.object.get("reset")) |reset| {
        if (reset != .string) return error.WrongType;
    }
}

fn validateExpect(expect: std.json.Value) Error!void {
    if (expect != .object) return error.InvalidExpect;
    const has_ok = expect.object.get("ok") != null;
    const has_err = expect.object.get("err") != null;
    if (has_ok == has_err) return error.InvalidExpect;

    if (has_ok) {
        try checkKeys(expect.object, &.{"ok"});
        try validateValue(expect.object.get("ok").?);
    } else {
        try checkKeys(expect.object, &.{"err"});
        try validateErrorValue(expect.object.get("err").?);
    }
}

fn validateErrorValue(value: std.json.Value) Error!void {
    if (value != .object) return error.WrongType;
    try checkKeys(value.object, &.{ "t", "name", "message", "code", "fields", "cause", "stack_hash" });
    if (!std.mem.eql(u8, try requiredString(value.object, "t"), "error")) return error.InvalidValue;
    _ = try requiredString(value.object, "name");
    _ = try requiredString(value.object, "message");

    if (value.object.get("code")) |code| {
        if (code != .null) try validateValue(code);
    } else return error.MissingField;

    const fields = value.object.get("fields") orelse return error.MissingField;
    if (fields != .object) return error.WrongType;
    var iterator = fields.object.iterator();
    while (iterator.next()) |entry| try validateValue(entry.value_ptr.*);

    if (value.object.get("cause")) |cause| try validateErrorValue(cause);
    if (value.object.get("stack_hash")) |stack_hash| {
        if (stack_hash != .string or !isSha256(stack_hash.string)) return error.InvalidValue;
    }
}

fn validateValue(value: std.json.Value) Error!void {
    if (value != .object) return error.WrongType;
    const tag = try requiredString(value.object, "t");

    if (std.mem.eql(u8, tag, "null") or std.mem.eql(u8, tag, "undefined")) {
        try checkKeys(value.object, &.{"t"});
        return;
    }
    if (std.mem.eql(u8, tag, "bool")) {
        try checkKeys(value.object, &.{ "t", "v" });
        const v = value.object.get("v") orelse return error.MissingField;
        if (v != .bool) return error.WrongType;
        return;
    }
    if (std.mem.eql(u8, tag, "int") or std.mem.eql(u8, tag, "uint") or
        std.mem.eql(u8, tag, "float") or std.mem.eql(u8, tag, "float_bits") or
        std.mem.eql(u8, tag, "float_bits32") or
        std.mem.eql(u8, tag, "string") or std.mem.eql(u8, tag, "decimal") or
        std.mem.eql(u8, tag, "utf16"))
    {
        try checkKeys(value.object, &.{ "t", "v" });
        const v = value.object.get("v") orelse return error.MissingField;
        if (std.mem.eql(u8, tag, "string")) {
            if (v != .string) return error.WrongType;
            return;
        }
        if (std.mem.eql(u8, tag, "utf16")) {
            if (v != .array) return error.WrongType;
            for (v.array.items) |unit_value| {
                if (unit_value != .integer or unit_value.integer < 0 or unit_value.integer > 0xffff) {
                    return error.InvalidValue;
                }
            }
            return;
        }
        if (v != .string) return error.WrongType;
        if (std.mem.eql(u8, tag, "int") and !isIntText(v.string, true)) return error.InvalidValue;
        if (std.mem.eql(u8, tag, "uint") and !isIntText(v.string, false)) return error.InvalidValue;
        if (std.mem.eql(u8, tag, "float") and !isFloatText(v.string)) return error.InvalidValue;
        if (std.mem.eql(u8, tag, "float_bits") and !isFloatBits(v.string)) return error.InvalidValue;
        if (std.mem.eql(u8, tag, "float_bits32") and !isFloatBits32(v.string)) return error.InvalidValue;
        if (std.mem.eql(u8, tag, "decimal") and !isDecimalText(v.string)) return error.InvalidValue;
        return;
    }
    if (std.mem.eql(u8, tag, "bytes")) {
        try checkKeys(value.object, &.{ "t", "b64" });
        const b64 = try requiredString(value.object, "b64");
        if (!isBase64(b64)) return error.InvalidValue;
        return;
    }
    if (std.mem.eql(u8, tag, "opaque")) {
        try checkKeys(value.object, &.{ "t", "type", "b64" });
        _ = try requiredString(value.object, "type");
        const b64 = try requiredString(value.object, "b64");
        if (!isBase64(b64)) return error.InvalidValue;
        return;
    }
    if (std.mem.eql(u8, tag, "blob")) {
        try checkKeys(value.object, &.{ "t", "sha256", "len" });
        const sha = try requiredString(value.object, "sha256");
        if (!isHex64(sha)) return error.InvalidValue;
        const len = value.object.get("len") orelse return error.MissingField;
        if (len != .integer or len.integer < 0) return error.InvalidValue;
        return;
    }
    if (std.mem.eql(u8, tag, "array")) {
        try checkKeys(value.object, &.{ "t", "v" });
        const v = value.object.get("v") orelse return error.MissingField;
        if (v != .array) return error.WrongType;
        for (v.array.items) |item| try validateValue(item);
        return;
    }
    if (std.mem.eql(u8, tag, "map") or std.mem.eql(u8, tag, "set")) {
        try checkKeys(value.object, &.{ "t", "v", "order" });
        if (value.object.get("order")) |order| {
            if (order != .string or !isOrder(order.string)) return error.InvalidValue;
        }
        const v = value.object.get("v") orelse return error.MissingField;
        if (v != .array) return error.WrongType;
        if (std.mem.eql(u8, tag, "set")) {
            for (v.array.items) |item| try validateValue(item);
        } else {
            for (v.array.items) |entry| {
                if (entry != .object) return error.WrongType;
                try checkKeys(entry.object, &.{ "k", "v" });
                const key = entry.object.get("k") orelse return error.MissingField;
                const item = entry.object.get("v") orelse return error.MissingField;
                try validateValue(key);
                try validateValue(item);
            }
        }
        return;
    }
    if (std.mem.eql(u8, tag, "error")) {
        try validateErrorValue(value);
        return;
    }
    if (std.mem.eql(u8, tag, "handle")) {
        try checkKeys(value.object, &.{ "t", "id", "type", "generation" });
        _ = try requiredString(value.object, "id");
        _ = try requiredString(value.object, "type");
        if (value.object.get("generation")) |generation| {
            if (generation != .integer or generation.integer < 0) return error.InvalidValue;
        }
        return;
    }
    if (std.mem.eql(u8, tag, "bigint")) {
        try checkKeys(value.object, &.{ "t", "sign", "hex" });
        const sign = value.object.get("sign") orelse return error.MissingField;
        if (sign != .integer or (sign.integer != -1 and sign.integer != 1)) return error.InvalidValue;
        const hex = try requiredString(value.object, "hex");
        if (!isBigIntHex(hex)) return error.InvalidValue;
        return;
    }
    if (std.mem.eql(u8, tag, "date")) {
        try checkKeys(value.object, &.{ "t", "ms", "tz" });
        const ms = try requiredString(value.object, "ms");
        if (!isIntText(ms, true)) return error.InvalidValue;
        _ = try requiredString(value.object, "tz");
        return;
    }

    return error.InvalidValue;
}

fn isOrder(text: []const u8) bool {
    return std.mem.eql(u8, text, "insertion") or
        std.mem.eql(u8, text, "sorted") or
        std.mem.eql(u8, text, "unordered");
}

fn isIntText(text: []const u8, allow_negative: bool) bool {
    if (text.len == 0) return false;
    var index: usize = 0;
    if (allow_negative and text[0] == '-') {
        index = 1;
        if (index == text.len) return false;
    }
    if (text[index] == '0') return index + 1 == text.len;
    if (text[index] < '1' or text[index] > '9') return false;
    index += 1;
    while (index < text.len) : (index += 1) {
        if (text[index] < '0' or text[index] > '9') return false;
    }
    return true;
}

fn isDecimalText(text: []const u8) bool {
    const dot = std.mem.indexOfScalar(u8, text, '.') orelse return isIntText(text, true);
    if (!isIntText(text[0..dot], true)) return false;
    if (dot + 1 == text.len) return false;
    for (text[dot + 1 ..]) |byte| {
        if (byte < '0' or byte > '9') return false;
    }
    return true;
}

fn isFloatText(text: []const u8) bool {
    if (std.mem.eql(u8, text, "nan") or std.mem.eql(u8, text, "inf") or
        std.mem.eql(u8, text, "-inf") or std.mem.eql(u8, text, "-0")) return true;

    var index: usize = 0;
    if (text.len > 0 and text[0] == '-') index = 1;
    const int_start = index;
    while (index < text.len and text[index] >= '0' and text[index] <= '9') index += 1;
    if (index == int_start) return false;
    const int_part = text[int_start..index];
    if (!isIntText(int_part, false)) return false;

    if (index < text.len and text[index] == '.') {
        index += 1;
        const frac_start = index;
        while (index < text.len and text[index] >= '0' and text[index] <= '9') index += 1;
        if (index == frac_start) return false;
    }
    if (index < text.len and (text[index] == 'e' or text[index] == 'E')) {
        index += 1;
        if (index < text.len and (text[index] == '+' or text[index] == '-')) index += 1;
        const exp_start = index;
        while (index < text.len and text[index] >= '0' and text[index] <= '9') index += 1;
        if (index == exp_start) return false;
    }
    return index == text.len;
}

fn isFloatBits(text: []const u8) bool {
    if (!std.mem.startsWith(u8, text, "0x") or text.len != 18) return false;
    for (text[2..]) |byte| {
        if (!std.ascii.isHex(byte)) return false;
    }
    return true;
}

fn isFloatBits32(text: []const u8) bool {
    if (!std.mem.startsWith(u8, text, "0x") or text.len != 10) return false;
    for (text[2..]) |byte| {
        if (!std.ascii.isHex(byte)) return false;
    }
    return true;
}

fn isBigIntHex(text: []const u8) bool {
    if (text.len == 0) return false;
    if (text[0] == '0') return text.len == 1;
    for (text) |byte| {
        if (!std.ascii.isHex(byte)) return false;
    }
    return true;
}

fn isBase64(text: []const u8) bool {
    if (text.len == 0) return true;
    _ = std.base64.standard.Decoder.calcSizeForSlice(text) catch return false;
    return true;
}

fn requiredString(object: std.json.ObjectMap, key: []const u8) Error![]const u8 {
    const value = object.get(key) orelse return error.MissingField;
    return switch (value) {
        .string => |text| text,
        else => error.WrongType,
    };
}

fn checkKeys(object: std.json.ObjectMap, allowed: []const []const u8) Error!void {
    for (object.keys()) |key| {
        var known = false;
        for (allowed) |candidate| {
            if (std.mem.eql(u8, key, candidate)) {
                known = true;
                break;
            }
        }
        if (!known) return error.UnknownField;
    }
}

fn inList(value: []const u8, list: []const []const u8) bool {
    for (list) |item| {
        if (std.mem.eql(u8, value, item)) return true;
    }
    return false;
}

fn isSha256(value: []const u8) bool {
    return std.mem.startsWith(u8, value, "sha256:") and isHex64(value["sha256:".len..]);
}

fn isHex64(value: []const u8) bool {
    if (value.len != 64) return false;
    for (value) |byte| {
        if (!((byte >= '0' and byte <= '9') or (byte >= 'a' and byte <= 'f'))) return false;
    }
    return true;
}

test "valid case passes structural validation" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const case = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        \\{"v":1,"id":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","unit":"demo","fn":"ping","args":[],"expect":{"ok":{"t":"string","v":"pong"}},"meta":{"lang":"python","runtime":"CPython","source_hash":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","provenance":"input"}}
    ,
        .{ .allocate = .alloc_always },
    );
    try validate(case, "demo");
    try std.testing.expectError(error.WrongUnit, validate(case, "other"));
}

test "float_bits32 tagged values validate" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const valid = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        \\{"v":1,"id":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","unit":"demo","fn":"ping","args":[{"t":"float_bits32","v":"0x3FC00000"}],"expect":{"ok":{"t":"null"}},"meta":{"lang":"python","runtime":"CPython","source_hash":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","provenance":"input"}}
    ,
        .{ .allocate = .alloc_always },
    );
    try validate(valid, "demo");

    const invalid = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        \\{"v":1,"id":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","unit":"demo","fn":"ping","args":[{"t":"float_bits32","v":"0x3FC0000"}],"expect":{"ok":{"t":"null"}},"meta":{"lang":"python","runtime":"CPython","source_hash":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","provenance":"input"}}
    ,
        .{ .allocate = .alloc_always },
    );
    try std.testing.expectError(error.InvalidValue, validate(invalid, "demo"));
}

test "case validation rejects malformed tagged values and extra fields" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const bad_int = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        \\{"v":1,"id":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","unit":"demo","fn":"ping","args":[{"t":"int","v":"abc"}],"expect":{"ok":{"t":"null"}},"meta":{"lang":"python","runtime":"CPython","source_hash":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","provenance":"input"}}
    ,
        .{ .allocate = .alloc_always },
    );
    try std.testing.expectError(error.InvalidValue, validate(bad_int, "demo"));

    const extra_string_field = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        \\{"v":1,"id":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","unit":"demo","fn":"ping","args":[{"t":"string","v":"x","extra":1}],"expect":{"ok":{"t":"null"}},"meta":{"lang":"python","runtime":"CPython","source_hash":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","provenance":"input"}}
    ,
        .{ .allocate = .alloc_always },
    );
    try std.testing.expectError(error.UnknownField, validate(extra_string_field, "demo"));

    const extra_null_field = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        \\{"v":1,"id":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","unit":"demo","fn":"ping","args":[{"t":"null","v":"anything"}],"expect":{"ok":{"t":"null"}},"meta":{"lang":"python","runtime":"CPython","source_hash":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","provenance":"input"}}
    ,
        .{ .allocate = .alloc_always },
    );
    try std.testing.expectError(error.UnknownField, validate(extra_null_field, "demo"));

    const bad_error = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        \\{"v":1,"id":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","unit":"demo","fn":"ping","args":[],"expect":{"err":{"t":"error","name":"TypeError","message":"x","code":null,"fields":{},"extra":1}},"meta":{"lang":"python","runtime":"CPython","source_hash":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","provenance":"input"}}
    ,
        .{ .allocate = .alloc_always },
    );
    try std.testing.expectError(error.UnknownField, validate(bad_error, "demo"));

    const unsupported_effects = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        \\{"v":1,"id":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","unit":"demo","fn":"ping","args":[],"expect":{"ok":{"t":"null"}},"effects":{},"meta":{"lang":"python","runtime":"CPython","source_hash":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","provenance":"input"}}
    ,
        .{ .allocate = .alloc_always },
    );
    try std.testing.expectError(error.UnsupportedField, validate(unsupported_effects, "demo"));

    try expectInvalidArg(arena, "{\"t\":\"uint\",\"v\":\"-1\"}", error.InvalidValue);
    try expectInvalidArg(arena, "{\"t\":\"float\",\"v\":\"01\"}", error.InvalidValue);
    try expectInvalidArg(arena, "{\"t\":\"float_bits\",\"v\":\"0x123\"}", error.InvalidValue);
    try expectInvalidArg(arena, "{\"t\":\"decimal\",\"v\":\"1e2\"}", error.InvalidValue);
    try expectInvalidArg(arena, "{\"t\":\"bigint\",\"sign\":1,\"hex\":\"00\"}", error.InvalidValue);
    try expectInvalidArg(arena, "{\"t\":\"date\",\"ms\":\"x\",\"tz\":\"UTC\"}", error.InvalidValue);
    try expectInvalidArg(arena, "{\"t\":\"bytes\",\"b64\":\"!!!\"}", error.InvalidValue);
}

fn expectInvalidArg(
    arena: std.mem.Allocator,
    arg_json: []const u8,
    expected: anyerror,
) !void {
    const line = try std.fmt.allocPrint(
        arena,
        "{{\"v\":1,\"id\":\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"unit\":\"demo\",\"fn\":\"ping\",\"args\":[{s}],\"expect\":{{\"ok\":{{\"t\":\"null\"}}}},\"meta\":{{\"lang\":\"python\",\"runtime\":\"CPython\",\"source_hash\":\"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"provenance\":\"input\"}}}}",
        .{arg_json},
    );
    const value = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        line,
        .{ .allocate = .alloc_always },
    );
    try std.testing.expectError(expected, validate(value, "demo"));
}

test "case validation rejects missing meta and malformed ids" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const no_meta = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        \\{"v":1,"id":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","unit":"demo","fn":"ping","args":[],"expect":{"ok":{"t":"string","v":"pong"}}}
    ,
        .{ .allocate = .alloc_always },
    );
    try std.testing.expectError(error.MissingField, validate(no_meta, "demo"));

    const bad_id = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        \\{"v":1,"id":"not-a-hash","unit":"demo","fn":"ping","args":[],"expect":{"ok":{"t":"string","v":"pong"}},"meta":{"lang":"python","runtime":"CPython","source_hash":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","provenance":"input"}}
    ,
        .{ .allocate = .alloc_always },
    );
    try std.testing.expectError(error.InvalidId, validate(bad_id, "demo"));

    const uppercase_id = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        \\{"v":1,"id":"sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","unit":"demo","fn":"ping","args":[],"expect":{"ok":{"t":"string","v":"pong"}},"meta":{"lang":"python","runtime":"CPython","source_hash":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","provenance":"input"}}
    ,
        .{ .allocate = .alloc_always },
    );
    try std.testing.expectError(error.InvalidId, validate(uppercase_id, "demo"));
}
