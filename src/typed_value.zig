//! Strict, bounded validation for case.schema.json `$defs/value` and
//! `$defs/setup`, used by expanded `record` inputs before canonical identity.

const std = @import("std");

pub const Limits = struct {
    max_depth: usize = 64,
    max_nodes: usize = 50_000,
};

pub const default_limits: Limits = .{};

const Validator = struct {
    limits: Limits,
    depth: usize = 0,
    nodes: usize = 0,

    fn enter(self: *Validator) bool {
        if (self.limits.max_depth == 0 or self.limits.max_nodes == 0) return false;
        if (self.depth >= self.limits.max_depth) return false;
        if (self.nodes >= self.limits.max_nodes) return false;
        self.depth += 1;
        self.nodes += 1;
        return true;
    }

    fn leave(self: *Validator) void {
        self.depth -= 1;
    }

    fn value(self: *Validator, v: std.json.Value) bool {
        if (!self.enter()) return false;
        defer self.leave();
        if (v != .object) return false;
        const obj = v.object;
        const t_val = obj.get("t") orelse return false;
        if (t_val != .string) return false;
        const tag = t_val.string;

        if (std.mem.eql(u8, tag, "null") or std.mem.eql(u8, tag, "undefined")) {
            return onlyKeys(obj, &.{"t"});
        }
        if (std.mem.eql(u8, tag, "bool")) {
            if (!onlyKeys(obj, &.{ "t", "v" })) return false;
            const val = obj.get("v") orelse return false;
            return val == .bool;
        }
        if (std.mem.eql(u8, tag, "int")) {
            if (!onlyKeys(obj, &.{ "t", "v" })) return false;
            const val = obj.get("v") orelse return false;
            return val == .string and isIntText(val.string, true);
        }
        if (std.mem.eql(u8, tag, "uint")) {
            if (!onlyKeys(obj, &.{ "t", "v" })) return false;
            const val = obj.get("v") orelse return false;
            return val == .string and isIntText(val.string, false);
        }
        if (std.mem.eql(u8, tag, "float")) {
            if (!onlyKeys(obj, &.{ "t", "v" })) return false;
            const val = obj.get("v") orelse return false;
            return val == .string and isFloatText(val.string);
        }
        if (std.mem.eql(u8, tag, "float_bits")) {
            if (!onlyKeys(obj, &.{ "t", "v" })) return false;
            const val = obj.get("v") orelse return false;
            return val == .string and isHexBits(val.string, true);
        }
        if (std.mem.eql(u8, tag, "float_bits32")) {
            if (!onlyKeys(obj, &.{ "t", "v" })) return false;
            const val = obj.get("v") orelse return false;
            return val == .string and isHexBits(val.string, false);
        }
        if (std.mem.eql(u8, tag, "string")) {
            if (!onlyKeys(obj, &.{ "t", "v" })) return false;
            const val = obj.get("v") orelse return false;
            return val == .string;
        }
        if (std.mem.eql(u8, tag, "utf16")) {
            if (!onlyKeys(obj, &.{ "t", "v" })) return false;
            const val = obj.get("v") orelse return false;
            if (val != .array) return false;
            for (val.array.items) |item| {
                if (item != .integer) return false;
                if (item.integer < 0 or item.integer > 65535) return false;
            }
            return true;
        }
        if (std.mem.eql(u8, tag, "bytes")) {
            if (!onlyKeys(obj, &.{ "t", "b64" })) return false;
            const b64 = obj.get("b64") orelse return false;
            return b64 == .string and isBase64(b64.string);
        }
        if (std.mem.eql(u8, tag, "blob")) {
            if (!onlyKeys(obj, &.{ "t", "sha256", "len" })) return false;
            const sha = obj.get("sha256") orelse return false;
            const len = obj.get("len") orelse return false;
            return sha == .string and isLowerHexLen(sha.string, 64) and len == .integer and len.integer >= 0;
        }
        if (std.mem.eql(u8, tag, "array")) {
            if (!onlyKeys(obj, &.{ "t", "v" })) return false;
            const val = obj.get("v") orelse return false;
            if (val != .array) return false;
            return self.valueArray(val.array.items);
        }
        if (std.mem.eql(u8, tag, "map")) {
            if (!onlyKeys(obj, &.{ "t", "order", "v" })) return false;
            if (!validOrder(obj.get("order"))) return false;
            const val = obj.get("v") orelse return false;
            if (val != .array) return false;
            for (val.array.items) |entry| {
                if (entry != .object) return false;
                if (!onlyKeys(entry.object, &.{ "k", "v" })) return false;
                const k = entry.object.get("k") orelse return false;
                const item = entry.object.get("v") orelse return false;
                if (!self.value(k) or !self.value(item)) return false;
            }
            return true;
        }
        if (std.mem.eql(u8, tag, "set")) {
            if (!onlyKeys(obj, &.{ "t", "order", "v" })) return false;
            if (!validOrder(obj.get("order"))) return false;
            const val = obj.get("v") orelse return false;
            if (val != .array) return false;
            return self.valueArray(val.array.items);
        }
        if (std.mem.eql(u8, tag, "error")) {
            return self.errorValue(obj);
        }
        if (std.mem.eql(u8, tag, "handle")) {
            if (!onlyKeys(obj, &.{ "t", "id", "type", "generation" })) return false;
            const id = obj.get("id") orelse return false;
            const type_name = obj.get("type") orelse return false;
            if (id != .string or type_name != .string) return false;
            if (obj.get("generation")) |gen| {
                if (gen != .integer or gen.integer < 0) return false;
            }
            return true;
        }
        if (std.mem.eql(u8, tag, "decimal")) {
            if (!onlyKeys(obj, &.{ "t", "v" })) return false;
            const val = obj.get("v") orelse return false;
            return val == .string and isDecimalText(val.string);
        }
        if (std.mem.eql(u8, tag, "bigint")) {
            if (!onlyKeys(obj, &.{ "t", "sign", "hex" })) return false;
            const sign = obj.get("sign") orelse return false;
            const hex = obj.get("hex") orelse return false;
            if (sign != .integer or (sign.integer != -1 and sign.integer != 1)) return false;
            return hex == .string and isBigIntHex(hex.string);
        }
        if (std.mem.eql(u8, tag, "date")) {
            if (!onlyKeys(obj, &.{ "t", "ms", "tz" })) return false;
            const ms = obj.get("ms") orelse return false;
            const tz = obj.get("tz") orelse return false;
            return ms == .string and isIntText(ms.string, true) and tz == .string;
        }
        if (std.mem.eql(u8, tag, "opaque")) {
            if (!onlyKeys(obj, &.{ "t", "type", "b64" })) return false;
            const type_name = obj.get("type") orelse return false;
            const b64 = obj.get("b64") orelse return false;
            return type_name == .string and b64 == .string and isBase64(b64.string);
        }
        return false;
    }

    fn valueArray(self: *Validator, items: []const std.json.Value) bool {
        for (items) |item| {
            if (!self.value(item)) return false;
        }
        return true;
    }

    fn errorValue(self: *Validator, obj: std.json.ObjectMap) bool {
        // `errorValue` itself participates in the node/depth budget.
        if (!self.enter()) return false;
        defer self.leave();
        const t_val = obj.get("t") orelse return false;
        if (t_val != .string or !std.mem.eql(u8, t_val.string, "error")) return false;
        if (!onlyKeys(obj, &.{ "t", "name", "message", "code", "fields", "cause", "stack_hash" })) return false;
        const name = obj.get("name") orelse return false;
        const message = obj.get("message") orelse return false;
        const code = obj.get("code") orelse return false;
        const fields = obj.get("fields") orelse return false;
        if (name != .string or message != .string) return false;
        if (code != .null and !self.value(code)) return false;
        if (fields != .object) return false;
        var field_it = fields.object.iterator();
        while (field_it.next()) |entry| {
            if (!self.value(entry.value_ptr.*)) return false;
        }
        if (obj.get("cause")) |cause| {
            if (cause != .object) return false;
            if (!self.errorValue(cause.object)) return false;
        }
        if (obj.get("stack_hash")) |stack| {
            if (stack != .string or !isSha256Prefixed(stack.string)) return false;
        }
        return true;
    }

    fn setup(self: *Validator, v: std.json.Value) bool {
        if (!self.enter()) return false;
        defer self.leave();
        if (v != .object) return false;
        const obj = v.object;
        if (!onlyKeys(obj, &.{ "argv", "stdin", "env", "cwd", "files", "reset" })) return false;
        if (obj.get("argv")) |argv| {
            if (argv != .array) return false;
            for (argv.array.items) |item| {
                if (item != .string) return false;
            }
        }
        if (obj.get("stdin")) |stdin_val| {
            if (!self.value(stdin_val)) return false;
        }
        if (obj.get("env")) |env| {
            if (env != .object) return false;
            var it = env.object.iterator();
            while (it.next()) |entry| {
                if (entry.value_ptr.* != .string) return false;
            }
        }
        if (obj.get("cwd")) |cwd| {
            if (cwd != .string) return false;
        }
        if (obj.get("files")) |files| {
            if (files != .object) return false;
            var it = files.object.iterator();
            while (it.next()) |entry| {
                if (!self.value(entry.value_ptr.*)) return false;
            }
        }
        if (obj.get("reset")) |reset| {
            if (reset != .string) return false;
        }
        return true;
    }
};

pub fn validateValue(value: std.json.Value, limits: Limits) bool {
    var validator = Validator{ .limits = limits };
    return validator.value(value);
}

pub fn validateArgs(value: std.json.Value, limits: Limits) bool {
    var validator = Validator{ .limits = limits };
    if (!validator.enter()) return false;
    defer validator.leave();
    if (value != .array) return false;
    for (value.array.items) |item| {
        if (!validator.value(item)) return false;
    }
    return true;
}

pub fn validateSetup(value: std.json.Value, limits: Limits) bool {
    var validator = Validator{ .limits = limits };
    return validator.setup(value);
}

fn onlyKeys(obj: std.json.ObjectMap, allowed: []const []const u8) bool {
    for (obj.keys()) |key| {
        var found = false;
        for (allowed) |candidate| {
            if (std.mem.eql(u8, key, candidate)) {
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    return true;
}

fn validOrder(value: ?std.json.Value) bool {
    const v = value orelse return true;
    if (v != .string) return false;
    return std.mem.eql(u8, v.string, "insertion") or
        std.mem.eql(u8, v.string, "sorted") or
        std.mem.eql(u8, v.string, "unordered");
}

fn isDigit(ch: u8) bool {
    return ch >= '0' and ch <= '9';
}

fn isHex(ch: u8) bool {
    return (ch >= '0' and ch <= '9') or (ch >= 'a' and ch <= 'f') or (ch >= 'A' and ch <= 'F');
}

fn isLowerHexChar(ch: u8) bool {
    return (ch >= '0' and ch <= '9') or (ch >= 'a' and ch <= 'f');
}

fn isDigits(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |ch| {
        if (!isDigit(ch)) return false;
    }
    return true;
}

fn isIntText(text: []const u8, signed: bool) bool {
    if (text.len == 0) return false;
    var index: usize = 0;
    if (signed and text[0] == '-') {
        index = 1;
        if (index >= text.len) return false;
    }
    const digits = text[index..];
    if (digits.len == 0) return false;
    if (digits[0] == '0') return digits.len == 1;
    if (digits[0] < '1' or digits[0] > '9') return false;
    for (digits[1..]) |ch| {
        if (!isDigit(ch)) return false;
    }
    return true;
}

fn isFloatText(text: []const u8) bool {
    if (std.mem.eql(u8, text, "nan") or std.mem.eql(u8, text, "inf") or
        std.mem.eql(u8, text, "-inf") or std.mem.eql(u8, text, "-0")) return true;
    if (text.len == 0) return false;
    var index: usize = 0;
    if (text[0] == '-') {
        index = 1;
        if (index >= text.len) return false;
    }
    if (text[index] == '0') {
        index += 1;
        if (index < text.len and isDigit(text[index])) return false;
    } else if (text[index] >= '1' and text[index] <= '9') {
        index += 1;
        while (index < text.len and isDigit(text[index])) index += 1;
    } else return false;
    if (index < text.len and text[index] == '.') {
        index += 1;
        const frac_start = index;
        while (index < text.len and isDigit(text[index])) index += 1;
        if (index == frac_start) return false;
    }
    if (index < text.len and (text[index] == 'e' or text[index] == 'E')) {
        index += 1;
        if (index < text.len and (text[index] == '+' or text[index] == '-')) index += 1;
        const exp_start = index;
        while (index < text.len and isDigit(text[index])) index += 1;
        if (index == exp_start) return false;
    }
    return index == text.len;
}

fn isDecimalText(text: []const u8) bool {
    if (text.len == 0) return false;
    var index: usize = 0;
    if (text[0] == '-') {
        index = 1;
        if (index >= text.len) return false;
    }
    if (text[index] == '0') {
        index += 1;
        if (index < text.len and isDigit(text[index])) return false;
    } else if (text[index] >= '1' and text[index] <= '9') {
        index += 1;
        while (index < text.len and isDigit(text[index])) index += 1;
    } else return false;
    if (index == text.len) return true;
    if (text[index] != '.') return false;
    index += 1;
    const frac_start = index;
    while (index < text.len and isDigit(text[index])) index += 1;
    return index > frac_start and index == text.len;
}

fn isHexBits(text: []const u8, is_64: bool) bool {
    const digits: usize = if (is_64) 16 else 8;
    if (text.len != 2 + digits) return false;
    if (text[0] != '0' or text[1] != 'x') return false;
    for (text[2..]) |ch| {
        if (!isHex(ch)) return false;
    }
    return true;
}

fn isLowerHexLen(text: []const u8, len: usize) bool {
    if (text.len != len) return false;
    for (text) |ch| {
        if (!isLowerHexChar(ch)) return false;
    }
    return true;
}

fn isSha256Prefixed(text: []const u8) bool {
    if (!std.mem.startsWith(u8, text, "sha256:")) return false;
    return isLowerHexLen(text["sha256:".len..], 64);
}

fn isBigIntHex(text: []const u8) bool {
    if (text.len == 0) return false;
    if (text.len == 1 and text[0] == '0') return true;
    if (text[0] == '0') return false;
    for (text) |ch| {
        if (!isHex(ch)) return false;
    }
    return true;
}

fn isBase64(text: []const u8) bool {
    if (text.len == 0) return true;
    if (text.len % 4 != 0) return false;
    var pad: usize = 0;
    for (text) |ch| {
        if (ch == '=') {
            pad += 1;
            if (pad > 2) return false;
            continue;
        }
        if (pad != 0) return false;
        const ok = (ch >= 'A' and ch <= 'Z') or (ch >= 'a' and ch <= 'z') or
            isDigit(ch) or ch == '+' or ch == '/';
        if (!ok) return false;
    }
    return true;
}

test "typed value validation covers variants and rejects malformed values" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const good = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "[{\"t\":\"string\",\"v\":\"x\"},{\"t\":\"int\",\"v\":\"-12\"},{\"t\":\"float\",\"v\":\"-1.5e3\"},{\"t\":\"bytes\",\"b64\":\"AA==\"},{\"t\":\"map\",\"order\":\"sorted\",\"v\":[{\"k\":{\"t\":\"string\",\"v\":\"a\"},\"v\":{\"t\":\"array\",\"v\":[{\"t\":\"null\"}]}}]},{\"t\":\"bigint\",\"sign\":-1,\"hex\":\"1aF\"}]",
        .{ .allocate = .alloc_always },
    );
    try std.testing.expect(validateArgs(good, default_limits));
    try std.testing.expect(validateValue(good.array.items[0], default_limits));

    const bad_cases = [_][]const u8{
        "[{\"t\":\"int\",\"v\":\"01\"}]",
        "[{\"t\":\"int\",\"v\":12}]",
        "[{\"t\":\"bool\",\"v\":true,\"extra\":1}]",
        "[{\"t\":\"blob\",\"sha256\":\"abc\",\"len\":1}]",
        "[{\"t\":\"bytes\",\"b64\":\"not base64\"}]",
        "[{\"t\":\"float_bits\",\"v\":\"0x123\"}]",
        "[{\"t\":\"map\",\"order\":\"random\",\"v\":[]}]",
        "[{\"t\":\"date\",\"ms\":\"1.5\",\"tz\":\"UTC\"}]",
        "[{\"t\":\"handle\",\"id\":\"h\",\"type\":\"T\",\"generation\":-1}]",
        "[{\"t\":\"unknown\",\"v\":1}]",
    };
    for (bad_cases) |case| {
        const parsed = try std.json.parseFromSliceLeaky(std.json.Value, arena, case, .{ .allocate = .alloc_always });
        try std.testing.expect(!validateArgs(parsed, default_limits));
    }
}

test "typed value validation enforces depth and node limits" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var nested = std.json.Value{ .object = .empty };
    try nested.object.put(arena, "t", .{ .string = "null" });
    var depth_index: usize = 0;
    while (depth_index < 80) : (depth_index += 1) {
        var args_list = std.json.Array.init(arena);
        try args_list.append(.{ .object = nested.object });
        var wrapper = std.json.Value{ .object = .empty };
        try wrapper.object.put(arena, "t", .{ .string = "array" });
        try wrapper.object.put(arena, "v", .{ .array = args_list });
        nested = wrapper;
    }
    try std.testing.expect(!validateValue(nested, default_limits));
    try std.testing.expect(validateValue(nested, .{ .max_depth = 200, .max_nodes = 1000 }));
    try std.testing.expect(!validateValue(nested, .{ .max_depth = 200, .max_nodes = 10 }));
}

test "setup validation enforces schema fields" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const good = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"argv\":[\"--x\"],\"stdin\":{\"t\":\"string\",\"v\":\"hi\"},\"env\":{\"K\":\"V\"},\"cwd\":\"/tmp\",\"files\":{\"a\":{\"t\":\"null\"}},\"reset\":\"r\"}",
        .{ .allocate = .alloc_always },
    );
    try std.testing.expect(validateSetup(good, default_limits));
    const bad = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"argv\":[1]}",
        .{ .allocate = .alloc_always },
    );
    try std.testing.expect(!validateSetup(bad, default_limits));
    const bad_extra = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"unknown\":true}",
        .{ .allocate = .alloc_always },
    );
    try std.testing.expect(!validateSetup(bad_extra, default_limits));
}

test "typed error values require t on nested causes" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const good = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"t\":\"error\",\"name\":\"E\",\"message\":\"m\",\"code\":null,\"fields\":{},\"cause\":{\"t\":\"error\",\"name\":\"C\",\"message\":\"cm\",\"code\":null,\"fields\":{}}}",
        .{ .allocate = .alloc_always },
    );
    try std.testing.expect(validateValue(good, default_limits));

    const missing_cause_t = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"t\":\"error\",\"name\":\"E\",\"message\":\"m\",\"code\":null,\"fields\":{},\"cause\":{\"name\":\"C\",\"message\":\"cm\",\"code\":null,\"fields\":{}}}",
        .{ .allocate = .alloc_always },
    );
    try std.testing.expect(!validateValue(missing_cause_t, default_limits));

    const wrong_cause_t = try std.json.parseFromSliceLeaky(
        std.json.Value,
        arena,
        "{\"t\":\"error\",\"name\":\"E\",\"message\":\"m\",\"code\":null,\"fields\":{},\"cause\":{\"t\":\"string\",\"name\":\"C\",\"message\":\"cm\",\"code\":null,\"fields\":{}}}",
        .{ .allocate = .alloc_always },
    );
    try std.testing.expect(!validateValue(wrong_cause_t, default_limits));
}
